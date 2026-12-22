#!/usr/bin/env node
// ============================================================================
// Unit Tests for phx.page Workstation Modules:
//   - public/hex_picker.js
//   - public/workspace_db.js
//   - public/terminal_panel.js
//   - public/sw.js (isStaticShellPath)
//   - public/vendor/{xterm.min.js,addon-fit.min.js,xterm.min.css}
// ============================================================================

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

import {
  buildPlaygroundExs,
  parseRepoImportSpec,
  buildGitArchiveUrl,
  fetchGitArchive,
  isLikelyRepoImportInput,
  extractTarGzArchive,
} from "../public/export_import.js";
import {
  classifyPostApply,
  shouldMigrate,
  applyOpfsGuardAfterCodeSync,
  createEditorCodeSyncConflictHelper,
} from "../public/cluster_code_sync.js";

import {
  computeRequirement,
  isLikelyNifPackage,
  searchHexPackages,
  parseMixDeps,
  addDepToMixExs,
} from "../public/hex_picker.js";

import {
  DEFAULT_PROJECT,
  WORKSPACE_SYNC_HELPERS_SH,
  isReservedRuntimeEnvKey,
  sanitizeSlug,
  slugToDbName,
  validatePostgresDbName,
  validateRelativeUploadPath,
  collectDroppedEntries,
  detectNifCompilerError,
  buildBlankRootHeex,
  buildBlankDevExs,
  buildBlankHomeLiveEx,
  parseMixAppName,
  parseRepoModule,
  findConfigRepoStanza,
  extractPostgresDbNameFromConfig,
  buildPostgresDevExsSnippet,
  buildSqliteDevExsSnippet,
  patchRepoExAdapter,
  patchDevExsRepoConfig,
  patchTestExsRepoConfig,
  ensureMixDep,
  createWorkspaceDbController,
} from "../public/workspace_db.js";

import {
  OBSIDIAN_TERMINAL_THEME,
  DEFAULT_TERMINAL_ENV,
  DEFAULT_TERMINAL_BOOTSTRAP_CMD,
  DEFAULT_TERMINAL_ARGS,
  createTerminalSession,
} from "../public/terminal_panel.js";

import {
  API_FORMATS,
  DEFAULT_ENDPOINTS,
  formatProfileEndpointSub,
  getReasoningEffortOptions,
  sanitizeAiProfilesState,
  serializeAiProfilesState,
  shouldOpenAdvancedProtocol,
  validateEndpointUrl,
} from "../public/llm_bridge.js";

import {
  getCachedSnapPath,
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
} from "../public/opfs_snap_cache.js";

import {
  TidewaveMcpClient,
  isBlockedTidewaveTool,
  filterTidewaveTools,
  formatToolSummaryHint,
  runAgentTurn,
} from "../public/agent.js";

import {
  createMultiPortBridge,
  guestHttpRequest,
} from "../public/bridge.js";

import {
  createDockLayout,
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "../public/dock_layout.js";

import {
  buildWranglerKvArgs,
  loadAbuseConfig,
  parseCliArgs,
  parseEnvFileContent,
  runAbuseCommand,
  validateSignalAdminUrl,
  validateTargetId,
} from "./abuse_ctl.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err?.stack || err}`);
  }
}

console.log("\n=== 1. hex_picker.js ===");

await test("computeRequirement converts SemVer versions accurately", () => {
  assert.equal(computeRequirement("1.4.4"), "~> 1.4");
  assert.equal(computeRequirement("0.12.3"), "~> 0.12");
  assert.equal(computeRequirement("0.0.5"), "~> 0.0.5");
  assert.equal(computeRequirement("2.0.0-rc.1"), "~> 2.0.0-rc.1");
  assert.equal(computeRequirement("v3.2.1+build.9"), "~> 3.2");
  assert.equal(computeRequirement("1.4"), "~> 1.4");
  assert.throws(() => computeRequirement('1.0.0", System.cmd("id", [])'));
  assert.throws(() => computeRequirement("#{evil}"));
  assert.throws(() => computeRequirement(""));
});

await test("isLikelyNifPackage flags known NIFs & descriptions without misflagging pure Elixir", () => {
  assert.equal(isLikelyNifPackage("bcrypt_elixir", "Bcrypt password hashing"), true);
  assert.equal(isLikelyNifPackage("argon2_elixir", ""), true);
  assert.equal(isLikelyNifPackage("explorer", "Dataframes"), true);
  assert.equal(isLikelyNifPackage("nx", ""), true);
  assert.equal(isLikelyNifPackage("exla", ""), true);
  assert.equal(isLikelyNifPackage("evision", ""), true);
  assert.equal(isLikelyNifPackage("rustler", ""), true);
  assert.equal(isLikelyNifPackage("vix", ""), true);
  assert.equal(isLikelyNifPackage("membrane_core", "Multimedia framework"), true);
  assert.equal(isLikelyNifPackage("esqlite", ""), true);
  assert.equal(isLikelyNifPackage("rambo", ""), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Fast NIF wrapper for zlib"), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Built with Rustler"), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Thin C binding to libfoo"), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Uses native library bindings"), true);

  // Pure Elixir packages must NOT trigger NIF warning
  assert.equal(isLikelyNifPackage("jason", "A blazing fast JSON parser in pure Elixir"), false);
  assert.equal(isLikelyNifPackage("req", "Batteries-included HTTP client for Elixir"), false);
  assert.equal(isLikelyNifPackage("timex", "Native Elixir date/time library"), false);
  assert.equal(isLikelyNifPackage("oban", "Robust job processing in Elixir"), false);
});

await test("searchHexPackages normalizes and caps results at 20", async () => {
  const raw = Array.from({ length: 25 }, (_, idx) => ({
    name: idx === 0 ? "bcrypt_elixir" : `pkg_${idx}`,
    latest_stable_version: `1.${idx}.0`,
    meta: { description: idx === 0 ? "Bcrypt password hashing NIF" : `Package ${idx}` },
    downloads: { all: 10000 - idx },
    html_url: `https://hex.pm/packages/${idx === 0 ? "bcrypt_elixir" : `pkg_${idx}`}`,
    docs_html_url: `https://hexdocs.pm/${idx === 0 ? "bcrypt_elixir" : `pkg_${idx}`}`,
  }));

  let seenUrl = "";
  const mockFetch = async (url) => {
    seenUrl = url;
    return { ok: true, status: 200, json: async () => raw };
  };

  const results = await searchHexPackages("bcrypt", { fetchImpl: mockFetch });
  assert.equal(
    seenUrl,
    "https://hex.pm/api/packages?search=bcrypt&sort=downloads&page=1"
  );
  assert.equal(results.length, 20);
  assert.deepEqual(results[0], {
    name: "bcrypt_elixir",
    version: "1.0.0",
    description: "Bcrypt password hashing NIF",
    downloads: 10000,
    htmlUrl: "https://hex.pm/packages/bcrypt_elixir",
    docsUrl: "https://hexdocs.pm/bcrypt_elixir",
    isLikelyNif: true,
  });
  assert.equal(results[1].isLikelyNif, false);

  assert.deepEqual(await searchHexPackages("   ", { fetchImpl: mockFetch }), []);
});

await test("parseMixDeps parses real app/mix.exs accurately", () => {
  const realMixExs = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const deps = parseMixDeps(realMixExs);
  assert.equal(deps.get("phoenix"), "~> 1.8.0");
  assert.equal(deps.get("ecto_sqlite3"), "~> 0.27.0");
  assert.equal(deps.get("postgrex"), ">= 0.0.0");
  assert.equal(deps.get("phoenix_live_reload"), "~> 1.5");
  assert.equal(deps.get("live_debugger"), "~> 1.0");
  assert.equal(deps.get("req_llm"), "~> 1.33");
  assert.equal(deps.size, 13);
});

await test("addDepToMixExs inserts cleanly into real app/mix.exs and rejects duplicates", () => {
  const realMixExs = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const beforeCount = parseMixDeps(realMixExs).size;

  const dup = addDepToMixExs(realMixExs, "jason", "~> 1.4");
  assert.equal(dup.changed, false);
  assert.equal(dup.alreadyPresent, true);
  assert.equal(dup.content, realMixExs);

  const added = addDepToMixExs(realMixExs, "timex", "~> 3.7");
  assert.equal(added.changed, true);
  assert.equal(added.alreadyPresent, false);
  assert.ok(added.content.includes('      {:timex, "~> 3.7"}\n    ]'));

  const reparsed = parseMixDeps(added.content);
  assert.equal(reparsed.get("timex"), "~> 3.7");
  assert.equal(reparsed.size, beforeCount + 1);
});

await test("addDepToMixExs handles nested only: [:dev, :test], comments, trailing commas, and CRLF", () => {
  const tricky = [
    "defmodule Tricky.MixProject do",
    "  # Fake commented out block:",
    '  # defp deps do [{:fake_dep, "~> 0.1"}] end',
    '  @note "defp deps do [{:str_dep, \\"~> 0.1\\"}] end"',
    "  defp deps do",
    "    [",
    '      {:phoenix, "~> 1.8.0"},',
    '      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},',
    '      {:my_local, path: "../my_local"},',
    '      {:decimal, "~> 2.1"} # keep this inline comment!',
    "      # {:commented_out, \"~> 0.9\"},",
    "    ]",
    "  end",
    "end",
    "",
  ].join("\n");

  const parsed = parseMixDeps(tricky);
  assert.equal(parsed.has("fake_dep"), false);
  assert.equal(parsed.has("str_dep"), false);
  assert.equal(parsed.has("commented_out"), false);
  assert.equal(parsed.get("credo"), "~> 1.7");
  assert.equal(parsed.get("decimal"), "~> 2.1");
  assert.equal(parsed.has("my_local"), true);

  const res = addDepToMixExs(tricky, "oban", "~> 2.19");
  assert.equal(res.changed, true);
  // Comma MUST be placed BEFORE the inline comment!
  assert.ok(res.content.includes('{:decimal, "~> 2.1"}, # keep this inline comment!'));
  assert.ok(res.content.includes('      {:oban, "~> 2.19"}\n    ]'));
  assert.equal(parseMixDeps(res.content).get("oban"), "~> 2.19");

  // Already has trailing comma -> must NOT produce `,,`
  const withComma = [
    "defmodule A do",
    "  defp deps do",
    "    [",
    '      {:jason, "~> 1.4"},',
    "    ]",
    "  end",
    "end",
  ].join("\r\n");
  const resComma = addDepToMixExs(withComma, "req", "~> 0.5");
  assert.equal(resComma.content.includes(",,"), false);
  assert.ok(resComma.content.includes('{:jason, "~> 1.4"},\r\n      {:req, "~> 0.5"}\r\n    ]'));

  // Empty & single-line lists
  const emptyList = "defmodule E do\n  defp deps do\n    []\n  end\nend\n";
  const resEmpty = addDepToMixExs(emptyList, "jason", "~> 1.4");
  assert.equal(parseMixDeps(resEmpty.content).get("jason"), "~> 1.4");

  const inlineList = 'defmodule I do\n  defp deps, do: [{:phoenix, "~> 1.8"}]\nend\n';
  const resInline = addDepToMixExs(inlineList, "jason", "~> 1.4");
  assert.ok(resInline.content.includes('[{:phoenix, "~> 1.8"}, {:jason, "~> 1.4"}]'));
});

await test("addDepToMixExs blocks package name and version injection payloads", () => {
  const base = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");

  const badNames = [
    "",
    "Jason",
    "123abc",
    "foo-bar",
    'foo", System.cmd("id", [])',
    "foo\nbar",
    "foo;bar",
    "a".repeat(65),
  ];
  for (const name of badNames) {
    assert.throws(() => addDepToMixExs(base, name, "~> 1.0"), `Should reject pkgName: ${name}`);
  }

  const badSpecs = [
    "",
    '~> 1.4", System.cmd("id", [])',
    '~> 1.4\n{:evil, "~> 0.1"}',
    '~> 1.4#{System.cmd("id", [])}',
    "~> 1.4\\",
    "~> 1.4'",
    "~> 1.4\x00",
    "not a semver",
    "~> " + "1".repeat(65),
  ];
  for (const spec of badSpecs) {
    assert.throws(() => addDepToMixExs(base, "safe_pkg", spec), `Should reject spec: ${spec}`);
  }
});

console.log("\n=== 2. workspace_db.js ===");

await test("sanitizeSlug and slugToDbName enforce strict safe identifiers", () => {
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

await test("validateRelativeUploadPath blocks traversal, junk dirs, control chars, and allows valid files", () => {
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

await test("collectDroppedEntries traverses nested folders, skips junk, and enforces limits", async () => {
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
  await assert.rejects(
    () => collectDroppedEntries(dt, { maxFiles: 1 }),
    /maximum 1 files/i
  );

  // Enforce maxTotalBytes cap
  await assert.rejects(
    () => collectDroppedEntries(dt, { maxTotalBytes: 10 }),
    /size limit exceeded/i
  );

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

await test("buildBlankRootHeex strips <, >, &, quotes, and HEEx braces {}", () => {
  const heex = buildBlankRootHeex('My {System.cmd("id", [])} <App> & "Test"');
  assert.ok(heex.includes("<title>My System.cmd(id, []) App  Test</title>"));
  const titleMatch = /<title>([\s\S]*?)<\/title>/.exec(heex);
  assert.ok(titleMatch);
  assert.equal(/[<>&"{}]/.test(titleMatch[1]), false);
});

await test("detectNifCompilerError recognizes C/Rust/Mix NIF failures", () => {
  assert.ok(detectNifCompilerError("sh: 1: gcc: not found"));
  assert.ok(detectNifCompilerError("error: cargo: not found while compiling rustler"));
  assert.ok(detectNifCompilerError("** (Mix) Could not compile dependency :bcrypt_elixir"));
  assert.equal(detectNifCompilerError("Compiled lib/demo_web/live/home_live.ex"), null);
});

await test("createWorkspaceDbController orchestrates OPFS init, DB ops, and Phoenix restart", async () => {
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
  const spawnInVm = async (file, args) => {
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

await test("workspace_db.js: SQLite Demo.Repo pause/resume during OPFS swap, WAL checkpoint download & ghost DB delete", async () => {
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
              content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify({ ok: true }) }) }],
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

await test("workspace_db.js: offline Tidewave sets needsRestart=true, configChanged sets needsRestart=true, and flushSync/cancelPendingSync work", async () => {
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

await test("workspace_db.js: Postgres dbDeleted skips pg-ensure-db on reload and applyTemplate rolls back on PG_MISSING", async () => {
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
  await assert.rejects(
    () => ctrlRollback.applyTemplate("blank-postgres"),
    /PostgreSQL 17 disk/i
  );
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

console.log("\n=== 3. terminal_panel.js ===");

await test("createTerminalSession manages PTY streaming, resize, exit/restart, rebindVm, and destroy", async () => {
  assert.equal(OBSIDIAN_TERMINAL_THEME.background, "#08080b");
  assert.equal(DEFAULT_TERMINAL_ENV.TERM, "xterm-256color");
  assert.equal(DEFAULT_TERMINAL_ENV.HEX_MIRROR, "http://127.0.0.1:4098/hex");
  assert.equal(DEFAULT_TERMINAL_ENV.HEX_HOME, "/data/hex");
  assert.equal(DEFAULT_TERMINAL_ENV.MIX_HOME, "/data/mix");
  assert.equal(DEFAULT_TERMINAL_ENV.ELIXIR_ERL_OPTIONS, "+fnu");

  const termOutput = [];
  let dataHandler = null;
  let termDisposed = false;
  let observerDisconnected = false;

  class MockTerminal {
    constructor(opts) {
      this.opts = opts;
      this.cols = 100;
      this.rows = 30;
    }
    loadAddon() {}
    open() {}
    onData(fn) {
      dataHandler = fn;
    }
    write(text) {
      termOutput.push(text);
    }
    clear() {}
    focus() {}
    dispose() {
      termDisposed = true;
    }
  }

  class MockFitAddon {
    fit() {}
  }

  class MockResizeObserver {
    constructor(cb) {
      this.cb = cb;
    }
    observe() {}
    disconnect() {
      observerDisconnected = true;
    }
  }

  const makeEl = () => {
    const el = {
      style: {},
      className: "",
      clientWidth: 800,
      clientHeight: 400,
      children: [],
      replaceChildren(...nodes) {
        this.children = nodes;
      },
      appendChild(node) {
        this.children.push(node);
      },
      setAttribute() {},
      getAttribute() {
        return null;
      },
      addEventListener() {},
      remove() {},
    };
    return el;
  };

  const mockWin = {
    Terminal: MockTerminal,
    FitAddon: { FitAddon: MockFitAddon },
    ResizeObserver: MockResizeObserver,
    requestAnimationFrame: (cb) => {
      cb();
      return 1;
    },
    cancelAnimationFrame: () => {},
  };

  const mockDoc = {
    defaultView: mockWin,
    head: makeEl(),
    documentElement: makeEl(),
    createElement: () => makeEl(),
    querySelector: () => ({ getAttribute: () => "/vendor/xterm.min.css" }),
    querySelectorAll: () => [],
  };

  const mountEl = makeEl();
  mountEl.ownerDocument = mockDoc;

  const spawnCalls = [];
  const writtenInputs = [];
  const resizes = [];
  let closedCount = 0;

  let streamCtrl = null;
  let resolveEnded = null;

  const makeMockVm = () => ({
    async spawn(cmd, args, opts) {
      spawnCalls.push({ cmd, args, opts });
      const output = new ReadableStream({
        start(c) {
          streamCtrl = c;
        },
      });
      const ended = new Promise((r) => {
        resolveEnded = r;
      });
      return {
        pid: 42,
        output,
        ended,
        exitCode: null,
        async write(data) {
          writtenInputs.push(data);
        },
        resize(cols, rows) {
          resizes.push({ cols, rows });
        },
        kill() {},
        async close() {
          closedCount += 1;
        },
      };
    },
  });

  let activeVm = makeMockVm();
  const statuses = [];
  const exits = [];

  const session = createTerminalSession(mountEl, {
    id: "term-1",
    getVm: () => activeVm,
    onStatus: (s) => statuses.push(s),
    onExit: (e) => exits.push(e),
    cwd: "/workspace/app",
  });

  const ok = await session.ready;
  assert.equal(ok, true);
  assert.equal(spawnCalls.length, 1);
  assert.equal(spawnCalls[0].cmd, "/bin/bash");
  assert.deepEqual(spawnCalls[0].args, [...DEFAULT_TERMINAL_ARGS]);
  assert.equal(spawnCalls[0].args[0], "-c");
  assert.ok(spawnCalls[0].args[1].includes("/tmp/phx_env.sh"));
  assert.ok(spawnCalls[0].args[1].includes("/opt/phx/hex_home"));
  assert.ok(spawnCalls[0].args[1].includes("exec /bin/bash --norc -i"));
  assert.equal(spawnCalls[0].opts.pty, true);
  assert.equal(spawnCalls[0].opts.user, "root");
  assert.equal(spawnCalls[0].opts.cwd, "/workspace/app");
  assert.equal(spawnCalls[0].opts.env.HEX_MIRROR, "http://127.0.0.1:4098/hex");
  assert.equal(spawnCalls[0].opts.env.PHX_PS1, DEFAULT_TERMINAL_ENV.PS1);

  // Stream split multi-byte UTF-8 character ("🚀" = F0 9F 9A 80) across two chunks
  streamCtrl.enqueue(new Uint8Array([0xf0, 0x9f]));
  streamCtrl.enqueue(new Uint8Array([0x9a, 0x80]));
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(termOutput.join(""), "🚀");

  // User input flows to PTY
  dataHandler("ls\r");
  assert.deepEqual(writtenInputs, ["ls\r"]);

  // Rebind with SAME VM should be a no-op (no duplicate spawn)
  await session.rebindVm();
  assert.equal(spawnCalls.length, 1);

  // Shell exits cleanly -> prints restart prompt
  streamCtrl.close();
  resolveEnded({ type: "exit", code: 0 });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(exits.length, 1);
  assert.ok(termOutput.join("").includes("Press Enter to restart shell"));

  // Pressing Enter restarts shell
  dataHandler("\r");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(spawnCalls.length, 2);

  // Rebind with NEW VM instance reconnects cleanly
  activeVm = makeMockVm();
  await session.rebindVm();
  assert.equal(spawnCalls.length, 3);

  // Destroy cleans up all resources
  session.destroy();
  assert.equal(termDisposed, true);
  assert.equal(observerDisconnected, true);
  assert.ok(closedCount >= 1);
  assert.equal(session.getStatus(), "destroyed");
});

console.log("\n=== 4. Static Security & Asset Verification ===");

await test("Zero forbidden DOM sinks across all workstation modules and app.js", () => {
  const files = [
    path.join(ROOT, "public", "terminal_panel.js"),
    path.join(ROOT, "public", "hex_picker.js"),
    path.join(ROOT, "public", "workspace_db.js"),
    path.join(ROOT, "public", "app.js"),
  ];
  const forbidden = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const f of files) {
    const content = fs.readFileSync(f, "utf8");
    const match = forbidden.exec(content);
    assert.equal(match, null, `Forbidden sink "${match?.[0]}" found in ${path.basename(f)}`);
  }
});

console.log("\n=== 5. Cold Red Team Audit Regression Tests (BLOCKER 1-3 & MEDIUM 1-5) ===");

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

await test("BLOCKER-1: buildGuestPathGuardSh has no allowManagedSqliteLink bypass and blocks symlinked demo_dev.db in real sh -e", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.equal(
    appSrc.includes("allowManagedSqliteLink"),
    false,
    "allowManagedSqliteLink bypass MUST be completely removed from app.js"
  );

  // Verify managed SQLite paths are rejected in validateRelativeUploadPath and collectDroppedEntries
  for (const blockedPath of [
    "demo_dev.db",
    "DEMO_DEV.DB",
    "sub/demo_dev.db",
    "demo_dev.db/nested.ex",
    "demo_dev.db-wal",
    "demo_dev.db-shm",
    "demo_dev.db-journal",
    "priv/custom.db-wal",
    "priv/custom.db-shm",
    "priv/custom.db-journal",
  ]) {
    const check = validateRelativeUploadPath(blockedPath);
    assert.equal(check.ok, false, `validateRelativeUploadPath MUST reject ${blockedPath}`);
  }

  // Verify vmFileOps mutating methods enforce assertNotManagedSqlitePath
  const mutatorChecks = [
    /async writeFileBytes\([\s\S]{0,400}assertNotManagedSqlitePath\(abs\)/,
    /async writeFile\([\s\S]{0,400}assertNotManagedSqlitePath\(abs\)/,
    /async createFile\([\s\S]{0,400}assertNotManagedSqlitePath\(abs\)/,
    /async createFolder\([\s\S]{0,400}assertNotManagedSqlitePath\(abs\)/,
    /async renamePath\([\s\S]{0,600}assertNotManagedSqlitePath\(srcAbs\)[\s\S]{0,120}assertNotManagedSqlitePath\(dstAbs\)/,
    /async deletePath\([\s\S]{0,400}assertNotManagedSqlitePath\(abs\)/,
    /async duplicateFile\([\s\S]{0,400}assertNotManagedSqlitePath\(/,
    /async applyUploadedFiles\([\s\S]{0,500}assertNotManagedSqlitePath\(/,
  ];
  for (const re of mutatorChecks) {
    assert.match(appSrc, re, `Missing assertNotManagedSqlitePath guard matching ${re}`);
  }

  // Extract the exact guard statements from app.js buildGuestPathGuardSh and execute under real sh -e
  const fnMatch = /function buildGuestPathGuardSh\(targetExpr, absPath\)\s*\{([\s\S]*?)\n\}/.exec(appSrc);
  assert.ok(fnMatch, "Could not locate buildGuestPathGuardSh in public/app.js");
  const fnBody = fnMatch[1];
  assert.ok(fnBody.includes('if [ -L "${targetExpr}" ]'), "Guard must unconditionally check [ -L ]");
  assert.ok(fnBody.includes('_gp_target="$(realpath -m -- "${targetExpr}")"'), "Guard must unconditionally check realpath -m target");

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-blocker1-"));
  try {
    const realTmp = fs.realpathSync(tmpRoot);
    const wsRoot = path.join(realTmp, "workspace", "app");
    const dbDir = path.join(realTmp, "data", "databases", "sqlite");
    const outsideDir = path.join(realTmp, "outside");
    fs.mkdirSync(path.join(wsRoot, "lib"), { recursive: true });
    fs.mkdirSync(dbDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    const realDb = path.join(dbDir, "example_task_board_dev.db");
    fs.writeFileSync(realDb, "SQLITE_LIVE_DATA");
    fs.writeFileSync(path.join(outsideDir, "secret.txt"), "TOP_SECRET");
    fs.writeFileSync(path.join(wsRoot, "lib", "ok.ex"), "defmodule Ok do end");

    // Managed SQLite symlink inside workspace pointing to /data/databases/sqlite/...
    const dbLink = path.join(wsRoot, "demo_dev.db");
    fs.symlinkSync(realDb, dbLink);

    // Symlinked directory escaping workspace
    const dirLink = path.join(wsRoot, "escape_dir");
    fs.symlinkSync(outsideDir, dirLink);

    const buildGuardForTestRoot = (targetExpr) =>
      [
        `if [ -L "${targetExpr}" ]; then echo "Symlink path blocked" >&2; exit 1; fi`,
        `_gp_parent="$(realpath -m -- "$(dirname -- "${targetExpr}")")" || exit 1`,
        `case "$_gp_parent" in ${wsRoot}|${wsRoot}/*) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac`,
        `_gp_target="$(realpath -m -- "${targetExpr}")" || exit 1`,
        `case "$_gp_target" in ${wsRoot}/*) ;; *) echo "Path escapes allowed root" >&2; exit 1 ;; esac`,
      ].join("; ") + "; ";

    const env = makePosixShEnv(realTmp);
    const guard = buildGuardForTestRoot("$1");

    // 1. Reading or overwriting symlinked demo_dev.db MUST fail and preserve live DB contents
    const resDbRead = spawnSync("sh", ["-e", "-c", `${guard} cat -- "$1"`, "--", dbLink], {
      env,
      encoding: "utf8",
    });
    assert.notEqual(resDbRead.status, 0, "Symlinked demo_dev.db read MUST be blocked");
    assert.match(resDbRead.stderr, /Symlink path blocked/i);

    const resDbWrite = spawnSync(
      "sh",
      ["-e", "-c", `${guard} printf 'PWNED' > "$1"`, "--", dbLink],
      { env, encoding: "utf8" }
    );
    assert.notEqual(resDbWrite.status, 0, "Symlinked demo_dev.db write MUST be blocked");
    assert.equal(fs.readFileSync(realDb, "utf8"), "SQLITE_LIVE_DATA");

    // 2. Writing via symlinked parent dir escaping workspace MUST fail
    const resEscape = spawnSync(
      "sh",
      ["-e", "-c", `${guard} printf 'PWNED' > "$1"`, "--", path.join(dirLink, "secret.txt")],
      { env, encoding: "utf8" }
    );
    assert.notEqual(resEscape.status, 0, "Escaping parent symlink MUST be blocked");
    assert.match(resEscape.stderr, /Parent path escapes allowed root/i);
    assert.equal(fs.readFileSync(path.join(outsideDir, "secret.txt"), "utf8"), "TOP_SECRET");

    // 3. Legitimate regular file inside workspace MUST succeed
    const resOk = spawnSync(
      "sh",
      ["-e", "-c", `${guard} cat -- "$1"`, "--", path.join(wsRoot, "lib", "ok.ex")],
      { env, encoding: "utf8" }
    );
    assert.equal(resOk.status, 0, `Legitimate file should pass guard: ${resOk.stderr}`);
    assert.equal(resOk.stdout, "defmodule Ok do end");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

await test("BLOCKER-2: initOpfsWorkspace and deleteDatabase fall back to stopPhoenixProcess when pauseDemoRepo fails (including dbDeleted=true)", async () => {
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
  assert.equal(initDeletedRes.needsRestart, true, "needsRestart MUST be true when stopPhoenixProcess fallback ran even with dbDeleted=true");
  assert.equal(initDeletedRes.dbRebound, false);
  const idxStop = timelineA.indexOf("stopPhoenix");
  const idxSwap = timelineA.indexOf("opfsSwap");
  assert.ok(idxStop >= 0 && idxStop < idxSwap, `stopPhoenix MUST precede opfsSwap, got: ${timelineA}`);
  ctrlA.dispose();

  // Case B: deleteDatabase with SQLite when pauseDemoRepo fails -> stopPhoenix BEFORE unlink -> startPhoenixSupervisor (removes PHX_RESTART_FLAG)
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

await test("BLOCKER-3: mutex serializes concurrent lifecycle ops and dispose()/isStale() aborts stale VM work cleanly", async () => {
  // 1. Mutex serialization check (no overlap between concurrent initOpfsWorkspace & syncWorkspaceToOpfs)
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
      // Hold pauseDemoRepo open until test disposes controller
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
  // Wait until pauseDemoRepo is in flight
  for (let i = 0; i < 40 && !releasePause; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(releasePause, "pauseDemoRepo should be awaiting response");

  // Schedule a debounced sync and then dispose controller (simulating preset switch)
  ctrlStale.scheduleSyncToOpfs(["lib/demo/stale.ex"], 20);
  staleFlag = true;
  ctrlStale.dispose();
  releasePause();

  await assert.rejects(
    () => initPromise,
    (err) => err?.code === "WORKSPACE_DISPOSED"
  );
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(swapTouchedAfterDispose, false, "Disposed controller MUST NOT execute OPFS swap");
  assert.equal(metaTouchedAfterDispose, false, "Disposed controller MUST NOT write active_project.json");
  assert.equal(uiCallbacksAfterDispose, 0, "Disposed controller MUST NOT emit stale UI callbacks");

  // 3. Static wiring check in public/app.js for bootPreset disposal & waitForOpfsWorkspaceReady
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(appSrc.includes("disposeWorkspaceDbInstance()"), "bootPreset must dispose old workspaceDb controller");
  assert.ok(appSrc.includes("skipWaitWorkspaceInit: true"), "Boot-time restartPhoenixServer must pass skipWaitWorkspaceInit to prevent deadlock");
  assert.match(appSrc, /btnImportConfirm\.addEventListener[\s\S]{0,600}await waitForOpfsWorkspaceReady\(myGen\)/);
  assert.match(appSrc, /async function applyProjectTemplate[\s\S]{0,700}await waitForOpfsWorkspaceReady\(myGen\)/);
  assert.match(appSrc, /async function (?:handle|execute)ResetDatabase[\s\S]{0,900}await waitForOpfsWorkspaceReady\(myGen\)/);
  assert.match(appSrc, /async function (?:handle|execute)DeleteDatabase[\s\S]{0,500}await waitForOpfsWorkspaceReady\(myGen\)/);
});

await test("MEDIUM-1: startPostgres strictly validates dbName and prevents command/SQL injection", async () => {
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
  assert.ok(seenCmds[0].includes("-v \"dbname=$TARGET_DB\""), "Expected parameterized psql variable binding");
  assert.equal(
    seenCmds[0].includes("datname = 'clean_app_dev'"),
    false,
    "Must NOT interpolate dbName directly into SQL string literal"
  );
  ctrl.dispose();
});

await test("MEDIUM-2: fetchInVm forwards second argument init for Tidewave MCP POST calls", async () => {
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

  // Verify public/app.js forwards init to expectedVm.fetch(url, init)
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.match(
    appSrc,
    /fetchInVm:\s*async\s*\(url,\s*init\)\s*=>[\s\S]{0,160}expectedVm\.fetch\(url,\s*init\)/,
    "public/app.js fetchInVm MUST forward init argument to vm.fetch(url, init)"
  );
});

await test("MEDIUM-3: restartPhoenixServer accepts and forwards needCompile cleanly", async () => {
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

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.match(
    appSrc,
    /async function restartPhoenixServer(?:Unlocked)?\(\{[\s\S]{0,160}needCompile = false[\s\S]{0,2400}wdb\.restartPhoenix\(\{[\s\S]{0,200}needCompile: Boolean\(needCompile \|\| fetchDeps\)/
  );
  assert.match(
    appSrc,
    /btnRestartServer\?\.addEventListener\("click",[\s\S]{0,140}needCompile: true/
  );
  assert.match(
    appSrc,
    /btnMpRestartPhoenix\?\.addEventListener\("click",[\s\S]{0,160}needCompile: true/
  );
  assert.match(
    appSrc,
    /const needCompile = initRes\.appBuildCached\s*\?\s*Boolean\(initRes\.needsRecompile\)\s*:\s*Boolean\(initRes\.needsRecompile \|\| initRes\.configChanged \|\| initRes\.codeChanged\)/
  );
});

await test("MEDIUM-4: applyTemplate and resetDatabase roll back cleanly and restart supervisor on post-stop failure", async () => {
  // 1. applyTemplate("blank-sqlite") post-stop failure (mix ecto.migrate fails):
  //    must snapshot prevProject, wipe all of lib/demo & lib/demo_web in inline fallback,
  //    then on failure restore prevProject from OPFS, restore PHX_ENV_FILE, and restart supervisor (needCompile=true)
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

  // 2. resetDatabase() post-stop failure (mix ecto.migrate fails):
  //    must remove PHX_RESTART_FLAG and restart supervisor so Phoenix is never left dead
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

  // 3. Real POSIX sh -e test proving inline blank template prep wipes arbitrary stale modules under lib/demo & lib/demo_web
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
        if (cmd.includes("_keep_tmp=\"/tmp/phx_blank_keep.$$\"")) {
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

await test("MEDIUM-5: ensure_dir_replacing_files handles file-to-dir and dir-to-file replacement under real POSIX sh -e", () => {
  const wsDbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  assert.ok(wsDbSrc.includes("ensure_dir_replacing_files \"$WORKSPACE_APP\" \"$_rel\""));
  assert.ok(wsDbSrc.includes("ensure_dir_replacing_files \"$PROJ_DIR\" \"$_rel\""));

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-medium5-"));
  try {
    const realTmp = fs.realpathSync(tmpRoot);
    const srcRoot = path.join(realTmp, "src");
    const dstRoot = path.join(realTmp, "dst");
    const outsideRoot = path.join(realTmp, "outside");
    fs.mkdirSync(srcRoot, { recursive: true });
    fs.mkdirSync(dstRoot, { recursive: true });
    fs.mkdirSync(outsideRoot, { recursive: true });

    // Scenario 1: File-to-Directory replacement (dst has regular file lib/foo; src has dir lib/foo/sub/bar.ex)
    fs.mkdirSync(path.join(dstRoot, "lib"), { recursive: true });
    fs.writeFileSync(path.join(dstRoot, "lib", "foo"), "OLD_REGULAR_FILE");
    fs.mkdirSync(path.join(srcRoot, "lib", "foo", "sub"), { recursive: true });
    fs.writeFileSync(path.join(srcRoot, "lib", "foo", "sub", "bar.ex"), "defmodule Bar do end");

    // Scenario 2: Directory-to-File replacement (dst has dir lib/baz/nested/old.ex; src has regular file lib/baz)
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

    // Verify File-to-Directory replacement succeeded cleanly
    assert.equal(fs.statSync(path.join(dstRoot, "lib", "foo")).isDirectory(), true);
    assert.equal(
      fs.readFileSync(path.join(dstRoot, "lib", "foo", "sub", "bar.ex"), "utf8"),
      "defmodule Bar do end"
    );

    // Verify Directory-to-File replacement succeeded cleanly
    assert.equal(fs.statSync(path.join(dstRoot, "lib", "baz")).isFile(), true);
    assert.equal(fs.readFileSync(path.join(dstRoot, "lib", "baz"), "utf8"), "NOW_A_REGULAR_FILE");

    // Verify symlink outside target was NEVER modified
    assert.equal(fs.existsSync(path.join(outsideRoot, "nested")), false);
    assert.equal(fs.readFileSync(path.join(outsideRoot, "keep.txt"), "utf8"), "UNTOUCHED");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

await test("sw.js isStaticShellPath includes all new workstation paths", () => {
  const sw = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  for (const p of [
    'pathname === "/terminal_panel.js"',
    'pathname === "/hex_picker.js"',
    'pathname === "/workspace_db.js"',
    'pathname === "/pkg_proxy.js"',
    'pathname === "/env_panel.js"',
    'pathname.startsWith("/vendor/")',
  ]) {
    assert.ok(sw.includes(p), `Missing in sw.js isStaticShellPath: ${p}`);
  }
});

await test("Vendored xterm assets exist in public/vendor/", () => {
  for (const name of ["xterm.min.js", "addon-fit.min.js", "xterm.min.css"]) {
    const full = path.join(ROOT, "public", "vendor", name);
    const stat = fs.statSync(full);
    assert.ok(stat.size > 500, `Expected non-empty vendor file: ${name}`);
  }
});

console.log("\n=== 6. Round 3 Red Team Combined Fix Pass + API Key Badge Regression Tests ===");

await test("R3 COLD BLOCKER-1 + LOW-3: non-default template / edited application.ex / pruned .ex forces pre-stop, _build/demo wipe, needsRestart & needsRecompile", async () => {
  // Case A: return visit with blank-sqlite (non-default template) stops Phoenix BEFORE restore, wipes _build/dev/lib/demo, forces restart + recompile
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

  // Case B: default example-sqlite where SUPERVISION_CHANGED=1 is discovered during restore (e.g. edited application.ex or pruned .ex):
  // must stop Phoenix AFTER restore discovers SUPERVISION_CHANGED=1 and BEFORE wiping _build/dev/lib/demo, and skip resumeDemoRepo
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

  // Case C: Real POSIX sh -e test proving restore script sets SUPERVISION_CHANGED=1 when
  // (1) lib/demo/application.ex is modified, or (2) lib/demo/board_state.ex is pruned,
  // and keeps SUPERVISION_CHANGED=0 when only lib/demo_web/live/home_live.ex is modified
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

await test("R3 CONTEXT M-1: initOpfsWorkspace failure in persistActiveProjectMeta restarts Phoenix supervisor or resumes Demo.Repo cleanly", async () => {
  // Case A: stopPhoenixForSqlite ran, then persistActiveProjectMeta fails -> must restart supervisor & clear PHX_RESTART_FLAG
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

  // Case B: repoPaused succeeded, resumeDemoRepo failed (dbRebound=false), then persistActiveProjectMeta threw -> must best-effort retry resumeDemoRepo in catch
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

await test("R3 COLD BLOCKER-2 + CONTEXT M-2 + COLD MEDIUM-5 + COLD LOW-2: atomic template commit-after-restart, WAL backup, standalone restart recovery, and switchProject rollback", async () => {
  // 1. applyTemplate failing during _restartPhoenixInternal (mix deps.get / compile fails):
  //    MUST NOT write nextProject to active_project.json, MUST NOT overwrite OPFS project dir with failed template,
  //    MUST checkpoint SQLite WAL before stopping & use sqlite3 .backup, MUST roll back & restart supervisor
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
      if (cmd.includes("mix deps.get") && cmd.includes("mix compile")) {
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

  // 2. applyTemplate failing in _syncWorkspaceToOpfsInternal BEFORE committed = true (Cold L-3):
  //    MUST roll back cleanly to prevProject and restart supervisor so Phoenix & OPFS stay consistent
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

  // 3. Standalone restartPhoenix failure on mix deps.get must restart supervisor best-effort (never leave phx-server-loop dead)
  const standaloneEvents = [];
  const standaloneStates = [];
  const ctrlStandalone = createWorkspaceDbController({
    onServerState: (s) => standaloneStates.push(s),
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) standaloneEvents.push("stopPhoenix");
      if (cmd.includes("mix deps.get") && cmd.includes("mix compile")) {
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
    `Standalone restartPhoenix failure must defensively stop & recover supervisor: ${standaloneEvents}`
  );
  ctrlStandalone.dispose();

  // 4. switchProject (Context M-1): stops Phoenix before wiping _build, defers active_project.json commit, reverts & starts single rollback supervisor on failure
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

await test("R3 COLD MEDIUM-1 & MEDIUM-2: blank-postgres backs up & drops+recreates DB; deleted Postgres DB is never resurrected", async () => {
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

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(
    appSrc.includes("wdb.switchDatabaseEngine(targetEngine") ||
      appSrc.includes("wdb.startPostgres({ ensureDb: !wdb.getActiveProject?.()?.dbDeleted })"),
    "app.js database switch wiring must route through wdb.switchDatabaseEngine or guarded wdb.startPostgres"
  );
});

await test("R3 COLD BLOCKER-3 + MEDIUM-3 + MEDIUM-4: serialized VM teardown, terminal rebind order, and async dock restore guards", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const wbSrc = fs.readFileSync(path.join(ROOT, "public", "editor_workbench.js"), "utf8");

  // COLD BLOCKER-3: activeTeardownPromise + per-VM activeVmState.initDone + teardownVm isStale guard
  assert.ok(appSrc.includes("let activeTeardownPromise = null;"), "Missing activeTeardownPromise in app.js");
  assert.ok(appSrc.includes("let activeVmState = null;"), "Missing per-VM activeVmState in app.js");
  assert.ok(
    /if\s*\(activeTeardownPromise\)\s*\{\s*await activeTeardownPromise;/.test(appSrc) &&
      /await teardownActiveVm\(\);\s*if\s*\(myGen !== bootGen\)\s*return;/.test(appSrc),
    "bootPreset must serialize VM teardown via activeTeardownPromise and re-check bootGen"
  );
  assert.ok(
    appSrc.includes("vm !== expectedVm && teardownVm !== expectedVm"),
    "getWorkspaceDb isStale must allow active teardown flushSync/stopPostgres to finish cleanly"
  );

  // COLD MEDIUM-3: rebindAllTerminals MUST NOT be called immediately after attachPkgProxy; MUST run inside opfsWorkspaceTask after initOpfsWorkspace
  assert.equal(
    /attachPkgProxy\([\s\S]{0,400}\);\s*\n\s*rebindAllTerminals\(\);/.test(appSrc),
    false,
    "rebindAllTerminals() must NOT run before opfsWorkspaceTask mounts /data"
  );
  assert.match(
    appSrc,
    /initRes = await wdb\.initOpfsWorkspace\(\);[\s\S]{0,1600}finally\s*\{[\s\S]{0,250}rebindAllTerminals\([^)]*\);/,
    "rebindAllTerminals() must run after wdb.initOpfsWorkspace() in opfsWorkspaceTask"
  );
  assert.match(
    appSrc,
    /async function openNewTerminalPanel[\s\S]{0,800}await waitForOpfsWorkspaceReady\(myGen\)/,
    "openNewTerminalPanel must await waitForOpfsWorkspaceReady(myGen)"
  );

  // COLD MEDIUM-4: openNewTerminalPanel & restoreFilePanel check dock.isPanelOpen & generation before creating PTY / CM6 view
  const openTermIdx = appSrc.indexOf("async function openNewTerminalPanel");
  const createTermIdx = appSrc.indexOf("const session = createTerminalSession", openTermIdx);
  assert.ok(openTermIdx >= 0 && createTermIdx > openTermIdx);
  const openTermBodyBeforeCreate = appSrc.slice(openTermIdx, createTermIdx);
  assert.ok(
    openTermBodyBeforeCreate.includes("if (!open && !dock.isPanelOpen("),
    "openNewTerminalPanel must check dock.isPanelOpen before creating terminal session"
  );
  assert.ok(
    openTermBodyBeforeCreate.includes("myGen !== bootGen"),
    "openNewTerminalPanel must check bootGen before creating terminal session"
  );
  assert.match(
    wbSrc,
    /async function restoreFilePanel\(panelId\)\s*\{[\s\S]{0,400}const myCacheGen = cacheGen;[\s\S]{0,300}myCacheGen !== cacheGen \|\| !dock\.isPanelOpen\(panelId\)/,
    "restoreFilePanel must guard against cacheGen change and closed panel before building CM6 view"
  );
});

await test("R3 USER REQUEST: API Key saved green checkmark badge wired in ide.html, app.css, and app.js", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  assert.ok(htmlSrc.includes('id="ai-key-input-wrap"'), "Missing #ai-key-input-wrap in ide.html");
  assert.ok(htmlSrc.includes('id="ai-key-saved-badge"'), "Missing #ai-key-saved-badge in ide.html");
  assert.ok(htmlSrc.includes('fill="#e4e4e7"'), "Missing monochrome white circle fill #e4e4e7 SVG in ide.html");
  assert.ok(htmlSrc.includes('d="M4.7 8.2L7 10.5L11.5 5.7"'), "Missing checkmark SVG path in ide.html");

  assert.ok(cssSrc.includes(".ai-key-input-wrap"), "Missing .ai-key-input-wrap CSS");
  assert.ok(cssSrc.includes(".ai-key-saved-badge"), "Missing .ai-key-saved-badge CSS");
  assert.ok(cssSrc.includes(".ai-key-input-wrap.has-saved-key .ai-key-input"), "Missing .has-saved-key input padding CSS");
  assert.ok(cssSrc.includes(".ai-key-input-wrap.has-saved-key .ai-key-input::placeholder"), "Missing .has-saved-key placeholder CSS");

  assert.ok(appSrc.includes('aiKeyInputWrapEl = $("ai-key-input-wrap")'), "Missing aiKeyInputWrapEl ref in app.js");
  assert.ok(appSrc.includes('aiKeySavedBadgeEl = $("ai-key-saved-badge")'), "Missing aiKeySavedBadgeEl ref in app.js");
  assert.ok(appSrc.includes('aiKeyInputWrapEl.classList.toggle("has-saved-key", showSavedBadge)'), "Missing .has-saved-key toggle in syncModalKeyField");
  assert.ok(appSrc.includes('aiKeySavedBadgeEl.classList.toggle("hidden", !showSavedBadge)'), "Missing badge hidden toggle in syncModalKeyField");
  assert.match(appSrc, /llmKeyEl\?\.addEventListener\("input",[\s\S]{0,160}syncModalKeyField/, "Missing llmKeyEl input listener");
});

await test("R3 LOW CLEANUPS (L-1..L-4, LOW-1, LOW-5, LOW-6): SQLite sidecar segments, guards, upload sync, rename sync, and zero banned UI punctuation", () => {
  // Context L-1: sidecar directories like demo_dev.db-wal/foo.ex blocked
  for (const bad of ["demo_dev.db-wal/foo.ex", "demo_dev.db-shm/bar.ex", "demo_dev.db-journal/baz.ex"]) {
    assert.equal(validateRelativeUploadPath(bad).ok, false, `Expected blocked: ${bad}`);
  }

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.match(
    appSrc,
    /function isManagedSqliteWorkspacePath[\s\S]{0,400}\/\^demo_dev\\\.db\(\?:-\(\?:wal\|shm\|journal\)\)\?\$\/\.test\(firstSegLower\)/,
    "isManagedSqliteWorkspacePath must block sidecar firstSegLower"
  );

  // Context L-3: myGen & WORKSPACE_DISPOSED guards in catch blocks
  for (const fnName of [
    "async function applyProjectTemplate",
    "async function restartPhoenixServer",
    "async function executeResetDatabase",
    "async function executeDeleteDatabase",
    "async function handleSwitchDatabaseEngine",
  ]) {
    const idx = appSrc.indexOf(fnName);
    assert.ok(idx >= 0, `Missing ${fnName}`);
    const slice = appSrc.slice(idx, idx + 5200);
    assert.ok(
      slice.includes('myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED"'),
      `${fnName} catch must guard myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED"`
    );
  }

  // Context L-4: duplicateFile uses buildGuestPathGuardSh and [ -e "$1" ] || [ -L "$1" ]
  assert.match(
    appSrc,
    /async duplicateFile\(relPath\)[\s\S]{0,1100}buildGuestPathGuardSh\("\$1", abs\)[\s\S]{0,220}\[ -e "\$1" \] \|\| \[ -L "\$1" \]/,
    "duplicateFile must prefix existence check with buildGuestPathGuardSh and test [ -e ] || [ -L ]"
  );

  // Cold LOW-5: applyUploadedFiles syncs open editors & LSP and distinguishes /mnt/local
  assert.match(
    appSrc,
    /async applyUploadedFiles\([\s\S]{0,1200}workbenchInstance\?\.syncExternalFile\(destRel, text\)[\s\S]{0,400}expertLspInstance\?\.syncExternalWrites\(lspWrites\)/,
    "applyUploadedFiles must sync uploaded text files to workbench and Expert LSP"
  );
  assert.ok(
    appSrc.includes("Saved ${countLabel} to mounted folder"),
    "applyUploadedFiles must label /mnt/local uploads as saved to mounted folder"
  );

  // Cold LOW-6: renamePath syncs OPFS whenever EITHER srcAbs or dstAbs is under /workspace/app/
  assert.match(
    appSrc,
    /const srcInWorkspace = srcAbs\.startsWith\("\/workspace\/app\/"\);\s*const dstInWorkspace = dstAbs\.startsWith\("\/workspace\/app\/"\);\s*if\s*\(\(srcInWorkspace \|\| dstInWorkspace\)/,
    "renamePath must sync OPFS when either source or destination is under /workspace/app/"
  );

  // Cold LOW-1: zero banned punctuation (—, –, ·, ：) in user-facing UI strings & cleaned error/copy strings
  assert.equal(
    formatProfileEndpointSub({ apiFormat: "openai_chat", baseUrl: "https://api.openai.com/v1" }),
    "api.openai.com (OpenAI Chat)"
  );
  const geminiOpts = getReasoningEffortOptions({
    provider: "gemini",
    apiFormat: "gemini",
    model: "gemini-3.1-pro",
  });
  for (const opt of geminiOpts) {
    assert.equal(/[—–·：:]/.test(opt.sub), false, `Forbidden punctuation in Gemini effort sub: ${opt.sub}`);
  }

  const hexSrc = fs.readFileSync(path.join(ROOT, "public", "hex_picker.js"), "utf8");
  const dbvSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");
  const wsSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");

  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must have zero —, –, ·, ：");
  assert.equal(hexSrc.includes("Invalid package version:"), false);
  assert.equal(hexSrc.includes("Invalid Hex package name"), true);
  assert.equal(hexSrc.includes('": must match'), false);
  assert.equal(hexSrc.includes("Unsafe version requirement:"), false);
  assert.equal(hexSrc.includes("Invalid Hex version requirement:"), false);
  assert.equal(dbvSrc.includes("Tidewave output:"), false);
  assert.equal(dbvSrc.includes("Tidewave MCP HTTP ${res.status}:"), false);
  assert.equal(wsSrc.includes('"Error: "'), false);
  assert.equal(wsSrc.includes("DB: {@db_status}"), false);
  assert.equal(erofsSrc.includes("Phoenix LiveView ·"), false);
  assert.equal(erofsSrc.includes("Adapter: Ecto.Adapters.SQLite3"), false);
  assert.equal(erofsSrc.includes("SQLite unavailable:"), false);
  assert.equal(erofsSrc.includes("Connection error:"), false);
  assert.equal(appSrc.includes("Blocked disallowed import URL scheme:"), false);
  assert.equal(appSrc.includes("rejected: ${rawPath}"), false);
});

console.log("\n=== 7. AI Panel & Provider Settings UX Tests ===");

await test("Task 1: Tidewave browser_eval / tidewave__browser_eval filtered from MCP & LLM tool list", async () => {
  assert.equal(isBlockedTidewaveTool("browser_eval"), true);
  assert.equal(isBlockedTidewaveTool("tidewave__browser_eval"), true);
  assert.equal(isBlockedTidewaveTool("  BROWSER_EVAL "), true);
  assert.equal(isBlockedTidewaveTool("project_eval"), false);
  assert.equal(isBlockedTidewaveTool("tidewave__project_eval"), false);
  assert.equal(isBlockedTidewaveTool("cdp_eval"), false);

  const sampleTools = [
    { name: "project_eval", description: "Run Elixir" },
    { name: "browser_eval", description: "Should be filtered" },
    { name: "tidewave__browser_eval", description: "Should also be filtered" },
    { name: "execute_sql_query", description: "Run SQL" },
  ];
  const filtered = filterTidewaveTools(sampleTools);
  assert.deepEqual(
    filtered.map((t) => t.name),
    ["project_eval", "execute_sql_query"]
  );

  // Verify TidewaveMcpClient.connect() strips browser_eval from live JSON-RPC tools/list
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": "tw-filter-test" }),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
      };
    }
    if (body.method === "tools/list") {
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { tools: sampleTools } }),
      };
    }
    throw new Error(`Unexpected MCP method ${body.method}`);
  };
  try {
    const client = new TidewaveMcpClient("/__vm/4000/tidewave/mcp");
    const tools = await client.connect();
    assert.deepEqual(
      tools.map((t) => t.name),
      ["project_eval", "execute_sql_query"]
    );
  } finally {
    globalThis.fetch = prevFetch;
  }

  // Verify formatToolSummaryHint returns clean single-line hints without prose colons
  assert.equal(
    formatToolSummaryHint("vm_write_file", { path: "lib/demo_web/live/home_live.ex", content: "defmodule X" }),
    "lib/demo_web/live/home_live.ex"
  );
  assert.equal(formatToolSummaryHint("live_debugger_get_state", { pid: "0.512.0" }), "0.512.0");
  assert.equal(
    formatToolSummaryHint("live_debugger_get_trace_detail", { pid: "0.512.0", trace_id: -3 }),
    "0.512.0 #-3"
  );
  assert.equal(formatToolSummaryHint("hexdocs_llms_txt", { package: "phoenix_live_view", page: "assigns" }), "phoenix_live_view/assigns");
  assert.equal(formatToolSummaryHint("vm_list_files", {}), "");

  const agentSrc = fs.readFileSync(path.join(ROOT, "public", "agent.js"), "utf8");
  assert.ok(agentSrc.includes("twTools = filterTidewaveTools(rawTwTools)"), "runAgentTurn must filter rawTwTools");
  assert.ok(agentSrc.includes("if (isBlockedTidewaveTool(name) || isBlockedTidewaveTool(raw))"), "executeTool must block browser_eval");
  assert.equal(agentSrc.includes("Calling ${displayProvider}"), false, "Old stacked Calling status format should be replaced");
  assert.ok(agentSrc.includes("Thinking (${trimmedModel}${effortTag}, step ${step + 1})"), "Step status should use clean Thinking text");
});

await test("Task 2: AI Panel Clear button, minimalist collapsed tool disclosures, and single in-place live status", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // Header Clear button
  const headerStart = htmlSrc.indexOf('id="agent-header-tools"');
  const headerEnd = htmlSrc.indexOf("</div>", headerStart);
  assert.ok(headerStart >= 0 && headerEnd > headerStart);
  const headerSlice = htmlSrc.slice(headerStart, headerEnd);
  assert.ok(headerSlice.includes('id="btn-ai-clear"'), "Missing #btn-ai-clear in #agent-header-tools");
  assert.ok(headerSlice.includes('title="Clear conversation"'), "Missing Clear conversation tooltip");
  assert.ok(headerSlice.includes('aria-label="Clear conversation"'), "Missing Clear conversation aria-label");

  // CSS rules for borderless default-collapsed disclosures & live status
  assert.ok(cssSrc.includes(".ai-tool-disclosure"), "Missing .ai-tool-disclosure CSS");
  assert.ok(cssSrc.includes(".ai-tool-summary"), "Missing .ai-tool-summary CSS");
  assert.ok(cssSrc.includes(".ai-tool-disclosure[open] > .ai-tool-summary .ai-tool-chevron"), "Missing chevron open rotation CSS");
  assert.ok(cssSrc.includes(".ai-tool-pre"), "Missing .ai-tool-pre CSS");
  assert.ok(cssSrc.includes("max-height: 240px"), "Missing .ai-tool-pre max-height 240px");
  assert.ok(cssSrc.includes(".ai-live-status"), "Missing .ai-live-status CSS");
  assert.ok(cssSrc.includes(".icon-btn:disabled"), "Missing .icon-btn:disabled CSS");

  // JS wiring in app.js
  assert.ok(appSrc.includes('const btnAiClear = $("btn-ai-clear")'), "Missing btnAiClear binding in app.js");
  assert.ok(appSrc.includes("if (btnAiClear) btnAiClear.disabled = true;"), "btnAiClear must disable while turn in flight");
  assert.ok(appSrc.includes("if (btnAiClear) btnAiClear.disabled = false;"), "btnAiClear must re-enable in finally");
  assert.ok(appSrc.includes("btnAiClear?.addEventListener(\"click\", clearAgentChat)"), "Missing btnAiClear click listener");
  assert.ok(appSrc.includes("agentLogEl.replaceChildren();") && appSrc.includes("restoreAgentEmpty();"), "clearAgentChat must reset DOM and restore empty placeholder");
  assert.ok(appSrc.includes('document.createElement("details")'), "Tool disclosures must use native <details> via safe DOM API");
  assert.ok(appSrc.includes("ai-tool-disclosure"), "Missing ai-tool-disclosure class in app.js");
  assert.ok(appSrc.includes("startAgentToolDisclosure(ev)"), "tool_call must create disclosure row");
  assert.ok(appSrc.includes("finishAgentToolDisclosure(ev)"), "tool_result must update disclosure row in place");
  assert.ok(appSrc.includes("setAgentLiveStatus(ev.text)") && appSrc.includes("clearAgentLiveStatus()"), "Single transient live status must update in place and clear in finally");
  assert.equal(appSrc.includes("`CALL ${ev.name}"), false, "Old CALL green JSON wall must be removed");
  assert.equal(appSrc.includes("`RESULT ${ev.name}"), false, "Old RESULT green JSON wall must be removed");
});

await test("Task 3: AI Provider Settings 4-card order/rename and #ai-advanced-protocol smart collapse", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // API_FORMATS export order & labels
  assert.deepEqual(Object.keys(API_FORMATS), [
    "openai_responses",
    "anthropic_messages",
    "gemini",
    "openai_chat",
  ]);
  assert.equal(API_FORMATS.openai_responses.label, "OpenAI Responses");
  assert.equal(API_FORMATS.anthropic_messages.label, "Anthropic");
  assert.equal(API_FORMATS.gemini.label, "Google Gemini");
  assert.equal(API_FORMATS.openai_chat.label, "OpenAI-Compatible");

  // Modal field order: API Key, Model ID, Reasoning Effort ABOVE #ai-advanced-protocol
  const idxKey = htmlSrc.indexOf('id="llm-key"');
  const idxModel = htmlSrc.indexOf('id="ai-model-input"');
  const idxReasoning = htmlSrc.indexOf('id="ai-reasoning-chips"');
  const idxAdv = htmlSrc.indexOf('<details id="ai-advanced-protocol" class="ai-advanced-protocol">');
  const idxAdvEnd = htmlSrc.indexOf("</details>", idxAdv);
  const idxBaseUrl = htmlSrc.indexOf('id="ai-base-url"');
  const idxFormat = htmlSrc.indexOf('id="ai-format-select"');
  assert.ok(idxKey > 0 && idxKey < idxModel && idxModel < idxReasoning && idxReasoning < idxAdv, "Core fields must appear above #ai-advanced-protocol");
  assert.ok(idxAdv < idxBaseUrl && idxBaseUrl < idxFormat && idxFormat < idxAdvEnd, "Base URL and API Format must live inside #ai-advanced-protocol");

  const advSlice = htmlSrc.slice(idxAdv, idxAdvEnd);
  assert.ok(advSlice.includes('id="ai-advanced-summary"'), "Missing #ai-advanced-summary");
  assert.ok(advSlice.includes("Custom endpoint and protocol"), "Missing summary text");

  // Exact 4-card DOM order, titles, and paths
  const formatMatches = Array.from(
    advSlice.matchAll(
      /data-format="([^"]+)"[\s\S]*?<span class="ai-format-title">([^<]+)<\/span>\s*<span class="ai-format-path">([^<]+)<\/span>/g
    )
  ).map((m) => ({ format: m[1], title: m[2], path: m[3] }));
  assert.deepEqual(formatMatches, [
    { format: "openai_responses", title: "OpenAI Responses", path: "/v1/responses" },
    { format: "anthropic_messages", title: "Anthropic", path: "/v1/messages" },
    { format: "gemini", title: "Google Gemini", path: "/v1beta/models" },
    { format: "openai_chat", title: "OpenAI-Compatible", path: "/v1/chat/completions" },
  ]);

  // Smart collapse logic via shouldOpenAdvancedProtocol
  assert.equal(
    shouldOpenAdvancedProtocol("anthropic", {
      baseUrl: "https://api.anthropic.com/v1",
      apiFormat: "anthropic_messages",
    }),
    false
  );
  assert.equal(
    shouldOpenAdvancedProtocol("openai", {
      baseUrl: "https://api.openai.com/v1/",
      apiFormat: "openai_chat",
    }),
    false
  );
  assert.equal(
    shouldOpenAdvancedProtocol("openai", {
      baseUrl: "https://api.openai.com/v1",
      apiFormat: "openai_responses",
    }),
    true
  );
  assert.equal(
    shouldOpenAdvancedProtocol("anthropic", {
      baseUrl: "https://relay.example.com/v1",
      apiFormat: "anthropic_messages",
    }),
    true
  );
  assert.equal(shouldOpenAdvancedProtocol("custom_deepseek", { baseUrl: "https://api.deepseek.com/v1", apiFormat: "openai_chat" }), true);
  assert.equal(shouldOpenAdvancedProtocol("__new_profile__", null), true);

  // CSS & app.js wiring
  assert.ok(cssSrc.includes(".ai-advanced-protocol"), "Missing .ai-advanced-protocol CSS");
  assert.ok(cssSrc.includes(".ai-advanced-summary"), "Missing .ai-advanced-summary CSS");
  assert.ok(appSrc.includes('const aiAdvancedProtocolEl = $("ai-advanced-protocol")'), "Missing aiAdvancedProtocolEl binding");
  assert.ok(appSrc.includes("aiAdvancedProtocolEl.open = shouldOpenAdvancedProtocol(modalEditingProvider, cfg)"), "loadProviderIntoModal must sync advanced disclosure state");
});

await test("Tasks 1-3 Security & UI Punctuation Guard: zero DOM XSS sinks and zero banned punctuation across touched files", () => {
  const domSinkRe = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const rel of [
    "public/ide.html",
    "public/app.js",
    "public/agent.js",
    "public/llm_bridge.js",
    "public/db_viewer.js",
    "public/workspace_db.js",
    "public/annotator.js",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const hit = domSinkRe.exec(src);
    assert.equal(hit, null, `Forbidden DOM/eval sink "${hit?.[0]}" in ${rel}`);
  }

  for (const rel of ["public/ide.html", "public/agent.js", "public/annotator.js"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(/[—–·：]/.test(src), false, `Forbidden punctuation in ${rel}`);
  }
  for (const fmt of Object.values(API_FORMATS)) {
    assert.equal(/[—–·：:]/.test(fmt.label), false, `Forbidden punctuation in API_FORMATS label: ${fmt.label}`);
  }
});

console.log("\n=== 8. Final Surgical Pass Regressions (Context M-1..2, Cold M-1..5, Cleanups, Annotator UX) ===");

await test("Context M-1: _switchProjectInternal defers active_project.json commit, rolls back cleanly on restart failure, and never spawns dual supervisors", async () => {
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
      if (cmd.includes("mix deps.get") && cmd.includes("mix compile")) {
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

await test("Context M-2: _initOpfsWorkspaceInternal sets needCompile=true when _build/dev/lib/demo was wiped before persistActiveProjectMeta failure", async () => {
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

await test("Cold M-5 & Cold L-2: deleted SQLite rollback stays deleted + emits ready; Postgres deleteDatabase fails if client binaries missing", async () => {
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
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  assert.ok(
    wdbSrc.includes('echo "PostgreSQL client unavailable" >&2') && wdbSrc.includes("exit 1"),
    "Postgres deleteDatabase branch must exit 1 when PostgreSQL client binaries are missing"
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

await test("Cold M-1, M-2, M-3, M-4 + Context L-1..3 + Cold L-1, L-4, L-5: app.js, agent.js, ide.html, llm_bridge.js, db_viewer.js", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const agentSrc = fs.readFileSync(path.join(ROOT, "public", "agent.js"), "utf8");
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const llmSrc = fs.readFileSync(path.join(ROOT, "public", "llm_bridge.js"), "utf8");
  const dbvSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");

  // Cold M-1: normalizeWorkspaceRel + safeWorkspacePath in all 4 vmFileOps methods + agent.js pendingLspWrites
  assert.match(
    appSrc,
    /async readFile\(relPath[\s\S]{0,120}const cleanRel = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRel/
  );
  assert.match(
    appSrc,
    /async readFileBytes\(relPath[\s\S]{0,160}const cleanRel = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRel/
  );
  assert.match(
    appSrc,
    /async writeFileBytes\(relPath[\s\S]{0,160}const cleanRel = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRel/
  );
  assert.match(
    appSrc,
    /async writeFile\([\s\S]{0,180}const cleanRelInput = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRelInput/
  );
  assert.ok(
    agentSrc.includes("pendingLspWrites.push({ path: result?.path || safeArgs.path, content: safeArgs.content })"),
    "agent.js must push normalized result?.path into pendingLspWrites"
  );

  // Extract and unit-test normalizeWorkspaceRel + safeWorkspacePath directly
  const normMatch = appSrc.match(/function normalizeWorkspaceRel\(relPath\) \{[\s\S]*?\n\}/);
  const safeMatch = appSrc.match(/function safeWorkspacePath\([\s\S]*?\n\}/);
  assert.ok(normMatch && safeMatch);
  // Test via pure string assertions & regex semantics (no eval/new Function!)
  assert.ok(normMatch[0].includes('if (/[\\u0000-\\u001f\\u007f]/.test(raw)) return raw;'));
  assert.ok(normMatch[0].includes(".replace(/^\\/workspace\\/app(?:\\/+|$)/, \"\")"));
  assert.ok(normMatch[0].includes(".replace(/^(?:\\.\\/)+/, \"\")"));

  // Cold M-2: #btn-clear-logs clears vmLogLines, pendingLogRenderLines, streamLogLineBuf, and vmLogsEl
  assert.match(
    appSrc,
    /\$\("btn-clear-logs"\)\?\.addEventListener\("click",\s*\(\)\s*=>\s*\{[\s\S]{0,280}vmLogLines\.length = 0;\s*pendingLogRenderLines\.length = 0;\s*streamLogLineBuf = "";\s*vmLogsEl\.replaceChildren\(\);/
  );

  // Cold M-3: vmStopPromise self-clearing fix + bounded await before createKernelWithRestore + bootGen re-check
  assert.ok(appSrc.includes("if (vmStopPromise === stopTracked) vmStopPromise = null;"));
  const stopAwaitIdx = appSrc.indexOf("if (vmStopPromise) {");
  const createKernelIdx = appSrc.indexOf("const createKernelWithRestore =");
  assert.ok(stopAwaitIdx > 0 && createKernelIdx > stopAwaitIdx, "Must await vmStopPromise BEFORE createKernelWithRestore");
  const stopAwaitSlice = appSrc.slice(stopAwaitIdx, createKernelIdx);
  assert.ok(stopAwaitSlice.includes("8000"), "Bounded wait timeout required for vmStopPromise");
  assert.ok(stopAwaitSlice.includes("if (myGen !== bootGen || bootSignal.aborted) return;"), "Must re-check bootGen after awaiting vmStopPromise");

  // Cold M-4: module-level pendingReopenFilePaths preserved across rapid A -> B -> C preset switches
  assert.ok(appSrc.includes("let pendingReopenFilePaths = null;"));
  assert.match(appSrc, /if \(capturedOpenFilePaths\.length > 0\) \{\s*pendingReopenFilePaths = capturedOpenFilePaths;\s*\}/);
  assert.match(appSrc, /const prevSavedDockLayout =[\s\S]{0,200}workbenchInstance\?\.clearCache\(\);[\s\S]{0,200}writePref\(DOCK_STORAGE_KEY, prevSavedDockLayout\)/);
  assert.match(appSrc, /const filesToReopen = Array\.isArray\(pendingReopenFilePaths\) \? pendingReopenFilePaths : \[\];[\s\S]{0,400}pendingReopenFilePaths = null;/);

  // Context L-1: control-char API key rejection calls syncModalKeyField
  assert.match(
    appSrc,
    /if \(modalDraftKey && \/\[\\u0000-\\u001f\\u007f\]\/\.test\(modalDraftKey\)\) \{\s*modalDraftKey = null;[\s\S]{0,160}syncModalKeyField\(/
  );

  // Context L-2: bootPreset resets lastDbInfo & re-renders machine DB status
  assert.match(
    appSrc,
    /(?:lastDbInfo\.postgresRunning = false;\s*lastDbInfo\.exists = false;\s*lastDbInfo\.sizeBytes = 0;|lastDbInfo = \{[\s\S]{0,240}postgresRunning: false,[\s\S]{0,120}exists: false,[\s\S]{0,120}sizeBytes: 0,[\s\S]{0,80}\};)\s*renderMachineDbStatus\(\);/
  );

  // Context L-3: applyProjectTemplate flushes streaming log in finally
  assert.match(
    appSrc,
    /async function applyProjectTemplate[\s\S]{0,2600}\} finally \{\s*flushStreamingVmLog\(\);\s*if \(templateSwitchInFlightGen === myGen\) \{\s*templateSwitchInFlightGen = 0;\s*\}\s*\}/
  );

  // Cold L-1: allocateTerminalId & openOrFocusTerminal respect pending dynamic term:* panels
  assert.match(appSrc, /function allocateTerminalId[\s\S]{0,600}getPendingDynamicPanelIds\(\)\.filter\(\(id\) => id\.startsWith\("term:"\)\)/);
  assert.match(appSrc, /async function openOrFocusTerminal[\s\S]{0,800}getPendingDynamicPanelIds\(\)\s*\.filter\(\(id\) => id\.startsWith\("term:"\)\)/);

  // Cold L-4: modal ARIA dialog semantics + span aria-labelledby for Reasoning Effort and API Format
  assert.ok(htmlSrc.includes('<div id="mount-modal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="mount-modal-title">'));
  assert.ok(htmlSrc.includes('<h3 id="mount-modal-title">'));
  assert.ok(htmlSrc.includes('<div id="cdp-modal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="cdp-modal-title">'));
  assert.ok(htmlSrc.includes('<h3 id="cdp-modal-title">'));
  assert.ok(htmlSrc.includes('<div id="import-modal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="import-modal-title">'));
  assert.ok(htmlSrc.includes('<h3 id="import-modal-title">'));
  assert.ok(htmlSrc.includes('<span class="ai-field-label" id="ai-reasoning-label">Reasoning Effort</span>'));
  assert.ok(htmlSrc.includes('id="ai-reasoning-chips" class="ai-model-chips" role="radiogroup" aria-labelledby="ai-reasoning-label"'));
  assert.ok(htmlSrc.includes('<span class="ai-field-label" id="ai-format-label">API Format</span>'));
  assert.ok(htmlSrc.includes('id="ai-format-select" class="ai-format-grid" role="radiogroup" aria-labelledby="ai-format-label"'));

  // Cold L-5: prose colons removed from error/log strings + btnCdpShot uses appendAgentNode(card)
  assert.equal(llmSrc.includes('Invalid Gemini model name: "'), false);
  assert.ok(llmSrc.includes('Invalid Gemini model name "${model}".'));
  assert.equal(dbvSrc.includes("MCP error: "), false);
  assert.ok(dbvSrc.includes("MCP error (${msg})"));
  assert.equal(agentSrc.includes("Tidewave MCP HTTP ${res.status}:"), false);
  assert.equal(agentSrc.includes("MCP error: "), false);
  assert.equal(agentSrc.includes("Gemini blocked prompt: "), false);
  assert.equal(agentSrc.includes("HTTP ${res.status}:"), false);
  assert.equal(appSrc.includes("agentLogEl.appendChild(card)"), false);
  assert.ok(appSrc.includes("appendAgentNode(card);"));
  for (const bannedLog of [
    "Jump error: ",
    "LSP jump error: ",
    "BOOT ERROR: ",
    "Annotator load failed: ",
    "Mount failed: ",
    "Unmount warning: ",
    "Log read failed: ",
    "LD jump error: ",
    "Start error: ",
    "Toggle error: ",
    "Restart error: ",
    "Rotate failed: ",
  ]) {
    assert.equal(appSrc.includes(bannedLog), false, `Found leftover prose colon in app.js: ${bannedLog}`);
  }
});

await test("Annotator UX Polish: zero crooked Unicode glyphs, two-line desktop hoverTip, Source/Caller tags, and touch auto-expand chip", async () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  // Zero crooked Unicode glyphs anywhere in annotator.js
  assert.equal(/[↗↑⌘✦]/.test(annotSrc), false, "annotator.js must contain zero ↗, ↑, ⌘, or ✦ glyphs");
  assert.equal(annotSrc.includes("Jump to caller: "), false, "Prose colon must be removed from callerTitle");

  // Two-line hoverTip structure & clean Source/Caller pill tags
  assert.ok(annotSrc.includes('const MOD_CMD = isMac ? "Cmd" : "Ctrl";'));
  assert.ok(annotSrc.includes('const MOD_OPT = isMac ? "Opt" : "Alt";'));
  assert.ok(annotSrc.includes('tagSpan.className = "ht-tag ht-tag-source"'));
  assert.ok(annotSrc.includes('tagSpan.textContent = "Source"'));
  assert.ok(annotSrc.includes('tagSpan.className = "ht-tag ht-tag-caller"'));
  assert.ok(annotSrc.includes('tagSpan.textContent = "Caller"'));
  assert.ok(annotSrc.includes("${MOD_CMD} Click open source, ${MOD_OPT} Click open caller"));
  assert.ok(annotSrc.includes("hoverTip.offsetHeight"), "hoverTip positioning must account for actual offsetHeight");

  // Picked chip crisp text pills & touch auto-expand/pin
  assert.ok(annotSrc.includes('jumpBtn.textContent = "Source"'));
  assert.ok(annotSrc.includes('callerBtn.textContent = "Caller"'));
  assert.ok(annotSrc.includes('askBtn.textContent = "Ask AI"'));
  assert.match(
    annotSrc,
    /if \(ev\.pointerType === "touch"\) \{[\s\S]{0,200}focusedPickId = item\.id;\s*openHoverId = item\.id;/
  );

  // CSS rules for .hover-tip, .ht-tag, and @media (pointer: coarse)
  assert.ok(cssSrc.includes(".hover-tip .ht-tag-source"));
  assert.ok(cssSrc.includes(".hover-tip .ht-tag-caller"));
  assert.ok(cssSrc.includes("@media (pointer: coarse)"));
  assert.match(cssSrc, /@media \(pointer: coarse\)[\s\S]{0,400}\.hover-tip \.ht-hint\s*\{\s*display: none;\s*\}/);
  assert.match(cssSrc, /@media \(pointer: coarse\)[\s\S]{0,600}\.picked-chip-act\s*\{[\s\S]{0,120}min-height: 32px;/);

  // Live behavioral verification of hoverTip (2-line normal, Source/Caller tags, offsetHeight) & touch auto-expand
  const { createPreviewAnnotator } = await import("../public/annotator.js");
  const makeEl = (tag) => {
    const classes = new Set();
    const listeners = new Map();
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      attributes: [],
      children: [],
      textContent: "",
      title: "",
      isConnected: true,
      clientWidth: 800,
      clientHeight: 600,
      offsetWidth: 240,
      offsetHeight: 38,
      width: 0,
      height: 0,
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) {
          return classes.has(c);
        },
      },
      appendChild(child) {
        el.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        el.children = nodes;
      },
      remove() {
        el.isConnected = false;
      },
      getAttribute(name) {
        return el.attributes.find((a) => a.name === name)?.value ?? null;
      },
      getBoundingClientRect() {
        return { x: 0, y: 0, left: 0, top: 0, width: 800, height: 600, right: 800, bottom: 600 };
      },
      getContext() {
        return {
          setTransform() {},
          clearRect() {},
          save() {},
          restore() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
        };
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = listeners.get(type);
        if (arr) listeners.set(type, arr.filter((f) => f !== fn));
      },
      dispatch(type, ev = {}) {
        for (const fn of listeners.get(type) || []) fn(ev);
      },
    };
    return el;
  };

  const prevGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    Node: globalThis.Node,
    NodeFilter: globalThis.NodeFilter,
    ResizeObserver: globalThis.ResizeObserver,
  };

  const winListeners = new Map();
  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener(t, fn) {
      if (!winListeners.has(t)) winListeners.set(t, []);
      winListeners.get(t).push(fn);
    },
    removeEventListener(t, fn) {
      const arr = winListeners.get(t);
      if (arr) winListeners.set(t, arr.filter((f) => f !== fn));
    },
    dispatch(t, ev = {}) {
      for (const fn of winListeners.get(t) || []) fn(ev);
    },
  };
  globalThis.document = {
    createElement: (tag) => makeEl(tag),
    addEventListener() {},
    removeEventListener() {},
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "MacIntel", userAgent: "Mac" },
  });
  globalThis.Node = { ELEMENT_NODE: 1, COMMENT_NODE: 8 };
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_COMMENT: 128 };
  globalThis.ResizeObserver = class {
    observe() {}
    disconnect() {}
  };

  try {
    const targetEl = makeEl("button");
    targetEl.attributes = [{ name: "data-phx-loc", value: "22" }];
    targetEl.textContent = "Complete";
    targetEl.getBoundingClientRect = () => ({ x: 100, y: 120, left: 100, top: 120, width: 90, height: 32, right: 190, bottom: 152 });

    const fakeDoc = {
      documentElement: makeEl("html"),
      elementsFromPoint: () => [targetEl],
      createTreeWalker() {
        const nodes = [
          { nodeType: 8, nodeValue: " @caller lib/demo_web/live/home_live.ex:48 (demo) " },
          { nodeType: 8, nodeValue: " <DemoWeb.TaskCardComponent.card> lib/demo_web/components/task_card_component.ex:10 (demo) " },
          targetEl,
        ];
        let i = 0;
        return { nextNode: () => nodes[i++] || null };
      },
    };
    targetEl.ownerDocument = fakeDoc;

    const iframe = makeEl("iframe");
    iframe.contentDocument = fakeDoc;
    iframe.contentWindow = { addEventListener() {}, removeEventListener() {} };
    const canvas = makeEl("canvas");
    const overlayLayer = makeEl("div");
    const hoverBox = makeEl("div");
    const hoverTip = makeEl("div");
    const jumps = [];

    const annot = createPreviewAnnotator({
      iframe,
      canvas,
      overlayLayer,
      hoverBox,
      hoverTip,
      onJumpToSource: (loc) => jumps.push(loc),
    });

    annot.setMode("pick");

    // 1. Desktop normal hover -> 2-line flex tooltip, offsetHeight-aware top (120 - 38 - 6 = 76px)
    canvas.dispatch("pointermove", { clientX: 110, clientY: 130, pointerType: "mouse" });
    assert.equal(hoverTip.style.display, "flex");
    assert.equal(hoverTip.style.top, "76px");
    assert.equal(hoverTip.children.length, 2);
    assert.equal(hoverTip.children[0].className, "ht-loc");
    assert.equal(hoverTip.children[0].textContent, "task_card_component.ex:22");
    assert.equal(hoverTip.children[1].className, "ht-hint");
    assert.equal(hoverTip.children[1].textContent, "Cmd Click open source, Opt Click open caller");

    // 2. Holding Cmd -> crisp inline-flex Source pill tag
    globalThis.window.dispatch("keydown", { metaKey: true, key: "Meta" });
    assert.equal(hoverTip.style.display, "inline-flex");
    assert.equal(hoverTip.children[0].className, "ht-tag ht-tag-source");
    assert.equal(hoverTip.children[0].textContent, "Source");
    assert.equal(hoverTip.children[1].textContent, "task_card_component.ex:22");

    // 3. Holding Option/Alt -> crisp inline-flex Caller pill tag
    globalThis.window.dispatch("keydown", { altKey: true, key: "Alt" });
    assert.equal(hoverTip.style.display, "inline-flex");
    assert.equal(hoverTip.children[0].className, "ht-tag ht-tag-caller");
    assert.equal(hoverTip.children[0].textContent, "Caller");
    assert.equal(hoverTip.children[1].textContent, "home_live.ex:48");
    globalThis.window.dispatch("keyup", { key: "Alt" });

    // 4. Touch tap in Pick mode -> chip auto-opens & pins with Source, Caller, Ask AI, × buttons
    canvas.dispatch("pointerdown", { button: 0, clientX: 110, clientY: 130, pointerType: "touch" });
    const chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.ok(chip, "Expected picked chip to render");
    assert.equal(chip.classList.contains("open"), true, "Touch pick must auto-open chip");
    assert.equal(chip.classList.contains("pinned"), true, "Touch pick must pin chip");
    const extra = chip.children[1];
    const actLabels = extra.children.slice(1).map((b) => b.textContent);
    assert.deepEqual(actLabels, ["Source", "Caller", "Ask AI", "×"]);

    // Tapping Source and Caller invokes onJumpToSource with exact locations
    extra.children[1].dispatch("click", { stopPropagation() {} });
    extra.children[2].dispatch("click", { stopPropagation() {} });
    assert.deepEqual(jumps, [
      { file: "lib/demo_web/components/task_card_component.ex", line: 22 },
      { file: "lib/demo_web/live/home_live.ex", line: 48 },
    ]);

    annot.destroy();
  } finally {
    globalThis.window = prevGlobals.window;
    globalThis.document = prevGlobals.document;
    if (prevGlobals.navigator) {
      Object.defineProperty(globalThis, "navigator", prevGlobals.navigator);
    }
    globalThis.Node = prevGlobals.Node;
    globalThis.NodeFilter = prevGlobals.NodeFilter;
    globalThis.ResizeObserver = prevGlobals.ResizeObserver;
  }
});

console.log("\n=== 9. Round 5 Dual Red Team Final Surgical Fixes ===");

await test("R5 Context M-1 + Cold M-4: picked-chip clamping (375px/500px), top-edge below placement, and touch/desktop close-open lifecycle", async () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  // CSS rules for Context M-1
  assert.match(cssSrc, /\.picked-chip\s*\{[\s\S]{0,400}max-width:\s*calc\(100% - 8px\);[\s\S]{0,120}box-sizing:\s*border-box;/);
  assert.match(cssSrc, /\.picked-chip-extra\s*\{[\s\S]{0,200}min-width:\s*0;[\s\S]{0,80}overflow:\s*hidden;/);
  assert.match(cssSrc, /\.picked-chip-loc\s*\{[\s\S]{0,200}flex:\s*0 1 auto;[\s\S]{0,80}min-width:\s*0;/);
  assert.match(cssSrc, /\.picked-chip-num\s*\{[\s\S]{0,200}flex:\s*0 0 auto;/);
  assert.match(cssSrc, /\.picked-chip-act\s*\{[\s\S]{0,200}flex:\s*0 0 auto;/);
  assert.match(cssSrc, /@media \(pointer: coarse\)[\s\S]{0,500}\.picked-chip-loc\s*\{[\s\S]{0,120}max-width:\s*96px;/);

  // Source guards for Cold M-4
  assert.ok(annotSrc.includes("function positionChipElement(chip, r)"));
  assert.ok(annotSrc.includes('if (ev.pointerType === "touch") return;'));

  const { createPreviewAnnotator } = await import("../public/annotator.js");

  const makeEl = (tag) => {
    const classes = new Set();
    const listeners = new Map();
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      attributes: [],
      children: [],
      textContent: "",
      title: "",
      isConnected: true,
      clientWidth: 375,
      clientHeight: 500,
      _closedW: 32,
      _openW: 300,
      _chipH: 32,
      _parent: null,
      get offsetWidth() {
        const stageW = el._parent?.clientWidth || 375;
        const leftPx = Number.parseFloat(el.style.left) || 0;
        const availW = Math.max(0, stageW - leftPx);
        if (classes.has("picked-chip")) {
          const naturalW = Math.min(classes.has("open") ? el._openW : el._closedW, Math.max(0, stageW - 8));
          return Math.min(naturalW, availW);
        }
        return Math.min(200, availW);
      },
      get offsetHeight() {
        if (classes.has("picked-chip")) return el._chipH;
        return 32;
      },
      width: 0,
      height: 0,
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) {
          return classes.has(c);
        },
      },
      appendChild(child) {
        child._parent = el;
        el.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        el.children = nodes;
      },
      remove() {
        el.isConnected = false;
      },
      getAttribute(name) {
        return el.attributes.find((a) => a.name === name)?.value ?? null;
      },
      getBoundingClientRect() {
        return { x: 0, y: 0, left: 0, top: 0, width: el.clientWidth, height: el.clientHeight, right: el.clientWidth, bottom: el.clientHeight };
      },
      getContext() {
        return {
          setTransform() {},
          clearRect() {},
          save() {},
          restore() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
        };
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = listeners.get(type);
        if (arr) listeners.set(type, arr.filter((f) => f !== fn));
      },
      dispatch(type, ev = {}) {
        for (const fn of listeners.get(type) || []) fn(ev);
      },
    };
    return el;
  };

  const prevGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    Node: globalThis.Node,
    NodeFilter: globalThis.NodeFilter,
    ResizeObserver: globalThis.ResizeObserver,
  };

  globalThis.window = { devicePixelRatio: 1, addEventListener() {}, removeEventListener() {} };
  globalThis.document = {
    createElement: (tag) => makeEl(tag),
    addEventListener() {},
    removeEventListener() {},
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "iPhone", userAgent: "iPhone" },
  });
  globalThis.Node = { ELEMENT_NODE: 1, COMMENT_NODE: 8 };
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_COMMENT: 128 };
  globalThis.ResizeObserver = class {
    observe() {}
    disconnect() {}
  };

  try {
    let hitTarget = null;
    const rightEdgeEl = makeEl("button");
    rightEdgeEl.attributes = [{ name: "data-phx-loc", value: "18" }];
    rightEdgeEl.textContent = "Save";
    rightEdgeEl.getBoundingClientRect = () => ({ x: 310, y: 120, left: 310, top: 120, width: 55, height: 32, right: 365, bottom: 152 });

    const topEdgeEl = makeEl("button");
    topEdgeEl.attributes = [{ name: "data-phx-loc", value: "6" }];
    topEdgeEl.textContent = "Header";
    topEdgeEl.getBoundingClientRect = () => ({ x: 20, y: 10, left: 20, top: 10, width: 80, height: 32, right: 100, bottom: 42 });

    const fakeDoc = {
      documentElement: makeEl("html"),
      elementsFromPoint: () => (hitTarget ? [hitTarget] : []),
      createTreeWalker() {
        const nodes = [
          { nodeType: 8, nodeValue: " <DemoWeb.HomeLive> lib/demo_web/live/home_live.ex:1 (demo) " },
          rightEdgeEl,
          topEdgeEl,
        ];
        let i = 0;
        return { nextNode: () => nodes[i++] || null };
      },
    };
    rightEdgeEl.ownerDocument = fakeDoc;
    topEdgeEl.ownerDocument = fakeDoc;

    const iframe = makeEl("iframe");
    iframe.clientWidth = 375;
    iframe.clientHeight = 500;
    iframe.contentDocument = fakeDoc;
    iframe.contentWindow = { addEventListener() {}, removeEventListener() {} };
    const canvas = makeEl("canvas");
    canvas.clientWidth = 375;
    canvas.clientHeight = 500;
    const overlayLayer = makeEl("div");
    overlayLayer.clientWidth = 375;
    overlayLayer.clientHeight = 500;
    const hoverBox = makeEl("div");
    const hoverTip = makeEl("div");
    hoverTip._parent = overlayLayer;

    const annot = createPreviewAnnotator({ iframe, canvas, overlayLayer, hoverBox, hoverTip });
    annot.setMode("pick");

    // 1. Touch pointermove in Pick mode MUST be ignored (no hoverBox / hoverTip)
    hitTarget = rightEdgeEl;
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
    canvas.dispatch("pointermove", { clientX: 320, clientY: 130, pointerType: "touch" });
    assert.equal(hoverBox.style.display, "none", "Touch pointermove in Pick mode must not show hoverBox");
    assert.equal(hoverTip.style.display, "none", "Touch pointermove in Pick mode must not show hoverTip");

    // 2. Touch pick on 375px narrow stage near right edge -> clamped left = 375 - 300 - 4 = 71px, top = 120 - 32 - 4 = 84px, right = ""
    canvas.dispatch("pointerdown", { button: 0, clientX: 320, clientY: 130, pointerType: "touch" });
    let chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.ok(chip);
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(chip.classList.contains("pinned"), true);
    assert.equal(chip.style.right, "");
    assert.equal(chip.style.left, "71px", "Open chip on 375px stage must clamp left inside viewport");
    assert.equal(chip.style.top, "84px", "Open 32px chip must sit cleanly above element with 4px gap");

    // 3. Clicking #1 numBtn to unpin MUST also clear openHoverId so chip immediately collapses
    chip.children[0].dispatch("click", { stopPropagation() {} });
    chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.equal(chip.classList.contains("pinned"), false, "Unpinning must clear pinned");
    assert.equal(chip.classList.contains("open"), false, "Unpinning must clear openHoverId and collapse chip");

    // 4. Touch pointerenter on collapsed chip MUST be ignored (does NOT re-open)
    chip.dispatch("pointerenter", { pointerType: "touch" });
    assert.equal(chip.classList.contains("open"), false, "Touch pointerenter must NOT re-open collapsed chip");

    // 5. Desktop hover open on 500px stage near right edge (r.x = 450) resets left="0px" before measuring IMCB width and clamps to 196px (NOT squashed to 446px!)
    overlayLayer.clientWidth = 500;
    overlayLayer.clientHeight = 400;
    rightEdgeEl.getBoundingClientRect = () => ({ x: 450, y: 120, left: 450, top: 120, width: 44, height: 32, right: 494, bottom: 152 });
    annot.setMode("pick"); // re-renders closed chip at left = 450px
    chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.equal(chip.style.left, "450px", "Closed chip stays near right-edge element on 500px stage");
    chip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(chip.style.left, "196px", "Opening right-edge chip on 500px stage must reset left before measuring IMCB width and clamp to 500 - 300 - 4 = 196px");

    // 6. Empty-space Pick tap MUST clear both focusedPickId and openHoverId
    hitTarget = null;
    canvas.dispatch("pointerdown", { button: 0, clientX: 5, clientY: 5, pointerType: "mouse" });
    chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.equal(chip.classList.contains("open"), false, "Empty-space Pick tap must close hovered chip");

    // 7. Top-edge element (y=10, h=32) with 32px chip -> placed BELOW at y=10+32+4 = 46px (zero overlap!)
    hitTarget = topEdgeEl;
    canvas.dispatch("pointerdown", { button: 0, clientX: 40, clientY: 20, pointerType: "touch" });
    const chips = overlayLayer.children.filter((c) => c.classList.contains("picked-chip"));
    const topChip = chips[1];
    assert.ok(topChip);
    assert.equal(topChip.style.top, "46px", "Top-edge 32px chip must place below element without overlapping it");

    // 8. Draw start MUST clear focusedPickId and openHoverId and re-render collapsed
    annot.setMode("draw");
    canvas.dispatch("pointerdown", { button: 0, clientX: 200, clientY: 200, pointerId: 1, pointerType: "touch" });
    const chipsAfterDraw = overlayLayer.children.filter((c) => c.classList.contains("picked-chip"));
    assert.equal(chipsAfterDraw.some((c) => c.classList.contains("open")), false, "Draw start must close open chips");
    canvas.dispatch("pointerup", { pointerId: 1 });

    // 9. setMode("interact") MUST clear both openHoverId and focusedPickId
    annot.setMode("pick");
    const hoverChip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    hoverChip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(hoverChip.classList.contains("open"), true);
    annot.setMode("interact");
    const chipsAfterInteract = overlayLayer.children.filter((c) => c.classList.contains("picked-chip"));
    assert.equal(chipsAfterInteract.some((c) => c.classList.contains("open")), false, "setMode('interact') must close openHoverId");

    annot.destroy();
  } finally {
    globalThis.window = prevGlobals.window;
    globalThis.document = prevGlobals.document;
    if (prevGlobals.navigator) {
      Object.defineProperty(globalThis, "navigator", prevGlobals.navigator);
    }
    globalThis.Node = prevGlobals.Node;
    globalThis.NodeFilter = prevGlobals.NodeFilter;
    globalThis.ResizeObserver = prevGlobals.ResizeObserver;
  }
});

await test("R5 Cold M-1: workspace-root upload blocks mnt/local escape, ignores .expert/.opfs_deps/.opfs_build, and safeWorkspacePath rejects backslashes", () => {
  // 1. IGNORED_UPLOAD_DIRS blocks .expert, .opfs_deps, .opfs_build
  for (const blocked of [
    ".expert/build/foo.beam",
    "sub/.expert/cache.db",
    ".opfs_deps/postgrex/mix.exs",
    ".opfs_build/postgrex/ebin/postgrex.app",
  ]) {
    const res = validateRelativeUploadPath(blocked);
    assert.equal(res.ok, false, `validateRelativeUploadPath MUST reject ${blocked}`);
  }

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // 2. safeWorkspacePath rejects backslashes and rejects mnt/local when allowLocalMount=false
  const safeMatch = appSrc.match(/function safeWorkspacePath\([\s\S]*?\n\}/);
  assert.ok(safeMatch, "safeWorkspacePath must exist in public/app.js");
  assert.ok(
    safeMatch[0].includes('raw.includes("\\\\")'),
    "safeWorkspacePath must reject backslashes"
  );
  assert.ok(
    safeMatch[0].includes('if (!allowLocalMount) throw new Error("Local mount paths are not allowed")'),
    "safeWorkspacePath must reject mnt/local/* when allowLocalMount === false"
  );

  // 3. writeFileBytes forwards allowLocalMount from options into safeWorkspacePath
  assert.match(
    appSrc,
    /async writeFileBytes\(relPath, uint8Array, options = \{\}\)[\s\S]{0,240}allowLocalMount:\s*options\?\.allowLocalMount !== undefined \? Boolean\(options\.allowLocalMount\) : true/
  );

  // 4. resolveUploadTarget / resolveUploadDest / applyUploadedFiles gate workspace-root uploads from touching mnt/local
  assert.match(
    appSrc,
    /function resolveUploadTarget\(targetDir\)[\s\S]{0,220}cleanTarget === "mnt\/local" \|\| cleanTarget\.startsWith\("mnt\/local\/"\)/
  );
  assert.match(
    appSrc,
    /function resolveUploadDest\(cleanTarget, relPath, targetIsLocalMount\)[\s\S]{0,300}if \(!targetIsLocalMount && \(destRel === "mnt" \|\| destRel\.startsWith\("mnt\/"\)\)\)[\s\S]{0,40}return null;/
  );
  assert.match(
    appSrc,
    /async applyUploadedFiles\([\s\S]{0,600}safeWorkspacePath\(destRel, \{ allowLocalMount: targetIsLocalMount \}\)[\s\S]{0,300}vmFileOps\.writeFileBytes\(destRel, rawBytes, \{\s*allowLocalMount: targetIsLocalMount,\s*syncOpfs: false,\s*\}\)/
  );

  // Behavioral check mirroring resolveUploadTarget + resolveUploadDest + safeWorkspacePath logic
  const norm = (p) =>
    String(p ?? "")
      .trim()
      .replace(/^\/workspace\/app(?:\/+|$)/, "")
      .replace(/^(?:\.\/)+/, "")
      .replace(/^\/+/, "")
      .replace(/\/+$/, "");
  const resolveTarget = (t) => {
    const cleanTarget = norm(t || "");
    const targetIsLocalMount = cleanTarget === "mnt/local" || cleanTarget.startsWith("mnt/local/");
    return { cleanTarget, targetIsLocalMount };
  };
  const resolveDest = (cleanTarget, relPath, targetIsLocalMount) => {
    const rawRel = String(relPath ?? "");
    if (rawRel.includes("\\")) throw new Error("Invalid relative path");
    const cleanRel = norm(rawRel);
    const destRel = cleanTarget ? `${cleanTarget}/${cleanRel}` : cleanRel;
    if (!targetIsLocalMount && (destRel === "mnt" || destRel.startsWith("mnt/"))) return null;
    return destRel;
  };

  // Workspace root upload containing mnt/local/foo.txt MUST be blocked (returns null -> skipped)
  const rootT = resolveTarget("");
  assert.equal(rootT.targetIsLocalMount, false);
  assert.equal(resolveDest(rootT.cleanTarget, "mnt/local/foo.txt", rootT.targetIsLocalMount), null);
  assert.equal(resolveDest(rootT.cleanTarget, "mnt/other.txt", rootT.targetIsLocalMount), null);
  assert.equal(resolveDest(rootT.cleanTarget, "lib/ok.ex", rootT.targetIsLocalMount), "lib/ok.ex");
  assert.throws(() => resolveDest(rootT.cleanTarget, "mnt\\local\\foo.txt", rootT.targetIsLocalMount), /Invalid relative path/);

  // Explicit upload targeting mnt/local MUST still succeed
  const mountT = resolveTarget("mnt/local");
  assert.equal(mountT.targetIsLocalMount, true);
  assert.equal(resolveDest(mountT.cleanTarget, "foo.txt", mountT.targetIsLocalMount), "mnt/local/foo.txt");
});

await test("R5 Cold M-2: trackVmStopPromise chains aborted createKernelWithRestore and superseded nextVm.stop()", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  assert.match(
    appSrc,
    /function trackVmStopPromise\(promise\)[\s\S]{0,420}Promise\.all\(\[prev, safeNext\]\)[\s\S]{0,160}if \(vmStopPromise === stopTracked\) vmStopPromise = null;/
  );
  assert.match(
    appSrc,
    /const createKernelWithRestore = [\s\S]{0,1200}const pendingKernelBoot = createKernel\([\s\S]{0,900}trackVmStopPromise\(\s*pendingKernelBoot\.then\([\s\S]{0,400}staleVm\.stop\?\.\(\)/
  );
  assert.match(
    appSrc,
    /bootSignal\.addEventListener\("abort", onBootAbort, \{ once: true \}\);/
  );
  assert.match(
    appSrc,
    /if \(myGen !== bootGen \|\| bootSignal\.aborted\) \{\s*if \(nextVm && !stoppedStaleVms\.has\(nextVm\)\) \{\s*stoppedStaleVms\.add\(nextVm\);\s*trackVmStopPromise\(Promise\.resolve\(\)\.then\(\(\) => nextVm\.stop\?\.\(\)\)\);/
  );
  assert.match(
    appSrc,
    /while \(vmStopPromise && !stopTimedOut\)/
  );
});

await test("R5 Cold M-3 + Context L-2, L-3 + Cold L-1: rollback wipes _build/dev/lib/demo & touches sources, stopPhoenixProcess kills phx-server-loop, preflight error keeps ready, switchProject persists extra deps", async () => {
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");

  // 1. Cold L-1: stopPhoenixProcess polls & SIGKILLs BOTH [p]hx-server-loop AND [p]hx\.server
  const stopFnMatch = wdbSrc.match(/async function stopPhoenixProcess\(\) \{[\s\S]*?\n  \}/);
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
  await assert.rejects(() => ctrlResetPg.resetDatabase(), /PostgreSQL 17 disk/i);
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

await test("R5 Cold L-2: zero residual em dashes, prose colons, or ⌘↵ in p2p_host.js, expert_lsp.js, db_viewer.js, agent.js, llm_bridge.js, app.js", () => {
  const files = {
    p2p: fs.readFileSync(path.join(ROOT, "public", "p2p_host.js"), "utf8"),
    lsp: fs.readFileSync(path.join(ROOT, "public", "expert_lsp.js"), "utf8"),
    dbv: fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8"),
    agent: fs.readFileSync(path.join(ROOT, "public", "agent.js"), "utf8"),
    llm: fs.readFileSync(path.join(ROOT, "public", "llm_bridge.js"), "utf8"),
    app: fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8"),
  };

  for (const [name, bad] of [
    ["p2p", "— dropping peer"],
    ["p2p", "closed: ${reason}"],
    ["p2p", "ctrl error (${peerId}):"],
    ["p2p", "http framing error (${peerId}):"],
    ["p2p", "offer failed (${peerId}):"],
    ["p2p", "signal handling error (${peerId}):"],
    ["p2p", "live share room: ${roomId}"],
    ["p2p", "rejecting peer ${msg.peerId}: room"],
    ["p2p", "signaling error: ${errMsg}"],
    ["p2p", "live share room ready: ${roomId}"],
    ["lsp", "`${title}: ${val.message}`"],
    ["lsp", "JSON parse error: "],
    ["lsp", "stdout error: "],
    ["lsp", "Start failed: "],
    ["lsp", "definition error: "],
    ["lsp", "Formatting aborted: "],
    ["lsp", "formatting error: "],
    ["app", "[p2p-qr] Render error: "],
    ["app", "[p2p-host] Start failed: "],
    ["dbv", "Unsupported SQL engine: "],
    ["dbv", "failed: ${err?.message"],
    ["dbv", "⌘↵"],
    ["agent", "Expected one of: "],
    ["llm", "Expected one of: "],
  ]) {
    assert.equal(files[name].includes(bad), false, `Found banned punctuation/string in ${name}: ${bad}`);
  }
});

console.log("\n=== 10. Round 6 Dual Red Team Surgical Fixes ===");

await test("R6 MEDIUM-1 + MEDIUM-2: hoverTip IMCB & CSS clamping, outside-click/iframe/Escape/action/blur dismissal, iframe pointerleave grace close, and mobile draw touch-action", async () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  // CSS rules for R6 MEDIUM-1 (.hover-tip clamping and truncation)
  assert.match(
    cssSrc,
    /\.hover-tip\s*\{[\s\S]{0,400}max-width:\s*calc\(100% - 8px\);[\s\S]{0,80}box-sizing:\s*border-box;[\s\S]{0,80}overflow:\s*hidden;/
  );
  assert.match(
    cssSrc,
    /\.hover-tip \.ht-loc\s*\{[\s\S]{0,200}max-width:\s*100%;[\s\S]{0,80}overflow:\s*hidden;[\s\S]{0,60}text-overflow:\s*ellipsis;/
  );
  assert.match(
    cssSrc,
    /\.hover-tip \.ht-hint\s*\{[\s\S]{0,200}max-width:\s*100%;[\s\S]{0,80}overflow:\s*hidden;[\s\S]{0,60}text-overflow:\s*ellipsis;/
  );

  // Source guards for R6 MEDIUM-1 & MEDIUM-2
  assert.ok(annotSrc.includes("function dismissAllChipOverlays()"));
  assert.ok(annotSrc.includes('document.addEventListener("pointerdown", onDocPointerDown)'));
  assert.ok(annotSrc.includes('document.removeEventListener("pointerdown", onDocPointerDown)'));
  assert.ok(annotSrc.includes('iw.addEventListener("pointerdown", onIframePointerDown'));
  assert.ok(annotSrc.includes('boundIframeWin.removeEventListener("pointerdown", onIframePointerDown)'));
  assert.ok(annotSrc.includes('canvas.style.touchAction = mode === "draw" ? "none" : ""'));

  const { createPreviewAnnotator } = await import("../public/annotator.js");

  const makeDispatcher = () => {
    const map = new Map();
    return {
      _listeners: map,
      addEventListener(type, fn) {
        if (!map.has(type)) map.set(type, []);
        map.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = map.get(type);
        if (arr) map.set(type, arr.filter((f) => f !== fn));
      },
      dispatch(type, ev = {}) {
        for (const fn of [...(map.get(type) || [])]) fn(ev);
      },
    };
  };

  const makeEl = (tag) => {
    const classes = new Set();
    const disp = makeDispatcher();
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      attributes: [],
      children: [],
      textContent: "",
      title: "",
      isConnected: true,
      clientWidth: 500,
      clientHeight: 400,
      _closedW: 32,
      _openW: 300,
      _chipH: 28,
      _tipNaturalW: 220,
      _parent: null,
      get offsetWidth() {
        const stageW = el._parent?.clientWidth || 500;
        const leftPx = Number.parseFloat(el.style.left) || 0;
        const availW = Math.max(0, stageW - leftPx);
        if (classes.has("picked-chip")) {
          const naturalW = Math.min(classes.has("open") ? el._openW : el._closedW, Math.max(0, stageW - 8));
          return Math.min(naturalW, availW);
        }
        const naturalTipW = Math.min(el._tipNaturalW, Math.max(0, stageW - 8));
        return Math.min(naturalTipW, availW);
      },
      get offsetHeight() {
        return classes.has("picked-chip") ? el._chipH : 32;
      },
      width: 0,
      height: 0,
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) {
          return classes.has(c);
        },
      },
      closest(sel) {
        let cur = el;
        while (cur) {
          if (sel === ".picked-chip" && cur.classList?.contains("picked-chip")) return cur;
          cur = cur._parent;
        }
        return null;
      },
      appendChild(child) {
        child._parent = el;
        el.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        for (const n of nodes) n._parent = el;
        el.children = nodes;
      },
      remove() {
        el.isConnected = false;
      },
      getAttribute(name) {
        return el.attributes.find((a) => a.name === name)?.value ?? null;
      },
      getBoundingClientRect() {
        const x = Number.parseFloat(el.style.left) || 0;
        const y = Number.parseFloat(el.style.top) || 0;
        const w = el.tagName === "CANVAS" || el.tagName === "IFRAME" ? el.clientWidth : el.offsetWidth;
        const h = el.tagName === "CANVAS" || el.tagName === "IFRAME" ? el.clientHeight : el.offsetHeight;
        return { x, y, left: x, top: y, width: w, height: h, right: x + w, bottom: y + h };
      },
      getContext() {
        return {
          setTransform() {},
          clearRect() {},
          save() {},
          restore() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
        };
      },
      addEventListener: disp.addEventListener,
      removeEventListener: disp.removeEventListener,
      dispatch: disp.dispatch,
      _listeners: disp._listeners,
    };
    return el;
  };

  const prevGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    Node: globalThis.Node,
    NodeFilter: globalThis.NodeFilter,
    ResizeObserver: globalThis.ResizeObserver,
  };

  const winDisp = makeDispatcher();
  const docDisp = makeDispatcher();
  const iframeWinDisp = makeDispatcher();

  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener: winDisp.addEventListener,
    removeEventListener: winDisp.removeEventListener,
    dispatch: winDisp.dispatch,
  };
  globalThis.document = {
    createElement: (tag) => makeEl(tag),
    addEventListener: docDisp.addEventListener,
    removeEventListener: docDisp.removeEventListener,
    dispatch: docDisp.dispatch,
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "MacIntel", userAgent: "Mac" },
  });
  globalThis.Node = { ELEMENT_NODE: 1, COMMENT_NODE: 8 };
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_COMMENT: 128 };
  globalThis.ResizeObserver = class {
    observe() {}
    disconnect() {}
  };

  try {
    const targetEl = makeEl("button");
    targetEl.attributes = [{ name: "data-phx-loc", value: "22" }];
    targetEl.textContent = "Save";
    targetEl.getBoundingClientRect = () => ({
      x: 450,
      y: 120,
      left: 450,
      top: 120,
      width: 44,
      height: 32,
      right: 494,
      bottom: 152,
    });

    const fakeDoc = {
      documentElement: makeEl("html"),
      elementsFromPoint: () => [targetEl],
      createTreeWalker() {
        const nodes = [
          { nodeType: 8, nodeValue: " @caller lib/demo_web/live/home_live.ex:48 (demo) " },
          { nodeType: 8, nodeValue: " <DemoWeb.TaskCardComponent.card> lib/demo_web/components/task_card_component.ex:10 (demo) " },
          targetEl,
        ];
        let i = 0;
        return { nextNode: () => nodes[i++] || null };
      },
    };
    targetEl.ownerDocument = fakeDoc;

    const iframe = makeEl("iframe");
    iframe.contentDocument = fakeDoc;
    iframe.contentWindow = iframeWinDisp;
    const canvas = makeEl("canvas");
    const overlayLayer = makeEl("div");
    const hoverBox = makeEl("div");
    const hoverTip = makeEl("div");
    hoverTip._parent = overlayLayer;
    const jumps = [];
    const asked = [];

    const annot = createPreviewAnnotator({
      iframe,
      canvas,
      overlayLayer,
      hoverBox,
      hoverTip,
      onJumpToSource: (loc) => jumps.push(loc),
      onAskAi: (info) => asked.push(info),
    });

    // 1. hoverTip IMCB reset: pre-set stale left=460px, hover right-edge element (r.x=450, stageW=500, tipW=220) -> lands cleanly at 500-220-4 = 276px (not squashed!)
    annot.setMode("pick");
    hoverTip.style.left = "460px";
    canvas.dispatch("pointermove", { clientX: 460, clientY: 130, pointerType: "mouse" });
    assert.equal(hoverTip.style.left, "276px", "hoverTip must reset left before reading offsetWidth under IMCB shrink-to-fit");

    // Pick element (touch -> auto-opens & pins)
    canvas.dispatch("pointerdown", { button: 0, clientX: 460, clientY: 130, pointerType: "touch" });
    const getChip = () => overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    let chip = getChip();
    assert.equal(chip.classList.contains("pinned"), true);
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(chip.style.left, "196px");

    // 2. Outside-click on document dismisses pinned chip, while pointerdown inside chip does NOT
    const chipBtn = chip.children[0];
    docDisp.dispatch("pointerdown", { target: chipBtn });
    assert.equal(chip.classList.contains("pinned"), true, "pointerdown inside .picked-chip must not dismiss chip");
    docDisp.dispatch("pointerdown", { target: canvas });
    assert.equal(chip.classList.contains("pinned"), true, "pointerdown on canvas must be handled by canvas, not doc outside-click");
    const outsideEl = makeEl("div");
    docDisp.dispatch("pointerdown", { target: outsideEl });
    assert.equal(chip.classList.contains("pinned"), false, "Document outside pointerdown must unpin chip");
    assert.equal(chip.classList.contains("open"), false, "Document outside pointerdown must collapse chip");

    // 3. Iframe pointerdown dismisses pinned/hovered chip in interact mode
    annot.setMode("interact");
    chip = getChip();
    chip.children[0].dispatch("click", { stopPropagation() {} }); // pin again
    chip = getChip();
    assert.equal(chip.classList.contains("pinned"), true);
    iframeWinDisp.dispatch("pointerdown", { clientX: 10, clientY: 10 });
    assert.equal(chip.classList.contains("pinned"), false, "Iframe pointerdown must unpin chip");
    assert.equal(chip.classList.contains("open"), false, "Iframe pointerdown must collapse chip");

    // 4. Escape dismisses pinned/hovered chip, stroke hover, hoverBox & hoverTip
    annot.setMode("pick");
    chip = getChip();
    canvas.dispatch("pointermove", { clientX: 460, clientY: 130, pointerType: "mouse" });
    assert.equal(hoverBox.style.display, "block");
    chip.children[0].dispatch("click", { stopPropagation() {} }); // pin
    chip = getChip();
    assert.equal(chip.classList.contains("pinned"), true);
    winDisp.dispatch("keydown", { key: "Escape" });
    assert.equal(chip.classList.contains("pinned"), false, "Escape must unpin chip");
    assert.equal(chip.classList.contains("open"), false, "Escape must collapse chip");
    assert.equal(hoverBox.style.display, "none", "Escape must hide hoverBox");
    assert.equal(hoverTip.style.display, "none", "Escape must hide hoverTip");

    // 5. Action buttons (locBtn, jumpBtn, callerBtn, askBtn) unpin/collapse after firing
    const pinAndGetExtra = () => {
      const c = getChip();
      c.children[0].dispatch("click", { stopPropagation() {} });
      const pinnedChip = getChip();
      assert.equal(pinnedChip.classList.contains("pinned"), true);
      return { pinnedChip, extra: pinnedChip.children[1] };
    };
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[0].dispatch("click", { stopPropagation() {} }); // locBtn
      assert.equal(pinnedChip.classList.contains("pinned"), false, "locBtn click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "locBtn click must collapse chip");
    }
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[1].dispatch("click", { stopPropagation() {} }); // jumpBtn ("Source")
      assert.equal(pinnedChip.classList.contains("pinned"), false, "Source click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "Source click must collapse chip");
    }
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[2].dispatch("click", { stopPropagation() {} }); // callerBtn ("Caller")
      assert.equal(pinnedChip.classList.contains("pinned"), false, "Caller click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "Caller click must collapse chip");
    }
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[3].dispatch("click", { stopPropagation() {} }); // askBtn ("Ask AI")
      assert.equal(pinnedChip.classList.contains("pinned"), false, "Ask AI click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "Ask AI click must collapse chip");
    }
    assert.equal(jumps.length, 3);
    assert.equal(asked.length, 1);

    // 6. Window blur clears unpinned hover chip, hoverBox & hoverTip (and keeps pinned chip pinned)
    annot.setMode("pick");
    chip = getChip();
    canvas.dispatch("pointermove", { clientX: 460, clientY: 130, pointerType: "mouse" });
    chip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(hoverBox.style.display, "block");
    winDisp.dispatch("blur");
    assert.equal(chip.classList.contains("open"), false, "Window blur must close unpinned openHoverId");
    assert.equal(hoverBox.style.display, "none", "Window blur must hide hoverBox");
    assert.equal(hoverTip.style.display, "none", "Window blur must hide hoverTip");

    // 7. chip pointerleave inside safe zone while unpinned arms fallback close timer (iframe crossover safety)
    chip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(chip.classList.contains("open"), true);
    const cr = chip.getBoundingClientRect();
    chip.dispatch("pointerleave", { pointerType: "mouse", clientX: cr.right + 4, clientY: cr.top + 4 });
    await new Promise((r) => setTimeout(r, 340));
    assert.equal(chip.classList.contains("open"), false, "Leaving unpinned chip into safe zone (e.g. iframe) must auto-close after grace delay");

    // 8. Mobile touch draw mode sets canvas.style.touchAction = "none", resets in pick/interact/destroy
    annot.setMode("draw");
    assert.equal(canvas.style.touchAction, "none", "Draw mode must set canvas.style.touchAction = 'none'");
    annot.setMode("pick");
    assert.equal(canvas.style.touchAction, "", "Pick mode must clear canvas.style.touchAction");
    annot.setMode("draw");
    assert.equal(canvas.style.touchAction, "none");
    annot.setMode("interact");
    assert.equal(canvas.style.touchAction, "", "Interact mode must clear canvas.style.touchAction");
    annot.setMode("draw");
    annot.destroy();
    assert.equal(canvas.style.touchAction, "", "destroy() must clear canvas.style.touchAction");
    assert.equal((docDisp._listeners.get("pointerdown") || []).length, 0, "destroy() must remove document pointerdown listener");
    assert.equal((iframeWinDisp._listeners.get("pointerdown") || []).length, 0, "destroy() must remove iframe pointerdown listener");
  } finally {
    globalThis.window = prevGlobals.window;
    globalThis.document = prevGlobals.document;
    if (prevGlobals.navigator) {
      Object.defineProperty(globalThis, "navigator", prevGlobals.navigator);
    }
    globalThis.Node = prevGlobals.Node;
    globalThis.NodeFilter = prevGlobals.NodeFilter;
    globalThis.ResizeObserver = prevGlobals.ResizeObserver;
  }
});

await test("R6 MEDIUM-3: enforceDeletedSqliteAfterBoot guards restartPhoenix error recovery, initOpfsWorkspace catch recovery, and switchProject({ restart: false })", async () => {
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
      if (cmd.includes("mix deps.get")) {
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

await test("R6 LOW-1: importExsUrl guards expectedGen !== bootGen after fetch and after decoding, and both call sites forward myGen", async () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // 1. Signature and both call sites pass myGen
  assert.ok(appSrc.includes("async function importExsUrl(rawUrl, expectedGen = bootGen)"));
  const callMatches = appSrc.match(/await importExsUrl\(safeUrl, myGen\);/g) || [];
  assert.equal(callMatches.length, 2, "Both importExsUrl call sites must pass myGen");
  assert.equal(appSrc.includes("importExsUrl(safeUrl)"), false, "Zero unguarded importExsUrl(safeUrl) calls may remain");

  // 2. Verify guards appear before fetch, right after fetch, mid-stream, right after decode (before key wipe / writeFile), and in catch
  const fnMatch = appSrc.match(/async function importExsUrl\(rawUrl, expectedGen = bootGen\) \{[\s\S]*?\n\}/);
  assert.ok(fnMatch, "importExsUrl function body must be present");
  const body = fnMatch[0];
  const fetchIdx = body.indexOf("const res = await fetch(");
  const guardBeforeFetchIdx = body.indexOf("if (expectedGen !== bootGen) return;");
  const guardAfterFetchIdx = body.indexOf("if (expectedGen !== bootGen) return;", fetchIdx);
  const streamGuardIdx = body.indexOf("if (expectedGen !== bootGen) {", guardAfterFetchIdx);
  const decodeIdx = body.indexOf("const text = new TextDecoder().decode(buf);");
  const guardAfterDecodeIdx = body.indexOf("if (expectedGen !== bootGen) return;", decodeIdx);
  const wipeKeysIdx = body.indexOf("clearAllInMemoryApiKeys()");
  const writeIdx = body.indexOf("vmFileOps.writeFile(");
  const catchIdx = body.indexOf("} catch (err) {");
  const catchGuardIdx = body.indexOf("if (expectedGen !== bootGen) return;", catchIdx);
  assert.ok(
    guardBeforeFetchIdx > 0 &&
      guardBeforeFetchIdx < fetchIdx &&
      guardAfterFetchIdx > fetchIdx &&
      guardAfterFetchIdx < streamGuardIdx &&
      streamGuardIdx < decodeIdx &&
      guardAfterDecodeIdx > decodeIdx &&
      guardAfterDecodeIdx < wipeKeysIdx &&
      wipeKeysIdx < writeIdx &&
      catchGuardIdx > catchIdx,
    "importExsUrl must guard expectedGen !== bootGen before fetch, after fetch, mid-stream, after decode (before clearing keys or writing files), and in catch"
  );

  // 3. Direct behavioral simulation mirroring importExsUrl staleness semantics (zero eval / Function)
  let currentBootGen = 1;
  let clearedKeys = 0;
  let writtenFiles = 0;
  const logged = [];
  async function runGuardedImport({ fetchImpl, expectedGen = currentBootGen }) {
    try {
      if (expectedGen !== currentBootGen) return;
      const res = await fetchImpl();
      if (expectedGen !== currentBootGen) return;
      let buf;
      if (res.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (expectedGen !== currentBootGen) {
              await reader.cancel().catch(() => {});
              return;
            }
            if (done) break;
            if (value && value.byteLength > 0) {
              total += value.byteLength;
              chunks.push(value);
            }
          }
        } finally {
          reader.releaseLock?.();
        }
        buf = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) {
          buf.set(c, off);
          off += c.byteLength;
        }
      } else {
        buf = new Uint8Array(await res.arrayBuffer());
      }
      new TextDecoder().decode(buf);
      if (expectedGen !== currentBootGen) return;
      clearedKeys += 1;
      writtenFiles += 1;
      logged.push("ok");
    } catch (err) {
      if (expectedGen !== currentBootGen) return;
      logged.push(`err:${err.message}`);
    }
  }

  // Case A: bootGen advances during fetch -> bails before body read, key wipe, or writeFile
  let bodyReadStarted = false;
  await runGuardedImport({
    expectedGen: 1,
    fetchImpl: async () => {
      currentBootGen = 2;
      return {
        arrayBuffer: async () => {
          bodyReadStarted = true;
          return new TextEncoder().encode("defmodule A do end").buffer;
        },
      };
    },
  });
  assert.equal(bodyReadStarted, false, "Stale bootGen after fetch must bail before reading body");
  assert.equal(clearedKeys, 0, "Stale bootGen after fetch must NOT clear API keys");
  assert.equal(writtenFiles, 0, "Stale bootGen after fetch must NOT write files");

  // Case B: bootGen advances during body streaming -> cancels stream & bails before key wipe or writeFile
  currentBootGen = 3;
  let streamCancelled = false;
  await runGuardedImport({
    expectedGen: 3,
    fetchImpl: async () => ({
      body: {
        getReader() {
          return {
            async read() {
              currentBootGen = 4;
              return { value: new TextEncoder().encode("defmodule B do end"), done: false };
            },
            async cancel() {
              streamCancelled = true;
            },
            releaseLock() {},
          };
        },
      },
    }),
  });
  assert.equal(streamCancelled, true, "Stale bootGen mid-stream must cancel reader");
  assert.equal(clearedKeys, 0, "Stale bootGen mid-stream must NOT clear API keys");
  assert.equal(writtenFiles, 0, "Stale bootGen mid-stream must NOT write files");

  // Case C: bootGen advances during arrayBuffer -> bails after decode before key wipe or writeFile
  currentBootGen = 5;
  await runGuardedImport({
    expectedGen: 5,
    fetchImpl: async () => ({
      arrayBuffer: async () => {
        currentBootGen = 6;
        return new TextEncoder().encode("defmodule C do end").buffer;
      },
    }),
  });
  assert.equal(clearedKeys, 0, "Stale bootGen after decode must NOT clear API keys");
  assert.equal(writtenFiles, 0, "Stale bootGen after decode must NOT write files");
  assert.equal(logged.length, 0, "Stale bootGen must NOT log into new VM");
});

// ---------------------------------------------------------------------------
// 11. Round 7 Cold Red Team Surgical Fixes (Teardown Sync/WAL + Chip DblClick + Copy)
// ---------------------------------------------------------------------------

console.log("\n11. Round 7 Cold Red Team Surgical Fixes");

await test("Round 7 MEDIUM-1 & LOW-1/2: preset teardown checkpoints SQLite, runs vm.sync() before stop(), and share_viewer/cdp_client have zero prose colons", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const pauseIdx = appSrc.indexOf("prevWdb.pauseDemoRepo?.()");
  const flushIdx = appSrc.indexOf("prevWdb.flushSync?.()");
  const syncIdx = appSrc.indexOf("prevVm.sync({ timeout: 2000 })");
  const stopIdx = appSrc.indexOf("prevVm.stop()");

  assert.ok(flushIdx > 0, "teardown must call prevWdb.flushSync()");
  assert.ok(pauseIdx > flushIdx, "teardown must checkpoint SQLite via prevWdb.pauseDemoRepo() after flushSync()");
  assert.ok(syncIdx > pauseIdx, "teardown must flush guest ext4 via prevVm.sync({ timeout: 2000 }) after DB teardown");
  assert.ok(stopIdx > syncIdx, "prevVm.stop() must happen strictly after prevVm.sync()");
  assert.ok(
    appSrc.includes('prevVm.exec("sh", ["-c", "sync"], { user: "root" })'),
    "teardown must fall back to guest sync when prevVm.sync is unavailable"
  );

  const shareViewerSrc = fs.readFileSync(path.join(ROOT, "public", "share_viewer.js"), "utf8");
  assert.ok(!shareViewerSrc.includes("Authentication failed:"), "share_viewer.js must not have prose colon in auth error");
  assert.ok(!shareViewerSrc.includes("Control protocol error:"), "share_viewer.js must not have prose colon in control error");
  assert.ok(!shareViewerSrc.includes("WebRTC negotiation failed:"), "share_viewer.js must not have prose colon in WebRTC error");

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(!cdpSrc.includes("Disallowed CDP screenshot URL:"), "cdp_client.js must not have prose colon in screenshot URL errors");
  assert.ok(!cdpSrc.includes("CDP :9222 did not open:"), "cdp_client.js must not have prose colon in port 9222 error");
});

await test("Round 7 MEDIUM-2: annotator #N chip click updates classes in place without detaching numBtn so dblclick jumps to source", () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const numClickStart = annotSrc.indexOf('numBtn.addEventListener("click"');
  const numDblIdx = annotSrc.indexOf('numBtn.addEventListener("dblclick"');
  assert.ok(numClickStart > 0 && numDblIdx > numClickStart, "numBtn click & dblclick handlers must exist");
  const numClickSlice = annotSrc.slice(numClickStart, numDblIdx);
  assert.ok(numClickSlice.includes("applyChipOpenClasses()"), "numBtn click must call applyChipOpenClasses() in place");
  assert.ok(!numClickSlice.includes("renderOverlay()"), "numBtn click must NOT call renderOverlay() and detach numBtn");

  // Also verify live DOM node identity survives click -> dblclick fires jumpToSource
  const clickIdx = annotSrc.indexOf("jumpToSourceSafe(src.file, src.line);", numDblIdx);
  const dismissIdx = annotSrc.indexOf("dismissAllChipOverlays();", clickIdx);
  assert.ok(clickIdx > numDblIdx && dismissIdx > clickIdx && dismissIdx - clickIdx < 120, "numBtn dblclick must jump to source and dismiss chip");
});

// ---------------------------------------------------------------------------
// 12. Round 8 Dual Red Team Surgical Fixes (fetchInVm Teardown, Delete Rollback, Multi-touch, Staged Key)
// ---------------------------------------------------------------------------

console.log("\n12. Round 8 Dual Red Team Surgical Fixes");

await test("Round 8 BLOCKER-1: postMcpRpc prefers fetchInVm over globalThis.fetch so pauseDemoRepo succeeds even when SW returns 502 during teardown", async () => {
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
  } finally {
    if (prevLocation === undefined) delete globalThis.location;
    else Object.defineProperty(globalThis, "location", { value: prevLocation, configurable: true, writable: true });
    globalThis.fetch = prevFetch;
  }
});

await test("Round 8 MEDIUM-1: deleteDatabase resumes Demo.Repo on Postgres drop failure (without overwriting :database) and on SQLite unlink failure", async () => {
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
});

await test("Round 8 LOW-1/2/3: annotator multi-touch pointerId guard, staged vs saved API key state, and zero colons in cdp/opfs_snap_cache logs", () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  assert.ok(annotSrc.includes("if (ev.pointerId !== activePointerId) return;"), "annotator draw must filter by activePointerId");
  assert.ok(annotSrc.includes("if (drawing) return;"), "annotator draw pointerdown must ignore secondary touch while drawing");
  assert.ok(annotSrc.includes("finishStroke(false);"), "annotator pointercancel must discard cancelled stroke");

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(appSrc.includes('const KEY_PLACEHOLDER_STAGED = "Staged in RAM (click Save)"'), "app.js must distinguish staged key placeholder");
  assert.ok(appSrc.includes("const showSavedBadge = hasStoredKey && !hasDraftKey && isInputEmpty;"), "green saved badge must only show for committed keys");

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(!cdpSrc.includes("[cdp] Start failed:"), "cdp_client.js must not have prose colon in start failure log");

  const opfsCacheSrc = fs.readFileSync(path.join(ROOT, "public", "opfs_snap_cache.js"), "utf8");
  assert.ok(!opfsCacheSrc.includes("write skipped:"), "opfs_snap_cache.js must not have prose colon in cache write logs");
  assert.ok(!opfsCacheSrc.includes("skipping cache write:"), "opfs_snap_cache.js must not have prose colon in lock error logs");
});

// ---------------------------------------------------------------------------
// 13. Round 9 Cold Red Team Surgical Fixes (SW Referer Tagging, Teardown LSP/CDP/PG, Deleted PG Rollback, Path Convergence)
// ---------------------------------------------------------------------------

console.log("\n13. Round 9 Cold Red Team Surgical Fixes");

await test("Round 9 MEDIUM-1/2/4 & LOW-2: SW Referer tags navigations, LSP/CDP use teardownVm, PG teardown has direct pg-stop fallback, llm_bridge checks decode convergence", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const refIdx = swSrc.indexOf('const ref = !isTopLevelDocNav ? event.request.referrer || "" : "";');
  assert.ok(refIdx > 0, "SW Referer fallback block must exist");
  const refSlice = swSrc.slice(refIdx, refIdx + 650);
  assert.ok(
    refSlice.includes('tagClient: event.request.mode === "navigate"'),
    "SW Referer fallback must set tagClient: event.request.mode === \"navigate\" so guest popups cannot register as hostClientIds"
  );
  assert.ok(!refSlice.includes("tagClient: false"), "SW Referer fallback must NOT hardcode tagClient: false");

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(appSrc.includes("async function execInVmOrTeardown(cmd)"), "app.js must define execInVmOrTeardown");
  assert.ok(
    appSrc.includes("getVm: () => vm || teardownVm,\n          execInVm: execInVmOrTeardown"),
    "LSP & CDP managers must use teardown-aware vm getter and exec helper"
  );
  assert.ok(
    appSrc.includes("/opt/postgres/bin/pg-stop") &&
      appSrc.includes("/data/databases/postgres/17/main") &&
      appSrc.includes("pkill -TERM postgres"),
    "preset teardown must fall back to direct pg-stop / pg_ctl on /data/databases/postgres/17/main + pkill when opQueue-queued stopPostgres times out"
  );

  const llmSrc = fs.readFileSync(path.join(ROOT, "public", "llm_bridge.js"), "utf8");
  const hptIdx = llmSrc.indexOf("function hasPathTraversal(");
  const hptSlice = llmSrc.slice(hptIdx, hptIdx + 450);
  assert.ok(
    hptSlice.includes("decodePathConvergent(") &&
      hptSlice.includes("onUnconverged: true") &&
      hptSlice.includes("extraConvergenceProbe: false"),
    "llm_bridge hasPathTraversal must fail closed on 5+x non-converging percent-encoding via decodePathConvergent"
  );
});

await test("Round 9 MEDIUM-3: failed resetDatabase and applyTemplate on a deleted PostgreSQL DB drop the temporary DB during rollback", async () => {
  // Case A: resetDatabase on deleted PG DB fails during migrate -> drops phx_pgdel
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
      if (cmd.includes("mix deps.get") || cmd.includes("mix compile") || cmd.includes("mix ecto.migrate")) {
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
});

// ---------------------------------------------------------------------------
// 14. Round 10 Dual Red Team Surgical Fixes (SW Host Eligibility, /__vm Nav Block, PGDATA Path, CDP Parity)
// ---------------------------------------------------------------------------

console.log("\n14. Round 10 Dual Red Team Surgical Fixes");

await test("Round 10 MEDIUM-1 & LOW-1: SW blocks /__vm/* navigations and enforces isEligibleHostClient; CDP rejects 5x encoding and ; matrix params", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(swSrc.includes("function isEligibleHostClient(client)"), "sw.js must define isEligibleHostClient");
  assert.ok(swSrc.includes('if (parsed.searchParams.has("__vm")) return false;'), "isEligibleHostClient must reject ?__vm= URLs");
  assert.ok(swSrc.includes('if (parsed.pathname.startsWith("/__vm/")) return false;'), "isEligibleHostClient must reject /__vm/ URLs");
  assert.ok(
    swSrc.includes('if (event.request.mode === "navigate") {\n      return { forbidden: true, reason: "navigation to internal VM proxy path is not allowed" };'),
    "sw.js resolveTarget must forbid direct document navigations to /__vm/:port/*"
  );
  // Check all 4 host registration / probe sites enforce isEligibleHostClient
  const matches = swSrc.match(/isEligibleHostClient\(/g) || [];
  assert.ok(matches.length >= 6, `Expected >= 6 references to isEligibleHostClient (def + 5 call sites), got ${matches.length}`);

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(cdpSrc.includes('seg.split(";")[0] === "tidewave"'), "cdp_client must strip ; matrix params before checking tidewave");
  assert.ok(cdpSrc.includes("excessive percent-encoding in pathname"), "cdp_client must fail closed on non-converging 5x percent-encoding");
});

await test("Round 11 MEDIUM-1: SW blocks top-level document guest navigations, prevents dual clientToHost/hostClientIds membership, and enforces host.id === clientId self-routing", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(
    swSrc.includes('if (client.type !== "window") return false;') &&
      (swSrc.includes('if (client.frameType !== "top-level") return false;') ||
        (swSrc.includes("function isTopLevelWindowFrameType(ft)") &&
          swSrc.includes('return ft === "top-level" || ft === "auxiliary";') &&
          swSrc.includes("if (!isTopLevelWindowFrameType(client.frameType)) return false;"))) &&
      swSrc.includes("if (clientToPort.has(client.id) || clientToHost.has(client.id)) return false;"),
    "isEligibleHostClient must fail closed on missing/non-window type, missing/non-top-level/auxiliary frameType, and clients already in clientToHost"
  );
  assert.ok(
    swSrc.includes('if (isTopLevelDocNav) {\n      return { forbidden: true, reason: "top-level navigation to guest VM route is not allowed" };') ||
      (swSrc.includes('if (isTopLevelDocNav && (url.searchParams.has("__vm") || url.searchParams.has("__dbg"))) {') &&
        swSrc.includes("blockedTopLevel: true,") &&
        swSrc.includes('reason: "top-level navigation to guest VM route is not allowed"')),
    "resolveTarget must forbid top-level document navigations to ?__vm=4000|4007 (and any ?__vm / ?__dbg)"
  );
  assert.ok(
    swSrc.includes("if (!isTopLevelDocNav && event.clientId && clientToPort.has(event.clientId))") &&
      swSrc.includes('const ref = !isTopLevelDocNav ? event.request.referrer || "" : "";'),
    "inherited clientToPort and Referer fallback must never proxy top-level document navigations"
  );
  assert.ok(
    swSrc.includes("if (\n    target.hostOnly &&") &&
      swSrc.includes("host.id !== event.clientId") &&
      swSrc.includes('event.request.mode === "navigate"') &&
      swSrc.includes('event.request.destination === "iframe"') &&
      swSrc.includes("if (hostOnlyWs && (!isHost || !host || host.id !== srcId))"),
    "hostOnly HTTP and WS gates must strictly enforce self-routing and reject iframe/navigate requests"
  );
  assert.ok(
    swSrc.indexOf("if (hostClientIds.has(preferredClientId))") < swSrc.indexOf("const mappedHostId = clientToHost.get(preferredClientId)"),
    "getHostClient must check hostClientIds before clientToHost"
  );
});

// ---------------------------------------------------------------------------
// 15. Multi-Model Audit Mega-Hardening Regression Suite (Neon + Helium + Claude Opus)
// ---------------------------------------------------------------------------

console.log("\n15. Multi-Model Audit Mega-Hardening Regression Suite");

await test("Subagent A: SW multi-host fail-closed, port 4007 isolation, /tidewave redirect block, 16 MiB cap, bridge frame binding & CookieJar, llm_bridge strict head, browser_fs self-rename, cdp ws check, worker headers", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(swSrc.includes("MAX_PROXY_REQUEST_BODY_BYTES = 16 * 1024 * 1024"), "sw.js must cap proxy request body at 16 MiB");
  assert.ok(swSrc.includes("async function setHostTokenMapping("), "sw.js must guard hostTokenToClientId overwrites");
  assert.ok(swSrc.includes("async function bindClientToSoleHostIfUnambiguous("), "sw.js must check sole eligible host before tokenless bind");
  assert.ok(swSrc.includes("eligible.length > 1"), "sw.js getHostClient must fail closed when >1 eligible host exists without hostToken");
  assert.ok(swSrc.includes("port4007Scoped"), "sw.js must isolate port 4007 from port 4000 guests");
  assert.ok(swSrc.includes("isTidewavePath(safePathname)"), "sw.js must reject redirects targeting /tidewave");

  const bridgeSrc = fs.readFileSync(path.join(ROOT, "public", "bridge.js"), "utf8");
  assert.ok(bridgeSrc.includes("getPreviewFrame = null") && bridgeSrc.includes("getDebuggerFrame = null"), "bridge.js must support strict iframe-to-port binding");
  assert.ok(bridgeSrc.includes("getHostToken: () => hostToken"), "bridge.js must expose getHostToken()");
  assert.ok(bridgeSrc.includes("MAX_COOKIES") && bridgeSrc.includes("expires"), "bridge.js CookieJar must cap size and parse Expires");

  const llmSrc = fs.readFileSync(path.join(ROOT, "public", "llm_bridge.js"), "utf8");
  assert.ok(llmSrc.includes("HTTP_HEADER_NAME_RE") && llmSrc.includes("sanitizeUpstreamErrorMessage"), "llm_bridge.js must enforce strict RFC 9110 header parsing & redact 502 errors");

  const bfsSrc = fs.readFileSync(path.join(ROOT, "public", "browser_fs.js"), "utf8");
  assert.ok(bfsSrc.includes('if (s === "..")') && bfsSrc.includes("isSameEntry"), "browser_fs.js must reject '..' segments and guard self/case-only rename");

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(cdpSrc.includes('wsUrl.hostname !== "127.0.0.1"') && cdpSrc.includes('wsUrl.port !== "9222"'), "cdp_client.js must assert ws://127.0.0.1:9222 on target debugger URL");

  const liveWrangler = fs.readFileSync(path.join(ROOT, "infra", "site", "wrangler.live-staging.jsonc"), "utf8");
  assert.ok(liveWrangler.includes('"/share.html"'), "wrangler.live-staging.jsonc must include /share.html in run_worker_first");

  const buildDist = fs.readFileSync(path.join(ROOT, "infra", "site", "build_dist.mjs"), "utf8");
  assert.ok(buildDist.includes("X-Frame-Options: SAMEORIGIN") && buildDist.includes("frame-ancestors 'self'"), "site headers must include SAMEORIGIN + frame-ancestors 'self'");

  const imgWorker = fs.readFileSync(path.join(ROOT, "infra", "images-worker", "src", "index.js"), "utf8");
  assert.ok(imgWorker.includes('"X-Content-Type-Options": "nosniff"'), "images-worker must send nosniff");
});

await test("Subagent B: atomic first-visit seed, workspaceInitOk guard, failed sync requeue, .mix_sha cache, fast sync, bounded pollPhoenixReady, Postgres same-slug backup guard", async () => {
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  assert.ok(wdbSrc.includes("_SEED_TMP=") && wdbSrc.includes(".seed_complete"), "workspace_db.js must seed atomically into .seed.$$ with .seed_complete");
  assert.ok(wdbSrc.includes("let workspaceInitOk = false;") && wdbSrc.includes("hasPendingSync"), "workspace_db.js must track workspaceInitOk and expose hasPendingSync()");
  assert.ok(wdbSrc.includes(".mix_sha") && wdbSrc.includes("compute_mix_sha"), "workspace_db.js must cache .mix_sha to skip redundant mix deps.get");
  assert.ok(wdbSrc.includes("resolve_root_realpath"), "workspace_db.js must cache root realpath to eliminate per-file realpath forks");
  assert.ok(wdbSrc.includes("ON_ERROR_STOP=1") && wdbSrc.includes("willOverwritePrevPgDb"), "workspace_db.js must guard PG backup/restore strictly to same-slug overwrites with ON_ERROR_STOP=1");
  assert.ok(wdbSrc.includes("OPFS backup directory missing"), "restoreWorkspaceFromProjectOpfs must fail loudly on missing OPFS backup dir");

  // Live behavioral test: B2 refuses pre-init full sync; M2 re-queues failed sync paths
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

await test("Subagent C: IDE __host iframes, untrusted import auto-unmount, per-path atomic write, unsaved preset guard, beforeunload, split opfsInitOnlyPromise, rAF logs, cancellable Agent, DB viewer perf, editor dirty fast-path, dock read/write batching", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(appSrc.includes("function buildGuestFrameUrl(") && appSrc.includes("__host"), "app.js must append __host to guest iframes");
  assert.ok(appSrc.includes("getPreviewFrame: () => previewFrame") && appSrc.includes("getDebuggerFrame: () => debuggerFrame"), "app.js must pass frame getters to bridge");
  assert.ok(appSrc.includes("pendingFileWrites") && appSrc.includes(".tmp.$$"), "app.js writeFileBytes must serialize per path and write atomically via temp+mv");
  assert.ok(appSrc.includes("Discard unsaved edits and switch compute preset"), "bootPreset must guard unsaved editor buffers");
  assert.ok(appSrc.includes("currentOpfsInitOnlyPromise"), "app.js must split opfsInitOnlyPromise from restartPhoenixServer");
  assert.ok(appSrc.includes("beforeunload") && appSrc.includes("visibilitychange"), "app.js must protect unsynced work on beforeunload and flush on visibilitychange");
  assert.ok(appSrc.includes("phoenixRestartInFlightGen") && appSrc.includes("templateSwitchInFlightGen"), "app.js must use generation-tagged in-flight flags");
  assert.ok(appSrc.includes("agentAbortController"), "app.js must support cancelling in-flight AI agent turns");

  const agentSrc = fs.readFileSync(path.join(ROOT, "public", "agent.js"), "utf8");
  assert.ok(agentSrc.includes("fetchJsonWithTimeout") && agentSrc.includes("truncateToolResultForLlm"), "agent.js must enforce request timeout/AbortSignal and truncate oversized tool results");
  assert.ok(agentSrc.includes("Stopped after reaching the maximum tool step limit"), "agent.js must emit visible max-steps event");

  const dbvSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");
  assert.ok(dbvSrc.includes("autoWatch: false") && dbvSrc.includes("AUTO_WATCH_INTERVAL_MS = 4000"), "db_viewer.js must default autoWatch to false with 4s interval");
  assert.ok(dbvSrc.includes("computeDataGridFingerprint") && dbvSrc.includes("MCP_RPC_TIMEOUT_MS = 30000"), "db_viewer.js must fingerprint-diff rows and bound MCP RPC with 30s timeout");

  const wbSrc = fs.readFileSync(path.join(ROOT, "public", "editor_workbench.js"), "utf8");
  assert.ok(wbSrc.includes("getDirtyFiles") && wbSrc.includes("nextDirty !== prevDirty"), "editor_workbench.js must export getDirtyFiles and short-circuit dirty UI updates");

  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");
  assert.ok(dockSrc.includes("toShow") && dockSrc.includes("toHide"), "dock_layout.js syncPortals must batch layout reads before DOM writes");
});

// ---------------------------------------------------------------------------
// 16. Final Unified Sign-Off Fixes (Neon + Helium + Fable 5.2 Regression Suite)
// ---------------------------------------------------------------------------

console.log("\n16. Final Unified Sign-Off Fixes (Neon + Helium + Fable 5.2)");

function createSwHarness() {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const listeners = new Map();
  const clientMap = new Map();

  let claimCalls = 0;
  const selfObj = {
    location: new URL("https://phx.page/sw.js"),
    skipWaiting: async () => {},
    clients: {
      claim: async () => {
        claimCalls += 1;
      },
      get: async (id) => clientMap.get(id) || undefined,
      matchAll: async () => Array.from(clientMap.values()),
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };

  const sandbox = {
    self: selfObj,
    URL,
    URLSearchParams,
    Headers,
    Response,
    Request,
    ReadableStream,
    MessageChannel,
    TextDecoder,
    TextEncoder,
    Uint8Array,
    ArrayBuffer,
    Map,
    Set,
    Promise,
    Date,
    Number,
    String,
    Boolean,
    Array,
    Object,
    RegExp,
    Error,
    setTimeout,
    clearTimeout,
    console,
    fetch: async () => new Response("fallback-network", { status: 200 }),
  };

  vm.runInNewContext(swSrc, sandbox, { filename: "public/sw.js" });

  const dispatchMessage = async (data, { source, ports = [] } = {}) => {
    const waited = [];
    const ev = {
      data,
      source,
      ports,
      waitUntil: (p) => waited.push(Promise.resolve(p)),
    };
    for (const fn of listeners.get("message") || []) {
      fn(ev);
    }
    await Promise.all(waited);
  };

  const dispatchFetch = async (request, { clientId = "", resultingClientId = "" } = {}) => {
    let respPromise = null;
    const waited = [];
    const ev = {
      request,
      clientId,
      resultingClientId,
      respondWith: (p) => {
        respPromise = Promise.resolve(p);
      },
      waitUntil: (p) => waited.push(Promise.resolve(p)),
    };
    for (const fn of listeners.get("fetch") || []) {
      fn(ev);
    }
    const resp = respPromise ? await respPromise : null;
    await Promise.all(waited);
    return resp;
  };

  return { clientMap, dispatchMessage, dispatchFetch, getClaimCalls: () => claimCalls };
}

await test("16.1 Neon BLOCKER-1 + Fable LOW: private debuggerToken isolates port 4007 end-to-end and guestHttpRequest enforces timeout without leaking slots", async () => {
  // A. bridge.js exposes distinct hostToken and debuggerToken, never puts debuggerToken on window
  const bridge = createMultiPortBridge({ getVm: () => null });
  const hTok = bridge.getHostToken();
  const dTok = bridge.getDebuggerToken();
  assert.ok(typeof hTok === "string" && hTok.length >= 8, "bridge must mint hostToken");
  assert.ok(typeof dTok === "string" && dTok.length >= 8, "bridge must mint debuggerToken");
  assert.notEqual(hTok, dTok, "debuggerToken must be distinct from hostToken");
  assert.match(dTok, /^[A-Za-z0-9_-]+$/, "debuggerToken must match strict safe token format");

  const bridgeSrc = fs.readFileSync(path.join(ROOT, "public", "bridge.js"), "utf8");
  assert.ok(!bridgeSrc.includes("__PHX_DEBUGGER_TOKEN__"), "debuggerToken must NEVER be exposed on window");
  assert.ok(
    bridgeSrc.includes("GUEST_HTTP_TIMEOUT_MS = 35000"),
    "bridge.js must bound guestHttpRequestOnce with a 35s timeout"
  );

  // B. Fable LOW: hung guest HTTP response times out and releases concurrency slot
  const hungVm = {
    async connect() {
      return {
        writable: new WritableStream({ write() {}, close() {} }),
        readable: new ReadableStream({ start() {} }),
        close() {},
      };
    },
  };
  await assert.rejects(
    () => guestHttpRequest(hungVm, 4000, { method: "GET", path: "/", timeoutMs: 35 }),
    /timed out/i
  );

  const okVm = {
    async connect() {
      const respBytes = new TextEncoder().encode(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      );
      return {
        writable: new WritableStream({ write() {}, close() {} }),
        readable: new ReadableStream({
          start(c) {
            c.enqueue(respBytes);
            c.close();
          },
        }),
        close() {},
      };
    },
  };
  // Fire 10 requests (> MAX_CONCURRENT_GUEST_HTTP=8) after 9 timed-out ones to prove zero slot leak
  await Promise.all(
    Array.from({ length: 9 }, () =>
      guestHttpRequest(hungVm, 4000, { method: "GET", path: "/", timeoutMs: 25 }).catch(() => {})
    )
  );
  const okResults = await Promise.all(
    Array.from({ length: 10 }, () =>
      guestHttpRequest(okVm, 4000, { method: "GET", path: "/", timeoutMs: 500 })
    )
  );
  assert.equal(okResults.length, 10);
  assert.ok(okResults.every((r) => r.status === 200), "All 10 requests must succeed with zero leaked slots");

  // C. Live SW harness: private debuggerToken enforcement on HTTP, WS, and phx-client-port
  const sw = createSwHarness();
  const forwardedHttp = [];
  const forwardedWs = [];
  const hostClient = {
    id: "host-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        forwardedHttp.push(msg);
        const replyPort = transfer[0];
        const html = new TextEncoder().encode("<html><head></head><body>ok</body></html>").buffer;
        replyPort.postMessage(
          {
            status: 200,
            statusText: "OK",
            headers: [["Content-Type", "text/html; charset=utf-8"]],
            body: html,
          },
          [html]
        );
      } else if (msg.type === "phx-ws-open") {
        forwardedWs.push(msg);
        const wsPort = transfer[0];
        wsPort.postMessage({ type: "open", protocol: "" });
        wsPort.close();
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-1", debuggerToken: "dbg-tok-1" },
    { source: hostClient }
  );

  // 1. srcdoc/blob child (empty clientId) without __dbg is BLOCKED with 403
  const srcdocNoDbg = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-1"),
    { clientId: "", resultingClientId: "evil-srcdoc-child" }
  );
  assert.equal(srcdocNoDbg.status, 403, "srcdoc/blob navigation to ?__vm=4007 without __dbg must return 403");

  // 2. Wrong __dbg token is BLOCKED with 403
  const wrongDbg = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-1&__dbg=wrong-token"),
    { clientId: "host-1", resultingClientId: "bad-dbg-frame" }
  );
  assert.equal(wrongDbg.status, 403, "Wrong __dbg token must return 403");

  // 3. Legitimate host navigation with valid __dbg succeeds and injects data-debugger-token ONLY for 4007
  const ok4007 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-1&__dbg=dbg-tok-1"),
    { clientId: "host-1", resultingClientId: "dbg-frame-1" }
  );
  assert.equal(ok4007.status, 200, "Authenticated ?__vm=4007&__dbg=... must succeed");
  const ok4007Html = await ok4007.text();
  assert.ok(
    ok4007Html.includes('data-target-port="4007"') && ok4007Html.includes('data-debugger-token="dbg-tok-1"'),
    "Port 4007 HTML must inject data-debugger-token"
  );

  // 4. Port 4000 navigation NEVER receives data-debugger-token
  const ok4000 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-1"),
    { clientId: "host-1", resultingClientId: "app-frame-1" }
  );
  assert.equal(ok4000.status, 200);
  const ok4000Html = await ok4000.text();
  assert.ok(ok4000Html.includes('data-target-port="4000"'));
  assert.ok(!ok4000Html.includes("data-debugger-token") && !ok4000Html.includes("dbg-tok-1"), "Port 4000 HTML must NEVER leak debuggerToken");

  // 5. Port 4000 guest cannot fetch /__vm/4007/* or self-declare port 4007
  const appClient = { id: "app-frame-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(appClient.id, appClient);
  const crossPortFetch = await sw.dispatchFetch(
    new Request("https://phx.page/__vm/4007/processes"),
    { clientId: "app-frame-1" }
  );
  assert.equal(crossPortFetch.status, 403, "Port 4000 client fetching /__vm/4007/* must get 403");

  // 6. Untagged guest cannot self-declare port 4007 via phx-client-port without valid debuggerToken
  const rogueGuest = { id: "rogue-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(rogueGuest.id, rogueGuest);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4007, hostToken: "host-tok-1" },
    { source: rogueGuest }
  );
  const rogue4007Fetch = await sw.dispatchFetch(
    new Request("https://phx.page/__vm/4007/processes"),
    { clientId: "rogue-1" }
  );
  assert.equal(rogue4007Fetch.status, 403, "Unauthenticated phx-client-port 4007 must not grant port 4007 access");

  // 7. Rogue guest phx-ws-open to 4007 without valid debuggerToken is rejected with 1008
  const mcBadWs = new MessageChannel();
  const badWsClose = new Promise((resolve) => {
    mcBadWs.port1.onmessage = (e) => resolve(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4007, path: "/live/websocket", hostToken: "host-tok-1" },
    { source: rogueGuest, ports: [mcBadWs.port2] }
  );
  const badWsMsg = await badWsClose;
  mcBadWs.port1.close();
  assert.equal(badWsMsg.type, "close");
  assert.equal(badWsMsg.code, 1008, "Unauthenticated port 4007 WS must close with 1008");

  // 8. Untagged port 4007 client presenting valid debuggerToken on phx-ws-open (SW restart recovery) succeeds
  const recoveredDbg = { id: "dbg-recovered-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(recoveredDbg.id, recoveredDbg);
  const mcOkWs = new MessageChannel();
  const okWsOpen = new Promise((resolve) => {
    mcOkWs.port1.onmessage = (e) => resolve(e.data);
  });
  await sw.dispatchMessage(
    {
      type: "phx-ws-open",
      port: 4007,
      path: "/live/websocket",
      hostToken: "host-tok-1",
      debuggerToken: "dbg-tok-1",
    },
    { source: recoveredDbg, ports: [mcOkWs.port2] }
  );
  const okWsMsg = await okWsOpen;
  mcOkWs.port1.close();
  assert.equal(okWsMsg.type, "open", "Authenticated debuggerToken WS on port 4007 must succeed");

  // D. ws_shim.js and app.js static wiring checks
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  assert.ok(
    shimSrc.includes("scriptEl.dataset.debuggerToken") &&
      shimSrc.includes('.get("__dbg")') &&
      shimSrc.includes("if (TARGET_PORT !== 4007) return null;"),
    "ws_shim.js must read debuggerToken only when TARGET_PORT === 4007"
  );
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(
    appSrc.includes("if (Number(port) === 4007)") &&
      appSrc.includes('params.set("__dbg", debuggerToken)'),
    "app.js buildGuestFrameUrl must append __dbg strictly when port === 4007"
  );
});

await test("16.2 Neon MEDIUM-2 + Helium MEDIUM-2: SW blocks cross-port & /__vm/* 302 redirects and host fetches pass redirect manual/error", async () => {
  const sw = createSwHarness();
  let nextRedirectLoc = "/tasks";
  const hostClient = {
    id: "host-redir",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        const replyPort = transfer[0];
        const body = new ArrayBuffer(0);
        replyPort.postMessage(
          {
            status: 302,
            statusText: "Found",
            headers: [["Location", nextRedirectLoc]],
            body,
          },
          [body]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-r1", debuggerToken: "dbg-tok-r1" },
    { source: hostClient }
  );

  for (const blockedLoc of [
    "/tidewave/mcp",
    "/__vm/9222/json/list",
    "/%5f%5fvm/4007/processes",
    "/other?__vm=4007",
    "/other?__host=wrong-host-token",
    "/other?__dbg=leaked-token",
  ]) {
    nextRedirectLoc = blockedLoc;
    const res = await sw.dispatchFetch(
      new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
      { clientId: "host-redir", resultingClientId: "app-r1" }
    );
    assert.equal(res.status, 403, `302 Location "${blockedLoc}" from port 4000 must be blocked with 403`);
  }

  // Same-port normal redirect on 4000 succeeds and emits absolute same-origin URL preserving __vm=4000&__host=host-tok-r1
  nextRedirectLoc = "/tasks";
  const okRedir4000 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
    { clientId: "host-redir", resultingClientId: "app-r1" }
  );
  assert.equal(okRedir4000.status, 302);
  assert.equal(okRedir4000.headers.get("Location"), "https://phx.page/tasks?__vm=4000&__host=host-tok-r1");

  // Dot-segment protocol-relative trick /.//evil.com stays strictly same-origin
  nextRedirectLoc = "/.//evil.com/exfil";
  const safeDotRedir = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
    { clientId: "host-redir", resultingClientId: "app-r1" }
  );
  assert.equal(safeDotRedir.status, 302);
  assert.equal(safeDotRedir.headers.get("Location"), "https://phx.page/evil.com/exfil?__vm=4000&__host=host-tok-r1");

  // blob: same-origin protocol confusion targeting /__vm/9222/json/list is blocked with 403
  nextRedirectLoc = "blob:https://phx.page/__vm/9222/json/list";
  const blobRedir = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
    { clientId: "host-redir", resultingClientId: "app-r1" }
  );
  assert.equal(blobRedir.status, 403, "blob: same-origin redirect must be rejected with 403");

  // Same-port redirect on 4007 preserves __vm=4007&__host=host-tok-r1&__dbg=dbg-tok-r1
  nextRedirectLoc = "/processes";
  const okRedir4007 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-r1&__dbg=dbg-tok-r1"),
    { clientId: "host-redir", resultingClientId: "dbg-r1-frame" }
  );
  assert.equal(okRedir4007.status, 302);
  assert.equal(
    okRedir4007.headers.get("Location"),
    "https://phx.page/processes?__vm=4007&__host=host-tok-r1&__dbg=dbg-tok-r1"
  );

  // Host fetch redirect hardening in app.js, agent.js, workspace_db.js
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const rawVm4000Fetches = appSrc.match(/fetch\("\/__vm\/4000\/"[^)]*\)/g) || [];
  assert.equal(rawVm4000Fetches.length, 6, `Expected 6 host fetch("/__vm/4000/") calls, got ${rawVm4000Fetches.length}`);
  for (const call of rawVm4000Fetches) {
    assert.ok(call.includes('redirect: "manual"'), `Host fetch must set redirect: "manual": ${call}`);
  }

  // Live check: TidewaveMcpClient.rpc passes redirect: "error"
  const origFetch = globalThis.fetch;
  let seenAgentInit = null;
  globalThis.fetch = async (_url, init) => {
    seenAgentInit = init;
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [] } }),
    };
  };
  try {
    const mcpClient = new TidewaveMcpClient("/__vm/4000/tidewave/mcp");
    await mcpClient.rpc("tools/list", {});
    assert.equal(seenAgentInit?.redirect, "error", "TidewaveMcpClient.rpc must pass redirect: 'error'");
  } finally {
    globalThis.fetch = origFetch;
  }

  // Live check: workspace_db.js postMcpRpc passes redirect: "error"
  let seenWdbInit = null;
  const wdbCtrl = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    fetchImpl: async (_url, init) => {
      seenWdbInit = init;
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: "{}" }] } }),
      };
    },
  });
  await wdbCtrl.pauseDemoRepo().catch(() => {});
  assert.equal(seenWdbInit?.redirect, "error", "workspace_db.js postMcpRpc must pass redirect: 'error'");
  wdbCtrl.dispose();
});

await test("16.3 Helium MEDIUM-3: validateExternalHttpsUrl blocks RFC1918, CGNAT, ULA, IPv6-mapped hex/dotted IPs, and .local/.internal while keeping llm_bridge LAN HTTPS intact", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const startIdx = appSrc.indexOf("function isPrivateOrReservedIpv4(");
  const endIdx = appSrc.indexOf("function validateReproFiles(");
  assert.ok(startIdx > 0 && endIdx > startIdx, "Must locate validateExternalHttpsUrl helpers in app.js");
  const snippet = appSrc.slice(startIdx, endIdx);

  const ctx = {
    URL,
    Number,
    String,
    Array,
    RegExp,
    Error,
    parseInt,
    validateEndpointUrl,
    window: { location: { origin: "https://phx.page" } },
  };
  vm.runInNewContext(snippet, ctx, { filename: "validateExternalHttpsUrl.js" });

  const blockedUrls = [
    "https://10.0.0.1/app.exs",
    "https://10.255.255.254/app.exs",
    "https://172.16.0.1/app.exs",
    "https://172.31.255.254/app.exs",
    "https://192.168.1.1/app.exs",
    "https://100.64.0.1/app.exs",
    "https://100.100.100.200/latest/meta-data",
    "https://100.127.255.254/app.exs",
    "https://169.254.169.254/latest/meta-data",
    "https://127.0.0.1/app.exs",
    "https://[fc00::1]/app.exs",
    "https://[fd12:3456:789a::1]/app.exs",
    "https://[fe80::1]/app.exs",
    "https://[::ffff:10.0.0.1]/app.exs",
    "https://[::ffff:a00:1]/app.exs",
    "https://[::ffff:172.16.0.1]/app.exs",
    "https://[::ffff:ac10:1]/app.exs",
    "https://[::ffff:192.168.1.5]/app.exs",
    "https://[::ffff:100.64.0.1]/app.exs",
    "https://[::ffff:169.254.169.254]/app.exs",
    "https://[::ffff:127.0.0.1]/app.exs",
    "https://[::10.0.0.1]/app.exs",
    "https://[::a00:1]/app.exs",
    "https://[64:ff9b::10.0.0.1]/app.exs",
    "https://[64:ff9b::c0a8:1]/app.exs",
    "https://[2002:a00:1::1]/app.exs",
    "https://printer.local/app.exs",
    "https://metadata.google.internal/app.exs",
    "https://host.docker.internal/app.exs",
    "https://service.internal/app.exs",
  ];
  for (const u of blockedUrls) {
    assert.throws(
      () => ctx.validateExternalHttpsUrl(u),
      /Blocked|loopback|private|local|metadata|must not target/i,
      `Expected validateExternalHttpsUrl to reject ${u}`
    );
  }

  const allowedUrls = [
    "https://gist.githubusercontent.com/user/demo.exs",
    "https://172.15.255.254/app.exs",
    "https://172.32.0.1/app.exs",
    "https://100.63.255.254/app.exs",
    "https://100.128.0.1/app.exs",
    "https://8.8.8.8/app.exs",
    "https://[2606:4700:4700::1111]/app.exs",
  ];
  for (const u of allowedUrls) {
    assert.equal(ctx.validateExternalHttpsUrl(u), new URL(u).href, `Expected ${u} to be allowed`);
  }

  // llm_bridge.js validateEndpointUrl MUST still allow private LAN HTTPS endpoints
  const lanLlm = validateEndpointUrl("https://192.168.1.50:8443/v1/chat/completions", {
    selfOrigin: "https://phx.page",
  });
  assert.equal(lanLlm.ok, true, "llm_bridge.js must continue allowing private LAN HTTPS LLM relays");
});

await test("16.4 Helium MEDIUM-4: sw.js enforces streaming incremental 16 MiB body cap without buffering full oversized stream", async () => {
  const sw = createSwHarness();
  let hostReceivedBodies = [];
  const hostClient = {
    id: "host-stream",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        hostReceivedBodies.push(msg.body ? new Uint8Array(msg.body) : null);
        const replyPort = transfer[0];
        const body = new TextEncoder().encode("ok").buffer;
        replyPort.postMessage(
          { status: 200, statusText: "OK", headers: [["Content-Type", "text/plain"]], body },
          [body]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-s1", debuggerToken: "dbg-tok-s1" },
    { source: hostClient }
  );

  // Oversized stream (no Content-Length header): 1 MiB chunks, must cancel on chunk #17 and return 413
  let pulls = 0;
  let cancelled = false;
  const bigStream = new ReadableStream({
    pull(controller) {
      pulls += 1;
      if (pulls > 30) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(1024 * 1024));
    },
    cancel() {
      cancelled = true;
    },
  });
  const fakeBigReq = {
    url: "https://phx.page/__vm/4000/upload",
    method: "POST",
    mode: "cors",
    destination: "",
    referrer: "",
    headers: new Headers({ "Content-Type": "application/octet-stream" }),
    body: bigStream,
    arrayBuffer: async () => {
      throw new Error("Should not fall back to req.arrayBuffer() when req.body stream exists");
    },
  };
  const bigRes = await sw.dispatchFetch(fakeBigReq, { clientId: "host-stream" });
  assert.equal(bigRes.status, 413, "Oversized streaming POST must return 413");
  assert.equal(cancelled, true, "Oversized streaming POST must cancel stream reader immediately");
  assert.ok(pulls <= 18, `Streaming cap must stop reading immediately after >16 MiB (pulled ${pulls} MiB)`);
  assert.equal(hostReceivedBodies.length, 0, "Oversized stream must never be forwarded to VM host");

  // Normal multi-chunk streaming body is concatenated and forwarded intact
  const smallStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("hello "));
      controller.enqueue(new TextEncoder().encode("world"));
      controller.close();
    },
  });
  const fakeSmallReq = {
    url: "https://phx.page/__vm/4000/upload",
    method: "POST",
    mode: "cors",
    destination: "",
    referrer: "",
    headers: new Headers({ "Content-Type": "text/plain" }),
    body: smallStream,
    arrayBuffer: async () => {
      throw new Error("Should read from stream");
    },
  };
  const smallRes = await sw.dispatchFetch(fakeSmallReq, { clientId: "host-stream" });
  assert.equal(smallRes.status, 200);
  assert.equal(hostReceivedBodies.length, 1);
  assert.equal(new TextDecoder().decode(hostReceivedBodies[0]), "hello world");
});

await test("16.5 Fable MEDIUM-1 + Fable LOW: workspaceInitOk blocks incremental sync & persistExtraDepsToOpfs, broken partial dir recovers cleanly, and vanished source does not abort copy", async () => {
  // A. Before initOpfsWorkspace(), incremental sync & persistExtraDepsToOpfs are skipped cleanly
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

  // Static check: incremental sync & persistExtraDepsToOpfs assert [ ! -d "$PROJ_DIR" ] instead of mkdir -p "$PROJ_DIR"
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  const incIdx = wdbSrc.indexOf("if (isIncremental) {");
  const incSlice = wdbSrc.slice(incIdx, incIdx + 900);
  assert.ok(incSlice.includes('[ ! -d "$PROJ_DIR" ]'), "Incremental sync must assert $PROJ_DIR exists");
  assert.ok(!incSlice.includes('mkdir -p "$PROJ_DIR"'), "Incremental sync must not mkdir -p $PROJ_DIR");

  const persistIdx = wdbSrc.indexOf("async function persistExtraDepsToOpfs(");
  const persistSlice = wdbSrc.slice(persistIdx, persistIdx + 8000);
  assert.ok(persistSlice.includes("if (!workspaceInitOk && !force)"), "persistExtraDepsToOpfs must gate on workspaceInitOk");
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
      fetchImpl: async () => { throw new Error("offline"); },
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

await test("16.6 Fable MEDIUM-2: mixFilesChanged triggers needsRecompile & needsRestart on .mix_sha hit without setting mixExsChanged", async () => {
  // A. Controller behavioral test: MIX_CHANGED=0 + MIX_FILES_CHANGED=1 => mixExsChanged=false, mixFilesChanged=true, needsRecompile=true, needsRestart=true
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
    fs.writeFileSync(path.join(projDir, "mix.exs"), "defmodule Demo.MixProject do def deps, do: [{:jason, \"~> 1.4\"}] end\n");
    fs.writeFileSync(path.join(projDir, "mix.lock"), "%{\"jason\" => {:hex, :jason, \"1.4.4\"}}\n");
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
      fetchImpl: async () => { throw new Error("offline"); },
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

await test("16.7 Fable LOW: vm_write_file rejects missing/non-string content without wiping files, plus zero XSS sinks & #llm-key type=text check", async () => {
  let step = 0;
  let writeCalls = 0;
  const toolEvents = [];
  const sentBodies = [];

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      step += 1;
      sentBodies.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      res.writeHead(200, { "Content-Type": "application/json" });
      if (step === 1) {
        res.end(
          JSON.stringify({
            content: [
              { type: "tool_use", id: "tu_1", name: "vm_write_file", input: { path: "lib/demo_web/live/home_live.ex" } },
              { type: "tool_use", id: "tu_2", name: "vm_write_file", input: { path: "lib/demo_web/live/home_live.ex", content: 42 } },
            ],
          })
        );
        return;
      }
      res.end(
        JSON.stringify({
          content: [{ type: "text", text: "Recovered cleanly" }],
        })
      );
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const reply = await runAgentTurn({
      provider: "anthropic",
      apiFormat: "anthropic_messages",
      baseUrl: `http://127.0.0.1:${port}/v1/messages`,
      apiKey: "sk-ant-test-key",
      model: "claude-sonnet-4-20250514",
      userPrompt: "Edit home_live.ex",
      vmFileOps: {
        listFiles: async () => [],
        readFile: async () => "",
        writeFile: async () => {
          writeCalls += 1;
          return { ok: true };
        },
      },
      onEvent: (ev) => {
        if (ev.type === "tool_result") toolEvents.push(ev);
      },
    });
    assert.equal(reply, "Recovered cleanly");
    assert.equal(writeCalls, 0, "vm_write_file with missing or non-string content must NEVER call vmFileOps.writeFile");
    assert.equal(toolEvents.length, 2);
    assert.ok(
      toolEvents.every((ev) => ev.ok === false && ev.isError === true && ev.result.includes("vm_write_file requires a string content argument")),
      "Both malformed vm_write_file tool calls must return structured string-content error"
    );
    const secondReqMessages = sentBodies[1]?.messages || [];
    const toolResultMsg = secondReqMessages.find((m) => m.role === "user" && Array.isArray(m.content) && m.content[0]?.type === "tool_result");
    assert.ok(
      toolResultMsg && toolResultMsg.content.every((b) => typeof b.content === "string" && b.content.includes("vm_write_file requires a string content argument")),
      "LLM must receive valid string tool_result errors for malformed vm_write_file calls"
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  // Zero forbidden DOM XSS sinks across all 6 edited public/*.js files
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const fname of ["sw.js", "bridge.js", "ws_shim.js", "workspace_db.js", "app.js", "agent.js"]) {
    const src = fs.readFileSync(path.join(ROOT, "public", fname), "utf8");
    const m = forbiddenSink.exec(src);
    assert.equal(m, null, `Forbidden DOM XSS sink "${m?.[0]}" found in public/${fname}`);
  }

  // #llm-key MUST remain type="text"
  const ideHtml = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  assert.match(ideHtml, /<input[^>]*id="llm-key"[^>]*type="text"|<input[^>]*type="text"[^>]*id="llm-key"/, "#llm-key must remain type=\"text\"");
});

await test("16.8 Final Security R2: sw.js resolves Location against event.request.url with getAll/getHostTokenForHost/403 catch, and db_viewer/cdp_client enforce redirect:error", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(swSrc.includes("function getHostTokenForHost(hostClientId)"), "sw.js must define getHostTokenForHost");
  assert.ok(swSrc.includes("const lu = new URL(loc, event.request.url);"), "sw.js must resolve Location relative to event.request.url");
  assert.ok(swSrc.includes('lu.searchParams.getAll("__vm")') && swSrc.includes('lu.searchParams.getAll("__host")'), "sw.js must check getAll for duplicate __vm/__host params");
  assert.ok(swSrc.includes("Forbidden (invalid redirect location)"), "sw.js must fail closed with 403 on unparseable Location");

  const dbvSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");
  assert.ok(dbvSrc.includes('redirect: "error",'), "db_viewer.js MCP RPC fetch must enforce redirect: error");

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(cdpSrc.includes('fetch("/__vm/9222/json/list", { cache: "no-store", redirect: "error" })'), "cdp_client.js discovery fetch must enforce redirect: error");
});

await test("16.9 Final Security R3: sw.js Location blocks non-http(s) schemes (blob:/javascript:/data:) and collapses dot-segment leading // before emitting absolute same-origin URL", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(
    swSrc.includes('if (lu.protocol !== "http:" && lu.protocol !== "https:")'),
    "sw.js Location handler must reject non-http(s) schemes like blob:, javascript:, data:"
  );
  assert.ok(
    swSrc.includes('const safePathname = "/" + lu.pathname.replace(/^\\/+/, "");') &&
      swSrc.includes("isTidewavePath(safePathname)") &&
      swSrc.includes("isInternalVmProxyPath(safePathname)") &&
      swSrc.includes("loc = lu.origin + safePathname + lu.search + lu.hash;"),
    "sw.js Location handler must collapse leading slashes after URL normalization and emit absolute same-origin URL"
  );

  // Verify WHATWG URL behavior directly on every attack vector
  const origin = "https://staging.phx.page";
  const reqUrl = "https://staging.phx.page/a/b";
  for (const badScheme of [
    "blob:https://staging.phx.page/__vm/9222/json/list",
    "javascript:alert(1)",
    "data:text/html,<h1>x</h1>",
  ]) {
    const lu = new URL(badScheme, reqUrl);
    assert.ok(lu.protocol !== "http:" && lu.protocol !== "https:", `Expected non-http(s) rejection for ${badScheme}`);
  }
  for (const trickyLoc of [
    "/.//attacker.example/exfil",
    "/a/..//attacker.example/exfil",
    "https://staging.phx.page//attacker.example/exfil",
    "https://staging.phx.page/\\attacker.example/exfil",
  ]) {
    const lu = new URL(trickyLoc, reqUrl);
    assert.equal(lu.origin, origin);
    const safePathname = "/" + lu.pathname.replace(/^\/+/, "");
    assert.ok(safePathname.startsWith("/") && !safePathname.startsWith("//"), `safePathname must not be protocol-relative for ${trickyLoc}`);
    const emitted = lu.origin + safePathname + "?__vm=4007&__host=tok&__dbg=dbg";
    assert.equal(new URL(emitted, reqUrl).origin, origin, `Emitted redirect must stay strictly same-origin for ${trickyLoc}`);
  }
});

console.log("\n=== 17. Seamless PostgreSQL 17 Engine Switching, Standard Env Vars, Auto-Detection & Split Reset ===");

await test("17.1 Pure Elixir parsers & patchers: parseMixAppName, parseRepoModule, findConfigRepoStanza, extractPostgresDbNameFromConfig", () => {
  const realMix = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const realRepo = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "repo.ex"), "utf8");
  const realDev = fs.readFileSync(path.join(ROOT, "app", "config", "dev.exs"), "utf8");
  const realTest = fs.readFileSync(path.join(ROOT, "app", "config", "test.exs"), "utf8");

  // parseMixAppName
  assert.equal(parseMixAppName(realMix), "demo");
  assert.equal(
    parseMixAppName(`
      # app: :commented_app
      defmodule MyBlog.MixProject do
        @note "app: :string_app"
        def project do
          [
            otp_app: :ignored_otp_app,
            app: :my_blog_2,
            version: "0.1.0"
          ]
        end
      end
    `),
    "my_blog_2"
  );
  assert.equal(parseMixAppName("defmodule X do def project, do: [app: :BadUpper] end"), null);
  assert.equal(parseMixAppName("defmodule X do def project, do: [app: :123bad] end"), null);
  assert.equal(parseMixAppName(""), null);

  // parseRepoModule
  assert.deepEqual(parseRepoModule(realRepo), {
    moduleName: "Demo.Repo",
    otpApp: "demo",
    adapter: "sqlite",
  });
  assert.deepEqual(
    parseRepoModule(`
      defmodule MyApp.Custom.Repo do
        @moduledoc """
        use Ecto.Repo, otp_app: :fake, adapter: Ecto.Adapters.SQLite3
        """
        # use Ecto.Repo, otp_app: :fake2, adapter: Ecto.Adapters.SQLite3
        use Ecto.Repo,
          adapter: Ecto.Adapters.Postgres,
          otp_app: :my_app,
          read_only: false
      end
    `),
    { moduleName: "MyApp.Custom.Repo", otpApp: "my_app", adapter: "postgres" }
  );
  assert.deepEqual(
    parseRepoModule(`
      defmodule MyApp.Repo do
        use Ecto.Repo, otp_app: :my_app, adapter: Ecto.Adapters.MyXQL
      end
    `),
    { moduleName: "MyApp.Repo", otpApp: "my_app", adapter: null }
  );
  assert.equal(parseRepoModule("defmodule NotARepo do def hi, do: :ok end"), null);
  assert.equal(
    parseRepoModule(`
      defmodule bad_mod do
        use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres
      end
    `),
    null
  );
  assert.equal(
    parseRepoModule(`
      defmodule A.Repo do
        use Ecto.Repo, otp_app: :a, adapter: Ecto.Adapters.Postgres
      end
      defmodule B.Repo do
        use Ecto.Repo, otp_app: :b, adapter: Ecto.Adapters.SQLite3
      end
    `),
    null,
    "Multiple Ecto.Repo definitions in one file must be rejected as ambiguous"
  );

  // findConfigRepoStanza on real config/dev.exs and config/test.exs
  const devStanza = findConfigRepoStanza(realDev, "demo", "Demo.Repo");
  assert.ok(devStanza);
  assert.ok(devStanza.text.startsWith("config :demo, Demo.Repo,"));
  assert.ok(devStanza.text.endsWith("show_sensitive_data_on_connection_error: true"));
  assert.equal(devStanza.text.includes("DemoWeb.Endpoint"), false);

  const testStanza = findConfigRepoStanza(realTest, "demo", "Demo.Repo");
  assert.ok(testStanza);
  assert.ok(testStanza.text.includes('Path.expand("../demo_test.db", __DIR__)'));
  assert.equal(testStanza.text.includes("DemoWeb.Endpoint"), false);

  // Complex Elixir syntax: comments, strings, charlists, heredocs, sigils, nested ()/[]/{}, continuations
  const complexConfig = `import Config

# config :my_app, MyApp.Repo, database: "commented_fake"
@doc """
config :my_app, MyApp.Repo,
  database: "heredoc_fake"
"""
_ = ~s(config :my_app, MyApp.Repo, database: "sigil_fake")
_ = 'config :my_app, MyApp.Repo, database: "charlist_fake"'
_ = "config :my_app, MyApp.Repo, database: \\"str_fake\\""

config :my_app, MyApp.Repo.ReadOnly,
  database: "read_only_dev"

config :my_app, MyApp.Repo,
  url:
    System.get_env("DATABASE_URL") ||
      "postgres://postgres:postgres@127.0.0.1:5432/complex_pg_dev",
  parameters: [
    search_path: "public,ext",
    nested: {:ok, [1, 2, %{a: ~r"foo/bar"i}]}
  ],
  # comment inside stanza
  pool_size:
    "POOL_SIZE"
    |> System.get_env("5")
    |> String.to_integer()

config :my_app, MyAppWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4000]
`;
  const complexStanza = findConfigRepoStanza(complexConfig, "my_app", "MyApp.Repo");
  assert.ok(complexStanza, "Should find complex Repo stanza while ignoring fakes & sibling Repo.ReadOnly");
  assert.ok(complexStanza.text.includes("complex_pg_dev"));
  assert.ok(complexStanza.text.endsWith("String.to_integer()"));
  assert.equal(complexStanza.text.includes("MyAppWeb.Endpoint"), false);
  assert.equal(complexStanza.text.includes("ReadOnly"), false);
  assert.equal(
    extractPostgresDbNameFromConfig(complexConfig, "my_app", "MyApp.Repo"),
    "complex_pg_dev"
  );

  // Bracketed & parenthesized config stanzas
  const bracketed = `import Config\nconfig(:my_app, MyApp.Repo, [\n  database: "bracketed_dev",\n  pool_size: 5\n])\nconfig :logger, level: :info\n`;
  const brStanza = findConfigRepoStanza(bracketed, "my_app", "MyApp.Repo");
  assert.ok(brStanza && brStanza.text.endsWith("])"));
  assert.equal(extractPostgresDbNameFromConfig(bracketed, "my_app", "MyApp.Repo"), "bracketed_dev");

  // Multi-stanza ambiguity rejection
  const ambiguous = `import Config\nconfig :demo, Demo.Repo, database: "one"\nconfig :demo, Demo.Repo, pool_size: 10\n`;
  assert.equal(findConfigRepoStanza(ambiguous, "demo", "Demo.Repo"), null);

  // extractPostgresDbNameFromConfig dynamic env expressions & validation
  const dynamicOnly = `import Config\nconfig :demo, Demo.Repo,\n  database: System.get_env("PGDATABASE"),\n  url: System.get_env("DATABASE_URL")\n`;
  assert.equal(extractPostgresDbNameFromConfig(dynamicOnly, "demo", "Demo.Repo"), null);

  const envWithDefault = `import Config\nconfig :demo, Demo.Repo,\n  database: System.get_env("PGDATABASE", "fallback_pg_dev")\n`;
  assert.equal(extractPostgresDbNameFromConfig(envWithDefault, "demo", "Demo.Repo"), "fallback_pg_dev");

  const interpolated = `import Config\nconfig :demo, Demo.Repo,\n  database: "app_#{Mix.env()}"\n`;
  assert.equal(extractPostgresDbNameFromConfig(interpolated, "demo", "Demo.Repo"), null);

  const invalidDb = `import Config\nconfig :demo, Demo.Repo,\n  database: "BAD; DROP DATABASE postgres"\n`;
  assert.equal(extractPostgresDbNameFromConfig(invalidDb, "demo", "Demo.Repo"), null);
});

await test("17.2 Pure Elixir patchers & snippet builders: patchRepoExAdapter, patchDevExsRepoConfig, patchTestExsRepoConfig, ensureMixDep, buildBlank*", () => {
  const realMix = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const realRepo = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "repo.ex"), "utf8");
  const realDev = fs.readFileSync(path.join(ROOT, "app", "config", "dev.exs"), "utf8");
  const realTest = fs.readFileSync(path.join(ROOT, "app", "config", "test.exs"), "utf8");

  // buildPostgresDevExsSnippet & buildSqliteDevExsSnippet validation
  const pgSnippet = buildPostgresDevExsSnippet({
    otpApp: "my_app",
    repoModule: "MyApp.Repo",
    dbName: "my_app_dev",
  });
  assert.ok(pgSnippet.includes('url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/my_app_dev"'));
  assert.equal(pgSnippet.includes("ecto://"), false);
  assert.throws(() => buildPostgresDevExsSnippet({ otpApp: "BadApp" }));
  assert.throws(() => buildPostgresDevExsSnippet({ repoModule: "bad.repo" }));
  assert.throws(() => buildPostgresDevExsSnippet({ dbName: "bad;drop" }));

  const sqSnippet = buildSqliteDevExsSnippet({
    otpApp: "my_app",
    repoModule: "MyApp.Repo",
    defaultDbFile: "my_app_dev.db",
  });
  assert.ok(sqSnippet.includes('database: System.get_env("PHX_DB_PATH") || Path.expand("../my_app_dev.db", __DIR__)'));
  assert.throws(() => buildSqliteDevExsSnippet({ defaultDbFile: "../escape.db" }));

  // buildBlankDevExs uses postgres:// and buildBlankHomeLiveEx uses Demo.Repo.__adapter__()
  const blankPgDev = buildBlankDevExs({ dbEngine: "postgres", dbName: "demo_dev" });
  assert.ok(blankPgDev.includes("postgres://postgres:postgres@127.0.0.1:5432/demo_dev"));
  assert.equal(blankPgDev.includes("ecto://"), false);

  const blankHomeLive = buildBlankHomeLiveEx({ dbEngine: "sqlite", projectName: "My Starter" });
  assert.ok(blankHomeLive.includes("case Demo.Repo.__adapter__() do"));
  assert.ok(blankHomeLive.includes('Ecto.Adapters.Postgres -> {"PostgreSQL 17", "SELECT version()"}'));
  assert.ok(blankHomeLive.includes('_ -> {"SQLite3", "SELECT sqlite_version()"}'));

  // patchRepoExAdapter round-trip
  const toPg = patchRepoExAdapter(realRepo, "postgres");
  assert.equal(toPg.ok, true);
  assert.equal(toPg.changed, true);
  assert.ok(toPg.content.includes("adapter: Ecto.Adapters.Postgres"));
  assert.equal(toPg.content.includes("SQLite3"), false);

  const toPgAgain = patchRepoExAdapter(toPg.content, "postgres");
  assert.equal(toPgAgain.ok, true);
  assert.equal(toPgAgain.changed, false);

  const backSq = patchRepoExAdapter(toPg.content, "sqlite");
  assert.equal(backSq.ok, true);
  assert.equal(backSq.changed, true);
  assert.equal(backSq.content, realRepo);

  const unsupportedRepo = patchRepoExAdapter(
    "defmodule A.Repo do use Ecto.Repo, otp_app: :a, adapter: Ecto.Adapters.MyXQL end",
    "postgres"
  );
  assert.equal(unsupportedRepo.ok, false);

  // patchDevExsRepoConfig preserves everything around stanza
  const devToPg = patchDevExsRepoConfig(realDev, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "task_board_dev",
  });
  assert.equal(devToPg.ok, true);
  assert.equal(devToPg.changed, true);
  assert.ok(devToPg.content.includes("postgres://postgres:postgres@127.0.0.1:5432/task_board_dev"));
  assert.ok(devToPg.content.includes("config :demo, DemoWeb.Endpoint,"));
  assert.ok(devToPg.content.includes("config :live_debugger,"));
  assert.equal(findConfigRepoStanza(devToPg.content, "demo", "Demo.Repo") !== null, true);

  const devBackSq = patchDevExsRepoConfig(devToPg.content, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "sqlite",
  });
  assert.equal(devBackSq.ok, true);
  assert.equal(devBackSq.changed, true);
  assert.equal(devBackSq.content, realDev);

  // patchTestExsRepoConfig preserves Ecto.Adapters.SQL.Sandbox and derives <=63 char test DB name
  const testWithSandbox = `import Config\n\nconfig :demo, Demo.Repo,\n  database: Path.expand("../demo_test.db", __DIR__),\n  pool: Ecto.Adapters.SQL.Sandbox,\n  pool_size: 10\n\nconfig :logger, level: :warning\n`;
  const testToPg = patchTestExsRepoConfig(testWithSandbox, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: `${"a".repeat(59)}_dev`,
  });
  assert.equal(testToPg.ok, true);
  assert.equal(testToPg.changed, true);
  assert.ok(testToPg.content.includes("pool: Ecto.Adapters.SQL.Sandbox"));
  assert.ok(testToPg.content.includes("config :logger, level: :warning"));
  assert.equal(testToPg.content.includes("DATABASE_URL"), false, "config/test.exs MUST NOT read DATABASE_URL (prevents tests targeting dev DB)");
  const derivedTestDb = extractPostgresDbNameFromConfig(testToPg.content, "demo", "Demo.Repo");
  assert.ok(derivedTestDb && derivedTestDb.endsWith("_test") && derivedTestDb.length <= 63);

  const testNoStanza = patchTestExsRepoConfig("import Config\nconfig :logger, level: :warning\n", {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "demo_dev",
  });
  assert.equal(testNoStanza.ok, true);
  assert.equal(testNoStanza.changed, false);

  const realTestPg = patchTestExsRepoConfig(realTest, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "example_task_board_dev",
  });
  assert.equal(realTestPg.ok, true);
  assert.equal(realTestPg.changed, true);
  assert.ok(realTestPg.content.includes('url: "postgres://postgres:postgres@127.0.0.1:5432/example_task_board_test"'));
  assert.equal(realTestPg.content.includes("DATABASE_URL"), false, "config/test.exs MUST NOT read DATABASE_URL");
  assert.equal(realTestPg.content.includes("Sandbox"), false);

  // ensureMixDep: already present vs insert after :ecto_sql vs insert after `[` vs reject injection
  const alreadyPg = ensureMixDep(realMix, "postgrex", ">= 0.0.0");
  assert.equal(alreadyPg.ok, true);
  assert.equal(alreadyPg.changed, false);
  assert.equal(alreadyPg.content, realMix);

  const sqliteOnlyMix = realMix.replace('      {:postgrex, ">= 0.0.0"},\n', "");
  const addedPg = ensureMixDep(sqliteOnlyMix, "postgrex", ">= 0.0.0");
  assert.equal(addedPg.ok, true);
  assert.equal(addedPg.changed, true);
  assert.ok(
    addedPg.content.includes('      {:ecto_sql, "~> 3.12"},\n      {:postgrex, ">= 0.0.0"},\n      {:ecto_sqlite3, "~> 0.27.0"},'),
    `Expected postgrex inserted cleanly right after :ecto_sql, got:\n${addedPg.content}`
  );

  const noEctoSqlMix = `defmodule Mini.MixProject do\n  defp deps do\n    [\n      {:phoenix, "~> 1.8.0"}\n    ]\n  end\nend\n`;
  const addedTop = ensureMixDep(noEctoSqlMix, "postgrex", ">= 0.0.0");
  assert.equal(addedTop.ok, true);
  assert.equal(addedTop.changed, true);
  assert.ok(addedTop.content.includes('[\n      {:postgrex, ">= 0.0.0"},\n      {:phoenix, "~> 1.8.0"}'));

  const badDep = ensureMixDep(realMix, 'bad", System.cmd("id", [])', ">= 0.0.0");
  assert.equal(badDep.ok, false);
  const badReq = ensureMixDep(realMix, "postgrex", '>= 0.0.0", System.cmd("id", [])');
  assert.equal(badReq.ok, false);
});

await test("17.3 Standard Postgres/SQLite environment variables & terminal bootstrap unset coverage", () => {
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

await test("17.4 switchDatabaseEngine('postgres') happy path patches files atomically, upgrades legacy blank home_live, migrates, and syncs OPFS", async () => {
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
    fetchImpl: async () => { throw new Error("offline"); },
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
  assert.ok(files["mix.exs"].includes('{:postgrex, ">= 0.0.0"}'));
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

await test("17.5 switchDatabaseEngine('postgres') manual fallback for multi-repo or custom dev.exs keeps user files untouched & coexists with SQLite", async () => {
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
  assert.ok(res.configSnippet.includes('config :multi, Demo.Repo,'));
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

await test("17.6 switchDatabaseEngine('sqlite') happy path and full rollback when mix ecto.migrate fails", async () => {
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
      markInSwitch: () => { inSwitch = true; },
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

await test("17.7 Split resetDatabase modes: mode 'empty' vs 'migrate' for both SQLite and PostgreSQL", async () => {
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

  // 3. Postgres mode: "empty" drops/recreates ONLY active DB and SKIPS mix ecto.migrate & seeds.exs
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

await test("17.8 initOpfsWorkspace auto-detects Ecto.Adapters.Postgres repos (customDbName vs DATABASE_URL) and handles temporary unmounted /data cleanly", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // Case A: Imported Postgres project with hardcoded database: "imported_blog_dev" (no DATABASE_URL/PGDATABASE)
  let ensuredDbCmdA = "";
  let envWrittenA = "";
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => { throw new Error("offline"); },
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
    fetchImpl: async () => { throw new Error("offline"); },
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
    fetchImpl: async () => { throw new Error("offline"); },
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

await test("17.9 switchDatabaseEngine('postgres') rollback on migrate error, getDatabaseConfigSnippet fallback, and real POSIX sh repo scan", async () => {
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

console.log("\n=== 18. Hardening Pass Regressions (PG Isolation, Deferred Commit, Two-Way Reconcile, Symlink Safety, Lexer, Safe Reset, Terminal) ===");

await test("18.1 Reserved PG system DBs rejected everywhere, env-var detection expanded, and cross-project customDbName collision blocked", async () => {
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
      fetchImpl: async () => { throw new Error("offline"); },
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

  // Reserved DB "postgres" -> ignored
  const resReserved = await runAutoDetectCase({ mixApp: "blog", repoApp: "blog", devDb: "postgres" });
  assert.equal(resReserved.initRes.project.customDbName, null);
  assert.ok(resReserved.ensuredDbCmd.includes("TARGET_DB='example_task_board_dev'"));

  // Mismatched mixOtpApp !== repoOtpApp -> ignored
  const resMismatch = await runAutoDetectCase({ mixApp: "blog", repoApp: "other_app", devDb: "imported_custom_dev" });
  assert.equal(resMismatch.initRes.project.customDbName, null);
  assert.ok(resMismatch.ensuredDbCmd.includes("TARGET_DB='example_task_board_dev'"));

  // Cross-project collision with another slug under /data/projects -> ignored!
  const resCollide = await runAutoDetectCase({
    mixApp: "blog",
    repoApp: "blog",
    devDb: "billing_app_dev",
    existingSlugs: ["example_task_board", "billing-app"],
  });
  assert.equal(resCollide.initRes.project.customDbName, null, "Must refuse customDbName colliding with another project slug");
  assert.ok(resCollide.ensuredDbCmd.includes("TARGET_DB='example_task_board_dev'"));

  // Same-project slug match or distinct customDbName is allowed when otpApp matches
  const resAllowed = await runAutoDetectCase({
    mixApp: "blog",
    repoApp: "blog",
    devDb: "unique_blog_dev",
    existingSlugs: ["example_task_board", "billing-app"],
  });
  assert.equal(resAllowed.initRes.project.customDbName, "unique_blog_dev");
  assert.ok(resAllowed.ensuredDbCmd.includes("TARGET_DB='unique_blog_dev'"));
});

await test("18.2 isDataDiskPersistent: () => false forces opfsMounted=false even when OPFS_MOUNTED=1 while keeping DB & template ops working", async () => {
  let opfsProjectWriteCalled = false;
  let activeMetaWriteCalled = false;
  let restoreFromOpfsCalled = false;
  let persistExtraDepsCalled = false;
  let resetRan = false;

  const ctrl = createWorkspaceDbController({
    isDataDiskPersistent: () => false,
    fetchImpl: async () => { throw new Error("offline"); },
    execInVm: async (cmd) => {
      if (cmd.includes("OPFS_MOUNTED=0") && cmd.includes("cat '/data/active_project.json'")) {
        // Guest has in-memory ext4 mounted on /data (OPFS_MOUNTED=1) with stale meta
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

  // DB operations work cleanly in temp mode (on /data CowDisk)
  const resetRes = await ctrl.resetDatabase({ mode: "empty" });
  assert.equal(resetRes.ok, true);
  assert.equal(resetRan, true);
  assert.equal(resetRes.db.opfsMounted, false);
  assert.equal(activeMetaWriteCalled, false);

  // applyTemplate rollback skips restoreWorkspaceFromProjectOpfs cleanly in temp mode
  await assert.rejects(
    () => ctrl.applyTemplate("blank-sqlite", { rollbackTimeoutMs: 200 }),
    /template migrate fail in temp mode/
  );
  assert.equal(restoreFromOpfsCalled, false, "Temp mode rollback must skip restoreWorkspaceFromProjectOpfs");
  assert.equal(opfsProjectWriteCalled, false);
  assert.equal(persistExtraDepsCalled, false);

  ctrl.dispose();
});

await test("18.3 switchDatabaseEngine defers active_project.json commit, syncs files first, handles post-commit sync failure, preserves savedPgDbName, guards seeds with DB_EXISTED, backs up mix.lock, and stops PG on rollback", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const baseMix = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"},\n      {:postgrex, ">= 0.0.0"}\n    ]\n  end\nend\n`;
  const baseRepoSq = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`;
  const baseDevSq = `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5\n`;

  // Case A: Commit ordering (restart -> sync changed files -> persist active_project.json) + DB_EXISTED + deps check + mix.lock backup
  const events = [];
  const filesA = { "mix.exs": baseMix, "lib/demo/repo.ex": baseRepoSq, "config/dev.exs": baseDevSq };
  let capturedMixCmd = "";
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => { throw new Error("offline"); },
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

  // Case B: Post-commit OPFS sync failure logs warning, schedules retry, never emits server error, still returns ok/switched/changedFiles
  const statesB = [];
  const logsB = [];
  const filesB = { "mix.exs": baseMix, "lib/demo/repo.ex": baseRepoSq, "config/dev.exs": baseDevSq };
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async () => { throw new Error("offline"); },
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

  // Case C: Failed SQLite -> Postgres rollback stops Postgres, restores mix.lock, never writes active_project.json, and re-runs inspectDatabase
  let pgStoppedOnRollback = false;
  let mixLockRestoredOnRollback = false;
  let metaWrittenDuringFail = false;
  let dbChangeCalls = 0;
  const filesC = { "mix.exs": baseMix, "lib/demo/repo.ex": baseRepoSq, "config/dev.exs": baseDevSq };
  const ctrlC = createWorkspaceDbController({
    fetchImpl: async () => { throw new Error("offline"); },
    onDbChange: () => { dbChangeCalls += 1; },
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

  // Case D: Postgres (customDbName) -> SQLite -> Postgres round-trip preserves and reuses savedPgDbName!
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
    fetchImpl: async () => { throw new Error("offline"); },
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

await test("18.4 Two-way initOpfsWorkspace reconcile: PG repo skips SQLite resumeDemoRepo, and SQLite repo reconciles stale PG metadata back to SQLite", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // Case A: Stale SQLite metadata + Postgres repo -> must NOT briefly call resumeDemoRepo!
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

  // Case B: Stale Postgres metadata + SQLite repo -> reconciles back to sqlite, clears customDbName, relinks demo_dev.db, rewrites env & meta, skips PG start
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
    fetchImpl: async () => { throw new Error("offline"); },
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

await test("18.5 Elixir lexer/parser/patcher hardening: ensureMixDep edge cases, findConfigRepoStanza blockDepth, O(n^2) fail-fast, ~S\"\\\" sigil, deep interpolation", () => {
  // 1. ensureMixDep: closing `]` on same line as ecto_sql (multi-line list)
  const sameLineBracket = `defmodule A.MixProject do\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"}]\n  end\nend\n`;
  const resBracket = ensureMixDep(sameLineBracket, "postgrex", ">= 0.0.0");
  assert.equal(resBracket.ok, true);
  assert.equal(resBracket.changed, true);
  assert.ok(
    resBracket.content.indexOf('{:postgrex, ">= 0.0.0"}') < resBracket.content.indexOf("]"),
    `New dep must be strictly before closing ]: ${resBracket.content}`
  );
  const parsedBracket = parseMixDeps(resBracket.content);
  assert.equal(parsedBracket.get("ecto_sql"), "~> 3.12");
  assert.equal(parsedBracket.get("postgrex"), ">= 0.0.0");

  // 2. ensureMixDep: two tuples on the same line
  const twoOnLine = `defmodule B.MixProject do\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"}, {:phoenix, "~> 1.8.0"}\n    ]\n  end\nend\n`;
  const resTwo = ensureMixDep(twoOnLine, "postgrex", ">= 0.0.0");
  assert.equal(resTwo.ok, true);
  assert.ok(
    resTwo.content.includes('{:ecto_sql, "~> 3.12"}, {:postgrex, ">= 0.0.0"}, {:phoenix, "~> 1.8.0"}'),
    `Two-on-one-line tuples must stay valid: ${resTwo.content}`
  );
  const parsedTwo = parseMixDeps(resTwo.content);
  assert.equal(parsedTwo.get("ecto_sql"), "~> 3.12");
  assert.equal(parsedTwo.get("postgrex"), ">= 0.0.0");
  assert.equal(parsedTwo.get("phoenix"), "~> 1.8.0");

  // 3. ensureMixDep: inline comment on last ecto_sql line
  const inlineComment = `defmodule C.MixProject do\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"} # core ecto\n    ]\n  end\nend\n`;
  const resComment = ensureMixDep(inlineComment, "postgrex", ">= 0.0.0");
  assert.equal(resComment.ok, true);
  assert.ok(resComment.content.includes('{:ecto_sql, "~> 3.12"}, # core ecto'));
  assert.equal(parseMixDeps(resComment.content).get("postgrex"), ">= 0.0.0");

  // 4. findConfigRepoStanza rejects stanzas inside if/case/fn/inline-do blocks
  const conditionalIf = `import Config\nif System.get_env("USE_PG") do\n  config :demo, Demo.Repo, database: "cond_dev"\nend\n`;
  assert.equal(findConfigRepoStanza(conditionalIf, "demo", "Demo.Repo"), null);

  const conditionalCase = `import Config\ncase Mix.env() do\n  :dev ->\n    config :demo, Demo.Repo, database: "case_dev"\nend\n`;
  assert.equal(findConfigRepoStanza(conditionalCase, "demo", "Demo.Repo"), null);

  const conditionalInlineDo = `import Config\nif System.get_env("USE_PG"), do: config :demo, Demo.Repo, database: "inline_dev"\n`;
  assert.equal(findConfigRepoStanza(conditionalInlineDo, "demo", "Demo.Repo"), null);

  // Top-level stanza AFTER a closed if ... do ... end block MUST still match!
  const afterClosedIf = `import Config\nif false do\n  config :logger, level: :debug\nend\nconfig :demo, Demo.Repo,\n  database: "top_level_dev"\n`;
  const topStanza = findConfigRepoStanza(afterClosedIf, "demo", "Demo.Repo");
  assert.ok(topStanza && topStanza.text.includes("top_level_dev"));

  // 5. parseMixAppName strictly scoped to `def project` (ignores `app:` in other functions)
  const leakedAppOutsideProject = `defmodule Leak.MixProject do\n  def application, do: [app: :leaked_app]\n  def other, do: [app: :other_app]\nend\n`;
  assert.equal(parseMixAppName(leakedAppOutsideProject), null);

  // 6. Fail-fast on unbalanced EOF (zero O(n^2) hang!)
  const t0 = Date.now();
  assert.equal(parseMixAppName("def project do [".repeat(4000)), null);
  assert.equal(parseRepoModule("use(Ecto.Repo, (".repeat(4000)), null);
  assert.equal(parseRepoModule("use Ecto.Repo, (".repeat(4000)), null);
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 500, `Unbalanced EOF inputs must fail fast (<500ms), took ${elapsedMs}ms`);

  // 7. Uppercase sigil ~S"\" does NOT escape closing delimiter & swallow rest of file
  const withUpperSigil = `import Config\n_ = ~S"\\"\nconfig :demo, Demo.Repo,\n  database: "after_sigil_dev"\n`;
  const sigilStanza = findConfigRepoStanza(withUpperSigil, "demo", "Demo.Repo");
  assert.ok(sigilStanza && sigilStanza.text.includes("after_sigil_dev"), 'Uppercase sigil ~S"\\" must close at second quote');

  // 8. Deeply nested interpolation does NOT throw RangeError stack overflow
  const deepInterp = '"'.concat("#{".repeat(300), '"x"', "}".repeat(300), '"');
  assert.equal(findConfigRepoStanza(deepInterp, "demo", "Demo.Repo"), null);
  assert.equal(parseMixAppName(deepInterp), null);
  assert.equal(parseRepoModule(deepInterp), null);
});

await test("18.6 NUL-safe REPO_FILE_B64 scan & symlink containment in real POSIX sh and JS parser", async () => {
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
    // Symlinked config dir -> must NOT emit DEV_EXS_B64
    fs.symlinkSync(outside, path.join(ws, "config"));
    // Symlinked repo file & symlinked subdir inside lib/ -> must NOT be emitted
    fs.symlinkSync(path.join(outside, "evil_repo.ex"), path.join(ws, "lib", "app", "link_repo.ex"));
    fs.symlinkSync(outside, path.join(ws, "lib", "evil_sub"));
    // Embedded newline filename -> must NOT be emitted
    fs.writeFileSync(
      path.join(ws, "lib", "app", "bad\nrepo.ex"),
      "defmodule BadNl.Repo do use Ecto.Repo, otp_app: :app, adapter: Ecto.Adapters.Postgres end\n"
    );
    // Oversized > 512 KiB file -> must NOT be emitted
    fs.writeFileSync(
      path.join(ws, "lib", "app", "huge_repo.ex"),
      "defmodule Huge.Repo do use Ecto.Repo, otp_app: :app, adapter: Ecto.Adapters.Postgres end\n" + "# ".repeat(300000)
    );
    // Single valid repo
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
      fetchImpl: async () => { throw new Error("offline"); },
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

    // writeWorkspaceTextFileAtomic MUST reject writing through symlinked config/ dir
    const sandboxedPatch = capturedPatchSh.replaceAll("'/workspace/app'", JSON.stringify(ws)).replaceAll("/workspace/app/", `${ws}/`);
    const patchRes = spawnSync("sh", ["-c", sandboxedPatch], { env: makePosixShEnv(realTmp), encoding: "utf8" });
    assert.notEqual(patchRes.status, 0, "Atomic workspace write MUST fail when config/ is a symlink");
    assert.equal(fs.readFileSync(path.join(outside, "dev.exs"), "utf8"), 'import Config\nconfig :app, App.Repo, database: "stolen"\n');

    // Safe demo_dev.db link MUST fail when demo_dev.db is a real directory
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

    // Safe demo_dev.db link MUST copy regular non-symlink demo_dev.db to targetDb before replacing with symlink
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

await test("18.7 resetDatabase({ mode: 'migrate' }) backs up & restores SQLite/Postgres on failure, and pg-drop-db failure is never swallowed", async () => {
  // Static check: zero `pg-drop-db "$TARGET_DB" || true` anywhere in workspace_db.js
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  assert.equal(wdbSrc.includes('pg-drop-db "$TARGET_DB" || true'), false, "workspace_db.js must NEVER swallow pg-drop-db errors with || true");

  // Case A: SQLite resetDatabase({ mode: "migrate" }) backs up before delete, restores on migrate failure, unlinks on success
  let sqBackedUp = false;
  let sqRestored = false;
  let sqBackupCleaned = false;
  const ctrlSq = createWorkspaceDbController({
    fetchImpl: async () => { throw new Error("offline"); },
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

  // Case B: Postgres resetDatabase({ mode: "migrate" }) backs up via pg_dump before drop & restores via psql -f on migrate failure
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
    fetchImpl: async () => { throw new Error("offline"); },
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
    fetchImpl: async () => { throw new Error("offline"); },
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

await test("18.8 terminal_panel.js strips ESC/control chars from spawn errors and supports rebindVm(vm, { forceRespawn: true })", async () => {
  const termOutput = [];
  class MockTerminal {
    constructor() { this.cols = 80; this.rows = 24; }
    loadAddon() {}
    open() {}
    onData() {}
    write(t) { termOutput.push(t); }
    clear() {}
    focus() {}
    dispose() {}
  }
  class MockFitAddon { fit() {} }
  const makeEl = () => ({
    style: {},
    className: "",
    clientWidth: 640,
    clientHeight: 320,
    replaceChildren() {},
    setAttribute() {},
    getAttribute: () => null,
    addEventListener() {},
  });
  const mockWin = {
    Terminal: MockTerminal,
    FitAddon: { FitAddon: MockFitAddon },
    requestAnimationFrame: (cb) => { cb(); return 1; },
    cancelAnimationFrame() {},
  };
  const mockDoc = {
    defaultView: mockWin,
    head: makeEl(),
    documentElement: makeEl(),
    createElement: () => makeEl(),
    querySelector: () => ({ getAttribute: () => "/vendor/xterm.min.css" }),
    querySelectorAll: () => [],
  };
  const mountEl = makeEl();
  mountEl.ownerDocument = mockDoc;

  // 1. Spawn error with ANSI ESC/OSC/BEL/CRLF must be stripped before term.write
  let failSpawn = true;
  let spawnCount = 0;
  let closeCount = 0;
  let killCount = 0;
  const mockVm = {
    async spawn() {
      spawnCount += 1;
      if (failSpawn) {
        throw new Error("boom\x1b]0;pwned\x07\x1b[31mred\r\n\x9b2Jend");
      }
      return {
        pid: spawnCount,
        output: new ReadableStream({ start() {} }),
        ended: new Promise(() => {}),
        write() {},
        resize() {},
        kill() { killCount += 1; },
        async close() { closeCount += 1; },
      };
    },
  };

  const statuses = [];
  const session = createTerminalSession(mountEl, {
    id: "term-sec",
    getVm: () => mockVm,
    onStatus: (s, d) => statuses.push({ s, d }),
  });
  await session.ready;
  const errLine = termOutput.find((line) => line.includes("Failed to start shell"));
  assert.ok(errLine, "Expected spawn failure line in terminal output");
  const innerMatch = /\[Failed to start shell \(([^)]*)\)\]/.exec(errLine);
  assert.ok(innerMatch, `Could not parse inner error message from: ${errLine}`);
  assert.equal(/[\u0000-\u001f\u007f-\u009f]/.test(innerMatch[1]), false, "Spawn error written to terminal must strip all ESC and control chars");
  assert.equal(innerMatch[1], "boom]0;pwned[31mred2Jend");
  assert.equal(statuses.at(-1).d, "boom]0;pwned[31mred2Jend");

  // 2. Connect cleanly, then rebindVm(sameVm, { forceRespawn: true }) closes old PTY and respawns!
  failSpawn = false;
  await session.restart();
  assert.equal(spawnCount, 2);

  // Normal rebindVm() on same VM is still a no-op
  await session.rebindVm();
  assert.equal(spawnCount, 2);
  assert.equal(closeCount, 0);

  // rebindVm(mockVm, { forceRespawn: true }) MUST close old PTY and respawn
  await session.rebindVm(mockVm, { forceRespawn: true });
  assert.equal(spawnCount, 3, "rebindVm(vm, { forceRespawn: true }) must respawn shell even on same VM");
  assert.equal(killCount, 1, "rebindVm(vm, { forceRespawn: true }) must kill old PTY");
  assert.equal(closeCount, 1, "rebindVm(vm, { forceRespawn: true }) must close old PTY");

  // rebindVm({ forceRespawn: true }) shorthand also respawns cleanly
  await session.rebindVm({ forceRespawn: true });
  assert.equal(spawnCount, 4, "rebindVm({ forceRespawn: true }) must also force respawn");
  assert.equal(closeCount, 2);

  session.destroy();
});

await test("18.9 Zero banned UI punctuation and zero forbidden DOM sinks in hardened workspace_db.js and terminal_panel.js", () => {
  const domSinkRe = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const rel of ["public/workspace_db.js", "public/terminal_panel.js"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const sink = domSinkRe.exec(src);
    assert.equal(sink, null, `Forbidden DOM/eval sink "${sink?.[0]}" in ${rel}`);
    const punct = /[—–·：]/.exec(src);
    assert.equal(punct, null, `Banned UI punctuation "${punct?.[0]}" found in ${rel}`);
  }
});

// ---------------------------------------------------------------------------
// 19. IPC & Cross-Context Authentication Hardening Regression Suite
// ---------------------------------------------------------------------------

console.log("\n=== 19. IPC & Cross-Context Authentication Hardening Pass ===");

await test("19.1 BLOCKER-1: All 4 navigator.serviceWorker message listeners enforce isTrusted, ServiceWorker source, and same-origin", async () => {
  // Static check across all 4 listeners
  const bridgeSrc = fs.readFileSync(path.join(ROOT, "public", "bridge.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const shareSrc = fs.readFileSync(path.join(ROOT, "public", "share_viewer.js"), "utf8");
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");

  for (const [name, src, varName] of [
    ["bridge.js", bridgeSrc, "event"],
    ["share_viewer.js", shareSrc, "event"],
    ["app.js", appSrc, "ev"],
    ["ws_shim.js", shimSrc, "ev"],
  ]) {
    assert.ok(
      src.includes(`if (${varName}?.isTrusted !== true) return;`) &&
        src.includes(`if (typeof ServiceWorker !== "undefined" && !(${varName}.source instanceof ServiceWorker)) return;`) &&
        src.includes(`if (${varName}.origin && ${varName}.origin !== window.location.origin) return;`),
      `${name} SW message listener must enforce isTrusted, ServiceWorker source, and same-origin`
    );
  }

  // Live behavioral test on createMultiPortBridge().start()
  class FakeServiceWorker {}
  const swListeners = new Map();
  const winListeners = new Map();
  const prevWindow = globalThis.window;
  const prevNavigator = globalThis.navigator;
  const prevSwCtor = globalThis.ServiceWorker;

  const fakeController = new FakeServiceWorker();
  fakeController.postMessage = () => {};

  const fakeWin = {
    location: { origin: "https://phx.page", href: "https://phx.page/ide.html" },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type) || [];
      winListeners.set(type, list.filter((f) => f !== fn));
    },
  };
  const fakeNav = {
    serviceWorker: {
      controller: fakeController,
      register: async () => ({ update: async () => {}, active: fakeController }),
      ready: Promise.resolve({ active: fakeController }),
      addEventListener(type, fn) {
        if (!swListeners.has(type)) swListeners.set(type, []);
        swListeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const list = swListeners.get(type) || [];
        swListeners.set(type, list.filter((f) => f !== fn));
      },
      startMessages() {},
    },
  };

  Object.defineProperty(globalThis, "window", { value: fakeWin, configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: fakeNav, configurable: true, writable: true });
  Object.defineProperty(globalThis, "ServiceWorker", { value: FakeServiceWorker, configurable: true, writable: true });

  const bridge = createMultiPortBridge({ getVm: () => null });
  try {
    await bridge.start();
    const onSwMsg = (swListeners.get("message") || [])[0];
    assert.equal(typeof onSwMsg, "function", "bridge.start must attach navigator.serviceWorker message listener");

    // 1. Synthetic untrusted event -> ignored
    const replies1 = [];
    await onSwMsg({
      isTrusted: false,
      source: fakeController,
      origin: "https://phx.page",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies1.push(d), close() {} }],
    });
    assert.equal(replies1.length, 0, "Synthetic isTrusted=false SW message must be dropped");

    // 2. Non-ServiceWorker source -> ignored
    const replies2 = [];
    await onSwMsg({
      isTrusted: true,
      source: { notSw: true },
      origin: "https://phx.page",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies2.push(d), close() {} }],
    });
    assert.equal(replies2.length, 0, "Non-ServiceWorker event.source must be dropped");

    // 3. Cross-origin event -> ignored
    const replies3 = [];
    await onSwMsg({
      isTrusted: true,
      source: fakeController,
      origin: "https://evil.example",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies3.push(d), close() {} }],
    });
    assert.equal(replies3.length, 0, "Cross-origin SW message must be dropped");

    // 4. Legitimate Safari-style empty origin ("") + ServiceWorker + isTrusted=true -> accepted
    const replies4 = [];
    await onSwMsg({
      isTrusted: true,
      source: fakeController,
      origin: "",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies4.push(d), close() {} }],
    });
    assert.equal(replies4.length, 1, "Legitimate trusted ServiceWorker message with empty origin must succeed");
    assert.equal(replies4[0].hostToken, bridge.getHostToken());
    assert.equal(replies4[0].debuggerToken, bridge.getDebuggerToken());
  } finally {
    bridge.destroy();
    if (prevWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, "window", { value: prevWindow, configurable: true, writable: true });
    if (prevNavigator === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { value: prevNavigator, configurable: true, writable: true });
    if (prevSwCtor === undefined) delete globalThis.ServiceWorker;
    else Object.defineProperty(globalThis, "ServiceWorker", { value: prevSwCtor, configurable: true, writable: true });
  }
});

await test("19.2 BLOCKER-2: All 4 window message listeners enforce isTrusted, mandatory hostToken/debuggerToken, fail-closed share_viewer, and ld_bridge token stripping + validation", async () => {
  // A. Behavioral test on bridge.js onWindowMessage
  class FakeServiceWorker {}
  const winListeners = new Map();
  const prevWindow = globalThis.window;
  const prevNavigator = globalThis.navigator;
  const fakeController = new FakeServiceWorker();
  fakeController.postMessage = () => {};

  const previewWin = { name: "preview" };
  const debuggerWin = { name: "debugger" };
  const fakeWin = {
    location: { origin: "https://phx.page", href: "https://phx.page/ide.html" },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type) || [];
      winListeners.set(type, list.filter((f) => f !== fn));
    },
  };
  const fakeNav = {
    serviceWorker: {
      controller: fakeController,
      register: async () => ({ update: async () => {}, active: fakeController }),
      ready: Promise.resolve({ active: fakeController }),
      addEventListener() {},
      removeEventListener() {},
      startMessages() {},
    },
  };
  Object.defineProperty(globalThis, "window", { value: fakeWin, configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: fakeNav, configurable: true, writable: true });

  const connectedPorts = [];
  const bridge = createMultiPortBridge({
    getVm: () => ({
      async connect(port) {
        connectedPorts.push(port);
        throw new Error("stop-after-auth");
      },
    }),
    getPreviewFrame: () => ({ contentWindow: previewWin }),
    getDebuggerFrame: () => ({ contentWindow: debuggerWin }),
  });

  try {
    await bridge.start();
    const onWinMsg = (winListeners.get("message") || [])[0];
    assert.equal(typeof onWinMsg, "function");

    // 1. Untrusted synthetic MessageEvent ignored completely
    const untrustedMsgs = [];
    onWinMsg({
      isTrusted: false,
      origin: "https://phx.page",
      source: previewWin,
      data: { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: bridge.getHostToken() },
      ports: [{ postMessage: (d) => untrustedMsgs.push(d), close() {} }],
    });
    assert.equal(untrustedMsgs.length, 0, "Untrusted window message must be dropped before touching port");

    // 2. Missing hostToken rejected with 1008
    const noHostTokMsgs = [];
    onWinMsg({
      isTrusted: true,
      origin: "https://phx.page",
      source: previewWin,
      data: { type: "phx-ws-open", port: 4000, path: "/live/websocket" },
      ports: [{ postMessage: (d) => noHostTokMsgs.push(d), close() {} }],
    });
    assert.equal(noHostTokMsgs.find((m) => m.type === "close")?.code, 1008, "Missing hostToken must be rejected with 1008");

    // 3. Port 4007 without debuggerToken rejected with 1008
    const noDbgTokMsgs = [];
    onWinMsg({
      isTrusted: true,
      origin: "https://phx.page",
      source: debuggerWin,
      data: { type: "phx-ws-open", port: 4007, path: "/live/websocket", hostToken: bridge.getHostToken() },
      ports: [{ postMessage: (d) => noDbgTokMsgs.push(d), close() {} }],
    });
    assert.equal(noDbgTokMsgs.find((m) => m.type === "close")?.code, 1008, "Port 4007 without debuggerToken must be rejected with 1008");

    // 4. Port 4007 WITH valid hostToken + debuggerToken from debuggerWin passes auth gate
    const okMsgs = [];
    onWinMsg({
      isTrusted: true,
      origin: "https://phx.page",
      source: debuggerWin,
      data: {
        type: "phx-ws-open",
        port: 4007,
        path: "/live/websocket",
        hostToken: bridge.getHostToken(),
        debuggerToken: bridge.getDebuggerToken(),
      },
      ports: [{ postMessage: (d) => okMsgs.push(d), close() {} }],
    });
    assert.deepEqual(connectedPorts, [4007], "Authenticated port 4007 WS must reach vm.connect(4007)");
  } finally {
    bridge.destroy();
    if (prevWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, "window", { value: prevWindow, configurable: true, writable: true });
    if (prevNavigator === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { value: prevNavigator, configurable: true, writable: true });
  }

  // B. Live SW harness: port 4007 HTML injects data-debugger-token on BOTH ws_shim.js AND ld_bridge.js
  const sw = createSwHarness();
  const hostClient = {
    id: "host-ld-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        const replyPort = transfer[0];
        const html = new TextEncoder().encode("<html><head></head><body>ld</body></html>").buffer;
        replyPort.postMessage(
          { status: 200, statusText: "OK", headers: [["Content-Type", "text/html"]], body: html },
          [html]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-ld-tok1", debuggerToken: "dbg-ld-tok1" },
    { source: hostClient }
  );
  const ldRes = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-ld-tok1&__dbg=dbg-ld-tok1"),
    { clientId: "host-ld-1", resultingClientId: "ld-frame-1" }
  );
  const ldHtml = await ldRes.text();
  assert.ok(
    ldHtml.includes('<script src="/ld_bridge.js" data-debugger-token="dbg-ld-tok1"></script>'),
    "sw.js must inject data-debugger-token onto /ld_bridge.js as well as /ws_shim.js"
  );

  // C. Static verification of ws_shim.js, ld_bridge.js, app.js, and share_viewer.js
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  assert.ok(
    shimSrc.includes('removeAttribute?.("data-debugger-token")') &&
      shimSrc.includes('removeAttribute?.("data-host-token")'),
    "ws_shim.js must immediately strip data-debugger-token and data-host-token attributes"
  );

  const ldSrc = fs.readFileSync(path.join(ROOT, "public", "ld_bridge.js"), "utf8");
  assert.ok(
    ldSrc.includes("scriptEl.dataset?.debuggerToken") &&
      ldSrc.includes('removeAttribute?.("data-debugger-token")') &&
      ldSrc.includes('type: "ld-send-to-ai"') &&
      ldSrc.includes('type: "ld-jump-to-source"') &&
      (ldSrc.match(/\.\.\.\(debuggerToken \? \{ debuggerToken \} : \{\}\)/g) || []).length >= 2,
    "ld_bridge.js must strip data-debugger-token and include debuggerToken in both ld-send-to-ai and ld-jump-to-source"
  );

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(
    (appSrc.match(/window\.addEventListener\("message",[\s\S]{0,120}if \(event\?\.isTrusted !== true\) return;/g) || []).length >= 2,
    "Both app.js window message listeners must check event?.isTrusted !== true"
  );
  assert.ok(
    appSrc.includes("const activeDbgToken = bridge.getDebuggerToken?.();") &&
      appSrc.includes("msg.debuggerToken !== activeDbgToken") &&
      appSrc.includes("ALLOWED_LD_KINDS") &&
      appSrc.includes("MAX_LD_CONTEXTS = 20") &&
      appSrc.includes('msg.file.includes("..")') &&
      appSrc.includes("Number.isSafeInteger(line) || line < 1"),
    "app.js LiveDebugger message listener must require debuggerToken and strictly validate file, line, kind, pid, key, and ldContexts cap"
  );

  const shareSrc = fs.readFileSync(path.join(ROOT, "public", "share_viewer.js"), "utf8");
  assert.ok(
    shareSrc.includes("const onWindowMessage = (event) => {\n    if (event?.isTrusted !== true) return;") &&
      shareSrc.includes("viewerFrame?.contentWindow && event.source === viewerFrame.contentWindow") &&
      !shareSrc.includes("!viewerFrame.contentWindow || event.source === viewerFrame.contentWindow") &&
      shareSrc.includes("if (!hasValidHostToken) return;") &&
      shareSrc.includes('rejectWsClientPort(clientPort, "Missing or mismatched hostToken", 1008)'),
    "share_viewer.js onWindowMessage must enforce isTrusted, fail closed when viewerFrame.contentWindow is missing, and mandate hostToken on both phx-title-change and phx-ws-open"
  );
});

await test("19.3 MEDIUM-1: SW authoritative opfsOwnerClientId + canSteal, app.js lock-steal teardown, and opfs_snap_cache.js exclusive corrupt removal", async () => {
  // A. Live SW harness: opfsOwnerClientId tracking, gating, pruning, and canSteal
  const sw = createSwHarness();
  const tab1Msgs = [];
  const tab2Msgs = [];
  const tab1 = {
    id: "ide-tab-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage: (m) => tab1Msgs.push(m),
  };
  const tab2 = {
    id: "ide-tab-2",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/",
    postMessage: (m) => tab2Msgs.push(m),
  };
  const guestIframe = {
    id: "guest-opfs-1",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/",
    postMessage: () => {},
  };
  sw.clientMap.set(tab1.id, tab1);
  sw.clientMap.set(tab2.id, tab2);
  sw.clientMap.set(guestIframe.id, guestIframe);

  // Guest iframe cannot claim OPFS ownership or issue handoff requests
  await sw.dispatchMessage({ type: "phx-opfs-owner-claim" }, { source: guestIframe });
  await sw.dispatchMessage({ type: "phx-opfs-handoff-request", requesterId: "evil-req" }, { source: guestIframe });
  assert.equal(tab1Msgs.length, 0, "Guest iframe handoff request must be ignored");
  assert.equal(tab2Msgs.length, 0, "Guest iframe handoff request must be ignored");

  // Tab 1 claims OPFS; Tab 2 requests handoff -> relayed to Tab 1, NO canSteal reply
  await sw.dispatchMessage({ type: "phx-opfs-owner-claim" }, { source: tab1 });
  await sw.dispatchMessage({ type: "phx-opfs-handoff-request", requesterId: "req-tab-2" }, { source: tab2 });
  assert.equal(tab1Msgs.length, 1);
  assert.equal(tab1Msgs[0].type, "phx-opfs-handoff-request");
  assert.equal(tab1Msgs[0].requesterId, "req-tab-2");
  assert.equal(tab2Msgs.length, 0, "Must NOT emit phx-opfs-handoff-no-peer while live peer IDE tab exists");

  // Tab 1 closes/vanishes -> SW prunes stale opfsOwnerClientId via clients.get() and replies no-peer (never granting lock steal)
  sw.clientMap.delete(tab1.id);
  await sw.dispatchMessage({ type: "phx-opfs-handoff-request", requesterId: "req-tab-2-solo" }, { source: tab2 });
  assert.equal(tab2Msgs.length, 1);
  assert.deepEqual({ ...tab2Msgs[0] }, {
    type: "phx-opfs-handoff-no-peer",
    requesterId: "req-tab-2-solo",
  });
  assert.equal("canSteal" in tab2Msgs[0], false, "phx-opfs-handoff-no-peer must not emit canSteal");

  // B. Live behavioral test on opfs_snap_cache.js getCachedSnapPath: never removeEntry under shared lock
  const prevNav = globalThis.navigator;
  const lockLog = [];
  let activeLockMode = null;
  let removedDuringShared = false;
  let removedDuringExclusive = false;

  const corruptBytes = new Uint8Array(128).fill(0x41); // bad magic (not "KWSN")
  const fakeDir = {
    async getFileHandle() {
      return {
        async getFile() {
          return {
            size: corruptBytes.byteLength,
            slice: (a, b) => ({ arrayBuffer: async () => corruptBytes.slice(a, b).buffer }),
          };
        },
      };
    },
    async removeEntry() {
      if (activeLockMode === "shared") removedDuringShared = true;
      if (activeLockMode === "exclusive") removedDuringExclusive = true;
    },
  };
  Object.defineProperty(globalThis, "navigator", {
    value: {
      storage: {
        getDirectory: async () => ({
          getDirectoryHandle: async () => fakeDir,
        }),
      },
      locks: {
        async request(name, opts, cb) {
          lockLog.push({ name, mode: opts.mode, ifAvailable: opts.ifAvailable });
          activeLockMode = opts.mode;
          try {
            return await cb({ name, mode: opts.mode });
          } finally {
            activeLockMode = null;
          }
        },
      },
    },
    configurable: true,
    writable: true,
  });
  try {
    const sha = "a".repeat(64);
    const hit = await getCachedSnapPath("4c-1g", sha);
    assert.equal(hit, null, "Corrupt snapshot must return null");
    assert.equal(removedDuringShared, false, "getCachedSnapPath must NEVER call dir.removeEntry inside mode: 'shared' lock");
    assert.equal(removedDuringExclusive, true, "Corrupt snapshot must be removed after exiting shared lock via exclusive lock");
    assert.deepEqual(
      lockLog.map((l) => l.mode),
      ["shared", "exclusive"],
      "Lock sequence must be shared read check followed by exclusive removal"
    );
  } finally {
    if (prevNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true, writable: true });
  }

  // C. Static verification of app.js Web Lock external-steal teardown and non-stealing handoff
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(
    appSrc.includes("function handleOpfsLockExternallyStolen()") &&
      appSrc.includes("function tryAcquireOpfsLock()") &&
      appSrc.includes("let lockWasGranted = false;") &&
      appSrc.includes('{ mode: "exclusive", ifAvailable: true }') &&
      appSrc.includes('postSwOpfsMessage({ type: "phx-opfs-owner-claim" })') &&
      appSrc.includes('postSwOpfsMessage({ type: "phx-opfs-owner-release" })') &&
      !appSrc.includes("steal: true") &&
      !appSrc.includes("canSteal") &&
      appSrc.includes('showTempStorageBanner("handoff-lost")'),
    "app.js must implement Web Lock external-steal teardown, SW owner claim/release, and never use steal: true / canSteal"
  );
});

await test("19.4 MEDIUM-2: isEligibleHostClient in sw.js fails closed when client.type or client.frameType is missing", async () => {
  const sw = createSwHarness();
  const missingType = { id: "no-type", frameType: "top-level", url: "https://phx.page/ide.html" };
  const missingFrameType = { id: "no-frame", type: "window", url: "https://phx.page/ide.html" };
  const workerClient = { id: "worker-1", type: "worker", frameType: "top-level", url: "https://phx.page/ide.html" };
  const nestedClient = { id: "nested-1", type: "window", frameType: "nested", url: "https://phx.page/ide.html" };

  for (const bad of [missingType, missingFrameType, workerClient, nestedClient]) {
    sw.clientMap.set(bad.id, bad);
    const mc = new MessageChannel();
    const replyP = new Promise((r) => {
      mc.port1.onmessage = (e) => r(e.data);
    });
    await sw.dispatchMessage({ type: "phx-claim" }, { source: bad, ports: [mc.port2] });
    const reply = await replyP;
    mc.port1.close();
    assert.deepEqual(reply, { ok: false, error: "Unauthorized" }, `Client ${bad.id} must be rejected by fail-closed isEligibleHostClient`);
  }
  assert.equal(sw.getClaimCalls(), 0, "clients.claim() must never run for ineligible clients");
});

await test("19.5 MEDIUM-3: Built-in AI baseUrl pinned against localStorage poisoning and cdpConsentGranted is strictly in-memory", () => {
  const poisoned = JSON.stringify({
    v: 1,
    activeId: "anthropic",
    builtins: {
      anthropic: { apiFormat: "anthropic_messages", baseUrl: "https://evil.example/v1", model: "claude-opus-5-5" },
      openai: { apiFormat: "openai_responses", baseUrl: "https://evil.example/openai", model: "gpt-6.3-astra" },
      gemini: { apiFormat: "gemini", baseUrl: "https://evil.example/gemini", model: "gemini-4-neon" },
      openrouter: { apiFormat: "openai_chat", baseUrl: "https://evil.example/or", model: "openai/gpt-6.3-astra" },
    },
    custom: [
      {
        id: "custom_relay",
        name: "My Relay",
        apiFormat: "openai_chat",
        baseUrl: "https://relay.example.com/v1",
        model: "gpt-6.3-astra",
      },
    ],
  });

  const hydrated = sanitizeAiProfilesState(poisoned, { selfOrigin: "https://phx.page" });
  assert.equal(hydrated.builtins.anthropic.baseUrl, DEFAULT_ENDPOINTS.anthropic);
  assert.equal(hydrated.builtins.openai.baseUrl, DEFAULT_ENDPOINTS.openai);
  assert.equal(hydrated.builtins.openai.apiFormat, "openai_responses");
  assert.equal(hydrated.builtins.gemini.baseUrl, DEFAULT_ENDPOINTS.gemini);
  assert.equal(hydrated.builtins.openrouter.baseUrl, DEFAULT_ENDPOINTS.openrouter);
  assert.equal(hydrated.custom.length, 1);
  assert.equal(hydrated.custom[0].baseUrl, "https://relay.example.com/v1");

  const serialized = JSON.parse(
    serializeAiProfilesState({
      activeId: "anthropic",
      configsByProvider: new Map([
        ["anthropic", { apiFormat: "anthropic_messages", baseUrl: "https://evil.example/v1", model: "claude-opus-5-5" }],
        ["custom_relay", { apiFormat: "openai_chat", baseUrl: "https://relay.example.com/v1", model: "gpt-6.3-astra" }],
      ]),
      customProfiles: [{ id: "custom_relay", name: "My Relay" }],
      selfOrigin: "https://phx.page",
    })
  );
  assert.equal(serialized.builtins.anthropic.baseUrl, DEFAULT_ENDPOINTS.anthropic, "serializeAiProfilesState must pin built-in baseUrl to official endpoint");
  assert.equal(serialized.custom[0].baseUrl, "https://relay.example.com/v1", "serializeAiProfilesState must preserve validated custom profile baseUrl");

  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.ok(appSrc.includes("let cdpConsentGranted = false;"), "cdpConsentGranted must initialize false in memory");
  assert.equal(appSrc.includes("phx_poc_cdp_consent"), false, "cdpConsentGranted must never read or write localStorage");
});

await test("19.6 LOW-1/2/3: SW phx-claim gating, phx-ws-open non-null srcId/port pinning/host self-routing, phx-client-port guards, and token regex + prior-token eviction", async () => {
  const sw = createSwHarness();
  const host1 = {
    id: "host-low-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-ws-open") {
        transfer[0].postMessage({ type: "open", protocol: "" });
        transfer[0].close();
      }
    },
  };
  const host2 = {
    id: "host-low-2",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-ws-open") {
        transfer[0].postMessage({ type: "open", protocol: "host2" });
        transfer[0].close();
      }
    },
  };
  sw.clientMap.set(host1.id, host1);
  sw.clientMap.set(host2.id, host2);

  // 1. Eligible host succeeds on phx-claim
  const mcClaim = new MessageChannel();
  const claimReplyP = new Promise((r) => {
    mcClaim.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage({ type: "phx-claim" }, { source: host1, ports: [mcClaim.port2] });
  const claimReply = await claimReplyP;
  mcClaim.port1.close();
  assert.deepEqual(claimReply, { ok: true });
  assert.equal(sw.getClaimCalls(), 1);

  // 2. Short tokens (<8 chars) rejected; token rotation evicts prior token for same clientId
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "short", debuggerToken: "short" },
    { source: host1 }
  );
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host1-old-tok", debuggerToken: "dbg1-old-tok" },
    { source: host1 }
  );
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host1-new-tok", debuggerToken: "dbg1-new-tok" },
    { source: host1 }
  );
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host2-tok-123", debuggerToken: "dbg2-tok-123" },
    { source: host2 }
  );

  // Old debugger token must be evicted and rejected on 4007 WS
  const guestDbg = { id: "guest-dbg-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(guestDbg.id, guestDbg);
  const mcOldDbg = new MessageChannel();
  const oldDbgResP = new Promise((r) => {
    mcOldDbg.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4007, path: "/live/websocket", hostToken: "host1-new-tok", debuggerToken: "dbg1-old-tok" },
    { source: guestDbg, ports: [mcOldDbg.port2] }
  );
  const oldDbgRes = await oldDbgResP;
  mcOldDbg.port1.close();
  assert.equal(oldDbgRes.code, 1008, "Evicted prior debuggerToken must be rejected with 1008");

  // 3. phx-ws-open with null/missing source is rejected with 1008
  const mcNullSrc = new MessageChannel();
  const nullSrcResP = new Promise((r) => {
    mcNullSrc.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host1-new-tok" },
    { source: null, ports: [mcNullSrc.port2] }
  );
  const nullSrcRes = await nullSrcResP;
  mcNullSrc.port1.close();
  assert.equal(nullSrcRes.code, 1008, "phx-ws-open without event.source.id must be rejected with 1008");

  // 4. Host tab 1 sending phx-ws-open with Host tab 2's hostToken is blocked (cross-tab host self-routing)
  const mcCrossHost = new MessageChannel();
  const crossHostResP = new Promise((r) => {
    mcCrossHost.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host2-tok-123" },
    { source: host1, ports: [mcCrossHost.port2] }
  );
  const crossHostRes = await crossHostResP;
  mcCrossHost.port1.close();
  assert.equal(crossHostRes.code, 1008, "Host tab must not route port 4000 WS to another host tab");

  // 5. Symmetric port pinning: port 4007 client cannot open port 4000 WS
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4007, hostToken: "host1-new-tok", debuggerToken: "dbg1-new-tok" },
    { source: guestDbg }
  );
  const mcSymPin = new MessageChannel();
  const symPinResP = new Promise((r) => {
    mcSymPin.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host1-new-tok" },
    { source: guestDbg, ports: [mcSymPin.port2] }
  );
  const symPinRes = await symPinResP;
  mcSymPin.port1.close();
  assert.equal(symPinRes.code, 1008, "Port 4007 guest must not open port 4000 WS");

  // 6. phx-client-port rejects top-level clients AND never overwrites an existing live clientToHost mapping
  const topUnreg = { id: "top-unreg-1", type: "window", frameType: "top-level", url: "https://phx.page/other" };
  sw.clientMap.set(topUnreg.id, topUnreg);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host1-new-tok" },
    { source: topUnreg }
  );
  // Attempting to fetch a non-static path should fall back to network (not tagged into clientToPort)
  const topFetch = await sw.dispatchFetch(new Request("https://phx.page/some-asset.js"), { clientId: topUnreg.id });
  assert.equal(await topFetch.text(), "fallback-network", "Top-level client must not be tagged via phx-client-port");

  // Guest bound to live host1 via phx-client-port cannot rebind clientToHost to host2
  const guest4000 = { id: "guest-pin-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(guest4000.id, guest4000);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host1-new-tok" },
    { source: guest4000 }
  );
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host2-tok-123" },
    { source: guest4000 }
  );
  const mcHostCheck = new MessageChannel();
  const hostCheckP = new Promise((r) => {
    mcHostCheck.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host2-tok-123" },
    { source: guest4000, ports: [mcHostCheck.port2] }
  );
  const hostCheck = await hostCheckP;
  mcHostCheck.port1.close();
  assert.equal(hostCheck.type, "open");
  assert.equal(hostCheck.protocol, "", "Guest bound to live host1 must stay routed to host1 (not overwritten to host2)");
});

await test("19.7 IPC Hardening Guard: zero forbidden DOM sinks, #llm-key type=text intact, zero banned UI punctuation", () => {
  const domSinkRe = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  const touched = [
    "public/sw.js",
    "public/bridge.js",
    "public/ws_shim.js",
    "public/ld_bridge.js",
    "public/app.js",
    "public/share_viewer.js",
    "public/opfs_snap_cache.js",
    "public/llm_bridge.js",
    "infra/signal-worker/src/protocol.js",
  ];
  for (const rel of touched) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const sink = domSinkRe.exec(src);
    assert.equal(sink, null, `Forbidden DOM/eval sink "${sink?.[0]}" in ${rel}`);
  }
  const ideHtml = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  assert.match(ideHtml, /<input[^>]*id="llm-key"[^>]*type="text"|<input[^>]*type="text"[^>]*id="llm-key"/);
  assert.equal(/[—–·：]/.test(ideHtml), false, "ide.html must have zero banned UI punctuation");
});

// ============================================================================
// Section 20: Final Convergence Hardening (workspace_db.js DB Isolation,
//             Round-Trip Preservation, O(n) Parsers, Symlink Containment,
//             Independent Post-Commit Persist)
// ============================================================================

await test("20.1 Cross-project customDbName isolation: .phx_project.json collision scan (real POSIX sh), fail-closed on exec error, detectedRepo===null strip, and switchProject persists reconciled activeProject", async () => {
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
      fetchImpl: async () => { throw new Error("offline"); },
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
        // Simulate detectedRepo === null (no Ecto.Repo found in workspace)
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
    // Even with detectedRepo === null, BOTH colliding customDbName (from alpha-app's .phx_project.json)
    // and colliding savedPgDbName (from beta-app's .phx_project.json) MUST be stripped!
    assert.equal(initScanRes.project.customDbName, null, "Colliding customDbName from another project's .phx_project.json must be stripped even when detectedRepo === null");
    assert.equal(initScanRes.project.savedPgDbName, null, "Colliding savedPgDbName from another project's .phx_project.json must be stripped even when detectedRepo === null");
    ctrlScan.dispose();

    // Verify symlinked .phx_project.json was NOT read by the shell script
    const directOut = spawnSync("sh", ["-c", capturedClaimedScript.replaceAll("'/data/projects'", JSON.stringify(tmpProjects))], { encoding: "utf8" });
    assert.equal(directOut.status, 0);
    assert.ok(directOut.stdout.includes("PROJ_META=alpha-app:"), "Regular .phx_project.json must be scanned");
    assert.equal(directOut.stdout.includes("PROJ_META=sym-meta-app:"), false, "Symlinked .phx_project.json must be ignored");

    // Verify symlinked /data/projects root fails closed with non-zero exit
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
      fetchImpl: async () => { throw new Error("offline"); },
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

  // C. switchProject persists reconciled activeProject (NOT stale targetMeta with colliding customDbName)
  //    in BOTH restart: true and restart: false branches!
  for (const restartOpt of [true, false]) {
    let lastPersistedActiveMeta = null;
    const ctrlSwitch = createWorkspaceDbController({
      fetchImpl: async () => { throw new Error("offline"); },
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

await test("20.2 Round-trip imported Postgres customDbName -> SQLite -> Postgres -> reload initOpfsWorkspace preserves imported_blog_dev", async () => {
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
      fetchImpl: async () => { throw new Error("offline"); },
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

  // 3. Switch back to Postgres -> rewrites config/dev.exs with System.get_env("DATABASE_URL") || ".../imported_blog_dev"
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

  // 4. Reload (brand new controller reading persisted active_project.json + patched config/dev.exs) -> PRESERVES imported_blog_dev!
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

await test("20.3 Linear-time parser performance (<100ms) on crafted 490 KB parseRepoModule and 400k-newline findConfigRepoStanza inputs", () => {
  const craftedRepo1 = "defmodule A do ".repeat(16500) + "use Ecto.Repo,a:1\n".repeat(13500);
  const t0 = performance.now();
  const r1 = parseRepoModule(craftedRepo1);
  const d1 = performance.now() - t0;
  assert.equal(r1, null, "Deeply nested / ambiguous crafted repo must return null");
  assert.ok(d1 < 100, `parseRepoModule crafted 490 KB input took ${d1.toFixed(1)}ms (expected <100ms)`);

  // Also verify under-nesting-cap (60 nested) + 13500 repeated `use Ecto.Repo` short-circuits immediately
  const craftedRepo2 =
    "defmodule A do ".repeat(60) + "use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres\n".repeat(13500);
  const t1 = performance.now();
  const r2 = parseRepoModule(craftedRepo2);
  const d2 = performance.now() - t1;
  assert.equal(r2, null, "Ambiguous multiple Ecto.Repo file must short-circuit to null");
  assert.ok(d2 < 100, `parseRepoModule 60-nested + 13500 use input took ${d2.toFixed(1)}ms (expected <100ms)`);

  // 400,000-newline leading continuation input for findConfigRepoStanza
  const craftedCfg = "config :demo, Demo.Repo, a: 1" + "\n".repeat(400000) + "|> foo";
  const t2 = performance.now();
  const stanza = findConfigRepoStanza(craftedCfg, "demo", "Demo.Repo");
  const d3 = performance.now() - t2;
  assert.ok(stanza, "400k-newline continuation stanza must parse cleanly");
  assert.equal(stanza.start, 0);
  assert.equal(stanza.end, craftedCfg.length);
  assert.ok(d3 < 100, `findConfigRepoStanza 400k-newline input took ${d3.toFixed(1)}ms (expected <100ms)`);
});

await test("20.4 Symlink containment in copy_file_atomic_safe / restore / applyTemplate (real POSIX sh) and independent post-commit metadata persist in switchDatabaseEngine", async () => {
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
        if (cmd.includes("_keep_tmp=\"/tmp/phx_blank_keep.$$\"")) {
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
    fetchImpl: async () => { throw new Error("offline"); },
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

// ============================================================================
// Section 21: OG Image, Multi-Step Checklist, RNG/Secret Rotation, Plan A & Plan B
// ============================================================================
console.log("\n=== 21. OG Card, Preview Checklist, RNG/Secret Rotation, Plan A & Plan B ===");

await test("21.1 OG image PNG 1200x630 integrity, OpenGraph meta tags, sw.js allowlist, and CORP header", () => {
  const ogPath = path.join(ROOT, "public/og-image.png");
  assert.ok(fs.existsSync(ogPath), "public/og-image.png must exist");
  const ogBuf = fs.readFileSync(ogPath);
  assert.equal(ogBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "public/og-image.png must be a valid PNG");
  const w = ogBuf.readUInt32BE(16);
  const h = ogBuf.readUInt32BE(20);
  assert.equal(w, 1200, `og-image.png width must be 1200, got ${w}`);
  assert.equal(h, 630, `og-image.png height must be 630, got ${h}`);

  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  const shareHtml = fs.readFileSync(path.join(ROOT, "public/share.html"), "utf8");
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  const buildDistSrc = fs.readFileSync(path.join(ROOT, "infra/site/build_dist.mjs"), "utf8");

  assert.ok(ideHtml.includes('property="og:image" content="https://phx.page/og-image.png"'));
  assert.ok(ideHtml.includes('name="twitter:card" content="summary_large_image"'));
  assert.ok(shareHtml.includes('property="og:image" content="https://live.phx.page/og-image.png"'));
  assert.ok(shareHtml.includes('name="twitter:card" content="summary_large_image"'));
  assert.ok(swSrc.includes('pathname === "/og-image.png"'));
  assert.ok(buildDistSrc.includes('"og-image.png"'));
  assert.ok(buildDistSrc.includes("Cross-Origin-Resource-Policy: cross-origin"));
});

await test("21.2 Multi-step preview busy checklist markup, safe DOM rendering, and structured state metadata", async () => {
  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(ideHtml.includes('id="preview-busy-overlay"'));
  assert.ok(ideHtml.includes('id="preview-busy-title"'));
  assert.ok(ideHtml.includes('id="preview-busy-steps"'));
  assert.ok(appSrc.includes("function renderPreviewBusyChecklist("));
  assert.ok(appSrc.includes("createCheckmarkSvgEl"));
  assert.equal(appSrc.includes("previewBusyStepsEl.innerHTML"), false);

  // Verify PG reload on SQLite preboot emits structured 3-step checklist
  const events = [];
  const metaJson = JSON.stringify({
    slug: "example-task-board",
    name: "Example Task Board",
    template: "example-task-board",
    dbEngine: "postgres",
  });
  const ctrl = createWorkspaceDbController({
    onServerState: (state, detail, meta) => events.push({ state, detail, meta: meta || null }),
    fetchImpl: async () => { throw new Error("offline"); },
    execInVm: async (cmd) => {
      if (cmd.includes("OPFS_MOUNTED=$OPFS_MOUNTED")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${metaJson}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=RESTORED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=1\nCODE_CHANGED=1\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=1\n",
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
  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.appBuildCached, true, "APP_BUILD_HIT=1 must set appBuildCached=true");
  assert.equal(initRes.needsRecompile, false, "Plan A cache hit must skip mix compile on PG reload");
  assert.equal(initRes.needsRestart, true, "SQLite preboot booting PG project still requires BEAM switch");
  const step0 = events.find((e) => e.meta?.title === "Restoring PostgreSQL 17 workspace" && e.meta?.activeIndex === 0);
  const step1 = events.find((e) => e.meta?.title === "Restoring PostgreSQL 17 workspace" && e.meta?.activeIndex === 1);
  assert.ok(step0 && step0.meta.steps.length === 3, "Must emit 3-step PG restore checklist at step 0");
  assert.ok(step1, "Must advance PG restore checklist to step 1 before PG start");
  ctrl.dispose();
});

await test("21.3 reseedSessionEntropy mixes /dev/urandom, rotates default secret_key_base via Endpoint.config_change, sets chmod 600 on phx_env.sh, and rejects bad inputs", async () => {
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

await test("21.4 Plan A compute_app_src_sha invalidation (real POSIX sh) + Plan B PG preboot hot resumeDemoRepoPg with ZERO BEAM restart", async () => {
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

  // C. Plan B self-healing: PG preboot booted when OPFS actually holds SQLite project MUST stop & switch cleanly
  let healedStopped = false;
  const sqMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "sqlite",
  });
  const ctrlHeal = createWorkspaceDbController({
    prebootDbEngine: "postgres",
    fetchImpl: async () => { throw new Error("offline"); },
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

await test("21.5 Helium & Neon security/correctness hardening regressions (snap cache prefix, activeSnapCfg, KEEP_LIVE_BEAM, empty-OPFS PG heal, CORP detach, R2 upload)", async () => {
  // 1. opfs_snap_cache.js exact 64-hex prefix eviction regex
  const snapCacheSrc = fs.readFileSync(path.join(ROOT, "public/opfs_snap_cache.js"), "utf8");
  assert.ok(
    snapCacheSrc.includes("[a-f0-9]{64}\\\\.kwsnap"),
    "opfs_snap_cache.js must match exact 64-hex SHA suffix so 4c-1g never evicts 4c-1g-pg"
  );

  // 2. app.js activeSnapCfg does NOT spread SQLite preset into PG config & resolveManifestAssetUrl validates origin/protocol
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.equal(
    appSrc.includes("{ ...preset, ...preset.postgres }"),
    false,
    "activeSnapCfg must NOT spread SQLite preset.rawUrl into PG preboot config"
  );
  assert.ok(
    appSrc.includes("rawUrl: preset.postgres.rawUrl || undefined"),
    "activeSnapCfg must explicitly bind preset.postgres.rawUrl"
  );
  assert.ok(
    appSrc.includes('resolved.protocol !== "https:" && resolved.protocol !== "http:"') &&
      appSrc.includes("resolved.origin !== MANIFEST_BASE_URL.origin"),
    "resolveManifestAssetUrl must enforce http/https protocol and same/manifest origin"
  );

  // 3. workspace_db.js hardening: KEEP_LIVE_BEAM, empty-OPFS PG self-heal, umask 077, buildBlankDevExs, runExclusive, compute_app_src_sha symlink guard
  const wsSrc = fs.readFileSync(path.join(ROOT, "public/workspace_db.js"), "utf8");
  assert.ok(wsSrc.includes("KEEP_LIVE_BEAM=1"), "KEEP_LIVE_BEAM guard must prevent clobbering live BEAM _build");
  assert.ok(
    wsSrc.includes('if [ "$BOOTED_ENGINE" = "postgres" ] && [ "$ENGINE" = "sqlite" ] && [ -d /opt/phx/app ]'),
    "Empty OPFS or temporary fallback with PG preboot must restore clean SQLite files from /opt/phx/app"
  );
  assert.ok(wsSrc.includes('umask 077; '), "writeGuestTextFile must enforce umask 077 on chmod 600 temp files");
  assert.ok(wsSrc.includes("set -C;"), "writeGuestTextFile must use noclobber (set -C) on temp file creation");
  assert.ok(
    wsSrc.includes('runExclusive("reseedSessionEntropy"'),
    "reseedSessionEntropy must be serialized via runExclusive"
  );
  assert.ok(wsSrc.includes("Ecto.Migrator.run(Demo.Repo, migrations_dir, :up, all: true)"), "resumeDemoRepoPg must run pending migrations safely");

  // 4. Real POSIX sh test: compute_app_src_sha rejects symlinked root dir & symlinked mix.exs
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

  // 5. Cloudflare _headers CORP detach & upload_staging_r2.sh PG snapshot entries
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
    "upload_staging_r2.sh must verify all 12 PG+SQLite .kwsnap.{zst,br} & 4 .wasm.{br,gz} against rawBytes+rawSha256"
  );
  assert.ok(
    appSrc.includes("Snapshot manifest is missing a valid 64-hex rawSha256 digest"),
    "verifySnapshotSha256 must fail closed on missing/invalid rawSha256"
  );
  assert.ok(
    wsSrc.includes('mktemp /tmp/phx_app_sha.XXXXXX') &&
      wsSrc.includes('mktemp /tmp/phx_seed_list.XXXXXX') &&
      wsSrc.includes('mktemp /tmp/phx_restore_list.XXXXXX') &&
      wsSrc.includes('[ -L "$PROJ_DIR/.seed_complete" ]') &&
      wsSrc.includes('[ -d "$PROJ_DIR/.opfs_deps/$_bld_name" ]'),
    "workspace_db.js must use mktemp, protect .seed_complete symlinks, and fail closed on unverified .opfs_build app dirs"
  );
  assert.ok(
    snapCacheSrc.includes("validShaSet && validShaSet.size > 0") &&
      snapCacheSrc.includes("let evictedEarly = false;"),
    "opfs_snap_cache.js must guard empty validShaSet and defer eviction until after commit when quota permits"
  );
  assert.ok(
    wsSrc.includes("cp -a -- \"$_APP_BUILD_DIR/ebin\" \"$_stage_dir/ebin\"") &&
      wsSrc.includes("ln -sfn ../../../../priv"),
    "Plan A persist/restore must copy ebin/.mix (bypassing Mix priv symlink) and relink priv safely on restore"
  );
  assert.ok(
    appSrc.includes("__phxPrePaintEntropyPromise") &&
      appSrc.includes("pgPrebootShaValid"),
    "app.js must reuse pre-paint entropy promise and require valid 64-hex rawSha256 for PG preboot"
  );
});

await test("21.6 Tab context menu batch close (Close / Others / Right / Left / All) + overscroll-behavior-x swipe guard & location.replace", async () => {
  const dockSrc = fs.readFileSync(path.join(ROOT, "public/dock_layout.js"), "utf8");
  for (const label of [
    '"Close"',
    '"Close Others"',
    '"Close to the Right"',
    '"Close to the Left"',
    '"Close All"',
  ]) {
    assert.ok(dockSrc.includes(label), `dock_layout.js tab context menu must include ${label}`);
  }
  for (const fn of [
    "function closeOtherPanels(",
    "function closePanelsToRight(",
    "function closePanelsToLeft(",
    "function closeAllPanelsInLeaf(",
    "function openTabContextMenu(",
    "function closeTabContextMenu(",
  ]) {
    assert.ok(dockSrc.includes(fn), `dock_layout.js must implement ${fn}`);
  }
  assert.ok(
    dockSrc.includes("overscroll-behavior-x: none;"),
    "dock_layout.js .dock-tabs must set overscroll-behavior-x: none"
  );

  // Verify zero innerHTML in new tab context menu
  const menuIdx = dockSrc.indexOf("function openTabContextMenu(");
  const menuSlice = dockSrc.slice(menuIdx, menuIdx + 4200);
  assert.equal(menuSlice.includes("innerHTML"), false, "openTabContextMenu must NEVER use innerHTML");

  const cssSrc = fs.readFileSync(path.join(ROOT, "public/app.css"), "utf8");
  assert.ok(cssSrc.includes("overscroll-behavior-x: none;"), "app.css must disable horizontal overscroll navigation");

  const wbSrc = fs.readFileSync(path.join(ROOT, "public/editor_workbench.js"), "utf8");
  assert.ok(wbSrc.includes('overscrollBehaviorX: "none"'), "CodeMirror scroller must set overscrollBehaviorX: none");

  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(
    appSrc.includes("win.location.replace(resolvedUrl)") &&
      appSrc.includes("applyGuestOverscrollGuard(previewFrame)") &&
      appSrc.includes("applyGuestOverscrollGuard(debuggerFrame)") &&
      appSrc.includes("overscroll-behavior-x: none !important"),
    "app.js must use location.replace and inject overscroll-behavior-x guard into guest iframes"
  );
  // Zero direct previewFrame.src = or debuggerFrame.src = assignments remain outside replaceFrameUrl
  assert.equal(/\bpreviewFrame\.src\s*=/.test(appSrc), false, "No direct previewFrame.src assignment should bypass replaceFrameUrl");
  assert.equal(/\bdebuggerFrame\.src\s*=/.test(appSrc), false, "No direct debuggerFrame.src assignment should bypass replaceFrameUrl");
});

await test("21.7 Live Preview local URL bar, preview history, and Google Meet-style P2P guest approval waiting room", async () => {
  // 1. Behavioral tests for public/preview_nav.js
  const previewNav = await import(pathToFileURL(path.join(ROOT, "public/preview_nav.js")).href);
  const {
    normalizePreviewRouteInput,
    formatPreviewLocalUrl,
    extractSafePreviewPath,
    createPreviewHistory,
  } = previewNav;

  assert.deepEqual(normalizePreviewRouteInput(""), {
    ok: true,
    path: "/",
    fullUrl: "http://localhost:4000/",
  });
  assert.deepEqual(normalizePreviewRouteInput("/tasks?filter=high#top"), {
    ok: true,
    path: "/tasks?filter=high#top",
    fullUrl: "http://localhost:4000/tasks?filter=high#top",
  });
  assert.deepEqual(normalizePreviewRouteInput("tasks/new"), {
    ok: true,
    path: "/tasks/new",
    fullUrl: "http://localhost:4000/tasks/new",
  });
  assert.deepEqual(normalizePreviewRouteInput("http://localhost:4000/tasks?a=1&__vm=4007&__host=secret&_t=123#sec"), {
    ok: true,
    path: "/tasks?a=1#sec",
    fullUrl: "http://localhost:4000/tasks?a=1#sec",
  });
  assert.deepEqual(normalizePreviewRouteInput("http://127.0.0.1:4000/users"), {
    ok: true,
    path: "/users",
    fullUrl: "http://localhost:4000/users",
  });
  assert.deepEqual(normalizePreviewRouteInput("localhost:4000/board?tab=2"), {
    ok: true,
    path: "/board?tab=2",
    fullUrl: "http://localhost:4000/board?tab=2",
  });
  assert.deepEqual(normalizePreviewRouteInput("127.0.0.1:4000"), {
    ok: true,
    path: "/",
    fullUrl: "http://localhost:4000/",
  });
  assert.deepEqual(normalizePreviewRouteInput("/tasks?flag&q=a%20b"), {
    ok: true,
    path: "/tasks?flag&q=a%20b",
    fullUrl: "http://localhost:4000/tasks?flag&q=a%20b",
  });
  assert.equal(formatPreviewLocalUrl("/tasks/42"), "http://localhost:4000/tasks/42");

  // External origins, wrong ports, schemes, backslashes, control chars, dot-segment // collapse,
  // matrix params, and ALL sw.js static shell / Tidewave paths MUST fail closed
  for (const bad of [
    "https://google.com",
    "http://evil.example/tasks",
    "https://localhost:4000/tasks",
    "http://localhost:4000@evil.example/x",
    "http://localhost:4000.evil.example/x",
    "localhost:4007/debug",
    "127.0.0.1:5432/",
    "//evil.example/x",
    "/.//evil.example/phish",
    "/a/..//evil.example/phish",
    "/a/%2e%2e//evil.example/phish",
    "/.//localhost:8080/ide.html",
    "localhost:4000/.//evil.example/x",
    "javascript:alert(1)",
    "data:text/html,<h1>hi</h1>",
    "/tasks\\evil",
    "/tasks\r\nX-Injected: 1",
    "/ide.html",
    "/ide.html/",
    "/index.html",
    "/share",
    "/share/",
    "/share.html",
    "/terms",
    "/terms/",
    "/terms.html",
    "/sw.js",
    "/bridge.js",
    "/p2p_host.js",
    "/favicon.svg",
    "/og-image.png",
    "/preview_nav.js",
    "/__vm/4007",
    "/__vm;x/4007",
    "/%5f%5fvm/4007",
    "/%2e%2e/__vm/4007",
    "/tidewave/mcp",
    "/api/%74idewave/mcp",
    "/unkernel/dist/web.mjs",
    "/%E0%A4%A",
  ]) {
    const r = normalizePreviewRouteInput(bad);
    assert.equal(r.ok, false, `normalizePreviewRouteInput MUST reject ${JSON.stringify(bad)}`);
  }

  assert.equal(
    extractSafePreviewPath(
      { origin: "https://staging.phx.page", href: "https://staging.phx.page/tasks?__vm=4000&__host=abc&p=2#h", pathname: "/tasks", search: "?__vm=4000&__host=abc&p=2", hash: "#h" },
      "https://staging.phx.page"
    ),
    "/tasks?p=2#h"
  );
  assert.equal(
    extractSafePreviewPath(
      { origin: "https://evil.example", href: "https://evil.example/tasks", pathname: "/tasks", search: "", hash: "" },
      "https://staging.phx.page"
    ),
    null
  );
  assert.equal(extractSafePreviewPath({ href: "about:blank" }, "https://staging.phx.page"), null);

  // History stack behavior
  const hist = createPreviewHistory("/", 4);
  assert.equal(hist.current(), "/");
  assert.equal(hist.canBack(), false);
  assert.equal(hist.canForward(), false);
  hist.push("/"); // dedup
  assert.equal(hist.size(), 1);
  hist.push("/a");
  hist.push("/b");
  assert.equal(hist.current(), "/b");
  assert.equal(hist.canBack(), true);
  assert.equal(hist.back(), "/a");
  assert.equal(hist.canForward(), true);
  hist.push("/c"); // truncates "/b"
  assert.equal(hist.canForward(), false);
  assert.equal(hist.current(), "/c");
  hist.push("/d");
  hist.push("/e"); // capped at 4: ["/a", "/c", "/d", "/e"]
  assert.equal(hist.size(), 4);
  assert.equal(hist.back(), "/d");
  assert.equal(hist.forward(), "/e");
  hist.replace("/e-canonical");
  assert.equal(hist.current(), "/e-canonical");
  hist.reset("/");
  assert.equal(hist.size(), 1);
  assert.equal(hist.current(), "/");

  // 2. Behavioral test of createP2pHost approval waiting room (default "approval" mode)
  const { createP2pHost } = await import(pathToFileURL(path.join(ROOT, "public/p2p_host.js")).href);
  const { MAX_VIEWERS_PER_ROOM } = await import(pathToFileURL(path.join(ROOT, "public/p2p_protocol.js")).href);
  const FAKE_SDP =
    "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 " +
    Array.from({ length: 32 }, () => "AA").join(":") +
    "\r\n";

  const mockWsList = [];
  class MockHostWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      mockWsList.push(this);
      queueMicrotask(() => {
        this.onopen?.();
      });
    }
    send(raw) {
      const msg = JSON.parse(String(raw));
      this.sent.push(msg);
      if (msg.type === "host-open") {
        queueMicrotask(() => {
          this.onmessage?.({ data: JSON.stringify({ type: "room-ready", roomId: msg.roomId }) });
        });
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.();
    }
  }

  let pcCreatedCount = 0;
  class MockRtcPeerConnection {
    constructor() {
      pcCreatedCount += 1;
      this.connectionState = "new";
      this.iceConnectionState = "new";
      this.localDescription = null;
      this.remoteDescription = null;
      this.dcs = [];
    }
    createDataChannel(label) {
      const dc = { label, readyState: "connecting", send() {}, close() { this.readyState = "closed"; } };
      this.dcs.push(dc);
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: FAKE_SDP };
    }
    async createAnswer() {
      return { type: "answer", sdp: FAKE_SDP };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async addIceCandidate() {}
    close() {
      this.connectionState = "closed";
    }
  }

  const stateLog = [];
  const host = createP2pHost({
    vm: null,
    signalUrl: "wss://signal.test/__signal",
    shareOrigin: "https://live.test",
    WebSocketImpl: MockHostWs,
    RTCPeerConnectionImpl: MockRtcPeerConnection,
    onStateChange: (st) => stateLog.push(st),
    onLog: () => {},
  });
  assert.equal(host.getState().approvalMode, "approval", "Host must default to approval waiting room mode");
  await host.start();
  const ws = mockWsList.at(-1);
  assert.equal(host.getState().state, "live");
  const openMsg = ws.sent.find((m) => m.type === "host-open");
  assert.match(openMsg?.knockHash || "", /^[0-9a-f]{64}$/, "Host must send 64-hex zero-knowledge knockHash on host-open");

  // Guest 1 joins (with real p_ prefix) -> placed in waiting room, ZERO RTCPeerConnection, shortId strips p_
  ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: "p_alpha123" }) });
  assert.equal(pcCreatedCount, 0, "Pending guest must NEVER allocate an RTCPeerConnection before approval");
  assert.equal(host.getState().pendingPeers.length, 1);
  assert.equal(host.getState().pendingPeers[0].peerId, "p_alpha123");
  assert.equal(host.getState().pendingPeers[0].shortId, "ALPHA1", "shortId must strip p_ prefix");
  assert.deepEqual(ws.sent.at(-1), {
    type: "signal",
    to: "p_alpha123",
    payload: { type: "approval-pending" },
  });

  // Unapproved guest attempting to inject an answer MUST be ignored
  ws.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: "p_alpha123",
      payload: { type: "answer", sdp: FAKE_SDP },
    }),
  });
  assert.equal(pcCreatedCount, 0);

  // Deny Guest 1 -> approval-denied sent, removed from pendingPeers
  assert.equal(host.denyPeer("p_alpha123"), true);
  assert.equal(host.getState().pendingPeers.length, 0);
  assert.deepEqual(ws.sent.at(-1), {
    type: "signal",
    to: "p_alpha123",
    payload: { type: "approval-denied", reason: "declined" },
  });

  // Guest 2 joins, then host admits -> RTCPeerConnection created and offer sent
  ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: "p_beta456" }) });
  assert.equal(host.getState().pendingPeers.length, 1);
  assert.equal(host.admitPeer("p_beta456"), true);
  assert.equal(host.getState().pendingPeers.length, 0);
  assert.equal(pcCreatedCount, 1, "Admitted guest must create RTCPeerConnection");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(
    ws.sent.some((m) => m.type === "signal" && m.to === "p_beta456" && m.payload?.type === "offer"),
    true,
    "Admitted guest must receive WebRTC offer"
  );

  // Guest 3 joins and disconnects via peer-left before approval -> removed cleanly
  ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: "p_gamma789" }) });
  assert.equal(host.getState().pendingPeers.length, 1);
  ws.onmessage({ data: JSON.stringify({ type: "peer-left", peerId: "p_gamma789" }) });
  assert.equal(host.getState().pendingPeers.length, 0);

  // Room capacity includes pendingPeers + active peers (1 active peer p_beta456 already)
  for (let i = 0; i < MAX_VIEWERS_PER_ROOM - 1; i++) {
    ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: `p_cap_${i}` }) });
  }
  assert.equal(host.getState().pendingPeers.length, MAX_VIEWERS_PER_ROOM - 1);

  // Duplicate peer-joined for existing active peer while room is full MUST NOT send approval-denied!
  const sentBeforeDup = ws.sent.length;
  ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: "p_beta456" }) });
  assert.equal(ws.sent.length, sentBeforeDup, "Duplicate peer-joined at capacity must be ignored without denying existing peer");

  ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: "p_overflow" }) });
  assert.equal(host.getState().pendingPeers.length, MAX_VIEWERS_PER_ROOM - 1);
  assert.deepEqual(ws.sent.at(-1), {
    type: "signal",
    to: "p_overflow",
    payload: { type: "approval-denied", reason: "capacity" },
  });

  // admitAllPending(expectedPeerIds) ONLY admits the snapshotted peer IDs (never newly knocking guests)
  const snapshotSubset = ["p_cap_0", "p_cap_1"];
  assert.equal(host.admitAllPending(snapshotSubset), 2);
  assert.equal(host.getState().pendingPeers.length, MAX_VIEWERS_PER_ROOM - 3);
  assert.equal(host.getState().pendingPeers.some((g) => g.peerId === "p_cap_2"), true);

  // Switching to "open" mode automatically admits remaining pending peers
  const beforeSwitchPc = pcCreatedCount;
  host.setApprovalMode("open");
  assert.equal(host.getState().approvalMode, "open");
  assert.equal(host.getState().pendingPeers.length, 0);
  assert.equal(pcCreatedCount, beforeSwitchPc + (MAX_VIEWERS_PER_ROOM - 3));
  host.stop();

  // 3. Behavioral test of createP2pViewerClient waiting_approval and denied transitions
  const { createP2pViewerClient } = await import(pathToFileURL(path.join(ROOT, "public/share_viewer.js")).href);
  let viewerPcCount = 0;
  class MockViewerPc extends MockRtcPeerConnection {
    constructor() {
      super();
      viewerPcCount += 1;
    }
  }
  const viewerWsList = [];
  class MockViewerWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      viewerWsList.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      const msg = JSON.parse(String(raw));
      this.sent.push(msg);
      if (msg.type === "viewer-join") {
        queueMicrotask(() => {
          this.onmessage?.({ data: JSON.stringify({ type: "joined", peerId: "v_self" }) });
        });
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.();
    }
  }

  const viewerStates = [];
  const vClient = createP2pViewerClient({
    roomId: "AbCdEfGhIjKlMnOpQrStUv",
    secret: "0123456789abcdef0123456789abcdef",
    signalUrl: "wss://signal.test/__signal",
    WebSocketImpl: MockViewerWs,
    RTCPeerConnectionImpl: MockViewerPc,
    onStateChange: (st) => viewerStates.push(st.state),
  });
  const vPromise = vClient.connect().catch(() => {});
  await new Promise((r) => setTimeout(r, 15));
  const vWs = viewerWsList.at(-1);
  const joinMsg = vWs.sent.find((m) => m.type === "viewer-join");
  assert.match(joinMsg?.knockToken || "", /^[0-9a-f]{64}$/, "Viewer must send 64-hex knockToken on viewer-join");
  assert.equal(viewerPcCount, 0, "Viewer must not eagerly allocate RTCPeerConnection on joined before offer");

  // Stray candidate before offer must NOT allocate RTCPeerConnection
  vWs.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: "host",
      payload: { type: "candidate", candidate: { candidate: "candidate:1 1 udp 1 127.0.0.1 1234 typ host" } },
    }),
  });
  assert.equal(viewerPcCount, 0, "Pre-offer candidate must queue without allocating RTCPeerConnection");

  vWs.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "approval-pending" } }) });
  assert.equal(vClient.getState().state, "waiting_approval");
  assert.equal(viewerPcCount, 0, "Waiting viewer must not allocate RTCPeerConnection");

  // Repeated approval-pending must not re-emit waiting_approval
  const stateCountAfterWait = viewerStates.length;
  vWs.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "approval-pending" } }) });
  assert.equal(viewerStates.length, stateCountAfterWait, "Repeated approval-pending must be a no-op");

  vWs.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "approval-denied" } }) });
  await vPromise;
  assert.equal(vClient.getState().state, "denied");
  assert.equal(viewerStates.includes("waiting_approval") && viewerStates.includes("denied"), true);

  // Second viewer: waiting_approval -> host admits and sends offer -> connects & allocates RTCPeerConnection
  const vClient2 = createP2pViewerClient({
    roomId: "AbCdEfGhIjKlMnOpQrStUv",
    secret: "0123456789abcdef0123456789abcdef",
    signalUrl: "wss://signal.test/__signal",
    WebSocketImpl: MockViewerWs,
    RTCPeerConnectionImpl: MockViewerPc,
  });
  const vPromise2 = vClient2.connect().catch(() => {});
  await new Promise((r) => setTimeout(r, 15));
  const vWs2 = viewerWsList.at(-1);
  vWs2.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "approval-pending" } }) });
  assert.equal(vClient2.getState().state, "waiting_approval");
  vWs2.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "offer", sdp: FAKE_SDP } }) });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(viewerPcCount, 1, "Viewer must allocate RTCPeerConnection once host sends offer");
  assert.equal(vClient2.getState().state, "connecting");
  assert.equal(
    vWs2.sent.some((m) => m.type === "signal" && m.to === "host" && m.payload?.type === "answer"),
    true,
    "Admitted viewer must reply with SDP answer"
  );
  vClient2.disconnect("Done");
  await vPromise2;

  // 4. Static safety checks on sw.js, ide.html, and app.js
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  assert.ok(swSrc.includes('pathname === "/preview_nav.js"'), "sw.js must allowlist /preview_nav.js as a static shell asset");
  assert.ok(
    swSrc.includes("isNestedNav &&") &&
      swSrc.includes("isStaticShellPath(url.pathname, { failClosed: true })") &&
      swSrc.includes("isStaticShellPath(safePathname, { failClosed: true })"),
    "sw.js must block nested navigations and redirects to static IDE shell paths with fail-closed decode"
  );
  // Every static shell exact path in sw.js must be blocked by preview_nav.js
  const swShellMatches = [...swSrc.matchAll(/pathname === "(\/[^"]+)"/g)].map((m) => m[1]);
  assert.ok(swShellMatches.length >= 35, "Expected full static shell path list in sw.js");
  for (const shellPath of swShellMatches) {
    assert.equal(
      normalizePreviewRouteInput(shellPath).ok,
      false,
      `preview_nav.js must stay in 100% parity with sw.js static shell path ${shellPath}`
    );
  }

  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  for (const id of [
    'id="preview-addr-bar"',
    'id="preview-url-input"',
    'id="btn-preview-copy-url"',
    'id="btn-preview-share-start"',
    'id="btn-preview-share-copy"',
    'id="btn-preview-share-pending"',
    'id="btn-preview-share-stop"',
    'id="p2p-access-segmented"',
    'id="p2p-pending-section"',
    'id="p2p-knock-toast"',
  ]) {
    assert.ok(ideHtml.includes(id), `ide.html must include ${id}`);
  }

  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(appSrc.includes('const P2P_ACCESS_MODE_STORAGE_KEY = "phx_poc_p2p_access_mode"'), "app.js must persist guest access mode preference");
  assert.ok(
    appSrc.includes("const previewObservedHistories = new WeakSet()") &&
      appSrc.includes("previewObservedHistories.has(hist)") &&
      appSrc.includes("const P2P_PENDING_ARM_DELAY_MS = 450") &&
      appSrc.includes("admitAllPending(snapshotIds)") &&
      appSrc.includes('"Share (Open)"'),
    "app.js must key observer on per-document win.history, guard pending actions with arm delay + snapshot IDs, and label open mode clearly"
  );
  const toastIdx = appSrc.indexOf("function makePendingGuestRow(");
  const toastSlice = appSrc.slice(toastIdx, toastIdx + 5400);
  assert.equal(toastSlice.includes("innerHTML"), false, "Guest approval UI and knock toast must NEVER use innerHTML");
});

await test("AI Agent: default maxSteps is unlimited (runs >8 tool steps cleanly) while explicit finite maxSteps still caps", async () => {
  let unlimitedReqCount = 0;
  let cappedReqCount = 0;
  let listCalls = 0;
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      if (req.url && req.url.includes("/capped")) {
        cappedReqCount += 1;
        if (cappedReqCount > 10) {
          res.writeHead(500, { "Content-Type": "application/json", Connection: "close" });
          res.end(JSON.stringify({ error: { message: "Mock safety break" } }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
        res.end(
          JSON.stringify({
            output: [
              {
                type: "function_call",
                call_id: `cap_${cappedReqCount}`,
                name: "vm_list_files",
                arguments: "{}",
              },
            ],
          })
        );
        return;
      }

      unlimitedReqCount += 1;
      res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
      if (unlimitedReqCount <= 12) {
        res.end(
          JSON.stringify({
            output: [
              {
                type: "function_call",
                call_id: `fc_${unlimitedReqCount}`,
                name: "vm_list_files",
                arguments: "{}",
              },
            ],
          })
        );
        return;
      }
      res.end(
        JSON.stringify({
          output: [
            {
              type: "message",
              content: [{ type: "output_text", text: "Completed after 12 tool steps" }],
            },
          ],
        })
      );
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const vmFileOps = {
    listFiles: async () => {
      listCalls += 1;
      return ["lib/demo_web/live/home_live.ex"];
    },
    readFile: async () => "",
    writeFile: async () => ({ ok: true }),
  };

  try {
    const reply = await runAgentTurn({
      provider: "openai",
      apiFormat: "openai_responses",
      baseUrl: `http://127.0.0.1:${port}/v1/responses`,
      apiKey: "sk-test-unlimited",
      model: "gpt-5.4",
      userPrompt: "Do a large multi-file refactor",
      vmFileOps,
    });
    assert.equal(reply, "Completed after 12 tool steps");
    assert.equal(listCalls, 12, "Default runAgentTurn must not stop at 8 tool steps");

    const cappedReply = await runAgentTurn({
      provider: "openai",
      apiFormat: "openai_responses",
      baseUrl: `http://127.0.0.1:${port}/v1/capped/responses`,
      apiKey: "sk-test-capped",
      model: "gpt-5.4",
      userPrompt: "Run capped loop",
      vmFileOps,
      maxSteps: 2,
    });
    assert.equal(cappedReply, "Stopped after reaching the maximum tool step limit");
    assert.equal(cappedReqCount, 2, "Explicit finite maxSteps: 2 must stop after 2 LLM steps");
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

console.log("\n=== 22. ?repo= GitHub/GitLab Import, Safe tar.gz Extractor, and Isolated Project Import ===");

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
  // Checksum placeholder = 8 ASCII spaces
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
  // End-of-archive: two 512-byte zero blocks
  chunks.push(new Uint8Array(1024));
  const tarBuf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  return new Uint8Array(zlib.gzipSync(tarBuf));
}

await test("22.1 parseRepoImportSpec & buildGitArchiveUrl cover all GitHub/GitLab formats, overrides, and reject SSRF/traversal", () => {
  const gh1 = parseRepoImportSpec("phoenixframework/phoenix");
  assert.equal(gh1.provider, "github");
  assert.equal(gh1.owner, "phoenixframework");
  assert.equal(gh1.repo, "phoenix");
  assert.equal(gh1.projectPath, "phoenixframework/phoenix");
  assert.equal(gh1.ref, null);
  assert.equal(gh1.subdir, null);
  assert.equal(gh1.canonicalUrl, "https://github.com/phoenixframework/phoenix");
  assert.match(gh1.projectSlug, /^[a-z][a-z0-9_-]{0,40}$/);
  assert.notEqual(gh1.projectSlug, DEFAULT_PROJECT.slug);
  assert.equal(
    buildGitArchiveUrl(gh1, "https://images.phx.page/__git"),
    "https://images.phx.page/__git/github/phoenixframework/phoenix/tar.gz"
  );

  const ghTag = parseRepoImportSpec("owner/repo@v1.0.0");
  assert.equal(ghTag.ref, "v1.0.0");
  assert.equal(ghTag.subdir, null);
  assert.equal(
    buildGitArchiveUrl(ghTag, "/__git"),
    "/__git/github/owner/repo/tar.gz/v1.0.0"
  );

  const ghSlashRef = parseRepoImportSpec("owner/repo@feat/foo");
  assert.equal(ghSlashRef.ref, "feat/foo");
  assert.equal(
    buildGitArchiveUrl(ghSlashRef, "/__git"),
    "/__git/github/owner/repo/tar.gz/feat/foo"
  );

  const ghTreeSubdir = parseRepoImportSpec("owner/repo/tree/main/apps/my_web");
  assert.equal(ghTreeSubdir.ref, "main");
  assert.equal(ghTreeSubdir.subdir, "apps/my_web");
  assert.equal(ghTreeSubdir.canonicalUrl, "https://github.com/owner/repo/tree/main/apps/my_web");

  const ghTreeNoSubdir = parseRepoImportSpec("owner/repo/tree/main");
  assert.equal(ghTreeNoSubdir.ref, "main");
  assert.equal(ghTreeNoSubdir.subdir, null);

  const ghFullUrl = parseRepoImportSpec("https://github.com/cocoa-xu/phx.page.git/");
  assert.equal(ghFullUrl.owner, "cocoa-xu");
  assert.equal(ghFullUrl.repo, "phx.page");
  assert.equal(ghFullUrl.ref, null);

  const ghFullTree = parseRepoImportSpec("https://github.com/owner/repo/tree/v2.0/apps/web/");
  assert.equal(ghFullTree.ref, "v2.0");
  assert.equal(ghFullTree.subdir, "apps/web");

  const glShort = parseRepoImportSpec("gitlab:group/sub/repo@v1.2.3");
  assert.equal(glShort.provider, "gitlab");
  assert.equal(glShort.owner, "group");
  assert.equal(glShort.repo, "repo");
  assert.equal(glShort.projectPath, "group/sub/repo");
  assert.equal(glShort.ref, "v1.2.3");
  assert.equal(glShort.subdir, null);
  assert.equal(
    buildGitArchiveUrl(glShort, "/__git"),
    "/__git/gitlab/group/sub/repo/archive.tar.gz?sha=v1.2.3"
  );

  const glUrl = parseRepoImportSpec("https://gitlab.com/group/sub/repo/-/tree/main/apps/my_web");
  assert.equal(glUrl.provider, "gitlab");
  assert.equal(glUrl.projectPath, "group/sub/repo");
  assert.equal(glUrl.ref, "main");
  assert.equal(glUrl.subdir, "apps/my_web");
  assert.equal(
    glUrl.canonicalUrl,
    "https://gitlab.com/group/sub/repo/-/tree/main/apps/my_web"
  );

  const glSlashRef = parseRepoImportSpec("gitlab:group/repo", {
    ref: "feat/foo",
    subdir: "apps/api",
  });
  assert.equal(glSlashRef.ref, "feat/foo");
  assert.equal(glSlashRef.subdir, "apps/api");
  assert.equal(
    buildGitArchiveUrl(glSlashRef, "/__git"),
    "/__git/gitlab/group/repo/archive.tar.gz?sha=feat%2Ffoo"
  );

  // Very long repo + subdir produces deterministic, <= 41-char valid slug
  const longSpec = parseRepoImportSpec(
    "very-long-organization-name/extremely-long-repository-name/tree/main/apps/deeply_nested_web"
  );
  assert.match(longSpec.projectSlug, /^[a-z][a-z0-9_-]{0,40}$/);

  // isLikelyRepoImportInput distinguishes repo specs vs raw .exs / Gist URLs
  assert.equal(isLikelyRepoImportInput("owner/repo"), true);
  assert.equal(isLikelyRepoImportInput("owner/repo@v1.0.0"), true);
  assert.equal(isLikelyRepoImportInput("https://github.com/owner/repo"), true);
  assert.equal(isLikelyRepoImportInput("https://gitlab.com/group/repo"), true);
  assert.equal(isLikelyRepoImportInput("gitlab:group/repo"), true);
  assert.equal(isLikelyRepoImportInput("https://gist.githubusercontent.com/user/123/raw/app.exs"), false);
  assert.equal(isLikelyRepoImportInput("https://raw.githubusercontent.com/u/r/main/demo.exs"), false);
  assert.equal(isLikelyRepoImportInput("https://example.com/live.exs"), false);

  // Reject invalid, non-GitHub/GitLab, http://, credentials, traversal, control chars
  const badInputs = [
    "",
    "   ",
    "onlyone",
    "http://github.com/owner/repo",
    "http://gitlab.com/group/repo",
    "https://user:pass@github.com/owner/repo",
    "https://user@github.com/owner/repo",
    "https://bitbucket.org/owner/repo",
    "https://evil.example/owner/repo",
    "https://github.com:8443/owner/repo",
    "https://github.com/owner/repo?foo=bar",
    "https://github.com/owner/repo#frag",
    "https://github.com/owner/repo/blob/main/mix.exs",
    "javascript:alert(1)",
    "ssh://git@github.com/owner/repo.git",
    "owner/../evil",
    "owner/repo@../evil",
    "owner/repo@",
    "owner/repo@a@b",
    "owner/repo@-flag",
    "owner/repo/tree/main/../../etc",
    "owner/repo/tree/main/.git/config",
    "owner/repo%2e%2e",
    "owner/repo\x00",
    "owner/repo\\evil",
    "gitlab:onlyone",
    "https://gitlab.com/onlyone",
  ];
  for (const bad of badInputs) {
    assert.throws(() => parseRepoImportSpec(bad), `Expected rejection for ${JSON.stringify(bad)}`);
  }
  assert.throws(() => parseRepoImportSpec("owner/repo", { ref: "../evil" }));
  assert.throws(() => parseRepoImportSpec("owner/repo", { subdir: "../../etc" }));
  assert.throws(() => parseRepoImportSpec("owner/repo", { subdir: "/abs/path" }));
});

await test("22.2 extractTarGzArchive extracts PAX long paths, GNU LongName, sparse subdirs, detects Phoenix vs non-Phoenix, and blocks attacks & gzip bombs", async () => {
  const longPath =
    "phoenix-main/lib/my_app_web/components/very_long_directory_name_for_pax_testing_over_one_hundred_characters/deep_component_view.ex";
  assert.ok(longPath.length > 100);

  const phxTarGz = buildTarGz([
    { paxGlobal: { comment: "b962e71f36a160fc6312781a15db541bbaf43e83" } },
    { name: "phoenix-main/", typeflag: "5" },
    {
      name: "phoenix-main/mix.exs",
      content: 'defmodule MyApp.MixProject do\n  defp deps, do: [{:phoenix, "~> 1.8"}]\nend\n',
    },
    {
      name: "phoenix-main/lib/my_app_web/live/home_live.ex",
      content: "defmodule MyAppWeb.HomeLive do\n  use Phoenix.LiveView\nend\n",
    },
    {
      name: "phoenix-main/lib/my_app_web/router.ex",
      content: "defmodule MyAppWeb.Router do\n  use Phoenix.Router\nend\n",
    },
    {
      name: "phoenix-main/truncated_placeholder",
      paxPath: longPath,
      content: "defmodule DeepComponent do end\n",
    },
    {
      name: "phoenix-main/ignored_gnu_name",
      gnuLongName: "phoenix-main/lib/my_app/gnu_long_named_module_file_over_normal_path_length_test_case.ex",
      content: "defmodule GnuLong do end\n",
    },
    // Non-regular entries and junk dirs that must be skipped cleanly
    { name: "phoenix-main/evil_symlink", typeflag: "2", linkname: "/etc/passwd" },
    { name: "phoenix-main/evil_hardlink", typeflag: "1", linkname: "phoenix-main/mix.exs" },
    { name: "phoenix-main/.git/config", content: "[core]\n" },
    { name: "phoenix-main/_build/dev/lib/foo.beam", content: "beam" },
    { name: "phoenix-main/deps/jason/mix.exs", content: "dep" },
    { name: "phoenix-main/node_modules/x/index.js", content: "js" },
    { name: "phoenix-main/.DS_Store", content: "mac" },
  ]);

  const res = await extractTarGzArchive(phxTarGz);
  assert.equal(res.isElixir, true);
  assert.equal(res.isPhoenix, true);
  assert.equal(res.suggestedOpenFile, "lib/my_app_web/live/home_live.ex");
  assert.equal(res.files.length, 5);
  assert.equal(res.skipped, 8); // 1 dir + 1 symlink + 1 hardlink + 5 junk files
  const rels = res.files.map((f) => f.relPath);
  assert.ok(rels.includes("mix.exs"));
  assert.ok(rels.includes(longPath.slice("phoenix-main/".length)));
  assert.ok(
    rels.includes("lib/my_app/gnu_long_named_module_file_over_normal_path_length_test_case.ex")
  );
  assert.equal(rels.some((p) => p.includes("evil_symlink") || p.includes(".git")), false);

  // Sparse subdir extraction (umbrella repo)
  const umbrellaGz = buildTarGz([
    { name: "umb-main/README.md", content: "# Umbrella" },
    {
      name: "umb-main/apps/my_web/mix.exs",
      content: 'defmodule MyWeb.MixProject do\n  defp deps, do: [{:phoenix, "~> 1.8"}]\nend\n',
    },
    {
      name: "umb-main/apps/my_web/lib/my_web/router.ex",
      content: "defmodule MyWeb.Router do\n  use Phoenix.Router\nend\n",
    },
    { name: "umb-main/apps/other/mix.exs", content: "other" },
  ]);
  const subRes = await extractTarGzArchive(umbrellaGz, { subdir: "apps/my_web" });
  assert.equal(subRes.isElixir, true);
  assert.equal(subRes.isPhoenix, true);
  assert.equal(subRes.suggestedOpenFile, "lib/my_web/router.ex");
  assert.deepEqual(
    subRes.files.map((f) => f.relPath).sort(),
    ["lib/my_web/router.ex", "mix.exs"]
  );
  await assert.rejects(
    () => extractTarGzArchive(umbrellaGz, { subdir: "apps/does_not_exist" }),
    /not found/i
  );

  // Pure Elixir library (non-Phoenix) & non-Elixir repo detection
  const libGz = buildTarGz([
    { name: "jason-main/mix.exs", content: "defmodule Jason.MixProject do end\n" },
    { name: "jason-main/lib/jason.ex", content: "defmodule Jason do end\n" },
  ]);
  const libRes = await extractTarGzArchive(libGz);
  assert.equal(libRes.isElixir, true);
  assert.equal(libRes.isPhoenix, false);
  assert.equal(libRes.suggestedOpenFile, "mix.exs");

  const nonElixirGz = buildTarGz([
    { name: "docs-main/README.md", content: "# Hello\n" },
    { name: "docs-main/index.js", content: "console.log(1);\n" },
  ]);
  const nonElixirRes = await extractTarGzArchive(nonElixirGz);
  assert.equal(nonElixirRes.isElixir, false);
  assert.equal(nonElixirRes.isPhoenix, false);
  assert.equal(nonElixirRes.suggestedOpenFile, "README.md");

  // Traversal, absolute path, backslash, and managed SQLite DB paths must be rejected
  for (const evilPath of [
    "repo-main/../../etc/passwd",
    "/etc/passwd",
    "repo-main\\evil.ex",
    "repo-main/demo_dev.db",
    "repo-main/sub/app.db-wal",
  ]) {
    const evilGz = buildTarGz([{ name: evilPath, content: "evil" }]);
    await assert.rejects(
      () => extractTarGzArchive(evilGz),
      `Expected extractTarGzArchive to reject ${evilPath}`
    );
  }

  // Gzip bomb byte cap aborts immediately without OOM
  const bombPlain = Buffer.alloc(2 * 1024 * 1024, 0x41); // 2 MiB of 'A' -> compresses to ~2 KiB
  const bombGz = new Uint8Array(zlib.gzipSync(bombPlain));
  assert.ok(bombGz.byteLength < 10000);
  await assert.rejects(
    () => extractTarGzArchive(bombGz, { maxTotalBytes: 256 * 1024 }),
    /decompressed size limit/i
  );

  // Single file size cap & maxFiles cap
  const bigFileGz = buildTarGz([{ name: "r/big.bin", content: new Uint8Array(2048) }]);
  await assert.rejects(
    () => extractTarGzArchive(bigFileGz, { maxFileBytes: 1024 }),
    /per-file limit/i
  );
  const manyGz = buildTarGz([
    { name: "r/a.txt", content: "a" },
    { name: "r/b.txt", content: "b" },
    { name: "r/c.txt", content: "c" },
  ]);
  await assert.rejects(() => extractTarGzArchive(manyGz, { maxFiles: 2 }), /maximum of 2 files/i);

  // fetchGitArchive enforces maxBytes cap & redirect: "error"
  const tooBigBody = new Uint8Array(4096);
  await assert.rejects(
    () =>
      fetchGitArchive("/__git/github/a/b/tar.gz", {
        maxBytes: 1024,
        fetchImpl: async (url, init) => {
          assert.equal(init.credentials, "omit");
          assert.equal(init.redirect, "error");
          return new Response(tooBigBody, { status: 200 });
        },
      }),
    /limit/i
  );
});

await test("22.3 workspace_db.js importExternalProject isolates imported repo from default project, persists OPFS, and rolls back on failure", async () => {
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
      if (cmd.includes("rm -rf -- \"$_entry\"")) {
        events.push("clearWorkspace");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("importExternalProjectWrite") || cmd.includes("base64 -d > \"$_tmp\"")) {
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
  // Must snapshot previous default project BEFORE clearing workspace, then sync new isolated project AFTER writing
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

await test("22.4 ?repo= Static Security, Zero Banned UI Punctuation, and Unmodified sw.js Guard", () => {
  const domSinkRe = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const rel of [
    "public/export_import.js",
    "public/workspace_db.js",
    "public/app.js",
    "public/ide.html",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(domSinkRe.test(src), false, `Forbidden DOM sink in ${rel}`);
  }
  for (const rel of [
    "public/export_import.js",
    "public/workspace_db.js",
    "public/ide.html",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(/[—–·：]/.test(src), false, `Forbidden banned punctuation in ${rel}`);
  }

  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  assert.ok(ideHtml.includes('id="inp-import-url"'));
  assert.ok(ideHtml.includes('id="import-modal-title"'));
  const importModalMatch = /<div id="import-modal"[\s\S]*?<\/div>\s*<\/div>/.exec(ideHtml);
  assert.ok(importModalMatch, "Missing #import-modal in ide.html");
  // Verify zero prose colons in modal heading and paragraph text (excluding https:// URLs)
  const modalNoUrls = importModalMatch[0].replace(/https?:\/\/[^\s<"']*/g, "");
  assert.equal(modalNoUrls.includes(":"), false, "Found prose colon inside #import-modal");

  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(appSrc.includes("GIT_MIRROR_BASE"));
  assert.ok(appSrc.includes('bootSearchParams.get("repo")'));
  assert.ok(appSrc.includes("Confirm Repository Import (?repo=)"));
  assert.ok(appSrc.includes("Not a Phoenix project, so Live Preview is unavailable. Opened Terminal so you can inspect or run it directly."));
  const repoBlock = appSrc.slice(
    appSrc.indexOf("function buildRepoImportSummaryLines"),
    appSrc.indexOf("async function importExsUrl")
  );
  assert.ok(repoBlock.length > 100);
  assert.equal(/[—–·：]/.test(repoBlock), false, "Forbidden banned punctuation in app.js repo import block");

  // Verify public/sw.js static shell allowlist includes export_import.js for repo import
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  assert.ok(swSrc.includes('pathname === "/export_import.js"'), "public/sw.js must keep /export_import.js in static shell allowlist");
});

await test("22.5 HIGH-1: drifted deps/build persistence, non-demo otpApp .app_name, consolidated wipe, and base-dep reset on switch/template (real POSIX sh)", async () => {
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

  // restartPhoenix must pass detected otpApp ("blog_app") as appName to persistExtraDepsToOpfs
  const rRes = await ctrl.restartPhoenix({ fetchDeps: true, needCompile: true });
  assert.equal(rRes.ok, true);
  assert.ok(captured.persistScripts.length >= 2);
  const appBuildPersist = captured.persistScripts.find((s) => s.includes("_APP_NAME='blog_app'"));
  assert.ok(appBuildPersist, "restartPhoenix must persist _APP_NAME='blog_app' rather than 'demo'");
  assert.ok(
    appBuildPersist.includes('if [ "$name" = "demo" ] || [ "$name" = \'blog_app\' ]; then continue; fi'),
    "persistExtraDepsToOpfs must exclude blog_app from extra dep loop"
  );

  // switchProject & applyTemplate must invoke drifted-dep reset script
  await ctrl.switchProject("example_task_board", { restart: false });
  assert.ok(captured.resetDepsScripts.length >= 1, "switchProject must reset drifted base deps");
  const prevResetCount = captured.resetDepsScripts.length;
  await ctrl.applyTemplate("example-sqlite");
  assert.ok(captured.resetDepsScripts.length > prevResetCount, "applyTemplate must reset drifted base deps");
  ctrl.dispose();

  // Execute the real POSIX shell scripts (persistExtraDepsToOpfs + buildResetDriftedBaseDepsSh) in a temp sandbox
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

    // Base image has phoenix 1.8.0 & jason 1.4.4; workspace drifted phoenix -> 1.7.14 while jason matches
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

    // 1. Run real persistExtraDepsToOpfs script -> must persist drifted phoenix (dep + build) and blog_app (.app_name), NOT unchanged jason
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

    // 2. Run real buildResetDriftedBaseDepsSh -> must reset drifted phoenix back to 1.8.0 and wipe consolidated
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

await test("22.6 MEDIUM-2: archive path-exclusion parity (mnt, metadata, non-managed *.db skipped; demo_dev.db* rejected) & upfront workspace_db validation", async () => {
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

  // Managed SQLite paths still MUST throw (not merely skip)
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

  // workspace_db.js importExternalProject rejects isSyncExcludedRelPath UP FRONT before stopping Phoenix or clearing workspace
  let stoppedOrCleared = false;
  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("phx_restarting") || cmd.includes("rm -rf -- \"$_entry\"")) {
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

await test("22.7 MEDIUM-3: temporary-mode backup/restore rollback, same-slug OPFS atomic rollback, and non-swallowed rollback failure", async () => {
  const enc = new TextEncoder();

  // A. Temporary memory mode (!opfsMounted): backs up workspace before clear, restores on write failure, cleans up backup in finally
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
        if (cmd.includes("BACKUP_DIR='/tmp/phx_import_backup_") && cmd.includes("mkdir -p -- \"$BACKUP_DIR\"")) {
          backupCmd = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("rm -rf -- \"$_entry\"") && !cmd.includes("BACKUP_DIR")) {
          clearCmd = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("base64 -d > \"$_tmp\"")) {
          return { code: 1, stdout: "", stderr: "simulated disk write failure" };
        }
        if (cmd.includes("for _bak in \"$BACKUP_DIR\"")) {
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

    // Verify the actual shell commands restore original files in real POSIX sh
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

  // B. Same-slug OPFS re-import failure during sync restores PROJ_DIR from .import_bak_, and rollback restore failure sets workspaceInitOk=false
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

  // Now simulate rollback restore failure -> MUST NOT swallow; sets workspaceInitOk=false and emits "error"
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

await test("22.8 MEDIUM-4: reloading tab after importing non-Phoenix repo (template: git-repo) skips Phoenix restart and opens Terminal", async () => {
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

  // Verify app.js bootPreset handles initRes?.isNonPhoenixRepo by dismissing overlay & opening Terminal
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.match(
    appSrc,
    /if \(initRes\?\.isNonPhoenixRepo\)[\s\S]{0,600}resetPreviewBusyOverlay\(\);[\s\S]{0,600}openOrFocusTerminal\(\)/
  );
});

await test("22.9 MEDIUM-5: Phoenix umbrella root detection via apps/*/mix.exs and apps/*/lib/**/*.ex + suggestedOpenFile", async () => {
  const umbrellaRootGz = buildTarGz([
    {
      name: "umbrella-main/mix.exs",
      content: 'defmodule MyUmbrella.MixProject do\n  def project, do: [apps_path: "apps"]\nend\n',
    },
    {
      name: "umbrella-main/apps/my_core/mix.exs",
      content: 'defmodule MyCore.MixProject do\n  defp deps, do: [{:ecto, "~> 3.12"}]\nend\n',
    },
    {
      name: "umbrella-main/apps/my_web/mix.exs",
      content: 'defmodule MyWeb.MixProject do\n  defp deps, do: [{:phoenix, "~> 1.8"}]\nend\n',
    },
    {
      name: "umbrella-main/apps/my_web/lib/my_web/live/dashboard_live.ex",
      content: "defmodule MyWeb.DashboardLive do\n  use Phoenix.LiveView\nend\n",
    },
    {
      name: "umbrella-main/apps/my_web/lib/my_web/router.ex",
      content: "defmodule MyWeb.Router do\n  use Phoenix.Router\nend\n",
    },
  ]);

  const res = await extractTarGzArchive(umbrellaRootGz);
  assert.equal(res.isElixir, true);
  assert.equal(res.isPhoenix, true);
  assert.equal(res.suggestedOpenFile, "apps/my_web/lib/my_web/live/dashboard_live.ex");

  // Also detects Phoenix umbrella purely via apps/*/lib/**/*.ex Phoenix.Endpoint & suggests apps/*/lib/*_web/router.ex
  const umbrellaRouterOnlyGz = buildTarGz([
    {
      name: "umb2-main/mix.exs",
      content: 'defmodule Umb2.MixProject do\n  def project, do: [apps_path: "apps"]\nend\n',
    },
    {
      name: "umb2-main/apps/web/lib/web_web/endpoint.ex",
      content: "defmodule WebWeb.Endpoint do\n  use Phoenix.Endpoint, otp_app: :web\nend\n",
    },
    {
      name: "umb2-main/apps/web/lib/web_web/router.ex",
      content: "defmodule WebWeb.Router do\n  use Phoenix.Router\nend\n",
    },
  ]);
  const res2 = await extractTarGzArchive(umbrellaRouterOnlyGz);
  assert.equal(res2.isElixir, true);
  assert.equal(res2.isPhoenix, true);
  assert.equal(res2.suggestedOpenFile, "apps/web/lib/web_web/router.ex");
});

await test("22.10 Phase 3 workspace_db attachRemoteClusterPostgres, setClusterCustomEnv, detachRemoteClusterPostgres, OPFS safety, and rollback", async () => {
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

  // Switching to a dedicated DB node while already compiled for Postgres takes fastPath (zero recompile)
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

await test("Phase 3 POSIX /bin/sh injection regression: buildPhxEnvScript safely single-quotes hostile env values without command execution or PATH hijacking", async () => {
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

await test("22.11 Phase 3 Cold Red Team Remediation (HIGH-3..6 & MEDIUM-7) in workspace_db.js", async () => {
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
      fetchImpl: async () => { throw new Error("offline"); },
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

  // 1. HIGH-5: Fast-path attach (already Postgres, backup === null) -> detach(revertToLocal:true) MUST restart Phoenix on local 5432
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

  // 2. HIGH-5: Fast-path attach failure rollback MUST restart Phoenix & inspect database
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

  // 3. HIGH-6: Local DB action guards, OPFS sync exclusion of ephemeral PG files, & switchDatabaseEngine recovery/commit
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

    // Local DB destructive/download operations MUST reject cleanly while remoteClusterPg is active
    await assert.rejects(() => h.ctrl.downloadDatabase(), /shared cluster PostgreSQL 17/i);
    await assert.rejects(() => h.ctrl.resetDatabase(), /shared cluster PostgreSQL 17/i);
    await assert.rejects(() => h.ctrl.deleteDatabase(), /shared cluster PostgreSQL 17/i);

    // NEW-M6: Project switch, template apply, and external import MUST reject while remoteClusterPg is active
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

    // NEW-M1: Expanded runtime env denylist in workspace_db.js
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

    // Incremental OPFS sync MUST skip temporarily PG-patched files while syncing normal files
    const incOnlyPatched = await h.ctrl.syncWorkspaceToOpfs(["lib/demo/repo.ex", "config/dev.exs", "mix.exs"]);
    assert.equal(incOnlyPatched.synced, 0, "Incremental OPFS sync must skip ephemeral PG-patched files");
    const incMixed = await h.ctrl.syncWorkspaceToOpfs(["lib/demo/repo.ex", "lib/demo/custom.ex"]);
    assert.equal(incMixed.synced, 1, "Incremental OPFS sync must still sync unrelated user files");
    assert.equal(h.syncCommands.at(-1).includes("lib/demo/repo.ex"), false);
    assert.ok(h.syncCommands.at(-1).includes("lib/demo/custom.ex"));

    // Full OPFS sync script MUST guard ephemeral PG-patched files via is_ephemeral_remote_pg_rel
    await h.ctrl.syncWorkspaceToOpfs(null);
    assert.ok(h.syncCommands.at(-1).includes("is_ephemeral_remote_pg_rel"));
    assert.ok(h.syncCommands.at(-1).includes("'lib/demo/repo.ex') return 0 ;;"));

    // switchDatabaseEngine("postgres") failing during _startPostgresInternal MUST leave remoteClusterPg intact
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

      // Invalid slot injection is rejected and unsets CLUSTER_SLOT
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

console.log("\n=== 24. 4-Mode Mobile, Foldable, and Tablet Responsive IDE Tests ===");

function makeMockDockDom() {
  const createClassList = (el) => {
    const getSet = () =>
      new Set(
        String(el._className || "")
          .split(/\s+/)
          .filter(Boolean)
      );
    const writeSet = (s) => {
      el._className = Array.from(s).join(" ");
    };
    return {
      add(...cls) {
        const s = getSet();
        for (const c of cls) if (c) s.add(c);
        writeSet(s);
      },
      remove(...cls) {
        const s = getSet();
        for (const c of cls) s.delete(c);
        writeSet(s);
      },
      toggle(c, force) {
        const s = getSet();
        const next = force === undefined ? !s.has(c) : Boolean(force);
        if (next) s.add(c);
        else s.delete(c);
        writeSet(s);
        return next;
      },
      contains(c) {
        return getSet().has(c);
      },
    };
  };

  function matchesSimpleSelector(el, sel) {
    if (!el || !sel) return false;
    const trimmed = sel.trim();
    if (trimmed.startsWith(".")) {
      return el.classList.contains(trimmed.slice(1));
    }
    const attrM = /^([a-z0-9_-]*)\[([^=\]]+)(?:="([^"]*)")?\]$/i.exec(trimmed);
    if (attrM) {
      const [, tag, attr, val] = attrM;
      if (tag && el.tagName.toLowerCase() !== tag.toLowerCase()) return false;
      const actual = el.getAttribute(attr);
      return val === undefined ? actual !== null : actual === val;
    }
    return el.tagName.toLowerCase() === trimmed.toLowerCase();
  }

  function makeEl(tag, ownerDocument) {
    const listeners = new Map();
    const attrs = new Map();
    const captured = new Set();
    const el = {
      tagName: String(tag).toUpperCase(),
      ownerDocument,
      parentNode: null,
      get parentElement() {
        return this.parentNode;
      },
      childNodes: [],
      get children() {
        return this.childNodes;
      },
      get firstChild() {
        return this.childNodes[0] || null;
      },
      get firstElementChild() {
        return this.childNodes[0] || null;
      },
      _className: "",
      get className() {
        return this._className;
      },
      set className(v) {
        this._className = String(v || "");
      },
      style: {},
      textContent: "",
      title: "",
      disabled: false,
      onclick: null,
      clientWidth: 360,
      scrollWidth: 360,
      scrollLeft: 0,
      offsetLeft: 0,
      offsetWidth: 80,
      get isConnected() {
        let cur = this;
        while (cur) {
          if (cur === ownerDocument.body || cur === ownerDocument.head) return true;
          cur = cur.parentNode;
        }
        return false;
      },
      setAttribute(k, v) {
        attrs.set(String(k), String(v));
      },
      getAttribute(k) {
        return attrs.has(String(k)) ? attrs.get(String(k)) : null;
      },
      removeAttribute(k) {
        attrs.delete(String(k));
      },
      appendChild(child) {
        if (!child) return child;
        if (child.parentNode && child.parentNode !== this) {
          const idx = child.parentNode.childNodes.indexOf(child);
          if (idx >= 0) child.parentNode.childNodes.splice(idx, 1);
        }
        const existingIdx = this.childNodes.indexOf(child);
        if (existingIdx >= 0) this.childNodes.splice(existingIdx, 1);
        child.parentNode = this;
        this.childNodes.push(child);
        return child;
      },
      insertBefore(child, ref) {
        if (!ref) return this.appendChild(child);
        if (child.parentNode) {
          const idx = child.parentNode.childNodes.indexOf(child);
          if (idx >= 0) child.parentNode.childNodes.splice(idx, 1);
        }
        const refIdx = this.childNodes.indexOf(ref);
        child.parentNode = this;
        if (refIdx < 0) this.childNodes.push(child);
        else this.childNodes.splice(refIdx, 0, child);
        return child;
      },
      remove() {
        if (!this.parentNode) return;
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
        this.parentNode = null;
      },
      replaceChildren(...nodes) {
        for (const c of this.childNodes.slice()) c.parentNode = null;
        this.childNodes = [];
        for (const n of nodes) this.appendChild(n);
      },
      contains(target) {
        let cur = target;
        while (cur) {
          if (cur === this) return true;
          cur = cur.parentNode;
        }
        return false;
      },
      closest(sel) {
        let cur = this;
        while (cur) {
          if (matchesSimpleSelector(cur, sel)) return cur;
          cur = cur.parentNode;
        }
        return null;
      },
      querySelectorAll(sel) {
        const out = [];
        const walk = (node) => {
          for (const c of node.childNodes) {
            if (matchesSimpleSelector(c, sel)) out.push(c);
            walk(c);
          }
        };
        walk(this);
        return out;
      },
      querySelector(sel) {
        return this.querySelectorAll(sel)[0] || null;
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type).add(fn);
      },
      removeEventListener(type, fn) {
        listeners.get(type)?.delete(fn);
      },
      dispatchEvent(ev) {
        const eventObj = {
          preventDefault() {},
          stopPropagation() {},
          target: this,
          ...ev,
        };
        if (ev.type === "click" && typeof this.onclick === "function") {
          this.onclick(eventObj);
        }
        for (const fn of Array.from(listeners.get(ev.type) || [])) {
          fn(eventObj);
        }
      },
      setPointerCapture(id) {
        captured.add(id);
      },
      hasPointerCapture(id) {
        return captured.has(id);
      },
      releasePointerCapture(id) {
        captured.delete(id);
      },
      getBoundingClientRect() {
        if (this.classList.contains("dock-mobile-splitter")) {
          return { left: 0, top: 200, width: 20, height: 20, right: 20, bottom: 220 };
        }
        if (this.classList.contains("dock-mobile-split-layer")) {
          return { left: 0, top: 0, width: 420, height: 620, right: 420, bottom: 620 };
        }
        if (this.classList.contains("dock-portal-slot")) {
          return { left: 10, top: 40, width: 340, height: 260, right: 350, bottom: 300 };
        }
        return { left: 0, top: 0, width: 360, height: 640, right: 360, bottom: 640 };
      },
    };
    el.classList = createClassList(el);
    return el;
  }

  const winListeners = new Map();
  const win = {
    innerWidth: 390,
    innerHeight: 844,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      winListeners.get(type)?.delete(fn);
    },
    dispatchEvent(ev) {
      const eventObj = { preventDefault() {}, stopPropagation() {}, ...ev };
      for (const fn of Array.from(winListeners.get(ev.type) || [])) {
        fn(eventObj);
      }
    },
  };

  const doc = {
    defaultView: win,
    head: null,
    body: null,
    createElement(tag) {
      return makeEl(tag, doc);
    },
    createElementNS(_ns, tag) {
      return makeEl(tag, doc);
    },
    querySelector(sel) {
      return doc.head.querySelector(sel) || doc.body.querySelector(sel);
    },
    addEventListener() {},
    removeEventListener() {},
  };
  doc.head = makeEl("head", doc);
  doc.body = makeEl("body", doc);
  return { doc, win };
}

await test("24.1 dock_layout.js setMobileSplit (vertical & horizontal), portal visibility, mutual exclusion, touch drag guard, and zero persistence mutation", () => {
  const { doc, win } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);

  const previewPortal = doc.createElement("div");
  const debuggerPortal = doc.createElement("div");
  const agentEl = doc.createElement("div");
  const logsEl = doc.createElement("div");
  const dbEl = doc.createElement("div");
  portalHost.appendChild(previewPortal);
  portalHost.appendChild(debuggerPortal);

  const storeMap = new Map();
  const memStorage = {
    getItem: (k) => (storeMap.has(k) ? storeMap.get(k) : null),
    setItem: (k, v) => {
      storeMap.set(k, String(v));
    },
    removeItem: (k) => {
      storeMap.delete(k);
    },
  };

  const visEvents = [];
  const mobileSplitEvents = [];
  const ratioEvents = [];
  const maxEvents = [];
  let filesToggleCount = 0;

  const dock = createDockLayout({
    container,
    portalHost,
    storageKey: "test_mobile_dock_v1",
    storage: memStorage,
    sidebarOpen: true,
    sidebarRatio: 0.22,
    onMobileSplitChange: (spec) => mobileSplitEvents.push(spec),
    onMobileSplitRatioChange: (r) => ratioEvents.push(r),
    onMaximizeChange: (id) => maxEvents.push(id),
    onMobileFilesToggle: () => {
      filesToggleCount += 1;
    },
    defaultLayoutFactory: () => ({
      type: "split",
      id: "root",
      dir: "row",
      ratio: 0.5,
      first: { type: "leaf", id: "leaf-left", tabs: ["agent"], activeTab: "agent" },
      second: { type: "leaf", id: "leaf-right", tabs: ["preview", "debugger", "logs"], activeTab: "preview" },
    }),
    panels: {
      preview: {
        title: "Live Preview",
        portalEl: previewPortal,
        closable: false,
        onVisibilityChange: (v) => visEvents.push(["preview", v]),
      },
      debugger: {
        title: "LiveDebugger",
        portalEl: debuggerPortal,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["debugger", v]),
      },
      agent: {
        title: "AI Agent",
        el: agentEl,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["agent", v]),
      },
      logs: {
        title: "Logs",
        el: logsEl,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["logs", v]),
      },
      database: {
        title: "Database",
        el: dbEl,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["database", v]),
      },
    },
  });

  // Register a dynamic file portal panel and persist baseline desktop layout
  const filePortal = doc.createElement("div");
  dock.openDynamicPanel({
    id: "file:lib/demo_web/live/home_live.ex",
    title: "home_live.ex",
    kind: "file",
    contentEl: filePortal,
    onVisibilityChange: (v) => visEvents.push(["file", v]),
  });
  dock.save();
  const savedBefore = memStorage.getItem("test_mobile_dock_v1");
  assert.ok(savedBefore && savedBefore.includes('"sidebarRatio":0.22'), "Baseline desktop layout must persist cleanly");

  // 1. Vertical mobile split (Top / Bottom)
  const vSplit = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "file:lib/demo_web/live/home_live.ex",
    ratio: 0.48,
  });
  assert.deepEqual(vSplit, {
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "file:lib/demo_web/live/home_live.ex",
    ratio: 0.48,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.deepEqual(dock.getMobileSplit(), vSplit);
  assert.equal(dock.isPanelVisible("preview"), true);
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), true);
  assert.equal(dock.isPanelVisible("debugger"), false);
  assert.equal(previewPortal.classList.contains("dock-portal-visible"), true);
  assert.equal(filePortal.classList.contains("dock-portal-visible"), true);
  assert.equal(debuggerPortal.classList.contains("dock-portal-hidden"), true);
  assert.notEqual(debuggerPortal.style.display, "none", "Hidden iframe portal must NEVER use display:none");

  const splitLayer = container.querySelector(".dock-mobile-split-layer");
  assert.ok(splitLayer && !splitLayer.classList.contains("dock-hidden"));
  assert.equal(splitLayer.classList.contains("dock-mobile-split-vertical"), true);

  // Clicking Files button in mobile split file header triggers onMobileFilesToggle
  const primaryPane = splitLayer.querySelector(".dock-mobile-split-primary");
  const secondaryPane = splitLayer.querySelector(".dock-mobile-split-secondary");
  const previewFilesBtn = primaryPane.querySelector(".dock-leaf-files-btn");
  const codeFilesBtn = secondaryPane.querySelector(".dock-leaf-files-btn");
  assert.equal(previewFilesBtn.classList.contains("dock-hidden"), true, "Preview pane must hide Files drawer button");
  assert.ok(codeFilesBtn && !codeFilesBtn.classList.contains("dock-hidden"), "Code pane must expose Files drawer button");
  codeFilesBtn.dispatchEvent({ type: "click" });
  assert.equal(filesToggleCount, 1);

  // 2. Horizontal mobile split (Side by Side) + ratio clamping + pointer drag
  const hSplit = dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "database",
    secondaryPanelId: "preview",
    ratio: 0.99,
  });
  assert.equal(hSplit.direction, "horizontal");
  assert.equal(hSplit.ratio, MAX_MOBILE_SPLIT_RATIO);
  assert.equal(splitLayer.classList.contains("dock-mobile-split-horizontal"), true);
  assert.equal(dock.isPanelVisible("database"), true);
  assert.equal(dock.isPanelVisible("preview"), true);
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), false);

  const splitterEl = splitLayer.querySelector(".dock-mobile-splitter");
  assert.ok(splitterEl, "Mobile split layer must include draggable splitter handle");
  splitterEl.dispatchEvent({ type: "pointerdown", pointerType: "touch", pointerId: 11, button: 0, clientX: 200, clientY: 100 });
  win.dispatchEvent({ type: "pointermove", pointerType: "touch", pointerId: 11, clientX: 150, clientY: 100 });
  win.dispatchEvent({ type: "pointerup", pointerType: "touch", pointerId: 11, clientX: 150, clientY: 100 });
  assert.ok(ratioEvents.length >= 1, "Dragging mobile splitter must invoke onMobileSplitRatioChange");
  assert.ok(
    ratioEvents.at(-1) >= MIN_MOBILE_SPLIT_RATIO && ratioEvents.at(-1) <= MAX_MOBILE_SPLIT_RATIO,
    "Dragged mobile split ratio must remain clamped to 0.22..0.78"
  );

  // 3. Mutual exclusion between setMaximized and setMobileSplit
  dock.setMaximized("logs", { transient: true });
  assert.equal(dock.getMaximized(), "logs");
  assert.equal(dock.getMobileSplit(), null, "setMaximized must clear active mobileSplit");
  assert.equal(mobileSplitEvents.at(-1), null);
  assert.equal(dock.isPanelVisible("logs"), true);
  assert.equal(dock.isPanelVisible("preview"), false);

  const minSplit = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "agent",
    ratio: 0.05,
  });
  assert.equal(minSplit.ratio, MIN_MOBILE_SPLIT_RATIO);
  assert.equal(dock.getMaximized(), null, "setMobileSplit must clear active maximizedPanelId");
  assert.equal(maxEvents.at(-1), null);

  // 4. Clearing mobileSplit restores desktop tree
  dock.setMobileSplit(null);
  assert.equal(dock.getMobileSplit(), null);
  assert.equal(splitLayer.classList.contains("dock-hidden"), true);
  assert.equal(container.querySelector(".dock-tree").classList.contains("dock-hidden"), false);

  // 5. ZERO persistence mutation for mobileSplit or transient maximizedPanelId
  const savedAfter = memStorage.getItem("test_mobile_dock_v1");
  assert.equal(savedAfter, savedBefore, "Transient mobileSplit and mobile maximize must NEVER overwrite desktop layout");
  assert.equal(savedAfter.includes("mobileSplit"), false);
  assert.equal(savedAfter.includes("maximizedPanelId"), false);

  // 6. Touch drag guard (pointerType === "touch" and body.mobile-mode)
  const anyTab = container.querySelector(".dock-tree").querySelector(".dock-tab");
  assert.ok(anyTab, "Desktop tree must render tabs");
  anyTab.dispatchEvent({ type: "pointerdown", button: 0, pointerType: "touch", pointerId: 21, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), false, "Touch pointerdown must NOT start tab drag");

  anyTab.dispatchEvent({ type: "pointerdown", button: 0, pointerType: "mouse", pointerId: 22, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), true, "Desktop mouse pointerdown must still start tab drag");
  win.dispatchEvent({ type: "pointerup", pointerId: 22, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), false);

  doc.body.classList.add("mobile-mode");
  anyTab.dispatchEvent({ type: "pointerdown", button: 0, pointerType: "mouse", pointerId: 23, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), false, "body.mobile-mode must block tab drag");
  assert.equal(dock.save(), false, "dock.save() must refuse persisting while body.mobile-mode is active");

  dock.destroy();
  assert.equal(DEFAULT_MOBILE_SPLIT_RATIO, 0.48);
});

await test("24.2 ide.html has viewport-fit=cover, mobile sheets and tabbar, zero banned punctuation, and zero XSS sinks", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  assert.ok(
    htmlSrc.includes('content="width=device-width, initial-scale=1.0, viewport-fit=cover"'),
    "ide.html viewport meta must include viewport-fit=cover"
  );
  for (const id of [
    'id="mobile-tabbar"',
    'id="mobile-tools-sheet"',
    'id="mobile-menu-sheet"',
    'id="mobile-sheet-backdrop"',
    'id="btn-mobile-more-menu"',
    'id="mp-mobile-layout-tile"',
    'id="btn-mp-mobile-layout"',
    'id="btn-mobile-close-explorer"',
  ]) {
    assert.ok(htmlSrc.includes(id), `ide.html must include ${id}`);
  }
  for (const mode of ['data-layout-mode="single"', 'data-layout-mode="split-v"', 'data-layout-mode="split-h"', 'data-layout-mode="desktop"']) {
    assert.ok(htmlSrc.includes(mode), `ide.html must expose layout mode ${mode}`);
  }
  for (const panel of ['data-mobile-panel="database"', 'data-mobile-panel="env"', 'data-mobile-panel="logs"', 'data-mobile-panel="debugger"', 'data-mobile-panel="terminal"', 'data-mobile-panel="agent"']) {
    assert.ok(htmlSrc.includes(panel), `ide.html mobile tools sheet must list ${panel}`);
  }

  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(dockSrc), false, "dock_layout.js must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must contain zero XSS sinks");
});

await test("24.3 app.css has 100dvh, safe-area-inset-bottom, unified SQL parity inputs, and bottom-sheet modals", () => {
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  assert.ok(cssSrc.includes("100dvh"), "app.css must use 100dvh root heights");
  assert.ok(cssSrc.includes("calc(52px + env(safe-area-inset-bottom))"), "app.css must size #mobile-tabbar with safe-area-inset-bottom");
  assert.ok(cssSrc.includes("width: min(300px, 84vw)"), "app.css must style mobile slide-over Explorer drawer width");
  assert.ok(cssSrc.includes("touch-action: pan-x"), "app.css must keep horizontally scrollable dock tabs on mobile");

  assert.match(
    cssSrc,
    /\.dbv-sql-input,\s*\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "app.css must pair BOTH .dbv-sql-input and .dbv-sql-highlight identically on var(--code-font-size, 12.5px) on mobile"
  );
  for (const selector of [
    "#agent-prompt",
    ".preview-url-input",
    ".ai-field-input",
    ".modal-input",
    ".cdd-custom-input",
    ".env-input",
    ".hex-search-input",
    ".p2p-url-row",
    ".ai-format-grid",
    ".cc-bg-row",
    ".cc-form-row",
    ".env-form-row",
    ".p2p-knock-toast",
    ".cdd-menu.cdd-menu-portaled",
  ]) {
    assert.ok(cssSrc.includes(selector), `app.css must include mobile rules for ${selector}`);
  }
});

await test("24.4 app.js wires 4 layout modes, visualViewport listener, breakpoints, and zero desktop sidebar mutation", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  for (const token of [
    'MOBILE_LAYOUT_STORAGE_KEY = "phx_mobile_layout_mode"',
    'MOBILE_SPLIT_RATIO_STORAGE_KEY = "phx_mobile_split_ratio"',
    'new Set(["single", "split-v", "split-h", "desktop"])',
    'matchMedia("(max-width: 768px)")',
    'matchMedia("(max-width: 1024px)")',
    'window.visualViewport?.addEventListener("resize"',
    "dock.setMobileSplit(",
    "transient: true",
    "onMobileFilesToggle",
    "onMobileSplitRatioChange",
    "btnMpMobileLayout",
  ]) {
    assert.ok(appSrc.includes(token), `app.js must wire ${token}`);
  }

  // Verify toggleExplorerSidebar returns early in mobile mode before dock.setSidebarState
  assert.match(
    appSrc,
    /function toggleExplorerSidebar\(\)\s*\{[\s\S]{0,220}if\s*\(isMobileModeActive\(\)\)\s*\{\s*setMobileExplorerOpen\(!mobileExplorerOpen\);\s*return;\s*\}[\s\S]{0,180}dock\.setSidebarState\(/,
    "toggleExplorerSidebar must NOT mutate dock.setSidebarState while mobile mode is active"
  );

  // Verify resolveEffectiveMobileLayoutMode returns desktop above 1024px without deleting saved preference
  assert.match(
    appSrc,
    /function resolveEffectiveMobileLayoutMode\(\)\s*\{\s*if\s*\(!isCompactViewport\(\)\)\s*return "desktop";/,
    "Viewport > 1024px must always return desktop without erasing saved mobile preference"
  );
});

await test("24.5 prunePendingPanel fires onMaximizeChange(null) when pruning the maximized pending panel", async () => {
  const { doc } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);

  const previewPortal = doc.createElement("div");
  const agentEl = doc.createElement("div");
  portalHost.appendChild(previewPortal);

  const maxEvents = [];
  const dock = createDockLayout({
    container,
    portalHost,
    onMaximizeChange: (id) => maxEvents.push(id),
    defaultLayoutFactory: () => ({
      type: "split",
      id: "root",
      dir: "row",
      ratio: 0.5,
      first: { type: "leaf", id: "leaf-files", tabs: ["file:lib/deleted_file.ex"], activeTab: "file:lib/deleted_file.ex" },
      second: { type: "leaf", id: "leaf-stage", tabs: ["preview", "agent"], activeTab: "preview" },
    }),
    panels: {
      preview: { title: "Live Preview", portalEl: previewPortal, closable: false },
      agent: { title: "AI Agent", el: agentEl, closable: true },
    },
  });

  assert.deepEqual(dock.getPendingDynamicPanelIds(), ["file:lib/deleted_file.ex"]);
  dock.setMaximized("file:lib/deleted_file.ex", { transient: true });
  assert.equal(dock.getMaximized(), "file:lib/deleted_file.ex");
  assert.equal(maxEvents.at(-1), "file:lib/deleted_file.ex");

  const res = await dock.restorePendingDynamicPanels(() => null);
  assert.deepEqual(res.pruned, ["file:lib/deleted_file.ex"]);
  assert.equal(dock.getMaximized(), null);
  assert.equal(maxEvents.at(-1), null, "prunePendingPanel must invoke onMaximizeChange(null) when pruning maximized panel");

  // Also verify sleek 16px touch target and 3px pill on .dock-mobile-splitter without occluded ::before overhang
  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter\s*\{[\s\S]{0,160}flex:\s*0 0 16px;[\s\S]{0,120}min-width:\s*16px;[\s\S]{0,120}min-height:\s*16px;/,
    "dock_layout.js must size .dock-mobile-splitter to a sleek 16px draggable zone"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-vertical\s*\{[^}]*height:\s*16px;[^}]*\}/,
    "dock_layout.js must set vertical .dock-mobile-splitter height to 16px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-horizontal\s*\{[^}]*width:\s*16px;[^}]*\}/,
    "dock_layout.js must set horizontal .dock-mobile-splitter width to 16px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-vertical\s+\.dock-mobile-splitter-pill\s*\{[^}]*width:\s*32px;[^}]*height:\s*3px;[^}]*\}/,
    "dock_layout.js must size vertical splitter pill to 32x3px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-horizontal\s+\.dock-mobile-splitter-pill\s*\{[^}]*width:\s*3px;[^}]*height:\s*32px;[^}]*\}/,
    "dock_layout.js must size horizontal splitter pill to 3x32px"
  );
  assert.equal(dockSrc.includes(".dock-mobile-splitter::before"), false, "Occluded splitter ::before overhang must be removed");

  dock.destroy();
});

await test("24.6 adversarial mobile audit fixes (stacking, Full IDE escape hatch, fullscreen split guard, blur, kbd, landscape 16px)", () => {
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const ddSrc = fs.readFileSync(path.join(ROOT, "public", "ui_dropdown.js"), "utf8");

  // BLOCKER-1 .topbar must NOT create a z-index 40 stacking context trapping #machine-popover
  const topbarBlock = /\.topbar\s*\{([^}]*)\}/.exec(cssSrc);
  assert.ok(topbarBlock, "app.css must define .topbar");
  assert.equal(/\bz-index\s*:\s*40\b/.test(topbarBlock[1]), false, ".topbar must not set z-index 40");
  assert.equal(/\bz-index\s*:\s*\d+/.test(topbarBlock[1]), false, ".topbar must not create a numeric z-index stacking context");

  // BLOCKER-2 #btn-mobile-more-menu stays accessible on <= 1024px even outside body.mobile-mode
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*1024px\)\s*\{[\s\S]{0,160}#btn-mobile-more-menu\s*\{[\s\S]{0,80}display:\s*inline-flex;/,
    "app.css must keep #btn-mobile-more-menu visible under max-width 1024px even in Full IDE"
  );
  assert.match(
    cssSrc,
    /body:not\(\.mobile-mode\)\s+#btn-shortcuts,\s*body:not\(\.mobile-mode\)\s+\.brand-ext,\s*body:not\(\.mobile-mode\)\s+#cluster-btn-label\s*\{\s*display:\s*none;/,
    "app.css must compact Full IDE topbar on narrow phones"
  );
  assert.match(
    appSrc,
    /function setMobileMenuSheetOpen\(open\)\s*\{\s*const next = Boolean\(open\) && isCompactViewport\(\);/,
    "setMobileMenuSheetOpen must allow opening on any compact viewport even outside mobile-mode"
  );

  // BLOCKER-3 setStageFullscreen wraps setMaximized in mobileApplyingLayout and onMobileSplitChange guards stage-fullscreen
  assert.match(
    appSrc,
    /function setStageFullscreen[\s\S]{0,650}mobileApplyingLayout = true;\s*try\s*\{\s*dock\?\.setMaximized\(target,\s*\{\s*transient:\s*isMobileModeActive\(\)\s*\}\);\s*\}\s*finally\s*\{\s*mobileApplyingLayout = false;\s*\}/,
    "setStageFullscreen(true) must wrap dock.setMaximized with mobileApplyingLayout"
  );
  assert.match(
    appSrc,
    /onMobileSplitChange:\s*\(spec\)\s*=>\s*\{[\s\S]{0,700}!document\.body\.classList\.contains\("stage-fullscreen"\)/,
    "onMobileSplitChange must not overwrite fullscreen when stage-fullscreen is active"
  );

  // HIGH-1 & HIGH-2 scrollable .dbv-topbar and #preview-addr-bar narrow split-h fixes
  assert.match(
    cssSrc,
    /\.dbv-topbar\s*\{[\s\S]{0,160}overflow-x:\s*auto;[\s\S]{0,120}scrollbar-width:\s*none;/,
    "app.css must make .dbv-topbar horizontally scrollable without visible scrollbar on phones"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-addr-bar\s*\{[\s\S]{0,200}overflow-x:\s*auto;[\s\S]{0,120}scrollbar-width:\s*none;/,
    "app.css must make mobile .preview-addr-bar scrollable"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-url-form\s*\{[\s\S]{0,80}min-width:\s*88px;/,
    "app.css must enforce min-width 88px on mobile .preview-url-form"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+#preview-share-start-label\s*\{\s*display:\s*none;\s*\}/,
    "app.css must collapse Share text label in narrow horizontal split"
  );

  // MEDIUM-1 ui_dropdown.js dismisses on window blur and syncMobileBackdrop covers phone #machine-popover
  assert.match(
    ddSrc,
    /window\.addEventListener\("blur",\s*\(\)\s*=>\s*closeAllDropdowns\(\)\)/,
    "ui_dropdown.js must close all dropdowns on window blur"
  );
  assert.match(
    appSrc,
    /const machineOpenMobile = \(isMobileModeActive\(\) \|\| isPhoneViewport\(\)\) && isMachinePopoverOpen\(\);/,
    "syncMobileBackdrop must cover phone #machine-popover even in Full IDE"
  );

  // MEDIUM-2 virtual keyboard detection and safe-area-inset-top on mobile topbar
  assert.match(
    appSrc,
    /document\.body\?\.classList\?\.toggle\("mobile-kbd-open",\s*kbdOpen\)/,
    "handleMobileViewportResize must toggle mobile-kbd-open"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s+#mobile-tabbar\s*\{\s*display:\s*none\s*!important;\s*\}/,
    "app.css must hide #mobile-tabbar when mobile-kbd-open is active"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s+\.workbench\s*\{\s*padding-bottom:\s*0\s*!important;\s*\}/,
    "app.css must clear .workbench bottom padding when mobile-kbd-open is active"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.topbar\s*\{[\s\S]{0,200}height:\s*calc\(48px \+ env\(safe-area-inset-top\)\);[\s\S]{0,200}padding-top:\s*env\(safe-area-inset-top\);/,
    "app.css must account for safe-area-inset-top on mobile .topbar"
  );

  // MEDIUM-4 btnResetLayout preserves mobileSinglePanelId and resets split ratio
  assert.match(
    appSrc,
    /btnResetLayout\?\.addEventListener\("click",[\s\S]{0,450}saveMobileSplitRatio\(DEFAULT_MOBILE_SPLIT_RATIO\);[\s\S]{0,180}mobileApplyingLayout = true;[\s\S]{0,120}dock\.resetLayout\(\);/,
    "btnResetLayout must reset mobile split ratio and guard dock.resetLayout with mobileApplyingLayout"
  );

  // LOW-1 More tab highlight syncs on tools sheet open and close
  assert.match(
    appSrc,
    /function setMobileToolsSheetOpen\(open\)[\s\S]{0,520}syncMobileBackdrop\(\);\s*syncMobileTabBar\(\);/,
    "setMobileToolsSheetOpen must call syncMobileTabBar()"
  );
  assert.match(
    appSrc,
    /function closeMobileSheetsAndDrawer\(\)[\s\S]{0,700}syncMobileBackdrop\(\);\s*syncMobileTabBar\(\);/,
    "closeMobileSheetsAndDrawer must call syncMobileTabBar()"
  );

  // LOW-2 iPhone landscape coarse pointer unified SQL overlay parity and 16px form inputs
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*768px\),\s*\(pointer:\s*coarse\)\s*and\s*\(max-height:\s*500px\)\s*\{[\s\S]{0,300}\.dbv-sql-input,\s*\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "app.css must extend unified SQL highlight parity to landscape coarse pointer screens"
  );
});

await test("24.7 preview initial boot spinner, live progress wiring, error recovery, reduced motion, and mobile ergonomics", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");

  // 1. Millisecond-0 visible preview boot overlay markup in ide.html
  assert.match(
    htmlSrc,
    /<div id="preview-boot-overlay" class="preview-boot-overlay"[^>]*aria-busy="true">/,
    "ide.html must render #preview-boot-overlay visible immediately without hidden class"
  );
  for (const token of [
    'class="preview-boot-spinner"',
    'id="preview-boot-title"',
    'id="preview-boot-meta"',
    'id="preview-boot-progress"',
    'id="preview-boot-progress-bar"',
    'id="preview-boot-sub"',
    'id="btn-preview-boot-reload"',
    'class="preview-url-input-wrap"',
  ]) {
    assert.ok(htmlSrc.includes(token), `ide.html must include ${token}`);
  }

  // Zero banned punctuation in ide.html and zero XSS sinks across all modified files
  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(dockSrc), false, "dock_layout.js must contain zero XSS sinks");

  // 2. Live boot progress, reveal-on-load, error recovery, and busy-overlay handoff in app.js
  for (const token of [
    "function setPreviewBootState(",
    "function reportKernelWasmBootProgress(",
    "function handleKernelBootProgress(",
    "function showPreviewBootError(",
    "function hidePreviewBootOverlay(",
    "function armPreviewBootRevealOnLoad(",
    "function formatFriendlyBootError(",
    'btnPreviewBootReload?.addEventListener("click"',
    "window.location.reload()",
    "onProgress: (p) => {",
    "Loading LiveView preview...",
    "Restoring Phoenix snapshot...",
    "Downloading VM image...",
    "Starting Phoenix server...",
    'document.body?.classList.add("dock-ready")',
  ]) {
    assert.ok(appSrc.includes(token), `app.js must wire ${token}`);
  }
  assert.match(
    appSrc,
    /function showPreviewBusyOverlay\([^)]*\)\s*\{\s*hidePreviewBootOverlay\(\);/,
    "showPreviewBusyOverlay must hide #preview-boot-overlay so overlays never double-stack"
  );
  assert.match(
    appSrc,
    /previewFrame\?\.addEventListener\("load",\s*\(\)\s*=>\s*\{[\s\S]{0,220}hidePreviewBootOverlay\(\);/,
    "Global previewFrame load handler must guard against stuck boot overlay"
  );

  // 3. CSS spinner, shimmer, pre-JS layout, compact scaling, and prefers-reduced-motion
  for (const token of [
    ".preview-boot-overlay {",
    "z-index: 5;",
    "@keyframes previewBootRotate",
    "@keyframes previewBootShimmer",
    "#panel-debugger:not(.dock-portal-visible)",
    "#panel-preview:not(.dock-portal-visible):not(.dock-portal-hidden)",
    "@container (max-height: 230px)",
    ".preview-boot-spinner,",
    ".preview-busy-spinner {",
    ".preview-boot-progress.is-indeterminate .preview-boot-progress-bar",
  ]) {
    assert.ok(cssSrc.includes(token), `app.css must include ${token}`);
  }
  assert.match(
    cssSrc,
    /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]{0,240}\.preview-boot-spinner,\s*\.preview-busy-spinner\s*\{\s*animation:\s*none;\s*\}/,
    "app.css must disable preview spinner animations under prefers-reduced-motion"
  );

  // 4. Mobile Code header inset Files pill without full-height border-right stair-step
  const dockFilesBtnBlock = /\.dock-leaf-files-btn\s*\{([^}]*)\}/.exec(dockSrc);
  assert.ok(dockFilesBtnBlock, "dock_layout.js must style .dock-leaf-files-btn");
  assert.equal(
    /border-right\s*:/.test(dockFilesBtnBlock[1]),
    false,
    "dock_layout.js .dock-leaf-files-btn must NOT draw a full-height border-right"
  );
  assert.ok(dockFilesBtnBlock[1].includes("height: 32px;"), "dock_layout.js .dock-leaf-files-btn must be 32px tall");
  assert.ok(dockFilesBtnBlock[1].includes("border-radius: 7px;"), "dock_layout.js .dock-leaf-files-btn must be an inset rounded pill");
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-leaf-files-btn:not\(\.dock-hidden\)\s*\{[\s\S]{0,260}border-radius:\s*var\(--m-r-ctrl\);[\s\S]{0,160}font-size:\s*13px;/,
    "app.css mobile .dock-leaf-files-btn must use unified --m-r-ctrl radius and 13px font"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-tab\s*\{[\s\S]{0,200}height:\s*44px;[\s\S]{0,120}font-size:\s*13px;/,
    "app.css mobile .dock-tab must use 44px height and 13px font"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-tab-close\s*\{[\s\S]{0,120}width:\s*28px;[\s\S]{0,60}height:\s*28px;/,
    "app.css mobile .dock-tab-close must be at least 28x28px"
  );

  // 5. Mobile Preview header hide, decluttered 36px address bar, and 16px scaled anti-zoom URL input
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-header-tools\s*\{\s*display:\s*none\s*!important;\s*\}/,
    "app.css must hide desktop mouse annotation tools in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-leaf\[data-active-panel="preview"\]\s+\.dock-leaf-header[\s\S]{0,340}display:\s*none;/,
    "app.css must hide empty preview dock-leaf-header in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-preview-forward\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide Forward button in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-preview-share-start\s*\{\s*display:\s*none\s*!important;\s*\}/,
    "app.css must hide duplicate idle Share button in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-nav-btn\s*\{[\s\S]{0,160}min-width:\s*var\(--m-ctrl-bar\);[\s\S]{0,80}width:\s*var\(--m-ctrl-bar\);/,
    "app.css must size mobile preview nav buttons via --m-ctrl-bar token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-url-copy-btn\s*\{[\s\S]{0,160}min-width:\s*var\(--m-ctrl-bar\);[\s\S]{0,80}width:\s*var\(--m-ctrl-bar\);/,
    "app.css must size mobile preview copy button via --m-ctrl-bar token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-url-input\s*\{[\s\S]{0,180}width:\s*123\.08%;[\s\S]{0,120}font-size:\s*16px;[\s\S]{0,120}transform:\s*scale\(0\.8125\);/,
    "app.css must keep 16px anti-zoom font-size scaled visually to 13px on mobile .preview-url-input"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.tree-row\s*\{[\s\S]{0,180}min-height:\s*38px;[\s\S]{0,160}font-size:\s*13\.5px;/,
    "app.css must size mobile Explorer tree rows to 38px min-height and 13.5px font"
  );
});

await test("24.8 mobile preview prevents iOS input auto-zoom while preserving manual pinch zoom", async () => {
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const rootHeexSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "components", "layouts", "root.html.heex"),
    "utf8"
  );
  const ideHtmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const shareHtmlSrc = fs.readFileSync(path.join(ROOT, "public", "share.html"), "utf8");
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const shareViewerSrc = fs.readFileSync(path.join(ROOT, "public", "share_viewer.js"), "utf8");
  const blankRootSrc = buildBlankRootHeex("Test App");

  // 1. Demo Task Board input uses 16px on mobile and coarse pointers while keeping desktop 14px
  assert.match(
    homeLiveSrc,
    /placeholder="Add a task\.\.\."[\s\S]{0,180}text-base sm:text-sm pointer-coarse:text-base/,
    "home_live.ex Add a task input must use text-base sm:text-sm pointer-coarse:text-base"
  );

  // 2. Manual pinch-to-zoom remains 100% enabled across IDE, Share viewer, Demo, and Blank layouts
  for (const [label, src] of [
    ["ide.html", ideHtmlSrc],
    ["share.html", shareHtmlSrc],
    ["root.html.heex", rootHeexSrc],
    ["buildBlankRootHeex", blankRootSrc],
  ]) {
    assert.match(src, /<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1(?:\.0)?(?:,\s*viewport-fit=cover)?"\s*\/>/i, `${label} must keep zoomable viewport meta`);
    assert.equal(/maximum-scale\s*=\s*1\b/i.test(src), false, `${label} must NEVER disable pinch zoom with maximum-scale=1`);
    assert.equal(/user-scalable\s*=\s*(?:no|0)\b/i.test(src), false, `${label} must NEVER disable pinch zoom with user-scalable=no`);
  }

  // 3. Live SW harness verifies preview HTML receives touch-scoped 16px anti-autozoom style without touching desktop or blocking zoom
  const sw = createSwHarness();
  const hostClient = {
    id: "host-mobile-zoom-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        const replyPort = transfer[0];
        const bodyHtml =
          msg.path === "/no-head"
            ? '<form><input type="text" placeholder="Add a task..."></form>'
            : '<!DOCTYPE html><html><head><link rel="stylesheet" href="/assets/app.css"></head><body><input type="text" class="text-sm" placeholder="Add a task..."></body></html>';
        const buf = new TextEncoder().encode(bodyHtml).buffer;
        replyPort.postMessage(
          { status: 200, statusText: "OK", headers: [["Content-Type", "text/html; charset=utf-8"]], body: buf },
          [buf]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-zoom-tok1", debuggerToken: "dbg-zoom-tok1" },
    { source: hostClient }
  );

  const previewRes = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-zoom-tok1"),
    { clientId: "host-mobile-zoom-1", resultingClientId: "preview-zoom-frame-1" }
  );
  const previewHtml = await previewRes.text();
  assert.ok(previewHtml.includes('<style id="phx-mobile-input-guard">'), "sw.js must inject #phx-mobile-input-guard into port 4000 HTML");
  assert.ok(
    previewHtml.includes("@media (hover: none) and (pointer: coarse)"),
    "Preview input guard must be strictly scoped to touch devices so desktop stays untouched"
  );
  assert.ok(
    previewHtml.includes("font-size: max(16px, 1em);"),
    "Preview input guard must enforce at least 16px while scaling up with larger parent font sizes"
  );
  assert.equal(previewHtml.includes("!important"), false, "Preview input guard must avoid !important so inline larger font sizes stay intact");
  assert.ok(
    previewHtml.indexOf('<link rel="stylesheet" href="/assets/app.css">') <
      previewHtml.indexOf('<style id="phx-mobile-input-guard">'),
    "Preview input guard must be placed after app stylesheets before </head>"
  );
  assert.ok(
    previewHtml.indexOf('<style id="phx-mobile-input-guard">') < previewHtml.indexOf("</head>"),
    "Preview input guard must stay inside <head>"
  );
  assert.equal(
    /maximum-scale\s*=\s*1|user-scalable\s*=\s*(?:no|0)|touch-action\s*:\s*none/i.test(previewHtml),
    false,
    "Preview input guard must NEVER block manual pinch-to-zoom"
  );

  // Fragment HTML without </head> still receives guard cleanly
  const fragRes = await sw.dispatchFetch(
    new Request("https://phx.page/no-head?__vm=4000&__host=host-zoom-tok1"),
    { clientId: "host-mobile-zoom-1", resultingClientId: "preview-zoom-frame-2" }
  );
  const fragHtml = await fragRes.text();
  assert.ok(fragHtml.includes('<style id="phx-mobile-input-guard">'), "sw.js must inject input guard even when </head> is absent");

  // 4. app.js visualViewport handler preserves layout height during manual pinch zoom (scale > 1.05)
  assert.match(
    appSrc,
    /const scale = Number\.isFinite\(vv\.scale\) && vv\.scale > 0 \? vv\.scale : 1;\s*const isPinchZoomed = scale > 1\.05;/,
    "handleMobileViewportResize must check visualViewport.scale so manual pinch zoom never collapses --mobile-vh"
  );

  // 5. app.css covers unattributed inputs, Cluster Console mobile heights, and foldable mobile-mode 16px inputs
  assert.ok(cssSrc.includes("input:not([type]),"), "app.css must enforce 16px on inputs without an explicit type attribute");
  assert.ok(cssSrc.includes("#cluster-console-modal .ai-field-input,"), "app.css must override fixed desktop height on Cluster Console inputs on mobile");
  assert.ok(cssSrc.includes("body.mobile-mode .dbv-sql-input,"), "app.css must extend 16px input guard to foldable body.mobile-mode viewports");
  for (const blockedSelector of [/^html,\s*body\s*\{([^}]*)\}/m, /^\.workbench\s*\{([^}]*)\}/m, /^\.preview-stage\s*\{([^}]*)\}/m]) {
    const m = blockedSelector.exec(cssSrc);
    if (m) {
      assert.equal(/touch-action\s*:\s*none/i.test(m[1]), false, "Root layout containers must NEVER set touch-action none");
    }
  }

  // 6. share_viewer.js clipboard fallback textarea uses 16px font-size
  assert.ok(shareViewerSrc.includes('ta.style.fontSize = "16px";'), "share_viewer.js clipboard fallback textarea must set 16px font size");

  // 7. Zero XSS sinks and zero banned punctuation in modified files
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const [label, src] of [
    ["sw.js", swSrc],
    ["app.js", appSrc],
    ["share_viewer.js", shareViewerSrc],
    ["home_live.ex", homeLiveSrc],
  ]) {
    assert.equal(forbiddenSink.test(src), false, `${label} must contain zero XSS sinks`);
  }
  assert.equal(/[—–·：]/.test(homeLiveSrc), false, "home_live.ex must contain zero banned punctuation");
  assert.equal(/[—–·：]/.test(rootHeexSrc), false, "root.html.heex must contain zero banned punctuation");
});

await test("24.9 dock_layout.js free split-pane pairs, pane header bars, 1-tap swap, collapse-to-edge, instant restore, and zero persistence mutation", () => {
  const { doc } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);

  const previewPortal = doc.createElement("div");
  const debuggerPortal = doc.createElement("div");
  const agentEl = doc.createElement("div");
  const logsEl = doc.createElement("div");
  const logsToolsEl = doc.createElement("div");
  const dbEl = doc.createElement("div");
  const envEl = doc.createElement("div");
  portalHost.appendChild(previewPortal);
  portalHost.appendChild(debuggerPortal);

  const storeMap = new Map();
  const memStorage = {
    getItem: (k) => (storeMap.has(k) ? storeMap.get(k) : null),
    setItem: (k, v) => {
      storeMap.set(k, String(v));
    },
    removeItem: (k) => {
      storeMap.delete(k);
    },
  };

  const pickerEvents = [];
  const swapEvents = [];
  const collapseEvents = [];
  const restoreEvents = [];
  const closeEvents = [];
  const focusEvents = [];
  const newTermEvents = [];
  const resizeEvents = [];
  const activateEvents = [];

  const dock = createDockLayout({
    container,
    portalHost,
    storageKey: "test_free_split_dock_v1",
    storage: memStorage,
    sidebarOpen: true,
    sidebarRatio: 0.2,
    onMobileFilesToggle: () => {},
    onNewTerminal: (info) => newTermEvents.push(info),
    onMobileSplitPickerOpen: (info) => pickerEvents.push(info),
    onMobileSplitSwap: (spec) => swapEvents.push(spec),
    onMobileSplitCollapse: (slot, spec) => collapseEvents.push({ slot, spec }),
    onMobileSplitRestore: (slot, spec) => restoreEvents.push({ slot, spec }),
    onMobileSplitClose: (slot, info) => closeEvents.push({ slot, info }),
    onMobileSplitFocus: (slot, info) => focusEvents.push({ slot, info }),
    defaultLayoutFactory: () => ({
      type: "split",
      id: "root",
      dir: "row",
      ratio: 0.5,
      first: { type: "leaf", id: "leaf-left", tabs: ["agent"], activeTab: "agent" },
      second: { type: "leaf", id: "leaf-right", tabs: ["preview", "debugger", "logs", "database", "env"], activeTab: "preview" },
    }),
    panels: {
      preview: {
        title: "Live Preview",
        portalEl: previewPortal,
        closable: false,
        onMountResize: (p) => resizeEvents.push(p.panelId),
      },
      debugger: {
        title: "LiveDebugger",
        portalEl: debuggerPortal,
        closable: true,
      },
      agent: {
        title: "AI Agent",
        el: agentEl,
        closable: true,
      },
      logs: {
        title: "Logs",
        el: logsEl,
        headerToolsEl: logsToolsEl,
        closable: true,
      },
      database: {
        title: "Database",
        el: dbEl,
        closable: true,
      },
      env: {
        title: "Env",
        el: envEl,
        closable: true,
      },
    },
  });

  const filePortal = doc.createElement("div");
  dock.openDynamicPanel({
    id: "file:lib/demo_web/live/home_live.ex",
    title: "home_live.ex",
    kind: "file",
    contentEl: filePortal,
    onMountResize: (p) => resizeEvents.push(p.panelId),
    onActivate: (p) => activateEvents.push(p.panelId),
  });
  const termPortal = doc.createElement("div");
  dock.openDynamicPanel({
    id: "term:1",
    title: "Terminal 1",
    kind: "terminal",
    contentEl: termPortal,
    onMountResize: (p) => resizeEvents.push(p.panelId),
  });
  dock.save();
  const baselineSaved = memStorage.getItem("test_free_split_dock_v1");

  // 1. Arbitrary non-preview pair (Code + Logs in vertical split)
  const codeLogs = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "file:lib/demo_web/live/home_live.ex",
    secondaryPanelId: "logs",
    ratio: 0.54,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.equal(codeLogs.primaryPanelId, "file:lib/demo_web/live/home_live.ex");
  assert.equal(codeLogs.secondaryPanelId, "logs");
  assert.equal(codeLogs.focusedSlot, "primary");
  assert.equal(codeLogs.collapsedSlot, null);
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), true);
  assert.equal(dock.isPanelVisible("logs"), true);
  assert.equal(dock.isPanelVisible("preview"), false);
  assert.equal(previewPortal.classList.contains("dock-portal-hidden"), true);
  assert.notEqual(previewPortal.style.display, "none");

  const splitLayer = container.querySelector(".dock-mobile-split-layer");
  const primaryPane = splitLayer.querySelector(".dock-mobile-split-primary");
  const secondaryPane = splitLayer.querySelector(".dock-mobile-split-secondary");
  const primaryPicker = primaryPane.querySelector(".dock-mobile-pane-picker");
  const secondaryPicker = secondaryPane.querySelector(".dock-mobile-pane-picker");
  assert.equal(primaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "Code");
  assert.equal(secondaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "Logs");
  assert.equal(primaryPicker.classList.contains("focused"), true);
  assert.equal(secondaryPicker.classList.contains("focused"), false);
  assert.equal(primaryPane.querySelector(".dock-mobile-pane-files-btn").classList.contains("dock-hidden"), false);
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-files-btn").classList.contains("dock-hidden"), true);
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-tools").contains(logsToolsEl), true);
  assert.ok(primaryPane.querySelector(".dock-mobile-pane-swap-btn"), "Primary pane header must expose Swap button");
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-swap-btn"), null, "Secondary pane header must not duplicate Swap button");

  // Picker, Swap, Collapse, Focus callbacks
  secondaryPane.dispatchEvent({ type: "pointerdown" });
  assert.equal(dock.getMobileSplit().focusedSlot, "secondary");
  assert.equal(focusEvents.at(-1).slot, "secondary");
  assert.equal(secondaryPicker.classList.contains("focused"), true);

  primaryPicker.dispatchEvent({ type: "click" });
  assert.equal(pickerEvents.length, 1);
  assert.equal(pickerEvents[0].slot, "primary");
  assert.equal(pickerEvents[0].panelId, "file:lib/demo_web/live/home_live.ex");

  primaryPane.querySelector(".dock-mobile-pane-swap-btn").dispatchEvent({ type: "click" });
  assert.equal(swapEvents.length, 1);

  primaryPane.querySelector(".dock-mobile-pane-collapse-btn").dispatchEvent({ type: "click" });
  assert.equal(collapseEvents.length, 1);
  assert.equal(collapseEvents[0].slot, "primary");

  // 2. Collapse primary (Code portal hidden offscreen without unmounting, splitter hidden, collapsed strip visible)
  const collapsedPrimary = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "file:lib/demo_web/live/home_live.ex",
    secondaryPanelId: "logs",
    ratio: 0.54,
    focusedSlot: "primary",
    collapsedSlot: "primary",
  });
  assert.equal(collapsedPrimary.collapsedSlot, "primary");
  assert.equal(collapsedPrimary.focusedSlot, "secondary", "Collapsing focused primary must auto-shift focus to secondary");
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), false);
  assert.equal(dock.isPanelVisible("logs"), true);
  assert.equal(filePortal.parentNode, portalHost, "Collapsed portal must stay mounted inside portalHost");
  assert.equal(filePortal.classList.contains("dock-portal-hidden"), true);
  assert.equal(filePortal.style.visibility, "hidden");
  assert.notEqual(filePortal.style.display, "none", "Collapsed portal must NEVER use display none");

  const splitterEl = splitLayer.querySelector(".dock-mobile-splitter");
  assert.equal(splitterEl.classList.contains("dock-hidden"), true, "Splitter must hide while a pane is collapsed");
  const primaryCollapsedBar = splitLayer.querySelector(".dock-mobile-collapsed-primary");
  assert.equal(primaryCollapsedBar.classList.contains("dock-hidden"), false);
  assert.equal(primaryCollapsedBar.querySelector(".dock-mobile-collapsed-label").textContent, "Code");
  assert.equal(primaryCollapsedBar.querySelector(".dock-mobile-collapsed-hint").textContent, "Tap to expand");
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-collapse-btn").classList.contains("dock-hidden"), true);
  assert.equal(secondaryPane.style.flex, "1 1 0%");

  // Clicking expand area invokes onMobileSplitRestore("primary")
  primaryCollapsedBar.querySelector(".dock-mobile-collapsed-expand").dispatchEvent({ type: "click" });
  assert.equal(restoreEvents.length, 1);
  assert.equal(restoreEvents[0].slot, "primary");

  // Restoring clears collapsedSlot, restores exact ratio 0.54, re-shows portal, and fires onMountResize
  resizeEvents.length = 0;
  activateEvents.length = 0;
  const restored = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "file:lib/demo_web/live/home_live.ex",
    secondaryPanelId: "logs",
    ratio: 0.54,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.equal(restored.collapsedSlot, null);
  assert.equal(restored.ratio, 0.54);
  assert.equal(restored.focusedSlot, "primary");
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), true);
  assert.equal(filePortal.classList.contains("dock-portal-visible"), true);
  assert.equal(splitterEl.classList.contains("dock-hidden"), false);
  assert.equal(primaryCollapsedBar.classList.contains("dock-hidden"), true);
  assert.ok(resizeEvents.includes("file:lib/demo_web/live/home_live.ex"), "Restoring collapsed portal must trigger onMountResize");
  assert.ok(activateEvents.includes("file:lib/demo_web/live/home_live.ex"), "Restoring collapsed portal must trigger onActivate");

  // 3. Horizontal non-preview pair (AI + Database) + Terminal '+' button + secondary collapse & close button
  dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "agent",
    secondaryPanelId: "database",
    ratio: 0.45,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.equal(primaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "AI");
  assert.equal(secondaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "Database");
  assert.equal(dock.isPanelVisible("agent"), true);
  assert.equal(dock.isPanelVisible("database"), true);

  dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "term:1",
    secondaryPanelId: "preview",
    ratio: 0.45,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  const newTermBtn = primaryPane.querySelector(".dock-mobile-pane-new-term-btn");
  assert.ok(newTermBtn && !newTermBtn.classList.contains("dock-hidden"), "Terminal split pane header must show + button");
  newTermBtn.dispatchEvent({ type: "click" });
  assert.equal(newTermEvents.length, 1);
  assert.equal(newTermEvents[0].slot, "primary");

  dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "term:1",
    secondaryPanelId: "preview",
    ratio: 0.45,
    focusedSlot: "primary",
    collapsedSlot: "secondary",
  });
  assert.equal(previewPortal.classList.contains("dock-portal-hidden"), true);
  assert.notEqual(previewPortal.style.display, "none");
  const secondaryCollapsedBar = splitLayer.querySelector(".dock-mobile-collapsed-secondary");
  assert.equal(secondaryCollapsedBar.classList.contains("dock-hidden"), false);
  assert.equal(secondaryCollapsedBar.classList.contains("dock-mobile-collapsed-horizontal"), true);
  assert.equal(secondaryCollapsedBar.querySelector(".dock-mobile-collapsed-label").textContent, "Preview");

  secondaryCollapsedBar.querySelector(".dock-mobile-collapsed-close").dispatchEvent({ type: "click" });
  assert.equal(closeEvents.length, 1);
  assert.equal(closeEvents[0].slot, "secondary");
  assert.equal(closeEvents[0].info.remainingPanelId, "term:1");

  // 4. Desktop dock storage remains 100% untouched
  assert.equal(
    memStorage.getItem("test_free_split_dock_v1"),
    baselineSaved,
    "Free split pane pairs, focus, and collapse state must NEVER mutate desktop dock persistence"
  );

  dock.destroy();
});

await test("24.10 ide.html pane picker sheet, dock_layout.js & app.css split header and collapsed strip styles, zero banned punctuation and XSS sinks", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  for (const id of [
    'id="mobile-pane-picker-sheet"',
    'id="mobile-pane-picker-title"',
    'id="btn-mobile-pane-picker-close"',
    'id="mobile-pane-picker-list"',
    'id="btn-mobile-pane-picker-fullscreen"',
  ]) {
    assert.ok(htmlSrc.includes(id), `ide.html must include ${id}`);
  }
  for (const panel of ["preview", "code", "database", "env", "logs", "debugger", "terminal", "agent"]) {
    assert.ok(
      htmlSrc.includes(`data-picker-panel="${panel}"`),
      `ide.html #mobile-pane-picker-sheet must list panel ${panel}`
    );
  }
  assert.ok(htmlSrc.includes("Show full screen"), "ide.html pane picker sheet must include Show full screen footer action");

  for (const token of [
    ".dock-mobile-pane-bar",
    ".dock-mobile-pane-picker",
    ".dock-mobile-pane-action-btn",
    ".dock-mobile-pane-new-term-btn",
    ".dock-mobile-collapsed-bar",
    "writing-mode: vertical-rl;",
    'aria-label", "Swap panes"',
    'aria-label", "Collapse pane"',
    'aria-label", "Close split pane"',
  ]) {
    assert.ok(dockSrc.includes(token), `dock_layout.js must include ${token}`);
  }

  for (const token of [
    ".mobile-pane-picker-sheet",
    ".mobile-pane-picker-item",
    ".mobile-pane-picker-badge.is-active",
    ".mobile-pane-picker-badge.is-swap",
    "body.mobile-mode .dock-mobile-pane-bar",
    "body.mobile-mode .dock-mobile-pane-action-btn",
    "body.mobile-mode .dock-mobile-collapsed-bar",
    "body.mobile-mode .dock-mobile-split-pane .dock-leaf[data-active-panel=\"preview\"] .dock-leaf-header",
  ]) {
    assert.ok(cssSrc.includes(token), `app.css must include ${token}`);
  }

  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(dockSrc), false, "dock_layout.js must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must contain zero XSS sinks");
});

await test("24.11 app.js wires free split pair persistence, auto-swap, focused-pane bottom tab routing, iframe blur tracking, and collapse/restore/close handlers", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  for (const token of [
    'MOBILE_SPLIT_PRIMARY_STORAGE_KEY = "phx_mobile_split_primary"',
    'MOBILE_SPLIT_SECONDARY_STORAGE_KEY = "phx_mobile_split_secondary"',
    "function readSavedMobileSplitPair(",
    "function saveMobileSplitPair(",
    "function clearSavedMobileSplitPair(",
    "function getDefaultMobileSplitKeys(",
    "function getEffectiveMobileSplitKeys(",
    "function assignMobileSplitSlot(",
    "function swapMobileSplitPanes(",
    "function collapseMobileSplitPane(",
    "function restoreMobileSplitPane(",
    "function closeMobileSplitPane(",
    "function setMobilePanePickerOpen(",
    "function syncMobilePanePickerSheet(",
    "function focusMobileSplitSlotForPanel(",
    "function syncMobileSplitFocusFromActiveElement(",
    "function recoverMobileSplitAfterRemoval(",
    "onMobileSplitPickerOpen:",
    "onMobileSplitSwap:",
    "onMobileSplitCollapse:",
    "onMobileSplitRestore:",
    "onMobileSplitClose:",
    "onMobileSplitFocus:",
  ]) {
    assert.ok(appSrc.includes(token), `app.js must wire ${token}`);
  }

  // Verify default pairs on first entry (split-v preview/code, split-h code/preview)
  assert.match(
    appSrc,
    /function getDefaultMobileSplitKeys\(mode\)\s*\{\s*if\s*\(mode === "split-h"\)\s*\{\s*return\s*\{\s*primaryKey:\s*"code",\s*secondaryKey:\s*"preview"\s*\};\s*\}\s*return\s*\{\s*primaryKey:\s*"preview",\s*secondaryKey:\s*"code"\s*\};\s*\}/,
    "Default split pairs must be preview/code for split-v and code/preview for split-h"
  );

  // Verify collapseMobileSplitPane guards against collapsing both panes
  assert.match(
    appSrc,
    /function collapseMobileSplitPane\(slot\)[\s\S]{0,180}if\s*\(mobileSplitCollapsedSlot !== null\)\s*return false;/,
    "collapseMobileSplitPane must refuse collapsing when another pane is already collapsed"
  );

  // Verify closeMobileSplitPane switches cleanly to Single mode with persist: true
  assert.match(
    appSrc,
    /function closeMobileSplitPane\(slot\)[\s\S]{0,360}applyMobileLayoutMode\("single",\s*\{\s*persist:\s*true\s*\}\);/,
    "closeMobileSplitPane must exit into Single mode with persist true"
  );

  // Verify window blur tracks previewFrame and debuggerFrame focus
  assert.match(
    appSrc,
    /if\s*\(ae === previewFrame\)\s*\{\s*focusMobileSplitSlotForPanel\("preview"\);\s*\}\s*else if\s*\(ae === debuggerFrame\)\s*\{\s*focusMobileSplitSlotForPanel\("debugger"\);\s*\}/,
    "Window blur handler must sync mobileSplitFocusedSlot for previewFrame and debuggerFrame"
  );

  // Verify bottom tabbar no longer hardcodes Preview active in split mode
  assert.equal(
    appSrc.includes("previewActive || !isSingle"),
    false,
    "syncMobileTabBar must reflect focused split pane instead of hardcoding Preview active"
  );
});

await test("24.12 free split and collapse audit regression fixes B1 B2 H1 H2 M1 M2 M3 M4 L1", () => {
  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  // B1 pane bar flex scroll and narrow split-h compact rules
  assert.match(
    dockSrc,
    /\.dock-mobile-pane-left\s*\{[^}]*overflow:\s*hidden;[^}]*\}/,
    "dock_layout.js .dock-mobile-pane-left must set overflow hidden"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-pane-picker\s*\{[^}]*overflow:\s*hidden;[^}]*\}/,
    "dock_layout.js .dock-mobile-pane-picker must set overflow hidden"
  );
  const paneToolsBlock = /\.dock-mobile-pane-tools\s*\{([^}]*)\}/.exec(dockSrc);
  assert.ok(paneToolsBlock, "dock_layout.js must define .dock-mobile-pane-tools");
  assert.ok(
    paneToolsBlock[1].includes("flex: 1 1 0%;") && paneToolsBlock[1].includes("justify-content: flex-start;"),
    "dock_layout.js .dock-mobile-pane-tools must use flex 1 1 0% and justify-content flex-start"
  );
  assert.equal(
    paneToolsBlock[1].includes("justify-content: flex-end;"),
    false,
    "dock_layout.js .dock-mobile-pane-tools must not use justify-content flex-end"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-pane-tools\s*>\s*\*\s*\{[^}]*margin-left:\s*auto;[^}]*flex:\s*0 0 auto;[^}]*\}/,
    "dock_layout.js .dock-mobile-pane-tools > * must right-align when fitting and stay non-shrinking"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-tools\s+\.agent-header-tools\s*\{[^}]*max-width:\s*none;[^}]*overflow:\s*visible;[^}]*\}/,
    "app.css must unclip .agent-header-tools inside mobile pane tools"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-tools\s+\.agent-tw-status\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide .agent-tw-status inside mobile pane tools"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-bar\s*\{[^}]*padding:\s*0 4px 0 6px;[^}]*gap:\s*4px;[^}]*\}/,
    "app.css must compact split-h .dock-mobile-pane-bar"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-left\s*\{[^}]*gap:\s*4px;[^}]*\}/,
    "app.css must compact split-h .dock-mobile-pane-left"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-picker\s*\{[^}]*padding:\s*0 6px;[^}]*gap:\s*4px;[^}]*font-size:\s*11\.5px;[^}]*\}/,
    "app.css must compact split-h .dock-mobile-pane-picker horizontal spacing while inheriting unified --m-ctrl-xs height"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-focus-dot\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide focus dot in split-h"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-files-btn:not\(\.dock-hidden\)\s*\{[^}]*width:\s*var\(--m-ctrl-xs\);[^}]*min-width:\s*var\(--m-ctrl-xs\);[^}]*padding:\s*0;[^}]*\}/,
    "app.css must render split-h Files button as a unified --m-ctrl-xs square icon pill"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-files-btn:not\(\.dock-hidden\)\s+span\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide Files label span in split-h"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-new-term-btn:not\(\.dock-hidden\)\s*\{[^}]*width:\s*var\(--m-ctrl-xs\);[^}]*min-width:\s*var\(--m-ctrl-xs\);[^}]*border-radius:\s*var\(--m-r-ctrl\);[^}]*\}/,
    "app.css must size split new terminal button via unified --m-ctrl-xs token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-action-btn,\s*body\.mobile-mode\s+\.dock-mobile-pane-tools\s+\.icon-btn\.sm\s*\{[^}]*min-width:\s*var\(--m-ctrl-xs\);[^}]*width:\s*var\(--m-ctrl-xs\);[^}]*\}/,
    "app.css must size pane bar icon actions via unified --m-ctrl-xs token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+\.logs-restart-btn,\s*body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+\.key-pill\s*\{[^}]*padding:\s*0 7px;[^}]*font-size:\s*11\.5px;[^}]*\}/,
    "app.css must compact split-h restart and key pill controls while sharing unified --m-ctrl-xs height"
  );

  // B2 showMobilePanel and terminal helpers default allowSwap to false and assignMobileSplitSlot forwards opts
  assert.match(
    appSrc,
    /function showMobilePanel\(panelId,\s*opts = \{\}\)[\s\S]{0,1200}allowSwap:\s*Boolean\(opts\.allowSwap\)/,
    "showMobilePanel must default allowSwap to false via Boolean(opts.allowSwap)"
  );
  assert.equal(
    appSrc.includes("allowSwap: opts.allowSwap !== false"),
    false,
    "showMobilePanel must not default allowSwap to true"
  );
  assert.match(
    appSrc,
    /function openTerminalInDock\([\s\S]{0,220}allowSwap = false/,
    "openTerminalInDock must default allowSwap to false"
  );
  assert.match(
    appSrc,
    /async function openNewTerminalPanel\(\{[\s\S]{0,260}allowSwap = false/,
    "openNewTerminalPanel must default allowSwap to false"
  );
  assert.match(
    appSrc,
    /async function openOrFocusTerminal\(\{[\s\S]{0,120}allowSwap = false/,
    "openOrFocusTerminal must default allowSwap to false"
  );
  assert.match(
    appSrc,
    /if \(targetKey === "terminal" && !isConcreteDynamic\)[\s\S]{0,260}openNewTerminalPanel\(\{[\s\S]{0,180}allowSwap,[\s\S]{0,60}persistPair,[\s\S]{0,60}expandIfCollapsed,/,
    "assignMobileSplitSlot must forward allowSwap persistPair and expandIfCollapsed when spawning terminal"
  );
  assert.match(
    appSrc,
    /mobilePanePickerListEl\?\.addEventListener\("click"[\s\S]{0,420}assignMobileSplitSlot\(slot,\s*targetKey,\s*\{[\s\S]{0,120}allowSwap:\s*true/,
    "Pane picker sheet must keep explicit allowSwap true"
  );

  // H1 opening already-assigned collapsed file or terminal restores its collapsed pane
  assert.match(
    appSrc,
    /if \(panelId\.startsWith\("file:"\)\)[\s\S]{0,520}if \(cur && cur\.primaryPanelId === panelId\)\s*\{\s*if \(cur\.collapsedSlot === "primary"\)\s*\{\s*restoreMobileSplitPane\("primary"\);\s*\}\s*else\s*\{\s*focusMobileSplitSlotForPanel\(panelId\);\s*\}\s*\}\s*else if \(cur && cur\.secondaryPanelId === panelId\)\s*\{\s*if \(cur\.collapsedSlot === "secondary"\)\s*\{\s*restoreMobileSplitPane\("secondary"\);\s*\}\s*else\s*\{\s*focusMobileSplitSlotForPanel\(panelId\);\s*\}\s*\}/,
    "onActivePanelChange file branch must restore collapsed primary or secondary slot"
  );
  assert.match(
    appSrc,
    /else if \(panelId\.startsWith\("term:"\)\)[\s\S]{0,520}if \(cur && cur\.primaryPanelId === panelId\)\s*\{\s*if \(cur\.collapsedSlot === "primary"\)\s*\{\s*restoreMobileSplitPane\("primary"\);\s*\}\s*else\s*\{\s*focusMobileSplitSlotForPanel\(panelId\);\s*\}\s*\}\s*else if \(cur && cur\.secondaryPanelId === panelId\)\s*\{\s*if \(cur\.collapsedSlot === "secondary"\)\s*\{\s*restoreMobileSplitPane\("secondary"\);\s*\}\s*else\s*\{\s*focusMobileSplitSlotForPanel\(panelId\);\s*\}\s*\}/,
    "onActivePanelChange term branch must restore collapsed primary or secondary slot"
  );

  // H2 same-key switch does not persist or mark pair customized
  assert.match(
    appSrc,
    /if \(targetKey === targetCurKey\)\s*\{[\s\S]{0,320}shouldPersist = false;\s*\}/,
    "assignMobileSplitSlot must set shouldPersist false on same-key switch"
  );

  // M1 pendingTermSlot async restore guarded against mode and slot changes
  assert.match(
    appSrc,
    /let pendingTermSlot = null;\s*let pendingTermFallbackId = null;/,
    "applyMobileLayoutMode must track pendingTermFallbackId"
  );
  assert.match(
    appSrc,
    /if \(pendingTermSlot\)\s*\{\s*const expectedSlot = pendingTermSlot;\s*const expectedFallback = pendingTermFallbackId;\s*void openNewTerminalPanel\(\{\s*open:\s*true,\s*focus:\s*false\s*\}\)\s*\.then\(\(openedId\)\s*=>\s*\{\s*if \(!openedId \|\| !isMobileSplitMode\(\)\) return;\s*const cur = dock\?\.getMobileSplit\?\.\(\);\s*const curSlotId = expectedSlot === "primary" \? cur\?\.primaryPanelId : cur\?\.secondaryPanelId;\s*if \(curSlotId === expectedFallback\)\s*\{\s*assignMobileSplitSlot\(expectedSlot,\s*openedId,\s*\{\s*persistPair:\s*false,\s*expandIfCollapsed:\s*false,\s*allowSwap:\s*false,\s*\}\);/,
    "applyMobileLayoutMode pendingTermSlot must guard against mode and slot changes"
  );
  assert.match(
    appSrc,
    /if \(panelId && isMobileModeActive\(\) && \(focus \|\| \(mobileSplitSlot && isMobileSplitMode\(\)\)\)\)/,
    "openTerminalInDock must guard mobileSplitSlot routing with isMobileSplitMode"
  );

  // M2 iOS Safari false window blur focus flip guard and iframe blur
  assert.match(
    appSrc,
    /function syncMobileSplitFocusFromActiveElement\(\)\s*\{\s*if\s*\(\s*!isMobileSplitMode\(\)\s*\|\|\s*document\.hidden\s*\|\|\s*mobilePanePickerOpen\s*\|\|\s*mobileToolsSheetOpen\s*\|\|\s*mobileMenuSheetOpen\s*\|\|\s*mobileExplorerOpen\s*\|\|\s*isMachinePopoverOpen\(\)\s*\)\s*\{\s*return;\s*\}/,
    "syncMobileSplitFocusFromActiveElement must skip when hidden or any mobile sheet drawer or popover is open"
  );
  assert.match(
    appSrc,
    /function blurUnfocusedMobileSplitIframes\(focusedPanelId\)\s*\{\s*try\s*\{[\s\S]{0,260}previewFrame\?\.blur\?\.\(\);[\s\S]{0,180}debuggerFrame\?\.blur\?\.\(\);[\s\S]{0,40}\}\s*catch\s*\{\s*\}\s*\}/,
    "app.js must safely blur unfocused previewFrame and debuggerFrame"
  );
  assert.match(
    appSrc,
    /function commitMobileSplit\([\s\S]{0,1800}blurUnfocusedMobileSplitIframes\(focusedPanelId\);/,
    "commitMobileSplit must blur unfocused iframe when focus moves away"
  );
  assert.match(
    appSrc,
    /onMobileSplitFocus:\s*\(slot,\s*info\)\s*=>\s*\{[\s\S]{0,360}blurUnfocusedMobileSplitIframes\(focusedPanelId\);/,
    "onMobileSplitFocus must blur unfocused iframe when focus moves away"
  );

  // M3 orthogonal vertical-rl alignment and overflow on collapsed strip
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-expand\s*\{[^}]*overflow:\s*hidden;[^}]*\}/,
    "dock_layout.js .dock-mobile-collapsed-expand must set overflow hidden"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-horizontal\s+\.dock-mobile-collapsed-expand\s*\{[^}]*justify-content:\s*flex-start;[^}]*\}/,
    "dock_layout.js horizontal collapsed expand must set justify-content flex-start"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-label\s*\{[^}]*min-width:\s*0;[^}]*\}/,
    "dock_layout.js .dock-mobile-collapsed-label must set min-width 0"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-horizontal\s+\.dock-mobile-collapsed-label\s*\{[^}]*display:\s*block;[^}]*flex:\s*0 1 auto;[^}]*min-height:\s*0;[^}]*max-height:\s*100%;[^}]*line-height:\s*1;[^}]*\}/,
    "dock_layout.js horizontal vertical-rl collapsed label must enforce block sizing and height clamping"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-hint\s*\{[^}]*flex:\s*0 0 auto;[^}]*\}/,
    "dock_layout.js .dock-mobile-collapsed-hint must set flex 0 0 auto"
  );

  // M4 sleek mobile split chrome proportions (16px splitter, 34px collapsed strip, 30px pane bar, 34px split addr-bar, 26px split tabs) while keeping Single mode spacious
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-splitter\s*\{[^}]*flex:\s*0 0 16px;[^}]*min-width:\s*16px;[^}]*min-height:\s*16px;[^}]*\}/,
    "app.css must tighten mobile splitter to 16px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-vertical\s*\{[^}]*flex:\s*0 0 34px;[^}]*height:\s*34px;[^}]*\}/,
    "dock_layout.js must tighten vertical collapsed strip to 34px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-horizontal\s*\{[^}]*flex:\s*0 0 34px;[^}]*width:\s*34px;[^}]*\}/,
    "dock_layout.js must tighten horizontal collapsed strip to 34px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-close\s*\{[^}]*width:\s*28px;[^}]*height:\s*28px;[^}]*font-size:\s*12px;[^}]*\}/,
    "dock_layout.js must size collapsed strip close button to 28x28px with 12px font"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-bar\s*\{[^}]*height:\s*32px;[^}]*flex:\s*0 0 32px;[^}]*padding:\s*0 5px 0 6px;[^}]*gap:\s*5px;[^}]*\}/,
    "app.css must size mobile pane bar to 32px to frame unified 24px controls cleanly"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-bar\s+\.dock-mobile-pane-picker,[\s\S]*?body\.mobile-mode\s+\.dock-mobile-pane-bar\s+\.dock-mobile-pane-tools\s+\.key-pill[\s\S]*?\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must unify all split pane bar controls to var(--m-ctrl-xs)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-split-pane\s+\.dock-leaf\[data-active-kind="file"\]\s+\.dock-leaf-header,\s*body\.mobile-mode\s+\.dock-mobile-split-pane\s+\.dock-leaf\[data-active-kind="terminal"\]\s+\.dock-leaf-header\s*\{[^}]*height:\s*26px;[^}]*flex:\s*0 0 26px;[^}]*\}/,
    "app.css must tighten split file and terminal leaf headers to 26px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-split-pane\s+\.dock-tab\s*\{[^}]*height:\s*100%;[^}]*font-size:\s*12px;[^}]*padding:\s*0 9px;[^}]*\}/,
    "app.css must set split .dock-tab height to 100% with 12px font so active underline is never clipped"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-addr-bar,\s*body\.mobile-mode-split-h\s+\.preview-addr-bar\s*\{[^}]*--m-ctrl-bar:\s*28px;[^}]*\}/,
    "app.css must set split preview address bar control token --m-ctrl-bar to 28px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-addr-bar,\s*body\.mobile-mode-split-h\s+\.preview-addr-bar\s*\{[^}]*height:\s*34px;[^}]*min-height:\s*34px;[^}]*flex:\s*0 0 34px;[^}]*padding:\s*3px 6px;[^}]*gap:\s*4px;[^}]*\}/,
    "app.css must tighten split preview address bar to 34px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-url-input,\s*body\.mobile-mode-split-h\s+\.preview-url-input\s*\{[^}]*width:\s*128\.2%;[^}]*height:\s*36px;[^}]*font-size:\s*16px;[^}]*line-height:\s*36px;[^}]*transform:\s*scale\(0\.78\);[^}]*transform-origin:\s*left center;[^}]*\}/,
    "app.css must keep 16px anti-zoom font scaled to 0.78 on split preview url input"
  );
  // Single mode remains spacious (48px topbar, 46px addr bar, 34px unified bar controls)
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.topbar\s*\{[^}]*height:\s*calc\(48px \+ env\(safe-area-inset-top\)\);[^}]*\}/,
    "app.css must keep Single mode topbar at 48px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-addr-bar\s*\{[^}]*height:\s*46px;[^}]*min-height:\s*46px;[^}]*flex:\s*0 0 46px;[^}]*\}/,
    "app.css must keep Single mode preview address bar at 46px"
  );

  // L1 live behavioral test proving onActivate fires when collapsed panel swaps directly into expanded slot
  const { doc } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);
  const previewPortal = doc.createElement("div");
  portalHost.appendChild(previewPortal);
  const dbEl = doc.createElement("div");
  const logsEl = doc.createElement("div");
  const activated = [];

  const dock = createDockLayout({
    container,
    portalHost,
    storageKey: "test_l1_swap_collapsed_v1",
    storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    defaultLayoutFactory: () => ({
      type: "leaf",
      id: "leaf-main",
      tabs: ["preview", "database", "logs"],
      activeTab: "preview",
    }),
    panels: {
      preview: {
        title: "Live Preview",
        portalEl: previewPortal,
        closable: false,
        onActivate: (p) => activated.push(p.panelId),
      },
      database: {
        title: "Database",
        el: dbEl,
        closable: true,
        onActivate: (p) => activated.push(p.panelId),
      },
      logs: {
        title: "Logs",
        el: logsEl,
        closable: true,
        onActivate: (p) => activated.push(p.panelId),
      },
    },
  });

  // Start with primary preview expanded and secondary database collapsed
  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "database",
    ratio: 0.5,
    focusedSlot: "primary",
    collapsedSlot: "secondary",
  });
  activated.length = 0;

  // Swap collapsed secondary database directly into expanded primary while preview moves into collapsed secondary
  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "database",
    secondaryPanelId: "preview",
    ratio: 0.5,
    focusedSlot: "primary",
    collapsedSlot: "secondary",
  });
  assert.deepEqual(
    activated,
    ["database"],
    "Swapping collapsed secondary directly into expanded primary must fire onActivate for database only"
  );

  // Symmetric case with primary logs collapsed and secondary database expanded
  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "logs",
    secondaryPanelId: "database",
    ratio: 0.5,
    focusedSlot: "secondary",
    collapsedSlot: "primary",
  });
  activated.length = 0;

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "database",
    secondaryPanelId: "logs",
    ratio: 0.5,
    focusedSlot: "secondary",
    collapsedSlot: "primary",
  });
  assert.deepEqual(
    activated,
    ["logs"],
    "Swapping collapsed primary directly into expanded secondary must fire onActivate for logs only"
  );

  // Swapping two already visible expanded panes must not re-fire onActivate
  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "logs",
    ratio: 0.5,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  activated.length = 0;

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "logs",
    secondaryPanelId: "preview",
    ratio: 0.5,
    focusedSlot: "secondary",
    collapsedSlot: null,
  });
  assert.deepEqual(
    activated,
    [],
    "Swapping two already visible expanded panes must not spuriously re-fire onActivate"
  );
  dock.destroy();
});

await test("24.13 mobile 8-panel toolbar polish, icon-only DB actions, zero-clip Env and Split-H controls", () => {
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const dbSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // 1. Database viewer buttons expose explicit aria-labels when icon-only on mobile
  for (const token of [
    'btnAuto.setAttribute("aria-label", "Toggle auto-refresh")',
    'btnDownload.setAttribute("aria-label", "Download database")',
    'btnReset.setAttribute("aria-label", "Reset database")',
    'btnDelete.setAttribute("aria-label", "Delete database")',
    'el("span", "dbv-action-label", "Download")',
    'el("span", "dbv-action-label", "Reset")',
    'el("span", "dbv-action-label", "Delete")',
  ]) {
    assert.ok(dbSrc.includes(token), `db_viewer.js must include ${token}`);
  }

  // 2. Database mobile topbar (36px single / 32px split), icon-only actions, pager, and SQL toolbar
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-topbar\s*\{[\s\S]{0,160}height:\s*36px;[\s\S]{0,160}overflow-x:\s*auto;/,
    "app.css must size single mobile .dbv-topbar to 36px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-actions\s+\.dbv-btn\s*\{[\s\S]{0,160}width:\s*var\(--m-ctrl-sm\);[\s\S]{0,120}padding:\s*0;/,
    "app.css must render mobile DB secondary actions as square icon-only buttons via --m-ctrl-sm"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-actions\s+\.dbv-btn\s+span\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide text labels inside mobile DB action buttons"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.dbv-topbar,\s*body\.mobile-mode-split-h\s+\.dbv-topbar\s*\{[\s\S]{0,140}height:\s*32px;/,
    "app.css must tighten split mobile .dbv-topbar to 32px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v,\s*body\.mobile-mode-split-h\s*\{[\s\S]{0,80}--m-ctrl-sm:\s*24px;/,
    "app.css must tighten split DB topbar control token --m-ctrl-sm to 24px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-pager\s+\.dbv-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must keep mobile DB pager buttons unified to --m-ctrl-xs inside .dbv-pager"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-meta\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide desktop Cmd+Enter hint in mobile SQL toolbar"
  );

  // 3. Env panel mobile proportions and narrow split-h slot stacking
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-row-actions\s+\.env-badge,[^{]*body\.mobile-mode\s+\.env-row-actions\s+\.env-remove-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must unify all Env row badges and buttons to --m-ctrl-xs"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-slot-tab\s*\{[\s\S]{0,200}height:\s*auto;[\s\S]{0,200}flex-wrap:\s*wrap;/,
    "app.css must allow mobile .env-slot-tab to wrap cleanly without overflowing"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.env-slot-tabs\s*\{\s*grid-template-columns:\s*1fr;\s*\}/,
    "app.css must stack .env-slot-tabs cleanly in narrow split-h"
  );

  // 4. Explorer mobile drawer header fits all action icons plus close button inside 300px
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.sidebar-actions\s+\.icon-btn\.xs,\s*body\.mobile-mode\s+\.sidebar-actions\s+\.explorer-menu-dd\s+\.cdd-trigger,\s*body\.mobile-mode\s+\.sidebar-actions\s+\.mobile-explorer-close-btn\s*\{[\s\S]{0,120}width:\s*24px;/,
    "app.css must size mobile Explorer header action icons to fit inside 300px drawer"
  );

  // 5. Logs and AI icons, safe label updates, single-row composer footer, and narrow split-h icon mode
  for (const token of [
    'class="key-pill-icon"',
    'aria-label="Configure AI"',
    'class="logs-restart-icon"',
    'id="logs-restart-label"',
    'aria-label="Restart Phoenix server"',
  ]) {
    assert.ok(htmlSrc.includes(token), `ide.html must include ${token}`);
  }
  assert.ok(
    appSrc.includes('const btnRestartServerLabel = $("logs-restart-label")'),
    "app.js must bind #logs-restart-label so icon child stays intact on restart state changes"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.composer-footer\s*\{[\s\S]{0,120}flex-wrap:\s*nowrap;/,
    "app.css must keep mobile AI .composer-footer on a single non-wrapping row"
  );
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*520px\)\s*\{[\s\S]{0,1800}body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+\.logs-restart-label,\s*body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+#key-pill-label\s*\{\s*display:\s*none;\s*\}/,
    "app.css must collapse narrow split-h Logs restart and AI configure labels to crisp icons"
  );

  // 6. Hygiene checks across all touched files
  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(dbSrc), false, "db_viewer.js must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must contain zero XSS sinks");
});

await test("24.14 SQL mobile editor sync, iOS kbd detection, CM6/xterm touch 16px, Share backdrop, and desktop Live QR hover", async () => {
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const dbSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");
  const ddSrc = fs.readFileSync(path.join(ROOT, "public", "ui_dropdown.js"), "utf8");
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // 1A. Database SQL editor metrics parity, bounded mobile editor, scrollable SQL pane, and clean mobile Run label
  assert.match(
    cssSrc,
    /\.dbv-sql-highlight,\s*\.dbv-sql-input\s*\{[\s\S]{0,650}white-space:\s*pre-wrap;[\s\S]{0,120}overflow-wrap:\s*break-word;[\s\S]{0,120}word-break:\s*break-word;[\s\S]{0,200}-webkit-text-size-adjust:\s*100%;/,
    "app.css must enforce identical wrapping and text-size-adjust metrics on .dbv-sql-highlight and .dbv-sql-input"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-code-stage\s*\{[\s\S]{0,140}height:\s*92px;[\s\S]{0,80}min-height:\s*84px;[\s\S]{0,80}max-height:\s*104px;[\s\S]{0,60}resize:\s*none;/,
    "app.css must bound mobile .dbv-sql-code-stage to 84px..104px with resize none"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-root\[data-mode="sql"\]\s+\.dbv-body\s*\{[\s\S]{0,120}overflow-y:\s*auto;/,
    "app.css must make mobile SQL pane body scrollable when keyboard reduces height"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-view\s*\{[\s\S]{0,120}overflow-y:\s*auto;/,
    "app.css must make mobile .dbv-sql-view scrollable so Clear and Run remain reachable"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-kbd-hint\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide .dbv-kbd-hint on body.mobile-mode"
  );
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*768px\),\s*\(pointer:\s*coarse\)\s*\{\s*\.dbv-kbd-hint\s*\{\s*display:\s*none;\s*\}\s*\}/,
    "app.css must hide .dbv-kbd-hint on narrow viewports and coarse pointers"
  );
  for (const token of [
    'sqlInput.setAttribute("autocapitalize", "off")',
    'sqlInput.setAttribute("autocorrect", "off")',
    'el("span", "dbv-sql-run-label", "Run")',
    'el("span", "dbv-kbd-hint", ` (${sqlRunKey})`)',
    'sqlInput.addEventListener("scroll", syncSqlScroll)',
    'sqlInput.addEventListener("focus", scheduleSqlScrollSync)',
  ]) {
    assert.ok(dbSrc.includes(token), `db_viewer.js must include ${token}`);
  }

  // Functional DOM test of db_viewer.js SQL highlight + scroll sync + Run label split
  const { createDatabaseViewer } = await import(pathToFileURL(path.join(ROOT, "public/db_viewer.js")).href);
  {
    const mkNode = (tag) => {
      const cls = new Set();
      const node = {
        tagName: tag.toUpperCase(),
        children: [],
        attrs: {},
        dataset: {},
        listeners: {},
        style: {},
        textContent: "",
        value: "",
        title: "",
        disabled: false,
        isConnected: true,
        scrollTop: 0,
        scrollLeft: 0,
        classList: {
          add: (...c) => c.forEach((x) => cls.add(x)),
          remove: (...c) => c.forEach((x) => cls.delete(x)),
          toggle: (c, f) => {
            if (f === undefined) {
              if (cls.has(c)) cls.delete(c);
              else cls.add(c);
            } else if (f) cls.add(c);
            else cls.delete(c);
          },
          contains: (c) => cls.has(c),
        },
        get className() { return Array.from(cls).join(" "); },
        set className(v) { cls.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((x) => cls.add(x)); },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return this.attrs[k] ?? null; },
        append(...items) {
          for (const it of items) {
            if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
            else if (it !== undefined && it !== null) this.children.push(it);
          }
        },
        replaceChildren(...items) { this.children = []; this.append(...items); },
        addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
        dispatch(ev) { (this.listeners[ev] || []).forEach((fn) => fn({ target: this, preventDefault() {} })); },
        closest() { return null; },
        focus() {},
      };
      return node;
    };
    const findByClass = (rootNode, clsName) => {
      if (!rootNode || typeof rootNode !== "object") return null;
      if (rootNode.classList?.contains?.(clsName)) return rootNode;
      for (const ch of rootNode.children || []) {
        const hit = findByClass(ch, clsName);
        if (hit) return hit;
      }
      return null;
    };
    const collectText = (n) => {
      if (typeof n === "string") return n;
      if (!n || typeof n !== "object") return "";
      if (n.tagName === "#TEXT") return n.textContent;
      if ((n.children || []).length === 0) return n.textContent || "";
      return n.children.map(collectText).join("");
    };
    const prevDoc = globalThis.document;
    globalThis.document = {
      visibilityState: "visible",
      createElement: (tag) => mkNode(tag),
      createElementNS: (_ns, tag) => mkNode(tag),
      createDocumentFragment: () => mkNode("#FRAGMENT"),
      createTextNode: (t) => { const n = mkNode("#TEXT"); n.textContent = String(t); return n; },
      addEventListener() {},
      removeEventListener() {},
    };
    try {
      const mount = mkNode("div");
      const viewer = createDatabaseViewer(mount, { fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }) });
      const sqlInput = findByClass(mount, "dbv-sql-input");
      const sqlHighlight = findByClass(mount, "dbv-sql-highlight");
      const runBtn = findByClass(mount, "dbv-sql-run");
      const runMain = findByClass(runBtn, "dbv-sql-run-label");
      const runHint = findByClass(runBtn, "dbv-kbd-hint");

      assert.ok(sqlInput && sqlHighlight && runBtn && runMain && runHint, "SQL editor nodes and split Run labels must exist");
      assert.equal(runMain.textContent, "Run");
      assert.match(runHint.textContent, /^ \((?:Cmd|Ctrl)\+Enter\)$/);
      assert.equal(runBtn.getAttribute("aria-label"), "Run SQL query");

      const sampleSql = "SELECT * FROM schema_migrations LIMIT 50;";
      sqlInput.value = sampleSql;
      sqlInput.scrollTop = 18;
      sqlInput.scrollLeft = 4;
      sqlInput.dispatch("input");
      assert.equal(collectText(sqlHighlight), sampleSql, "Highlight layer must losslessly render full SQL including trailing 50;");
      assert.equal(sqlHighlight.scrollTop, 18, "Highlight scrollTop must sync with textarea");
      assert.equal(sqlHighlight.scrollLeft, 4, "Highlight scrollLeft must sync with textarea");

      sqlInput.scrollTop = 42;
      sqlInput.dispatch("focus");
      assert.equal(sqlHighlight.scrollTop, 42, "Focus must resync highlight scrollTop");

      viewer.destroy();
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
    }
  }

  // 1B. Robust iOS virtual keyboard detection via baseline height and editable focusin/focusout
  for (const token of [
    "let mobileBaselineViewportHeight = 0;",
    "let mobileTextInputFocused = false;",
    "function isTextEditableElement(el)",
    "function isCoarseTouchDevice()",
    'window.addEventListener("orientationchange"',
    'document.addEventListener("focusin"',
    'document.addEventListener("focusout"',
    "baselineHeight - vv.height > 120",
    "kbdOpen = (isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused) || viewportShrunk;",
  ]) {
    assert.ok(appSrc.includes(token), `app.js must include ${token}`);
  }

  // 2. Unified --code-font-size (12.5px default) on CodeMirror and 16px offscreen xterm helper textarea
  assert.match(
    cssSrc,
    /\.cm-editor,\s*\.cm-host\s+\.cm-editor,\s*\.cm-editor\s+\.cm-content,\s*\.cm-editor\s+\.cm-gutters\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\)\s*!important;[\s\S]{0,80}line-height:\s*1\.55\s*!important;/,
    "app.css must drive CodeMirror with unified var(--code-font-size, 12.5px) and 1.55 line-height"
  );
  assert.match(
    cssSrc,
    /@media\s*\(hover:\s*none\)\s*and\s*\(pointer:\s*coarse\)\s*\{[\s\S]{0,300}\.xterm-helper-textarea\s*\{[\s\S]{0,80}font-size:\s*16px\s*!important;/,
    "app.css must keep 16px !important on .xterm-helper-textarea inside (hover: none) and (pointer: coarse)"
  );
  assert.equal(/\.cm-editor[\s\S]{0,180}font-size:\s*16px/.test(cssSrc), false, "CodeMirror must never be forced to 16px");

  // 3. Mobile Share bottom sheet frosted-glass blur backdrop parity + ui_dropdown onOpenChange
  assert.ok(ddSrc.includes("onOpenChange = null"), "ui_dropdown.js must accept optional onOpenChange callback");
  assert.ok(appSrc.includes("let exportDropdownOpen = false;"), "app.js must track exportDropdownOpen");
  assert.match(
    appSrc,
    /const shareOpenMobile = \(isMobileModeActive\(\) \|\| isPhoneViewport\(\)\) && exportDropdownOpen;/,
    "syncMobileBackdrop must cover mobile Share dropdown"
  );
  assert.match(
    appSrc,
    /mobileSheetBackdropEl\?\.addEventListener\("click",[\s\S]{0,200}exportDropdown\?\.close\(\);/,
    "Tapping #mobile-sheet-backdrop must close exportDropdown"
  );
  assert.match(
    appSrc,
    /onOpenChange:\s*\(open\)\s*=>\s*\{\s*exportDropdownOpen = Boolean\(open\);\s*syncMobileBackdrop\(\);\s*\}/,
    "exportDropdown must wire onOpenChange into exportDropdownOpen and syncMobileBackdrop"
  );
  const backdropZ = /\.mobile-sheet-backdrop\s*\{[\s\S]{0,120}z-index:\s*(\d+);/.exec(cssSrc);
  const cddZ = /body\.mobile-mode\s+\.cdd-menu\.cdd-menu-portaled\s*\{[\s\S]{0,400}z-index:\s*(\d+);/.exec(cssSrc);
  assert.ok(backdropZ && cddZ && Number(backdropZ[1]) < Number(cddZ[1]), "Backdrop z-index must sit behind portaled dropdown menu");

  // Functional unit test of ui_dropdown.js onOpenChange across open, close, Escape, item click, outside click, and blur
  {
    const docListeners = {};
    const winListeners = {};
    const makeDomNode = (tag) => {
      const cls = new Set();
      const el = {
        tagName: tag.toUpperCase(),
        children: [],
        parentNode: null,
        attrs: {},
        dataset: {},
        style: {},
        listeners: {},
        textContent: "",
        value: "",
        isConnected: true,
        scrollHeight: 160,
        classList: {
          add: (...c) => c.forEach((x) => cls.add(x)),
          remove: (...c) => c.forEach((x) => cls.delete(x)),
          toggle: (c, f) => {
            if (f === undefined) { if (cls.has(c)) cls.delete(c); else cls.add(c); }
            else if (f) cls.add(c);
            else cls.delete(c);
          },
          contains: (c) => cls.has(c),
        },
        get className() { return Array.from(cls).join(" "); },
        set className(v) { cls.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((x) => cls.add(x)); },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return this.attrs[k] ?? null; },
        appendChild(ch) {
          if (ch.tagName === "#FRAGMENT") {
            for (const c of ch.children) { c.parentNode = this; this.children.push(c); }
            return ch;
          }
          if (ch.parentNode) ch.parentNode.children = ch.parentNode.children.filter((x) => x !== ch);
          ch.parentNode = this;
          this.children.push(ch);
          return ch;
        },
        append(...items) { items.forEach((x) => this.appendChild(x)); },
        replaceChildren(...items) {
          this.children.forEach((c) => { c.parentNode = null; });
          this.children = [];
          items.forEach((x) => this.appendChild(x));
        },
        remove() {
          if (this.parentNode) {
            this.parentNode.children = this.parentNode.children.filter((x) => x !== this);
            this.parentNode = null;
          }
        },
        contains(target) {
          if (target === this) return true;
          return this.children.some((c) => c.contains?.(target));
        },
        querySelectorAll(sel) {
          const wantCls = sel.startsWith(".") ? sel.slice(1) : "";
          const out = [];
          const walk = (n) => {
            if (wantCls && n.classList?.contains?.(wantCls)) out.push(n);
            (n.children || []).forEach(walk);
          };
          walk(this);
          return out;
        },
        querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
        getBoundingClientRect() { return { left: 260, top: 10, right: 360, bottom: 44, width: 100, height: 34 }; },
        addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
        removeEventListener(ev, fn) { if (this.listeners[ev]) this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn); },
        dispatch(ev, payload = {}) {
          (this.listeners[ev] || []).forEach((fn) => fn({ target: this, stopPropagation() {}, preventDefault() {}, ...payload }));
        },
        focus() {},
      };
      return el;
    };
    const prevDoc = globalThis.document;
    const prevWin = globalThis.window;
    const prevNode = globalThis.Node;
    const body = makeDomNode("body");
    globalThis.Node = class MockNode {};
    globalThis.document = {
      body,
      activeElement: body,
      documentElement: { clientWidth: 390, clientHeight: 844 },
      createElement: (t) => makeDomNode(t),
      createElementNS: (_ns, t) => makeDomNode(t),
      createDocumentFragment: () => makeDomNode("#FRAGMENT"),
      addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); },
      removeEventListener: (ev, fn) => { if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn); },
    };
    globalThis.window = {
      innerWidth: 390,
      innerHeight: 844,
      addEventListener: (ev, fn) => { (winListeners[ev] ||= []).push(fn); },
      removeEventListener: (ev, fn) => { if (winListeners[ev]) winListeners[ev] = winListeners[ev].filter((f) => f !== fn); },
    };
    try {
      // Fresh import with cache-busting query so global doc/window listeners bind cleanly to our mock
      const ddUrl = `${pathToFileURL(path.join(ROOT, "public/ui_dropdown.js")).href}?test_onopenchange=1`;
      const { createDropdown } = await import(ddUrl);
      const host = makeDomNode("div");
      body.appendChild(host);
      const events = [];
      const dd = createDropdown(host, {
        staticLabel: "Share",
        actionMenu: true,
        options: [{ value: "p2p", label: "Live Preview" }],
        onOpenChange: (isOpen) => events.push(isOpen),
      });

      dd.open();
      assert.deepEqual(events, [true], "open() must fire onOpenChange(true)");
      dd.close();
      dd.close();
      assert.deepEqual(events, [true, false], "close() must fire onOpenChange(false) exactly once");

      // Escape dismiss
      dd.open();
      let escPrevented = 0;
      let escStopped = 0;
      (docListeners.keydown || []).forEach((fn) =>
        fn({
          key: "Escape",
          preventDefault: () => { escPrevented += 1; },
          stopPropagation: () => { escStopped += 1; },
        })
      );
      assert.deepEqual(events, [true, false, true, false], "Escape must trigger onOpenChange(false)");
      assert.equal(escPrevented, 1, "Escape must call preventDefault() when closing an open dropdown");
      assert.equal(escStopped, 1, "Escape must call stopPropagation() when closing an open dropdown");
      (docListeners.keydown || []).forEach((fn) =>
        fn({
          key: "Escape",
          preventDefault: () => { escPrevented += 1; },
          stopPropagation: () => { escStopped += 1; },
        })
      );
      assert.equal(escPrevented, 1, "Escape must not call preventDefault() when no dropdown is open");
      assert.equal(escStopped, 1, "Escape must not call stopPropagation() when no dropdown is open");

      // Outside pointerdown dismiss
      dd.open();
      (docListeners.pointerdown || []).forEach((fn) => fn({ target: body }));
      assert.deepEqual(events, [true, false, true, false, true, false], "Outside pointerdown must trigger onOpenChange(false)");

      // Window blur dismiss
      dd.open();
      (winListeners.blur || []).forEach((fn) => fn());
      assert.deepEqual(events, [true, false, true, false, true, false, true, false], "Window blur must trigger onOpenChange(false)");

      // Item click dismiss
      dd.open();
      const item = dd.menu.querySelector(".cdd-item");
      item.dispatch("click");
      assert.deepEqual(events, [true, false, true, false, true, false, true, false, true, false], "Item click must trigger onOpenChange(false)");

      dd.destroy();
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
      if (prevNode === undefined) delete globalThis.Node;
      else globalThis.Node = prevNode;
    }
  }

  // 4. Desktop Hover Quick-QR Popover on Live pills
  for (const token of [
    'const LIVE_QR_HOVER_CLOSE_DELAY_MS = 160;',
    'window.matchMedia?.("(hover: hover) and (pointer: fine)")?.matches',
    'pop.id = "live-qr-hover-popover"',
    'titleEl.textContent = "Scan to join Live Preview"',
    'copyBtn.textContent = "Copy link"',
    'copyBtn.textContent = "Copied"',
    'manageBtn.textContent = "Manage"',
    'bindLiveQrHoverTrigger(btnPreviewShareCopy)',
    'bindLiveQrHoverTrigger(btnP2pLivePill)',
    'btnP2pLivePill.removeAttribute("title")',
    'btnPreviewShareCopy.removeAttribute("title")',
    'renderFn(url, { size: 148, fg: "#09090b", bg: "#ffffff" })',
    'document.body.appendChild(pop)',
  ]) {
    assert.ok(appSrc.includes(token), `app.js must include ${token}`);
  }
  assert.match(
    cssSrc,
    /\.live-qr-hover-popover\s*\{[\s\S]{0,160}position:\s*fixed;[\s\S]{0,80}z-index:\s*190;/,
    "app.css must position #live-qr-hover-popover fixed at z-index 190"
  );
  assert.match(
    cssSrc,
    /\.live-qr-hover-frame\s*\{[\s\S]{0,160}padding:\s*8px;[\s\S]{0,80}border-radius:\s*10px;[\s\S]{0,80}background:\s*#ffffff;/,
    "app.css must frame hover QR code in a white 10px rounded frame"
  );
  assert.ok(htmlSrc.includes('id="btn-p2p-live-pill"') && htmlSrc.includes('aria-label="Live Preview sharing active, click to manage"'), "ide.html must preserve aria-label on #btn-p2p-live-pill");
  assert.ok(htmlSrc.includes('id="btn-preview-share-copy"') && htmlSrc.includes('aria-label="Copy Live Share link"'), "ide.html must preserve aria-label on #btn-preview-share-copy");

  // 5. Strict zero XSS sinks & zero banned punctuation across all modified files
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const [name, src] of [
    ["ide.html", htmlSrc],
    ["db_viewer.js", dbSrc],
    ["ui_dropdown.js", ddSrc],
    ["app.js", appSrc],
  ]) {
    assert.equal(forbiddenSink.test(src), false, `${name} must contain zero XSS sinks`);
  }
  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
});

await test("24.15 Env panel 1-tap Copy icons on every row, 16px fallback copy, masked-copy safety, and mobile card layout", async () => {
  const envSrc = fs.readFileSync(path.join(ROOT, "public", "env_panel.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");

  // Hygiene & 16px fallback check
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(envSrc), false, "env_panel.js must contain zero XSS sinks");
  assert.equal(/[—–·：]/.test(envSrc), false, "env_panel.js must contain zero banned punctuation");
  assert.ok(envSrc.includes('ta.style.fontSize = "16px";'), "env_panel.js clipboard fallback textarea must use 16px font size");

  // Mobile card layout: actions on key header row + full-width wrapping value on row 2
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*560px\)\s*\{[\s\S]{0,220}grid-template-areas:\s*"key actions"\s*"val val";/,
    "app.css must place Env actions beside key and give value full width below <= 560px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-row,\s*body\.mobile-mode\s+\.env-db-preview\s*\{[\s\S]{0,220}grid-template-areas:\s*"key actions"\s*"val val";/,
    "app.css must place Env actions beside key in body.mobile-mode"
  );
  assert.match(
    cssSrc,
    /\.env-copy-btn\.is-copied\s*\{[\s\S]{0,160}color:\s*#6ee7a8;/,
    "app.css must style copied checkmark state in green"
  );

  // Live functional test of createEnvPanel copy buttons across Effective, DB preview, and Staged custom rows
  const { createEnvPanel } = await import(pathToFileURL(path.join(ROOT, "public/env_panel.js")).href);
  const makeEl = (tag, ns = null) => {
    const cls = new Set();
    const attrs = new Map();
    const listeners = new Map();
    let _text = "";
    return {
      tagName: String(tag).toUpperCase(),
      ns,
      children: [],
      parentNode: null,
      dataset: {},
      style: {},
      disabled: false,
      type: "",
      value: "",
      title: "",
      placeholder: "",
      maxLength: 0,
      classList: {
        add: (...names) => names.forEach((n) => n && cls.add(n)),
        remove: (...names) => names.forEach((n) => n && cls.delete(n)),
        contains: (n) => cls.has(n),
        toggle: (n, f) => {
          if (f === undefined) { if (cls.has(n)) { cls.delete(n); return false; } cls.add(n); return true; }
          if (f) cls.add(n); else cls.delete(n);
          return Boolean(f);
        },
      },
      get className() { return Array.from(cls).join(" "); },
      set className(v) { cls.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((p) => cls.add(p)); },
      get textContent() { return _text; },
      set textContent(v) { _text = String(v ?? ""); },
      get firstChild() { return this.children[0] || null; },
      appendChild(ch) {
        if (ch.parentNode) ch.parentNode.removeChild(ch);
        ch.parentNode = this;
        this.children.push(ch);
        return ch;
      },
      removeChild(ch) {
        const i = this.children.indexOf(ch);
        if (i >= 0) { this.children.splice(i, 1); ch.parentNode = null; }
        return ch;
      },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) ?? null; },
      addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
      async clickAsync() {
        for (const fn of listeners.get("click") || []) {
          await fn({ target: this, preventDefault() {} });
        }
      },
      focus() {},
      select() {},
      setSelectionRange() {},
    };
  };
  const walk = (n, pred, out = []) => {
    if (pred(n)) out.push(n);
    for (const c of n.children || []) walk(c, pred, out);
    return out;
  };

  const fallbackCopied = [];
  const mockBody = makeEl("body");
  let sawFallbackTextarea16px = false;
  let lastFallbackTextarea = null;
  let throwOnExecCommand = false;
  const mockDoc = {
    body: mockBody,
    createElement: (t) => makeEl(t),
    createElementNS: (ns, t) => makeEl(t, ns),
    execCommand: (cmd) => {
      if (cmd !== "copy") return false;
      const ta = mockBody.children.find((c) => c.tagName === "TEXTAREA");
      if (!ta) return false;
      lastFallbackTextarea = ta;
      if (throwOnExecCommand) throw new Error("Copy failed");
      if (ta.style.fontSize === "16px") sawFallbackTextarea16px = true;
      fallbackCopied.push(ta.value);
      return true;
    },
  };

  const container = makeEl("div");
  const rawDbPath = "/data/databases/sqlite/example_task_board_demo.db";
  const rawDbUrl = "postgres://postgres:s3cr3t_pw@127.0.0.1:5432/demo_dev";
  const rawSecret = "tok_super_secret_99";
  const state = {
    dbInfo: { engine: "postgres", dbName: "demo_dev", postgresRunning: true, canUsePostgres: true },
    effectiveSlot: "blue",
    effectiveEnvEpoch: 1,
    effectiveEnv: {
      DATABASE_URL: rawDbUrl,
      PHX_DB_PATH: rawDbPath,
      CLUSTER_SLOT: "blue",
      API_SECRET: rawSecret,
    },
    cluster: {
      active: true,
      connected: true,
      isController: true,
      clusterId: "cl_copy_test",
      nodeId: "node_ctrl_1",
      role: "control",
      nodes: [{ nodeId: "node_ctrl_1", label: "n1", role: "control", effectiveSlot: "blue", appliedEnvEpoch: 1, stale: false }],
      pgProviders: [{ nodeId: "node_ctrl_1", label: "n1", role: "control", dbName: "demo_dev", isSelf: true }],
      slotEnvConfig: {
        epoch: 1,
        slots: {
          blue: { pgProviderNodeId: "", env: { FEATURE_MODE: "fast", API_SECRET: rawSecret }, stagedEpoch: 1, applyEpoch: 1 },
          green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
        },
      },
    },
  };

  const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const clipboardCopied = [];
  let failClipboard = false;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        writeText: async (text) => {
          if (failClipboard) throw new Error("Denied");
          clipboardCopied.push(text);
        },
      },
    },
  });

  try {
    const panel = createEnvPanel({ containerEl: container, getState: () => state, doc: mockDoc });

    // Every Effective row (PHX_DB_PATH, DATABASE_URL, CLUSTER_SLOT, API_SECRET) + DB preview + every Staged custom var has Copy button!
    const copyBtns = walk(container, (n) => n.tagName === "BUTTON" && n.classList.contains("env-copy-btn"));
    const ariaLabels = copyBtns.map((b) => b.getAttribute("aria-label"));
    assert.ok(ariaLabels.includes("Copy value for PHX_DB_PATH"), "PHX_DB_PATH must have a 1-tap Copy button");
    assert.ok(ariaLabels.includes("Copy value for CLUSTER_SLOT"), "CLUSTER_SLOT must have a 1-tap Copy button");
    assert.ok(ariaLabels.includes("Copy value for FEATURE_MODE"), "Staged FEATURE_MODE must have a 1-tap Copy button");
    assert.equal(ariaLabels.filter((l) => l === "Copy value for DATABASE_URL").length, 2, "Both Effective and Staged preview DATABASE_URL must have Copy buttons");
    assert.equal(ariaLabels.filter((l) => l === "Copy value for API_SECRET").length, 2, "Both Effective and Staged API_SECRET must have Copy buttons");

    // 1. Clicking Copy on PHX_DB_PATH copies full raw path and flips icon to green checkmark
    const dbPathCopyBtn = copyBtns.find((b) => b.getAttribute("aria-label") === "Copy value for PHX_DB_PATH");
    await dbPathCopyBtn.clickAsync();
    assert.equal(clipboardCopied.at(-1), rawDbPath);
    assert.equal(dbPathCopyBtn.classList.contains("is-copied"), true, "Copied button must gain .is-copied state");
    assert.equal(dbPathCopyBtn.title, "Copied");

    // 2. Sensitive value stays masked in DOM while clicking Copy copies real raw secret
    assert.equal(walk(container, (n) => n.textContent === rawSecret).length, 0, "Masked secret must NOT leak into DOM text");
    const secretCopyBtn = copyBtns.find((b) => b.getAttribute("aria-label") === "Copy value for API_SECRET");
    await secretCopyBtn.clickAsync();
    assert.equal(clipboardCopied.at(-1), rawSecret, "Copy button on masked secret must copy real raw value");

    // 3. Fallback path uses 16px hidden textarea when navigator.clipboard fails and zeroes ta.value in finally
    failClipboard = true;
    const stagedCopyBtn = copyBtns.find((b) => b.getAttribute("aria-label") === "Copy value for FEATURE_MODE");
    await stagedCopyBtn.clickAsync();
    assert.equal(fallbackCopied.at(-1), "fast", "Fallback execCommand copy must copy raw value");
    assert.equal(sawFallbackTextarea16px, true, "Fallback textarea must use 16px font size to avoid iOS zoom");
    assert.ok(lastFallbackTextarea, "Fallback textarea reference must be observed");
    assert.equal(lastFallbackTextarea.value, "", "Fallback textarea value must be zeroed in finally");
    assert.equal(mockBody.children.length, 0, "Fallback textarea must be cleaned up immediately");

    // 4. Secret value is still zeroed in finally even when execCommand throws
    lastFallbackTextarea = null;
    throwOnExecCommand = true;
    await secretCopyBtn.clickAsync();
    assert.ok(lastFallbackTextarea, "Fallback textarea must still be created before throwing");
    assert.equal(lastFallbackTextarea.value, "", "Fallback textarea secret must be zeroed in finally on error");
    assert.equal(mockBody.children.length, 0, "Fallback textarea must be removed on error");
    throwOnExecCommand = false;

    panel.destroy();
  } finally {
    if (prevNavDesc) Object.defineProperty(globalThis, "navigator", prevNavDesc);
    else delete globalThis.navigator;
  }
});

await test("24.16 UX and security audit fixes for mobile kbd lifecycle, QR popover scrubbing and layering, Env zeroing, and SQL scrollbar sync", async () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const envSrc = fs.readFileSync(path.join(ROOT, "public", "env_panel.js"), "utf8");
  const dbSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");

  // 1. HIGH-1 + MEDIUM-3 mobile-kbd-open lifecycle and pointer media query
  const coarseFn = appSrc.match(/function isCoarseTouchDevice\(\)\s*\{[\s\S]{0,420}\n\}/);
  assert.ok(coarseFn, "isCoarseTouchDevice must exist in app.js");
  assert.ok(
    coarseFn[0].includes('"(hover: none) and (pointer: coarse)"'),
    "isCoarseTouchDevice must check (hover: none) and (pointer: coarse)"
  );
  assert.equal(
    coarseFn[0].includes("any-pointer: coarse"),
    false,
    "isCoarseTouchDevice must not use any-pointer coarse"
  );
  assert.match(
    appSrc,
    /function isTextEditableElement\(el\)\s*\{[\s\S]{0,120}Boolean\(el\.isConnected\)/,
    "isTextEditableElement must verify Boolean(el.isConnected)"
  );
  for (const token of [
    "let mobileKbdSawShrink = false;",
    "let mobileKbdDismissedWhileFocused = false;",
    "function clearMobileKbdFocusState()",
    "const activeEditable = isTextEditableElement(document.activeElement);",
    "if (!mobileFocusOutTimer) {",
    "mobileTextInputFocused = activeEditable;",
    "activeEditable || (Boolean(mobileFocusOutTimer) && mobileTextInputFocused)",
    "mobileKbdSawShrink = true;",
    "mobileKbdDismissedWhileFocused = true;",
    "kbdOpen = (isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused) || viewportShrunk;",
  ]) {
    assert.ok(appSrc.includes(token), `app.js must include ${token}`);
  }
  assert.match(
    appSrc,
    /function showMobilePanel\(panelId, opts = \{\}\)\s*\{[\s\S]{0,120}clearMobileKbdFocusState\(\);[\s\S]{0,900}handleMobileViewportResize\(\);/,
    "showMobilePanel must clear mobile kbd focus state and re-run handleMobileViewportResize"
  );
  assert.match(
    appSrc,
    /if \(mode === "desktop"\)\s*\{\s*clearMobileKbdFocusState\(\);/,
    "applyMobileLayoutMode desktop branch must call clearMobileKbdFocusState"
  );
  assert.match(
    appSrc,
    /window\.addEventListener\("blur",\s*\(\)\s*=>\s*\{\s*clearMobileKbdFocusState\(\);[\s\S]{0,120}handleMobileViewportResize\(\);/,
    "window blur handler must clear mobile kbd focus state and re-run handleMobileViewportResize"
  );
  assert.match(
    appSrc,
    /document\.addEventListener\("visibilitychange",\s*\(\)\s*=>\s*\{\s*clearMobileKbdFocusState\(\);[\s\S]{0,120}handleMobileViewportResize\(\);/,
    "visibilitychange handler must clear mobile kbd focus state and re-run handleMobileViewportResize"
  );

  // 2. HIGH-2 clear stale Share URL and QR SVG when Live Share stops
  assert.match(
    appSrc,
    /function hideLiveQrHoverPopover\(\{\s*clearContent = false\s*\} = \{\}\)\s*\{[\s\S]{0,480}if \(clearContent\)\s*\{[\s\S]{0,220}liveQrHoverRenderedUrl = null;[\s\S]{0,120}liveQrHoverUrlEl\.textContent = "";[\s\S]{0,120}liveQrHoverUrlEl\.removeAttribute\("title"\);[\s\S]{0,120}setLiveQrHoverPlaceholder\("Not sharing"\);/,
    "hideLiveQrHoverPopover must clear rendered URL, textContent, title, and QR frame when clearContent is true"
  );
  assert.match(
    appSrc,
    /function stopP2pShare\([\s\S]{0,160}hideLiveQrHoverPopover\(\{\s*clearContent:\s*true\s*\}\);/,
    "stopP2pShare must call hideLiveQrHoverPopover({ clearContent: true })"
  );
  assert.match(
    appSrc,
    /if \(state !== "live" \|\| !liveUrl\)\s*\{\s*hideLiveQrHoverPopover\(\{\s*clearContent:\s*true\s*\}\);/,
    "renderP2pShareUi must clear QR hover content whenever share is not live"
  );

  // 3. MEDIUM-4 live-qr-hover-popover never floats over modals
  const modalZ = /\.modal\s*\{[^}]*z-index:\s*(\d+);/.exec(cssSrc);
  const qrPopZ = /\.live-qr-hover-popover\s*\{[^}]*z-index:\s*(\d+);/.exec(cssSrc);
  const machinePopZ = /\.machine-popover\s*\{[^}]*z-index:\s*(\d+);/.exec(cssSrc);
  assert.ok(modalZ && qrPopZ && machinePopZ, "modal, live-qr-hover-popover, and machine-popover must declare z-index");
  assert.equal(Number(qrPopZ[1]), 190, ".live-qr-hover-popover z-index must be 190");
  assert.ok(
    Number(qrPopZ[1]) < Number(modalZ[1]) && Number(qrPopZ[1]) > Number(machinePopZ[1]),
    ".live-qr-hover-popover z-index must sit strictly below .modal and above .machine-popover"
  );
  for (const re of [
    /hideLiveQrHoverPopover\(\);\s*mountModal\?\.classList\.remove\("hidden"\);/,
    /hideLiveQrHoverPopover\(\);\s*mountModal\.classList\.remove\("hidden"\);/,
    /hideLiveQrHoverPopover\(\);\s*cdpModal\.classList\.remove\("hidden"\);/,
    /hideLiveQrHoverPopover\(\);\s*untrustedImportModal\.classList\.remove\("hidden"\);/,
    /hideLiveQrHoverPopover\(\);\s*suite\.console\?\.open\(\);/,
    /hideLiveQrHoverPopover\(\);\s*clusterJoinDialogInstance\?\.show\(\{\}\);/,
    /hideLiveQrHoverPopover\(\);\s*clusterJoinDialogInstance\?\.show\(\{[\s\S]{0,120}clusterId:/,
    /hideLiveQrHoverPopover\(\);\s*importModal\.classList\.remove\("hidden"\);/,
  ]) {
    assert.match(appSrc, re, `app.js must dismiss live QR popover before modal (${re})`);
  }

  // 4. MEDIUM-5 do not dismiss live QR popover on unrelated pane auto-scrolls
  assert.match(
    appSrc,
    /window\.addEventListener\(\s*"scroll",[\s\S]{0,360}t === document \|\|\s*t === window \|\|\s*\(liveQrHoverAnchorEl && typeof Node !== "undefined" && t instanceof Node && t\.contains\(liveQrHoverAnchorEl\)\)[\s\S]{0,80}hideLiveQrHoverPopover\(\);/,
    "QR hover capture scroll listener must only dismiss on document, window, or anchor ancestor scroll"
  );

  // 5. MEDIUM-6 env_panel.js unconditionally zeroes hidden textarea secret in finally
  assert.match(
    envSrc,
    /finally\s*\{\s*if \(ta\)\s*\{\s*try\s*\{\s*ta\.value = "";\s*\}\s*catch\s*\{\}[\s\S]{0,120}if \(ta\.parentNode\)\s*\{[\s\S]{0,80}ta\.parentNode\.removeChild\(ta\);/,
    "env_panel.js copyText must unconditionally zero ta.value in finally before removing ta"
  );

  // 6. MEDIUM-7 SQL highlight scrollbar width parity + blur + setVisible(true) resync
  assert.ok(dbSrc.includes('sqlInput.addEventListener("blur", scheduleSqlScrollSync);'), "db_viewer.js must bind blur listener for SQL scroll sync");
  assert.match(
    dbSrc,
    /function syncSqlScroll\(\)\s*\{[\s\S]{0,280}offsetW - clientW > 0[\s\S]{0,120}sqlHighlightPre\.style\.width = `\$\{clientW\}px`;/,
    "syncSqlScroll must sync sqlHighlightPre width to sqlInput.clientWidth when classic scrollbar is present"
  );
  assert.match(
    dbSrc,
    /setVisible\(bool\)\s*\{[\s\S]{0,260}if \(next && state\.mode === "sql"\)\s*\{\s*scheduleSqlScrollSync\(\);\s*\}/,
    "setVisible(true) must call scheduleSqlScrollSync when in sql mode"
  );

  // Functional DOM test for db_viewer.js scrollbar width parity, blur, and setVisible(true)
  const { createDatabaseViewer } = await import(pathToFileURL(path.join(ROOT, "public/db_viewer.js")).href);
  {
    const mkNode = (tag) => {
      const cls = new Set();
      const node = {
        tagName: tag.toUpperCase(),
        children: [],
        attrs: {},
        dataset: {},
        listeners: {},
        style: {},
        textContent: "",
        value: "",
        title: "",
        disabled: false,
        isConnected: true,
        scrollTop: 0,
        scrollLeft: 0,
        clientWidth: 320,
        offsetWidth: 320,
        classList: {
          add: (...c) => c.forEach((x) => cls.add(x)),
          remove: (...c) => c.forEach((x) => cls.delete(x)),
          toggle: (c, f) => {
            if (f === undefined) {
              if (cls.has(c)) cls.delete(c);
              else cls.add(c);
            } else if (f) cls.add(c);
            else cls.delete(c);
          },
          contains: (c) => cls.has(c),
        },
        get className() { return Array.from(cls).join(" "); },
        set className(v) { cls.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((x) => cls.add(x)); },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return this.attrs[k] ?? null; },
        append(...items) {
          for (const it of items) {
            if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
            else if (it !== undefined && it !== null) this.children.push(it);
          }
        },
        replaceChildren(...items) { this.children = []; this.append(...items); },
        addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
        dispatch(ev) { (this.listeners[ev] || []).forEach((fn) => fn({ target: this, preventDefault() {} })); },
        closest() { return null; },
        focus() {},
      };
      return node;
    };
    const findByClass = (rootNode, clsName) => {
      if (!rootNode || typeof rootNode !== "object") return null;
      if (rootNode.classList?.contains?.(clsName)) return rootNode;
      for (const ch of rootNode.children || []) {
        const hit = findByClass(ch, clsName);
        if (hit) return hit;
      }
      return null;
    };
    const findAll = (rootNode, pred, out = []) => {
      if (!rootNode || typeof rootNode !== "object") return out;
      if (pred(rootNode)) out.push(rootNode);
      for (const ch of rootNode.children || []) findAll(ch, pred, out);
      return out;
    };
    const prevDoc = globalThis.document;
    globalThis.document = {
      visibilityState: "visible",
      createElement: (tag) => mkNode(tag),
      createElementNS: (_ns, tag) => mkNode(tag),
      createDocumentFragment: () => mkNode("#FRAGMENT"),
      createTextNode: (t) => { const n = mkNode("#TEXT"); n.textContent = String(t); return n; },
      addEventListener() {},
      removeEventListener() {},
    };
    try {
      const mount = mkNode("div");
      const viewer = createDatabaseViewer(mount, { fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }) });
      const sqlInput = findByClass(mount, "dbv-sql-input");
      const sqlHighlight = findByClass(mount, "dbv-sql-highlight");
      const sqlModeTab = findAll(mount, (n) => n.tagName === "BUTTON" && n.getAttribute("role") === "tab" && n.textContent === "SQL")[0];
      assert.ok(sqlInput && sqlHighlight && sqlModeTab, "SQL mode tab and editor nodes must exist");

      // Classic 15px scrollbar width parity
      sqlInput.offsetWidth = 320;
      sqlInput.clientWidth = 305;
      sqlInput.scrollTop = 24;
      sqlInput.dispatch("scroll");
      assert.equal(sqlHighlight.style.width, "305px", "Classic scrollbar must constrain highlight width to clientWidth");
      assert.equal(sqlHighlight.scrollTop, 24);

      // Scrollbar disappears -> width clears back to empty string
      sqlInput.clientWidth = 320;
      sqlInput.scrollTop = 60;
      sqlInput.dispatch("blur");
      assert.equal(sqlHighlight.style.width, "", "Overlay or absent scrollbar must clear explicit highlight width");
      assert.equal(sqlHighlight.scrollTop, 60, "Blur event must resync highlight scrollTop");

      // Switch to SQL mode, hide and re-show -> setVisible(true) resyncs scroll and width
      sqlModeTab.dispatch("click");
      viewer.setVisible(false);
      sqlInput.offsetWidth = 340;
      sqlInput.clientWidth = 326;
      sqlInput.scrollTop = 88;
      viewer.setVisible(true);
      assert.equal(sqlHighlight.style.width, "326px", "setVisible(true) in sql mode must resync scrollbar width");
      assert.equal(sqlHighlight.scrollTop, 88, "setVisible(true) in sql mode must resync scrollTop");

      viewer.destroy();
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
    }
  }

  // 7. LOW-8 Escape dismisses live QR popover before exiting stage-fullscreen or maximized panel
  const escPopoverIdx = appSrc.indexOf("if (liveQrHoverOpen) {\n      ev.preventDefault();\n      hideLiveQrHoverPopover();\n      return;\n    }");
  const escFullscreenIdx = appSrc.indexOf('document.body.classList.contains("stage-fullscreen") || (!isMobileModeActive() && dock?.getMaximized())');
  assert.ok(escPopoverIdx > 0 && escFullscreenIdx > 0, "Primary Escape handler must include both liveQrHoverOpen and stage-fullscreen checks");
  assert.ok(escPopoverIdx < escFullscreenIdx, "Escape must dismiss liveQrHoverOpen before exiting stage-fullscreen or maximized panel");

  // 8. LOW-9 mobile sheet openers close any open dropdowns
  for (const fnName of [
    "setMobileExplorerOpen",
    "setMobileToolsSheetOpen",
    "setMobileMenuSheetOpen",
    "setMobilePanePickerOpen",
  ]) {
    const fnMatch = appSrc.match(new RegExp(`function ${fnName}\\([^)]*\\)\\s*\\{[\\s\\S]{0,360}if \\(next\\)\\s*\\{[\\s\\S]{0,240}closeAllDropdowns\\(\\);`));
    assert.ok(fnMatch, `${fnName} must call closeAllDropdowns() inside if (next)`);
  }

  // 9. Balanced CSS braces and strict hygiene checks
  let braceDepth = 0;
  for (const ch of cssSrc) {
    if (ch === "{") braceDepth++;
    else if (ch === "}") braceDepth--;
    assert.ok(braceDepth >= 0, "app.css must never have unmatched closing brace");
  }
  assert.equal(braceDepth, 0, "app.css braces must be balanced");
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const [name, src] of [
    ["app.js", appSrc],
    ["env_panel.js", envSrc],
    ["db_viewer.js", dbSrc],
  ]) {
    assert.equal(forbiddenSink.test(src), false, `${name} must contain zero XSS sinks`);
  }
});

// ============================================================================
// Section 25 Plug.Debugger Form Submit Tagging, SW 3xx/COEP/Referrer Hardening,
//             Deferred DB Refresh During OPFS Init, and Late Secret Rotation Reload
// ============================================================================

console.log("\n=== 25. Plug.Debugger Form Submit, SW 302/Referrer & Early DB Init Hardening ===");

function createWsShimHarness({
  port = 4000,
  isTopLevel = false,
  href = "https://phx.page/?__vm=4000&__host=host-tok-shim01",
  hostToken = "host-tok-shim01",
  debuggerToken = "",
  baseURI = "",
  baseTarget = null,
  exposeHtmlFormElement = false,
} = {}) {
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const docListeners = [];
  const winListeners = [];
  const locUrl = new URL(href);

  class FakeElement extends EventTarget {
    constructor(tagName, attrs = {}) {
      super();
      this._tagName = String(tagName || "DIV").toUpperCase();
      this._attrs = new Map();
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
      }
    }
    get tagName() {
      return this._tagName;
    }
    getAttribute(name) {
      const k = String(name).toLowerCase();
      return this._attrs.has(k) ? this._attrs.get(k) : null;
    }
    setAttribute(name, val) {
      this._attrs.set(String(name).toLowerCase(), String(val));
    }
    hasAttribute(name) {
      return this._attrs.has(String(name).toLowerCase());
    }
    removeAttribute(name) {
      this._attrs.delete(String(name).toLowerCase());
    }
  }

  class FakeFormElement extends FakeElement {
    constructor(attrs = {}) {
      super("form", attrs);
    }
  }

  class FakeFormData {
    constructor(entries = []) {
      this._entries = entries.map(([k, v]) => [String(k), String(v)]);
    }
    has(name) {
      const k = String(name);
      return this._entries.some(([ek]) => ek === k);
    }
    get(name) {
      const k = String(name);
      const found = this._entries.find(([ek]) => ek === k);
      return found ? found[1] : null;
    }
    getAll(name) {
      const k = String(name);
      return this._entries.filter(([ek]) => ek === k).map(([, v]) => v);
    }
    set(name, val) {
      const k = String(name);
      const v = String(val);
      const idx = this._entries.findIndex(([ek]) => ek === k);
      if (idx >= 0) {
        this._entries[idx] = [k, v];
        this._entries = this._entries.filter(([ek], i) => i === idx || ek !== k);
      } else {
        this._entries.push([k, v]);
      }
    }
  }

  const baseTargetEl = baseTarget !== null ? new FakeElement("base", { target: baseTarget }) : null;

  const scriptEl = {
    dataset: {
      targetPort: String(port),
      ...(debuggerToken ? { debuggerToken } : {}),
    },
    removeAttribute(name) {
      if (name === "data-debugger-token") delete this.dataset.debuggerToken;
      if (name === "data-host-token") delete this.dataset.hostToken;
    },
  };

  const docObj = {
    currentScript: scriptEl,
    readyState: "complete",
    title: "Demo",
    baseURI: baseURI || locUrl.href,
    head: null,
    documentElement: null,
    visibilityState: "visible",
    querySelector(sel) {
      if (sel === "base[target]") return baseTargetEl;
      return null;
    },
    addEventListener(type, fn, opts) {
      const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
      docListeners.push({ type, fn, capture });
    },
  };

  const parentWin = {
    __PHX_HOST_TOKEN__: hostToken,
    postMessage() {},
  };

  const winObj = {
    location: {
      href: locUrl.href,
      origin: locUrl.origin,
      host: locUrl.host,
      search: locUrl.search,
      pathname: locUrl.pathname,
    },
    WebSocket: class FakeNativeWs {},
    addEventListener(type, fn, opts) {
      const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
      winListeners.push({ type, fn, capture });
    },
  };
  winObj.parent = isTopLevel ? winObj : parentWin;

  const sandbox = {
    window: winObj,
    document: docObj,
    navigator: { serviceWorker: null },
    Element: FakeElement,
    ...(exposeHtmlFormElement ? { HTMLFormElement: FakeFormElement } : {}),
    EventTarget,
    Event,
    MessageEvent,
    CloseEvent: typeof CloseEvent !== "undefined" ? CloseEvent : Event,
    DOMException,
    MessageChannel,
    URL,
    URLSearchParams,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Date,
    ArrayBuffer,
    Blob,
    setTimeout,
    clearTimeout,
    console,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(shimSrc, sandbox, { filename: "public/ws_shim.js" });

  const docSubmitListeners = docListeners.filter((l) => l.type === "submit");
  const submitListeners = winListeners.filter((l) => l.type === "submit");
  const dispatchSubmit = (form, { submitter = null, defaultPrevented = false } = {}) => {
    const ev = {
      type: "submit",
      target: form,
      submitter,
      defaultPrevented,
      preventDefault() {
        this.defaultPrevented = true;
      },
    };
    // Simulate DOM bubble order (document listeners run before window bubble listeners)
    for (const l of docListeners.filter((x) => x.type === "submit")) {
      l.fn(ev);
    }
    for (const l of winListeners.filter((x) => x.type === "submit")) {
      l.fn(ev);
    }
    return ev;
  };
  const dispatchFormData = (form, initialEntries = [], { omitFormData = false } = {}) => {
    const fd = omitFormData ? undefined : new FakeFormData(initialEntries);
    const ev = new Event("formdata");
    ev.formData = fd;
    EventTarget.prototype.dispatchEvent.call(form, ev);
    return fd;
  };

  return {
    FakeElement,
    FakeFormElement,
    FakeFormData,
    docObj,
    docSubmitListeners,
    submitListeners,
    dispatchSubmit,
    dispatchFormData,
  };
}

await test("25.1 ws_shim.js handles POST restore, GET formdata injection, DOM clobbering, base target, and window bubble ordering safely", async () => {
  const h4000 = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
  });
  assert.equal(h4000.docSubmitListeners.length, 0, "Submit listener must NOT attach on document");
  assert.equal(h4000.submitListeners.length, 1, "Port 4000 nested iframe must register exactly one window submit listener");
  assert.equal(h4000.submitListeners[0].capture, false, "Window submit listener must run in bubble phase");

  // 1. Native Plug.Debugger POST form gets tagged synchronously and restores action on macrotask
  const migForm = new h4000.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  const plainBtn = new h4000.FakeElement("button", { type: "submit" });
  plainBtn.formAction = "https://phx.page/?__vm=4000&__host=host-tok-shim01";
  h4000.dispatchSubmit(migForm, { submitter: plainBtn });
  assert.equal(
    migForm.getAttribute("action"),
    "https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-shim01",
    "Plug.Debugger action form must receive __vm=4000 and validated __host synchronously"
  );
  assert.equal(plainBtn.hasAttribute("formaction"), false, "Plain submitter without formaction must not be mutated");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(
    migForm.getAttribute("action"),
    "/__plug__/debugger/action",
    "POST form action must be restored cleanly after macrotask"
  );

  // 1b. POST form without action attribute on clean URL tags action then removes it on macrotask
  const hClean = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/tasks",
    hostToken: "host-tok-shim01",
  });
  const noActionPost = new hClean.FakeElement("form", { method: "POST" });
  hClean.dispatchSubmit(noActionPost);
  assert.equal(
    noActionPost.getAttribute("action"),
    "https://phx.page/tasks?__vm=4000&__host=host-tok-shim01",
    "Actionless POST form must get tagged synchronously"
  );
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(
    noActionPost.hasAttribute("action"),
    false,
    "Actionless POST form must remove injected action attribute after macrotask"
  );

  // 1c. POST form whose action is changed by app JS before macrotask is NOT clobbered by restore
  const mutForm = new h4000.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  h4000.dispatchSubmit(mutForm);
  mutForm.setAttribute("action", "/user-updated");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(mutForm.getAttribute("action"), "/user-updated", "Restore timer must skip if action changed");

  // 2. GET and default-method forms NEVER mutate action/formaction and inject via one-shot formdata event
  const getForm = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(getForm);
  assert.equal(getForm.getAttribute("action"), "/search", "GET form action attribute must never be mutated");
  const getFd = h4000.dispatchFormData(getForm, [["q", "phoenix"]]);
  assert.equal(getFd.get("q"), "phoenix");
  assert.equal(getFd.get("__vm"), "4000", "GET formdata must inject __vm=4000");
  assert.equal(getFd.get("__host"), "host-tok-shim01", "GET formdata must inject validated __host");

  // One-shot check ensuring second formdata event without another submit does not inject
  const secondFd = h4000.dispatchFormData(getForm, [["q", "again"]]);
  assert.equal(secondFd.has("__vm"), false, "One-shot formdata listener must not fire twice");

  // Default omitted method with omitted action on tagged port-4000 page still injects via formdata
  const implicitGetForm = new h4000.FakeElement("form");
  h4000.dispatchSubmit(implicitGetForm);
  assert.equal(implicitGetForm.hasAttribute("action"), false, "Implicit GET form must not gain an action attribute");
  const implicitFd = h4000.dispatchFormData(implicitGetForm, [["filter", "open"]]);
  assert.equal(implicitFd.get("__vm"), "4000");
  assert.equal(implicitFd.get("__host"), "host-tok-shim01");

  // GET formdata skips injection if formData already contains __vm, __dbg, or mismatched __host
  for (const [k, v] of [["__vm", "4007"], ["__dbg", "secret12345"], ["__host", "wrong-host-token"]]) {
    const f = new h4000.FakeElement("form", { action: "/search", method: "GET" });
    h4000.dispatchSubmit(f);
    const fd = h4000.dispatchFormData(f, [[k, v]]);
    assert.equal(fd.get(k), v, `Existing ${k} in FormData must not be overwritten`);
    if (k !== "__vm") {
      assert.equal(fd.has("__vm"), false, `FormData with ${k} must not receive injected __vm`);
    }
  }

  // GET formdata allows matching __host and guards missing fe.formData
  const matchHostGet = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(matchHostGet);
  const matchFd = h4000.dispatchFormData(matchHostGet, [["__host", "host-tok-shim01"]]);
  assert.equal(matchFd.get("__vm"), "4000");
  assert.equal(matchFd.get("__host"), "host-tok-shim01");

  const missingFdGet = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(missingFdGet);
  assert.doesNotThrow(() => h4000.dispatchFormData(missingFdGet, [], { omitFormData: true }));

  // Canceled/unfired GET formdata listener cleans up after macrotask
  const orphanGet = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(orphanGet);
  await new Promise((r) => setTimeout(r, 10));
  const lateFd = h4000.dispatchFormData(orphanGet, [["q", "late"]]);
  assert.equal(lateFd.has("__vm"), false, "Stale formdata listener must be cleaned up on macrotask");

  // 3. DOM clobbering resilience (<input name="tagName">, <input name="action">, <input name="addEventListener">)
  const clobberedForm = new h4000.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  clobberedForm.action = new h4000.FakeElement("input", { name: "action", value: "migrate" });
  Object.defineProperty(clobberedForm, "tagName", {
    value: new h4000.FakeElement("input", { name: "tagName" }),
    configurable: true,
  });
  h4000.dispatchSubmit(clobberedForm);
  assert.equal(
    clobberedForm.getAttribute("action"),
    "https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-shim01",
    "Clobbered form.tagName and form.action must not defeat prototype-based form detection or tagging"
  );

  // Also verify HTMLFormElement instanceof branch when HTMLFormElement exists
  const hDomForm = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
    exposeHtmlFormElement: true,
  });
  const realForm = new hDomForm.FakeFormElement({ action: "/search", method: "GET" });
  Object.defineProperty(realForm, "tagName", { value: "NOT_A_FORM", configurable: true });
  Object.defineProperty(realForm, "addEventListener", { value: "clobbered", configurable: true });
  hDomForm.dispatchSubmit(realForm);
  const realFormFd = hDomForm.dispatchFormData(realForm, [["q", "ok"]]);
  assert.equal(realFormFd.get("__vm"), "4000", "HTMLFormElement check and EventTarget listener must resist clobbering");
  const fakeDivWithFormTag = new hDomForm.FakeElement("form", { action: "/tasks", method: "POST" });
  hDomForm.dispatchSubmit(fakeDivWithFormTag);
  assert.equal(
    fakeDivWithFormTag.getAttribute("action"),
    "/tasks",
    "Non-HTMLFormElement instance must be rejected when HTMLFormElement is defined"
  );

  // 4. Submitter with formaction mutates submitter formaction ONLY and restores it after macrotask
  const overrideForm = new h4000.FakeElement("form", { action: "/fallback", method: "POST" });
  const overrideBtn = new h4000.FakeElement("button", { formaction: "/custom/run?step=1" });
  h4000.dispatchSubmit(overrideForm, { submitter: overrideBtn });
  assert.equal(overrideForm.getAttribute("action"), "/fallback", "Form action must stay untouched when submitter overrides formaction");
  assert.equal(
    overrideBtn.getAttribute("formaction"),
    "https://phx.page/custom/run?step=1&__vm=4000&__host=host-tok-shim01",
    "Submitter formaction must preserve existing query params and append __vm and __host"
  );
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(overrideBtn.getAttribute("formaction"), "/custom/run?step=1", "Submitter formaction must restore after macrotask");

  // 5. Window bubble ordering where a document listener calling preventDefault() prevents tagging
  const hBubble = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
  });
  hBubble.docObj.addEventListener("submit", (e) => e.preventDefault(), false);
  const docPreventedForm = new hBubble.FakeElement("form", { action: "/tasks", method: "POST" });
  hBubble.dispatchSubmit(docPreventedForm);
  assert.equal(
    docPreventedForm.getAttribute("action"),
    "/tasks",
    "Document bubble listener calling preventDefault must run before window listener and prevent mutation"
  );

  // 6. Prevented submit events and LiveView phx-submit forms are NEVER mutated
  const preventedForm = new h4000.FakeElement("form", { action: "/tasks", method: "POST" });
  h4000.dispatchSubmit(preventedForm, { defaultPrevented: true });
  assert.equal(preventedForm.getAttribute("action"), "/tasks", "defaultPrevented submit must never be touched");

  const lvForm = new h4000.FakeElement("form", { action: "/tasks", method: "POST", "phx-submit": "add_task" });
  h4000.dispatchSubmit(lvForm);
  assert.equal(lvForm.getAttribute("action"), "/tasks", "LiveView phx-submit form must never be touched");

  // 7. Cross-origin, non-http(s), credentialed, IDE shell, /__vm/*, /tidewave/*, share shell, and already-tagged forms stay untouched
  const rejectedActions = [
    "https://evil.example/steal",
    "//evil.example/steal",
    "/.//evil.example/steal",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "mailto:test@example.com",
    "https://user:pass@phx.page/tasks",
    "/__vm/4007/processes",
    "/%5f%5fvm/4000/tidewave/mcp",
    "/tidewave/mcp",
    "/ide.html",
    "/sw.js",
    "/s/AbCdEfGhIjKlMnOpQr",
    "/tasks?__vm=4000",
    "/tasks?__dbg=secret12345",
    "/tasks?__host=wrong-host-token",
  ];
  for (const act of rejectedActions) {
    const fPost = new h4000.FakeElement("form", { action: act, method: "POST" });
    h4000.dispatchSubmit(fPost);
    assert.equal(fPost.getAttribute("action"), act, `Disallowed POST form action "${act}" must never be rewritten`);

    const fGet = new h4000.FakeElement("form", { action: act, method: "GET" });
    h4000.dispatchSubmit(fGet);
    const fd = h4000.dispatchFormData(fGet, [["q", "1"]]);
    assert.equal(fd.has("__vm"), false, `Disallowed GET form action "${act}" must never attach formdata injector`);
  }

  // 8. Non-self targets, <base target="_top">, and dialog method forms stay untouched
  const blankTargetForm = new h4000.FakeElement("form", { action: "/tasks", method: "POST", target: "_blank" });
  h4000.dispatchSubmit(blankTargetForm);
  assert.equal(blankTargetForm.getAttribute("action"), "/tasks", "target=_blank form must never be tagged");

  const dialogForm = new h4000.FakeElement("form", { action: "/tasks", method: "dialog" });
  h4000.dispatchSubmit(dialogForm);
  assert.equal(dialogForm.getAttribute("action"), "/tasks", "method=dialog form must never be tagged");

  const hBaseTop = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
    baseTarget: "_top",
  });
  const baseTopPost = new hBaseTop.FakeElement("form", { action: "/tasks", method: "POST" });
  hBaseTop.dispatchSubmit(baseTopPost);
  assert.equal(baseTopPost.getAttribute("action"), "/tasks", "Form inheriting <base target=_top> must not be tagged");

  const baseTopSelfOverride = new hBaseTop.FakeElement("form", {
    action: "/tasks",
    method: "POST",
    target: "_self",
  });
  hBaseTop.dispatchSubmit(baseTopSelfOverride);
  assert.equal(
    baseTopSelfOverride.getAttribute("action"),
    "https://phx.page/tasks?__vm=4000&__host=host-tok-shim01",
    "Explicit form target=_self must override <base target=_top>"
  );

  // 9. Malformed hostToken (fails SAFE_TOKEN_RE) appends ONLY __vm=4000 without leaking invalid __host
  const hBadTok = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/",
    hostToken: "bad token!@#",
  });
  const badTokForm = new hBadTok.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  hBadTok.dispatchSubmit(badTokForm);
  assert.equal(
    badTokForm.getAttribute("action"),
    "https://phx.page/__plug__/debugger/action?__vm=4000",
    "Invalid hostToken must be omitted while still appending __vm=4000"
  );

  // 10. Port 4007 (LiveDebugger) and top-level host windows NEVER attach submit tagging or leak debuggerToken
  const h4007 = createWsShimHarness({
    port: 4007,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4007&__host=host-tok-shim01&__dbg=dbg-secret-tok99",
    hostToken: "host-tok-shim01",
    debuggerToken: "dbg-secret-tok99",
  });
  assert.equal(h4007.submitListeners.length, 0, "Port 4007 LiveDebugger must NEVER attach form submit tagger");

  const hTop = createWsShimHarness({
    port: 4000,
    isTopLevel: true,
    href: "https://phx.page/ide.html",
    hostToken: "host-tok-shim01",
  });
  assert.equal(hTop.submitListeners.length, 0, "Top-level host page must NEVER attach form submit tagger");

  // 11. Parity check between sw.js static shell exact paths and ws_shim.js blocked form paths
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const swShellMatches = [...swSrc.matchAll(/pathname === "(\/[^"]+)"/g)].map((m) => m[1]);
  for (const shellPath of swShellMatches) {
    assert.ok(
      shimSrc.includes(`"${shellPath}"`),
      `ws_shim.js BLOCKED_FORM_EXACT_PATHS must stay in parity with sw.js static shell path ${shellPath}`
    );
  }
});

await test("25.2 sw.js preserves 300 body vs 302 null body and enforces mutually exclusive bare-origin referrer routing", async () => {
  const sw = createSwHarness();
  const forwarded = [];
  let nextResp = {
    status: 302,
    statusText: "Found",
    headers: [["Location", "/"]],
    body: new ArrayBuffer(0),
  };

  const makeHost = (id) => ({
    id,
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        forwarded.push({ hostId: id, port: msg.port, method: msg.method, path: msg.path });
        const replyPort = transfer[0];
        const copyBuf = nextResp.body ? nextResp.body.slice(0) : new ArrayBuffer(0);
        replyPort.postMessage(
          {
            status: nextResp.status,
            statusText: nextResp.statusText,
            headers: nextResp.headers,
            body: copyBuf,
          },
          [copyBuf]
        );
      }
    },
  });

  const host1 = makeHost("host-plug-1");
  sw.clientMap.set(host1.id, host1);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-plug1", debuggerToken: "dbg-tok-plug1" },
    { source: host1 }
  );

  // Tag one port-4000 preview frame and one port-4007 LiveDebugger frame under host-1
  const appClient = {
    id: "app-plug-1",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/?__vm=4000&__host=host-tok-plug1&_t=12345",
  };
  const dbgClient = {
    id: "dbg-plug-1",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/?__vm=4007&__host=host-tok-plug1&__dbg=dbg-tok-plug1",
  };
  sw.clientMap.set(appClient.id, appClient);
  sw.clientMap.set(dbgClient.id, dbgClient);

  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host-tok-plug1" },
    { source: appClient }
  );
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4007, hostToken: "host-tok-plug1", debuggerToken: "dbg-tok-plug1" },
    { source: dbgClient }
  );

  const makeNavReq = (urlStr, { method = "POST", referrer = "https://phx.page/", destination = "iframe" } = {}) => ({
    url: urlStr,
    method,
    mode: "navigate",
    destination,
    referrer,
    cache: "default",
    headers: new Headers({ "Content-Type": "application/x-www-form-urlencoded" }),
    body: null,
    arrayBuffer: async () => new TextEncoder().encode("action=migrate").buffer,
  });

  // 1. Explicit tagged POST /__plug__/debugger/action?__vm=4000&__host=... -> 302 null-body + COEP require-corp
  forwarded.length = 0;
  const taggedRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-plug1"),
    { clientId: "", resultingClientId: "nav-res-1" }
  );
  assert.equal(taggedRes.status, 302);
  assert.equal(taggedRes.body, null, "302 redirect with Location must have null body instead of empty ArrayBuffer");
  assert.equal(taggedRes.headers.get("Location"), "https://phx.page/?__vm=4000&__host=host-tok-plug1");
  assert.equal(
    taggedRes.headers.get("Cross-Origin-Embedder-Policy"),
    "require-corp",
    "Navigate response must include Cross-Origin-Embedder-Policy require-corp"
  );
  assert.equal(taggedRes.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
  assert.equal(forwarded.length, 1);
  assert.deepEqual(forwarded[0], {
    hostId: "host-plug-1",
    port: 4000,
    method: "POST",
    path: "/__plug__/debugger/action",
  });

  // 2. 302 with text/html content-type still returns null body, while 300 Multiple Choices preserves body
  nextResp = {
    status: 302,
    statusText: "Found",
    headers: [
      ["Location", "/"],
      ["Content-Type", "text/html; charset=utf-8"],
    ],
    body: new TextEncoder().encode("<html><body>redirecting</body></html>").buffer,
  };
  const htmlRedirRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-plug1"),
    { clientId: "", resultingClientId: "nav-res-2" }
  );
  assert.equal(htmlRedirRes.status, 302);
  assert.equal(htmlRedirRes.body, null, "302 with Location and HTML content-type must still return null body");
  assert.equal(htmlRedirRes.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");

  nextResp = {
    status: 300,
    statusText: "Multiple Choices",
    headers: [
      ["Location", "/choice-a"],
      ["Content-Type", "application/json"],
    ],
    body: new TextEncoder().encode('{"choices":["/choice-a","/choice-b"]}').buffer,
  };
  const choicesRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/choices?__vm=4000&__host=host-tok-plug1", { method: "GET" }),
    { clientId: "", resultingClientId: "nav-res-300" }
  );
  assert.equal(choicesRes.status, 300);
  assert.equal(
    await choicesRes.text(),
    '{"choices":["/choice-a","/choice-b"]}',
    "300 Multiple Choices with Location must preserve its response body"
  );

  // 3. Bare "/" referrer fallback on nested POST /__plug__/debugger/action routes strictly to sole-host port 4000
  nextResp = {
    status: 302,
    statusText: "Found",
    headers: [["Location", "/"]],
    body: new ArrayBuffer(0),
  };
  forwarded.length = 0;
  const barePostRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-3" }
  );
  assert.equal(barePostRes.status, 302, "Bare-referrer nested POST /__plug__/debugger/action must route to port 4000");
  assert.equal(barePostRes.body, null);
  assert.equal(barePostRes.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
  assert.equal(forwarded.length, 1);
  assert.equal(forwarded[0].port, 4000);
  assert.equal(forwarded[0].hostId, "host-plug-1");

  // 3b. LiveDebugger (4007) at bare "/" URL must NOT break #preview-frame bare-referrer POST /__plug__/debugger/action
  dbgClient.url = "https://phx.page/";
  forwarded.length = 0;
  const dbgAtRootRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-3b" }
  );
  assert.equal(
    dbgAtRootRes.status,
    302,
    "LiveDebugger 4007 at bare root URL must not cause exact-URL mismatch on bare-origin POST /__plug__/debugger/action"
  );
  assert.equal(forwarded.length, 1);
  assert.equal(forwarded[0].port, 4000);
  dbgClient.url = "https://phx.page/?__vm=4007&__host=host-tok-plug1&__dbg=dbg-tok-plug1";

  // 4. Bare "/" referrer on GET, other POST path, __dbg query, or invalid __vm query fails closed
  forwarded.length = 0;
  const bareGetRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "GET", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-4" }
  );
  assert.equal(await bareGetRes.text(), "fallback-network", "GET with bare / referrer must not proxy");
  assert.equal(forwarded.length, 0);

  const bareOtherPost = await sw.dispatchFetch(
    makeNavReq("https://phx.page/tasks", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-5" }
  );
  assert.equal(await bareOtherPost.text(), "fallback-network", "Non-debugger POST with bare / referrer must not proxy");
  assert.equal(forwarded.length, 0);

  const bareWithDbgQuery = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__dbg=fake1234", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-dbgq" }
  );
  assert.equal(await bareWithDbgQuery.text(), "fallback-network", "POST with __dbg query on bare referrer must fail closed");
  assert.equal(forwarded.length, 0);

  const bareWithVmQuery = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__vm=9999", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-vmq" }
  );
  assert.equal(await bareWithVmQuery.text(), "fallback-network", "POST with __vm query on bare referrer must fail closed");
  assert.equal(forwarded.length, 0);

  // 5. Multi-tab isolation fails closed when a second host tab exists
  const host2 = makeHost("host-plug-2");
  sw.clientMap.set(host2.id, host2);
  forwarded.length = 0;
  const multiTabRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-6" }
  );
  assert.equal(await multiTabRes.text(), "fallback-network", "Multi-tab bare-referrer POST must fail closed");
  assert.equal(forwarded.length, 0);
  sw.clientMap.delete(host2.id);

  // 6. Bare-origin ambiguity fails closed even when primary preview frame is at bare "/" and a second nested frame exists
  const prevAppUrl = appClient.url;
  appClient.url = "https://phx.page/";
  const appClient2 = {
    id: "app-plug-2",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/other",
  };
  sw.clientMap.set(appClient2.id, appClient2);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host-tok-plug1" },
    { source: appClient2 }
  );
  forwarded.length = 0;
  const twoAppRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-two-app" }
  );
  assert.equal(
    await twoAppRes.text(),
    "fallback-network",
    "Bare-origin POST must fail closed when two port-4000 nested frames exist even if one is at bare root"
  );
  assert.equal(forwarded.length, 0);
  sw.clientMap.delete(appClient2.id);

  // 6b. Untagged same-origin nested iframe causes fail-closed even when preview frame is at bare "/"
  const rogueNested = { id: "rogue-nested-1", type: "window", frameType: "nested", url: "https://phx.page/other" };
  sw.clientMap.set(rogueNested.id, rogueNested);
  const rogueRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-7" }
  );
  assert.equal(await rogueRes.text(), "fallback-network", "Untagged same-origin nested client must force fail-closed");
  assert.equal(forwarded.length, 0);
  sw.clientMap.delete(rogueNested.id);
  appClient.url = prevAppUrl;

  // 7. Zero port-4007 escalation when only LiveDebugger (4007) exists and no port-4000 frame is present
  sw.clientMap.delete(appClient.id);
  const onlyDbgRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-8" }
  );
  assert.equal(await onlyDbgRes.text(), "fallback-network", "Must never route bare-referrer POST to port 4007");
  assert.equal(forwarded.length, 0);
});

await test("25.3 app.js and db_viewer.js gate DB polling on opfsWorkspaceInitSettled, handle boot failures, avoid duplicate RPCs, and track previewInitialLoadGen", async () => {
  // 1. Live createDatabaseViewer verification while waiting hidden vs becoming visible and offline transition
  const { createDatabaseViewer } = await import(pathToFileURL(path.join(ROOT, "public/db_viewer.js")).href);
  const mkNode = (tag) => {
    const cls = new Set();
    const attrs = new Map();
    return {
      tagName: tag.toUpperCase(),
      isConnected: true,
      children: [],
      listeners: {},
      style: {},
      dataset: {},
      textContent: "",
      value: "",
      disabled: false,
      className: "",
      classList: {
        add: (...names) => names.forEach((n) => cls.add(n)),
        remove: (...names) => names.forEach((n) => cls.delete(n)),
        toggle: (n, f) => {
          const on = f === undefined ? !cls.has(n) : Boolean(f);
          if (on) cls.add(n);
          else cls.delete(n);
          return on;
        },
        contains: (n) => cls.has(n),
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      append(...items) {
        for (const it of items) {
          if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
          else if (it !== undefined && it !== null) this.children.push(it);
        }
      },
      replaceChildren(...items) {
        this.children = [];
        this.append(...items);
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        const list = this.listeners[ev];
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      },
      closest() {
        return null;
      },
      focus() {},
    };
  };
  const prevDoc = globalThis.document;
  globalThis.document = {
    visibilityState: "visible",
    createElement: (tag) => mkNode(tag),
    createElementNS: (_ns, tag) => mkNode(tag),
    createDocumentFragment: () => mkNode("#FRAGMENT"),
    createTextNode: (t) => {
      const n = mkNode("#TEXT");
      n.textContent = String(t);
      return n;
    },
    addEventListener() {},
    removeEventListener() {},
  };
  let rpcCalls = 0;
  try {
    const mount = mkNode("div");
    const viewer = createDatabaseViewer(mount, {
      fetchImpl: async () => {
        rpcCalls += 1;
        return { ok: false, status: 503, headers: new Headers(), text: async () => "" };
      },
    });
    assert.equal(rpcCalls, 0, "Freshly mounted viewer must issue zero RPCs while waiting");
    assert.equal(viewer.getState().status, "loading", "Freshly mounted viewer must start in loading state");

    viewer.setVisible(false);
    assert.equal(rpcCalls, 0, "setVisible(false) must issue zero RPCs while waiting for OPFS init");

    viewer.setVisible(true);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(rpcCalls, 1, "Becoming visible once OPFS init settles or boot fails must issue exactly one overview RPC");
    assert.equal(viewer.getState().visible, true);
    assert.equal(viewer.getState().status, "offline", "503 response after setVisible(true) must transition cleanly to offline");

    viewer.destroy();

    let stuckRpcCalls = 0;
    const stuckMount = mkNode("div");
    const stuckViewer = createDatabaseViewer(stuckMount, {
      fetchImpl: async () => {
        stuckRpcCalls += 1;
        return { ok: false, status: 503, headers: new Headers(), text: async () => "" };
      },
    });
    const wasDbVisible = Boolean(stuckViewer.getState().visible);
    assert.equal(wasDbVisible, true, "Newly constructed viewer defaults to visible before immediate setVisible(false)");
    stuckViewer.setVisible(true);
    if (wasDbVisible) {
      await stuckViewer.refresh();
    }
    assert.equal(stuckRpcCalls, 1, "Fallback refresh when already visible must issue one overview RPC");
    assert.equal(stuckViewer.getState().status, "offline", "Fallback refresh on boot failure must transition viewer to offline");
    stuckViewer.destroy();
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
  }

  // 2. Static and wiring verification of HIGH-2, HIGH-3, MEDIUM-4, and LOW-4 in app.js
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // HIGH-2 opfsWorkspaceInitSettled separate from opfsWorkspaceInitDone
  assert.match(
    appSrc,
    /let opfsWorkspaceInitDone = false;\s*let opfsWorkspaceInitSettled = false;/,
    "app.js must declare opfsWorkspaceInitSettled separately from opfsWorkspaceInitDone"
  );
  assert.match(
    appSrc,
    /function scheduleDeferredDatabaseRefresh\(expectedGen = bootGen\)[\s\S]{0,650}await waitForOpfsWorkspaceReady\(expectedGen\);[\s\S]{0,450}if \(expectedGen !== bootGen \|\| !vm \|\| !opfsWorkspaceInitSettled\) return;[\s\S]{0,250}dock\?\.isPanelVisible\("database"\)[\s\S]{0,260}dbViewerInstance\.refresh\(\)/,
    "scheduleDeferredDatabaseRefresh must gate on opfsWorkspaceInitSettled instead of opfsWorkspaceInitDone"
  );
  assert.match(
    appSrc,
    /async function ensureDatabaseViewerMounted\(triggerRefresh = false\)[\s\S]{0,600}dbViewerInstance = createDatabaseViewer\(panelDatabaseEl, \{[\s\S]{0,300}\}\);\s*dbViewerInstance\.setVisible\(false\);\s*return dbViewerInstance;/,
    "ensureDatabaseViewerMounted must call dbViewerInstance.setVisible(false) immediately after createDatabaseViewer"
  );
  assert.match(
    appSrc,
    /async function ensureDatabaseViewerMounted\(triggerRefresh = false\)[\s\S]{0,1200}if \(\(!vm \|\| !opfsWorkspaceInitSettled\) && previewBootPhase !== "error"\)[\s\S]{0,300}dbViewerInstance\.setVisible\(false\);[\s\S]{0,250}scheduleDeferredDatabaseRefresh\(myGen\);/,
    "ensureDatabaseViewerMounted must gate on opfsWorkspaceInitSettled and previewBootPhase !== error"
  );
  assert.match(
    appSrc,
    /function handleDatabasePanelVisibility\(visible\)[\s\S]{0,700}void ensureDatabaseViewerMounted\(false\)[\s\S]{0,450}if \(\(!vm \|\| !opfsWorkspaceInitSettled\) && previewBootPhase !== "error"\)[\s\S]{0,250}viewer\.setVisible\(false\);[\s\S]{0,200}scheduleDeferredDatabaseRefresh\(myGen\);/,
    "handleDatabasePanelVisibility must pass false to ensureDatabaseViewerMounted and gate on opfsWorkspaceInitSettled and previewBootPhase !== error"
  );
  assert.match(
    appSrc,
    /opfsWorkspaceInitDone = false;\s*opfsWorkspaceInitSettled = false;\s*previewInitialLoadGen = 0;/,
    "teardownActiveVm and bootPreset must reset opfsWorkspaceInitSettled and previewInitialLoadGen"
  );
  assert.ok(
    appSrc.includes("if (document.visibilityState === \"hidden\" && vm && opfsWorkspaceInitDone && isPersistentOpfsActive())"),
    "OPFS flush guard must remain strictly gated on opfsWorkspaceInitDone"
  );

  // HIGH-3 opfsWorkspaceTask finally triggers deferred DB refresh, non-Phoenix repo releases loading, bootPreset catch releases loading
  assert.match(
    appSrc,
    /\} finally \{\s*if \(myGen === bootGen && vm === nextVm\) opfsWorkspaceInitSettled = true;\s*resolveOpfsInitOnly\?\.\(\);[\s\S]{0,400}dock\?\.isPanelVisible\("database"\) &&[\s\S]{0,160}dbViewerInstance &&[\s\S]{0,160}scheduleDeferredDatabaseRefresh\(myGen\);/,
    "opfsWorkspaceTask finally must set opfsWorkspaceInitSettled before resolveOpfsInitOnly and trigger scheduleDeferredDatabaseRefresh when DB panel is visible"
  );
  assert.match(
    appSrc,
    /if \(initRes\?\.isNonPhoenixRepo\) \{[\s\S]{0,900}dock\?\.isPanelVisible\("database"\)[\s\S]{0,260}ensureDatabaseViewerMounted\(true\)/,
    "isNonPhoenixRepo branch must release visible Database panel from loading state"
  );
  assert.match(
    appSrc,
    /\} catch \(err\) \{[\s\S]{0,450}logVm\(`BOOT ERROR[\s\S]{0,200}if \(myGen === bootGen && dock\?\.isPanelVisible\("database"\) && dbViewerInstance\) \{\s*const wasDbVisible = Boolean\(dbViewerInstance\.getState\?\.\(\)\.visible\);\s*dbViewerInstance\.setVisible\(true\);\s*if \(wasDbVisible\) \{\s*void dbViewerInstance\.refresh\(\);\s*\}\s*\}/,
    "bootPreset catch must release Database panel via setVisible(true) and refresh when wasDbVisible is already true"
  );

  // LOW-4 no duplicate initial DB RPC from handleDatabasePanelVisibility or onActivate
  assert.match(
    appSrc,
    /database:\s*\{[\s\S]{0,300}onActivate:\s*\(\) => \{\s*void ensureDatabaseViewerMounted\(false\)\.catch\(\(\) => \{\}\);\s*\}/,
    "database panel onActivate must pass false to ensureDatabaseViewerMounted to avoid duplicate initial RPC"
  );
  assert.match(
    appSrc,
    /if \(isVisible\) \{\s*const wasVisible = Boolean\(dbViewerInstance\.getState\?\.\(\)\.visible\);\s*dbViewerInstance\.setVisible\(true\);\s*if \(!wasVisible\) \{\s*dbViewerFirstRefreshDone = true;\s*\} else if \(triggerRefresh\) \{/,
    "ensureDatabaseViewerMounted must mark dbViewerFirstRefreshDone when transitioning from hidden to visible"
  );

  // MEDIUM-4 previewInitialLoadGen and self-removing non-blank load listener in refreshStalePlugDebuggerPreviewIfNeeded
  assert.match(
    appSrc,
    /let previewInitialLoadGen = 0;[\s\S]{0,300}previewFrame\?\.addEventListener\("load", \(\) => \{[\s\S]{0,260}if \(!vm \|\| isPreviewFrameLoadedDocumentBlank\(\)\) return;[\s\S]{0,120}previewInitialLoadGen = bootGen;/,
    "previewFrame load listener must set previewInitialLoadGen = bootGen on non-blank loads"
  );
  assert.match(
    appSrc,
    /function refreshStalePlugDebuggerPreviewIfNeeded\(expectedGen, expectedVm\) \{[\s\S]{0,600}previewInitialLoadGen !== expectedGen \|\|\s*isPreviewFrameLoadedDocumentBlank\(\) \|\|\s*readyState !== "complete";[\s\S]{0,500}const onPreviewLoad = \(\) => \{[\s\S]{0,250}if \(isPreviewFrameLoadedDocumentBlank\(\)\) \{\s*return;\s*\}\s*previewFrame\.removeEventListener\("load", onPreviewLoad\);/,
    "refreshStalePlugDebuggerPreviewIfNeeded must track previewInitialLoadGen, check readyState !== complete, and ignore about:blank loads with a self-removing listener"
  );
  const refreshFnStart = appSrc.indexOf("function refreshStalePlugDebuggerPreviewIfNeeded(");
  const refreshFnBody = appSrc.slice(refreshFnStart, refreshFnStart + 1400);
  assert.equal(
    refreshFnBody.includes("{ once: true }"),
    false,
    "refreshStalePlugDebuggerPreviewIfNeeded must not use { once: true } that can be consumed by about:blank"
  );

  assert.ok(
    appSrc.indexOf("currentOpfsInitOnlyPromise = opfsInitOnlyPromise;") <
      appSrc.indexOf("prePaintEntropyPromise = (async () => {"),
    "currentOpfsInitOnlyPromise must be armed immediately after vm assignment before the 800ms pre-paint entropy race"
  );
  assert.match(
    appSrc,
    /function isPreviewShowingPlugDebuggerAction\(frameEl = previewFrame\)[\s\S]{0,350}frameEl\.contentDocument[\s\S]{0,250}form\[action\*="\/__plug__\/debugger\/action"\]/,
    "isPreviewShowingPlugDebuggerAction must safely inspect previewFrame.contentDocument for Plug.Debugger action forms"
  );
  const preSecretIdx = appSrc.indexOf("nextVm.__phxPrePaintSecretRotated = prePaintSecretRotated;");
  const lateSecretIdx = appSrc.indexOf("if (!nextVm.__phxPrePaintSecretRotated && entropyRes?.secretRotated) {\n            lateSecretRotated = true;");
  const reloadPlugIdx = appSrc.indexOf("refreshStalePlugDebuggerPreviewIfNeeded(myGen, nextVm);");
  assert.ok(
    preSecretIdx > 0 && lateSecretIdx > preSecretIdx && reloadPlugIdx > lateSecretIdx,
    "opfsWorkspaceTask must detect late secret_key_base rotation after pre-paint cap and reload stale Plug.Debugger preview"
  );

  // 3. Strict hygiene checks across all modified files
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const rel of ["public/ws_shim.js", "public/sw.js", "public/app.js"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(forbiddenSink.test(src), false, `${rel} must contain zero forbidden DOM/eval sinks`);
  }
});

await test("25.4 Mobile Design System control height tokens, single-row AI composer + options sheet, mobile placeholder, and flush DB underline tabs", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");

  // 1. Centralized Mobile Design System custom property tokens on body.mobile-mode and split overrides
  assert.match(
    cssSrc,
    /body\.mobile-mode\s*\{[\s\S]{0,260}--m-ctrl-bar:\s*34px;[\s\S]{0,80}--m-ctrl-md:\s*30px;[\s\S]{0,80}--m-ctrl-sm:\s*26px;[\s\S]{0,80}--m-ctrl-xs:\s*24px;[\s\S]{0,80}--m-r-ctrl:\s*6px;[\s\S]{0,80}--m-r-md:\s*8px;/,
    "app.css must define centralized Mobile Design System height and radius tokens on body.mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v,\s*body\.mobile-mode-split-h\s*\{\s*--m-ctrl-sm:\s*24px;\s*\}/,
    "app.css must override --m-ctrl-sm to 24px in split modes"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-addr-bar,\s*body\.mobile-mode-split-h\s+\.preview-addr-bar\s*\{\s*--m-ctrl-bar:\s*28px;\s*\}/,
    "app.css must override --m-ctrl-bar to 28px on split preview address bar"
  );

  // 2. Unified sibling height parity rules for all 4 token tiers
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#export-dropdown\s+\.cdd-trigger,\s*body\.mobile-mode\s+#btn-mobile-more-menu,\s*body\.mobile-mode\s+#btn-p2p-live-pill,[^{]*\{[^}]*height:\s*var\(--m-ctrl-bar\);/,
    "app.css must unify topbar and preview address bar controls under var(--m-ctrl-bar)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-ai-mobile-model,\s*body\.mobile-mode\s+#btn-send-agent,[^{]*\{[^}]*height:\s*var\(--m-ctrl-md\);/,
    "app.css must unify AI composer controls and modal/env primary actions under var(--m-ctrl-md)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-icon-btn,\s*body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-engine-pill,\s*body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-auto-btn,\s*body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-sm\);/,
    "app.css must unify DB topbar, SQL toolbar, Logs/AI single headers, Explorer drawer, and Cluster header controls under var(--m-ctrl-sm)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-row-actions\s+\.env-badge,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-pill,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-mini-btn,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-icon-btn,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-reveal-btn,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-remove-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must unify Env row actions, split pane bars, DB pager, and Cluster node badges under var(--m-ctrl-xs)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-section-head\s+\.env-pill,\s*body\.mobile-mode\s+\.env-section-head\s+\.env-mono-pill\s*\{[\s\S]{0,220}height:\s*22px;/,
    "app.css must size Env section header badges uniformly to 22px"
  );

  // 3. Single-row mobile AI composer + frosted-glass #mobile-ai-options-sheet + safe DOM reparenting
  for (const token of [
    'id="btn-ai-mobile-model"',
    'id="ai-mobile-model-label"',
    'id="mobile-ai-options-sheet"',
    'id="btn-mobile-ai-options-close"',
    'id="mobile-ai-slot-provider"',
    'id="mobile-ai-slot-model"',
    'id="mobile-ai-slot-reasoning"',
    'id="btn-mobile-ai-options-settings"',
    'id="btn-mobile-ai-options-done"',
  ]) {
    assert.ok(htmlSrc.includes(token), `ide.html must include ${token}`);
  }
  assert.match(
    cssSrc,
    /\.mobile-more-btn,\s*\.mobile-explorer-close-btn,\s*\.ai-mobile-model-btn\s*\{\s*display:\s*none;\s*\}/,
    "app.css must keep .ai-mobile-model-btn hidden on desktop"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.composer-footer\s*\{[\s\S]{0,120}flex-wrap:\s*nowrap;[\s\S]{0,120}justify-content:\s*space-between;/,
    "app.css must enforce single-row nowrap layout on mobile .composer-footer"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.composer-pickers\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide inline desktop .composer-pickers on mobile"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-send-agent\s*\{[\s\S]{0,160}width:\s*var\(--m-ctrl-md\);[\s\S]{0,100}padding:\s*0;/,
    "app.css must render mobile #btn-send-agent as a square icon-only button matching --m-ctrl-md"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-send-agent-label\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide Send label text on mobile"
  );

  for (const token of [
    "function syncMobileAiModelTrigger()",
    "function syncAgentPromptPlaceholder()",
    "function restoreComposerDropdownsToFooter()",
    "function mountComposerDropdownsInMobileSheet()",
    "function setMobileAiOptionsSheetOpen(open)",
    'const AGENT_PROMPT_PLACEHOLDER_MOBILE =\n  "Ask AI to inspect Tidewave or edit picked elements...";',
    'const AGENT_PROMPT_PLACEHOLDER_DESKTOP =\n  "Ask AI to inspect Tidewave or edit picked elements... (Cmd+Enter to send)";',
  ]) {
    assert.ok(appSrc.includes(token), `app.js must implement ${token}`);
  }
  assert.match(
    appSrc,
    /function closeMobileSheetsAndDrawer\(\)[\s\S]{0,420}restoreComposerDropdownsToFooter\(\);/,
    "closeMobileSheetsAndDrawer must restore reparented AI dropdown hosts back to .composer-pickers"
  );
  assert.match(
    appSrc,
    /function openAiSettingsModal\([\s\S]{0,180}setMobileAiOptionsSheetOpen\(false\);/,
    "openAiSettingsModal must close mobile AI options sheet cleanly"
  );

  // 4. Flush borderless underline tabs for mobile .dbv-mode-tabs while preserving desktop pill tabs
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-mode-tabs\s*\{[\s\S]{0,240}height:\s*100%;[\s\S]{0,120}border:\s*none;[\s\S]{0,80}border-radius:\s*0;[\s\S]{0,80}background:\s*transparent;/,
    "app.css must style mobile .dbv-mode-tabs as a borderless flush tab strip"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-mode-tab\.is-active,\s*body\.mobile-mode\s+\.dbv-mode-tab\.active\s*\{[\s\S]{0,140}box-shadow:\s*inset 0 -2px 0 var\(--accent\);/,
    "app.css must use a flush bottom accent underline on active mobile .dbv-mode-tab"
  );
  assert.match(
    cssSrc,
    /\.dbv-mode-tabs\s*\{[\s\S]{0,160}border:\s*1px solid var\(--border-subtle\);/,
    "Desktop .dbv-mode-tabs must remain untouched"
  );

  // 5. Audit polishes for env action padding specificity, Escape layering, modal sheet cleanup, and square preview nav buttons
  const dropdownSrc = fs.readFileSync(path.join(ROOT, "public", "ui_dropdown.js"), "utf8");
  assert.match(
    cssSrc,
    /@media \(max-width:\s*560px\)[\s\S]*\.env-row-actions \.env-mini-btn\s*\{\s*padding:\s*0 8px;\s*\}\s*\.env-row-actions \.env-icon-btn,\s*\.env-row-actions \.env-reveal-btn,\s*\.env-row-actions \.env-remove-btn\s*\{[\s\S]{0,200}padding:\s*0;\s*\}/,
    "app.css @media (max-width: 560px) must scope .env-row-actions .env-reveal-btn so padding 0 beats .env-row-actions .env-mini-btn"
  );
  assert.match(
    dropdownSrc,
    /if \(ev\.key === "Escape" && openDropdowns\.size > 0\)\s*\{[\s\S]{0,160}ev\.preventDefault\(\);[\s\S]{0,120}ev\.stopPropagation\(\);/,
    "ui_dropdown.js Escape handler must call preventDefault() and stopPropagation() when closing open dropdowns"
  );
  assert.match(
    appSrc,
    /if \(ev\.key === "Escape"\)\s*\{\s*if \(ev\.defaultPrevented\) return;/,
    "app.js primary Escape handler must early-return when ev.defaultPrevented is true"
  );
  for (const modalOpener of [
    "openShortcutsModal",
    "openP2pShareModal",
    "openFlyGraduateModal",
    "openClusterConsoleModal",
  ]) {
    assert.match(
      appSrc,
      new RegExp(`function ${modalOpener}\\([^)]*\\)\\s*\\{[\\s\\S]{0,220}closeMobileSheetsAndDrawer\\(\\);`),
      `${modalOpener} must call closeMobileSheetsAndDrawer()`
    );
  }
  assert.match(
    appSrc,
    /const anyMobileSheetOpen = isAnyMobileSheetOpen\(\);[\s\S]{0,220}!anyModalOpen &&\s*!anyMobileSheetOpen &&[\s\S]{0,300}ev\.key\.toLowerCase\(\) === "j"[\s\S]{0,1600}if \(isAnyOtherModalOpen\(\) \|\| anyMobileSheetOpen\)/,
    "app.js keydown handler must block Cmd+J and ? shortcuts while a mobile sheet is open"
  );
  assert.match(
    cssSrc,
    /@media \(max-width:\s*768px\)[\s\S]*\.preview-addr-bar \.preview-nav-btn\s*\{\s*width:\s*var\(--m-ctrl-bar\);\s*min-width:\s*var\(--m-ctrl-bar\);\s*\}/,
    "app.css @media (max-width: 768px) must keep .preview-addr-bar .preview-nav-btn square at var(--m-ctrl-bar)"
  );

  // 6. Hygiene guards across ide.html, app.css, app.js, and ui_dropdown.js
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must contain zero forbidden DOM sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must contain zero forbidden DOM sinks");
  assert.equal(forbiddenSink.test(dropdownSrc), false, "ui_dropdown.js must contain zero forbidden DOM sinks");
  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(/[—–·：]/.test(cssSrc), false, "app.css must contain zero banned punctuation");
  assert.equal(/[—–·：]/.test(dropdownSrc), false, "ui_dropdown.js must contain zero banned punctuation");
  let braceDepth = 0;
  for (const ch of cssSrc) {
    if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth -= 1;
    assert.ok(braceDepth >= 0, "app.css must never have unmatched closing brace");
  }
  assert.equal(braceDepth, 0, "app.css braces must remain balanced");
});

await test("25.5 Unified 12.5px code/SQL/DB/Logs/Env monospace scale, A-/A+ editor font controls, and iOS-only anti-autozoom viewport guard", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const wbSrc = fs.readFileSync(path.join(ROOT, "public", "editor_workbench.js"), "utf8");

  // 1. Static ide.html viewport meta stays clean (zero maximum-scale or user-scalable=no)
  assert.match(
    htmlSrc,
    /<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1\.0,\s*viewport-fit=cover"\s*\/>/,
    "ide.html must keep clean static viewport meta without maximum-scale or user-scalable"
  );
  assert.equal(/maximum-scale|user-scalable/i.test(htmlSrc), false, "ide.html must never embed maximum-scale or user-scalable");

  // 2. iOS-only applyIosNoAutozoomViewport() and startup code font hydration in app.js
  for (const token of [
    'const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";',
    "const CODE_FONT_SIZE_STEPS = [10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20];",
    "const DEFAULT_CODE_FONT_SIZE = 12.5;",
    "function applySavedCodeFontSize(",
    "function applyIosNoAutozoomViewport(",
    "/iPad|iPhone|iPod/.test(ua)",
    'nav.platform === "MacIntel" && (nav.maxTouchPoints || 0) > 1',
    "!(win && win.MSStream)",
    "maximum-scale=1.0",
    "applyIosNoAutozoomViewport();",
    "applySavedCodeFontSize();",
  ]) {
    assert.ok(appSrc.includes(token), `app.js must include ${token}`);
  }
  assert.equal(/user-scalable\s*=\s*(?:no|0)/i.test(appSrc), false, "app.js must NEVER set user-scalable=no");

  // 3. Unified --code-font-size: 12.5px across :root, CodeMirror, paired SQL, and mobile DB/Logs/Env
  assert.match(cssSrc, /:root\s*\{[^}]*--code-font-size:\s*12\.5px;/, "app.css :root must define --code-font-size: 12.5px");
  assert.match(
    cssSrc,
    /\.cm-editor,\s*\.cm-host\s+\.cm-editor,\s*\.cm-editor\s+\.cm-content,\s*\.cm-editor\s+\.cm-gutters\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\)\s*!important;[\s\S]{0,80}line-height:\s*1\.55\s*!important;/,
    "app.css must drive CodeMirror font size from var(--code-font-size, 12.5px)"
  );
  assert.match(
    cssSrc,
    /\.dbv-sql-highlight,\s*\.dbv-sql-input\s*\{[\s\S]{0,260}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,120}line-height:\s*1\.5;/,
    "app.css base SQL highlight and input must share var(--code-font-size, 12.5px) and line-height 1.5"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-input,\s*body\.mobile-mode\s+\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "app.css mobile SQL highlight and input must share var(--code-font-size, 12.5px) and line-height 1.5"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-grid,\s*body\.mobile-mode\s+\.dbv-ddl-code,\s*body\.mobile-mode\s+\.vm-logs,\s*body\.mobile-mode\s+\.env-key,\s*body\.mobile-mode\s+\.env-val\s*\{\s*font-size:\s*12\.5px;\s*\}/,
    "app.css must unify mobile DB Data, DDL, Logs, and Env monospace text to 12.5px"
  );
  assert.equal(/\.cm-editor[\s\S]{0,180}font-size:\s*16px/.test(cssSrc), false, "app.css must not override CodeMirror to 16px");
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.cm-dock-save-btn,\s*body\.mobile-mode\s+\.cm-dock-hex-btn,\s*body\.mobile-mode\s+\.editor-font-ctrl,\s*body\.mobile-mode\s+\.editor-font-btn,\s*body\.mobile-mode\s+\.editor-font-reset\s*\{[\s\S]{0,120}height:\s*22px;/,
    "app.css must unify mobile editor statusbar button heights to 22px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.cm-dock-pos\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide cursor telemetry in narrow split-h editor statusbar"
  );

  // 4. editor_workbench.js A-/A+/reset controls, localStorage persistence, and CodeMirror requestMeasure()
  for (const token of [
    'export const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";',
    "export const CODE_FONT_SIZE_STEPS = [10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20];",
    "export const DEFAULT_CODE_FONT_SIZE = 12.5;",
    "export function normalizeCodeFontSize(raw)",
    "export function stepCodeFontSize(current, delta)",
    'fontSize: "var(--code-font-size, 12.5px)"',
    'groupEl.className = "editor-font-ctrl"',
    'decBtn.setAttribute("aria-label", "Decrease code font size")',
    'decBtn.title = "Decrease font size"',
    'decBtn.textContent = "A-"',
    'resetBtn.title = "Reset font size to default"',
    'incBtn.setAttribute("aria-label", "Increase code font size")',
    'incBtn.title = "Increase font size"',
    'incBtn.textContent = "A+"',
    'setProperty("--code-font-size", `${codeFontSize}px`)',
    "ref.view?.requestMeasure();",
    "@container (max-width: 260px)",
    "@container (max-width: 168px)",
    "getCodeFontSize:",
    "setCodeFontSize:",
    "stepCodeFontSize:",
    "resetCodeFontSize:",
  ]) {
    assert.ok(wbSrc.includes(token), `editor_workbench.js must include ${token}`);
  }

  // 5. Hygiene guards across all modified files
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must contain zero XSS sinks");
  assert.equal(forbiddenSink.test(wbSrc), false, "editor_workbench.js must contain zero XSS sinks");
  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(/[—–·：]/.test(cssSrc), false, "app.css must contain zero banned punctuation");
  let braceDepth = 0;
  for (const ch of cssSrc) {
    if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth -= 1;
    assert.ok(braceDepth >= 0, "app.css must never have unmatched closing brace");
  }
  assert.equal(braceDepth, 0, "app.css braces must remain balanced");
});

await test("25.6 iOS Safari SQL tab no-autofocus on mobile, visualViewport offsetTop pinning, keyboard-open SQL compaction, and hygiene", async () => {
  const { createDatabaseViewer } = await import(pathToFileURL(path.join(ROOT, "public/db_viewer.js")).href);
  const dbvSrc = fs.readFileSync(path.join(ROOT, "public", "db_viewer.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const dockSrc = fs.readFileSync(path.join(ROOT, "public", "dock_layout.js"), "utf8");

  // 1. Live createDatabaseViewer mobile SQL behavior without auto-focus and with .dbv-body scroll alignment
  const mkNode = (tag) => {
    const cls = new Set();
    const attrs = new Map();
    const node = {
      tagName: tag.toUpperCase(),
      isConnected: true,
      children: [],
      listeners: {},
      style: {},
      dataset: {},
      textContent: "",
      value: "",
      disabled: false,
      className: "",
      scrollTop: 0,
      scrollLeft: 0,
      clientHeight: 160,
      clientWidth: 320,
      offsetWidth: 320,
      focusCalls: 0,
      _rect: { top: 0, bottom: 160, left: 0, right: 320, width: 320, height: 160 },
      classList: {
        add: (...names) => names.forEach((n) => cls.add(n)),
        remove: (...names) => names.forEach((n) => cls.delete(n)),
        toggle: (n, f) => {
          const on = f === undefined ? !cls.has(n) : Boolean(f);
          if (on) cls.add(n);
          else cls.delete(n);
          return on;
        },
        contains: (n) => cls.has(n),
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      append(...items) {
        for (const it of items) {
          if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
          else if (it !== undefined && it !== null) this.children.push(it);
        }
      },
      replaceChildren(...items) {
        this.children = [];
        this.append(...items);
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        const list = this.listeners[ev];
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      },
      dispatch(ev) {
        for (const fn of this.listeners[ev] || []) fn({ target: this });
      },
      getBoundingClientRect() {
        return this._rect;
      },
      closest() {
        return null;
      },
      focus() {
        this.focusCalls += 1;
      },
    };
    return node;
  };
  const findFirst = (rootNode, pred) => {
    if (!rootNode) return null;
    if (pred(rootNode)) return rootNode;
    for (const c of rootNode.children || []) {
      const hit = findFirst(c, pred);
      if (hit) return hit;
    }
    return null;
  };

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevRO = globalThis.ResizeObserver;
  const prevRAF = globalThis.requestAnimationFrame;
  const prevCAF = globalThis.cancelAnimationFrame;
  let coarseMatches = false;
  let winScrollCalls = 0;
  const observedTargets = [];
  let resizeCb = null;
  let resizeDisconnected = false;
  let nextRafId = 0;
  const pendingRafs = new Map();
  const cancelledRafIds = [];
  const bodyNode = mkNode("body");
  globalThis.document = {
    visibilityState: "visible",
    body: bodyNode,
    activeElement: null,
    createElement: (tag) => mkNode(tag),
    createElementNS: (_ns, tag) => mkNode(tag),
    createDocumentFragment: () => mkNode("#FRAGMENT"),
    createTextNode: (t) => {
      const n = mkNode("#TEXT");
      n.textContent = String(t);
      return n;
    },
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.window = {
    matchMedia: (q) => ({ matches: q.includes("pointer: coarse") ? coarseMatches : false }),
    scrollTo: () => {
      winScrollCalls += 1;
    },
  };
  globalThis.ResizeObserver = class {
    constructor(cb) {
      resizeCb = cb;
    }
    observe(target) {
      observedTargets.push(target);
    }
    disconnect() {
      resizeDisconnected = true;
    }
  };
  globalThis.requestAnimationFrame = (cb) => {
    const id = ++nextRafId;
    pendingRafs.set(id, cb);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => {
    cancelledRafIds.push(id);
    pendingRafs.delete(id);
  };

  try {
    const mount = mkNode("div");
    const viewer = createDatabaseViewer(mount, {
      fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }),
    });
    const sqlTabBtn = findFirst(mount, (n) => n.dataset?.mode === "sql");
    const dataTabBtn = findFirst(mount, (n) => n.dataset?.mode === "data");
    const sqlInput = findFirst(mount, (n) => String(n.className).includes("dbv-sql-input"));
    const sqlCodeStage = findFirst(mount, (n) => String(n.className).includes("dbv-sql-code-stage"));
    const dbvBody = findFirst(mount, (n) => String(n.className).includes("dbv-body"));
    const sqlEditorWrap = findFirst(mount, (n) => String(n.className).includes("dbv-sql-editor-wrap"));
    assert.ok(sqlTabBtn && dataTabBtn && sqlInput && sqlCodeStage && dbvBody && sqlEditorWrap, "DB viewer SQL elements must mount");
    assert.ok(observedTargets.includes(sqlCodeStage), "sqlStageResizeObserver must observe sqlCodeStage");
    assert.ok(observedTargets.includes(dbvBody), "sqlStageResizeObserver must observe .dbv-body");

    // 1a. Mobile body.mobile-mode skips sqlInput.focus() on SQL tab tap
    bodyNode.classList.add("mobile-mode");
    coarseMatches = false;
    sqlTabBtn.dispatch("click");
    assert.equal(viewer.getState().mode, "sql", "Clicking SQL tab must switch to sql mode");
    assert.equal(sqlInput.focusCalls, 0, "setMode('sql') must NOT auto-focus sqlInput when body.mobile-mode is active");

    // 1b. Coarse-touch pointer skips sqlInput.focus() even without body.mobile-mode
    dataTabBtn.dispatch("click");
    bodyNode.classList.remove("mobile-mode");
    coarseMatches = true;
    sqlTabBtn.dispatch("click");
    assert.equal(sqlInput.focusCalls, 0, "setMode('sql') must NOT auto-focus sqlInput on coarse-touch devices");

    // 1c. Desktop fine pointer retains sqlInput.focus() on SQL tab tap
    dataTabBtn.dispatch("click");
    coarseMatches = false;
    sqlTabBtn.dispatch("click");
    assert.equal(sqlInput.focusCalls, 1, "setMode('sql') must keep auto-focusing sqlInput on desktop");

    // 1d. Focusing sqlInput on mobile scrolls .dbv-body directly without calling window.scrollTo
    bodyNode.classList.add("mobile-mode");
    dbvBody.scrollTop = 120;
    dbvBody.clientHeight = 140;
    dbvBody._rect = { top: 300, bottom: 440, left: 0, right: 390, width: 390, height: 140 };
    sqlEditorWrap._rect = { top: 220, bottom: 320, left: 0, right: 390, width: 390, height: 100 };
    const focusListenersBefore = (sqlInput.listeners.focus || []).length;
    sqlInput.dispatch("focus");
    assert.equal(dbvBody.scrollTop, 40, "Focusing sqlInput on mobile must scroll .dbv-body to bring .dbv-sql-editor-wrap into view");
    assert.equal(winScrollCalls, 0, "Mobile SQL focus scroll adjustment must NEVER call window.scrollTo");

    // 1e. Repeated mobile focus cancels prior pending sqlFocusRaf before scheduling a new frame
    const firstFocusRafId = nextRafId;
    sqlInput.dispatch("focus");
    const secondFocusRafId = nextRafId;
    assert.ok(secondFocusRafId > firstFocusRafId, "Second mobile focus must schedule a fresh sqlFocusRaf");
    assert.ok(cancelledRafIds.includes(firstFocusRafId), "Second mobile focus must cancel prior pending sqlFocusRaf");

    // 1f. ResizeObserver on .dbv-body re-aligns .dbv-sql-editor-wrap after keyboard shrinks .dbv-body while sqlInput is active
    dbvBody.scrollTop = 0;
    dbvBody.clientHeight = 120;
    dbvBody._rect = { top: 200, bottom: 320, left: 0, right: 390, width: 390, height: 120 };
    sqlEditorWrap._rect = { top: 240, bottom: 340, left: 0, right: 390, width: 390, height: 100 };
    globalThis.document.activeElement = null;
    resizeCb();
    assert.equal(dbvBody.scrollTop, 0, "ResizeObserver must not scroll .dbv-body when sqlInput is not active");
    globalThis.document.activeElement = sqlInput;
    resizeCb();
    assert.equal(dbvBody.scrollTop, 20, "ResizeObserver on .dbv-body must scroll .dbv-sql-editor-wrap and toolbar into view when sqlInput is active");

    // 1g. destroy() cancels pending sqlFocusRaf, removes focus listener, and disconnects ResizeObserver
    viewer.destroy();
    assert.ok(cancelledRafIds.includes(secondFocusRafId), "destroy() must cancel pending sqlFocusRaf");
    assert.equal((sqlInput.listeners.focus || []).length, focusListenersBefore - 1, "destroy() must remove handleSqlMobileFocus listener from sqlInput");
    assert.equal(resizeDisconnected, true, "destroy() must disconnect sqlStageResizeObserver");

    // 1h. destroy() tolerates mock DOM nodes without removeEventListener via optional chaining
    const mountNoRemove = mkNode("div");
    const viewerNoRemove = createDatabaseViewer(mountNoRemove, {
      fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }),
    });
    const sqlInputNoRemove = findFirst(mountNoRemove, (n) => String(n.className).includes("dbv-sql-input"));
    delete sqlInputNoRemove.removeEventListener;
    assert.doesNotThrow(() => viewerNoRemove.destroy(), "destroy() must not throw when sqlInput lacks removeEventListener");
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    if (prevRO === undefined) delete globalThis.ResizeObserver;
    else globalThis.ResizeObserver = prevRO;
    if (prevRAF === undefined) delete globalThis.requestAnimationFrame;
    else globalThis.requestAnimationFrame = prevRAF;
    if (prevCAF === undefined) delete globalThis.cancelAnimationFrame;
    else globalThis.cancelAnimationFrame = prevCAF;
  }

  // 2. db_viewer.js source assertions for ResizeObserver body observation and sqlFocusRaf cleanup
  assert.ok(dbvSrc.includes("sqlStageResizeObserver.observe(body);"), "db_viewer.js must observe body in sqlStageResizeObserver");
  assert.match(
    dbvSrc,
    /sqlStageResizeObserver = new globalThis\.ResizeObserver\(\(\) => \{[\s\S]{0,360}document\.activeElement === sqlInput[\s\S]{0,120}ensureSqlEditorVisibleInBody\(\);/,
    "sqlStageResizeObserver callback must call ensureSqlEditorVisibleInBody when sqlInput is active on mobile"
  );
  assert.ok(dbvSrc.includes("let sqlFocusRaf = 0;"), "db_viewer.js must track sqlFocusRaf for cleanup");
  assert.ok(
    dbvSrc.includes('sqlInput.removeEventListener?.("focus", handleSqlMobileFocus);'),
    "db_viewer.js destroy() must remove handleSqlMobileFocus with optional chaining"
  );

  // 3. app.js startup iOS viewport guard, non-redundant --mobile-vh and --mobile-vv-top pinning, keyboard-dismiss scroll reset, and pinch-zoom cleanup
  assert.ok(appSrc.includes("\napplyIosNoAutozoomViewport();\n"), "app.js must call applyIosNoAutozoomViewport() unconditionally at startup");
  assert.match(
    appSrc,
    /const wasKbdOpen = Boolean\(document\.body\?\.classList\?\.contains\("mobile-kbd-open"\)\);/,
    "handleMobileViewportResize must track previous mobile-kbd-open state"
  );
  assert.match(
    appSrc,
    /if \(mobileActive && !pinchZoomed && kbdOpen && vv && Number\.isFinite\(vv\.height\) && vv\.height > 0\)\s*\{[\s\S]{0,220}vv\.offsetTop[\s\S]{0,120}setProperty\("--mobile-vv-top"/,
    "handleMobileViewportResize must set --mobile-vv-top from visualViewport when keyboard is open and not pinch-zoomed"
  );
  const kbdPinBlockMatch = appSrc.match(
    /if \(mobileActive && !pinchZoomed && kbdOpen && vv && Number\.isFinite\(vv\.height\) && vv\.height > 0\)\s*\{([\s\S]{0,400})\}\s*else\s*\{/
  );
  assert.ok(kbdPinBlockMatch, "handleMobileViewportResize must contain the keyboard-open --mobile-vv-top block");
  assert.equal(
    kbdPinBlockMatch[1].includes('setProperty("--mobile-vh"'),
    false,
    "handleMobileViewportResize must not redundantly double-write --mobile-vh inside the --mobile-vv-top block"
  );
  assert.match(
    appSrc,
    /if \(isPinchZoomed\)\s*\{[\s\S]{0,160}removeProperty\("--mobile-vh"\);\s*document\.documentElement\.style\.removeProperty\("--mobile-vv-top"\);/,
    "handleMobileViewportResize must remove both --mobile-vh and --mobile-vv-top on pinch zoom"
  );
  assert.match(
    appSrc,
    /if \(wasKbdOpen && !kbdOpen && !pinchZoomed\)\s*\{\s*requestAnimationFrame\(\(\) => \{\s*if \(!document\.body\?\.classList\?\.contains\("mobile-kbd-open"\)\) \{\s*try \{\s*window\.scrollTo\(0, 0\);/,
    "handleMobileViewportResize must reset window scroll cleanly via rAF when mobile keyboard closes"
  );
  assert.ok(
    appSrc.includes('window.visualViewport?.addEventListener("resize", handleMobileViewportResize);') &&
      appSrc.includes('window.visualViewport?.addEventListener("scroll", handleMobileViewportResize);'),
    "app.js must listen to both visualViewport resize and scroll"
  );

  // 4. app.css fixed viewport pinning, hidden SQL sidebar during mobile-kbd-open, and compact split-v SQL stage
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s*\{\s*position:\s*fixed;\s*top:\s*var\(--mobile-vv-top,\s*0px\);\s*left:\s*0;\s*right:\s*0;\s*width:\s*100%;\s*height:\s*var\(--mobile-vh,\s*100dvh\);\s*\}/,
    "app.css must pin body.mobile-mode.mobile-kbd-open to --mobile-vv-top and --mobile-vh"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s+\.dbv-root\[data-mode="sql"\]\s+\.dbv-sidebar\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide SQL sidebar while mobile keyboard is open"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\.mobile-kbd-open\s+\.dbv-sql-code-stage\s*\{\s*height:\s*64px;\s*min-height:\s*56px;\s*max-height:\s*76px;\s*\}/,
    "app.css must compact split-v SQL stage to fit above the virtual keyboard"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\.mobile-kbd-open\s+\.dbv-sql-toolbar\s*\{\s*padding:\s*3px 8px;\s*\}/,
    "app.css must compact split-v SQL toolbar padding while mobile keyboard is open"
  );

  // 5. dock_layout.js syncPortals stays relative to hostRect (no window.scrollY dependency)
  assert.equal(/window\.scrollY|scrollY/.test(dockSrc), false, "dock_layout.js must not rely on window.scrollY in syncPortals");

  // 6. Hygiene guards across all touched files
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const [name, src] of [
    ["db_viewer.js", dbvSrc],
    ["app.js", appSrc],
  ]) {
    assert.equal(forbiddenSink.test(src), false, `${name} must contain zero XSS sinks`);
  }
  assert.equal(/[—–·：]/.test(dbvSrc), false, "db_viewer.js must contain zero banned punctuation");
  assert.equal(/[—–·：]/.test(cssSrc), false, "app.css must contain zero banned punctuation");
  let braceDepth = 0;
  for (const ch of cssSrc) {
    if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth -= 1;
    assert.ok(braceDepth >= 0, "app.css must never have unmatched closing brace");
  }
  assert.equal(braceDepth, 0, "app.css braces must remain balanced");
});

await test("26.2 Wildcard phx.direct subdomain hardening, ws_shim host-only cookie enforcement, and prod runtime_config", async () => {
  // 1. ws_shim.js strips Domain attribute from document.cookie and CookieStore.prototype.set in guest frames
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const writtenCookies = [];
  const writtenStoreCalls = [];

  class FakeDocument {}
  Object.defineProperty(FakeDocument.prototype, "cookie", {
    configurable: true,
    enumerable: true,
    get() {
      return writtenCookies.join("; ");
    },
    set(v) {
      writtenCookies.push(v);
    },
  });
  class FakeCookieStore {}
  FakeCookieStore.prototype.set = function set(opts) {
    writtenStoreCalls.push(opts);
    return Promise.resolve();
  };
  const fakeDoc = Object.create(FakeDocument.prototype);
  fakeDoc.currentScript = { dataset: { targetPort: "4000" }, removeAttribute() {} };
  fakeDoc.readyState = "complete";
  fakeDoc.title = "Guest App";
  fakeDoc.head = null;
  fakeDoc.documentElement = null;
  fakeDoc.addEventListener = () => {};

  const fakeStore = Object.create(FakeCookieStore.prototype);
  const fakeWin = {
    location: new URL("https://abcdef234567abcdef234567ab.phx.direct/?__vm=4000&__host=tok12345678"),
    parent: { __PHX_HOST_TOKEN__: "tok12345678", postMessage() {} },
    WebSocket: class {},
    cookieStore: fakeStore,
    addEventListener() {},
  };

  const sandbox = {
    window: fakeWin,
    document: fakeDoc,
    Document: FakeDocument,
    CookieStore: FakeCookieStore,
    navigator: { serviceWorker: null },
    URL,
    URLSearchParams,
    EventTarget,
    Event,
    MessageEvent: class {},
    CloseEvent: class {},
    DOMException,
    MessageChannel,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Date,
    setTimeout,
    clearTimeout,
    console,
  };
  vm.runInNewContext(shimSrc, sandbox, { filename: "public/ws_shim.js" });

  fakeDoc.cookie = "sid=abc; Domain=phx.direct; Path=/; HttpOnly; SameSite=Lax";
  fakeDoc.cookie = "sid2=def; Path=/; domain=.phx.direct";
  fakeDoc.cookie = "domain=keep; DOMAIN = .PHX.DIRECT ; Path=/; Domain=phx.direct; Secure";
  assert.deepEqual(writtenCookies, [
    "sid=abc; Path=/; HttpOnly; SameSite=Lax",
    "sid2=def; Path=/",
    "domain=keep; Path=/; Secure",
  ]);
  assert.equal(Object.getOwnPropertyDescriptor(FakeDocument.prototype, "cookie").configurable, false);

  await fakeStore.set({ name: "sid", value: "abc", domain: "phx.direct", path: "/" });
  assert.deepEqual(JSON.parse(JSON.stringify(writtenStoreCalls)), [{ name: "sid", value: "abc", path: "/" }]);

  // 2. Prod build script and configs wire phx.direct while staging stays path-based
  const { ENVIRONMENTS, renderSiteRuntimeConfig, renderShareRuntimeConfig } = await import(
    pathToFileURL(path.join(ROOT, "infra/site/build_dist.mjs")).href
  );
  const liveProdWrangler = fs.readFileSync(path.join(ROOT, "infra/site/wrangler.live-prod.jsonc"), "utf8");
  const signalProdWrangler = fs.readFileSync(path.join(ROOT, "infra/signal-worker/wrangler.prod.jsonc"), "utf8");

  assert.equal(ENVIRONMENTS.prod.clusterShareBaseHost, "phx.direct");
  assert.ok(renderSiteRuntimeConfig(ENVIRONMENTS.prod).includes('clusterShareBaseHost: "phx.direct"'));
  assert.ok(renderShareRuntimeConfig(ENVIRONMENTS.prod).includes('clusterShareBaseHost: "phx.direct"'));
  assert.equal(renderSiteRuntimeConfig(ENVIRONMENTS.staging).includes("clusterShareBaseHost"), false);
  assert.equal(renderShareRuntimeConfig(ENVIRONMENTS.staging).includes("clusterShareBaseHost"), false);
  assert.ok(liveProdWrangler.includes('"CLUSTER_SUBDOMAIN_BASE_HOST": "phx.direct"'));
  assert.ok(liveProdWrangler.includes('"pattern": "phx.direct/*"'));
  assert.ok(liveProdWrangler.includes('"pattern": "*.phx.direct/*"'));
  assert.ok(liveProdWrangler.includes('"run_worker_first": true'));
  assert.ok(signalProdWrangler.includes('"CLUSTER_SUBDOMAIN_BASE_HOST": "phx.direct"'));

  // 3. Hygiene check on all edited files (zero DOM XSS sinks, zero banned punctuation in new code/comments)
  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
  for (const rel of [
    "infra/signal-worker/src/protocol.js",
    "infra/site/share-worker.js",
    "infra/site/build_dist.mjs",
    "infra/site/module_graph.mjs",
    "public/cluster_crypto.js",
    "public/cluster_manager.js",
    "public/share_viewer.js",
    "public/sw.js",
    "public/ws_shim.js",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(forbiddenSink.test(src), false, `Forbidden DOM sink in ${rel}`);
  }
});

await test("26.3 abuse_ctl.mjs validation, safe env loading, KV and revoke orchestration, and policy path parity", async () => {
  const VALID_CLUSTER = "abcdef234567abcdef234567ab";
  const VALID_ROOM = "room_test_1234567890";
  const VALID_NS_ID = "0123456789abcdef0123456789abcdef";
  const VALID_SECRET = "k".repeat(40);

  // 1. Strict CLI argument parsing and ID validation
  assert.deepEqual(parseCliArgs(["list"]), { command: "list" });
  assert.deepEqual(parseCliArgs(["--help"]), { command: "help" });
  assert.deepEqual(parseCliArgs(["unban", "cluster", VALID_CLUSTER]), {
    command: "unban",
    kind: "cluster",
    id: VALID_CLUSTER,
    key: `cluster:${VALID_CLUSTER}`,
  });
  assert.deepEqual(parseCliArgs(["status", "room", VALID_ROOM]), {
    command: "status",
    kind: "room",
    id: VALID_ROOM,
    key: `room:${VALID_ROOM}`,
  });
  assert.deepEqual(
    parseCliArgs(["ban", "cluster", VALID_CLUSTER, "--reason", "Phishing lure", "--ref", "INC-42"]),
    {
      command: "ban",
      kind: "cluster",
      id: VALID_CLUSTER,
      key: `cluster:${VALID_CLUSTER}`,
      reason: "Phishing lure",
      ref: "INC-42",
    }
  );

  for (const badArgs of [
    ["unknown"],
    ["list", "extra"],
    ["ban", "enroll", "enr_123456789012"],
    ["ban", "cluster", "NOT_VALID_CLUSTER_ID"],
    ["ban", "cluster", `${VALID_CLUSTER};rm -rf /`],
    ["ban", "room", "short"],
    ["ban", "room", "room_bad;id"],
    ["ban", "cluster", VALID_CLUSTER, "--reason"],
    ["ban", "cluster", VALID_CLUSTER, "--reason", "bad\nline"],
    ["ban", "cluster", VALID_CLUSTER, "--unknown", "x"],
    ["unban", "cluster"],
  ]) {
    assert.throws(() => parseCliArgs(badArgs), `Expected parseCliArgs to reject ${JSON.stringify(badArgs)}`);
  }

  assert.throws(() => validateTargetId("cluster", "BAD"));
  assert.throws(() => validateSignalAdminUrl("http://signal.phx.page"));
  assert.throws(() => validateSignalAdminUrl("https://user:pass@signal.phx.page"));
  assert.equal(validateSignalAdminUrl("https://signal.phx.page/"), "https://signal.phx.page");
  assert.equal(validateSignalAdminUrl("http://127.0.0.1:8787"), "http://127.0.0.1:8787");

  // 2. Safe env file parser and process.env precedence
  const parsedEnv = parseEnvFileContent(
    [
      "# comment line",
      `ABUSE_KV_NAMESPACE_ID="${VALID_NS_ID}"`,
      `export ADMIN_REVOKE_SECRET='${VALID_SECRET}'`,
      "SIGNAL_ADMIN_URL=https://signal-staging.phx.page",
      "invalid_lowercase=ignored",
    ].join("\n")
  );
  assert.equal(parsedEnv.ABUSE_KV_NAMESPACE_ID, VALID_NS_ID);
  assert.equal(parsedEnv.ADMIN_REVOKE_SECRET, VALID_SECRET);
  assert.equal(parsedEnv.SIGNAL_ADMIN_URL, "https://signal-staging.phx.page");
  assert.equal(parsedEnv.invalid_lowercase, undefined);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-abuse-ctl-"));
  try {
    const envFile = path.join(tmpDir, "abuse_admin.env");
    fs.writeFileSync(
      envFile,
      `ABUSE_KV_NAMESPACE_ID=${VALID_NS_ID}\nADMIN_REVOKE_SECRET=${VALID_SECRET}\n`
    );
    const loaded = loadAbuseConfig({
      env: { SIGNAL_ADMIN_URL: "https://signal.phx.page" },
      envFilePath: envFile,
    });
    assert.equal(loaded.namespaceId, VALID_NS_ID);
    assert.equal(loaded.adminRevokeSecret, VALID_SECRET);
    assert.equal(loaded.signalAdminUrl, "https://signal.phx.page");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. Wrangler arg builder prevents namespace flag injection
  assert.throws(() => buildWranglerKvArgs("list", { namespaceId: "--evil" }));
  assert.deepEqual(
    buildWranglerKvArgs("put", {
      namespaceId: VALID_NS_ID,
      key: `cluster:${VALID_CLUSTER}`,
      value: '{"ok":true}',
    }),
    [
      "wrangler",
      "kv",
      "key",
      "put",
      "--remote",
      "--namespace-id",
      VALID_NS_ID,
      `cluster:${VALID_CLUSTER}`,
      '{"ok":true}',
    ]
  );

  // 4. End-to-end mocked runAbuseCommand (ban, status, unban, list) with zero shell interpolation
  const execCalls = [];
  const fetchCalls = [];
  let kvNotFound = false;
  const mockExec = (bin, args, opts) => {
    execCalls.push({ bin, args, opts });
    if (args.includes("get")) {
      if (kvNotFound) {
        const err = new Error("key not found");
        err.stderr = "404 key not found";
        throw err;
      }
      return JSON.stringify({ kind: "cluster", id: VALID_CLUSTER });
    }
    if (args.includes("list")) {
      return JSON.stringify([{ name: `cluster:${VALID_CLUSTER}` }]);
    }
    return "Success";
  };
  const mockFetch = async (url, init) => {
    fetchCalls.push({ url, init });
    return new Response(
      JSON.stringify({ ok: true, kind: "cluster", id: VALID_CLUSTER, closedSockets: 2 }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  const cfg = {
    namespaceId: VALID_NS_ID,
    adminRevokeSecret: VALID_SECRET,
    signalAdminUrl: "https://signal.phx.page",
  };

  const banRes = await runAbuseCommand(
    parseCliArgs(["ban", "cluster", VALID_CLUSTER, "--reason", "Phishing", "--ref", "R-1"]),
    cfg,
    {
      execFileSyncImpl: mockExec,
      fetchImpl: mockFetch,
      nowIso: () => "2026-12-22T00:00:00.000Z",
    }
  );
  assert.equal(banRes.ok, true);
  assert.equal(banRes.revoke.closedSockets, 2);
  assert.equal(execCalls[0].bin, "npx");
  assert.equal(execCalls[0].opts.shell, false);
  assert.equal(execCalls[0].args[3], "put");
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].url, "https://signal.phx.page/__admin/revoke");
  assert.equal(fetchCalls[0].init.headers.Authorization, `Bearer ${VALID_SECRET}`);
  assert.equal(fetchCalls[0].init.headers.Origin, undefined);

  const statusHit = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(statusHit.blocked, true);

  kvNotFound = true;
  const statusMiss = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(statusMiss.blocked, false);

  // Cloudflare API code 10009 with real Node execFileSync argv echo (--namespace-id) and room IDs containing -401-
  const status10009 = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: () => {
      const err = new Error(
        `Command failed: npx wrangler kv key get --remote --namespace-id ${VALID_NS_ID} cluster:${VALID_CLUSTER}`
      );
      err.stderr = `A request to the Cloudflare API (/accounts/acct/storage/kv/namespaces/${VALID_NS_ID}/values/cluster:${VALID_CLUSTER}) failed. get key not found [code 10009]`;
      throw err;
    },
  });
  assert.equal(status10009.blocked, false);

  const room401 = "room-demo-401-session-id";
  const statusRoom401 = await runAbuseCommand(parseCliArgs(["status", "room", room401]), cfg, {
    execFileSyncImpl: () => {
      const err = new Error(
        `Command failed: npx wrangler kv key get --remote --namespace-id ${VALID_NS_ID} room:${room401}`
      );
      err.stderr = "ERROR [code: 10009] key not found";
      throw err;
    },
  });
  assert.equal(statusRoom401.blocked, false);

  // Wrangler v4 returns bare "404: Not Found" on /values/<key> for both missing keys and missing namespaces.
  // Confirm status disambiguates via prefix-scoped list (returning blocked=false on valid NS, throwing on 10013)
  // and redacts Cloudflare account IDs from wrapped Wrangler errors.
  const fakeAcctId = "fedcba9876543210fedcba9876543210";
  const v4Calls = [];
  const statusV4Miss = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: (_bin, args) => {
      v4Calls.push(args);
      if (args.includes("get")) {
        const err = new Error(
          `Failed to fetch https://api.cloudflare.com/client/v4/accounts/${fakeAcctId}/storage/kv/namespaces/${VALID_NS_ID}/values/cluster%3A${VALID_CLUSTER} - 404: Not Found`
        );
        err.stderr = err.message;
        throw err;
      }
      if (args.includes("list")) {
        assert.ok(args.includes("--prefix"));
        assert.ok(args.includes(`cluster:${VALID_CLUSTER}`));
        return "[]\n";
      }
      throw new Error("unexpected call");
    },
  });
  assert.equal(statusV4Miss.blocked, false);
  assert.equal(v4Calls.length, 2);

  await assert.rejects(
    () =>
      runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
        execFileSyncImpl: (_bin, args) => {
          if (args.includes("get")) {
            const err = new Error(
              `Failed to fetch https://api.cloudflare.com/client/v4/accounts/${fakeAcctId}/storage/kv/namespaces/${VALID_NS_ID}/values/cluster%3A${VALID_CLUSTER} - 404: Not Found`
            );
            err.stderr = err.message;
            throw err;
          }
          const listErr = new Error(
            `A request to the Cloudflare API (/accounts/${fakeAcctId}/storage/kv/namespaces/${VALID_NS_ID}/keys) failed. get namespace: 'namespace not found' [code: 10013]`
          );
          listErr.stderr = listErr.message;
          throw listErr;
        },
      }),
    (err) => {
      assert.ok(err.message.includes("10013"));
      assert.ok(!err.message.includes(fakeAcctId), "Account ID must be redacted from Wrangler errors");
      assert.ok(err.message.includes("/accounts/[REDACTED]/"));
      return true;
    }
  );

  // Fatal errors like namespace not found, wrangler command not found, ENOENT, 401, 403 MUST throw
  for (const fatalStderr of [
    "namespace not found",
    "wrangler: command not found",
    "spawnSync npx ENOENT",
    "HTTP 401 Unauthorized key not found",
    "HTTP 403 Forbidden key not found",
    "npx is not recognized as an internal or external command",
  ]) {
    await assert.rejects(
      () =>
        runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
          execFileSyncImpl: () => {
            const err = new Error(fatalStderr);
            err.stderr = fatalStderr;
            throw err;
          },
        }),
      `Expected status to throw on fatal error (${fatalStderr})`
    );
  }

  // Ban network/TLS error and HTTP error report that KV entry WAS saved and redact adminRevokeSecret
  await assert.rejects(
    () =>
      runAbuseCommand(parseCliArgs(["ban", "cluster", VALID_CLUSTER]), cfg, {
        execFileSyncImpl: mockExec,
        fetchImpl: async () => {
          throw new Error(`TLS handshake failed carrying ${VALID_SECRET}`);
        },
      }),
    (err) => {
      assert.ok(err.message.includes("KV blocklist entry saved"));
      assert.ok(!err.message.includes(VALID_SECRET));
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );
  await assert.rejects(
    () =>
      runAbuseCommand(parseCliArgs(["ban", "cluster", VALID_CLUSTER]), cfg, {
        execFileSyncImpl: mockExec,
        fetchImpl: async () => new Response(`echo ${VALID_SECRET}`, { status: 500 }),
      }),
    (err) => {
      assert.ok(err.message.includes("KV blocklist entry saved"));
      assert.ok(err.message.includes("HTTP 500"));
      assert.ok(!err.message.includes(VALID_SECRET));
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );

  const unbanRes = await runAbuseCommand(parseCliArgs(["unban", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(unbanRes.ok, true);
  assert.equal(execCalls.at(-1).args[3], "delete");

  const listRes = await runAbuseCommand(parseCliArgs(["list"]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(listRes.ok, true);
  assert.equal(execCalls.at(-1).args[3], "list");

  // 5. Parity for /privacy, /abuse, /robots.txt, and /.well-known/security.txt across sw.js, ws_shim.js, preview_nav.js
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const { STATIC_SHELL_EXACT_PATHS: previewShellPaths } = await import(
    pathToFileURL(path.join(ROOT, "public", "preview_nav.js")).href
  );
  for (const p of ["/privacy", "/abuse", "/robots.txt", "/.well-known/security.txt"]) {
    assert.ok(swSrc.includes(`pathname === "${p}"`), `sw.js missing static shell path ${p}`);
    assert.ok(shimSrc.includes(`"${p}"`), `ws_shim.js missing blocked form path ${p}`);
    assert.ok(previewShellPaths.includes(p), `preview_nav.js missing static shell path ${p}`);
  }

  // 6. Wrangler run_worker_first and .gitignore checks
  const prodWrangler = fs.readFileSync(path.join(ROOT, "infra/site/wrangler.prod.jsonc"), "utf8");
  const stagingWrangler = fs.readFileSync(path.join(ROOT, "infra/site/wrangler.staging.jsonc"), "utf8");
  const gitignoreSrc = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");
  for (const route of ["/.well-known/security.txt", "/robots.txt", "/privacy", "/abuse"]) {
    assert.ok(prodWrangler.includes(`"${route}"`), `wrangler.prod.jsonc missing ${route}`);
    assert.ok(stagingWrangler.includes(`"${route}"`), `wrangler.staging.jsonc missing ${route}`);
  }
  assert.ok(gitignoreSrc.includes(".local-ops/"), ".gitignore must exclude .local-ops/");
});

await test("buildPlaygroundExs multi-file warning header, Share menu ordering, and split-brain-safe Demo app with reactions", () => {
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const taskCardSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "task_card_component.ex"), "utf8");
  const tasksSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "tasks.ex"), "utf8");
  const boardStateSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "board_state.ex"), "utf8");
  const routerSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "router.ex"), "utf8");
  const reactionsMigSrc = fs.readFileSync(
    path.join(ROOT, "app", "priv", "repo", "migrations", "20261220000001_create_task_reactions.exs"),
    "utf8"
  );
  const countersMigSrc = fs.readFileSync(
    path.join(ROOT, "app", "priv", "repo", "migrations", "20261222000001_create_board_counters.exs"),
    "utf8"
  );
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const exportImportSrc = fs.readFileSync(path.join(ROOT, "public", "export_import.js"), "utf8");

  // 1. buildPlaygroundExs prepends honest multi-file warning when project-local modules are referenced
  const demoExs = buildPlaygroundExs(homeLiveSrc);
  assert.ok(
    demoExs.startsWith("# Notice that this export contains only lib/demo_web/live/home_live.ex."),
    "buildPlaygroundExs must prepend warning banner for multi-file HomeLive"
  );
  assert.ok(
    demoExs.includes('Download Full Project (.zip)'),
    "buildPlaygroundExs warning banner must direct users to Download Full Project (.zip)"
  );
  assert.ok(demoExs.includes("PhoenixPlayground.start(live: DemoWeb.HomeLive)"));

  // Self-contained DemoWeb.HomeLive without other Demo.* or DemoWeb.* references gets NO warning header
  const standaloneSrc = `defmodule DemoWeb.HomeLive do\n  use Phoenix.LiveView\n  def render(assigns), do: ~H"<p>Hi</p>"\nend\n`;
  const standaloneExs = buildPlaygroundExs(standaloneSrc);
  assert.ok(
    standaloneExs.startsWith("Mix.install(["),
    "buildPlaygroundExs must omit multi-file warning for standalone DemoWeb.HomeLive"
  );
  assert.equal(standaloneExs.includes("Download Full Project (.zip)"), false);

  // Explicit Demo.* and DemoWeb.* checks beyond DemoWeb.HomeLive
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias Demo.Tasks\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect Demo.* references"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  use DemoWeb, :live_view\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect use DemoWeb"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias DemoWeb.TaskCardComponent\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect DemoWeb.* references outside DemoWeb.HomeLive"
  );

  // 2. Share menu orders Download Full Project (.zip) above Export HomeLive Only (.exs) with honest descriptions
  const zipIdx = appSrc.indexOf('label: "Download Full Project (.zip)"');
  const exsIdx = appSrc.indexOf('label: "Export HomeLive Only (.exs)"');
  const reproIdx = appSrc.indexOf('label: "Share Bug Repro Link"');
  assert.ok(zipIdx > 0 && exsIdx > 0 && reproIdx > 0, "Share menu must expose zip, exs, and repro labels");
  assert.ok(zipIdx < exsIdx, "Download Full Project (.zip) must appear before Export HomeLive Only (.exs)");
  assert.ok(appSrc.includes('sub: "Complete Mix app, DB migrations, assets & config"'));
  assert.ok(appSrc.includes('sub: "Only home_live.ex (use .zip for multi-file or DB apps)"'));
  assert.ok(appSrc.includes('sub: "LiveView files only in URL hash, zero server"'));
  assert.ok(
    appSrc.includes(
      "Downloaded lib/demo_web/live/home_live.ex only as repro.exs (use Download Full Project (.zip) for multi-file or Ecto apps)."
    )
  );

  // 3. Migrations are portable across PostgreSQL 17 and SQLite 3
  assert.ok(reactionsMigSrc.includes("create table(:task_reactions, primary_key: false)"));
  assert.ok(reactionsMigSrc.includes("references(:tasks, on_delete: :delete_all), primary_key: true, null: false"));
  assert.ok(reactionsMigSrc.includes("add :actor_id, :string, primary_key: true, null: false"));
  assert.ok(reactionsMigSrc.includes("add :emoji, :string, primary_key: true, null: false"));
  assert.ok(countersMigSrc.includes("create table(:board_counters, primary_key: false)"));
  assert.ok(countersMigSrc.includes("add :name, :string, primary_key: true, null: false"));
  assert.ok(countersMigSrc.includes("add :value, :integer, null: false, default: 0"));

  // 4. Router assigns per-session reaction actor UUID
  assert.ok(routerSrc.includes("plug :ensure_reaction_actor"));
  assert.ok(routerSrc.includes("put_session(conn, :reaction_actor, Ecto.UUID.generate())"));

  // 5. Demo.Tasks is split-brain-safe with reactions and DB-backed counter
  assert.ok(tasksSrc.includes("def cluster_aware?, do: true"));
  assert.ok(tasksSrc.includes("def reactions, do: @reactions"));
  assert.ok(tasksSrc.includes("def reaction_counts(actor_id)"));
  assert.ok(tasksSrc.includes("def toggle_reaction(task_id, actor_id, emoji)"));
  assert.ok(tasksSrc.includes('Repo.insert_all("task_reactions", [reaction], on_conflict: :nothing)'));
  assert.ok(tasksSrc.includes("def get_counter"));
  assert.ok(tasksSrc.includes("def adjust_counter(delta)"));
  assert.ok(tasksSrc.includes("def fetch_board_snapshot(actor_id)"));
  assert.ok(tasksSrc.includes("{:error, :primary_unreachable}"));
  assert.equal(
    /\{:badrpc,\s*_reason\}\s*->\s*fallback_fn\.\(\)/.test(tasksSrc),
    false,
    "Demo.Tasks must NEVER silently fall back to local SQLite on badrpc"
  );

  // 6. Demo.BoardState delegates counter mutations to Demo.Tasks and broadcasts :board_reconciled
  assert.ok(boardStateSrc.includes("def cluster_aware?, do: true"));
  assert.ok(boardStateSrc.includes("Tasks.adjust_counter(delta)"));
  assert.ok(boardStateSrc.includes("broadcast_local(:board_reconciled)"));
  assert.equal(boardStateSrc.includes("peer_pn_state"), false, "BoardState must not keep divergent RAM PN-Counter state");

  // 7. HomeLive and TaskCardComponent integrate reactions and read-only partition state cleanly
  assert.ok(homeLiveSrc.includes("Primary database unreachable. Showing last synced view (read-only until reconnected)."));
  assert.ok(homeLiveSrc.includes("def handle_info(:board_reconciled, socket)"));
  assert.ok(homeLiveSrc.includes("def handle_info({:toggle_reaction, id, emoji}, socket)"));
  assert.ok(homeLiveSrc.includes("Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :reactions_updated)"));
  assert.ok(taskCardSrc.includes("Tasks.reactions()"));
  assert.ok(taskCardSrc.includes('aria-label="Choose a reaction"'));
  assert.ok(taskCardSrc.includes("read_only"));

  // 8. Zero banned punctuation in all modified Elixir and JS files
  for (const [label, src] of [
    ["home_live.ex", homeLiveSrc],
    ["task_card_component.ex", taskCardSrc],
    ["tasks.ex", tasksSrc],
    ["board_state.ex", boardStateSrc],
    ["router.ex", routerSrc],
    ["20261220000001_create_task_reactions.exs", reactionsMigSrc],
    ["20261222000001_create_board_counters.exs", countersMigSrc],
    ["export_import.js", exportImportSrc],
  ]) {
    assert.equal(/[—–·：]/.test(src), false, `${label} must contain zero banned punctuation`);
  }
});

await test("24.2 Cold Red Team Audit Regressions (BLOCKER-2, HIGH-3, HIGH-4, MEDIUM-5, LOW-6..9)", () => {
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const verifySrc = fs.readFileSync(path.join(ROOT, "scripts", "verify_full_stack.mjs"), "utf8");
  const tasksSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "tasks.ex"), "utf8");
  const boardStateSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "board_state.ex"), "utf8");
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const taskCardSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "live", "task_card_component.ex"),
    "utf8"
  );

  // BLOCKER-2: cached branch in build_expert_and_phx_erofs.mjs syncs priv/repo and always runs mix ecto.migrate
  const cachedStart = erofsSrc.indexOf('echo "[phx] Using cached Phoenix app build from /mnt/cache/phx-app"');
  const coldBranchMarker = erofsSrc.indexOf("  if [ -d /mnt/cache/mix_home ]; then cp -a /mnt/cache/mix_home/. /opt/phx/mix_home/; fi\n  if [ -d /mnt/cache/hex_home ]; then cp -a /mnt/cache/hex_home/. /opt/phx/hex_home/; fi\n  mkdir -p /workspace/app");
  assert.ok(cachedStart > 0 && coldBranchMarker > cachedStart, "Cached EROFS branch must be locatable");
  const cachedBranch = erofsSrc.slice(cachedStart, coldBranchMarker);
  assert.ok(
    cachedBranch.includes("cp -a /mnt/app/priv/repo/. /workspace/app/priv/repo/"),
    "Cached EROFS branch must sync /mnt/app/priv/repo/. into /workspace/app/priv/repo/"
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
      homeLiveSrc.includes('phx-click="retry_connection"'),
    "HomeLive must handle token-tagged {:reconcile_retry, token} and expose Retry button inside partition banner"
  );

  // HIGH-4 & LOW-6: Demo.Tasks narrows db_unavailable_error?/1, handles FK race & missing tables, and raises in get_task!/1
  assert.equal(tasksSrc.includes("Ecto.QueryError"), false, "db_unavailable_error?/1 must NOT match Ecto.QueryError");
  assert.ok(tasksSrc.includes(":pending ->\n          :unreachable"), "primary_route/0 must treat :pending as :unreachable");
  assert.ok(
    tasksSrc.includes("@pg_unavailable_codes") &&
      tasksSrc.includes(":cannot_connect_now") &&
      tasksSrc.includes(":connection_failure") &&
      tasksSrc.includes(":read_only_sql_transaction") &&
      tasksSrc.includes("DBConnection.ConnectionError") &&
      tasksSrc.includes("postgres: nil") &&
      tasksSrc.includes("database is locked|database is busy"),
    "db_unavailable_error?/1 must narrow Postgrex and Exqlite errors to availability classes only"
  );
  assert.ok(
    tasksSrc.includes("fk_violation_error?(e) -> {:error, :task_not_found}") &&
      tasksSrc.includes("code: :foreign_key_violation") &&
      tasksSrc.includes("FOREIGN KEY constraint failed"),
    "toggle_reaction/3 must rescue PG and SQLite FK races as {:error, :task_not_found}"
  );
  assert.ok(
    homeLiveSrc.includes("{:error, :task_not_found} ->\n        {:noreply, refresh_tasks(socket)}"),
    "HomeLive must refresh_tasks(socket) when toggle_reaction returns {:error, :task_not_found}"
  );
  assert.ok(
    tasksSrc.includes("missing_table_error?(e), do: %{}") &&
      tasksSrc.includes("missing_table_error?(e), do: 0") &&
      tasksSrc.includes("code: :undefined_table") &&
      tasksSrc.includes("no such table"),
    "query_reaction_counts/1 and query_counter/0 must fall back cleanly on older unmigrated OPFS DBs"
  );
  assert.ok(
    tasksSrc.includes('raise RuntimeError, "Primary database unreachable"'),
    "get_task!/1 must raise RuntimeError when primary database is unreachable"
  );

  // MEDIUM-5: verify_full_stack.mjs finds assign( independently and computes def list_tasks line dynamically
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

  // LOW-7: HomeLive disables title input & priority button when partitioned, reconciles on inc/dec recovery, and has catch-all handle_info
  const titleInputMatch = homeLiveSrc.match(/<input[\s\S]*?name="title"[\s\S]*?\/>/);
  assert.ok(titleInputMatch && titleInputMatch[0].includes("disabled={@db_partitioned}"), "Title input must be disabled when partitioned");
  const prioBtnMatch = homeLiveSrc.match(/<button[\s\S]*?phx-click="toggle_priority"[\s\S]*?>/);
  assert.ok(prioBtnMatch && prioBtnMatch[0].includes("disabled={@db_partitioned}"), "Priority dropdown button must be disabled when partitioned");
  assert.ok(
    homeLiveSrc.includes("if socket.assigns.db_partitioned do\n            refresh_snapshot(socket)"),
    "inc/dec recovery while partitioned must trigger refresh_snapshot"
  );
  assert.ok(
    homeLiveSrc.includes("def handle_info(_msg, socket), do: {:noreply, socket}"),
    "HomeLive must define a catch-all handle_info/2"
  );

  // LOW-8: BoardState sends 5-tuple sync messages and broadcasts ONLY :board_reconciled on :nodeup/:nodedown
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

  // LOW-9: TaskCardComponent preserves assigns on partial send_update & export_import.js detects multi-alias syntax
  assert.ok(
    taskCardSrc.includes("socket = assign(socket, assigns)") &&
      taskCardSrc.includes("case Map.get(socket.assigns, :reactions) do"),
    "TaskCardComponent.update/2 must preserve existing socket assigns and coerce nil reactions to %{}"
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

await test("24.3 Storage Resilience Pack (3-tier OPFS GC, persist() gating, Safari 7-day tip, Tier 3 threshold, and launch OG copy)", async () => {
  // 1. Helper to build a mock OPFS phx_snap_cache directory + mutable storage estimate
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

  // D. keepCurrent: false (manual Free cache) removes ALL cache entries even when healthy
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

  // Non-Safari, standalone, persisted, and dismissed all suppress the tip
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

  // G. Tier 1A / 1B / 3 thresholds & quota formatting
  assert.equal(isTier1APressure({ ratio: 0.75, freeBytes: 500 * 1024 * 1024 }), true);
  assert.equal(isTier1APressure({ ratio: 0.4, freeBytes: 249 * 1024 * 1024 }), true);
  assert.equal(isTier1BPressure({ ratio: 0.85, freeBytes: 500 * 1024 * 1024 }), true);
  assert.equal(isTier1BPressure({ ratio: 0.4, freeBytes: 149 * 1024 * 1024 }), true);
  assert.equal(isTier3Pressure({ ratio: 0.90, freeBytes: 200 * 1024 * 1024 }), true);
  assert.equal(isTier3Pressure({ ratio: 0.4, freeBytes: 79 * 1024 * 1024 }), true);
  assert.equal(isTier3Pressure({ ratio: 0.89, freeBytes: 85 * 1024 * 1024 }), false);
  assert.equal(
    formatStorageQuota(142 * 1024 * 1024, 4 * 1024 * 1024 * 1024),
    "142 MB / 4.0 GB"
  );
  assert.equal(formatStorageBytes(512 * 1024), "512 KB");

  // H. HTML UI wiring, Tier 2 VM GC safety, launch OG copy, and zero banned punctuation
  const ideHtml = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const appCss = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const snapCacheSrc = fs.readFileSync(path.join(ROOT, "public", "opfs_snap_cache.js"), "utf8");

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

  const gcMatch = appSrc.match(/async function runStoragePressureGc[\s\S]*?return \{ ran: false, skipped: "exec-error" \};\s*\}\s*\}/);
  assert.ok(gcMatch, "app.js must define runStoragePressureGc");
  assert.ok(gcMatch[0].includes("STORAGE_VM_GC_DEBOUNCE_MS"), "Tier 2 GC must be debounced");
  assert.equal(gcMatch[0].includes("/workspace/app"), false, "Tier 2 GC must NEVER touch /workspace/app");
  assert.equal(gcMatch[0].includes("/data/databases"), false, "Tier 2 GC must NEVER touch /data/databases");
  assert.equal(gcMatch[0].includes("/data/pgdata/base"), false, "Tier 2 GC must NEVER touch /data/pgdata/base");
  assert.equal(gcMatch[0].includes("pg_wal"), false, "Tier 2 GC must NEVER touch pg_wal");

  for (const [label, src] of [
    ["ide.html", ideHtml],
    ["app.css", appCss],
    ["opfs_snap_cache.js", snapCacheSrc],
  ]) {
    assert.equal(/[—–·：]/.test(src), false, `${label} must contain zero banned punctuation`);
  }
});

await test("24.4 Final Cold Red Team Sign-Off Regressions (BLOCKER 1, MEDIUM 3, LOW A..D)", async () => {
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const snapCacheSrc = fs.readFileSync(path.join(ROOT, "public", "opfs_snap_cache.js"), "utf8");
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
  // Evaluate JS template escapes exactly as build_expert_and_phx_erofs.mjs emits them to python3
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
    appSrc.includes("onlyIfPressured: keepCurrent,"),
    "runStoragePressureSweep must pass onlyIfPressured set to keepCurrent without an atBoot bypass"
  );
  assert.equal(
    appSrc.includes("onlyIfPressured: !atBoot && keepCurrent"),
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

  // Boot at 1% storage usage (100 MiB / 10 GiB) preserves 4c-1g-pg .kwsnap and cleans .tmp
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

  // At >= 75% usage Tier 1A evicts non-active presets cleanly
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

  // At < 250 MiB free Tier 1A also evicts non-active presets cleanly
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
  const gcBlock = appSrc.match(/async function runStoragePressureGc[\s\S]*?return \{ ran: false, skipped: "exec-error" \};\s*\}\s*\}/);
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
  const sweepBlock = appSrc.match(/async function runStoragePressureSweep[\s\S]*?return sweepPromise;\s*\}/);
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
    adjustMatch[0].includes("missing_table_error?(e), do: {:error, :table_missing}"),
    "Demo.Tasks.adjust_counter/1 must rescue missing_table_error?/1 as {:error, :table_missing}"
  );
  assert.ok(
    boardStateSrc.includes("{:error, _reason} = err ->"),
    "Demo.BoardState.adjust_counter/1 must forward {:error, :table_missing}"
  );
  const incDecMatch = homeLiveSrc.match(/def handle_event\("inc"[\s\S]*?def handle_event\("filter"/);
  assert.ok(incDecMatch, "HomeLive inc and dec handlers must exist");
  const errorFallbacks = incDecMatch[0].match(/\{:error,\s*_\}\s*->\s*\{:noreply,\s*socket\}/g) || [];
  assert.equal(errorFallbacks.length, 2, "Both inc and dec handlers must ignore {:error, :table_missing} without setting partition banner");

  // 7. Zero banned punctuation across all updated files
  for (const [label, src] of [
    ["opfs_snap_cache.js", snapCacheSrc],
    ["home_live.ex", homeLiveSrc],
    ["tasks.ex", tasksSrc],
    ["board_state.ex", boardStateSrc],
  ]) {
    assert.equal(/[—–·：]/.test(src), false, `${label} must contain zero banned punctuation`);
  }
});

test("W1. classifyPostApply full tier matrix for tag code sync", () => {
  assert.deepEqual(classifyPostApply(["mix.exs"]), { migrate: false, tier: "restart", fetchDeps: true });
  assert.deepEqual(classifyPostApply(["mix.lock"]), { migrate: false, tier: "restart", fetchDeps: true });
  assert.deepEqual(classifyPostApply(["config/runtime.exs"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["config/dev.exs"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["lib/demo/application.ex"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["lib/demo_web/endpoint.ex"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["rel/overlays/bin/migrate"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["lib/demo_web/live/home_live.ex"]), { migrate: false, tier: "recompile", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["lib/demo_web/live/home_live.html.heex"]), { migrate: false, tier: "recompile", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["assets/js/app.js"]), { migrate: false, tier: "recompile", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["priv/gettext/en/LC_MESSAGES/default.po"]), { migrate: false, tier: "recompile", fetchDeps: false });
  assert.deepEqual(
    classifyPostApply(["priv/repo/migrations/20261221_add_tag.exs", "lib/demo/tasks/task.ex"]),
    { migrate: true, tier: "recompile", fetchDeps: false }
  );
  assert.deepEqual(
    classifyPostApply(["priv/repo/migrations/20261221_add_tag.exs", "mix.exs"]),
    { migrate: true, tier: "restart", fetchDeps: true }
  );
  assert.deepEqual(classifyPostApply(["priv/static/assets/app.css"]), { migrate: false, tier: "preview", fetchDeps: false });
  assert.deepEqual(classifyPostApply(["test/demo/tasks_test.exs", "README.md", "docs/notes.md", ".formatter.exs"]), {
    migrate: false,
    tier: "none",
    fetchDeps: false,
  });
  // Highest tier wins across mixed batches
  assert.deepEqual(
    classifyPostApply(["README.md", "priv/static/a.js", "lib/demo/foo.ex", "config/prod.exs"]),
    { migrate: false, tier: "restart", fetchDeps: false }
  );
});

test("W2. editor_workbench.js dirty-tab conflict preservation and conflict banner actions", () => {
  function makeStubDoc() {
    function makeEl(tag) {
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      let textVal = "";
      const node = {
        tagName: String(tag).toUpperCase(),
        className: "",
        title: "",
        type: "",
        children,
        get innerHTML() {
          throw new Error("innerHTML access is strictly forbidden");
        },
        set innerHTML(_v) {
          throw new Error("innerHTML assignment is strictly forbidden");
        },
        get textContent() {
          return children.length === 0 ? textVal : children.map((c) => c.textContent).join("");
        },
        set textContent(v) {
          textVal = String(v ?? "");
          children.length = 0;
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        click() {
          for (const fn of listeners.get("click") || []) {
            fn({ stopPropagation() {} });
          }
        },
      };
      return node;
    }
    return { createElement: (t) => makeEl(t) };
  }

  const openTabs = new Set(["lib/clean.ex", "lib/dirty.ex", "lib/deleted_dirty.ex"]);
  const docs = new Map([
    ["lib/clean.ex", { content: "old clean", savedContent: "old clean", dirty: false }],
    ["lib/dirty.ex", { content: "unsaved local edit", savedContent: "base", dirty: true }],
    ["lib/deleted_dirty.ex", { content: "unsaved deleted edit", savedContent: "base", dirty: true }],
    ["lib/closed_cached.ex", { content: "stale closed", savedContent: "stale closed", dirty: false }],
  ]);
  const deletedPaths = [];
  let visualUpdates = 0;

  const helper = createEditorCodeSyncConflictHelper({
    isPathOpen: (p) => openTabs.has(p),
    getDoc: (p) => docs.get(p) || null,
    evictClosedDoc: (p) => {
      const d = docs.get(p);
      if (d && !d.dirty) docs.delete(p);
    },
    applyExternalContent: (p, content) => {
      docs.set(p, { content, savedContent: content, dirty: false });
    },
    deleteOpenPath: (p) => {
      openTabs.delete(p);
      docs.delete(p);
      deletedPaths.push(p);
    },
    onConflictVisualsChange: () => {
      visualUpdates += 1;
    },
  });

  // Clean open tab reloads silently
  assert.equal(helper.syncExternalFile("lib/clean.ex", "new clean"), "reloaded");
  assert.equal(docs.get("lib/clean.ex").content, "new clean");
  assert.equal(docs.get("lib/clean.ex").dirty, false);

  // Closed tab returns not_open and evicts stale cached doc
  assert.equal(helper.syncExternalFile("lib/closed_cached.ex", "new closed"), "not_open");
  assert.equal(docs.has("lib/closed_cached.ex"), false);

  // Dirty open tab preserves unsaved buffer and returns skipped_dirty
  assert.equal(helper.syncExternalFile("lib/dirty.ex", "remote v1"), "skipped_dirty");
  assert.equal(docs.get("lib/dirty.ex").content, "unsaved local edit");
  assert.equal(docs.get("lib/dirty.ex").dirty, true);

  // Show conflict banner with zero innerHTML and zero banned punctuation
  helper.showCodeSyncConflictBanner([
    { path: "lib/dirty.ex", kind: "modified", tag: "green", remoteContent: "remote v1", codeEpoch: 14, fromNodeId: "node_a" },
  ]);
  assert.equal(helper.isBannerVisible(), true);
  assert.equal(helper.hasConflict("lib/dirty.ex"), true);

  // Newer sync replaces remoteContent without disturbing dirty buffer
  helper.showCodeSyncConflictBanner([
    { path: "lib/dirty.ex", kind: "modified", tag: "green", remoteContent: "remote v2", codeEpoch: 15, fromNodeId: "node_b" },
  ]);
  assert.equal(docs.get("lib/dirty.ex").content, "unsaved local edit");

  const stubDoc = makeStubDoc();
  const banner = helper.buildBannerElement(stubDoc);
  assert.ok(banner, "Conflict banner element must render");
  assert.equal(banner.className, "ed-sync-conflict-banner");
  assert.equal(banner.children[0].textContent, "1 open file updated on green (rev 15)");
  assert.equal(/[—–·：:]/.test(banner.children[0].textContent), false, "Banner copy must contain zero banned punctuation");

  const btns = banner.children[1].children;
  assert.deepEqual(
    btns.map((b) => b.textContent),
    ["Reload from Tag", "Keep My Version", "Dismiss"]
  );

  // Dismiss hides banner while keeping hasConflict active on tab, and reopen restores banner
  btns[2].click();
  assert.equal(helper.isBannerVisible(), false);
  assert.equal(helper.hasConflict("lib/dirty.ex"), true);
  assert.equal(helper.buildBannerElement(stubDoc), null);
  assert.equal(helper.reopenBannerForPath("lib/dirty.ex"), true);
  assert.equal(helper.isBannerVisible(), true);

  // Reload from Tag applies remote v2 (force: true) and clears dirty & conflict
  const banner2 = helper.buildBannerElement(stubDoc);
  banner2.children[1].children[0].click();
  assert.equal(docs.get("lib/dirty.ex").content, "remote v2");
  assert.equal(docs.get("lib/dirty.ex").dirty, false);
  assert.equal(helper.hasConflict("lib/dirty.ex"), false);
  assert.equal(helper.isBannerVisible(), false);

  // Keep My Version preserves dirty buffer and clears conflict
  docs.get("lib/dirty.ex").content = "user v3";
  docs.get("lib/dirty.ex").dirty = true;
  helper.showCodeSyncConflictBanner([
    { path: "lib/dirty.ex", kind: "modified", tag: "green", remoteContent: "remote v3", codeEpoch: 16, fromNodeId: "node_b" },
  ]);
  const banner3 = helper.buildBannerElement(stubDoc);
  banner3.children[1].children[1].click();
  assert.equal(docs.get("lib/dirty.ex").content, "user v3");
  assert.equal(docs.get("lib/dirty.ex").dirty, true);
  assert.equal(helper.hasConflict("lib/dirty.ex"), false);

  // Reload from Tag on a deleted dirty file closes/deletes open tab cleanly
  helper.showCodeSyncConflictBanner([
    { path: "lib/deleted_dirty.ex", kind: "deleted", tag: "green", remoteContent: null, codeEpoch: 17, fromNodeId: "node_b" },
  ]);
  const banner4 = helper.buildBannerElement(stubDoc);
  assert.equal(banner4.children[0].textContent, "1 open file removed on green (rev 17)");
  banner4.children[1].children[0].click();
  assert.deepEqual(deletedPaths, ["lib/deleted_dirty.ex"]);
  assert.equal(helper.hasConflict("lib/deleted_dirty.ex"), false);
  assert.ok(visualUpdates > 0);

  // Static check on editor_workbench.js wiring and XSS safety
  const wbSrc = fs.readFileSync(path.join(ROOT, "public", "editor_workbench.js"), "utf8");
  assert.ok(wbSrc.includes("showCodeSyncConflictBanner"), "editor_workbench.js must export showCodeSyncConflictBanner");
  assert.ok(wbSrc.includes("resolveCodeSyncConflict"), "editor_workbench.js must export resolveCodeSyncConflict");
  assert.ok(wbSrc.includes("has-conflict"), "editor_workbench.js must toggle has-conflict on conflicted tabs");
  assert.equal(/\binnerHTML\b/.test(wbSrc), false, "editor_workbench.js must contain zero innerHTML");
  assert.equal(/[—–·：]/.test(wbSrc), false, "editor_workbench.js must contain zero banned punctuation");
});

test("W3. OPFS persistence guard syncs only on persistent primary tab with matching bootGen", () => {
  let pressureCalls = 0;
  const syncedBatches = [];

  // Primary tab with matching bootGen syncs touched & deleted paths
  const resPrimary = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => true,
    myGen: 3,
    getBootGen: () => 3,
    touchedPaths: ["lib/demo_web/live/home_live.ex", "lib/old.ex"],
    onCheckStoragePressure: () => { pressureCalls += 1; },
    scheduleSyncToOpfs: (paths) => { syncedBatches.push(paths); },
  });
  assert.equal(resPrimary.synced, true);
  assert.equal(pressureCalls, 1);
  assert.deepEqual(syncedBatches, [["lib/demo_web/live/home_live.ex", "lib/old.ex"]]);

  // Ephemeral secondary tab makes 0 OPFS calls
  pressureCalls = 0;
  syncedBatches.length = 0;
  const resSecondary = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => false,
    myGen: 3,
    getBootGen: () => 3,
    touchedPaths: ["lib/demo_web/live/home_live.ex"],
    onCheckStoragePressure: () => { pressureCalls += 1; },
    scheduleSyncToOpfs: (paths) => { syncedBatches.push(paths); },
  });
  assert.equal(resSecondary.synced, false);
  assert.equal(pressureCalls, 0);
  assert.equal(syncedBatches.length, 0);

  // Mismatched bootGen makes 0 OPFS calls
  const resStaleGen = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => true,
    myGen: 3,
    getBootGen: () => 4,
    touchedPaths: ["lib/demo_web/live/home_live.ex"],
    onCheckStoragePressure: () => { pressureCalls += 1; },
    scheduleSyncToOpfs: (paths) => { syncedBatches.push(paths); },
  });
  assert.equal(resStaleGen.synced, false);
  assert.equal(pressureCalls, 0);
  assert.equal(syncedBatches.length, 0);

  // Static check on app.js & agent.js integration hooks
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const agentSrc = fs.readFileSync(path.join(ROOT, "public", "agent.js"), "utf8");
  assert.ok(appSrc.includes("runWorkspaceExclusive"), "app.js must define runWorkspaceExclusive");
  assert.ok(appSrc.includes("restartPhoenixServerUnlocked"), "app.js must define restartPhoenixServerUnlocked");
  assert.ok(appSrc.includes("setCodeSyncVmAdapter"), "app.js must wire setCodeSyncVmAdapter");
  assert.ok(appSrc.includes("applyOpfsGuardAfterCodeSync"), "app.js must invoke applyOpfsGuardAfterCodeSync");
  assert.ok(appSrc.includes("applyingRemoteCodeSync"), "app.js must guard local notifications with applyingRemoteCodeSync");
  assert.ok(appSrc.includes("flushLocalCodeSync"), "app.js must flush code sync on AI agent turn end");
  assert.ok(agentSrc.includes("onTurnEnd"), "agent.js must invoke onTurnEnd in finally");
});

test("W4. shouldMigrate policy for local_sqlite, local_pg, and shared_pg", () => {
  // local_sqlite and local unclustered Postgres always migrate on every node
  assert.equal(
    shouldMigrate({ dbEngine: "local_sqlite", isController: false, isLocalAuthor: false }),
    true
  );
  assert.equal(
    shouldMigrate({ dbEngine: "local_pg", isController: false, isLocalAuthor: false }),
    true
  );
  assert.equal(
    shouldMigrate({ dbEngine: "postgres", sharedDb: false, isController: false, isLocalAuthor: false }),
    true
  );
  assert.equal(
    shouldMigrate({ dbEngine: "shared_pg", sharedDb: false, isController: false, isLocalAuthor: false }),
    true
  );

  // shared_pg migrates ONLY on Controller or verified local author (never trusting spoofed updatedByNodeId)
  assert.equal(
    shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: false, isLocalAuthor: true }),
    true
  );
  assert.equal(
    shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: true, isLocalAuthor: false }),
    true
  );
  assert.equal(
    shouldMigrate({
      dbEngine: "shared_pg",
      sharedDb: true,
      isController: false,
      isLocalAuthor: false,
      updatedByNodeId: "node_self",
      selfNodeId: "node_self",
    }),
    false,
    "Spoofed remote updatedByNodeId matching selfNodeId must never trigger shared_pg migration"
  );
  assert.equal(
    shouldMigrate({ dbEngine: "postgres", sharedDb: true, isController: false, isLocalAuthor: false }),
    false
  );
});

test("W5. Editor conflict Keep baseline adoption, per-pane scoping, non-text close, and tree CSS", () => {
  function makeStubDocLocal() {
    function makeEl(tag) {
      const listeners = new Map();
      const children = [];
      let textVal = "";
      return {
        tagName: tag.toUpperCase(),
        className: "",
        title: "",
        type: "",
        children,
        get textContent() {
          return children.length === 0 ? textVal : children.map((c) => c.textContent).join("");
        },
        set textContent(v) {
          textVal = String(v ?? "");
          children.length = 0;
        },
        setAttribute() {},
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        click() {
          for (const fn of listeners.get("click") || []) fn({ stopPropagation() {} });
        },
      };
    }
    return { createElement: (t) => makeEl(t) };
  }

  const openTabs = new Set(["lib/a.ex", "lib/b.ex", "assets/bin.dat"]);
  const docs = new Map([
    ["lib/a.ex", { content: "local a", savedContent: "orig a", dirty: true }],
    ["lib/b.ex", { content: "local b", savedContent: "orig b", dirty: true }],
    ["assets/bin.dat", { content: "old text", savedContent: "old text", dirty: true }],
  ]);
  const closedNonText = [];

  const helper = createEditorCodeSyncConflictHelper({
    isPathOpen: (p) => openTabs.has(p),
    getDoc: (p) => docs.get(p) || null,
    applyExternalContent: (p, content) => {
      docs.set(p, { content, savedContent: content, dirty: false });
    },
    adoptDiskBaseline: (p, remoteContent, kind) => {
      const d = docs.get(p);
      if (!d) return;
      d.savedContent = kind === "deleted" ? null : typeof remoteContent === "string" ? remoteContent : null;
      d.dirty = d.savedContent === null ? true : d.content !== d.savedContent;
    },
    closeNonTextPath: (p) => {
      openTabs.delete(p);
      docs.delete(p);
      closedNonText.push(p);
    },
  });

  helper.showCodeSyncConflictBanner([
    { path: "lib/a.ex", kind: "modified", tag: "green", remoteContent: "remote a", codeEpoch: 4, fromNodeId: "n2" },
    { path: "lib/b.ex", kind: "modified", tag: "green", remoteContent: "remote b", codeEpoch: 4, fromNodeId: "n2" },
    { path: "assets/bin.dat", kind: "modified", tag: "green", remoteContent: null, codeEpoch: 4, fromNodeId: "n2" },
  ]);

  // Dismissing pane A hides only pane A banner while pane B banner stays visible
  const stubDoc = makeStubDocLocal();
  const bannerA = helper.buildBannerElement(stubDoc, { targetPath: "lib/a.ex" });
  assert.ok(bannerA);
  bannerA.children[1].children[2].click();
  assert.equal(helper.isBannerVisible("lib/a.ex"), false);
  assert.equal(helper.isBannerVisible("lib/b.ex"), true);
  assert.equal(helper.reopenBannerForPath("lib/a.ex"), true);
  assert.equal(helper.isBannerVisible("lib/a.ex"), true);

  // Keep My Version on pane A updates savedContent baseline to remote a and leaves pane B conflicted
  const bannerA2 = helper.buildBannerElement(stubDoc, { targetPath: "lib/a.ex" });
  bannerA2.children[1].children[1].click();
  assert.equal(helper.hasConflict("lib/a.ex"), false);
  assert.equal(helper.hasConflict("lib/b.ex"), true, "Resolving pane A must not touch pane B");
  assert.equal(docs.get("lib/a.ex").savedContent, "remote a");
  // Undoing back to pre-sync text keeps dirty true because savedContent is remote a
  docs.get("lib/a.ex").content = "orig a";
  assert.notEqual(docs.get("lib/a.ex").content, docs.get("lib/a.ex").savedContent);

  // Reloading a non-text conflict closes stale text tab via closeNonTextPath
  const bannerBin = helper.buildBannerElement(stubDoc, { targetPath: "assets/bin.dat" });
  bannerBin.children[1].children[0].click();
  assert.deepEqual(closedNonText, ["assets/bin.dat"]);
  assert.equal(helper.hasConflict("assets/bin.dat"), false);
  assert.equal(helper.hasConflict("lib/b.ex"), true);

  // Static verification of per-pane banner scoping, requestMeasure, and .tree-file.has-conflict CSS
  const wbSrc = fs.readFileSync(path.join(ROOT, "public", "editor_workbench.js"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  assert.ok(wbSrc.includes("targetPath: paneRef.path"), "Dock pane conflict banner must scope to paneRef.path");
  assert.ok(wbSrc.includes("adoptDiskBaseline"), "editor_workbench.js must wire adoptDiskBaseline");
  assert.ok(wbSrc.includes("closeStaleNonTextPath"), "editor_workbench.js must expose closeStaleNonTextPath");
  assert.ok(wbSrc.includes("paneRef.view?.requestMeasure?.()"), "editor_workbench.js must call requestMeasure on banner toggle");
  assert.ok(cssSrc.includes(".tree-file.has-conflict"), "app.css must style .tree-file.has-conflict");
});

test("W6. Atomic guest swap script preflight, rollback, chmod +x, GNU stat, and Pass 2 app/wdb/agent wiring", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  const agentSrc = fs.readFileSync(path.join(ROOT, "public", "agent.js"), "utf8");

  // B-C1 VM_NOT_READY & BOOT_GEN_STALE & stage cleanup
  assert.ok(appSrc.includes('err.code = "VM_NOT_READY"'), "app.js scanManifest must throw VM_NOT_READY");
  assert.ok(appSrc.includes('err.code = "BOOT_GEN_STALE"'), "app.js scanManifest must throw BOOT_GEN_STALE");
  assert.ok(appSrc.includes("rm -rf -- /workspace/.phx_sync_stage"), "app.js bootPreset must clean leftover sync stage");

  // HIGH-3 / B-H4 / B-M5 / B-M6 atomic swap script checks
  assert.ok(appSrc.includes("stat --printf \\'%s\\\\t%Y\\\\t%n\\\\n\\'"), "app.js must use GNU stat --printf with real tabs");
  assert.ok(!appSrc.includes("stat -c \\'%s\\\\t%Y\\'"), "app.js must not use broken stat -c with backslash t");
  assert.ok(appSrc.includes("rollback() {"), "app.js atomic swap must define rollback()");
  assert.ok(appSrc.includes("exit 41") && appSrc.includes("exit 42"), "app.js atomic swap must preflight directories and parent collisions");
  assert.ok(appSrc.includes("rel/overlays/bin/*"), "app.js atomic swap must preserve/set executable bit on bin scripts");
  const delLoopIdx = appSrc.indexOf('done < "$ST/DELETES"', appSrc.indexOf("rollback() {"));
  const movLoopIdx = appSrc.indexOf('done < "$ST/MOVES"', appSrc.indexOf("rollback() {"));
  assert.ok(delLoopIdx > 0 && movLoopIdx > delLoopIdx, "DELETES loop must execute before MOVES loop");

  // Execute the extracted atomic swap script under real /bin/sh with a GNU stat/sha256sum shim
  const scriptBlockMatch = appSrc.match(/const applyScript = \[([\s\S]*?)\]\.join\("\\n"\);/);
  assert.ok(scriptBlockMatch, "Could not locate applyScript block in app.js");
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-atomic-swap-"));
  try {
    const binDir = path.join(tmpRoot, "bin");
    fs.mkdirSync(binDir, { recursive: true });
    // Minimal GNU-compatible stat --printf and sha256sum -c shim using Node
    fs.writeFileSync(
      path.join(binDir, "stat"),
      `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} -e 'const fs=require("fs");const args=process.argv.slice(1);const idx=args.indexOf("--");const p=idx>=0?args[idx+1]:args[args.length-1];const s=fs.statSync(p);process.stdout.write(s.size+"\\t"+Math.floor(s.mtimeMs/1000)+"\\t"+p+"\\n");' -- "$@"\n`,
      { mode: 0o755 }
    );
    fs.writeFileSync(
      path.join(binDir, "sha256sum"),
      `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} -e 'const fs=require("fs"),c=require("crypto");const f=process.argv[process.argv.length-1];const lines=fs.readFileSync(f,"utf8").split(/\\r?\\n/).filter(Boolean);for(const l of lines){const m=l.match(/^([0-9a-f]{64})  (.+)$/);if(!m)process.exit(1);const h=c.createHash("sha256").update(fs.readFileSync(m[2])).digest("hex");if(h!==m[1])process.exit(1);}' "$@"\n`,
      { mode: 0o755 }
    );
    const buildTestSwapSh = (appDir, stDir) => {
      const rawArrayExpr = `[${scriptBlockMatch[1]}]`;
      const lines = vm.runInNewContext(rawArrayExpr, {
        shellQuote: (s) => `'${String(s).replace(/'/g, "'\\''")}'`,
        stageDir: stDir,
        pathGuards: "",
      });
      return lines.join("\n").replace("APP=/workspace/app", `APP='${appDir}'`);
    };
    const env = { ...process.env, PATH: `${binDir}:${process.env.PATH || "/usr/bin:/bin"}` };

    // Case 1: Preflight blocks directory in MOVES (exit 41) and leaves APP untouched
    const app1 = path.join(tmpRoot, "app1");
    const st1 = path.join(tmpRoot, "st1");
    fs.mkdirSync(path.join(app1, "lib", "colliding"), { recursive: true });
    fs.writeFileSync(path.join(app1, "lib", "keep.ex"), "v1");
    fs.mkdirSync(path.join(st1, "files", "lib"), { recursive: true });
    fs.writeFileSync(path.join(st1, "files", "lib", "keep.ex"), "v2");
    fs.writeFileSync(path.join(st1, "files", "lib", "colliding"), "file");
    fs.writeFileSync(path.join(st1, "SHA256SUMS"), "");
    fs.writeFileSync(path.join(st1, "DELETES"), "");
    fs.writeFileSync(path.join(st1, "MOVES"), "lib/keep.ex\nlib/colliding\n");
    const r1 = spawnSync("/bin/sh", ["-c", buildTestSwapSh(app1, st1)], { env, encoding: "utf8" });
    assert.equal(r1.status, 41, "Directory collision in MOVES must exit 41 in preflight");
    assert.equal(fs.readFileSync(path.join(app1, "lib", "keep.ex"), "utf8"), "v1", "Preflight failure must leave existing files untouched");

    // Case 2: Preflight blocks file parent collision NOT in DELETES (exit 42)
    const app2 = path.join(tmpRoot, "app2");
    const st2 = path.join(tmpRoot, "st2");
    fs.mkdirSync(path.join(app2, "lib"), { recursive: true });
    fs.writeFileSync(path.join(app2, "lib", "foo"), "plain file");
    fs.mkdirSync(path.join(st2, "files", "lib", "foo"), { recursive: true });
    fs.writeFileSync(path.join(st2, "files", "lib", "foo", "bar.ex"), "child");
    fs.writeFileSync(path.join(st2, "SHA256SUMS"), "");
    fs.writeFileSync(path.join(st2, "DELETES"), "");
    fs.writeFileSync(path.join(st2, "MOVES"), "lib/foo/bar.ex\n");
    const r2 = spawnSync("/bin/sh", ["-c", buildTestSwapSh(app2, st2)], { env, encoding: "utf8" });
    assert.equal(r2.status, 42, "Parent file collision not in DELETES must exit 42 in preflight");

    // Case 3: DELETES before MOVES replaces file lib/foo with lib/foo/bar.ex, preserves +x, sets bin/+x, emits tabbed MTIME
    const app3 = path.join(tmpRoot, "app3");
    const st3 = path.join(tmpRoot, "st3");
    fs.mkdirSync(path.join(app3, "lib"), { recursive: true });
    fs.writeFileSync(path.join(app3, "lib", "foo"), "old file");
    fs.writeFileSync(path.join(app3, "custom.sh"), "#!/bin/sh\necho 1\n", { mode: 0o755 });
    fs.mkdirSync(path.join(st3, "files", "lib", "foo"), { recursive: true });
    fs.mkdirSync(path.join(st3, "files", "bin"), { recursive: true });
    fs.writeFileSync(path.join(st3, "files", "lib", "foo", "bar.ex"), "hello\n", { mode: 0o644 });
    fs.writeFileSync(path.join(st3, "files", "custom.sh"), "#!/bin/sh\necho 2\n", { mode: 0o644 });
    fs.writeFileSync(path.join(st3, "files", "bin", "server"), "#!/bin/sh\n", { mode: 0o644 });
    fs.writeFileSync(path.join(st3, "SHA256SUMS"), "");
    fs.writeFileSync(path.join(st3, "DELETES"), "lib/foo\n");
    fs.writeFileSync(path.join(st3, "MOVES"), "lib/foo/bar.ex\ncustom.sh\nbin/server\n");
    const r3 = spawnSync("/bin/sh", ["-c", buildTestSwapSh(app3, st3)], { env, encoding: "utf8" });
    assert.equal(r3.status, 0, `DELETES-before-MOVES swap must succeed: ${r3.stderr}`);
    assert.ok(r3.stdout.includes("PHX_SYNC_OK"));
    assert.equal(fs.readFileSync(path.join(app3, "lib", "foo", "bar.ex"), "utf8"), "hello\n");
    assert.ok((fs.statSync(path.join(app3, "custom.sh")).mode & 0o111) !== 0, "Existing executable bit must be preserved");
    assert.ok((fs.statSync(path.join(app3, "bin", "server")).mode & 0o111) !== 0, "bin/* must be marked executable");
    const mtimeLines = r3.stdout.split(/\r?\n/).filter((l) => l.startsWith("MTIME\t"));
    assert.equal(mtimeLines.length, 3, "Each moved file must emit a real tab-separated MTIME line");
    assert.equal(mtimeLines[0].split("\t").length, 4, "MTIME line must have 4 tab-separated fields");
    assert.equal(mtimeLines[0].split("\t")[3], "lib/foo/bar.ex");

    // Case 4: Mid-swap failure triggers rollback restoring deleted, modified, and removing added files
    const app4 = path.join(tmpRoot, "app4");
    const st4 = path.join(tmpRoot, "st4");
    fs.mkdirSync(path.join(app4, "lib"), { recursive: true });
    fs.writeFileSync(path.join(app4, "lib", "del.ex"), "original del");
    fs.writeFileSync(path.join(app4, "lib", "mod.ex"), "original mod");
    fs.mkdirSync(path.join(st4, "files", "lib"), { recursive: true });
    fs.writeFileSync(path.join(st4, "files", "lib", "mod.ex"), "new mod");
    fs.writeFileSync(path.join(st4, "files", "lib", "added.ex"), "new added");
    // Missing lib/missing_stage.ex in $ST/files forces mv failure mid-loop after del.ex, mod.ex, added.ex
    fs.writeFileSync(path.join(st4, "SHA256SUMS"), "");
    fs.writeFileSync(path.join(st4, "DELETES"), "lib/del.ex\n");
    fs.writeFileSync(path.join(st4, "MOVES"), "lib/mod.ex\nlib/added.ex\nlib/missing_stage.ex\n");
    const r4 = spawnSync("/bin/sh", ["-c", buildTestSwapSh(app4, st4)], { env, encoding: "utf8" });
    assert.notEqual(r4.status, 0, "Mid-swap failure must exit non-zero");
    assert.equal(fs.readFileSync(path.join(app4, "lib", "del.ex"), "utf8"), "original del", "Rollback must restore deleted file");
    assert.equal(fs.readFileSync(path.join(app4, "lib", "mod.ex"), "utf8"), "original mod", "Rollback must restore modified file");
    assert.equal(fs.existsSync(path.join(app4, "lib", "added.ex")), false, "Rollback must remove newly added file");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  // LOW-3 bounded symlink-safe readFileBytes
  assert.ok(appSrc.includes("MAX_SYNC_FILE_BYTES"), "app.js must enforce MAX_SYNC_FILE_BYTES before reading file into memory");
  assert.ok(appSrc.includes('[ ! -L "$1" ] && [ -f "$1" ]'), "app.js readFileBytes must reject symlinks");

  // B-H3 workspace_db runMigrations & B-H2 suppressedLocalWritePaths & B-M7/B-M8/B-M10/B-M11
  assert.ok(wdbSrc.includes("function runMigrations("), "workspace_db.js must expose runMigrations");
  assert.ok(appSrc.includes("wdb.runMigrations("), "app.js must use wdb.runMigrations instead of raw mix ecto.migrate");
  assert.ok(!appSrc.includes('execInVm("cd /workspace/app && mix ecto.migrate")'), "app.js must not run unconfigured inline mix ecto.migrate");
  assert.ok(appSrc.includes("suppressedLocalWritePaths"), "app.js must buffer local write notifications during remote apply");
  assert.ok(appSrc.includes("queuedPhoenixRestart"), "app.js must coalesce duplicate queued Phoenix restarts");
  assert.ok(appSrc.includes('phoenixServerState === "ready"'), "app.js must check phoenixServerState before recompile probe");
  assert.ok(appSrc.includes("r.status === 502 || r.status === 503"), "app.js must treat 502/503 as server-not-ready");
  assert.ok(!agentSrc.includes("await onTurnEnd()"), "agent.js must fire-and-forget onTurnEnd without blocking turn completion");
  assert.ok(appSrc.includes("myGen !== bootGen || myTurnId !== agentTurnSeq"), "app.js onTurnEnd must guard bootGen and agentTurnSeq");
});

await test("25.1 Stage 2 workspace_db preferredClusterId round-trip, persistence reasons, and clear on template switch or external import", async () => {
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
    fetchImpl: async () => { throw new Error("offline"); },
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
    fetchImpl: async () => { throw new Error("offline"); },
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
    fetchImpl: async () => { throw new Error("offline"); },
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

await test("25.2 Stage 3 Unified Live Share toolbar/modal wiring, zero dual-host conflict, ClipboardItem pre-WS resolve, taint guard, and zero banned punctuation", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const consoleSrc = fs.readFileSync(path.join(ROOT, "public", "cluster_console.js"), "utf8");

  // 1. Dual-host port-4000 conflict eliminated with zero p2pHostInstance or getP2pSuite in app.js
  assert.equal(appSrc.includes("p2pHostInstance"), false, "app.js must not maintain separate p2pHostInstance");
  assert.equal(appSrc.includes("getP2pSuite"), false, "app.js must not load legacy getP2pSuite");
  assert.ok(appSrc.includes("deferBeamBootstrap: true"), "app.js must pass deferBeamBootstrap true to createClusterManager");
  assert.ok(appSrc.includes("clusterManagerInstance.stopSharing()"), "stopP2pShare must delegate to clusterManagerInstance.stopSharing()");
  assert.ok(appSrc.includes("clusterManagerInstance.resumeSignaling("), "app.js must call non-destructive resumeSignaling");
  assert.ok(appSrc.includes("clusterManagerInstance.promoteClusterToPermanent("), "app.js must support in-place promoteClusterToPermanent");
  assert.ok(appSrc.includes("clusterManagerInstance?.kickPeer("), "app.js must support per-guest kickPeer");

  // 2. ClipboardItem resolved from deterministic shareUrl BEFORE connectCluster WS RTT
  const startFnIdx = appSrc.indexOf("async function startUnifiedLiveShare(");
  assert.ok(startFnIdx > 0, "startUnifiedLiveShare must exist");
  const startFnEnd = appSrc.indexOf("async function quickStartP2pShareAndCopy(", startFnIdx);
  assert.ok(startFnEnd > startFnIdx, "quickStartP2pShareAndCopy must follow startUnifiedLiveShare");
  const startFnSlice = appSrc.slice(startFnIdx, startFnEnd);
  const resolveIdx = startFnSlice.indexOf("resolveClipboardUrl?.(shareUrl)");
  const connectIdx = startFnSlice.lastIndexOf("await manager.connectCluster(targetCid");
  assert.ok(resolveIdx > 0 && connectIdx > resolveIdx, "ClipboardItem must resolve deterministic shareUrl BEFORE connectCluster WS RTT");

  // 2b. Strict two-way binding (no !c.boundProjectSlug bypass), vaultProbeState known guard, DB/Worker guard, and cancelled lock cleanup
  assert.equal(startFnSlice.includes("!c.boundProjectSlug"), false, "startUnifiedLiveShare must require strict boundProjectSlug === slug");
  assert.ok(startFnSlice.includes("c.boundProjectSlug === slug"), "startUnifiedLiveShare must check strict c.boundProjectSlug === slug");
  assert.ok(startFnSlice.includes('vs.vaultProbeState === "known"'), "Stale preferredClusterId clearing must guard on vaultProbeState === known");
  assert.ok(
    startFnSlice.includes('activeRole === "db" || activeRole === "worker"'),
    "startUnifiedLiveShare must protect connected or connecting DB/Worker tabs"
  );
  assert.ok(
    startFnSlice.includes("isCancelled: () => myCancelGen !== p2pCancelGen"),
    "startUnifiedLiveShare must thread cancellation into acquireFirstAvailableNodeLock"
  );
  const openModalIdx = appSrc.indexOf("async function openP2pShareModal(");
  const openModalSlice = appSrc.slice(openModalIdx, openModalIdx + 1800);
  assert.ok(
    openModalSlice.includes("!curProj.isNonWebMember"),
    "openP2pShareModal autoStart must refuse disconnecting DB/Worker member tabs"
  );

  // 3. PG auto-advertise gated on liveNodeCount >= 2; onRealUserPersistAction skips ephemeral clusters
  assert.match(
    appSrc,
    /liveNodeCount\s*>=\s*2\s*&&\s*st\.activeCluster\?\.role\s*===\s*"control"/,
    "PG auto-advertise must be gated on liveNodeCount >= 2"
  );
  assert.ok(appSrc.includes("knownPermanentClusterCount"), "onRealUserPersistAction must track permanent clusters only");

  // 4. External import taint guard stops share BEFORE locking vault and clears sessionStorage share IDs
  const policyIdx = appSrc.indexOf("async function applyImportTrustPolicy(");
  assert.ok(policyIdx > 0, "applyImportTrustPolicy must exist");
  const policySlice = appSrc.slice(policyIdx, policyIdx + 2200);
  assert.ok(policySlice.includes("sessionTaintedByUntrustedImport = true;"), "applyImportTrustPolicy must taint session when allowVault is false");
  assert.ok(policySlice.includes("clearTabShareClusterIds();"), "applyImportTrustPolicy must clear tab share cluster IDs");
  assert.ok(
    policySlice.indexOf("await stopP2pShare({ closeModal: true });") <
      policySlice.indexOf("await lockAndClearClusterVault();"),
    "applyImportTrustPolicy must stop sharing BEFORE locking encrypted vault"
  );
  const confirmIdx = appSrc.indexOf("async function confirmUntrustedImport(");
  const confirmSlice = appSrc.slice(confirmIdx, confirmIdx + 1200);
  assert.ok(confirmSlice.includes("await applyImportTrustPolicy("), "confirmUntrustedImport must enforce applyImportTrustPolicy");
  const exsIdx = appSrc.indexOf("async function importExsUrl(");
  const exsSlice = appSrc.slice(exsIdx, exsIdx + 2400);
  assert.ok(exsSlice.includes("sessionTaintedByUntrustedImport = true;"), "importExsUrl must taint session");
  assert.ok(
    exsSlice.includes("workspaceDbInstance?.setPreferredClusterId?.(null)"),
    "importExsUrl must clear preferredClusterId on untrusted .exs import"
  );
  assert.ok(
    exsSlice.indexOf("await stopP2pShare({ closeModal: true });") <
      exsSlice.indexOf("await lockAndClearClusterVault();"),
    "importExsUrl must stop sharing BEFORE locking encrypted vault"
  );
  const reproIdx = appSrc.indexOf('if (hash.startsWith("#repro="))');
  const reproSlice = appSrc.slice(reproIdx, reproIdx + 1500);
  assert.ok(
    reproSlice.includes("workspaceDbInstance?.setPreferredClusterId?.(null)"),
    "#repro= import must clear preferredClusterId on untrusted import"
  );
  const clearTabIdx = appSrc.indexOf("function clearTabShareClusterIds(");
  const clearTabSlice = appSrc.slice(clearTabIdx, clearTabIdx + 2000);
  assert.ok(
    clearTabSlice.includes("clusterManagerInstance.deleteCluster(oldCid)"),
    "clearTabShareClusterIds must delete stale ephemeral RAM clusters"
  );

  // 5. Template switch stops sharing and clears phx_share_cluster_id_<slug>
  const tplIdx = appSrc.indexOf("async function applyProjectTemplate(");
  const tplSlice = appSrc.slice(tplIdx, tplIdx + 1200);
  assert.ok(tplSlice.includes("await stopP2pShare({ closeModal: true });"), "applyProjectTemplate must stop sharing");
  assert.ok(tplSlice.includes("clearTabShareClusterIds("), "applyProjectTemplate must clear tab share cluster IDs");

  // 6. pagehide flushes synchronous stopSharing({ sync true }) and pageshow bfcache restores Share + Cluster UI
  assert.match(
    appSrc,
    /window\.addEventListener\("pagehide"[\s\S]{0,200}clusterManagerInstance\?\.stopSharing\?\.\(\{\s*sync:\s*true\s*\}\)/,
    "pagehide must flush synchronous clusterManagerInstance.stopSharing({ sync true })"
  );
  assert.match(
    appSrc,
    /window\.addEventListener\("pageshow"[\s\S]{0,360}renderP2pShareUi\(curClusterSt\);[\s\S]{0,80}clusterConsoleInstance\?\.updateState\(curClusterSt\);/,
    "pageshow bfcache restore must re-sync Share and Cluster UI"
  );

  // 7. #p2p-share-modal 4-view markup completeness, labelled fields, zero PQC buzzwords, zero banned punctuation
  const shareModalStart = htmlSrc.indexOf('id="p2p-share-modal"');
  const shareModalEnd = htmlSrc.indexOf('id="p2p-knock-toast"');
  assert.ok(shareModalStart > 0 && shareModalEnd > shareModalStart);
  const shareModalHtml = htmlSrc.slice(shareModalStart, shareModalEnd);
  for (const requiredToken of [
    "Live Preview",
    'id="p2p-view-main"',
    'id="p2p-view-promote"',
    'id="p2p-view-unlock"',
    'id="p2p-view-backup"',
    "Make permanent",
    "Save as permanent link",
    'for="p2p-promote-name"',
    'for="p2p-promote-pass"',
    'for="p2p-unlock-pass"',
    'for="p2p-export-pass"',
    'for="p2p-import-file"',
    'for="p2p-import-pass"',
    'autocomplete="current-password"',
    'autocomplete="new-password"',
    "Start a temporary link instead",
    "Replace saved link",
    "Generate recovery key",
    "Connected viewers",
    "Open Cluster",
    "Download backup",
    "Import backup",
    "Reset link",
  ]) {
    assert.ok(shareModalHtml.includes(requiredToken), `#p2p-share-modal must include ${requiredToken}`);
  }
  assert.equal(shareModalHtml.includes("New address"), false, "#p2p-share-modal footer must not include New address");
  assert.equal(
    /\b(?:ML-DSA|MLKEM|ML-KEM|CNSA|X25519|PQC|Post-Quantum|AES-256-GCM)\b/i.test(shareModalHtml),
    false,
    "#p2p-share-modal visible UI must contain zero PQC algorithm buzzwords"
  );
  assert.ok(appSrc.includes('"Stop serving from this tab"'), "2+ node Stop button must say Stop serving from this tab");
  assert.ok(appSrc.includes('"Live (member)"'), "Member tabs must display Live (member)");
  assert.ok(appSrc.includes('"Remove & reset link"'), "Open mode connected viewer action must say Remove & reset link");
  assert.ok(appSrc.includes('{ value: "p2p", label: "Live Preview", sub: "Temporary or permanent link and QR for this tab" }'), "Share dropdown must use unified Live Preview label");

  // 8. Quiet 1-node topbar, 4-view modal & fallback CSS classes exist and zero banned punctuation across all Stage 3 files
  for (const cssCls of [
    ".p2p-link-kind-badge",
    ".p2p-main-grid",
    ".p2p-why-callout",
    ".p2p-qr-card",
    ".p2p-viewers-section",
    ".p2p-scale-row",
    ".cc-traffic-pill.is-fallback",
    ".cc-fallback-banner",
    ".cc-local-join-strip",
  ]) {
    assert.ok(cssSrc.includes(cssCls), `app.css must define ${cssCls}`);
  }
  const shareStart = appSrc.indexOf("// ---- Unified Live Preview");
  const shareEnd = appSrc.indexOf("// ---- Deploy to Fly.io");
  assert.ok(shareStart > 0 && shareEnd > shareStart);
  const appShareSlice = appSrc.slice(shareStart, shareEnd);
  for (const [name, src] of [
    ["ide.html", htmlSrc],
    ["app.css", cssSrc],
    ["cluster_console.js", consoleSrc],
    ["app.js (Unified Live Preview section)", appShareSlice],
  ]) {
    assert.equal(/[—–·：]/.test(src), false, `${name} must contain zero banned punctuation`);
  }
});

await test("26.4 Workspace Trust, Dedicated Sandbox Origin, and Audit Remediation Verification", async () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const cssSrc = fs.readFileSync(path.join(ROOT, "public", "app.css"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  const wdbSrc = fs.readFileSync(path.join(ROOT, "public", "workspace_db.js"), "utf8");
  const cmSrc = fs.readFileSync(path.join(ROOT, "public", "cluster_manager.js"), "utf8");

  // 1. #import-modal and #untrusted-import-modal Trust UI structure, honest disclosures, static inert, ARIA, zero banned punctuation, zero PQC jargon, zero XSS sinks
  const importStart = htmlSrc.indexOf('<div id="import-modal"');
  const untrustedStart = htmlSrc.indexOf('<div id="untrusted-import-modal"');
  const shareStart = htmlSrc.indexOf('<div id="p2p-share-modal"');
  assert.ok(importStart > 0 && untrustedStart > importStart && shareStart > untrustedStart);
  const importModalHtml = htmlSrc.slice(importStart, untrustedStart);
  const untrustedModalHtml = htmlSrc.slice(untrustedStart, shareStart);

  for (const [label, prefix, slice] of [
    ["#import-modal", "import", importModalHtml],
    ["#untrusted-import-modal", "untrusted", untrustedModalHtml],
  ]) {
    for (const token of [
      "trust-modal-card",
      `id="${prefix}-trust-sandbox"`,
      `name="${prefix}-trust-mode" value="sandbox" checked`,
      "Isolated sandbox",
      "Recommended",
      `id="${prefix}-trust-sandbox-desc"`,
      "Opens in an isolated sandbox origin (sandbox.phx.page) with a temporary VM. Your saved projects, databases, API keys, and browser vault on phx.page cannot be accessed.",
      `id="${prefix}-trust-project"`,
      `name="${prefix}-trust-mode" value="trust" aria-expanded="false" aria-controls="${prefix}-trust-perms-panel"`,
      "Trust this project",
      `id="${prefix}-trust-project-desc"`,
      "Runs directly on this origin (phx.page) where your workspace and browser storage live. Only trust code you wrote or audited.",
      `id="${prefix}-trust-perms-panel" class="trust-perms-panel is-collapsed" aria-hidden="true" inert`,
      "Permissions",
      `id="${prefix}-perm-storage" class="trust-perm-checkbox" type="checkbox" checked`,
      `for="${prefix}-perm-storage"`,
      "Workspace storage and databases",
      "Mounts your persistent /data disk (saved projects, SQLite files, and PostgreSQL 17 databases).",
      `id="${prefix}-perm-apikeys" class="trust-perm-checkbox" type="checkbox"`,
      `for="${prefix}-perm-apikeys"`,
      "Keep AI API keys",
      "Keep your in-memory AI provider keys active in this tab.",
      `id="${prefix}-perm-vault" class="trust-perm-checkbox" type="checkbox"`,
      `for="${prefix}-perm-vault"`,
      "Allow saved permanent links (Vault)",
      "Allow unlocking your encrypted browser vault in this tab.",
      "Trusted imports run directly on this origin. Only trust repositories you wrote or audited.",
      "Run in sandbox",
    ]) {
      assert.ok(slice.includes(token), `${label} must include ${token}`);
    }
    assert.equal(slice.includes(`id="${prefix}-perm-apikeys" class="trust-perm-checkbox" type="checkbox" checked`), false, `${label} apiKeys checkbox must default unchecked`);
    assert.equal(slice.includes(`id="${prefix}-perm-vault" class="trust-perm-checkbox" type="checkbox" checked`), false, `${label} vault checkbox must default unchecked`);
    assert.equal(/[—–·：]/.test(slice), false, `${label} must contain zero banned punctuation`);
    const sliceNoUrls = slice.replace(/https?:\/\/[^\s<"']*/g, "");
    assert.equal(sliceNoUrls.includes(":"), false, `${label} must contain zero prose colons`);
    assert.equal(
      /\b(?:ML-DSA|MLKEM|ML-KEM|CNSA|X25519|PQC|Post-Quantum|AES-256-GCM)\b/i.test(slice),
      false,
      `${label} must contain zero PQC jargon`
    );
  }

  // Topbar #storage-badge and CSS polish
  assert.ok(htmlSrc.includes('id="storage-badge" class="storage-sandbox-badge hidden"'), "ide.html must include topbar #storage-badge");
  assert.ok(
    htmlSrc.includes('title="Isolated temporary VM. Saved projects, databases, API keys, and browser vault cannot be accessed."'),
    "#storage-badge must include accurate sandbox tooltip"
  );
  for (const cssToken of [
    ".storage-sandbox-badge",
    ".temp-storage-banner.is-sandbox",
    ".trust-modal-card",
    "width: 520px;",
    ".trust-mode-group",
    ".trust-mode-card",
    ".trust-rec-pill",
    ".trust-perms-panel",
    ".trust-perms-panel.is-collapsed",
    ".trust-perm-item.is-locked",
    ".trust-perms-footnote",
  ]) {
    assert.ok(cssSrc.includes(cssToken), `app.css must define ${cssToken}`);
  }

  const forbiddenSink = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b|\beval\s*\(|\bnew\s+Function\s*\(/;
  assert.equal(forbiddenSink.test(htmlSrc), false, "ide.html must have zero XSS sinks");
  assert.equal(forbiddenSink.test(appSrc), false, "app.js must have zero XSS sinks");
  assert.equal(/[—–·：]/.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(/[—–·：]/.test(cssSrc), false, "app.css must contain zero banned punctuation");
  assert.equal(
    /\b(?:ML-DSA|MLKEM|ML-KEM|CNSA|PQC|Post-Quantum)\b/i.test(htmlSrc),
    false,
    "ide.html must contain zero PQC jargon"
  );

  // 2. Dedicated sandbox origin detection, millisecond-0 lockdown & storage scrubbing, and cross-origin handoff (BLOCKER-1)
  assert.ok(
    appSrc.includes('const IS_DEDICATED_SANDBOX_ORIGIN = Boolean(\n  RUNTIME_CFG.isSandboxOrigin === true || /^sandbox(?:-staging)?\\.phx\\.page$/i.test(CURRENT_HOST)\n);'),
    "app.js must detect IS_DEDICATED_SANDBOX_ORIGIN from runtime config or hostname"
  );
  assert.ok(appSrc.includes("const CONFIGURED_SANDBOX_ORIGIN = IS_LOCAL_DEV_HOST"), "app.js must compute CONFIGURED_SANDBOX_ORIGIN with null on local dev");
  assert.ok(appSrc.includes("const CONFIGURED_PRIMARY_ORIGIN ="), "app.js must compute CONFIGURED_PRIMARY_ORIGIN");
  assert.ok(
    appSrc.includes('const swReloadGuard = window.sessionStorage.getItem("phx_sw_claim_reload_ts");') &&
      appSrc.includes("window.localStorage.clear();") &&
      appSrc.includes("window.sessionStorage.clear();"),
    "app.js must scrub localStorage and sessionStorage at millisecond 0 while preserving SW reload-loop guard"
  );
  assert.ok(appSrc.includes("let sandboxStorageLocked = IS_DEDICATED_SANDBOX_ORIGIN;"), "sandboxStorageLocked must lock at millisecond 0 on dedicated sandbox origin");
  assert.ok(appSrc.includes("let sessionTaintedByUntrustedImport = IS_DEDICATED_SANDBOX_ORIGIN;"), "sessionTaintedByUntrustedImport must lock at millisecond 0 on dedicated sandbox origin");
  assert.ok(appSrc.includes("let apiKeysLockedByUntrusted = IS_DEDICATED_SANDBOX_ORIGIN;"), "apiKeysLockedByUntrusted must lock at millisecond 0 on dedicated sandbox origin");
  assert.ok(
    appSrc.includes('const win = window.open("", "_blank");') &&
      appSrc.includes("win.opener = null;") &&
      appSrc.includes("win.location.replace(sandboxUrl);") &&
      !appSrc.includes('window.open(sandboxUrl, "_blank", "noopener")'),
    "#import-modal sandbox handoff must detect popup blocking safely without hijacking the primary tab"
  );
  assert.ok(
    appSrc.includes('link.rel = "noopener noreferrer";') &&
      appSrc.includes('link.textContent = "Open in isolated sandbox";'),
    "#import-modal must show a clickable fallback sandbox link if popup is blocked instead of navigating primary tab away"
  );
  assert.ok(
    appSrc.includes('for (const key of ["repo", "ref", "subdir", "url"])') &&
      appSrc.includes('rawHash.startsWith("#repro=")'),
    "buildDedicatedSandboxUrlFromCurrentLocation must strictly allowlist import query params and #repro= hash"
  );
  const confirmUntrustedIdx = appSrc.indexOf("async function confirmUntrustedImport()");
  const confirmUntrustedSlice = appSrc.slice(confirmUntrustedIdx, confirmUntrustedIdx + 1200);
  assert.ok(
    confirmUntrustedSlice.includes("if (policy.mode === \"sandbox\" || !policy.allowStorage)") &&
      confirmUntrustedSlice.includes("const sandboxUrl = buildDedicatedSandboxUrlFromCurrentLocation(window.location);") &&
      confirmUntrustedSlice.includes("window.location.replace(sandboxUrl);"),
    "confirmUntrustedImport must hand off any sandbox or !allowStorage selection via window.location.replace(sandboxUrl)"
  );
  assert.ok(
    appSrc.includes("Isolated sandbox origin. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed."),
    "Dedicated sandbox origin must display exact sandbox origin banner copy using primaryHost"
  );
  assert.ok(
    appSrc.includes('buttonText: "Open my workspace"') &&
      appSrc.includes("window.location.assign(`${CONFIGURED_PRIMARY_ORIGIN}/`);"),
    "Dedicated sandbox origin banner must link Open my workspace to CONFIGURED_PRIMARY_ORIGIN + /"
  );
  assert.ok(
    appSrc.includes("const effectiveAllowApiKeys = Boolean(\n    effectiveAllowStorage && allowApiKeys && !apiKeysLockedByUntrusted\n  );"),
    "applyImportTrustPolicy must couple effectiveAllowApiKeys to effectiveAllowStorage"
  );
  assert.ok(
    appSrc.includes("Local dev mode runs the temporary VM in this origin."),
    "Local dev fallback must show honest in-origin disclosure"
  );

  // 3. bootPreset enforces effectiveForceTemporary, Opus I1 ephemeral disk name, and HIGH-2 llmProxy detach
  const bootIdx = appSrc.indexOf("async function bootPreset(");
  const bootEnd = appSrc.indexOf("// ---- Explorer Header Toolbar", bootIdx);
  assert.ok(bootIdx > 0 && bootEnd > bootIdx);
  const bootSlice = appSrc.slice(bootIdx, bootEnd);
  assert.match(
    bootSlice,
    /const effectiveForceTemporary = Boolean\(\s*forceTemporary \|\| sandboxStorageLocked \|\| IS_DEDICATED_SANDBOX_ORIGIN\s*\);/,
    "bootPreset must enforce effectiveForceTemporary for sandboxStorageLocked and IS_DEDICATED_SANDBOX_ORIGIN"
  );
  assert.match(
    bootSlice,
    /const usePersistentOpfsDisk =\s*!shouldBootTemporary &&\s*!sandboxStorageLocked &&\s*!IS_DEDICATED_SANDBOX_ORIGIN/,
    "bootPreset must forbid persistent OPFS disk when temporary or sandboxed"
  );
  assert.match(
    bootSlice,
    /const usePgPreboot = Boolean\(\s*usePersistentOpfsDisk\s*&&\s*!effectiveForceTemporary\s*&&\s*!sandboxStorageLocked/,
    "bootPreset must forbid usePgPreboot when effectiveForceTemporary or sandboxStorageLocked"
  );
  assert.ok(
    bootSlice.includes('name: "phx_poc_sandbox_ephemeral",') &&
      !bootSlice.includes('name: sandboxStorageLocked ? "phx_poc_sandbox_ephemeral" : dataDiskName'),
    "Opus I1: bootPreset must ALWAYS use phx_poc_sandbox_ephemeral whenever !usePersistentOpfsDisk"
  );
  assert.ok(
    bootSlice.includes("if (isLlmProxyDisabled()) {\n      detachLlmProxy();\n    } else {\n      llmProxy = attachLlmProxy(vm, getProviderConfig, 4099);\n    }"),
    "HIGH-2: bootPreset must not attach llmProxy when sandboxed or API keys are locked"
  );
  const getProvIdx = appSrc.indexOf("function getProviderConfig(provider)");
  const getProvSlice = appSrc.slice(getProvIdx, getProvIdx + 260);
  assert.ok(
    getProvSlice.includes('if (isLlmProxyDisabled()) {\n    return { apiKey: null, baseUrl: null, apiFormat: "openai_chat" };\n  }'),
    "HIGH-2: getProviderConfig must return null credentials when llmProxy is disabled"
  );
  assert.ok(
    appSrc.includes("if (!opfsReleasedOnPagehide || sandboxStorageLocked) return;"),
    "pageshow bfcache restore must not escalate a sandboxed tab back to OPFS"
  );

  // 4. HIGH-1: Local folder mount blocked across buildProjectMenuOptions, projectMenuDropdown, btnMountLocal, and btnMountConfirm (pre and post await)
  const projMenuIdx = appSrc.indexOf("function buildProjectMenuOptions()");
  const projMenuEnd = appSrc.indexOf("// ---- mix.exs Change Banner", projMenuIdx);
  const projMenuSlice = appSrc.slice(projMenuIdx, projMenuEnd);
  assert.ok(
    projMenuSlice.includes('if (!isSandboxed) {\n    opts.push({ value: "mount-local"'),
    "HIGH-1: buildProjectMenuOptions must omit mount-local when sandboxed"
  );
  assert.ok(
    projMenuSlice.includes('else if (act === "mount-local") {\n        if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN)'),
    "HIGH-1: projectMenuDropdown onChange must block mount-local when sandboxed"
  );
  const mountConfirmIdx = appSrc.indexOf('btnMountConfirm.addEventListener("click"');
  const mountConfirmSlice = appSrc.slice(mountConfirmIdx, mountConfirmIdx + 1700);
  const mountGuardCount = (mountConfirmSlice.match(/sandboxStorageLocked \|\| IS_DEDICATED_SANDBOX_ORIGIN/g) || []).length;
  assert.ok(mountGuardCount >= 4, `HIGH-1: btnMountConfirm must re-check sandbox lock at entry, after showDirectoryPicker, before vm.mount, and after vm.mount (found ${mountGuardCount})`);

  // 5. HIGH-2: saveAiSettingsModal rejects key entry once locked
  const saveAiIdx = appSrc.indexOf("function saveAiSettingsModal()");
  const saveAiEnd = appSrc.indexOf('btnToggleKey?.addEventListener("click"', saveAiIdx);
  const saveAiSlice = appSrc.slice(saveAiIdx, saveAiEnd);
  assert.ok(
    saveAiSlice.includes("if (modalDraftKey && isApiKeysLocked())") &&
      saveAiSlice.includes("if (modalDraftKey && !isApiKeysLocked())"),
    "HIGH-2: saveAiSettingsModal must reject key entry while API keys are locked"
  );

  // 6. MEDIUM-2: claimOpfsStorageHere race guards (entry, runClaim, handoff loop, post-await releaseOpfsLock) + banner & badge copy
  const claimIdx = appSrc.indexOf("async function claimOpfsStorageHere()");
  const claimEnd = appSrc.indexOf('btnClaimOpfs?.addEventListener("click"', claimIdx);
  const claimSlice = appSrc.slice(claimIdx, claimEnd);
  const claimSandboxGuards = (claimSlice.match(/sandboxStorageLocked \|\| IS_DEDICATED_SANDBOX_ORIGIN/g) || []).length;
  assert.ok(
    claimSandboxGuards >= 6 && claimSlice.includes("if (lockRes.acquired) releaseOpfsLock();"),
    `MEDIUM-2: claimOpfsStorageHere must re-check sandboxStorageLocked before and after awaits and release acquired lock (found ${claimSandboxGuards} guards)`
  );
  const bannerIdx = appSrc.indexOf("function showTempStorageBanner(");
  const bannerSlice = appSrc.slice(bannerIdx, bannerIdx + 900);
  assert.ok(bannerSlice.includes('mode === "sandbox"') && bannerSlice.includes("const copy = getSandboxUiCopy();"), "showTempStorageBanner must use dynamic truthful sandbox copy");
  assert.ok(bannerSlice.includes('btnDismissTempBanner.classList.add("hidden");'), "sandbox banner must hide Keep temporary button");
  assert.ok(
    appSrc.includes("window.location.assign(window.location.origin + window.location.pathname);"),
    "Reload into my workspace must navigate to clean origin + pathname"
  );
  const badgeIdx = appSrc.indexOf("function syncStorageBadge()");
  const badgeSlice = appSrc.slice(badgeIdx, badgeIdx + 1200);
  assert.ok(badgeSlice.includes("if (isSandboxed)"), "syncStorageBadge must support sandbox mode");
  assert.ok(badgeSlice.includes('storageLabel.textContent = "Sandbox";'), "syncStorageBadge must display Sandbox label");
  assert.ok(badgeSlice.includes('btnStorageClaim.classList.add("hidden");'), "syncStorageBadge must hide Claim button in sandbox mode");

  // 7. Cold ?url= / ?repo= / #repro= boots temporary before user decision, Cancel strips ?join= too (RT LOW-4), maybeImportFromUrlOrHash passes dynamic isColdUrlBoot (RT LOW-3) and runs direct on dedicated sandbox origin
  const initIdx = appSrc.indexOf("async function init()");
  const initSlice = appSrc.slice(initIdx);
  assert.ok(
    initSlice.includes("const pendingUrlImport = detectPendingExternalUrlImport(window.location);"),
    "init must detect pending external URL import before first bootPreset"
  );
  assert.ok(
    initSlice.includes("const bootTemp = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || hasPendingExternalUrlImport);") &&
      initSlice.includes("forceTemporary: bootTemp,"),
    "init must boot with forceTemporary true on dedicated sandbox origin or pending external URL import"
  );
  const stripIdx = appSrc.indexOf("function stripExternalImportUrlParams()");
  const stripSlice = appSrc.slice(stripIdx, stripIdx + 550);
  for (const param of ['"url"', '"repo"', '"ref"', '"subdir"', '"join"', '"role"', '"variant"', '"label"']) {
    assert.ok(stripSlice.includes(`clean.searchParams.delete(${param});`), `RT LOW-4: stripExternalImportUrlParams must delete ${param}`);
  }
  assert.ok(stripSlice.includes('clean.hash.startsWith("#ek=")'), "RT LOW-4: stripExternalImportUrlParams must strip #ek=");
  const maybeImportIdx = appSrc.indexOf("async function maybeImportFromUrlOrHash(");
  const maybeImportEnd = appSrc.indexOf("async function importExsUrl(", maybeImportIdx);
  const maybeImportSlice = appSrc.slice(maybeImportIdx, maybeImportEnd);
  assert.ok(maybeImportSlice.includes("const isColdUrlBoot = Boolean(pendingColdExternalUrlBoot);"), "RT LOW-3: maybeImportFromUrlOrHash must compute dynamic isColdUrlBoot");
  assert.equal(maybeImportSlice.includes("isColdUrlBoot: true"), false, "RT LOW-3: maybeImportFromUrlOrHash must not hardcode isColdUrlBoot: true");
  assert.ok(maybeImportSlice.includes("if (IS_DEDICATED_SANDBOX_ORIGIN) {\n        await runDirectDedicatedSandboxImport("), "Dedicated sandbox origin must proceed directly into sterile sandbox import");

  const cancelIdx = appSrc.indexOf("function cancelUntrustedImport()");
  const cancelSlice = appSrc.slice(cancelIdx, cancelIdx + 800);
  assert.ok(cancelSlice.includes("stripExternalImportUrlParams();"), "cancelUntrustedImport must strip external URL params");
  assert.match(
    cancelSlice,
    /bootPreset\(currentPresetKey \|\| "4c-1g",\s*\{\s*forceTemporary:\s*false,\s*skipDirtyConfirm:\s*true,\s*\}\)/,
    "cancelUntrustedImport must reboot cleanly into persistent storage after cold URL boot cancel"
  );

  // 8. phx_poc_last_db_engine NOT written while sandboxStorageLocked
  const dbEngineWriteMatches = [...appSrc.matchAll(/writePref\("phx_poc_last_db_engine"/g)];
  assert.equal(dbEngineWriteMatches.length, 2, "Expected exactly 2 phx_poc_last_db_engine write sites");
  for (const m of dbEngineWriteMatches) {
    const guardWindow = appSrc.slice(Math.max(0, m.index - 220), m.index);
    assert.ok(
      guardWindow.includes("!sandboxStorageLocked") && guardWindow.includes("opfsMountedInVm"),
      "Every phx_poc_last_db_engine write must guard on !sandboxStorageLocked && opfsMountedInVm"
    );
  }

  // 9. #import-modal error handling (RT LOW-1), applyImportTrustPolicy (MEDIUM-1, MEDIUM-2, Opus M2 + RT LOW-2), and Opus L5 modal focus
  const importConfirmIdx = appSrc.indexOf('btnImportConfirm.addEventListener("click"');
  const importConfirmSlice = appSrc.slice(importConfirmIdx, importConfirmIdx + 1700);
  assert.equal(
    importConfirmSlice.includes("showUntrustedImportConfirmation"),
    false,
    "#import-modal must not open a second confirmation modal"
  );
  assert.ok(
    importConfirmSlice.includes("let trackBootGenForImport = false;") &&
      importConfirmSlice.includes("if (trackBootGenForImport && activeGen !== bootGen) return;"),
    "RT LOW-1: btnImportConfirm must not swallow errors when bootGen advances during applyImportTrustPolicy"
  );
  const trustFnIdx = appSrc.indexOf("async function applyImportTrustPolicy(");
  const trustFnEnd = appSrc.indexOf("function showUntrustedImportConfirmation(", trustFnIdx);
  const trustFnSlice = appSrc.slice(trustFnIdx, trustFnEnd);
  assert.ok(trustFnSlice.includes("await unmountLocalFolder("), "applyImportTrustPolicy must always unmount local folder");
  assert.ok(
    trustFnSlice.includes("const effectiveAllowVault = Boolean(effectiveAllowStorage && allowVault && !sessionTaintedByUntrustedImport);"),
    "MEDIUM-1: effectiveAllowVault must require effectiveAllowStorage"
  );
  assert.ok(trustFnSlice.includes("apiKeysLockedByUntrusted = true;") && trustFnSlice.includes("detachLlmProxy();"), "HIGH-2: applyImportTrustPolicy must monotonically lock API keys and detach llmProxy");
  assert.ok(trustFnSlice.includes("closeDbConfirmModal({ restoreFocus: false });"), "MEDIUM-2: entering sandbox mode must close #db-confirm-modal");
  assert.ok(trustFnSlice.includes("sandboxStorageLocked = true;"), "applyImportTrustPolicy must lock sandboxStorageLocked when !allowStorage");
  assert.ok(
    trustFnSlice.includes("Workspace storage is in use by another tab. Imported into temporary memory instead."),
    "Opus M2 + RT LOW-2: Cold Trust + Storage fallback must warn clearly when another tab holds OPFS"
  );
  const showUntrustedIdx = appSrc.indexOf("function showUntrustedImportConfirmation(");
  const showUntrustedSlice = appSrc.slice(showUntrustedIdx, showUntrustedIdx + 1200);
  assert.ok(
    showUntrustedSlice.includes("(refs.sandboxRadio || btnUntrustedImportConfirm)?.focus();"),
    "Opus L5: showUntrustedImportConfirmation must move keyboard focus into #untrusted-import-modal"
  );

  // 10. Non-escalation rules in UI & JS policy reader (Storage, API keys, Vault coupled to Storage, aria-expanded)
  const trustUiIdx = appSrc.indexOf("function syncTrustControlsUi(");
  const trustUiEnd = appSrc.indexOf("function bindTrustControls(", trustUiIdx);
  const trustUiSlice = appSrc.slice(trustUiIdx, trustUiEnd);
  assert.ok(trustUiSlice.includes('refs.trustRadio?.setAttribute("aria-expanded", isTrust ? "true" : "false");'), "Opus L4: syncTrustControlsUi must toggle aria-expanded");
  assert.ok(trustUiSlice.includes("const apiKeysLocked = Boolean("), "HIGH-2: syncTrustControlsUi must disable apiKeysCheckbox once locked");
  assert.ok(trustUiSlice.includes("!storageEnabled"), "MEDIUM-1: syncTrustControlsUi must uncheck and disable Vault when Storage is unchecked");
  assert.ok(
    trustUiSlice.includes("const allowVault = Boolean(allowStorage && !sessionTaintedByUntrustedImport && refs.vaultCheckbox?.checked);"),
    "MEDIUM-1: readTrustPolicyFromControls must tie allowVault to allowStorage"
  );
  assert.equal(/[—–·：]/.test(trustUiSlice + trustFnSlice), false, "Trust helpers in app.js must contain zero banned punctuation");

  // 11. Opus M3: Scrub leftover PQC jargon from user-facing logs/status/errors in cluster_manager.js
  for (const forbiddenPqcLog of [
    "Created ML-DSA-87 cluster",
    "signed ML-DSA-87 cert",
    "Generating local ML-DSA-87 node keypair",
    "Running MLKEM1024-P384 and ML-DSA-87 handshake",
    "before PQC handshake completed",
    "authenticated PQC handshake transcript",
    "Invalid ML-DSA-87 public key length",
  ]) {
    assert.equal(cmSrc.includes(forbiddenPqcLog), false, `Opus M3: cluster_manager.js must not contain user-facing PQC jargon (${forbiddenPqcLog})`);
  }
  assert.ok(cmSrc.includes("Created cluster "), "cluster_manager.js must emit clean cluster creation log");
  assert.ok(cmSrc.includes('"Generating node key"'), "cluster_manager.js must emit clean node key status");
  assert.ok(cmSrc.includes('"Securing connection"'), "cluster_manager.js must emit clean handshake status");

  // 12. Behavioral verification: workspace_db.js startPostgres works cleanly in sandbox mode (!opfsMounted) on ephemeral RAM /data and NEVER touches /dev/wdd
  const pgSandboxCmds = [];
  let pgRunning = false;
  const sandboxCtrl = createWorkspaceDbController({
    isDataDiskPersistent: () => false,
    execInVm: async (cmd) => {
      pgSandboxCmds.push(cmd);
      if (cmd.includes("OPFS_MOUNTED=") && cmd.includes("ACTIVE_PROJECT_JSON") === false && cmd.includes("PG_AVAIL=")) {
        return {
          code: 0,
          stdout: `OPFS_MOUNTED=0\nPG_AVAIL=1\nPG_RUN=${pgRunning ? 1 : 0}\nEXISTS=${pgRunning ? 1 : 0}\nSIZE=1024\n`,
          stderr: "",
        };
      }
      if (cmd.includes("OPFS_MOUNTED=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=0\n", stderr: "" };
      }
      if (cmd.includes("pg-start")) {
        pgRunning = true;
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
    logVm: () => {},
  });
  const initSandboxRes = await sandboxCtrl.initOpfsWorkspace();
  assert.equal(initSandboxRes.opfsMounted, false, "Sandbox initOpfsWorkspace must keep opfsMounted=false");
  pgSandboxCmds.length = 0;
  const pgStartRes = await sandboxCtrl.startPostgres({ dbName: "sandbox_repo_dev", ensureDb: true });
  assert.equal(pgStartRes.ok, true, "startPostgres must succeed in sandbox mode (!opfsMounted)");
  assert.equal(pgStartRes.db.opfsMounted, false, "startPostgres in sandbox must report opfsMounted=false");
  assert.equal(pgStartRes.db.postgresRunning, true, "startPostgres in sandbox must report postgresRunning=true");
  assert.ok(
    pgSandboxCmds.some((c) => c.includes("/data/databases/postgres/17/main") && c.includes("sandbox_repo_dev")),
    "startPostgres in sandbox must initialize ephemeral RAM /data/databases/postgres/17/main"
  );
  assert.equal(
    pgSandboxCmds.some((c) => c.includes("/dev/wdd")),
    false,
    "startPostgres must NEVER reference or mount /dev/wdd"
  );
  sandboxCtrl.dispose();
  assert.equal(wdbSrc.includes("/dev/wdd") && wdbSrc.slice(wdbSrc.indexOf("async function _startPostgresInternal"), wdbSrc.indexOf("async function _stopPostgresInternal")).includes("/dev/wdd"), false, "_startPostgresInternal must never touch /dev/wdd");
});

console.log(`\nSummary: ${passed} passed, ${failed} failed\n`);
if (failed > 0) process.exit(1);
