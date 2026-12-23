// VM file operations, teardown serialization, external import/export,
// Live Preview navigation, P2P Live Share, cluster code sync, and
// Workspace Trust tests migrated to node:test.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

import { computeImportClosure } from "../../infra/site/module_graph.mjs";
import {
  buildPlaygroundExs,
  parseRepoImportSpec,
  buildGitArchiveUrl,
  fetchGitArchive,
  isLikelyRepoImportInput,
  extractTarGzArchive,
} from "../../public/export_import.js";
import {
  classifyPostApply,
  shouldMigrate,
  applyOpfsGuardAfterCodeSync,
} from "../../public/cluster_code_sync.js";
import {
  DEFAULT_PROJECT,
  validateRelativeUploadPath,
  createWorkspaceDbController,
} from "../../public/workspace_db.js";
import {
  formatProfileEndpointSub,
  getReasoningEffortOptions,
  validateEndpointUrl,
} from "../../public/llm_bridge.js";
import {
  normalizePreviewRouteInput,
  formatPreviewLocalUrl,
  extractSafePreviewPath,
  createPreviewHistory,
} from "../../public/preview_nav.js";
import { createP2pHost } from "../../public/p2p_host.js";
import { MAX_VIEWERS_PER_ROOM } from "../../public/p2p_protocol.js";
import { createP2pViewerClient } from "../../public/share_viewer.js";
import {
  buildGuestPathGuardSh,
  assertNotManagedSqlitePath,
  isManagedSqliteWorkspacePath,
  resolveUploadTarget,
  resolveUploadDest,
} from "../../public/__phx/ide/vm/vm_file_ops.js";
import {
  safeWorkspacePath,
  normalizeWorkspaceRel,
} from "../../public/__phx/ide/shared/workspace_paths.js";
import { validateExternalHttpsUrl } from "../../public/__phx/ide/import/export_actions.js";
import { createExternalImportController } from "../../public/__phx/ide/import/external_import_flow.js";
import { createIdeContext } from "../../public/__phx/ide/core/ide_context.js";
import { createStorageStore } from "../../public/__phx/ide/core/storage_store.js";
import { createTrustStore } from "../../public/__phx/ide/core/trust_store.js";
import { createTrustControlsUi } from "../../public/__phx/ide/import/trust_controls_ui.js";
import { readIdeStylesCss } from "../helpers/ide_styles.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");

const BANNED_UI_PUNCT_RE = /[\u2014\u2013\u00b7\uff1a]/;
const BANNED_LABEL_PUNCT_RE = /[\u2014\u2013\u00b7\uff1a:]/;
const DOM_SINK_RE = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;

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

test("Zero forbidden DOM sinks across workstation modules and full app.js import closure", () => {
  const pubDir = path.join(ROOT, "public");
  const { files: appClosure } = computeImportClosure(pubDir, "app.js", { allowRootAbsolute: true });
  const targets = new Set([
    "terminal_panel.js",
    "hex_picker.js",
    "workspace_db.js",
    "app.js",
    ...appClosure.filter((rel) => !rel.startsWith("vendor/")),
  ]);
  for (const rel of targets) {
    const content = fs.readFileSync(path.join(pubDir, rel), "utf8");
    const match = DOM_SINK_RE.exec(content);
    assert.equal(match, null, `Forbidden sink "${match?.[0]}" found in public/${rel}`);
  }
});

test("BLOCKER-1 buildGuestPathGuardSh has no allowManagedSqliteLink bypass and blocks symlinked demo_dev.db in real sh -e", () => {
  const appSrc = readPublicBundle("app.js");
  const vmFileOpsSrc = readPublicFile("__phx/ide/vm/vm_file_ops.js");
  const vmUploadOpsSrc = readPublicFile("__phx/ide/vm/vm_upload_ops.js");

  assert.equal(
    appSrc.includes("allowManagedSqliteLink"),
    false,
    "allowManagedSqliteLink bypass MUST be completely removed from app.js closure"
  );

  // Verify managed SQLite paths are rejected in validateRelativeUploadPath and assertNotManagedSqlitePath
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
    assert.equal(
      isManagedSqliteWorkspacePath(`/workspace/app/${blockedPath}`),
      true,
      `isManagedSqliteWorkspacePath MUST match ${blockedPath}`
    );
    assert.throws(
      () => assertNotManagedSqlitePath(`/workspace/app/${blockedPath}`),
      /Managed SQLite database files/,
      `assertNotManagedSqlitePath MUST throw for ${blockedPath}`
    );
  }
  assert.doesNotThrow(() => assertNotManagedSqlitePath("/workspace/app/lib/demo_web/live/home_live.ex"));

  // Verify vmFileOps mutating methods enforce assertNotManagedSqlitePath
  for (const re of [
    /async function writeFileBytes\([\s\S]{0,520}assertNotManagedSqlitePath\(abs\)/,
    /async function writeFile\([\s\S]{0,520}assertNotManagedSqlitePath\(abs\)/,
    /async function createFile\([\s\S]{0,450}assertNotManagedSqlitePath\(abs\)/,
    /async function createFolder\([\s\S]{0,450}assertNotManagedSqlitePath\(abs\)/,
    /async function renamePath\([\s\S]{0,650}assertNotManagedSqlitePath\(srcAbs\)[\s\S]{0,120}assertNotManagedSqlitePath\(dstAbs\)/,
    /async function deletePath\([\s\S]{0,450}assertNotManagedSqlitePath\(abs\)/,
    /async function duplicateFile\([\s\S]{0,450}assertNotManagedSqlitePath\(/,
  ]) {
    assert.match(vmFileOpsSrc, re, `Missing assertNotManagedSqlitePath guard matching ${re}`);
  }
  assert.match(
    vmUploadOpsSrc,
    /async function applyUploadedFiles\([\s\S]{0,600}assertNotManagedSqlitePath\(/,
    "Missing assertNotManagedSqlitePath guard in applyUploadedFiles"
  );

  // Verify buildGuestPathGuardSh output directly and run it under real sh -e
  const rawGuard = buildGuestPathGuardSh("$1", "/workspace/app/demo_dev.db");
  assert.ok(rawGuard.includes('if [ -L "$1" ]'), "Guard must unconditionally check [ -L ]");
  assert.ok(rawGuard.includes('_gp_target="$(realpath -m -- "$1")"'), "Guard must unconditionally check realpath -m target");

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

    const dbLink = path.join(wsRoot, "demo_dev.db");
    fs.symlinkSync(realDb, dbLink);

    const dirLink = path.join(wsRoot, "escape_dir");
    fs.symlinkSync(outsideDir, dirLink);

    const guard = buildGuestPathGuardSh("$1", "/workspace/app/lib/ok.ex").replaceAll("/workspace/app", wsRoot);
    const env = makePosixShEnv(realTmp);

    // 1. Reading or overwriting symlinked demo_dev.db MUST fail and preserve live DB contents
    const resDbRead = spawnSync("sh", ["-e", "-c", `${guard} cat -- "$1"`, "--", dbLink], {
      env,
      encoding: "utf8",
    });
    assert.notEqual(resDbRead.status, 0, "Symlinked demo_dev.db read MUST be blocked");
    assert.match(resDbRead.stderr, /Symlink path blocked/i);

    const resDbWrite = spawnSync("sh", ["-e", "-c", `${guard} printf 'PWNED' > "$1"`, "--", dbLink], {
      env,
      encoding: "utf8",
    });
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
    assert.equal(resOk.status, 0, `Legitimate file should pass guard (${resOk.stderr})`);
    assert.equal(resOk.stdout, "defmodule Ok do end");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("MEDIUM-3 restartPhoenixServer accepts and forwards needCompile cleanly in phoenix_lifecycle.js", async () => {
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

  const lifecycleSrc = readPublicFile("__phx/ide/vm/phoenix_lifecycle.js");
  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  assert.match(
    lifecycleSrc,
    /async function restartPhoenixServerUnlocked\(\{[\s\S]{0,160}needCompile = false[\s\S]{0,2400}wdb\.restartPhoenix\(\{[\s\S]{0,200}needCompile: Boolean\(needCompile \|\| fetchDeps\)/
  );
  assert.match(lifecycleSrc, /ctx\.\$\("btn-restart-server"\)\?\.addEventListener\("click",[\s\S]{0,140}needCompile: true/);
  assert.match(lifecycleSrc, /ctx\.\$\("btn-mp-restart-phoenix"\)\?\.addEventListener\("click",[\s\S]{0,180}needCompile: true/);
  assert.match(
    postBootSrc,
    /const needCompile = initRes\.appBuildCached\s*\?\s*Boolean\(initRes\.needsRecompile\)\s*:\s*Boolean\(initRes\.needsRecompile \|\| initRes\.configChanged \|\| initRes\.codeChanged\)/
  );
});

test("R3 Cold BLOCKER-3 + MEDIUM-3/4 serialized VM teardown, terminal rebind order, and async dock restore guards", () => {
  const ideCtxSrc = readPublicFile("__phx/ide/core/ide_context.js");
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");
  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  const snapRestoreSrc = readPublicFile("__phx/ide/vm/snapshot_restore.js");
  const moduleRegSrc = readPublicFile("__phx/ide/core/module_registry.js");
  const termLogsSrc = readPublicFile("__phx/ide/ui/terminal_and_logs.js");
  const wbSrc = readPublicFile("editor_workbench.js");

  // COLD BLOCKER-3 activeTeardownPromise + per-VM activeVmState.initDone + teardownVm isStale guard
  assert.ok(ideCtxSrc.includes("activeTeardownPromise: null,"), "Missing activeTeardownPromise in ide_context.js");
  assert.ok(ideCtxSrc.includes("activeVmState: null,"), "Missing per-VM activeVmState in ide_context.js");
  assert.ok(
    /if\s*\(ctx\.state\.activeTeardownPromise\)\s*\{\s*await ctx\.state\.activeTeardownPromise;/.test(vmTeardownSrc) &&
      /await ctx\.actions\.teardownActiveVm\?\.\(\);\s*if\s*\(myGen !== ctx\.state\.bootGen\)\s*return;/.test(postBootSrc),
    "bootPreset must serialize VM teardown via activeTeardownPromise and re-check bootGen"
  );
  assert.ok(
    moduleRegSrc.includes("ctx.state.vm !== expectedVm && ctx.state.teardownVm !== expectedVm"),
    "getWorkspaceDb isStale must allow active teardown flushSync/stopPostgres to finish cleanly"
  );

  // COLD MEDIUM-3 rebindAllTerminals MUST NOT run right after attachPkgProxy; MUST run after wdb.initOpfsWorkspace()
  assert.equal(
    /attachPkgProxy\([\s\S]{0,400}\);\s*\n\s*rebindAllTerminals\(\);/.test(snapRestoreSrc),
    false,
    "rebindAllTerminals() must NOT run before post-boot hydration mounts /data"
  );
  assert.match(
    postBootSrc,
    /initRes = await wdb\.initOpfsWorkspace\(\);[\s\S]{0,1600}finally\s*\{[\s\S]{0,350}rebindAllTerminals\?\.\([^)]*\);/,
    "rebindAllTerminals() must run after wdb.initOpfsWorkspace() in hydratePostBootWorkspace"
  );
  assert.match(
    termLogsSrc,
    /async function openNewTerminalPanel[\s\S]{0,1100}await ctx\.modules\.waitForOpfsWorkspaceReady\(myGen\)/,
    "openNewTerminalPanel must await waitForOpfsWorkspaceReady(myGen)"
  );

  // COLD MEDIUM-4 openNewTerminalPanel and restoreFilePanel check dock.isPanelOpen and generation before creating PTY / CM6 view
  const openTermIdx = termLogsSrc.indexOf("async function openNewTerminalPanel");
  const createTermIdx = termLogsSrc.indexOf("const session = createTerminalSession", openTermIdx);
  assert.ok(openTermIdx >= 0 && createTermIdx > openTermIdx);
  const openTermBodyBeforeCreate = termLogsSrc.slice(openTermIdx, createTermIdx);
  assert.ok(
    openTermBodyBeforeCreate.includes("if (!open && !dock.isPanelOpen("),
    "openNewTerminalPanel must check dock.isPanelOpen before creating terminal session"
  );
  assert.ok(
    openTermBodyBeforeCreate.includes("myGen !== ctx.state.bootGen"),
    "openNewTerminalPanel must check bootGen before creating terminal session"
  );
  const cm6DockHostSrc = readPublicFile("__phx/ide/editor/cm6_dock_host.js");
  assert.match(
    cm6DockHostSrc,
    /async function restoreFilePanel\(panelId\)\s*\{[\s\S]{0,400}const myCacheGen = cacheGen;[\s\S]{0,300}myCacheGen !== cacheGen \|\| !dock\.isPanelOpen\(panelId\)/,
    "restoreFilePanel must guard against cacheGen change and closed panel before building CM6 view"
  );
});

test("R3 LOW cleanups SQLite sidecar segments, catch guards, upload sync, rename sync, and zero banned UI punctuation", () => {
  for (const bad of ["demo_dev.db-wal/foo.ex", "demo_dev.db-shm/bar.ex", "demo_dev.db-journal/baz.ex"]) {
    assert.equal(validateRelativeUploadPath(bad).ok, false, `Expected blocked (${bad})`);
    assert.equal(isManagedSqliteWorkspacePath(`/workspace/app/${bad}`), true, `Expected managed SQLite sidecar (${bad})`);
  }

  const vmFileOpsSrc = readPublicFile("__phx/ide/vm/vm_file_ops.js");
  const vmUploadOpsSrc = readPublicFile("__phx/ide/vm/vm_upload_ops.js");
  const chromeSrc = readPublicFile("__phx/ide/ui/workstation_chrome.js");
  const lifecycleSrc = readPublicFile("__phx/ide/vm/phoenix_lifecycle.js");
  const dbControlsSrc = readPublicFile("__phx/ide/ui/db_controls.js");
  const appSrc = readPublicBundle("app.js");

  assert.match(
    vmUploadOpsSrc,
    /function isManagedSqliteWorkspacePath[\s\S]{0,420}\/\^demo_dev\\\.db\(\?:-\(\?:wal\|shm\|journal\)\)\?\$\/\.test\(firstSegLower\)/,
    "isManagedSqliteWorkspacePath must block sidecar firstSegLower"
  );

  // Context L-3 myGen and WORKSPACE_DISPOSED guards in catch blocks across template, Phoenix restart, and DB operations
  const applyTplSlice = chromeSrc.slice(chromeSrc.indexOf("async function applyProjectTemplate"));
  assert.ok(
    applyTplSlice.includes('myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED"'),
    "applyProjectTemplate catch must guard bootGen and WORKSPACE_DISPOSED"
  );
  const restartSlice = lifecycleSrc.slice(lifecycleSrc.indexOf("async function restartPhoenixServerUnlocked"));
  assert.ok(
    restartSlice.includes('myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED"'),
    "restartPhoenixServerUnlocked catch must guard bootGen and WORKSPACE_DISPOSED"
  );
  const runDbOpSlice = dbControlsSrc.slice(dbControlsSrc.indexOf("async function runDbOp"), dbControlsSrc.indexOf("async function handleSwitchDatabaseEngine"));
  assert.ok(
    runDbOpSlice.includes('myGen !== state.bootGen || err?.code === "WORKSPACE_DISPOSED"'),
    "runDbOp catch (shared by executeResetDatabase, executeDeleteDatabase, handleSwitchDatabaseEngine) must guard bootGen and WORKSPACE_DISPOSED"
  );
  for (const fnName of [
    "async function handleSwitchDatabaseEngine",
    "async function executeResetDatabase",
    "async function executeDeleteDatabase",
  ]) {
    const idx = dbControlsSrc.indexOf(fnName);
    assert.ok(idx >= 0 && dbControlsSrc.slice(idx, idx + 800).includes("await runDbOp("), `${fnName} must execute inside runDbOp`);
  }

  // Context L-4 duplicateFile uses buildGuestPathGuardSh and [ -e "$1" ] || [ -L "$1" ]
  assert.match(
    vmFileOpsSrc,
    /async function duplicateFile\(relPath\)[\s\S]{0,1100}buildGuestPathGuardSh\("\$1", abs\)[\s\S]{0,220}\[ -e "\$1" \] \|\| \[ -L "\$1" \]/,
    "duplicateFile must prefix existence check with buildGuestPathGuardSh and test [ -e ] || [ -L ]"
  );

  // Cold LOW-5 applyUploadedFiles syncs open editors and LSP and distinguishes /mnt/local
  assert.match(
    vmUploadOpsSrc,
    /async function applyUploadedFiles\([\s\S]{0,1400}workbenchInstance\?\.syncExternalFile\(destRel, text\)[\s\S]{0,400}expertLspInstance\?\.syncExternalWrites\(lspWrites\)/,
    "applyUploadedFiles must sync uploaded text files to workbench and Expert LSP"
  );
  assert.ok(
    vmUploadOpsSrc.includes("Saved ${countLabel} to mounted folder"),
    "applyUploadedFiles must label /mnt/local uploads as saved to mounted folder"
  );

  // Cold LOW-6 renamePath syncs OPFS whenever EITHER srcAbs or dstAbs is under /workspace/app/
  assert.match(
    vmFileOpsSrc,
    /const srcInWorkspace = srcAbs\.startsWith\("\/workspace\/app\/"\);\s*const dstInWorkspace = dstAbs\.startsWith\("\/workspace\/app\/"\);\s*if\s*\(\(srcInWorkspace \|\| dstInWorkspace\)/,
    "renamePath must sync OPFS when either source or destination is under /workspace/app/"
  );

  // Cold LOW-1 zero banned punctuation in user-facing UI strings and cleaned error/copy strings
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
    assert.equal(BANNED_LABEL_PUNCT_RE.test(opt.sub), false, `Forbidden punctuation in Gemini effort sub (${opt.sub})`);
  }

  const hexSrc = readPublicBundle("hex_picker.js");
  const dbvSrc = readPublicBundle("db_viewer.js");
  const wsSrc = readPublicBundle("workspace_db.js");
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const htmlSrc = readPublicFile("ide.html");

  assert.equal(BANNED_UI_PUNCT_RE.test(htmlSrc), false, "ide.html must have zero banned UI punctuation");
  assert.equal(hexSrc.includes("Invalid package version:"), false);
  assert.equal(hexSrc.includes("Invalid Hex package name"), true);
  assert.equal(hexSrc.includes('": must match'), false);
  assert.equal(hexSrc.includes("Unsafe version requirement:"), false);
  assert.equal(hexSrc.includes("Invalid Hex version requirement:"), false);
  assert.equal(dbvSrc.includes("Tidewave output:"), false);
  assert.equal(dbvSrc.includes("Tidewave MCP HTTP ${res.status}:"), false);
  assert.equal(wsSrc.includes('"Error: "'), false);
  assert.equal(wsSrc.includes("DB: {@db_status}"), false);
  assert.equal(erofsSrc.includes("Phoenix LiveView \u00b7"), false);
  assert.equal(erofsSrc.includes("Adapter: Ecto.Adapters.SQLite3"), false);
  assert.equal(erofsSrc.includes("SQLite unavailable:"), false);
  assert.equal(erofsSrc.includes("Connection error:"), false);
  assert.equal(appSrc.includes("Blocked disallowed import URL scheme:"), false);
  assert.equal(appSrc.includes("rejected: ${rawPath}"), false);
});

test("R5 Cold M-1 workspace-root upload blocks mnt/local escape, ignores .expert/.opfs_deps/.opfs_build, and safeWorkspacePath rejects backslashes", () => {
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

  // 2. Direct behavioral tests of imported safeWorkspacePath, normalizeWorkspaceRel, resolveUploadTarget, resolveUploadDest
  assert.throws(() => safeWorkspacePath("lib\\foo.ex"), /Invalid relative path/);
  assert.throws(() => safeWorkspacePath("mnt\\local\\foo.txt"), /Invalid relative path/);
  assert.throws(
    () => safeWorkspacePath("mnt/local/foo.txt", { allowLocalMount: false }),
    /Local mount paths are not allowed/
  );
  assert.equal(safeWorkspacePath("mnt/local/foo.txt", { allowLocalMount: true }), "/mnt/local/foo.txt");
  assert.equal(normalizeWorkspaceRel("/workspace/app/lib/ok.ex"), "lib/ok.ex");

  const rootT = resolveUploadTarget("");
  assert.equal(rootT.targetIsLocalMount, false);
  assert.equal(resolveUploadDest(rootT.cleanTarget, "mnt/local/foo.txt", rootT.targetIsLocalMount), null);
  assert.equal(resolveUploadDest(rootT.cleanTarget, "mnt/other.txt", rootT.targetIsLocalMount), null);
  assert.equal(resolveUploadDest(rootT.cleanTarget, "lib/ok.ex", rootT.targetIsLocalMount), "lib/ok.ex");
  assert.throws(
    () => resolveUploadDest(rootT.cleanTarget, "mnt\\local\\foo.txt", rootT.targetIsLocalMount),
    /Invalid relative path/
  );

  const mountT = resolveUploadTarget("mnt/local");
  assert.equal(mountT.targetIsLocalMount, true);
  assert.equal(resolveUploadDest(mountT.cleanTarget, "foo.txt", mountT.targetIsLocalMount), "mnt/local/foo.txt");

  // 3. Source wiring in vm_file_ops.js and vm_upload_ops.js
  const vmFileOpsSrc = readPublicFile("__phx/ide/vm/vm_file_ops.js");
  const vmUploadOpsSrc = readPublicFile("__phx/ide/vm/vm_upload_ops.js");
  assert.match(
    vmFileOpsSrc,
    /async function writeFileBytes\(relPath, uint8Array, options = \{\}\)[\s\S]{0,260}allowLocalMount:\s*options\?\.allowLocalMount !== undefined \? Boolean\(options\.allowLocalMount\) : true/
  );
  assert.match(
    vmUploadOpsSrc,
    /async function applyUploadedFiles\([\s\S]{0,600}safeWorkspacePath\(destRel, \{ allowLocalMount: targetIsLocalMount \}\)[\s\S]{0,300}writeFileBytes\(destRel, rawBytes, \{\s*allowLocalMount: targetIsLocalMount,\s*syncOpfs: false,\s*\}\)/
  );
});

test("R5 Cold M-2 trackVmStopPromise chains aborted createKernelWithRestore and superseded nextVm.stop()", () => {
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");
  const snapRestoreSrc = readPublicFile("__phx/ide/vm/snapshot_restore.js");

  assert.match(
    vmTeardownSrc,
    /function trackVmStopPromise\(promise\)[\s\S]{0,420}Promise\.all\(\[prev, safeNext\]\)[\s\S]{0,180}if \(ctx\.state\.vmStopPromise === stopTracked\) ctx\.state\.vmStopPromise = null;/
  );
  assert.match(
    snapRestoreSrc,
    /const createKernelWithRestore = [\s\S]{0,1200}const pendingKernelBoot = ctx\.createKernel\([\s\S]{0,900}trackVmStopPromise\?\.\(\s*pendingKernelBoot\.then\([\s\S]{0,400}staleVm\.stop\?\.\(\)/
  );
  assert.ok(snapRestoreSrc.includes('bootSignal.addEventListener("abort", onBootAbort, { once: true });'));
  assert.match(
    snapRestoreSrc,
    /if \(myGen !== ctx\.state\.bootGen \|\| bootSignal\.aborted\) \{\s*if \(nextVm && !ctx\.state\.stoppedStaleVms\.has\(nextVm\)\) \{\s*ctx\.state\.stoppedStaleVms\.add\(nextVm\);\s*ctx\.actions\.trackVmStopPromise\?\.\(Promise\.resolve\(\)\.then\(\(\) => nextVm\.stop\?\.\(\)\)\);/
  );
  assert.match(snapRestoreSrc, /while \(ctx\.state\.vmStopPromise && !stopTimedOut\)/);
});

test("R5 Cold L-2 zero residual em dashes, prose colons, or command-enter glyphs across workstation modules", () => {
  const p2pFiles = [
    "public/p2p_host.js",
    ...fs
      .readdirSync(path.join(ROOT, "public/__phx/p2p"))
      .filter((n) => n.endsWith(".js"))
      .map((n) => `public/__phx/p2p/${n}`),
  ];
  const files = {
    p2p: p2pFiles.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n"),
    lsp: readPublicBundle("expert_lsp.js"),
    dbv: readPublicBundle("db_viewer.js"),
    agent: readPublicBundle("agent.js"),
    llm: readPublicBundle("llm_bridge.js"),
    app: readPublicBundle("app.js"),
  };

  for (const [name, bad] of [
    ["p2p", "\u2014 dropping peer"],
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
    ["dbv", "\u2318\u21b5"],
    ["agent", "Expected one of: "],
    ["llm", "Expected one of: "],
  ]) {
    assert.equal(files[name].includes(bad), false, `Found banned punctuation or string in ${name} (${bad})`);
  }
});

test("R6 LOW-1 importExsUrl guards expectedGen !== bootGen before/after fetch, mid-stream, after decode, and in catch", async () => {
  const importFlowSrc = readPublicFile("__phx/ide/import/external_import_flow.js");

  // 1. Signature and both call sites pass generation token
  assert.ok(importFlowSrc.includes("async function importExsUrl(rawUrl, expectedGen = ctx.state.bootGen)"));
  const callMatches = importFlowSrc.match(/await importExsUrl\(safeUrl, (?:myGen|activeGen)\);/g) || [];
  assert.equal(callMatches.length, 2, "Both importExsUrl call sites must pass generation token");
  assert.equal(importFlowSrc.includes("importExsUrl(safeUrl)"), false, "Zero unguarded importExsUrl(safeUrl) calls may remain");

  // 2. Verify guard order inside importExsUrl body
  const fnStart = importFlowSrc.indexOf("async function importExsUrl(rawUrl, expectedGen = ctx.state.bootGen)");
  const fnEnd = importFlowSrc.indexOf("async function maybeImportFromUrlOrHash(", fnStart);
  assert.ok(fnStart > 0 && fnEnd > fnStart);
  const body = importFlowSrc.slice(fnStart, fnEnd);

  const fetchIdx = body.indexOf("const res = await fetchFn(");
  const guardBeforeFetchIdx = body.indexOf("if (expectedGen !== ctx.state.bootGen) return;");
  const guardAfterFetchIdx = body.indexOf("if (expectedGen !== ctx.state.bootGen) return;", fetchIdx);
  const streamGuardIdx = body.indexOf("if (expectedGen !== ctx.state.bootGen) {", guardAfterFetchIdx);
  const decodeIdx = body.indexOf("const text = new TextDecoder().decode(buf);");
  const guardAfterDecodeIdx = body.indexOf("if (expectedGen !== ctx.state.bootGen) return;", decodeIdx);
  const wipeKeysIdx = body.indexOf("clearAllInMemoryApiKeys?.()");
  const writeIdx = body.indexOf("vmFileOps.writeFile(");
  const catchIdx = body.indexOf("} catch (err) {");
  const catchGuardIdx = body.indexOf("if (expectedGen !== ctx.state.bootGen) return;", catchIdx);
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
    "importExsUrl must guard expectedGen !== ctx.state.bootGen before fetch, after fetch, mid-stream, after decode, and in catch"
  );

  // 3. Direct behavioral test of real external_import_flow.js importExsUrl staleness guards
  let clearedKeys = 0;
  let writtenFiles = 0;
  const logged = [];
  let fetchHandler = null;

  const storageStore = createStorageStore({ opfsLockSupported: false });
  const trustStore = createTrustStore({ isDedicatedSandboxOrigin: false });
  const ctx = createIdeContext({
    runtimeEnv: {},
    storageStore,
    trustStore,
    dbStore: {},
    fileBus: {},
    modalManager: {},
    doc: null,
    win: {
      location: { origin: "https://phx.page", href: "https://phx.page/", pathname: "/" },
      fetch: (...args) => fetchHandler(...args),
    },
  });
  ctx.state.bootGen = 1;
  ctx.state.vmFileOps = {
    writeFile: async () => {
      writtenFiles += 1;
      return { ok: true };
    },
  };
  ctx.register({
    clearAllInMemoryApiKeys: () => {
      clearedKeys += 1;
    },
    addAgentLog: (kind, text) => logged.push(`${kind}/${text}`),
    stopP2pShare: async () => {},
    clearTabShareClusterIds: () => {},
    lockAndClearClusterVault: async () => false,
    setP2pApprovalMode: () => {},
    detachLlmProxy: () => {},
    hasInMemoryApiKeys: () => false,
    unmountLocalFolder: async () => {},
  });

  const ctrl = createExternalImportController(ctx);
  const testUrl = "https://gist.githubusercontent.com/user/demo.exs";

  // Case A bootGen advances during fetch so body is never read, keys never wiped, file never written
  let bodyReadStarted = false;
  fetchHandler = async () => {
    ctx.state.bootGen = 2;
    return {
      ok: true,
      status: 200,
      url: testUrl,
      arrayBuffer: async () => {
        bodyReadStarted = true;
        return new TextEncoder().encode("defmodule A do end").buffer;
      },
    };
  };
  await ctrl.importExsUrl(testUrl, 1);
  assert.equal(bodyReadStarted, false, "Stale bootGen after fetch must bail before reading body");
  assert.equal(clearedKeys, 0, "Stale bootGen after fetch must NOT clear API keys");
  assert.equal(writtenFiles, 0, "Stale bootGen after fetch must NOT write files");

  // Case B bootGen advances mid-stream so reader is cancelled and no side effects occur
  ctx.state.bootGen = 3;
  let streamCancelled = false;
  fetchHandler = async () => ({
    ok: true,
    status: 200,
    url: testUrl,
    body: {
      getReader() {
        return {
          async read() {
            ctx.state.bootGen = 4;
            return { value: new TextEncoder().encode("defmodule B do end"), done: false };
          },
          async cancel() {
            streamCancelled = true;
          },
          releaseLock() {},
        };
      },
    },
  });
  await ctrl.importExsUrl(testUrl, 3);
  assert.equal(streamCancelled, true, "Stale bootGen mid-stream must cancel reader");
  assert.equal(clearedKeys, 0, "Stale bootGen mid-stream must NOT clear API keys");
  assert.equal(writtenFiles, 0, "Stale bootGen mid-stream must NOT write files");

  // Case C bootGen advances during arrayBuffer decode so no key wipe, file write, or log occurs
  ctx.state.bootGen = 5;
  fetchHandler = async () => ({
    ok: true,
    status: 200,
    url: testUrl,
    arrayBuffer: async () => {
      ctx.state.bootGen = 6;
      return new TextEncoder().encode("defmodule C do end").buffer;
    },
  });
  await ctrl.importExsUrl(testUrl, 5);
  assert.equal(clearedKeys, 0, "Stale bootGen after decode must NOT clear API keys");
  assert.equal(writtenFiles, 0, "Stale bootGen after decode must NOT write files");
  assert.equal(logged.length, 0, "Stale bootGen must NOT log into new VM");
});

test("Round 7 MEDIUM-1 and LOW-1/2 preset teardown checkpoints SQLite, runs vm.sync() before stop(), and zero prose colons in share_viewer and cdp_client", () => {
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");
  const flushIdx = vmTeardownSrc.indexOf("prevWdb.flushSync?.()");
  const pauseIdx = vmTeardownSrc.indexOf("prevWdb.pauseDemoRepo?.()");
  const syncIdx = vmTeardownSrc.indexOf("prevVm.sync({ timeout: 2000 })");
  const stopIdx = vmTeardownSrc.indexOf("prevVm.stop()");

  assert.ok(flushIdx > 0, "teardown must call prevWdb.flushSync()");
  assert.ok(pauseIdx > flushIdx, "teardown must checkpoint SQLite via prevWdb.pauseDemoRepo() after flushSync()");
  assert.ok(syncIdx > pauseIdx, "teardown must flush guest ext4 via prevVm.sync({ timeout: 2000 }) after DB teardown");
  assert.ok(stopIdx > syncIdx, "prevVm.stop() must happen strictly after prevVm.sync()");
  assert.ok(
    vmTeardownSrc.includes('prevVm.exec("sh", ["-c", "sync"], { user: "root" })'),
    "teardown must fall back to guest sync when prevVm.sync is unavailable"
  );

  const shareViewerSrc = [
    "public/share_viewer.js",
    ...fs
      .readdirSync(path.join(ROOT, "public/__phx/share"))
      .filter((n) => n.endsWith(".js"))
      .map((n) => `public/__phx/share/${n}`),
  ]
    .map((f) => fs.readFileSync(path.join(ROOT, f), "utf8"))
    .join("\n");
  assert.equal(shareViewerSrc.includes("Authentication failed:"), false);
  assert.equal(shareViewerSrc.includes("Control protocol error:"), false);
  assert.equal(shareViewerSrc.includes("WebRTC negotiation failed:"), false);

  const cdpSrc = readPublicFile("cdp_client.js");
  assert.equal(cdpSrc.includes("Disallowed CDP screenshot URL:"), false);
  assert.equal(cdpSrc.includes("CDP :9222 did not open:"), false);
});

test("Subagent C IDE __host iframes, untrusted import auto-unmount, per-path atomic write, unsaved preset guard, beforeunload, split opfsInitOnlyPromise, rAF logs, cancellable Agent, DB viewer perf, editor dirty fast-path, and dock batching", () => {
  const appEntrySrc = readPublicFile("app.js");
  const previewNavSrc = readPublicFile("__phx/ide/ui/preview_nav_controller.js");
  const vmFileOpsSrc = readPublicFile("__phx/ide/vm/vm_file_ops.js");
  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");
  const phxLifecycleSrc = readPublicFile("__phx/ide/vm/phoenix_lifecycle.js");
  const chromeSrc = readPublicFile("__phx/ide/ui/workstation_chrome.js");
  const termLogsSrc = readPublicFile("__phx/ide/ui/terminal_and_logs.js");
  const agentCtrlSrc = readPublicFile("__phx/ide/ai/agent_controller.js");
  const trustPolicySrc = readPublicFile("__phx/ide/import/trust_policy_controller.js");

  assert.ok(previewNavSrc.includes("function buildGuestFrameUrl(") && previewNavSrc.includes("__host"), "preview_nav_controller.js must append __host to guest iframes");
  assert.ok(
    appEntrySrc.includes('getPreviewFrame: () => ctx?.$("preview-frame") || null') &&
      appEntrySrc.includes('getDebuggerFrame: () => ctx?.$("debugger-frame") || null'),
    "app.js must pass frame getters to bridge"
  );
  assert.ok(trustPolicySrc.includes("unmountLocalFolder?.("), "trust_policy_controller.js must auto-unmount local folders on external import");
  assert.ok(
    vmFileOpsSrc.includes("pendingFileWrites") && vmFileOpsSrc.includes(".tmp.$$"),
    "vm_file_ops.js writeFileBytes must serialize per path and write atomically via temp+mv"
  );
  assert.ok(
    postBootSrc.includes("Discard unsaved edits and switch compute preset"),
    "bootPreset must guard unsaved editor buffers"
  );
  assert.ok(
    postBootSrc.includes("currentOpfsInitOnlyPromise"),
    "post_boot_hydrate.js must split currentOpfsInitOnlyPromise from restartPhoenixServer"
  );
  assert.ok(
    vmTeardownSrc.includes("beforeunload") && vmTeardownSrc.includes("visibilitychange"),
    "vm_teardown.js must protect unsynced work on beforeunload and flush on visibilitychange"
  );
  assert.ok(
    phxLifecycleSrc.includes("phoenixRestartInFlightGen") && chromeSrc.includes("templateSwitchInFlightGen"),
    "Phoenix restart and template switch must use generation-tagged in-flight flags"
  );
  assert.ok(
    termLogsSrc.includes("vmLogRenderRaf") && termLogsSrc.includes("flushVmLogRender"),
    "terminal_and_logs.js must batch VM logs on rAF"
  );
  assert.ok(agentCtrlSrc.includes("agentAbortController"), "agent_controller.js must support cancelling in-flight AI agent turns");

  const agentSrc = readPublicBundle("agent.js");
  assert.ok(
    agentSrc.includes("fetchJsonWithTimeout") && agentSrc.includes("truncateToolResultForLlm"),
    "agent.js must enforce request timeout/AbortSignal and truncate oversized tool results"
  );
  assert.ok(agentSrc.includes("Stopped after reaching the maximum tool step limit"), "agent.js must emit visible max-steps event");

  const dbvSrc = readPublicBundle("db_viewer.js");
  assert.ok(
    dbvSrc.includes("autoWatch: false") && dbvSrc.includes("AUTO_WATCH_INTERVAL_MS = 4000"),
    "db_viewer.js must default autoWatch to false with 4s interval"
  );
  assert.ok(
    dbvSrc.includes("computeDataGridFingerprint") && dbvSrc.includes("MCP_RPC_TIMEOUT_MS = 30000"),
    "db_viewer.js must fingerprint-diff rows and bound MCP RPC with 30s timeout"
  );

  const wbSrc = readPublicBundle("editor_workbench.js");
  assert.ok(
    wbSrc.includes("getDirtyFiles") && wbSrc.includes("nextDirty !== prevDirty"),
    "editor_workbench.js must export getDirtyFiles and short-circuit dirty UI updates"
  );

  const dockSrc = readPublicFile("__phx/ide/dock/portal_sync.js");
  assert.ok(dockSrc.includes("toShow") && dockSrc.includes("toHide"), "dock portal_sync.js syncPortals must batch layout reads before DOM writes");
});

test("16.3 Helium MEDIUM-3 validateExternalHttpsUrl blocks RFC1918, CGNAT, ULA, IPv6-mapped hex/dotted IPs, and .local/.internal while keeping llm_bridge LAN HTTPS intact", () => {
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
      () => validateExternalHttpsUrl(u, { selfOrigin: "https://phx.page" }),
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
    assert.equal(
      validateExternalHttpsUrl(u, { selfOrigin: "https://phx.page" }),
      new URL(u).href,
      `Expected ${u} to be allowed`
    );
  }

  // llm_bridge.js validateEndpointUrl MUST still allow private LAN HTTPS endpoints
  const lanLlm = validateEndpointUrl("https://192.168.1.50:8443/v1/chat/completions", {
    selfOrigin: "https://phx.page",
  });
  assert.equal(lanLlm.ok, true, "llm_bridge.js must continue allowing private LAN HTTPS LLM relays");
});

test("21.7 Live Preview local URL bar, preview history, and P2P guest approval waiting room", async () => {
  // 1. Behavioral tests for public/preview_nav.js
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
      {
        origin: "https://staging.phx.page",
        href: "https://staging.phx.page/tasks?__vm=4000&__host=abc&p=2#h",
        pathname: "/tasks",
        search: "?__vm=4000&__host=abc&p=2",
        hash: "#h",
      },
      "https://staging.phx.page"
    ),
    "/tasks?p=2#h"
  );
  assert.equal(
    extractSafePreviewPath(
      {
        origin: "https://evil.example",
        href: "https://evil.example/tasks",
        pathname: "/tasks",
        search: "",
        hash: "",
      },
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
  hist.push("/");
  assert.equal(hist.size(), 1);
  hist.push("/a");
  hist.push("/b");
  assert.equal(hist.current(), "/b");
  assert.equal(hist.canBack(), true);
  assert.equal(hist.back(), "/a");
  assert.equal(hist.canForward(), true);
  hist.push("/c");
  assert.equal(hist.canForward(), false);
  assert.equal(hist.current(), "/c");
  hist.push("/d");
  hist.push("/e");
  assert.equal(hist.size(), 4);
  assert.equal(hist.back(), "/d");
  assert.equal(hist.forward(), "/e");
  hist.replace("/e-canonical");
  assert.equal(hist.current(), "/e-canonical");
  hist.reset("/");
  assert.equal(hist.size(), 1);
  assert.equal(hist.current(), "/");

  // 2. Behavioral test of createP2pHost approval waiting room (default "approval" mode)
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

  const host = createP2pHost({
    vm: null,
    signalUrl: "wss://signal.test/__signal",
    shareOrigin: "https://live.test",
    WebSocketImpl: MockHostWs,
    RTCPeerConnectionImpl: MockRtcPeerConnection,
    onStateChange: () => {},
    onLog: () => {},
  });
  assert.equal(host.getState().approvalMode, "approval", "Host must default to approval waiting room mode");
  await host.start();
  const ws = mockWsList.at(-1);
  assert.equal(host.getState().state, "live");
  const openMsg = ws.sent.find((m) => m.type === "host-open");
  assert.match(openMsg?.knockHash || "", /^[0-9a-f]{64}$/, "Host must send 64-hex zero-knowledge knockHash on host-open");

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

  ws.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: "p_alpha123",
      payload: { type: "answer", sdp: FAKE_SDP },
    }),
  });
  assert.equal(pcCreatedCount, 0);

  assert.equal(host.denyPeer("p_alpha123"), true);
  assert.equal(host.getState().pendingPeers.length, 0);
  assert.deepEqual(ws.sent.at(-1), {
    type: "signal",
    to: "p_alpha123",
    payload: { type: "approval-denied", reason: "declined" },
  });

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

  ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: "p_gamma789" }) });
  assert.equal(host.getState().pendingPeers.length, 1);
  ws.onmessage({ data: JSON.stringify({ type: "peer-left", peerId: "p_gamma789" }) });
  assert.equal(host.getState().pendingPeers.length, 0);

  for (let i = 0; i < MAX_VIEWERS_PER_ROOM - 1; i++) {
    ws.onmessage({ data: JSON.stringify({ type: "peer-joined", peerId: `p_cap_${i}` }) });
  }
  assert.equal(host.getState().pendingPeers.length, MAX_VIEWERS_PER_ROOM - 1);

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

  const snapshotSubset = ["p_cap_0", "p_cap_1"];
  assert.equal(host.admitAllPending(snapshotSubset), 2);
  assert.equal(host.getState().pendingPeers.length, MAX_VIEWERS_PER_ROOM - 3);
  assert.equal(host.getState().pendingPeers.some((g) => g.peerId === "p_cap_2"), true);

  const beforeSwitchPc = pcCreatedCount;
  host.setApprovalMode("open");
  assert.equal(host.getState().approvalMode, "open");
  assert.equal(host.getState().pendingPeers.length, 0);
  assert.equal(pcCreatedCount, beforeSwitchPc + (MAX_VIEWERS_PER_ROOM - 3));
  host.stop();

  // 3. Behavioral test of createP2pViewerClient waiting_approval and denied transitions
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

  const stateCountAfterWait = viewerStates.length;
  vWs.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "approval-pending" } }) });
  assert.equal(viewerStates.length, stateCountAfterWait, "Repeated approval-pending must be a no-op");

  vWs.onmessage({ data: JSON.stringify({ type: "signal", from: "host", payload: { type: "approval-denied" } }) });
  await vPromise;
  assert.equal(vClient.getState().state, "denied");
  assert.equal(viewerStates.includes("waiting_approval") && viewerStates.includes("denied"), true);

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

  // 4. Static safety checks on sw.js, ide.html, preview_nav_controller.js, and live_share_*.js
  const swSrc = readPublicFile("sw.js");
  assert.ok(swSrc.includes('pathname === "/preview_nav.js"'), "sw.js must allowlist /preview_nav.js as a static shell asset");
  assert.ok(
    swSrc.includes("isNestedNav &&") &&
      swSrc.includes("isStaticShellPath(url.pathname, { failClosed: true })") &&
      swSrc.includes("isStaticShellPath(safePathname, { failClosed: true })"),
    "sw.js must block nested navigations and redirects to static IDE shell paths with fail-closed decode"
  );
  const swShellMatches = [...swSrc.matchAll(/pathname === "(\/[^"]+)"/g)].map((m) => m[1]);
  assert.ok(swShellMatches.length >= 35, "Expected full static shell path list in sw.js");
  for (const shellPath of swShellMatches) {
    assert.equal(
      normalizePreviewRouteInput(shellPath).ok,
      false,
      `preview_nav.js must stay in 100% parity with sw.js static shell path ${shellPath}`
    );
  }

  const ideHtml = readPublicFile("ide.html");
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

  const previewNavCtrlSrc = readPublicFile("__phx/ide/ui/preview_nav_controller.js");
  const shareStateSrc = readPublicFile("__phx/ide/share/live_share_state.js");
  const shareRenderSrc = readPublicFile("__phx/ide/share/live_share_render.js");
  const shareToolbarSrc = readPublicFile("__phx/ide/share/live_share_toolbar.js");
  assert.ok(
    shareStateSrc.includes('export const P2P_ACCESS_MODE_STORAGE_KEY = "phx_poc_p2p_access_mode"'),
    "live_share_state.js must persist guest access mode preference"
  );
  assert.ok(
    previewNavCtrlSrc.includes("const previewObservedHistories = new WeakSet()") &&
      previewNavCtrlSrc.includes("previewObservedHistories.has(hist)") &&
      shareStateSrc.includes("export const P2P_PENDING_ARM_DELAY_MS = 450") &&
      shareRenderSrc.includes("admitAllPending(snapshotIds)") &&
      shareToolbarSrc.includes('"Share (Open)"'),
    "Preview route observer and Live Share pending arm delay must stay intact"
  );
  const toastIdx = shareRenderSrc.indexOf("function makePendingGuestRow(");
  assert.ok(toastIdx > 0);
  const toastSlice = shareRenderSrc.slice(toastIdx, toastIdx + 5400);
  assert.equal(toastSlice.includes("innerHTML"), false, "Guest approval UI and knock toast must NEVER use innerHTML");
});

test("22.1 parseRepoImportSpec and buildGitArchiveUrl cover GitHub/GitLab formats, overrides, and reject SSRF/traversal", () => {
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
  assert.equal(buildGitArchiveUrl(ghTag, "/__git"), "/__git/github/owner/repo/tar.gz/v1.0.0");

  const ghSlashRef = parseRepoImportSpec("owner/repo@feat/foo");
  assert.equal(ghSlashRef.ref, "feat/foo");
  assert.equal(buildGitArchiveUrl(ghSlashRef, "/__git"), "/__git/github/owner/repo/tar.gz/feat/foo");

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
  assert.equal(glUrl.canonicalUrl, "https://gitlab.com/group/sub/repo/-/tree/main/apps/my_web");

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

  const longSpec = parseRepoImportSpec(
    "very-long-organization-name/extremely-long-repository-name/tree/main/apps/deeply_nested_web"
  );
  assert.match(longSpec.projectSlug, /^[a-z][a-z0-9_-]{0,40}$/);

  assert.equal(isLikelyRepoImportInput("owner/repo"), true);
  assert.equal(isLikelyRepoImportInput("owner/repo@v1.0.0"), true);
  assert.equal(isLikelyRepoImportInput("https://github.com/owner/repo"), true);
  assert.equal(isLikelyRepoImportInput("https://gitlab.com/group/repo"), true);
  assert.equal(isLikelyRepoImportInput("gitlab:group/repo"), true);
  assert.equal(isLikelyRepoImportInput("https://gist.githubusercontent.com/user/123/raw/app.exs"), false);
  assert.equal(isLikelyRepoImportInput("https://raw.githubusercontent.com/u/r/main/demo.exs"), false);
  assert.equal(isLikelyRepoImportInput("https://example.com/live.exs"), false);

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

test("22.2 extractTarGzArchive extracts PAX long paths, GNU LongName, sparse subdirs, detects Phoenix vs non-Phoenix, and blocks attacks and gzip bombs", async () => {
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
  assert.equal(res.skipped, 8);
  const rels = res.files.map((f) => f.relPath);
  assert.ok(rels.includes("mix.exs"));
  assert.ok(rels.includes(longPath.slice("phoenix-main/".length)));
  assert.ok(rels.includes("lib/my_app/gnu_long_named_module_file_over_normal_path_length_test_case.ex"));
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
  assert.deepEqual(subRes.files.map((f) => f.relPath).sort(), ["lib/my_web/router.ex", "mix.exs"]);
  await assert.rejects(() => extractTarGzArchive(umbrellaGz, { subdir: "apps/does_not_exist" }), /not found/i);

  // Pure Elixir library (non-Phoenix) and non-Elixir repo detection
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

  for (const evilPath of [
    "repo-main/../../etc/passwd",
    "/etc/passwd",
    "repo-main\\evil.ex",
    "repo-main/demo_dev.db",
    "repo-main/sub/app.db-wal",
  ]) {
    const evilGz = buildTarGz([{ name: evilPath, content: "evil" }]);
    await assert.rejects(() => extractTarGzArchive(evilGz), `Expected extractTarGzArchive to reject ${evilPath}`);
  }

  // Gzip bomb byte cap aborts immediately without OOM
  const bombPlain = Buffer.alloc(2 * 1024 * 1024, 0x41);
  const bombGz = new Uint8Array(zlib.gzipSync(bombPlain));
  assert.ok(bombGz.byteLength < 10000);
  await assert.rejects(() => extractTarGzArchive(bombGz, { maxTotalBytes: 256 * 1024 }), /decompressed size limit/i);

  // Single file size cap and maxFiles cap
  const bigFileGz = buildTarGz([{ name: "r/big.bin", content: new Uint8Array(2048) }]);
  await assert.rejects(() => extractTarGzArchive(bigFileGz, { maxFileBytes: 1024 }), /per-file limit/i);
  const manyGz = buildTarGz([
    { name: "r/a.txt", content: "a" },
    { name: "r/b.txt", content: "b" },
    { name: "r/c.txt", content: "c" },
  ]);
  await assert.rejects(() => extractTarGzArchive(manyGz, { maxFiles: 2 }), /maximum of 2 files/i);

  // fetchGitArchive enforces maxBytes cap and redirect error
  const tooBigBody = new Uint8Array(4096);
  await assert.rejects(
    () =>
      fetchGitArchive("/__git/github/a/b/tar.gz", {
        maxBytes: 1024,
        fetchImpl: async (_url, init) => {
          assert.equal(init.credentials, "omit");
          assert.equal(init.redirect, "error");
          return new Response(tooBigBody, { status: 200 });
        },
      }),
    /limit/i
  );
});

test("22.4 ?repo= static security, zero banned UI punctuation, and unmodified sw.js guard", () => {
  for (const rel of ["public/export_import.js", "public/workspace_db.js", "public/app.js", "public/ide.html"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(DOM_SINK_RE.test(src), false, `Forbidden DOM sink in ${rel}`);
  }
  for (const rel of ["public/export_import.js", "public/workspace_db.js", "public/ide.html"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(BANNED_UI_PUNCT_RE.test(src), false, `Forbidden banned punctuation in ${rel}`);
  }

  const ideHtml = readPublicFile("ide.html");
  assert.ok(ideHtml.includes('id="inp-import-url"'));
  assert.ok(ideHtml.includes('id="import-modal-title"'));
  const importModalMatch = /<div id="import-modal"[\s\S]*?<\/div>\s*<\/div>/.exec(ideHtml);
  assert.ok(importModalMatch, "Missing #import-modal in ide.html");
  const modalNoUrls = importModalMatch[0].replace(/https?:\/\/[^\s<"']*/g, "");
  assert.equal(modalNoUrls.includes(":"), false, "Found prose colon inside #import-modal");

  const appSrc = readPublicBundle("app.js");
  const importFlowSrc = readPublicFile("__phx/ide/import/external_import_flow.js");
  const trustUiSrc = readPublicFile("__phx/ide/import/trust_controls_ui.js");
  assert.ok(appSrc.includes("GIT_MIRROR_BASE"));
  assert.ok(appSrc.includes('bootSearchParams.get("repo")'));
  assert.ok(importFlowSrc.includes("Confirm Repository Import (?repo=)"));
  assert.ok(
    importFlowSrc.includes(
      "Not a Phoenix project, so Live Preview is unavailable. Opened Terminal so you can inspect or run it directly."
    )
  );
  assert.equal(BANNED_UI_PUNCT_RE.test(importFlowSrc), false, "Forbidden banned punctuation in external_import_flow.js");
  assert.equal(BANNED_UI_PUNCT_RE.test(trustUiSrc), false, "Forbidden banned punctuation in trust_controls_ui.js");

  const swSrc = readPublicFile("sw.js");
  assert.ok(swSrc.includes('pathname === "/export_import.js"'), "public/sw.js must keep /export_import.js in static shell allowlist");
});

test("22.8 MEDIUM-4 reloading tab after importing non-Phoenix repo skips Phoenix restart and opens Terminal", async () => {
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
        return {
          code: 0,
          stdout:
            "MODE=RESTORED\nMIX_CHANGED=1\nMIX_FILES_CHANGED=1\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\nAPP_BUILD_HIT=0\n",
          stderr: "",
        };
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

  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  assert.match(
    postBootSrc,
    /if \(initRes\?\.isNonPhoenixRepo\)[\s\S]{0,600}resetPreviewBusyOverlay\?\.\(\);[\s\S]{0,600}openOrFocusTerminal\?\.\(\)/
  );
});

test("22.9 MEDIUM-5 Phoenix umbrella root detection via apps/*/mix.exs and apps/*/lib/**/*.ex", async () => {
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

test("buildPlaygroundExs multi-file warning header, Share menu ordering, and split-brain-safe Demo app with reactions", () => {
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const taskCardSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "live", "task_card_component.ex"),
    "utf8"
  );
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
  const exportActionsSrc = readPublicFile("__phx/ide/import/export_actions.js");
  const exportImportSrc = readPublicBundle("export_import.js");

  // 1. buildPlaygroundExs prepends honest multi-file warning when project-local modules are referenced
  const demoExs = buildPlaygroundExs(homeLiveSrc);
  assert.ok(
    demoExs.startsWith("# Notice that this export contains only lib/demo_web/live/home_live.ex."),
    "buildPlaygroundExs must prepend warning banner for multi-file HomeLive"
  );
  assert.ok(
    demoExs.includes("Download Full Project (.zip)"),
    "buildPlaygroundExs warning banner must direct users to Download Full Project (.zip)"
  );
  assert.ok(demoExs.includes("PhoenixPlayground.start(live: DemoWeb.HomeLive)"));

  const standaloneSrc = `defmodule DemoWeb.HomeLive do\n  use Phoenix.LiveView\n  def render(assigns), do: ~H"<p>Hi</p>"\nend\n`;
  const standaloneExs = buildPlaygroundExs(standaloneSrc);
  assert.ok(
    standaloneExs.startsWith("Mix.install(["),
    "buildPlaygroundExs must omit multi-file warning for standalone DemoWeb.HomeLive"
  );
  assert.equal(standaloneExs.includes("Download Full Project (.zip)"), false);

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

  // 2. Share menu orders Download Full Project (.zip) above Export HomeLive Only (.exs) in export_actions.js
  const zipIdx = exportActionsSrc.indexOf('label: "Download Full Project (.zip)"');
  const exsIdx = exportActionsSrc.indexOf('label: "Export HomeLive Only (.exs)"');
  const reproIdx = exportActionsSrc.indexOf('label: "Share Bug Repro Link"');
  assert.ok(zipIdx > 0 && exsIdx > 0 && reproIdx > 0, "Share menu must expose zip, exs, and repro labels");
  assert.ok(zipIdx < exsIdx, "Download Full Project (.zip) must appear before Export HomeLive Only (.exs)");
  assert.ok(exportActionsSrc.includes('sub: "Complete Mix app, DB migrations, assets & config"'));
  assert.ok(exportActionsSrc.includes('sub: "Only home_live.ex (use .zip for multi-file or DB apps)"'));
  assert.ok(exportActionsSrc.includes('sub: "LiveView files only in URL hash, zero server"'));
  assert.ok(
    exportActionsSrc.includes(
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

  const taskComponentsSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "components", "task_components.ex"),
    "utf8"
  );
  const primaryProxySrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "primary_proxy.ex"), "utf8");

  // 7. HomeLive, TaskComponents, and TaskCardComponent integrate reactions and read-only partition state cleanly
  assert.ok(taskComponentsSrc.includes("Primary database unreachable. Showing last synced view (read-only until reconnected)."));
  assert.ok(homeLiveSrc.includes("<.partition_banner show={@db_partitioned} />"));
  assert.ok(homeLiveSrc.includes("def handle_info(:board_reconciled, socket)"));
  assert.ok(homeLiveSrc.includes("def handle_info({:toggle_reaction, id, emoji}, socket)"));
  assert.ok(homeLiveSrc.includes("BoardState.broadcast_from(self(), :reactions_updated)"));
  assert.ok(taskCardSrc.includes("Tasks.reactions()"));
  assert.ok(taskCardSrc.includes('aria-label="Choose a reaction"'));
  assert.ok(taskCardSrc.includes("read_only"));

  // 8. Zero banned punctuation in all modified Elixir and JS files
  for (const [label, src] of [
    ["home_live.ex", homeLiveSrc],
    ["task_card_component.ex", taskCardSrc],
    ["task_components.ex", taskComponentsSrc],
    ["tasks.ex", tasksSrc],
    ["primary_proxy.ex", primaryProxySrc],
    ["board_state.ex", boardStateSrc],
    ["router.ex", routerSrc],
    ["20261220000001_create_task_reactions.exs", reactionsMigSrc],
    ["20261222000001_create_board_counters.exs", countersMigSrc],
    ["export_import.js", exportImportSrc],
    ["export_actions.js", exportActionsSrc],
  ]) {
    assert.equal(BANNED_UI_PUNCT_RE.test(src), false, `${label} must contain zero banned punctuation`);
  }
});

test("W1 classifyPostApply full tier matrix for tag code sync", () => {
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
  assert.deepEqual(
    classifyPostApply(["README.md", "priv/static/a.js", "lib/demo/foo.ex", "config/prod.exs"]),
    { migrate: false, tier: "restart", fetchDeps: false }
  );
});

test("W3 OPFS persistence guard syncs only on persistent primary tab with matching bootGen", () => {
  let pressureCalls = 0;
  const syncedBatches = [];

  const resPrimary = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => true,
    myGen: 3,
    getBootGen: () => 3,
    touchedPaths: ["lib/demo_web/live/home_live.ex", "lib/old.ex"],
    onCheckStoragePressure: () => {
      pressureCalls += 1;
    },
    scheduleSyncToOpfs: (paths) => {
      syncedBatches.push(paths);
    },
  });
  assert.equal(resPrimary.synced, true);
  assert.equal(pressureCalls, 1);
  assert.deepEqual(syncedBatches, [["lib/demo_web/live/home_live.ex", "lib/old.ex"]]);

  pressureCalls = 0;
  syncedBatches.length = 0;
  const resSecondary = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => false,
    myGen: 3,
    getBootGen: () => 3,
    touchedPaths: ["lib/demo_web/live/home_live.ex"],
    onCheckStoragePressure: () => {
      pressureCalls += 1;
    },
    scheduleSyncToOpfs: (paths) => {
      syncedBatches.push(paths);
    },
  });
  assert.equal(resSecondary.synced, false);
  assert.equal(pressureCalls, 0);
  assert.equal(syncedBatches.length, 0);

  const resStaleGen = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => true,
    myGen: 3,
    getBootGen: () => 4,
    touchedPaths: ["lib/demo_web/live/home_live.ex"],
    onCheckStoragePressure: () => {
      pressureCalls += 1;
    },
    scheduleSyncToOpfs: (paths) => {
      syncedBatches.push(paths);
    },
  });
  assert.equal(resStaleGen.synced, false);
  assert.equal(pressureCalls, 0);
  assert.equal(syncedBatches.length, 0);

  const fileBusSrc = readPublicFile("__phx/ide/core/file_bus.js");
  const lifecycleSrc = readPublicFile("__phx/ide/vm/phoenix_lifecycle.js");
  const consoleBridgeSrc = readPublicFile("__phx/ide/share/cluster_console_bridge.js");
  const syncAdapterSrc = readPublicFile("__phx/ide/share/cluster_code_sync_adapter.js");
  const agentCtrlSrc = readPublicFile("__phx/ide/ai/agent_controller.js");
  const agentSrc = readPublicBundle("agent.js");

  assert.ok(fileBusSrc.includes("runWorkspaceExclusive"), "file_bus.js must define runWorkspaceExclusive");
  assert.ok(lifecycleSrc.includes("restartPhoenixServerUnlocked"), "phoenix_lifecycle.js must define restartPhoenixServerUnlocked");
  assert.ok(consoleBridgeSrc.includes("setCodeSyncVmAdapter"), "cluster_console_bridge.js must wire setCodeSyncVmAdapter");
  assert.ok(syncAdapterSrc.includes("applyOpfsGuardAfterCodeSync"), "cluster_code_sync_adapter.js must invoke applyOpfsGuardAfterCodeSync");
  assert.ok(
    fileBusSrc.includes("applyingRemoteCodeSync") && syncAdapterSrc.includes("fileBus.beginRemoteCodeSync()"),
    "file_bus.js and cluster_code_sync_adapter.js must guard local notifications with applyingRemoteCodeSync"
  );
  assert.ok(agentCtrlSrc.includes("flushLocalCodeSync"), "agent_controller.js must flush code sync on AI agent turn end");
  assert.ok(agentSrc.includes("onTurnEnd"), "agent.js must invoke onTurnEnd in finally");
});

test("W4 shouldMigrate policy for local_sqlite, local_pg, and shared_pg", () => {
  assert.equal(shouldMigrate({ dbEngine: "local_sqlite", isController: false, isLocalAuthor: false }), true);
  assert.equal(shouldMigrate({ dbEngine: "local_pg", isController: false, isLocalAuthor: false }), true);
  assert.equal(shouldMigrate({ dbEngine: "postgres", sharedDb: false, isController: false, isLocalAuthor: false }), true);
  assert.equal(shouldMigrate({ dbEngine: "shared_pg", sharedDb: false, isController: false, isLocalAuthor: false }), true);

  assert.equal(shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: false, isLocalAuthor: true }), true);
  assert.equal(shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: true, isLocalAuthor: false }), true);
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
  assert.equal(shouldMigrate({ dbEngine: "postgres", sharedDb: true, isController: false, isLocalAuthor: false }), false);
});

test("W6 atomic guest swap script preflight, rollback, chmod +x, GNU stat, and Pass 2 cluster code sync wiring", () => {
  const syncAdapterSrc = readPublicFile("__phx/ide/share/cluster_code_sync_adapter.js");
  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  const lifecycleSrc = readPublicFile("__phx/ide/vm/phoenix_lifecycle.js");
  const agentCtrlSrc = readPublicFile("__phx/ide/ai/agent_controller.js");
  const wdbSrc = readPublicBundle("workspace_db.js");
  const agentSrc = readPublicBundle("agent.js");

  // B-C1 VM_NOT_READY, BOOT_GEN_STALE, and stage cleanup
  assert.ok(syncAdapterSrc.includes('err.code = "VM_NOT_READY"'), "cluster_code_sync_adapter.js scanManifest must throw VM_NOT_READY");
  assert.ok(syncAdapterSrc.includes('err.code = "BOOT_GEN_STALE"'), "cluster_code_sync_adapter.js scanManifest must throw BOOT_GEN_STALE");
  assert.ok(postBootSrc.includes("rm -rf -- /workspace/.phx_sync_stage"), "post_boot_hydrate.js must clean leftover sync stage");

  // HIGH-3 / B-H4 / B-M5 / B-M6 atomic swap script checks
  assert.ok(syncAdapterSrc.includes("stat --printf \\'%s\\\\t%Y\\\\t%n\\\\n\\'"), "cluster_code_sync_adapter.js must use GNU stat --printf with real tabs");
  assert.ok(!syncAdapterSrc.includes("stat -c \\'%s\\\\t%Y\\'"), "cluster_code_sync_adapter.js must not use broken stat -c with backslash t");
  assert.ok(syncAdapterSrc.includes("rollback() {"), "atomic swap must define rollback()");
  assert.ok(syncAdapterSrc.includes("exit 41") && syncAdapterSrc.includes("exit 42"), "atomic swap must preflight directories and parent collisions");
  assert.ok(syncAdapterSrc.includes("rel/overlays/bin/*"), "atomic swap must preserve/set executable bit on bin scripts");
  const delLoopIdx = syncAdapterSrc.indexOf('done < "$ST/DELETES"', syncAdapterSrc.indexOf("rollback() {"));
  const movLoopIdx = syncAdapterSrc.indexOf('done < "$ST/MOVES"', syncAdapterSrc.indexOf("rollback() {"));
  assert.ok(delLoopIdx > 0 && movLoopIdx > delLoopIdx, "DELETES loop must execute before MOVES loop");

  // Execute the extracted atomic swap script from buildAtomicSwapScript under real /bin/sh
  const scriptBlockMatch = syncAdapterSrc.match(/function buildAtomicSwapScript\(stageDir, pathGuards\) \{\s*return \[([\s\S]*?)\]\.join\("\\n"\);/);
  assert.ok(scriptBlockMatch, "Could not locate buildAtomicSwapScript block in cluster_code_sync_adapter.js");
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-atomic-swap-"));
  try {
    const binDir = path.join(tmpRoot, "bin");
    fs.mkdirSync(binDir, { recursive: true });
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

    // Case 1 Preflight blocks directory in MOVES (exit 41) and leaves APP untouched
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

    // Case 2 Preflight blocks file parent collision NOT in DELETES (exit 42)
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

    // Case 3 DELETES before MOVES replaces file lib/foo with lib/foo/bar.ex, preserves +x, sets bin/+x, emits tabbed MTIME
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
    assert.equal(r3.status, 0, `DELETES-before-MOVES swap must succeed (${r3.stderr})`);
    assert.ok(r3.stdout.includes("PHX_SYNC_OK"));
    assert.equal(fs.readFileSync(path.join(app3, "lib", "foo", "bar.ex"), "utf8"), "hello\n");
    assert.ok((fs.statSync(path.join(app3, "custom.sh")).mode & 0o111) !== 0, "Existing executable bit must be preserved");
    assert.ok((fs.statSync(path.join(app3, "bin", "server")).mode & 0o111) !== 0, "bin/* must be marked executable");
    const mtimeLines = r3.stdout.split(/\r?\n/).filter((l) => l.startsWith("MTIME\t"));
    assert.equal(mtimeLines.length, 3, "Each moved file must emit a real tab-separated MTIME line");
    assert.equal(mtimeLines[0].split("\t").length, 4, "MTIME line must have 4 tab-separated fields");
    assert.equal(mtimeLines[0].split("\t")[3], "lib/foo/bar.ex");

    // Case 4 Mid-swap failure triggers rollback restoring deleted, modified, and removing added files
    const app4 = path.join(tmpRoot, "app4");
    const st4 = path.join(tmpRoot, "st4");
    fs.mkdirSync(path.join(app4, "lib"), { recursive: true });
    fs.writeFileSync(path.join(app4, "lib", "del.ex"), "original del");
    fs.writeFileSync(path.join(app4, "lib", "mod.ex"), "original mod");
    fs.mkdirSync(path.join(st4, "files", "lib"), { recursive: true });
    fs.writeFileSync(path.join(st4, "files", "lib", "mod.ex"), "new mod");
    fs.writeFileSync(path.join(st4, "files", "lib", "added.ex"), "new added");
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
  assert.ok(syncAdapterSrc.includes("MAX_SYNC_FILE_BYTES"), "cluster_code_sync_adapter.js must enforce MAX_SYNC_FILE_BYTES before reading file into memory");
  assert.ok(syncAdapterSrc.includes('[ ! -L "$1" ] && [ -f "$1" ]'), "readFileBytes must reject symlinks");

  // B-H3 workspace_db runMigrations and B-H2 suppressedLocalWritePaths and B-M7/B-M8/B-M10/B-M11
  assert.ok(wdbSrc.includes("function runMigrations("), "workspace_db.js must expose runMigrations");
  assert.ok(syncAdapterSrc.includes("wdb.runMigrations("), "cluster_code_sync_adapter.js must use wdb.runMigrations instead of raw mix ecto.migrate");
  assert.ok(!syncAdapterSrc.includes('execInVm("cd /workspace/app && mix ecto.migrate")'), "must not run unconfigured inline mix ecto.migrate");
  assert.ok(syncAdapterSrc.includes("suppressedLocalWritePaths"), "must buffer local write notifications during remote apply");
  assert.ok(lifecycleSrc.includes("queuedPhoenixRestart"), "phoenix_lifecycle.js must coalesce duplicate queued Phoenix restarts");
  assert.ok(syncAdapterSrc.includes('phoenixServerState === "ready"'), "must check phoenixServerState before recompile probe");
  assert.ok(syncAdapterSrc.includes("r.status === 502 || r.status === 503"), "must treat 502/503 as server-not-ready");
  assert.ok(!agentSrc.includes("await onTurnEnd()"), "agent.js must fire-and-forget onTurnEnd without blocking turn completion");
  assert.ok(
    agentCtrlSrc.includes("myGen !== ctx.state.bootGen || myTurnId !== ctx.state.agentTurnSeq"),
    "agent_controller.js onTurnEnd must guard bootGen and agentTurnSeq"
  );
});

test("25.2 Stage 3 Unified Live Share toolbar/modal wiring, zero dual-host conflict, ClipboardItem pre-WS resolve, and taint guard", () => {
  const appSrc = readPublicBundle("app.js");
  const htmlSrc = readPublicFile("ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const shareToolbarSrc = readPublicFile("__phx/ide/share/live_share_toolbar.js");
  const shareModalSrc = readPublicFile("__phx/ide/share/live_share_modal.js");
  const shareVaultSrc = readPublicFile("__phx/ide/share/live_share_vault_views.js");
  const shareRenderSrc = readPublicFile("__phx/ide/share/live_share_render.js");
  const shareStateSrc = readPublicFile("__phx/ide/share/live_share_state.js");
  const consoleBridgeSrc = readPublicFile("__phx/ide/share/cluster_console_bridge.js");
  const pgEnvSyncSrc = readPublicFile("__phx/ide/share/cluster_pg_env_sync.js");
  const trustPolicySrc = readPublicFile("__phx/ide/import/trust_policy_controller.js");
  const importFlowSrc = readPublicFile("__phx/ide/import/external_import_flow.js");
  const exportActionsSrc = readPublicFile("__phx/ide/import/export_actions.js");
  const chromeSrc = readPublicFile("__phx/ide/ui/workstation_chrome.js");
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");

  const consoleSrc = [
    "public/cluster_console.js",
    ...fs
      .readdirSync(path.join(ROOT, "public/__phx/cluster"))
      .filter((n) => /^(?:ui_helpers|console_|join_dialog)/.test(n) && n.endsWith(".js"))
      .map((n) => `public/__phx/cluster/${n}`),
  ]
    .map((f) => fs.readFileSync(path.join(ROOT, f), "utf8"))
    .join("\n");

  // 1. Dual-host port-4000 conflict eliminated with zero p2pHostInstance or getP2pSuite in app.js closure
  assert.equal(appSrc.includes("p2pHostInstance"), false, "app.js closure must not maintain separate p2pHostInstance");
  assert.equal(appSrc.includes("getP2pSuite"), false, "app.js closure must not load legacy getP2pSuite");
  assert.ok(consoleBridgeSrc.includes("deferBeamBootstrap: true"), "cluster_console_bridge.js must pass deferBeamBootstrap true");
  assert.ok(shareToolbarSrc.includes("mgr.stopSharing()"), "stopP2pShare must delegate to clusterManagerInstance.stopSharing()");
  assert.ok(shareToolbarSrc.includes("manager.resumeSignaling("), "live_share_toolbar.js must call non-destructive resumeSignaling");
  assert.ok(shareVaultSrc.includes("mgr.promoteClusterToPermanent("), "live_share_vault_views.js must support in-place promoteClusterToPermanent");
  assert.ok(shareRenderSrc.includes("clusterManagerInstance?.kickPeer("), "live_share_render.js must support per-guest kickPeer");

  // 2. ClipboardItem resolved from deterministic shareUrl BEFORE connectCluster WS RTT
  const startFnIdx = shareToolbarSrc.indexOf("async function startUnifiedLiveShare(");
  const startFnEnd = shareToolbarSrc.indexOf("async function quickStartP2pShareAndCopy(", startFnIdx);
  assert.ok(startFnIdx > 0 && startFnEnd > startFnIdx);
  const startFnSlice = shareToolbarSrc.slice(startFnIdx, startFnEnd);
  const resolveIdx = startFnSlice.indexOf("resolveClipboardUrl?.(shareUrl)");
  const connectIdx = startFnSlice.lastIndexOf("await manager.connectCluster(targetCid");
  assert.ok(resolveIdx > 0 && connectIdx > resolveIdx, "ClipboardItem must resolve deterministic shareUrl BEFORE connectCluster WS RTT");

  // 2b. Strict two-way binding, vaultProbeState known guard, DB/Worker guard, and cancelled lock cleanup
  assert.equal(startFnSlice.includes("!c.boundProjectSlug"), false, "startUnifiedLiveShare must require strict boundProjectSlug === slug");
  assert.ok(startFnSlice.includes("c.boundProjectSlug === slug"), "startUnifiedLiveShare must check strict c.boundProjectSlug === slug");
  assert.ok(startFnSlice.includes('vs.vaultProbeState === "known"'), "Stale preferredClusterId clearing must guard on vaultProbeState === known");
  assert.ok(
    startFnSlice.includes('activeRole === "db" || activeRole === "worker"'),
    "startUnifiedLiveShare must protect connected or connecting DB/Worker tabs"
  );
  assert.ok(
    startFnSlice.includes("isCancelled: () => myCancelGen !== ctx.state.p2pCancelGen"),
    "startUnifiedLiveShare must thread cancellation into acquireFirstAvailableNodeLock"
  );
  const openModalIdx = shareModalSrc.indexOf("async function openP2pShareModal(");
  const openModalSlice = shareModalSrc.slice(openModalIdx, openModalIdx + 1800);
  assert.ok(
    openModalSlice.includes("!curProj.isNonWebMember"),
    "openP2pShareModal autoStart must refuse disconnecting DB/Worker member tabs"
  );

  // 3. PG auto-advertise gated on liveNodeCount >= 2; onRealUserPersistAction tracks permanent clusters only
  assert.match(
    pgEnvSyncSrc,
    /liveNodeCount\s*>=\s*2\s*&&\s*st\.activeCluster\?\.role\s*===\s*"control"/,
    "PG auto-advertise must be gated on liveNodeCount >= 2"
  );
  assert.ok(consoleBridgeSrc.includes("knownPermanentClusterCount"), "onRealUserPersistAction must track permanent clusters only");

  // 4. External import taint guard stops share BEFORE locking vault and clears sessionStorage share IDs
  const policyIdx = trustPolicySrc.indexOf("async function applyImportTrustPolicy(");
  assert.ok(policyIdx > 0, "applyImportTrustPolicy must exist");
  const policySlice = trustPolicySrc.slice(policyIdx, policyIdx + 2200);
  assert.ok(policySlice.includes("trustStore.taintSession();"), "applyImportTrustPolicy must taint session when allowVault is false");
  assert.ok(policySlice.includes("clearTabShareClusterIds?.();"), "applyImportTrustPolicy must clear tab share cluster IDs");
  assert.ok(
    policySlice.indexOf("await ctx.actions.stopP2pShare?.({ closeModal: true });") <
      policySlice.indexOf("await lockAndClearClusterVault();"),
    "applyImportTrustPolicy must stop sharing BEFORE locking encrypted vault"
  );
  const confirmIdx = trustPolicySrc.indexOf("async function confirmUntrustedImport(");
  const confirmSlice = trustPolicySrc.slice(confirmIdx, confirmIdx + 1600);
  assert.ok(confirmSlice.includes("await applyImportTrustPolicy("), "confirmUntrustedImport must enforce applyImportTrustPolicy");

  const exsIdx = importFlowSrc.indexOf("async function importExsUrl(");
  const exsSlice = importFlowSrc.slice(exsIdx, exsIdx + 3600);
  assert.ok(exsSlice.includes("trustStore.taintSession();"), "importExsUrl must taint session");
  assert.ok(
    exsSlice.includes("workspaceDbInstance?.setPreferredClusterId?.(null)"),
    "importExsUrl must clear preferredClusterId on untrusted .exs import"
  );
  assert.ok(
    exsSlice.indexOf("await ctx.actions.stopP2pShare?.({ closeModal: true });") <
      exsSlice.indexOf("await ctx.actions.lockAndClearClusterVault?.();"),
    "importExsUrl must stop sharing BEFORE locking encrypted vault"
  );
  const reproIdx = importFlowSrc.indexOf('if (hash.startsWith("#repro="))');
  const reproSlice = importFlowSrc.slice(reproIdx, reproIdx + 1500);
  assert.ok(
    reproSlice.includes("workspaceDbInstance?.setPreferredClusterId?.(null)"),
    "#repro= import must clear preferredClusterId on untrusted import"
  );
  const clearTabIdx = shareStateSrc.indexOf("function clearTabShareClusterIds(");
  const clearTabSlice = shareStateSrc.slice(clearTabIdx, clearTabIdx + 2000);
  assert.ok(
    clearTabSlice.includes("mgr.deleteCluster(oldCid)"),
    "clearTabShareClusterIds must delete stale ephemeral RAM clusters"
  );

  // 5. Template switch stops sharing and clears phx_share_cluster_id_<slug>
  const tplIdx = chromeSrc.indexOf("async function applyProjectTemplate(");
  const tplSlice = chromeSrc.slice(tplIdx, tplIdx + 1200);
  assert.ok(tplSlice.includes("await ctx.actions.stopP2pShare?.({ closeModal: true });"), "applyProjectTemplate must stop sharing");
  assert.ok(tplSlice.includes("clearTabShareClusterIds?.("), "applyProjectTemplate must clear tab share cluster IDs");

  // 6. pagehide flushes synchronous stopSharing({ sync true }) and pageshow bfcache restores Share + Cluster UI
  assert.match(
    vmTeardownSrc,
    /ctx\.win\?\.addEventListener\("pagehide"[\s\S]{0,200}clusterManagerInstance\?\.stopSharing\?\.\(\{\s*sync:\s*true\s*\}\)/,
    "pagehide must flush synchronous clusterManagerInstance.stopSharing({ sync true })"
  );
  assert.match(
    vmTeardownSrc,
    /ctx\.win\?\.addEventListener\("pageshow"[\s\S]{0,360}renderP2pShareUi\?\.\(curClusterSt\);[\s\S]{0,120}clusterConsoleInstance\?\.updateState\(curClusterSt\);/,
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
  assert.ok(shareRenderSrc.includes('"Stop serving from this tab"'), "2+ node Stop button must say Stop serving from this tab");
  assert.equal(shareToolbarSrc.includes('"Live (member)"'), false, "Peer web tabs must display clean Live without member badge");
  assert.equal(shareRenderSrc.includes('"Live (member)"'), false, "Modal status must display clean Live without member badge");
  assert.ok(shareRenderSrc.includes('"Remove & reset link"'), "Open mode connected viewer action must say Remove & reset link");
  assert.match(
    exportActionsSrc,
    /value:\s*"p2p",\s*label:\s*"Live Preview",\s*sub:\s*"Temporary or permanent link and QR for this tab"/,
    "Share dropdown must use unified Live Preview label"
  );

  // 8. Quiet 1-node topbar, 4-view modal and fallback CSS classes exist and zero banned punctuation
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
  const shareModuleSrc = [shareToolbarSrc, shareModalSrc, shareVaultSrc, shareRenderSrc, shareStateSrc].join("\n");
  for (const [name, src] of [
    ["ide.html", htmlSrc],
    ["app.css", cssSrc],
    ["cluster_console.js", consoleSrc],
    ["ide/share modules", shareModuleSrc],
  ]) {
    assert.equal(BANNED_UI_PUNCT_RE.test(src), false, `${name} must contain zero banned punctuation`);
  }
});

test("26.4 Workspace Trust, Dedicated Sandbox Origin, and Audit Remediation Verification", async () => {
  const htmlSrc = readPublicFile("ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const appEntrySrc = readPublicFile("app.js");
  const appSrc = readPublicBundle("app.js");
  const wdbSrc = readPublicBundle("workspace_db.js");
  const runtimeEnvSrc = readPublicFile("__phx/ide/core/runtime_env.js");
  const trustStoreSrc = readPublicFile("__phx/ide/core/trust_store.js");
  const dbStoreSrc = readPublicFile("__phx/ide/core/db_store.js");
  const trustControlsSrc = readPublicFile("__phx/ide/import/trust_controls_ui.js");
  const trustPolicySrc = readPublicFile("__phx/ide/import/trust_policy_controller.js");
  const importFlowSrc = readPublicFile("__phx/ide/import/external_import_flow.js");
  const exportActionsSrc = readPublicFile("__phx/ide/import/export_actions.js");
  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  const bootHelpersSrc = readPublicFile("__phx/ide/vm/boot_helpers.js");
  const diskSpecsSrc = readPublicFile("__phx/ide/vm/disk_specs.js");
  const snapRestoreSrc = readPublicFile("__phx/ide/vm/snapshot_restore.js");
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");
  const opfsLockSrc = readPublicFile("__phx/ide/vm/opfs_lock.js");
  const opfsHandoffSrc = readPublicFile("__phx/ide/vm/opfs_handoff.js");
  const storageUiSrc = readPublicFile("__phx/ide/vm/storage_resilience_ui.js");
  const chromeSrc = readPublicFile("__phx/ide/ui/workstation_chrome.js");
  const modalsSrc = readPublicFile("__phx/ide/ui/workstation_modals.js");
  const aiDropdownsSrc = readPublicFile("__phx/ide/ai/ai_dropdowns.js");
  const aiModalSrc = readPublicFile("__phx/ide/ai/ai_settings_modal.js");
  const dbControlsSrc = readPublicFile("__phx/ide/ui/db_controls.js");

  const cmSrc = [
    "public/cluster_manager.js",
    ...fs
      .readdirSync(path.join(ROOT, "public/__phx/cluster"))
      .filter((n) => /^(?:node_lock|cert_renewer|signal_transport|policy_controller|enrollment_|manual_csr|manager_)/.test(n) && n.endsWith(".js"))
      .map((n) => `public/__phx/cluster/${n}`),
  ]
    .map((f) => fs.readFileSync(path.join(ROOT, f), "utf8"))
    .join("\n");

  // 1. #import-modal and #untrusted-import-modal deduplicated Trust UI slots, mounted DOM structure, honest disclosures, static inert, ARIA, zero banned punctuation, zero PQC jargon, zero XSS sinks
  const importStart = htmlSrc.indexOf('<div id="import-modal"');
  const untrustedStart = htmlSrc.indexOf('<div id="untrusted-import-modal"');
  const shareStart = htmlSrc.indexOf('<div id="p2p-share-modal"');
  assert.ok(importStart > 0 && untrustedStart > importStart && shareStart > untrustedStart);
  const importModalHtml = htmlSrc.slice(importStart, untrustedStart);
  const untrustedModalHtml = htmlSrc.slice(untrustedStart, shareStart);

  function createTrustMountHarness(prefix) {
    const byId = new Map();
    function makeEl(tag) {
      const attrs = new Map();
      const classes = new Set();
      const listeners = new Map();
      const children = [];
      let idVal = "";
      let classNameVal = "";
      const node = {
        tagName: String(tag).toUpperCase(),
        children,
        textContent: "",
        checked: false,
        disabled: false,
        inert: false,
        type: "",
        name: "",
        value: "",
        htmlFor: "",
        get id() {
          return idVal;
        },
        set id(v) {
          idVal = String(v || "");
          if (idVal) byId.set(idVal, node);
        },
        get className() {
          return classNameVal;
        },
        set className(v) {
          classNameVal = String(v || "");
          classes.clear();
          for (const tok of classNameVal.split(/\s+/).filter(Boolean)) classes.add(tok);
        },
        classList: {
          add: (...cs) => cs.forEach((c) => classes.add(c)),
          remove: (...cs) => cs.forEach((c) => classes.delete(c)),
          contains: (c) => classes.has(c),
          toggle: (c, force) => {
            const on = force === undefined ? !classes.has(c) : Boolean(force);
            if (on) classes.add(c);
            else classes.delete(c);
            return on;
          },
        },
        setAttribute(k, v) {
          const val = String(v);
          attrs.set(k, val);
          if (k === "id") node.id = val;
          if (k === "class") node.className = val;
        },
        getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
        hasAttribute: (k) => attrs.has(k),
        addEventListener(ev, fn) {
          if (!listeners.has(ev)) listeners.set(ev, []);
          listeners.get(ev).push(fn);
        },
        appendChild(child) {
          children.push(child);
          return child;
        },
        replaceChildren(...items) {
          children.length = 0;
          children.push(...items);
        },
        querySelector(sel) {
          const m = sel.match(/^\[data-trust-card="([^"]+)"\]$/);
          if (!m) return null;
          const stack = [...children];
          while (stack.length) {
            const cur = stack.shift();
            if (cur.getAttribute?.("data-trust-card") === m[1]) return cur;
            if (Array.isArray(cur.children)) stack.push(...cur.children);
          }
          return null;
        },
      };
      return node;
    }
    const doc = { createElement: makeEl, getElementById: (id) => byId.get(id) || null };
    const modal = makeEl("div");
    modal.id = prefix === "import" ? "import-modal" : "untrusted-import-modal";
    const slot = makeEl("div");
    slot.id = `${prefix}-trust-controls-slot`;
    slot.setAttribute("data-trust-controls", prefix);
    const confirmBtn = makeEl("button");
    confirmBtn.id = prefix === "import" ? "btn-import-confirm" : "btn-untrusted-import-confirm";
    modal.appendChild(slot);
    modal.appendChild(confirmBtn);
    const trustStore = createTrustStore({ isDedicatedSandboxOrigin: false, configuredPrimaryOrigin: "https://phx.page" });
    const ctx = {
      doc,
      win: null,
      $: (id) => byId.get(id) || null,
      stores: {
        runtimeEnv: {
          IS_DEDICATED_SANDBOX_ORIGIN: false,
          CONFIGURED_PRIMARY_ORIGIN: "https://phx.page",
          CURRENT_HOST: "phx.page",
          getCrossOriginSandboxBase: () => "https://sandbox.phx.page",
        },
        trustStore,
      },
      actions: {},
    };
    const controls = createTrustControlsUi(ctx);
    controls.bindTrustControls(prefix);
    return { slot, refs: controls.getTrustControlRefs(prefix), byId };
  }

  function collectText(node, out = []) {
    if (node.textContent) out.push(node.textContent);
    for (const c of node.children || []) collectText(c, out);
    return out;
  }

  for (const [label, prefix, slice] of [
    ["#import-modal", "import", importModalHtml],
    ["#untrusted-import-modal", "untrusted", untrustedModalHtml],
  ]) {
    assert.ok(slice.includes("trust-modal-card"), `${label} must include trust-modal-card`);
    assert.ok(
      slice.includes(`id="${prefix}-trust-controls-slot" data-trust-controls="${prefix}"`),
      `${label} must include deduplicated trust controls mount slot`
    );
    assert.equal(
      slice.includes("trust-mode-group"),
      false,
      `${label} must not duplicate static trust-mode-group markup in ide.html`
    );
    assert.ok(slice.includes("Run in sandbox"), `${label} must include Run in sandbox CTA`);
    assert.equal(BANNED_UI_PUNCT_RE.test(slice), false, `${label} must contain zero banned punctuation`);
    const sliceNoUrls = slice.replace(/https?:\/\/[^\s<"']*/g, "");
    assert.equal(sliceNoUrls.includes(":"), false, `${label} must contain zero prose colons`);
    assert.equal(
      /\b(?:ML-DSA|MLKEM|ML-KEM|CNSA|X25519|PQC|Post-Quantum|AES-256-GCM)\b/i.test(slice),
      false,
      `${label} must contain zero PQC jargon`
    );

    const { slot, refs, byId } = createTrustMountHarness(prefix);
    assert.ok(refs.sandboxRadio && refs.trustRadio && refs.permsPanel, `${label} mounted refs must resolve`);
    assert.equal(refs.sandboxRadio.getAttribute("name"), `${prefix}-trust-mode`);
    assert.equal(refs.sandboxRadio.getAttribute("value"), "sandbox");
    assert.equal(refs.sandboxRadio.checked, true);
    assert.equal(refs.trustRadio.getAttribute("name"), `${prefix}-trust-mode`);
    assert.equal(refs.trustRadio.getAttribute("value"), "trust");
    assert.equal(refs.trustRadio.getAttribute("aria-expanded"), "false");
    assert.equal(refs.trustRadio.getAttribute("aria-controls"), `${prefix}-trust-perms-panel`);
    assert.equal(refs.permsPanel.classList.contains("is-collapsed"), true);
    assert.equal(refs.permsPanel.getAttribute("aria-hidden"), "true");
    assert.equal(refs.permsPanel.inert, true);
    assert.equal(refs.storageCheckbox.checked, true);
    assert.equal(refs.apiKeysCheckbox.checked, false, `${label} apiKeys checkbox must default unchecked`);
    assert.equal(refs.vaultCheckbox.checked, false, `${label} vault checkbox must default unchecked`);
    for (const reqId of [
      `${prefix}-trust-sandbox`,
      `${prefix}-trust-sandbox-desc`,
      `${prefix}-trust-project`,
      `${prefix}-trust-project-desc`,
      `${prefix}-trust-perms-panel`,
      `${prefix}-perm-row-storage`,
      `${prefix}-perm-storage`,
      `${prefix}-perm-storage-help`,
      `${prefix}-perm-row-apikeys`,
      `${prefix}-perm-apikeys`,
      `${prefix}-perm-apikeys-help`,
      `${prefix}-perm-row-vault`,
      `${prefix}-perm-vault`,
      `${prefix}-perm-vault-help`,
    ]) {
      assert.ok(byId.has(reqId), `${label} mounted DOM must include #${reqId}`);
    }
    const mountedCopy = collectText(slot).join(" ");
    for (const copyToken of [
      "Isolated sandbox",
      "Recommended",
      "Opens in an isolated sandbox origin (sandbox.phx.page) with a temporary VM. Your saved projects, databases, API keys, and browser vault on phx.page cannot be accessed.",
      "Trust this project",
      "Runs directly on this origin (phx.page) where your workspace and browser storage live. Only trust code you wrote or audited.",
      "Permissions",
      "Workspace storage and databases",
      "Mounts your persistent /data disk (saved projects, SQLite files, and PostgreSQL 17 databases).",
      "Keep AI API keys",
      "Keep your in-memory AI provider keys active in this tab.",
      "Allow saved permanent links (Vault)",
      "Allow unlocking your encrypted browser vault in this tab.",
      "Trusted imports run directly on this origin. Only trust repositories you wrote or audited.",
    ]) {
      assert.ok(mountedCopy.includes(copyToken), `${label} mounted copy must include ${copyToken}`);
    }
    assert.equal(BANNED_UI_PUNCT_RE.test(mountedCopy), false, `${label} mounted copy must contain zero banned punctuation`);
    assert.equal(mountedCopy.includes(":"), false, `${label} mounted copy must contain zero prose colons`);
    assert.equal(
      /\b(?:ML-DSA|MLKEM|ML-KEM|CNSA|X25519|PQC|Post-Quantum|AES-256-GCM)\b/i.test(mountedCopy),
      false,
      `${label} mounted copy must contain zero PQC jargon`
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
  assert.equal(forbiddenSink.test(appSrc), false, "app.js closure must have zero XSS sinks");
  assert.equal(BANNED_UI_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(BANNED_UI_PUNCT_RE.test(cssSrc), false, "app.css must contain zero banned punctuation");
  assert.equal(/\b(?:ML-DSA|MLKEM|ML-KEM|CNSA|PQC|Post-Quantum)\b/i.test(htmlSrc), false, "ide.html must contain zero PQC jargon");

  // 2. Dedicated sandbox origin detection, millisecond-0 lockdown and storage scrubbing, and cross-origin handoff (BLOCKER-1)
  assert.ok(
    runtimeEnvSrc.includes(
      'const isDedicatedSandboxOrigin = Boolean(\n    runtimeCfg.isSandboxOrigin === true || /^sandbox(?:-staging)?\\.phx\\.page$/i.test(currentHost)\n  );'
    ),
    "runtime_env.js must detect isDedicatedSandboxOrigin from runtime config or hostname"
  );
  assert.ok(runtimeEnvSrc.includes("const configuredSandboxOrigin = isLocalDevHost"), "runtime_env.js must compute configuredSandboxOrigin with null on local dev");
  assert.ok(runtimeEnvSrc.includes("const configuredPrimaryOrigin ="), "runtime_env.js must compute configuredPrimaryOrigin");
  assert.ok(
    runtimeEnvSrc.includes("win.localStorage?.clear?.();") &&
      runtimeEnvSrc.includes("win.sessionStorage?.getItem?.(SW_CLAIM_RELOAD_KEY)") &&
      runtimeEnvSrc.includes("win.sessionStorage?.clear?.();"),
    "runtime_env.js must scrub localStorage and sessionStorage at millisecond 0 while preserving SW reload-loop guard"
  );
  assert.ok(
    trustStoreSrc.includes("sandboxStorageLocked: dedicated,") &&
      trustStoreSrc.includes("sessionTaintedByUntrustedImport: dedicated,") &&
      trustStoreSrc.includes("apiKeysLockedByUntrusted: dedicated,"),
    "trust_store.js must lock all 3 monotonic isolation flags at millisecond 0 on dedicated sandbox origin"
  );
  assert.ok(
    trustControlsSrc.includes('const openedWin = ctx.win?.open?.("", "_blank") || null;') &&
      trustControlsSrc.includes("openedWin.opener = null;") &&
      trustControlsSrc.includes("openedWin.location.replace(sandboxUrl);") &&
      !trustControlsSrc.includes('window.open(sandboxUrl, "_blank", "noopener")'),
    "#import-modal sandbox handoff must detect popup blocking safely without hijacking the primary tab"
  );
  assert.ok(
    importFlowSrc.includes('link.rel = "noopener noreferrer";') &&
      importFlowSrc.includes('link.textContent = "Open in isolated sandbox";'),
    "#import-modal must show a clickable fallback sandbox link if popup is blocked instead of navigating primary tab away"
  );
  assert.ok(
    trustControlsSrc.includes('for (const key of ["repo", "ref", "subdir", "url"])') &&
      trustControlsSrc.includes('rawHash.startsWith("#repro=")'),
    "buildDedicatedSandboxUrlFromCurrentLocation must strictly allowlist import query params and #repro= hash"
  );
  const confirmUntrustedIdx = trustPolicySrc.indexOf("async function confirmUntrustedImport()");
  const confirmUntrustedSlice = trustPolicySrc.slice(confirmUntrustedIdx, confirmUntrustedIdx + 1200);
  assert.ok(
    confirmUntrustedSlice.includes('if (policy.mode === "sandbox" || !policy.allowStorage)') &&
      confirmUntrustedSlice.includes("const sandboxUrl = controls.buildDedicatedSandboxUrlFromCurrentLocation(ctx.win?.location);") &&
      confirmUntrustedSlice.includes("ctx.win?.location?.replace(sandboxUrl);"),
    "confirmUntrustedImport must hand off any sandbox or !allowStorage selection via location.replace(sandboxUrl)"
  );
  assert.ok(
    trustStoreSrc.includes(
      "Isolated sandbox origin. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed."
    ),
    "Dedicated sandbox origin must display exact sandbox origin banner copy using primaryHost"
  );
  assert.ok(
    trustStoreSrc.includes('buttonText: "Open my workspace"') &&
      opfsLockSrc.includes("ctx.win?.location?.assign(`${CONFIGURED_PRIMARY_ORIGIN}/`);"),
    "Dedicated sandbox origin banner must link Open my workspace to CONFIGURED_PRIMARY_ORIGIN + /"
  );
  assert.ok(
    trustStoreSrc.includes("const effectiveAllowApiKeys = Boolean(\n      effectiveAllowStorage && allowApiKeys && !state.apiKeysLockedByUntrusted\n    );"),
    "trust_store.js must couple effectiveAllowApiKeys to effectiveAllowStorage"
  );
  assert.ok(
    trustControlsSrc.includes("Local dev mode runs the temporary VM in this origin."),
    "Local dev fallback must show honest in-origin disclosure"
  );

  // 3. bootPreset enforces effectiveForceTemporary, Opus I1 ephemeral disk name, and HIGH-2 llmProxy detach
  assert.match(
    postBootSrc,
    /const effectiveForceTemporary = Boolean\(\s*forceTemporary \|\| trustStore\.isSandboxLocked\(\) \|\| IS_DEDICATED_SANDBOX_ORIGIN\s*\);/,
    "bootPreset must enforce effectiveForceTemporary for sandboxStorageLocked and IS_DEDICATED_SANDBOX_ORIGIN"
  );
  assert.match(
    bootHelpersSrc,
    /const usePersistentOpfsDisk =\s*!shouldBootTemporary &&\s*!trustStore\.isSandboxLocked\(\) &&\s*!runtimeEnv\.IS_DEDICATED_SANDBOX_ORIGIN/,
    "acquireBootOpfsOwnership must forbid persistent OPFS disk when temporary or sandboxed"
  );
  assert.match(
    diskSpecsSrc,
    /const usePgPreboot = Boolean\(\s*usePersistentOpfsDisk\s*&&\s*!effectiveForceTemporary\s*&&\s*!sandboxStorageLocked/,
    "resolveBootPresetConfig must forbid usePgPreboot when effectiveForceTemporary or sandboxStorageLocked"
  );
  assert.ok(
    diskSpecsSrc.includes('export const EPHEMERAL_DATA_DISK_NAME = "phx_poc_sandbox_ephemeral";') &&
      diskSpecsSrc.includes("name: EPHEMERAL_DATA_DISK_NAME,"),
    "Opus I1 buildBootDiskSpecs must ALWAYS use phx_poc_sandbox_ephemeral whenever !usePersistentOpfsDisk"
  );
  assert.ok(
    snapRestoreSrc.includes("if (ctx.isLlmProxyDisabled()) {\n    ctx.actions.detachLlmProxy?.();\n  } else {\n    ctx.state.llmProxy = attachLlmProxy("),
    "HIGH-2 attachVmProxies must not attach llmProxy when sandboxed or API keys are locked"
  );
  const getProvIdx = aiDropdownsSrc.indexOf("function getProviderConfig(provider)");
  const getProvSlice = aiDropdownsSrc.slice(getProvIdx, getProvIdx + 260);
  assert.ok(
    getProvSlice.includes('if (ctx.isLlmProxyDisabled()) {\n      return { apiKey: null, baseUrl: null, apiFormat: "openai_chat" };\n    }'),
    "HIGH-2 getProviderConfig must return null credentials when llmProxy is disabled"
  );
  assert.ok(
    vmTeardownSrc.includes("if (!storageStore.getState().opfsReleasedOnPagehide || trustStore.isSandboxLocked()) return;"),
    "pageshow bfcache restore must not escalate a sandboxed tab back to OPFS"
  );

  // 4. HIGH-1 Local folder mount blocked across buildProjectMenuOptions, projectMenuDropdown, openMountModal, and btnMountConfirm
  const projMenuIdx = chromeSrc.indexOf("function buildProjectMenuOptions()");
  const projMenuSlice = chromeSrc.slice(projMenuIdx);
  assert.ok(
    projMenuSlice.includes('if (!isSandboxed) {\n      options.push({\n        value: "mount-local"'),
    "HIGH-1 buildProjectMenuOptions must omit mount-local when sandboxed"
  );
  assert.ok(
    projMenuSlice.includes('else if (act === "mount-local") {\n          if (ctx.isSandboxLocked())'),
    "HIGH-1 projectMenuDropdown onChange must block mount-local when sandboxed"
  );
  const mountConfirmIdx = modalsSrc.indexOf('btnMountConfirm?.addEventListener("click"');
  const mountConfirmSlice = modalsSrc.slice(mountConfirmIdx, mountConfirmIdx + 1900);
  const mountGuardCount = (mountConfirmSlice.match(/ctx\.isSandboxLocked\(\)/g) || []).length;
  assert.ok(
    mountGuardCount >= 4,
    `HIGH-1 btnMountConfirm must re-check sandbox lock at entry, after showDirectoryPicker, before vm.mount, and after vm.mount (found ${mountGuardCount})`
  );

  // 5. HIGH-2 saveAiSettingsModal rejects key entry once locked
  const saveAiIdx = aiModalSrc.indexOf("function saveAiSettingsModal()");
  const saveAiEnd = aiModalSrc.indexOf('els.btnToggleKey?.addEventListener("click"', saveAiIdx);
  const saveAiSlice = aiModalSrc.slice(saveAiIdx, saveAiEnd);
  assert.ok(
    saveAiSlice.includes("if (modalDraftKey && ctx.isApiKeysLocked())") &&
      saveAiSlice.includes("if (modalDraftKey && !ctx.isApiKeysLocked())"),
    "HIGH-2 saveAiSettingsModal must reject key entry while API keys are locked"
  );

  // 6. MEDIUM-2 claimOpfsStorageHere race guards + banner and badge copy
  const claimGuards = (opfsHandoffSrc.match(/trustStore\.isSandboxLocked\(\) \|\| IS_DEDICATED_SANDBOX_ORIGIN/g) || []).length;
  assert.ok(
    claimGuards >= 6 && opfsHandoffSrc.includes("if (lockRes.acquired) releaseOpfsLock();"),
    `MEDIUM-2 opfs_handoff.js must re-check sandbox lock before and after awaits and release acquired lock (found ${claimGuards} guards)`
  );
  const bannerIdx = opfsLockSrc.indexOf("function showTempStorageBanner(");
  const bannerSlice = opfsLockSrc.slice(bannerIdx, bannerIdx + 900);
  assert.ok(
    bannerSlice.includes('mode === "sandbox"') && bannerSlice.includes("const copy = trustStore.getSandboxUiCopy();"),
    "showTempStorageBanner must use dynamic truthful sandbox copy"
  );
  assert.ok(bannerSlice.includes('if (btnDismiss) btnDismiss.classList.add("hidden");'), "sandbox banner must hide Keep temporary button");
  assert.ok(
    opfsLockSrc.includes("loc.assign(loc.origin + loc.pathname);"),
    "Reload into my workspace must navigate to clean origin + pathname"
  );
  const badgeIdx = storageUiSrc.indexOf("function syncStorageBadge()");
  const badgeEnd = storageUiSrc.indexOf("function updateStoragePill()", badgeIdx);
  const badgeSlice = storageUiSrc.slice(badgeIdx, badgeEnd);
  assert.ok(badgeSlice.includes("if (isSandboxed)"), "syncStorageBadge must support sandbox mode");
  assert.ok(badgeSlice.includes('storageLabel.textContent = "Sandbox";'), "syncStorageBadge must display Sandbox label");
  assert.ok(badgeSlice.includes('btnStorageClaim.classList.add("hidden");'), "syncStorageBadge must hide Claim button in sandbox mode");

  // 7. Cold ?url= / ?repo= / #repro= boots temporary before user decision, Cancel strips ?join= too, dynamic isColdUrlBoot, direct dedicated sandbox import
  const initIdx = appEntrySrc.indexOf("async function init()");
  const initSlice = appEntrySrc.slice(initIdx);
  assert.ok(
    initSlice.includes("const pendingUrlImport = actions.detectPendingExternalUrlImport?.(window.location)"),
    "init must detect pending external URL import before first bootPreset"
  );
  assert.ok(
    initSlice.includes("const bootTemp = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || hasPendingExternalUrlImport);") &&
      initSlice.includes("forceTemporary: bootTemp,"),
    "init must boot with forceTemporary true on dedicated sandbox origin or pending external URL import"
  );
  const stripIdx = exportActionsSrc.indexOf("function stripExternalImportUrlParams()");
  const stripSlice = exportActionsSrc.slice(stripIdx, stripIdx + 700);
  for (const param of ['"url"', '"repo"', '"ref"', '"subdir"', '"join"', '"role"', '"variant"', '"label"']) {
    assert.ok(stripSlice.includes(`clean.searchParams.delete(${param});`), `RT LOW-4 stripExternalImportUrlParams must delete ${param}`);
  }
  assert.ok(stripSlice.includes('clean.hash.startsWith("#ek=")'), "RT LOW-4 stripExternalImportUrlParams must strip #ek=");
  const maybeImportIdx = importFlowSrc.indexOf("async function maybeImportFromUrlOrHash(");
  const maybeImportEnd = importFlowSrc.indexOf("async function prepareModalExternalImport(", maybeImportIdx);
  const maybeImportSlice = importFlowSrc.slice(maybeImportIdx, maybeImportEnd);
  assert.ok(
    maybeImportSlice.includes("const isColdUrlBoot = Boolean(trustStore.getState().pendingColdExternalUrlBoot);"),
    "RT LOW-3 maybeImportFromUrlOrHash must compute dynamic isColdUrlBoot"
  );
  assert.equal(maybeImportSlice.includes("isColdUrlBoot: true"), false, "RT LOW-3 maybeImportFromUrlOrHash must not hardcode isColdUrlBoot true");
  assert.ok(
    maybeImportSlice.includes("if (isDedicated) {\n          await runDirectDedicatedSandboxImport("),
    "Dedicated sandbox origin must proceed directly into sterile sandbox import"
  );

  const cancelIdx = trustPolicySrc.indexOf("function cancelUntrustedImport(");
  const cancelEnd = trustPolicySrc.indexOf("async function confirmUntrustedImport(", cancelIdx);
  const cancelSlice = trustPolicySrc.slice(cancelIdx, cancelEnd);
  assert.ok(cancelSlice.includes("stripExternalImportUrlParams?.();"), "cancelUntrustedImport must strip external URL params");
  assert.match(
    cancelSlice,
    /bootPreset\?\.\(ctx\.state\.currentPresetKey \|\| "4c-1g",\s*\{\s*forceTemporary:\s*false,\s*skipDirtyConfirm:\s*true,\s*\}\)/,
    "cancelUntrustedImport must reboot cleanly into persistent storage after cold URL boot cancel"
  );

  // 8. phx_poc_last_db_engine NOT written while sandboxStorageLocked or !opfsMountedInVm
  assert.ok(
    dbStoreSrc.includes("if (sandboxStorageLocked || !opfsMountedInVm) return false;"),
    "dbStore.persistLastDbEngine must refuse writing phx_poc_last_db_engine when sandboxed or OPFS unmounted"
  );
  assert.ok(postBootSrc.includes("dbStore.persistLastDbEngine("), "post_boot_hydrate.js must delegate to dbStore.persistLastDbEngine");
  assert.ok(dbControlsSrc.includes("dbStore.persistLastDbEngine("), "db_controls.js must delegate to dbStore.persistLastDbEngine");
  assert.equal(
    appSrc.includes('writePref("phx_poc_last_db_engine"'),
    false,
    "Zero raw writePref('phx_poc_last_db_engine') bypasses may exist outside db_store.js"
  );

  // 9. #import-modal error handling, applyImportTrustPolicy, and modal focus
  const importConfirmIdx = importFlowSrc.indexOf('btnImportConfirm?.addEventListener("click"');
  const importConfirmSlice = importFlowSrc.slice(importConfirmIdx, importConfirmIdx + 1700);
  assert.equal(importConfirmSlice.includes("showUntrustedImportConfirmation"), false, "#import-modal must not open a second confirmation modal");
  assert.ok(
    importConfirmSlice.includes("let trackBootGenForImport = false;") &&
      importConfirmSlice.includes("if (trackBootGenForImport && activeGen !== ctx.state.bootGen) return;"),
    "RT LOW-1 btnImportConfirm must not swallow errors when bootGen advances during applyImportTrustPolicy"
  );
  const trustFnIdx = trustPolicySrc.indexOf("async function applyImportTrustPolicy(");
  const trustFnEnd = trustPolicySrc.indexOf("function showUntrustedImportConfirmation(", trustFnIdx);
  const trustFnSlice = trustPolicySrc.slice(trustFnIdx, trustFnEnd);
  assert.ok(trustFnSlice.includes("await ctx.actions.unmountLocalFolder?.("), "applyImportTrustPolicy must always unmount local folder");
  assert.ok(
    trustStoreSrc.includes("const effectiveAllowVault = Boolean(\n      effectiveAllowStorage && allowVault && !state.sessionTaintedByUntrustedImport\n    );"),
    "MEDIUM-1 effectiveAllowVault must require effectiveAllowStorage"
  );
  assert.ok(
    trustFnSlice.includes("trustStore.lockApiKeys();") && trustFnSlice.includes("ctx.actions.detachLlmProxy?.();"),
    "HIGH-2 applyImportTrustPolicy must monotonically lock API keys and detach llmProxy"
  );
  assert.ok(trustFnSlice.includes("ctx.actions.closeDbConfirmModal?.({ restoreFocus: false });"), "MEDIUM-2 entering sandbox mode must close #db-confirm-modal");
  assert.ok(trustFnSlice.includes("trustStore.lockSandboxStorage();"), "applyImportTrustPolicy must lock sandboxStorageLocked when !allowStorage");
  assert.ok(
    trustFnSlice.includes("Workspace storage is in use by another tab. Imported into temporary memory instead."),
    "Opus M2 + RT LOW-2 Cold Trust + Storage fallback must warn clearly when another tab holds OPFS"
  );
  const showUntrustedIdx = trustPolicySrc.indexOf("function showUntrustedImportConfirmation(");
  const showUntrustedEnd = trustPolicySrc.indexOf("function cancelUntrustedImport(", showUntrustedIdx);
  const showUntrustedSlice = trustPolicySrc.slice(showUntrustedIdx, showUntrustedEnd);
  assert.ok(
    showUntrustedSlice.includes("(refs.sandboxRadio || btnUntrustedImportConfirm)?.focus();"),
    "Opus L5 showUntrustedImportConfirmation must move keyboard focus into #untrusted-import-modal"
  );

  // 10. Non-escalation rules in UI and JS policy reader
  assert.ok(trustControlsSrc.includes('refs.trustRadio?.setAttribute("aria-expanded", isTrust ? "true" : "false");'), "Opus L4 syncTrustControlsUi must toggle aria-expanded");
  assert.ok(trustControlsSrc.includes("const apiKeysLocked = Boolean("), "HIGH-2 syncTrustControlsUi must disable apiKeysCheckbox once locked");
  assert.ok(trustControlsSrc.includes("!storageEnabled"), "MEDIUM-1 syncTrustControlsUi must uncheck and disable Vault when Storage is unchecked");
  assert.ok(
    trustControlsSrc.includes("trustStore.normalizeRequestedPolicy({"),
    "MEDIUM-1 readTrustPolicyFromControls must enforce coupled storage/key/vault normalization via trustStore"
  );
  assert.equal(BANNED_UI_PUNCT_RE.test(trustControlsSrc + trustPolicySrc), false, "Trust helpers must contain zero banned punctuation");

  // 11. Opus M3 scrub leftover PQC jargon from user-facing logs/status/errors in cluster_manager.js
  for (const forbiddenPqcLog of [
    "Created ML-DSA-87 cluster",
    "signed ML-DSA-87 cert",
    "Generating local ML-DSA-87 node keypair",
    "Running MLKEM1024-P384 and ML-DSA-87 handshake",
    "before PQC handshake completed",
    "authenticated PQC handshake transcript",
    "Invalid ML-DSA-87 public key length",
  ]) {
    assert.equal(cmSrc.includes(forbiddenPqcLog), false, `Opus M3 cluster_manager.js must not contain user-facing PQC jargon (${forbiddenPqcLog})`);
  }
  assert.ok(cmSrc.includes("Created cluster "), "cluster_manager.js must emit clean cluster creation log");
  assert.ok(cmSrc.includes('"Generating node key"'), "cluster_manager.js must emit clean node key status");
  assert.ok(cmSrc.includes('"Securing connection"'), "cluster_manager.js must emit clean handshake status");

  // 12. Behavioral verification workspace_db.js startPostgres works in sandbox mode (!opfsMounted) on ephemeral RAM /data and NEVER touches /dev/wdd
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
  assert.equal(
    wdbSrc.includes("/dev/wdd") &&
      wdbSrc.slice(wdbSrc.indexOf("async function _startPostgresInternal"), wdbSrc.indexOf("async function _stopPostgresInternal")).includes("/dev/wdd"),
    false,
    "_startPostgresInternal must never touch /dev/wdd"
  );
});
