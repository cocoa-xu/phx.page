import test from "node:test";
import assert from "node:assert/strict";

import {
  applyPatchEdits,
  computeContentRevision,
  computeLineDiffRanges,
  parsePhoenixCompileDiagnostics,
} from "../../public/__phx/mcp/mcp_diff.js";
import { createAgentPresenceBus } from "../../public/__phx/mcp/mcp_presence.js";
import { createMcpToolExecutor } from "../../public/__phx/mcp/mcp_tools.js";
import { createMcpDispatcher } from "../../public/__phx/mcp/mcp_dispatcher.js";
import { createAgentPresenceSupport } from "../../public/__phx/ide/editor/cm6_agent_presence.js";

function extractWrappedJson(contentBlockText) {
  const m = String(contentBlockText || "").match(/^<untrusted_data_[0-9a-f]+[^>]*>\n([\s\S]*)\n<\/untrusted_data_[0-9a-f]+>$/);
  assert.ok(m, "Response must be wrapped in untrusted_data nonce envelope");
  return JSON.parse(m[1]);
}

function makeFakeCmDoc(text) {
  const rawLines = String(text).split("\n");
  const lines = [];
  let off = 0;
  for (let i = 0; i < rawLines.length; i += 1) {
    const t = rawLines[i];
    lines.push({ number: i + 1, from: off, to: off + t.length, text: t, length: t.length });
    off += t.length + 1;
  }
  return {
    length: String(text).length,
    lines: lines.length,
    line: (n) => lines[n - 1],
    lineAt: (pos) => {
      for (const l of lines) {
        if (pos >= l.from && pos <= l.to) return l;
      }
      return lines[lines.length - 1];
    },
    sliceString: (from, to) => String(text).slice(from, to),
    toString: () => String(text),
  };
}

function createInMemoryMcpHarness({
  initialFiles = {},
  dirtyFiles = new Set(),
  activeEditor = null,
  openDocs = [],
  previewItems = [],
  onFetchReload = null,
  failWriteOnPath = null,
} = {}) {
  const files = new Map(Object.entries(initialFiles));
  const writeLog = [];
  let reloadCount = 0;
  const syncedExternal = [];

  const mockCtx = {
    doc: { visibilityState: "visible" },
    win: {
      fetch: async (url) => {
        if (url === "/__vm/4000/") {
          reloadCount += 1;
          if (typeof onFetchReload === "function") return onFetchReload({ reloadCount, files, dirtyFiles });
          return { status: 200, type: "basic", text: async () => "OK" };
        }
        return { status: 404, type: "basic", text: async () => "Not Found" };
      },
    },
    state: {
      vm: {
        exec: async (_sh, args) => {
          const cmd = String(args?.[1] || "");
          // Extract first single-quoted /workspace/app/... path from set -- '...'
          const m = cmd.match(/set -- '(\/workspace\/app\/[^']+)'/);
          const rel = m ? m[1].slice("/workspace/app/".length) : "";
          if (cmd.includes("echo EXISTS || echo MISSING")) {
            return { exitCode: 0, stdout: files.has(rel) ? "EXISTS\n" : "MISSING\n", stderr: "" };
          }
          if (cmd.includes("rm -f --")) {
            files.delete(rel);
            return { exitCode: 0, stdout: "", stderr: "" };
          }
          if (cmd.includes("head -c")) {
            if (!files.has(rel)) return { exitCode: 2, stdout: "", stderr: "Not a regular file" };
            return { exitCode: 0, stdout: files.get(rel), stderr: "" };
          }
          return { exitCode: 0, stdout: "", stderr: "" };
        },
      },
      phoenixServerState: "ready",
      workbenchInstance: {
        getDirtyOpenPaths: () => Array.from(dirtyFiles),
        getActiveFile: () => activeEditor?.path || null,
        getActiveEditorContext: () => activeEditor,
        getOpenDocs: () => openDocs,
        syncExternalFile: (p, c, opts) => { syncedExternal.push({ p, c, opts }); },
        handleDeletedPath: () => {},
      },
      annotatorInstance: {
        getMode: () => "pick",
        getPayload: () => ({ count: previewItems.length, items: previewItems }),
      },
      vmFileOps: {
        listFiles: async () => Array.from(files.keys()),
        writeFile: async (rel, content, opts) => {
          writeLog.push({ rel, content, opts });
          if (typeof failWriteOnPath === "function" && failWriteOnPath(rel, writeLog.length)) {
            throw new Error(`Simulated disk write failure on ${rel}`);
          }
          files.set(rel, content);
          if (opts?.triggerReload) {
            reloadCount += 1;
          }
          return { ok: true };
        },
      },
      clusterManagerInstance: {
        getState: () => ({ connectionState: "disconnected" }),
        flushLocalCodeSync: async () => {},
        notifyViewersReload: () => {},
      },
    },
    stores: {
      dbStore: { getSnapshot: () => ({ activeDbEngine: "postgres" }) },
      fileBus: {
        runWorkspaceExclusive: (_name, fn) => fn(),
        evictCodeSyncCacheAndNotify: () => {},
      },
    },
    actions: {
      refreshFileTree: async () => {},
      reloadPreviewFramePreservingPath: () => {},
    },
    modules: {},
  };

  const presence = createAgentPresenceBus();
  const executor = createMcpToolExecutor({
    ctx: mockCtx,
    getInflightCount: () => 0,
    getEventLoopLagMs: () => 1,
    onShowInviteInBrowser: () => {},
  });
  const dispatcher = createMcpDispatcher({
    executor,
    presence,
    getTrustState: () => ({ isSandboxOrigin: false, isSessionTainted: false }),
    getClusterSnapshot: () => ({ clusterId: "" }),
  });

  return {
    files,
    writeLog,
    syncedExternal,
    getReloadCount: () => reloadCount,
    presence,
    executor,
    dispatcher,
  };
}

test("M3.1 Pure diff, exact-match patching, deterministic revision, and Phoenix compile diagnostics parser", async () => {
  const revA = await computeContentRevision("def a, do: 1\n");
  const revA2 = await computeContentRevision("def a, do: 1\n");
  const revB = await computeContentRevision("def a, do: 2\n");
  assert.match(revA, /^rev_[0-9a-f]{16}$/);
  assert.equal(revA, revA2);
  assert.notEqual(revA, revB);

  const src = "line 1\nalpha = 1\nline 3\nbeta = 2\nline 5\n";
  // Multi-edit applied out of document order succeeds atomically
  const patched = applyPatchEdits(
    src,
    [
      { old_text: "beta = 2", new_text: "beta = 20\ngamma = 30" },
      { old_text: "alpha = 1", new_text: "alpha = 10" },
    ],
    "lib/demo.ex"
  );
  assert.equal(patched.content, "line 1\nalpha = 10\nline 3\nbeta = 20\ngamma = 30\nline 5\n");
  assert.ok(patched.changedRanges.some((r) => r.kind === "modified" && r.fromLine === 2));
  assert.ok(patched.changedRanges.some((r) => r.kind === "added" && r.fromLine === 5));

  // Rejects missing match, ambiguous match, and overlapping edits
  assert.throws(() => applyPatchEdits(src, [{ old_text: "nonexistent", new_text: "x" }], "f.ex"), /not found/);
  assert.throws(() => applyPatchEdits("foo\nfoo\n", [{ old_text: "foo", new_text: "bar" }], "f.ex"), /matched 2 locations/);
  assert.throws(
    () => applyPatchEdits("abcdef", [{ old_text: "abcd", new_text: "X" }, { old_text: "cdef", new_text: "Y" }], "f.ex"),
    /overlap/
  );

  // Pure deletion diff range
  const delRanges = computeLineDiffRanges("a\nb\nc\n", "a\nc\n");
  assert.deepEqual(delRanges, [{ fromLine: 2, toLine: 2, kind: "deleted" }]);

  // Parse Phoenix HTML & Elixir 1.15+ compile error output
  const htmlErr = `<html><body><pre>** (CompileError) lib/demo_web/live/task_card.ex:42: undefined function foo/0\nerror: missing terminator: end\n  └─ lib/demo/tasks.ex:18:5</pre></body></html>`;
  const diags = parsePhoenixCompileDiagnostics(500, htmlErr);
  assert.equal(diags.length, 2);
  assert.equal(diags[0].file, "lib/demo_web/live/task_card.ex");
  assert.equal(diags[0].line, 42);
  assert.equal(diags[1].file, "lib/demo/tasks.ex");
  // Plain-text HEEx compile error preserves <button> tags (must not strip as HTML)
  const heexErr = "** (Phoenix.LiveView.Tokenizer.ParseError) lib/demo_web/live/task_card.ex:12: unmatched closing tag </button>";
  const heexDiags = parsePhoenixCompileDiagnostics(500, heexErr);
  assert.ok(heexDiags[0].message.includes("</button>"), "Plain-text HEEx tags must not be stripped as HTML");
});

test("M3.2 vm_read_file revision metadata, vm_apply_patch, and 5-case vm_apply_changeset atomicity & safe rollback", async () => {
  // 1. Happy path: 3-file changeset triggers exactly ONE reload, vm_read_file returns full-file disk_revision
  const h1 = createInMemoryMcpHarness({
    initialFiles: {
      "lib/a.ex": "defmodule A do\n  def v, do: 1\nend\n",
      "lib/b.ex": "defmodule B do\n  def v, do: 1\nend\n",
      "lib/c.ex": "defmodule C do\n  def v, do: 1\nend\n",
    },
  });
  h1.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });

  const readA = await h1.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "vm_read_file", arguments: { path: "lib/a.ex", start_line: 2, end_line: 2 } },
  });
  assert.equal(readA.result.content.length, 2, "vm_read_file returns text block + metadata block");
  const metaA = extractWrappedJson(readA.result.content[1].text);
  assert.equal(metaA.disk_revision, await computeContentRevision("defmodule A do\n  def v, do: 1\nend\n"));
  assert.equal(metaA.total_lines, 4);

  const csOk = await h1.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [
          { path: "lib/a.ex", expected_revision: metaA.disk_revision, edits: [{ old_text: "do: 1", new_text: "do: 2" }] },
          { path: "lib/b.ex", edits: [{ old_text: "do: 1", new_text: "do: 2" }] },
          { path: "lib/c.ex", edits: [{ old_text: "do: 1", new_text: "do: 2" }] },
        ],
      },
    },
  });
  const csData = extractWrappedJson(csOk.result.content[0].text);
  assert.equal(csData.applied, true);
  assert.equal(csData.compiled, true);
  assert.equal(csData.rolled_back, false);
  assert.equal(csData.scope, "workspace_files_only");
  assert.equal(h1.getReloadCount(), 1, "3-file changeset must trigger exactly ONE Phoenix compile/reload");
  assert.equal(h1.files.get("lib/a.ex"), "defmodule A do\n  def v, do: 2\nend\n");
  assert.equal(h1.files.get("lib/c.ex"), "defmodule C do\n  def v, do: 2\nend\n");

  // 2. Revision conflict on file #2 -> rejects ENTIRE batch with 0 disk writes
  const prevWrites = h1.writeLog.length;
  const revConflict = await h1.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [
          { path: "lib/a.ex", edits: [{ old_text: "do: 2", new_text: "do: 99" }] },
          { path: "lib/b.ex", expected_revision: "rev_0000000000000000", edits: [{ old_text: "do: 2", new_text: "do: 99" }] },
        ],
      },
    },
  });
  assert.equal(revConflict.result.isError, true);
  assert.match(revConflict.result.content[0].text, /Revision conflict/);
  assert.equal(h1.writeLog.length, prevWrites, "Zero files may be written when any file has a revision conflict");
  assert.equal(h1.files.get("lib/a.ex"), "defmodule A do\n  def v, do: 2\nend\n");

  // 3. Mid-write I/O failure on file #2 -> file #1 rolled back to exact original bytes (and restore failures reported honestly)
  const h2 = createInMemoryMcpHarness({
    initialFiles: {
      "lib/a.ex": "orig A",
      "lib/b.ex": "orig B",
    },
    failWriteOnPath: (rel, count) => rel === "lib/b.ex" && count === 2,
  });
  h2.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const ioFail = await h2.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [
          { path: "lib/a.ex", edits: [{ old_text: "orig A", new_text: "new A" }] },
          { path: "lib/b.ex", edits: [{ old_text: "orig B", new_text: "new B" }] },
        ],
      },
    },
  });
  assert.equal(ioFail.result.isError, true);
  assert.match(ioFail.result.content[0].text, /rolled back/);
  assert.equal(h2.files.get("lib/a.ex"), "orig A", "File #1 must be restored on mid-write failure");
  assert.equal(h2.files.get("lib/b.ex"), "orig B", "File #2 must be restored on transient mid-write failure");

  // 3b. Persistent restore failure surfaces rollback failure honestly instead of claiming clean rollback
  const h2b = createInMemoryMcpHarness({
    initialFiles: { "lib/a.ex": "orig A", "lib/b.ex": "orig B" },
    failWriteOnPath: (rel) => rel === "lib/b.ex",
  });
  h2b.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const ioFailPerm = await h2b.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 41,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [
          { path: "lib/a.ex", edits: [{ old_text: "orig A", new_text: "new A" }] },
          { path: "lib/b.ex", edits: [{ old_text: "orig B", new_text: "new B" }] },
        ],
      },
    },
  });
  assert.equal(ioFailPerm.result.isError, true);
  assert.match(ioFailPerm.result.content[0].text, /rollback failed for: lib\/b\.ex/);
  assert.equal(h2b.files.get("lib/a.ex"), "orig A", "File #1 still restored even when file #2 restore fails");

  // 4. Write succeeds, compile fails, default rollback_on_compile_error=false -> KEEP changes & report diagnostics
  const h3 = createInMemoryMcpHarness({
    initialFiles: { "lib/a.ex": "defmodule A do\n  def ok, do: :ok\nend\n" },
    onFetchReload: async () => ({
      status: 500,
      type: "basic",
      text: async () => "** (CompileError) lib/a.ex:2: undefined variable oops",
    }),
  });
  h3.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const compKeep = await h3.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [{ path: "lib/a.ex", edits: [{ old_text: ":ok", new_text: "oops" }] }],
      },
    },
  });
  const keepData = extractWrappedJson(compKeep.result.content[0].text);
  assert.equal(keepData.applied, true);
  assert.equal(keepData.compiled, false);
  assert.equal(keepData.rolled_back, false);
  assert.equal(keepData.recovery.can_undo, false);
  assert.equal(keepData.diagnostics[0].file, "lib/a.ex");
  assert.equal(keepData.diagnostics[0].line, 2);
  assert.equal(h3.files.get("lib/a.ex"), "defmodule A do\n  def ok, do: oops\nend\n");

  // 4b. Non-compile runtime 500 must NOT trigger rollback_on_compile_error (returns compiled=null)
  const hRuntime = createInMemoryMcpHarness({
    initialFiles: { "lib/a.ex": "defmodule A do\n  def ok, do: :ok\nend\n" },
    onFetchReload: async () => ({
      status: 500,
      type: "basic",
      text: async () => "** (RuntimeError) database connection failed at runtime",
    }),
  });
  hRuntime.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const rtRes = await hRuntime.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 51,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [{ path: "lib/a.ex", edits: [{ old_text: ":ok", new_text: ":v2" }] }],
        rollback_on_compile_error: true,
      },
    },
  });
  const rtData = extractWrappedJson(rtRes.result.content[0].text);
  assert.equal(rtData.applied, true);
  assert.equal(rtData.compiled, null);
  assert.equal(rtData.rolled_back, false, "Runtime 500 must NOT roll back valid edits");

  // 4c. Combining overwrite_dirty with rollback_on_compile_error is cleanly rejected
  const badCombo = await hRuntime.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 52,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [{ path: "lib/a.ex", overwrite_dirty: true, edits: [{ old_text: ":v2", new_text: ":v3" }] }],
        rollback_on_compile_error: true,
      },
    },
  });
  assert.equal(badCombo.result.isError, true);
  assert.match(badCombo.result.content[0].text, /Cannot combine overwrite_dirty/);

  // 5. Write succeeds, compile fails, rollback_on_compile_error=true -> safe rollback restores original
  const h4 = createInMemoryMcpHarness({
    initialFiles: { "lib/a.ex": "defmodule A do\n  def ok, do: :ok\nend\n" },
    onFetchReload: async ({ reloadCount }) => (
      reloadCount === 1
        ? { status: 500, type: "basic", text: async () => "** (CompileError) lib/a.ex:2: broken" }
        : { status: 200, type: "basic", text: async () => "OK" }
    ),
  });
  h4.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const compRb = await h4.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [{ path: "lib/a.ex", edits: [{ old_text: ":ok", new_text: "broken" }] }],
        rollback_on_compile_error: true,
      },
    },
  });
  const rbData = extractWrappedJson(compRb.result.content[0].text);
  assert.equal(rbData.applied, false);
  assert.equal(rbData.compiled, false);
  assert.equal(rbData.rolled_back, true);
  assert.equal(h4.files.get("lib/a.ex"), "defmodule A do\n  def ok, do: :ok\nend\n");

  // 6. User edits file BEFORE rollback_on_compile_error runs -> MUST refuse to overwrite user edit
  const h5 = createInMemoryMcpHarness({
    initialFiles: { "lib/a.ex": "defmodule A do\n  def ok, do: :ok\nend\n" },
    onFetchReload: async ({ files }) => {
      // Simulate user editing the file while compile was running
      files.set("lib/a.ex", "defmodule A do\n  def ok, do: :user_manual_fix\nend\n");
      return { status: 500, type: "basic", text: async () => "** (CompileError) lib/a.ex:2: broken" };
    },
  });
  h5.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const conflictRb = await h5.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        files: [{ path: "lib/a.ex", edits: [{ old_text: ":ok", new_text: "broken" }] }],
        rollback_on_compile_error: true,
      },
    },
  });
  const conflictData = extractWrappedJson(conflictRb.result.content[0].text);
  assert.equal(conflictData.rolled_back, false);
  assert.equal(conflictData.rollback_conflicts[0].reason, "modified_after_changeset");
  assert.equal(h5.files.get("lib/a.ex"), "defmodule A do\n  def ok, do: :user_manual_fix\nend\n");
});

test("M3.3 editor_get_context privacy (Read Unsaved Buffers decoupled from Dev, secret path redaction) & preview_get_selection", async () => {
  const savedText = "line 1\n<button phx-click=\"cycle\">Done</button>\nline 3\n";
  const unsavedText = "line 1\n<button phx-click=\"secret_unsaved\">Done</button>\nline 3\n";
  const dirtyDoc = makeFakeCmDoc(unsavedText);
  const selFrom = unsavedText.indexOf("<button");
  const selTo = unsavedText.indexOf("</button>") + "</button>".length;

  const dirtyEditor = {
    path: "lib/demo_web/live/task_card_component.ex",
    text: unsavedText,
    savedContent: savedText,
    dirty: true,
    view: {
      state: { doc: dirtyDoc, selection: { main: { head: selFrom, from: selFrom, to: selTo } } },
      viewport: { from: 0, to: unsavedText.length },
    },
  };

  const h = createInMemoryMcpHarness({
    initialFiles: { "lib/demo_web/live/task_card_component.ex": savedText },
    dirtyFiles: new Set(["lib/demo_web/live/task_card_component.ex"]),
    activeEditor: dirtyEditor,
    openDocs: [
      { path: "lib/demo_web/live/task_card_component.ex", content: unsavedText, dirty: true },
      { path: ".env", content: "SECRET=1", dirty: false },
    ],
    previewItems: [
      {
        id: 1,
        info: {
          tag: "button",
          id: "status-btn",
          classes: "btn",
          text: "Done",
          phxAttrs: { "phx-click": "cycle", "phx-value-csrf_token": "SECRET_CSRF" },
          source: {
            component: "DemoWeb.TaskCardComponent.render",
            file: "lib/demo_web/live/task_card_component.ex",
            line: 39,
            caller: { file: "lib/demo_web/live/home_live.ex", line: 102 },
          },
          htmlSnippet: '<button phx-click="cycle" data-csrf-token="SECRET_CSRF">Done</button>',
        },
      },
      {
        id: 2,
        info: {
          tag: "div",
          text: "Leaked",
          source: { component: "Bad", file: ".env", line: 1, caller: null },
        },
      },
    ],
  });

  // Enabling Dev must NOT implicitly enable Read Unsaved Buffers
  h.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const ctxHidden = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "editor_get_context", arguments: {} },
  });
  const dHidden = extractWrappedJson(ctxHidden.result.content[0].text);
  assert.equal(dHidden.active_file, "lib/demo_web/live/task_card_component.ex");
  assert.equal(dHidden.dirty, true);
  assert.equal(dHidden.selection.text, null, "Unsaved selection text must be null by default even when Dev is ON");
  assert.equal(dHidden.selection.redacted, true, "Must explicitly set redacted=true so Agent knows user selected text");
  assert.equal(dHidden.buffer_revision, null, "Dirty buffer_revision must be redacted when Read Unsaved Buffers is OFF");
  assert.equal(dHidden.buffer_revision_redacted, true);

  // Explicitly enabling Read Unsaved Buffers exposes unsaved selection text and real buffer_revision
  h.dispatcher.setPolicy({ scopes: { inspect: true, readUnsavedBuffers: true, dev: true, ops: false } });
  const ctxAllowed = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "editor_get_context", arguments: {} },
  });
  const dAllowed = extractWrappedJson(ctxAllowed.result.content[0].text);
  assert.equal(dAllowed.selection.redacted, false);
  assert.match(dAllowed.selection.text, /secret_unsaved/);
  assert.match(dAllowed.buffer_revision, /^rev_[0-9a-f]{16}$/);
  assert.notEqual(dAllowed.disk_revision, dAllowed.buffer_revision);

  // editor_list_open_files omits .env and tracks redacted_count
  const openRes = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "editor_list_open_files", arguments: {} },
  });
  const openData = extractWrappedJson(openRes.result.content[0].text);
  assert.equal(openData.files.length, 1);
  assert.equal(openData.redacted_count, 1);

  // preview_get_selection resolves LiveComponent source and strips restricted .env source
  const prevRes = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "preview_get_selection", arguments: {} },
  });
  const prevData = extractWrappedJson(prevRes.result.content[0].text);
  assert.equal(prevData.count, 2);
  assert.equal(prevData.items[0].component, "DemoWeb.TaskCardComponent.render");
  assert.equal(prevData.items[0].source.file, "lib/demo_web/live/task_card_component.ex");
  assert.equal(prevData.items[0].source.line, 39);
  assert.equal(prevData.items[0].phx_attrs["phx-value-csrf_token"], "[redacted]");
  assert.equal(prevData.items[0].html_snippet.includes("SECRET_CSRF"), false);
  assert.equal(prevData.items[1].source, null, "Restricted .env source must be stripped from preview_get_selection");
  assert.equal(prevData.items[1].component, null, "Component name must be stripped when source file is restricted");

  // Active secret file (.env) must be completely redacted in editor_get_context
  const hSecret = createInMemoryMcpHarness({
    activeEditor: { path: ".env", text: "API_KEY=secret", savedContent: "API_KEY=secret", dirty: false, view: null },
  });
  const secRes = await hSecret.dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { name: "editor_get_context", arguments: {} },
  });
  const secData = extractWrappedJson(secRes.result.content[0].text);
  assert.equal(secData.active_file, null);
  assert.equal(secData.redacted, true);
  assert.equal(secData.disk_revision, null);
});

test("M3.4 Automatic zero-client-adaptation Agent Presence (multi-agent colors, ranged vs whole-file read, write diff, session cleanup & CM6 decorations)", async () => {
  const h = createInMemoryMcpHarness({
    initialFiles: { "lib/demo.ex": "line1\nline2\nline3\nline4\n" },
  });
  h.dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });

  const events = [];
  h.presence.subscribe((snap) => {
    if (snap.lastEvent) events.push(snap.lastEvent);
  });

  // Two distinct agents connect via standard MCP initialize (with malicious bidi chars in name)
  await h.dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "Codex\u202e" } } },
    { mcpSessionId: "sess_codex" }
  );
  await h.dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 2, method: "initialize", params: { clientInfo: { name: "Claude Code" } } },
    { mcpSessionId: "sess_claude" }
  );

  const meta1 = h.presence.getAgentMeta("sess_codex");
  const meta2 = h.presence.getAgentMeta("sess_claude");
  assert.equal(meta1.agentName, "Codex");
  assert.equal(meta2.agentName, "Claude Code");
  assert.notEqual(meta1.colorIndex, meta2.colorIndex, "Distinct agents must receive distinct palette colors");

  // Ranged vm_read_file automatically emits reading range + caretLine=2
  await h.dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "vm_read_file", arguments: { path: "lib/demo.ex", start_line: 2, end_line: 3 } } },
    { mcpSessionId: "sess_codex" }
  );
  const snapRanged = h.presence.getSnapshot();
  const codexEntry = snapRanged.byPath.get("lib/demo.ex")?.find((e) => e.agentId === "sess_codex");
  assert.equal(codexEntry.action, "reading");
  assert.equal(codexEntry.fileLevelOnly, false);
  assert.equal(codexEntry.caretLine, 2);
  assert.deepEqual(codexEntry.ranges, [{ fromLine: 2, toLine: 3, kind: "reading" }]);

  // Whole-file vm_read_file by Claude Code marks fileLevelOnly=true (no fake caret)
  await h.dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "vm_read_file", arguments: { path: "lib/demo.ex" } } },
    { mcpSessionId: "sess_claude" }
  );
  const snapWhole = h.presence.getSnapshot();
  const claudeEntry = snapWhole.byPath.get("lib/demo.ex")?.find((e) => e.agentId === "sess_claude");
  assert.equal(claudeEntry.fileLevelOnly, true);
  assert.equal(claudeEntry.caretLine, null);
  assert.deepEqual(claudeEntry.ranges, []);

  // Standard vm_write_file automatically produces real diff ranges for Writing Highlight
  await h.dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "vm_write_file", arguments: { path: "lib/demo.ex", content: "line1\nline2_mod\nline3\nline4\nline5_new\n" } } },
    { mcpSessionId: "sess_codex" }
  );
  const snapWrite = h.presence.getSnapshot();
  const writeEntry = snapWrite.byPath.get("lib/demo.ex")?.find((e) => e.agentId === "sess_codex");
  assert.equal(writeEntry.action, "writing");
  assert.ok(writeEntry.ranges.some((r) => r.kind === "modified" && r.fromLine === 2));
  assert.ok(writeEntry.ranges.some((r) => r.kind === "added" && r.fromLine === 5));

  // Audit log includes sanitized agent name
  assert.equal(h.dispatcher.getSnapshot().auditLog[0].agent, "Codex");

  // Single-call cancelCall / notifications/cancelled must NOT throw or wipe Codex session identity
  assert.doesNotThrow(() => h.dispatcher.cancelCall("nonexistent-call"));
  await h.dispatcher.dispatchPayload(
    { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 999 } },
    { mcpSessionId: "sess_codex" }
  );
  assert.equal(h.presence.getAgentMeta("sess_codex").agentName, "Codex", "Single-request cancel must preserve agent identity");

  // Cancelling Codex session clears Codex presence while preserving Claude Code
  h.dispatcher.cancelSession("sess_codex");
  const snapAfterCancel = h.presence.getSnapshot();
  assert.equal(snapAfterCancel.byPath.get("lib/demo.ex")?.some((e) => e.agentId === "sess_codex"), false);
  assert.equal(snapAfterCancel.byPath.get("lib/demo.ex")?.some((e) => e.agentId === "sess_claude"), true);

  // Verify CM6 AgentPresenceSupport builds line + widget decorations cleanly
  const mockCm = {
    StateEffect: { define: () => ({ of: (v) => ({ is: () => true, value: v }) }) },
    StateField: { define: (spec) => spec },
    Decoration: {
      none: { items: [] },
      line: (spec) => ({ spec, range: (from) => ({ type: "line", spec, from, to: from }) }),
      widget: (spec) => ({ spec, range: (from) => ({ type: "widget", spec, from, to: from }) }),
      set: (items) => ({ items }),
    },
    WidgetType: class {},
    EditorView: { decorations: { from: () => ({}) } },
  };
  const support = createAgentPresenceSupport(mockCm);
  const cmDoc = makeFakeCmDoc("line1\nline2_mod\nline3\nline4\nline5_new");
  const deco = support.agentPresenceField.update(mockCm.Decoration.none, {
    state: { doc: cmDoc },
    docChanged: false,
    effects: [support.setAgentPresenceEffect.of([writeEntry])],
  });
  assert.ok(deco.items.some((d) => d.type === "line" && d.spec.class.includes("cm-phx-agent-modified")));
  assert.ok(deco.items.some((d) => d.type === "line" && d.spec.class.includes("cm-phx-agent-added")));
  assert.ok(deco.items.some((d) => d.type === "widget" && d.spec.widget.agentName === "Codex" && d.spec.widget.action === "writing"));

  h.presence.clearAll();
});

test("M3.5 editor_workbench.js wires WidgetType into CM6_API so AgentPresenceSupport activates in live browser", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { ROOT } = await import("../helpers/cluster_fixtures.mjs");
  const wbSrc = fs.readFileSync(path.join(ROOT, "public/editor_workbench.js"), "utf8");
  assert.match(wbSrc, /\bWidgetType\b[\s\S]*from\s+["']\.\/vendor\/cm6\.min\.mjs["']/);
  assert.match(wbSrc, /const\s+CM6_API\s*=\s*\{[\s\S]*\bWidgetType\b[\s\S]*\};/);
});
