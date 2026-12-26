import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { LOCAL_FILE_TOOLS } from "../../public/__phx/ide/shared/local_tools.js";
import {
  ALLOWED_MIX_TASKS,
  MAX_MIX_OUTPUT_BYTES,
  MIX_TASK_SH,
  VM_SEARCH_SH,
  matchesSearchGlob,
  parseSearchOutputLines,
  runLocalApplyPatch,
  runMixTask,
  runVmSearchFiles,
  validateMixTaskArgs,
  validateSearchFilesArgs,
} from "../../public/__phx/ide/shared/workspace_agent_tools.js";
import { formatToolSummaryHint } from "../../public/__phx/ide/ai/tool_hints.js";
import { runAgentTurn } from "../../public/__phx/ide/ai/agent_step_loop.js";
import { ALL_MCP_TOOLS } from "../../public/__phx/mcp/mcp_schemas.js";
import { TOOL_TIER_MAP, getToolTier } from "../../public/__phx/mcp/mcp_policy.js";
import { createMcpToolExecutor } from "../../public/__phx/mcp/mcp_tools.js";
import { createMcpDispatcher } from "../../public/__phx/mcp/mcp_dispatcher.js";
import { computeContentRevision } from "../../public/__phx/mcp/mcp_diff.js";
import { createTerminalSession, handleOsc52Clipboard } from "../../public/terminal_panel.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

function unwrapMcpJson(rpcRes) {
  assert.equal(rpcRes?.error, undefined, `Unexpected JSON-RPC error: ${JSON.stringify(rpcRes?.error)}`);
  assert.notEqual(rpcRes?.result?.isError, true, `Unexpected tool error: ${JSON.stringify(rpcRes?.result)}`);
  const text = rpcRes.result.content[0].text;
  const m = text.match(/^<untrusted_data_[a-f0-9]+[^>]*>\n([\s\S]*?)\n<\/untrusted_data_[a-f0-9]+>$/);
  assert.ok(m, `Expected untrusted_data wrapper in: ${text}`);
  return JSON.parse(m[1]);
}

// ============================================================================
// 1. Tool Registration & Schema Invariants
// ============================================================================

test("Exp 4b tools are registered without duplicates or oneOf in LOCAL_FILE_TOOLS, ALL_MCP_TOOLS, policy, and hints", () => {
  const localNames = LOCAL_FILE_TOOLS.map((t) => t.name);
  for (const name of ["vm_search_files", "vm_apply_patch", "mix_task"]) {
    assert.ok(localNames.includes(name), `Missing ${name} in LOCAL_FILE_TOOLS`);
    assert.ok(Object.hasOwn(TOOL_TIER_MAP, name), `Missing ${name} in TOOL_TIER_MAP`);
  }
  assert.equal(getToolTier("vm_search_files"), "inspect");
  assert.equal(getToolTier("vm_apply_patch"), "dev");
  assert.equal(getToolTier("mix_task"), "dev");

  const mcpNames = ALL_MCP_TOOLS.map((t) => t.name);
  assert.equal(new Set(mcpNames).size, mcpNames.length, "ALL_MCP_TOOLS must not contain duplicate tool names");
  for (const tool of ALL_MCP_TOOLS) {
    assert.equal(JSON.stringify(tool.inputSchema).includes('"oneOf"'), false, `${tool.name} must not use oneOf`);
  }

  assert.equal(formatToolSummaryHint("vm_search_files", { query: "TaskCardComponent", path: "lib/demo_web" }), "TaskCardComponent (lib/demo_web)");
  assert.equal(formatToolSummaryHint("mix_task", { task: "compile", args: ["--warnings-as-errors"] }), "mix compile --warnings-as-errors");
  assert.equal(formatToolSummaryHint("vm_apply_patch", { path: "lib/demo_web/live/task_card_component.ex" }), "lib/demo_web/live/task_card_component.ex");

  // Shell scripts must be valid POSIX sh syntax
  assert.doesNotThrow(() => execFileSync("sh", ["-n", "-c", VM_SEARCH_SH], { stdio: "pipe" }));
  assert.doesNotThrow(() => execFileSync("sh", ["-n", "-c", MIX_TASK_SH], { stdio: "pipe" }));
});

// ============================================================================
// 2. vm_search_files: Jailing, Secret Exclusion, Literal/Regex & Truncation
// ============================================================================

test("vm_search_files validates args, blocks secret/escaped paths, filters globs, and caps results cleanly", async () => {
  // Reject invalid queries and backreferences
  assert.throws(() => validateSearchFilesArgs({ query: "" }), /non-empty/);
  assert.throws(() => validateSearchFilesArgs({ query: "a".repeat(201) }), /max length/);
  assert.throws(() => validateSearchFilesArgs({ query: "foo\nbar" }), /control characters/);
  assert.throws(() => validateSearchFilesArgs({ query: "(foo)\\1", is_regex: true }), /backreferences/);

  // Reject jailed / secret / traversal paths
  for (const badPath of [
    ".env",
    ".env.local",
    "config/prod.secret.exs",
    "config/secrets.exs",
    "priv/server.pem",
    "priv/private.key",
    "_build/dev",
    "deps/phoenix",
    ".git/config",
    "node_modules/pkg",
    "/mnt/local/notes.txt",
    "../etc/passwd",
    "demo_dev.db",
  ]) {
    assert.throws(() => validateSearchFilesArgs({ query: "secret", path: badPath }), `Expected path "${badPath}" to be blocked`);
  }

  // Glob matching
  assert.equal(matchesSearchGlob("lib/demo_web/live/task_card_component.ex", "*.ex"), true);
  assert.equal(matchesSearchGlob("lib/demo_web/live/task_card_component.ex", "*.heex"), false);
  assert.equal(matchesSearchGlob("lib/demo_web/components/layouts/app.html.heex", "*.{ex,heex}"), true);
  assert.equal(matchesSearchGlob("lib/demo_web/live/home_live.ex", "lib/**/*.ex"), true);
  assert.equal(matchesSearchGlob("test/demo/tasks_test.exs", "lib/**/*.ex"), false);

  // Mock workspace with legitimate files AND secret/excluded files
  const fakeFiles = {
    "lib/demo_web/live/task_card_component.ex": [
      "defmodule DemoWeb.TaskCardComponent do",
      '  def handle_event("cycle", _params, socket) do',
      "    send(self(), {:cycle_task, socket.assigns.task.id})",
      "  end",
      "end",
    ].join("\n"),
    "lib/demo_web/live/home_live.ex": [
      "defmodule DemoWeb.HomeLive do",
      "  def handle_info({:cycle_task, id}, socket) do",
      "    Tasks.cycle_status_by_id(id)",
      "  end",
      "end",
    ].join("\n"),
    ".env": "API_KEY=cycle_secret_token\n",
    "config/prod.secret.exs": "secret_key_base: \"cycle_secret\"\n",
    "priv/key.pem": "PRIVATE KEY cycle\n",
    "_build/dev/lib/demo/cycle.beam": "cycle\n",
    "deps/phoenix/cycle.ex": "cycle\n",
    "mnt/local/host_secret.txt": "cycle\n",
  };

  const execCalls = [];
  const mockVm = {
    async exec(cmd, argv) {
      execCalls.push({ cmd, argv });
      assert.equal(cmd, "sh");
      assert.equal(argv[0], "-c");
      assert.equal(argv[1], VM_SEARCH_SH);
      assert.equal(argv[2], "--");
      const mode = argv[3];
      const caseMode = argv[4];
      const limit = Number(argv[5]);
      const query = argv[6];
      const files = argv.slice(7);

      // Secret & excluded files MUST NEVER even reach vm.exec!
      for (const f of files) {
        assert.equal(f.includes(".env"), false, `Secret path leaked to vm.exec: ${f}`);
        assert.equal(f.includes("secret.exs"), false, `Secret path leaked to vm.exec: ${f}`);
        assert.equal(f.includes(".pem"), false, `Key path leaked to vm.exec: ${f}`);
        assert.equal(f.startsWith("_build"), false);
        assert.equal(f.startsWith("deps"), false);
        assert.equal(f.startsWith("mnt/"), false);
      }

      const flags = caseMode === "insensitive" ? "i" : "";
      const matcher =
        mode === "regex"
          ? new RegExp(query, flags)
          : (line) =>
              caseMode === "insensitive"
                ? line.toLowerCase().includes(query.toLowerCase())
                : line.includes(query);

      const outLines = [];
      for (const f of files) {
        const lines = String(fakeFiles[f] || "").split("\n");
        for (let idx = 0; idx < lines.length; idx += 1) {
          const hit = typeof matcher === "function" ? matcher(lines[idx]) : matcher.test(lines[idx]);
          if (hit) {
            outLines.push(`${f}:${idx + 1}:${lines[idx]}`);
            if (outLines.length >= limit) break;
          }
        }
        if (outLines.length >= limit) break;
      }
      return { exitCode: 0, stdout: outLines.join("\n"), stderr: "" };
    },
  };
  const mockVmFileOps = {
    listFiles: async () => Object.keys(fakeFiles),
  };

  // Literal case-insensitive search
  const res1 = await runVmSearchFiles({
    vm: mockVm,
    vmFileOps: mockVmFileOps,
    args: { query: "CYCLE", glob: "*.ex" },
  });
  assert.equal(res1.files_searched, 2);
  assert.equal(res1.truncated, false);
  assert.equal(res1.total_matches, 4);
  assert.equal(res1.matches.every((m) => m.path.startsWith("lib/")), true);

  // Regex case-sensitive search scoped to a file with truncation (max_results=1)
  const res2 = await runVmSearchFiles({
    vm: mockVm,
    vmFileOps: mockVmFileOps,
    args: {
      query: "cycle",
      is_regex: true,
      case_sensitive: true,
      path: "lib/demo_web/live/task_card_component.ex",
      max_results: 1,
    },
  });
  assert.equal(res2.files_searched, 1);
  assert.equal(res2.total_matches, 1);
  assert.equal(res2.truncated, true);
  assert.equal(res2.matches[0].line, 2);

  // Missing matches returns empty cleanly
  const resEmpty = await runVmSearchFiles({
    vm: mockVm,
    vmFileOps: mockVmFileOps,
    args: { query: "definitely_not_present_xyz" },
  });
  assert.deepEqual(resEmpty.matches, []);
  assert.equal(resEmpty.truncated, false);

  // Zero candidates short-circuits without calling vm.exec
  const prevExecCount = execCalls.length;
  const resZero = await runVmSearchFiles({
    vm: mockVm,
    vmFileOps: mockVmFileOps,
    args: { query: "cycle", glob: "*.heex" },
  });
  assert.equal(execCalls.length, prevExecCount);
  assert.equal(resZero.files_searched, 0);
  assert.deepEqual(resZero.matches, []);

  // parseSearchOutputLines drops any unexpected path not in candidateSet
  const forged = parseSearchOutputLines(
    ".env:1:SECRET=1\nlib/demo_web/live/home_live.ex:2:ok\n",
    new Set(["lib/demo_web/live/home_live.ex"]),
    10
  );
  assert.equal(forged.matches.length, 1);
  assert.equal(forged.matches[0].path, "lib/demo_web/live/home_live.ex");
});

// ============================================================================
// 3. mix_task: Allowlist, Injection/Flag Rejection, Output Cap, Tier Gating
// ============================================================================

test("mix_task enforces strict allowlist, rejects shell injection/disallowed flags, and bounds output", async () => {
  // All 8 allowlisted tasks validate cleanly
  for (const task of ALLOWED_MIX_TASKS) {
    const v = validateMixTaskArgs({ task });
    assert.equal(v.task, task);
    assert.equal(v.mixEnv, task === "test" ? "test" : "dev");
  }

  // Valid per-task flags and paths
  assert.deepEqual(
    validateMixTaskArgs({
      task: "test",
      args: ["--trace", "--only", "unit", "--max-failures=1", "test/demo/tasks_test.exs:20"],
    }),
    {
      task: "test",
      args: ["--trace", "--only", "unit", "--max-failures=1", "test/demo/tasks_test.exs:20"],
      mixEnv: "test",
    }
  );
  assert.deepEqual(
    validateMixTaskArgs({
      task: "format",
      args: ["--check-formatted", "lib/demo_web/live/task_card_component.ex"],
    }),
    {
      task: "format",
      args: ["--check-formatted", "lib/demo_web/live/task_card_component.ex"],
      mixEnv: "dev",
    }
  );
  assert.deepEqual(validateMixTaskArgs({ task: "compile", args: ["--warnings-as-errors", "--no-deps-check"] }), {
    task: "compile",
    args: ["--warnings-as-errors", "--no-deps-check"],
    mixEnv: "dev",
  });
  assert.deepEqual(validateMixTaskArgs({ task: "ecto.migrate", args: ["--step", "1"] }), {
    task: "ecto.migrate",
    args: ["--step", "1"],
    mixEnv: "dev",
  });
  assert.deepEqual(validateMixTaskArgs({ task: "ecto.rollback", args: ["--to=20261219000001"] }), {
    task: "ecto.rollback",
    args: ["--to=20261219000001"],
    mixEnv: "dev",
  });
  assert.deepEqual(validateMixTaskArgs({ task: "phx.routes", args: ["DemoWeb.Router"] }), {
    task: "phx.routes",
    args: ["DemoWeb.Router"],
    mixEnv: "dev",
  });
  assert.deepEqual(validateMixTaskArgs({ task: "deps.tree", args: ["--only", "dev"] }), {
    task: "deps.tree",
    args: ["--only", "dev"],
    mixEnv: "dev",
  });

  // Reject disallowed tasks
  for (const badTask of ["cmd", "run", "eval", "deps.get", "release", "do", "test; id", ""]) {
    assert.throws(() => validateMixTaskArgs({ task: badTask }), /not allowed/);
  }

  // Reject dangerous flags, injection, path traversal, secret files, and arg count overflow
  const badCalls = [
    { task: "compile", args: ["--eval", "System.cmd(\"id\",[])"] },
    { task: "compile", args: ["-e", "1+1"] },
    { task: "compile", args: ["--erl", "-eval"] },
    { task: "test", args: ["--sname", "evil"] },
    { task: "test", args: ["test/foo_test.exs;id"] },
    { task: "test", args: ["$(id)"] },
    { task: "test", args: ["`id`"] },
    { task: "test", args: ["lib/demo.ex"] }, // mix test path must be under test/
    { task: "test", args: ["test/../../etc/passwd"] },
    { task: "format", args: ["--dot-formatter", "/tmp/evil.exs"] },
    { task: "format", args: [".env"] },
    { task: "format", args: ["/mnt/local/x.ex"] },
    { task: "compile", args: ["lib/demo.ex"] }, // positional not allowed for compile
    { task: "ecto.migrate", args: ["--step", "0"] },
    { task: "ecto.migrate", args: ["--migrations-path", "/tmp"] },
    { task: "deps.tree", args: ["--only", "evil"] },
    { task: "test", args: Array.from({ length: 11 }, () => "--trace") },
  ];
  for (const call of badCalls) {
    assert.throws(() => validateMixTaskArgs(call), `Expected rejection for ${JSON.stringify(call)}`);
  }

  // Execute with safe argv array and verify 32 KiB output truncation
  let seenArgv = null;
  let formattedCallback = 0;
  const bigOut = "x".repeat(MAX_MIX_OUTPUT_BYTES + 4096);
  const res = await runMixTask({
    vm: {
      async exec(cmd, argv) {
        assert.equal(cmd, "sh");
        seenArgv = argv;
        return { exitCode: 0, stdout: bigOut, stderr: "warn\n" };
      },
    },
    args: { task: "format", args: ["lib/demo_web/live/task_card_component.ex"] },
    onAfterFormat: () => {
      formattedCallback += 1;
    },
  });
  assert.equal(seenArgv[0], "-c");
  assert.equal(seenArgv[1], MIX_TASK_SH);
  assert.equal(seenArgv[2], "--");
  assert.equal(seenArgv[3], "dev");
  assert.equal(seenArgv[4], "format");
  assert.equal(seenArgv[5], "lib/demo_web/live/task_card_component.ex");
  assert.equal(res.ok, true);
  assert.equal(res.exit_code, 0);
  assert.equal(res.truncated, true);
  assert.ok(Buffer.byteLength(res.stdout, "utf8") + Buffer.byteLength(res.stderr, "utf8") <= MAX_MIX_OUTPUT_BYTES);
  assert.equal(formattedCallback, 1);
});

// ============================================================================
// 4. MCP Dispatcher: vm_get_health.cdpReady, preview_get_selection.current_path,
//    and tier gating for vm_search_files (inspect) vs mix_task (dev)
// ============================================================================

test("MCP vm_get_health exposes cdpReady, preview_get_selection exposes sanitized current_path, and tier gating holds", async () => {
  let cdpIsReady = false;
  let frameLocation = {
    href: "https://phx.page/tasks/42?__vm=4000&__host=secret_host_tok&token=leak#ek=secret",
    origin: "https://phx.page",
    pathname: "/tasks/42",
    search: "?__vm=4000&__host=secret_host_tok&token=leak",
    hash: "#ek=secret",
  };
  let navFallbackPath = "/fallback";

  const mockCtx = {
    doc: { visibilityState: "visible" },
    win: { location: { origin: "https://phx.page" } },
    $: (id) => (id === "preview-frame" ? { contentWindow: { location: frameLocation } } : null),
    state: {
      vm: {
        exec: async (_cmd, argv) => {
          if (argv[1] === VM_SEARCH_SH) {
            return { exitCode: 0, stdout: "lib/demo.ex:1:defmodule Demo do\n", stderr: "" };
          }
          if (argv[1] === MIX_TASK_SH) {
            return { exitCode: 0, stdout: "GET / DemoWeb.HomeLive :index\n", stderr: "" };
          }
          return { exitCode: 0, stdout: "", stderr: "" };
        },
      },
      phoenixServerState: "ready",
      lastVmRamUsedMiB: 210,
      lastVmRamTotalMiB: 1024,
      cdpManagerInstance: { isReady: () => cdpIsReady },
      vmFileOps: { listFiles: async () => ["lib/demo.ex", ".env"] },
      annotatorInstance: { getMode: () => "interact", getPayload: () => ({ items: [] }) },
    },
    stores: {
      dbStore: { getSnapshot: () => ({ activeDbEngine: "sqlite" }) },
      fileBus: { runWorkspaceExclusive: (_n, fn) => fn() },
    },
    actions: {
      getPreviewCurrentPath: () => navFallbackPath,
    },
    modules: {},
  };

  const executor = createMcpToolExecutor({
    ctx: mockCtx,
    getInflightCount: () => 0,
    getEventLoopLagMs: () => 1.5,
  });
  const dispatcher = createMcpDispatcher({
    executor,
    getTrustState: () => ({ isSandboxOrigin: false, isSessionTainted: false }),
    getClusterSnapshot: () => ({}),
  });

  // vm_get_health.cdpReady reflects live CDP readiness
  const h1 = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "vm_get_health", arguments: {} },
    })
  );
  assert.strictEqual(h1.cdpReady, false);

  cdpIsReady = true;
  const h2 = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "vm_get_health", arguments: {} },
    })
  );
  assert.strictEqual(h2.cdpReady, true);

  // preview_get_selection.current_path strips origin, internal tokens, query tokens, and hash fragments
  const sel1 = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "preview_get_selection", arguments: {} },
    })
  );
  assert.equal(sel1.current_path, "/tasks/42");

  // Falls back cleanly to preview nav history when iframe is about:blank
  frameLocation = { href: "about:blank", origin: "null", pathname: "blank", search: "", hash: "" };
  const sel2 = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "preview_get_selection", arguments: {} },
    })
  );
  assert.equal(sel2.current_path, "/fallback");

  // Blocked internal path fails closed to null
  frameLocation = { href: "https://phx.page/ide.html", origin: "https://phx.page", pathname: "/ide.html", search: "", hash: "" };
  navFallbackPath = "/__phx/secret.js";
  const sel3 = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "preview_get_selection", arguments: {} },
    })
  );
  assert.equal(sel3.current_path, null);

  // Inspect scope allows vm_search_files, denies mix_task
  const sRes = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "vm_search_files", arguments: { query: "Demo" } },
    })
  );
  assert.equal(sRes.matches.length, 1);
  assert.equal(sRes.matches[0].path, "lib/demo.ex");

  const mixDenied = await dispatcher.dispatchPayload({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { name: "mix_task", arguments: { task: "phx.routes" } },
  });
  assert.equal(mixDenied.error.code, -32602);
  assert.match(mixDenied.error.message, /requires "dev" scope/);

  // Enabling dev scope permits mix_task
  dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const mixOk = unwrapMcpJson(
    await dispatcher.dispatchPayload({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "mix_task", arguments: { task: "phx.routes" } },
    })
  );
  assert.equal(mixOk.ok, true);
  assert.equal(mixOk.task, "phx.routes");
  assert.match(mixOk.stdout, /DemoWeb\.HomeLive/);
});

// ============================================================================
// 5. In-Browser Agent: vm_search_files, vm_apply_patch, mix_task
// ============================================================================

test("In-browser agent runAgentTurn executes vm_search_files, vm_apply_patch (with LSP sync), and mix_task", async () => {
  const files = new Map([
    [
      "lib/demo_web/live/task_card_component.ex",
      'defmodule DemoWeb.TaskCardComponent do\n  def handle_event("cycle", _params, socket) do\n    {:noreply, socket}\n  end\nend\n',
    ],
  ]);

  // Direct runLocalApplyPatch checks: revision conflict & ambiguity rejection
  const initialRev = await computeContentRevision(files.get("lib/demo_web/live/task_card_component.ex"));
  await assert.rejects(
    () =>
      runLocalApplyPatch({
        path: "lib/demo_web/live/task_card_component.ex",
        edits: [{ old_text: "socket", new_text: "sock" }],
        readFile: async (p) => files.get(p),
        writeFile: async () => {},
      }),
    /matched .* locations/
  );
  await assert.rejects(
    () =>
      runLocalApplyPatch({
        path: "lib/demo_web/live/task_card_component.ex",
        edits: [{ old_text: '{:noreply, socket}', new_text: '{:noreply, socket} # ok' }],
        expectedRevision: "rev_0000000000000000",
        readFile: async (p) => files.get(p),
        writeFile: async () => {},
      }),
    /Revision conflict/
  );

  // Full agent step loop execution
  const lspSynced = [];
  const toolResults = [];
  let step = 0;

  const fakeFetch = async (_url, init) => {
    const reqBody = JSON.parse(init.body);
    if (step === 0) {
      const toolNames = reqBody.tools.map((t) => t.function.name);
      assert.ok(toolNames.includes("vm_search_files"));
      assert.ok(toolNames.includes("vm_apply_patch"));
      assert.ok(toolNames.includes("mix_task"));
    }
    step += 1;
    const payload =
      step === 1
        ? {
            choices: [
              {
                message: {
                  role: "assistant",
                  content: null,
                  tool_calls: [
                    {
                      id: "c1",
                      type: "function",
                      function: { name: "vm_search_files", arguments: '{"query":"handle_event"}' },
                    },
                    {
                      id: "c2",
                      type: "function",
                      function: {
                        name: "vm_apply_patch",
                        arguments: JSON.stringify({
                          path: "lib/demo_web/live/task_card_component.ex",
                          expected_revision: initialRev,
                          edits: [{ old_text: "{:noreply, socket}", new_text: "{:noreply, socket} # patched" }],
                        }),
                      },
                    },
                    {
                      id: "c3",
                      type: "function",
                      function: { name: "mix_task", arguments: '{"task":"compile","args":["--warnings-as-errors"]}' },
                    },
                  ],
                },
              },
            ],
          }
        : {
            choices: [{ message: { role: "assistant", content: "Patched and verified compile." } }],
          };
    return new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } });
  };

  await runAgentTurn({
    provider: "openai",
    apiFormat: "openai_chat",
    baseUrl: "http://127.0.0.1:11434/v1",
    apiKey: "",
    model: "test-model",
    userPrompt: "Patch cycle handler and compile",
    expertLsp: { syncExternalWrites: (entries) => lspSynced.push(...entries) },
    vmFileOps: {
      listFiles: async () => Array.from(files.keys()),
      readFile: async (p) => files.get(p),
      writeFile: async (p, content) => {
        files.set(p, content);
        return { ok: true, path: p };
      },
      execArgv: async (_cmd, argv) => {
        if (argv[1] === VM_SEARCH_SH) {
          return {
            exitCode: 0,
            stdout: 'lib/demo_web/live/task_card_component.ex:2:  def handle_event("cycle", _params, socket) do\n',
            stderr: "",
          };
        }
        if (argv[1] === MIX_TASK_SH) {
          return { exitCode: 0, stdout: "Compiling 1 file (.ex)\n", stderr: "" };
        }
        return { exitCode: 1, stdout: "", stderr: "unexpected" };
      },
    },
    fetchImpl: fakeFetch,
    onEvent: (ev) => {
      if (ev.type === "tool_result") toolResults.push(ev);
    },
  });

  assert.equal(toolResults.length, 3);
  assert.ok(toolResults.every((r) => r.ok === true));
  assert.equal(files.get("lib/demo_web/live/task_card_component.ex").includes("# patched"), true);
  // Internal patched file content must be forwarded to Expert LSP and omitted from JSON tool result
  assert.equal(lspSynced.length, 1);
  assert.equal(lspSynced[0].path, "lib/demo_web/live/task_card_component.ex");
  assert.equal(JSON.parse(toolResults[1].result).content, undefined);
});

// ============================================================================
// 6. Experiment 5: Clipboard Bridge (ide.html allow + write-only OSC 52)
// ============================================================================

test("Exp 5 ide.html grants clipboard permissions on preview and debugger iframes", () => {
  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  assert.match(ideHtml, /<iframe[^>]*id="preview-frame"[^>]*allow="clipboard-read; clipboard-write"/);
  assert.match(ideHtml, /<iframe[^>]*id="debugger-frame"[^>]*allow="clipboard-read; clipboard-write"/);
});

test("Exp 5 write-only OSC 52 handler writes UTF-8 when focused, blocks ? read queries, enforces 64 KiB cap, and drops unfocused writes", async () => {
  const writes = [];
  let readAttempts = 0;
  let focused = true;
  let visState = "visible";
  let terminalActive = true;

  const makeOpts = () => ({
    doc: {
      get visibilityState() {
        return visState;
      },
      hasFocus: () => focused,
    },
    nav: {
      clipboard: {
        writeText: async (txt) => {
          writes.push(txt);
        },
        readText: async () => {
          readAttempts += 1;
          return "TOP_SECRET_CLIPBOARD";
        },
      },
    },
    isTerminalActive: () => terminalActive,
  });

  // 1. Valid UTF-8 (ASCII + emoji + CJK) across c, p, and empty selection targets
  const sampleText = "hello phx.page 🚀 日本語";
  const b64 = Buffer.from(sampleText, "utf8").toString("base64");
  assert.equal(handleOsc52Clipboard(`c;${b64}`, makeOpts()), true);
  assert.equal(handleOsc52Clipboard(`p;${b64}`, makeOpts()), true);
  assert.equal(handleOsc52Clipboard(`;${b64}`, makeOpts()), true);
  assert.deepEqual(writes, [sampleText, sampleText, sampleText]);

  // 2. Hard security invariant: "?" read queries MUST be blocked unconditionally
  writes.length = 0;
  for (const query of ["c;?", "p;?", ";?", "cp;?"]) {
    assert.equal(handleOsc52Clipboard(query, makeOpts()), true);
  }
  assert.equal(readAttempts, 0, "OSC 52 must NEVER read clipboard");
  assert.equal(writes.length, 0);

  // 3. Invalid selection targets & malformed payloads rejected
  for (const bad of ["s;" + b64, "0;" + b64, "c;", "no_semicolon", "c;not!valid*base64"]) {
    assert.equal(handleOsc52Clipboard(bad, makeOpts()), true);
  }
  assert.equal(writes.length, 0);

  // 4. Exact 64 KiB (65536 bytes) allowed; 65537 bytes (still 87384 b64 chars) & >87384 b64 chars rejected!
  const exact64k = "A".repeat(65536);
  const exact64kB64 = Buffer.from(exact64k, "utf8").toString("base64");
  assert.equal(exact64kB64.length, 87384);
  assert.equal(handleOsc52Clipboard(`c;${exact64kB64}`, makeOpts()), true);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].length, 65536);

  writes.length = 0;
  const overByOneB64 = Buffer.from("A".repeat(65537), "utf8").toString("base64");
  assert.equal(overByOneB64.length, 87384); // passes pre-decode length, MUST fail post-decode byte cap!
  assert.equal(handleOsc52Clipboard(`c;${overByOneB64}`, makeOpts()), true);
  assert.equal(writes.length, 0, "65537-byte decoded payload must be rejected");

  let atobCalled = false;
  const wayOverB64 = Buffer.from("A".repeat(70000), "utf8").toString("base64");
  assert.equal(
    handleOsc52Clipboard(`c;${wayOverB64}`, {
      ...makeOpts(),
      atobFn: () => {
        atobCalled = true;
        return "";
      },
    }),
    true
  );
  assert.equal(atobCalled, false, "Payload > 87384 base64 chars must be rejected BEFORE calling atob");
  assert.equal(writes.length, 0);

  // 5. Unfocused tab, hidden visibilityState, or unfocused/inactive terminal MUST drop writes
  focused = false;
  assert.equal(handleOsc52Clipboard(`c;${b64}`, makeOpts()), true);
  assert.equal(writes.length, 0);

  focused = true;
  visState = "hidden";
  assert.equal(handleOsc52Clipboard(`c;${b64}`, makeOpts()), true);
  assert.equal(writes.length, 0);

  visState = "visible";
  terminalActive = false;
  assert.equal(handleOsc52Clipboard(`c;${b64}`, makeOpts()), true);
  assert.equal(writes.length, 0);

  // 6. Verify createTerminalSession registers OSC 52 on term.parser and never writes PTY reply on "?"
  let osc52Cb = null;
  const ptyWrites = [];
  const fakeTextarea = { tagName: "TEXTAREA" };
  let activeElement = fakeTextarea;
  const termWrites = [];

  class MockTermWithOsc {
    constructor() {
      this.cols = 80;
      this.rows = 24;
      this.textarea = fakeTextarea;
      this.parser = {
        registerOscHandler(ident, cb) {
          if (ident === 52) osc52Cb = cb;
          return { dispose() {} };
        },
      };
    }
    loadAddon() {}
    open() {}
    onData() {}
    write() {}
    clear() {}
    focus() {}
    dispose() {}
  }
  const makeEl = () => ({
    style: {},
    className: "",
    clientWidth: 640,
    clientHeight: 320,
    contains: (el) => el === fakeTextarea,
    replaceChildren() {},
    setAttribute() {},
    getAttribute: () => null,
    addEventListener() {},
  });
  const mockWin = {
    Terminal: MockTermWithOsc,
    FitAddon: { FitAddon: class { fit() {} } },
    navigator: {
      clipboard: {
        writeText: async (txt) => termWrites.push(txt),
        readText: async () => {
          readAttempts += 1;
          return "SECRET";
        },
      },
    },
    atob: globalThis.atob,
    requestAnimationFrame: (cb) => {
      cb();
      return 1;
    },
    cancelAnimationFrame() {},
  };
  const mockDoc = {
    defaultView: mockWin,
    visibilityState: "visible",
    hasFocus: () => true,
    get activeElement() {
      return activeElement;
    },
    head: makeEl(),
    documentElement: makeEl(),
    createElement: () => makeEl(),
    querySelector: () => ({ getAttribute: () => "/vendor/xterm.min.css" }),
    querySelectorAll: () => [],
  };
  const mountEl = makeEl();
  mountEl.ownerDocument = mockDoc;

  const session = createTerminalSession(mountEl, {
    id: "osc-test",
    getVm: () => ({
      spawn: async () => ({
        pid: 1,
        output: new ReadableStream({ start() {} }),
        ended: new Promise(() => {}),
        write: (d) => ptyWrites.push(d),
        resize() {},
        kill() {},
        close: async () => {},
      }),
    }),
  });
  await session.ready;
  assert.equal(typeof osc52Cb, "function", "createTerminalSession must register OSC 52 handler");

  // Focused terminal writes cleanly
  osc52Cb(`c;${Buffer.from("copied from term", "utf8").toString("base64")}`);
  assert.deepEqual(termWrites, ["copied from term"]);

  // Query "?" never reads clipboard and never replies to PTY
  osc52Cb("c;?");
  assert.equal(readAttempts, 0);
  assert.equal(ptyWrites.length, 0);

  // Unfocused terminal (another element active) drops OSC 52
  activeElement = { tagName: "INPUT" };
  osc52Cb(`c;${Buffer.from("should drop", "utf8").toString("base64")}`);
  assert.deepEqual(termWrites, ["copied from term"]);

  session.destroy();
});
