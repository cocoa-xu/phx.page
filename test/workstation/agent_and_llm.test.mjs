// Workstation AI agent, BYOK LLM settings, Tidewave MCP filtering, and
// security/punctuation regression tests migrated to node:test.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { computeImportClosure } from "../../infra/site/module_graph.mjs";
import {
  API_FORMATS,
  DEFAULT_ENDPOINTS,
  sanitizeAiProfilesState,
  serializeAiProfilesState,
  shouldOpenAdvancedProtocol,
} from "../../public/llm_bridge.js";
import {
  TidewaveMcpClient,
  isBlockedTidewaveTool,
  filterTidewaveTools,
  formatToolSummaryHint,
  runAgentTurn,
} from "../../public/agent.js";
import {
  normalizeWorkspaceRel,
  safeWorkspacePath,
} from "../../public/__phx/ide/shared/workspace_paths.js";
import { createIdeContext } from "../../public/__phx/ide/core/ide_context.js";
import { createDbStore } from "../../public/__phx/ide/core/db_store.js";
import {
  BUILTIN_AI_PROVIDERS,
  PROVIDER_MODELS,
  filterModelsByQuery,
  splitModelPresetsByTier,
  getReasoningEffortOptions,
  getReasoningWireHint,
} from "../../public/__phx/ide/ai/provider_catalog.js";
import { getWireAdapter } from "../../public/__phx/ide/ai/wire_adapters.js";
import { supportsGeminiMultimodalFunctionResponse } from "../../public/__phx/ide/ai/wire_http.js";
import { createAiSettingsModalView } from "../../public/__phx/ide/ai/ai_settings_modal_view.js";
import { createTerminalAndLogsController } from "../../public/__phx/ide/ui/terminal_and_logs.js";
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

function makeFakeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...cls) => cls.forEach((c) => set.add(c)),
    remove: (...cls) => cls.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) {
          set.delete(c);
          return false;
        }
        set.add(c);
        return true;
      }
      if (force) set.add(c);
      else set.delete(c);
      return Boolean(force);
    },
  };
}

test("R3 API key saved checkmark badge wired in ide.html, app.css, and ai_settings_modal modules", () => {
  const htmlSrc = readPublicFile("ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const modalViewSrc = readPublicFile("__phx/ide/ai/ai_settings_modal_view.js");
  const modalSrc = readPublicFile("__phx/ide/ai/ai_settings_modal.js");

  assert.ok(htmlSrc.includes('id="ai-key-input-wrap"'), "Missing #ai-key-input-wrap in ide.html");
  assert.ok(htmlSrc.includes('id="ai-key-saved-badge"'), "Missing #ai-key-saved-badge in ide.html");
  assert.ok(htmlSrc.includes('fill="#e4e4e7"'), "Missing monochrome white circle fill #e4e4e7 SVG in ide.html");
  assert.ok(htmlSrc.includes('d="M4.7 8.2L7 10.5L11.5 5.7"'), "Missing checkmark SVG path in ide.html");

  assert.ok(cssSrc.includes(".ai-key-input-wrap"), "Missing .ai-key-input-wrap CSS");
  assert.ok(cssSrc.includes(".ai-key-saved-badge"), "Missing .ai-key-saved-badge CSS");
  assert.ok(cssSrc.includes(".ai-key-input-wrap.has-saved-key .ai-key-input"), "Missing .has-saved-key input padding CSS");
  assert.ok(
    cssSrc.includes(".ai-key-input-wrap.has-saved-key .ai-key-input::placeholder"),
    "Missing .has-saved-key placeholder CSS"
  );

  assert.ok(modalViewSrc.includes('aiKeyInputWrapEl: ctx.$("ai-key-input-wrap")'), "Missing aiKeyInputWrapEl ref");
  assert.ok(modalViewSrc.includes('aiKeySavedBadgeEl: ctx.$("ai-key-saved-badge")'), "Missing aiKeySavedBadgeEl ref");
  assert.ok(
    modalViewSrc.includes('els.aiKeyInputWrapEl.classList.toggle("has-saved-key", showSavedBadge)'),
    "Missing .has-saved-key toggle in syncModalKeyField"
  );
  assert.ok(
    modalViewSrc.includes('els.aiKeySavedBadgeEl.classList.toggle("hidden", !showSavedBadge)'),
    "Missing badge hidden toggle in syncModalKeyField"
  );
  assert.match(
    modalSrc,
    /els\.llmKeyEl\?\.addEventListener\("input",[\s\S]{0,180}syncKeyField/,
    "Missing llmKeyEl input listener"
  );

  // Behavioral verification of syncModalKeyField badge state transitions
  const wrapEl = { classList: makeFakeClassList() };
  const badgeEl = { classList: makeFakeClassList(["hidden"]) };
  const inputEl = { value: "", disabled: false, placeholder: "" };
  const clearBtn = { classList: makeFakeClassList(["hidden"]) };
  const byId = new Map([
    ["ai-key-input-wrap", wrapEl],
    ["ai-key-saved-badge", badgeEl],
    ["llm-key", inputEl],
    ["btn-key-clear", clearBtn],
  ]);
  const ctx = {
    doc: null,
    stores: { runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: false } },
    state: {
      apiKeysByProvider: new Map([["anthropic", "sk-ant-saved"]]),
      aiConfigsByProvider: new Map(),
      currentProvider: "anthropic",
    },
    actions: {},
    isApiKeysLocked: () => false,
    $: (id) => byId.get(id) || null,
  };
  const view = createAiSettingsModalView(ctx);

  view.syncModalKeyField({ isLoopback: false, modalEditingProvider: "anthropic", hasDraftKey: false });
  assert.equal(wrapEl.classList.contains("has-saved-key"), true);
  assert.equal(badgeEl.classList.contains("hidden"), false);

  // Typing into the key field hides the saved checkmark badge immediately
  inputEl.value = "sk-ant-new";
  view.syncModalKeyField({ isLoopback: false, modalEditingProvider: "anthropic", hasDraftKey: false });
  assert.equal(wrapEl.classList.contains("has-saved-key"), false);
  assert.equal(badgeEl.classList.contains("hidden"), true);
});

test("Task 1 Tidewave browser_eval and tidewave__browser_eval filtered from MCP and LLM tool list", async () => {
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
  assert.equal(
    formatToolSummaryHint("hexdocs_llms_txt", { package: "phoenix_live_view", page: "assigns" }),
    "phoenix_live_view/assigns"
  );
  assert.equal(formatToolSummaryHint("vm_list_files", {}), "");

  const agentSrc = readPublicBundle("agent.js");
  assert.ok(agentSrc.includes("twTools = filterTidewaveTools(rawTwTools)"), "runAgentTurn must filter rawTwTools");
  assert.ok(
    agentSrc.includes("if (isBlockedTidewaveTool(name) || isBlockedTidewaveTool(raw))"),
    "executeTool must block browser_eval"
  );
  assert.equal(agentSrc.includes("Calling ${displayProvider}"), false, "Old stacked Calling status format should be replaced");
  assert.ok(agentSrc.includes("Thinking (${trimmedModel}${effortTag}, step ${step + 1})"), "Step status should use clean Thinking text");
});

test("Task 2 AI Panel Clear button, minimalist collapsed tool disclosures, and single in-place live status", () => {
  const htmlSrc = readPublicFile("ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const chatViewSrc = readPublicFile("__phx/ide/ai/agent_chat_view.js");
  const ctrlSrc = readPublicFile("__phx/ide/ai/agent_controller.js");
  const combinedAiSrc = `${chatViewSrc}\n${ctrlSrc}`;

  // Header Clear button
  const headerStart = htmlSrc.indexOf('id="agent-header-tools"');
  const headerEnd = htmlSrc.indexOf("</div>", headerStart);
  assert.ok(headerStart >= 0 && headerEnd > headerStart);
  const headerSlice = htmlSrc.slice(headerStart, headerEnd);
  assert.ok(headerSlice.includes('id="btn-ai-clear"'), "Missing #btn-ai-clear in #agent-header-tools");
  assert.ok(headerSlice.includes('title="Clear conversation"'), "Missing Clear conversation tooltip");
  assert.ok(headerSlice.includes('aria-label="Clear conversation"'), "Missing Clear conversation aria-label");

  // CSS rules for borderless default-collapsed disclosures and live status
  assert.ok(cssSrc.includes(".ai-tool-disclosure"), "Missing .ai-tool-disclosure CSS");
  assert.ok(cssSrc.includes(".ai-tool-summary"), "Missing .ai-tool-summary CSS");
  assert.ok(
    cssSrc.includes(".ai-tool-disclosure[open] > .ai-tool-summary .ai-tool-chevron"),
    "Missing chevron open rotation CSS"
  );
  assert.ok(cssSrc.includes(".ai-tool-pre"), "Missing .ai-tool-pre CSS");
  assert.ok(cssSrc.includes("max-height: 240px"), "Missing .ai-tool-pre max-height 240px");
  assert.ok(cssSrc.includes(".ai-live-status"), "Missing .ai-live-status CSS");
  assert.ok(cssSrc.includes(".icon-btn:disabled"), "Missing .icon-btn:disabled CSS");

  // JS wiring in agent_controller.js and agent_chat_view.js
  assert.ok(ctrlSrc.includes('const btnAiClear = ctx.$("btn-ai-clear")'), "Missing btnAiClear binding");
  assert.ok(ctrlSrc.includes("if (btnAiClear) btnAiClear.disabled = true;"), "btnAiClear must disable while turn in flight");
  assert.ok(ctrlSrc.includes("if (btnAiClear) btnAiClear.disabled = false;"), "btnAiClear must re-enable in resetAgentTurnUi");
  assert.match(ctrlSrc, /btnAiClear\?\.addEventListener\("click",[\s\S]{0,80}clearAgentChat/, "Missing btnAiClear click listener");
  assert.ok(
    chatViewSrc.includes("agentLogEl?.replaceChildren();") && chatViewSrc.includes("restoreAgentEmpty();"),
    "clearAgentChat must reset DOM and restore empty placeholder"
  );
  assert.ok(chatViewSrc.includes('doc.createElement("details")'), "Tool disclosures must use native <details> via safe DOM API");
  assert.ok(chatViewSrc.includes("ai-tool-disclosure"), "Missing ai-tool-disclosure class");
  assert.ok(ctrlSrc.includes("startAgentToolDisclosure?.(ev)"), "tool_call must create disclosure row");
  assert.ok(ctrlSrc.includes("finishAgentToolDisclosure?.(ev)"), "tool_result must update disclosure row in place");
  assert.ok(
    ctrlSrc.includes("setAgentLiveStatus?.(ev.text)") && ctrlSrc.includes("clearAgentLiveStatus?.()"),
    "Single transient live status must update in place and clear on reset"
  );
  assert.equal(combinedAiSrc.includes("`CALL ${ev.name}"), false, "Old CALL green JSON wall must be removed");
  assert.equal(combinedAiSrc.includes("`RESULT ${ev.name}"), false, "Old RESULT green JSON wall must be removed");
});

test("Task 3 AI Provider Settings 4-card order/rename and #ai-advanced-protocol smart collapse", () => {
  const htmlSrc = readPublicFile("ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const modalViewSrc = readPublicFile("__phx/ide/ai/ai_settings_modal_view.js");
  const modalSrc = readPublicFile("__phx/ide/ai/ai_settings_modal.js");

  // API_FORMATS export order and labels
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

  // Modal field order with API Key, Model ID, Reasoning Effort above #ai-advanced-protocol
  const idxKey = htmlSrc.indexOf('id="llm-key"');
  const idxModel = htmlSrc.indexOf('id="ai-model-input"');
  const idxReasoning = htmlSrc.indexOf('id="ai-reasoning-chips"');
  const idxAdv = htmlSrc.indexOf('<details id="ai-advanced-protocol" class="ai-advanced-protocol">');
  const idxAdvEnd = htmlSrc.indexOf("</details>", idxAdv);
  const idxBaseUrl = htmlSrc.indexOf('id="ai-base-url"');
  const idxFormat = htmlSrc.indexOf('id="ai-format-select"');
  assert.ok(
    idxKey > 0 && idxKey < idxModel && idxModel < idxReasoning && idxReasoning < idxAdv,
    "Core fields must appear above #ai-advanced-protocol"
  );
  assert.ok(
    idxAdv < idxBaseUrl && idxBaseUrl < idxFormat && idxFormat < idxAdvEnd,
    "Base URL and API Format must live inside #ai-advanced-protocol"
  );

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
  assert.equal(
    shouldOpenAdvancedProtocol("custom_deepseek", {
      baseUrl: "https://api.deepseek.com/v1",
      apiFormat: "openai_chat",
    }),
    true
  );
  assert.equal(shouldOpenAdvancedProtocol("__new_profile__", null), true);

  // CSS and ai_settings_modal wiring
  assert.ok(cssSrc.includes(".ai-advanced-protocol"), "Missing .ai-advanced-protocol CSS");
  assert.ok(cssSrc.includes(".ai-advanced-summary"), "Missing .ai-advanced-summary CSS");
  assert.ok(modalViewSrc.includes('aiAdvancedProtocolEl: ctx.$("ai-advanced-protocol")'), "Missing aiAdvancedProtocolEl binding");
  assert.ok(
    modalSrc.includes("els.aiAdvancedProtocolEl.open = shouldOpenAdvancedProtocol(modalEditingProvider, cfg)"),
    "loadProviderIntoModal must sync advanced disclosure state"
  );
});

test("Tasks 1-3 security and UI punctuation guard across AI and workstation files", () => {
  const aiModuleFiles = fs
    .readdirSync(path.join(ROOT, "public/__phx/ide/ai"))
    .filter((f) => f.endsWith(".js"))
    .map((f) => `public/__phx/ide/ai/${f}`);

  for (const rel of [
    "public/ide.html",
    "public/app.js",
    "public/agent.js",
    "public/llm_bridge.js",
    "public/db_viewer.js",
    "public/workspace_db.js",
    "public/annotator.js",
    ...aiModuleFiles,
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const hit = DOM_SINK_RE.exec(src);
    assert.equal(hit, null, `Forbidden DOM/eval sink "${hit?.[0]}" in ${rel}`);
  }

  for (const rel of ["public/ide.html", "public/agent.js", "public/annotator.js", ...aiModuleFiles]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(BANNED_UI_PUNCT_RE.test(src), false, `Forbidden punctuation in ${rel}`);
  }
  for (const fmt of Object.values(API_FORMATS)) {
    assert.equal(BANNED_LABEL_PUNCT_RE.test(fmt.label), false, `Forbidden punctuation in API_FORMATS label (${fmt.label})`);
  }
});

test("Cold M-1..M-4, Context L-1..L-3, and Cold L-1/L-4/L-5 regressions across AI, LLM, DB viewer, VM file ops, and ide.html", () => {
  const appSrc = readPublicBundle("app.js");
  const agentSrc = readPublicBundle("agent.js");
  const htmlSrc = readPublicFile("ide.html");
  const llmSrc = readPublicBundle("llm_bridge.js");
  const dbvSrc = readPublicBundle("db_viewer.js");
  const vmFileOpsSrc = readPublicFile("__phx/ide/vm/vm_file_ops.js");
  const vmTeardownSrc = readPublicFile("__phx/ide/vm/vm_teardown.js");
  const snapRestoreSrc = readPublicFile("__phx/ide/vm/snapshot_restore.js");
  const bootHelpersSrc = readPublicFile("__phx/ide/vm/boot_helpers.js");
  const postBootSrc = readPublicFile("__phx/ide/vm/post_boot_hydrate.js");
  const aiModalSrc = readPublicFile("__phx/ide/ai/ai_settings_modal.js");
  const chromeSrc = readPublicFile("__phx/ide/ui/workstation_chrome.js");
  const termLogsSrc = readPublicFile("__phx/ide/ui/terminal_and_logs.js");
  const phxLifecycleSrc = readPublicFile("__phx/ide/vm/phoenix_lifecycle.js");
  const servicesSrc = readPublicFile("__phx/ide/ui/services_and_bridges.js");
  const ideCtxSrc = readPublicFile("__phx/ide/core/ide_context.js");

  // Cold M-1 normalizeWorkspaceRel and safeWorkspacePath in all 4 vm_file_ops methods + agent pendingLspWrites
  assert.match(
    vmFileOpsSrc,
    /async function readFile\(relPath[\s\S]{0,120}const cleanRel = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRel/
  );
  assert.match(
    vmFileOpsSrc,
    /async function readFileBytes\(relPath[\s\S]{0,160}const cleanRel = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRel/
  );
  assert.match(
    vmFileOpsSrc,
    /async function writeFileBytes\([\s\S]{0,160}const cleanRel = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRel/
  );
  assert.match(
    vmFileOpsSrc,
    /async function writeFile\([\s\S]{0,180}const cleanRelInput = normalizeWorkspaceRel\(relPath\);\s*const abs = safeWorkspacePath\(cleanRelInput/
  );
  assert.ok(
    agentSrc.includes("pendingLspWrites.push({ path: result?.path || safeArgs.path, content: safeArgs.content })"),
    "agent.js must push normalized result?.path into pendingLspWrites"
  );

  // Direct behavioral verification of normalizeWorkspaceRel and safeWorkspacePath
  assert.equal(normalizeWorkspaceRel("/workspace/app/lib/demo.ex"), "lib/demo.ex");
  assert.equal(normalizeWorkspaceRel("././lib/demo.ex/"), "lib/demo.ex");
  assert.equal(normalizeWorkspaceRel("lib/\x00bad.ex"), "lib/\x00bad.ex");
  assert.throws(() => safeWorkspacePath("lib/\x00bad.ex"), /Invalid relative path/);
  assert.throws(() => safeWorkspacePath("../etc/passwd"), /Invalid relative path/);
  assert.equal(safeWorkspacePath("lib/demo.ex"), "/workspace/app/lib/demo.ex");

  // Cold M-2 clearVmLogs clears vmLogLines, pendingLogRenderLines, and vmLogsEl; flushStreamingVmLog clears streamLogLineBuf
  assert.ok(htmlSrc.includes('id="btn-clear-logs"'), "ide.html must include #btn-clear-logs");
  assert.match(
    termLogsSrc,
    /function clearVmLogs\(\)\s*\{[\s\S]{0,220}vmLogLines\.length = 0;\s*pendingLogRenderLines\.length = 0;\s*ctx\.actions\.clearStreamingVmLogBuffer\?\.\(\);\s*vmLogsEl\?\.replaceChildren\(\);/
  );
  assert.ok(termLogsSrc.includes('ctx.$("btn-clear-logs")?.addEventListener("click"'), "terminal_and_logs must bind #btn-clear-logs");
  assert.ok(termLogsSrc.includes('ctx.$("btn-refresh-logs")?.addEventListener("click"'), "terminal_and_logs must bind #btn-refresh-logs");
  assert.match(phxLifecycleSrc, /function flushStreamingVmLog\(\)\s*\{[\s\S]{0,160}streamLogLineBuf = "";/);

  let clearedChildren = false;
  const fakeLogsEl = {
    childNodes: [],
    scrollTop: 0,
    scrollHeight: 0,
    appendChild() {},
    replaceChildren() {
      clearedChildren = true;
    },
  };
  const fakeCtx = createIdeContext({
    runtimeEnv: {},
    storageStore: {},
    trustStore: {},
    dbStore: {},
    fileBus: {},
    modalManager: {},
    doc: {
      getElementById: (id) => (id === "vm-logs" ? fakeLogsEl : null),
      createDocumentFragment: () => ({ appendChild() {} }),
      createTextNode: (t) => ({ textContent: t }),
    },
    win: {},
  });
  const termCtrl = createTerminalAndLogsController(fakeCtx);
  termCtrl.logVm("line one");
  assert.equal(termCtrl.getVmLogLines().length, 1);
  termCtrl.clearVmLogs();
  assert.equal(termCtrl.getVmLogLines().length, 0);
  assert.equal(clearedChildren, true);

  // Cold M-3 vmStopPromise self-clearing fix + bounded await before createKernelWithRestore + bootGen re-check
  assert.ok(vmTeardownSrc.includes("if (ctx.state.vmStopPromise === stopTracked) ctx.state.vmStopPromise = null;"));
  const waitStopCallIdx = snapRestoreSrc.indexOf("if (await waitForPriorVmStopBeforeKernel(ctx, myGen, bootSignal))");
  const createKernelIdx = snapRestoreSrc.indexOf("const createKernelWithRestore =");
  assert.ok(waitStopCallIdx > 0 && createKernelIdx > waitStopCallIdx, "Must await vmStopPromise BEFORE createKernelWithRestore");
  const waitStopFnMatch = snapRestoreSrc.match(/async function waitForPriorVmStopBeforeKernel[\s\S]*?\n\}/);
  assert.ok(waitStopFnMatch, "waitForPriorVmStopBeforeKernel must exist in snapshot_restore.js");
  assert.ok(waitStopFnMatch[0].includes("8000"), "Bounded wait timeout required for vmStopPromise");
  assert.ok(
    waitStopFnMatch[0].includes("if (myGen !== ctx.state.bootGen || bootSignal.aborted) return true;"),
    "Must re-check bootGen after awaiting vmStopPromise"
  );

  // Cold M-4 pendingReopenFilePaths preserved across rapid A -> B -> C preset switches
  assert.ok(ideCtxSrc.includes("pendingReopenFilePaths: null,"));
  assert.match(bootHelpersSrc, /if \(capturedOpenFilePaths\.length > 0\) ctx\.state\.pendingReopenFilePaths = capturedOpenFilePaths;/);
  assert.match(
    bootHelpersSrc,
    /const prevSavedDockLayout =[\s\S]{0,200}workbenchInstance\?\.clearCache\(\);[\s\S]{0,200}writePref\(DEFAULT_DOCK_STORAGE_KEY, prevSavedDockLayout\)/
  );
  assert.match(
    postBootSrc,
    /const filesToReopen = Array\.isArray\(ctx\.state\.pendingReopenFilePaths\)[\s\S]{0,400}ctx\.state\.pendingReopenFilePaths = null;/
  );

  // Context L-1 control-char API key rejection calls syncKeyField
  assert.match(
    aiModalSrc,
    /if \(modalDraftKey && \/\[\\u0000-\\u001f\\u007f\]\/\.test\(modalDraftKey\)\) \{\s*modalDraftKey = null;[\s\S]{0,160}syncKeyField\(/
  );

  // Context L-2 bootPreset resets lastDbInfo via dbStore.resetForVmTeardown() and re-renders machine DB status
  assert.match(
    bootHelpersSrc,
    /dbStore\.resetForVmTeardown\(\);\s*ctx\.actions\.clearCachedDbConfigSnippet\?\.\(\);\s*ctx\.actions\.renderMachineDbStatus\?\.\(\);/
  );
  const dbStore = createDbStore();
  dbStore.updateLastDbInfo({ engine: "postgres", postgresRunning: true, exists: true, sizeBytes: 4096 });
  dbStore.resetForVmTeardown();
  const afterReset = dbStore.getLastDbInfo();
  assert.equal(afterReset.postgresRunning, false);
  assert.equal(afterReset.exists, false);
  assert.equal(afterReset.sizeBytes, 0);

  // Context L-3 applyProjectTemplate flushes streaming log in finally
  assert.match(
    chromeSrc,
    /async function applyProjectTemplate[\s\S]{0,3600}\} finally \{\s*ctx\.actions\.flushStreamingVmLog\?\.\(\);\s*if \(ctx\.state\.templateSwitchInFlightGen === myGen\) \{\s*ctx\.state\.templateSwitchInFlightGen = 0;\s*\}\s*\}/
  );

  // Cold L-1 allocateTerminalId and openOrFocusTerminal respect pending dynamic term:* panels
  assert.match(
    termLogsSrc,
    /function allocateTerminalId[\s\S]{0,600}getPendingDynamicPanelIds\(\)\.filter\(\(id\) => id\.startsWith\("term:"\)\)/
  );
  assert.match(
    termLogsSrc,
    /async function openOrFocusTerminal[\s\S]{0,800}getPendingDynamicPanelIds\(\)\s*\.filter\(\(id\) => id\.startsWith\("term:"\)\)/
  );

  // Cold L-4 modal ARIA dialog semantics + span aria-labelledby for Reasoning Effort and API Format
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

  // Cold L-5 prose colons removed from error/log strings + btnCdpShot uses appendAgentNode(card)
  assert.equal(llmSrc.includes('Invalid Gemini model name: "'), false);
  assert.ok(llmSrc.includes('Invalid Gemini model name "${model}".'));
  assert.equal(dbvSrc.includes("MCP error: "), false);
  assert.ok(dbvSrc.includes("MCP error (${msg})"));
  assert.equal(agentSrc.includes("Tidewave MCP HTTP ${res.status}:"), false);
  assert.equal(agentSrc.includes("MCP error: "), false);
  assert.equal(agentSrc.includes("Gemini blocked prompt: "), false);
  assert.equal(agentSrc.includes("HTTP ${res.status}:"), false);
  assert.equal(appSrc.includes("agentLogEl.appendChild(card)"), false);
  assert.ok(servicesSrc.includes("ctx.actions.appendAgentNode?.(card);"));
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
    assert.equal(appSrc.includes(bannedLog), false, `Found leftover prose colon in app.js bundle (${bannedLog})`);
  }
});

test("16.7 Fable LOW vm_write_file rejects missing/non-string content without wiping files, zero XSS sinks, and #llm-key type=text", async () => {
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
      toolEvents.every(
        (ev) => ev.ok === false && ev.isError === true && ev.result.includes("vm_write_file requires a string content argument")
      ),
      "Both malformed vm_write_file tool calls must return structured string-content error"
    );
    const secondReqMessages = sentBodies[1]?.messages || [];
    const toolResultMsg = secondReqMessages.find(
      (m) => m.role === "user" && Array.isArray(m.content) && m.content[0]?.type === "tool_result"
    );
    assert.ok(
      toolResultMsg &&
        toolResultMsg.content.every(
          (b) => typeof b.content === "string" && b.content.includes("vm_write_file requires a string content argument")
        ),
      "LLM must receive valid string tool_result errors for malformed vm_write_file calls"
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  // Zero forbidden DOM XSS sinks across public modules
  for (const fname of ["sw.js", "bridge.js", "ws_shim.js", "workspace_db.js", "app.js", "agent.js"]) {
    const src = readPublicFile(fname);
    const m = DOM_SINK_RE.exec(src);
    assert.equal(m, null, `Forbidden DOM XSS sink "${m?.[0]}" found in public/${fname}`);
  }

  // #llm-key MUST remain type="text"
  const ideHtml = readPublicFile("ide.html");
  assert.match(
    ideHtml,
    /<input[^>]*id="llm-key"[^>]*type="text"|<input[^>]*type="text"[^>]*id="llm-key"/,
    '#llm-key must remain type="text"'
  );
});

test("19.5 MEDIUM-3 built-in AI baseUrl pinned against localStorage poisoning and cdpConsentGranted strictly in-memory", () => {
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
  assert.equal(
    serialized.builtins.anthropic.baseUrl,
    DEFAULT_ENDPOINTS.anthropic,
    "serializeAiProfilesState must pin built-in baseUrl to official endpoint"
  );
  assert.equal(
    serialized.custom[0].baseUrl,
    "https://relay.example.com/v1",
    "serializeAiProfilesState must preserve validated custom profile baseUrl"
  );

  // cdpConsentGranted initializes false strictly in memory in ide_context.js and never touches localStorage
  const ideCtx = createIdeContext({});
  assert.equal(ideCtx.state.cdpConsentGranted, false, "cdpConsentGranted must initialize false in memory");
  const ideCtxSrc = readPublicFile("__phx/ide/core/ide_context.js");
  const modalsSrc = readPublicFile("__phx/ide/ui/workstation_modals.js");
  const appSrc = readPublicBundle("app.js");
  assert.ok(ideCtxSrc.includes("cdpConsentGranted: false,"), "ide_context.js must initialize cdpConsentGranted false");
  assert.ok(modalsSrc.includes("ctx.state.cdpConsentGranted = true;"), "workstation_modals.js must set cdpConsentGranted in memory");
  assert.equal(appSrc.includes("phx_poc_cdp_consent"), false, "cdpConsentGranted must never read or write localStorage");
});

test("AI Agent default maxSteps is unlimited (>8 tool steps) while explicit finite maxSteps still caps", async () => {
  let unlimitedReqCount = 0;
  let cappedReqCount = 0;
  let listCalls = 0;
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      void body;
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
    assert.equal(cappedReqCount, 2, "Explicit finite maxSteps 2 must stop after 2 LLM steps");
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("First-class 5-provider catalog (Claude 5.6, GPT-6, Gemini Helium, DeepSeek, OpenRouter), tokenized search, and wire adapters", async () => {
  // 1. Five first-class built-in providers including DeepSeek pinned to official endpoint
  assert.deepEqual(
    BUILTIN_AI_PROVIDERS.map((p) => p.id),
    ["anthropic", "openai", "gemini", "deepseek", "openrouter"]
  );
  assert.equal(DEFAULT_ENDPOINTS.deepseek, "https://api.deepseek.com/v1");
  assert.equal(PROVIDER_MODELS.anthropic[0].value, "claude-sonnet-5-6");
  assert.equal(PROVIDER_MODELS.deepseek[0].value, "deepseek-v4-pro");

  // 2. Primary 2x2 grid vs collapsed Older/More split
  const anthSplit = splitModelPresetsByTier(PROVIDER_MODELS.anthropic);
  assert.equal(anthSplit.primary.length, 4);
  assert.deepEqual(anthSplit.secondary.map((m) => m.value), ["claude-sonnet-5-5", "claude-opus-5-5"]);
  const openaiSplit = splitModelPresetsByTier(PROVIDER_MODELS.openai);
  assert.equal(openaiSplit.primary.length, 4);
  assert.deepEqual(openaiSplit.secondary.map((m) => m.value), ["gpt-6.2-astra"]);

  // 3. Ergonomic tokenized search across IDs, display names, aliases, and tiers
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.anthropic, "5.6").map((m) => m.value),
    ["claude-sonnet-5-6", "claude-opus-5-6"]
  );
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.anthropic, "opus 5.6").map((m) => m.value),
    ["claude-opus-5-6"]
  );
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.anthropic, "5.5").map((m) => m.value),
    ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"]
  );
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.openai, "6.2").map((m) => m.value),
    ["gpt-6.2-sol", "gpt-6.2-astra"]
  );
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.gemini, "helium").map((m) => m.value),
    ["gemini-helium"]
  );
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.gemini, "helion").map((m) => m.value),
    ["gemini-helium"]
  );
  assert.deepEqual(
    filterModelsByQuery(PROVIDER_MODELS.deepseek, "v4.1").map((m) => m.value),
    ["deepseek-flash"]
  );

  // 4. Claude 5.6 reasoning rules (xhigh enabled, between_tools restricted strictly to Sonnet 5.5)
  const s56Efforts = getReasoningEffortOptions({ provider: "anthropic", apiFormat: "anthropic_messages", model: "claude-sonnet-5-6" }).map((o) => o.value);
  assert.ok(s56Efforts.includes("xhigh"), "Claude 5.6 must expose xhigh effort");
  assert.equal(s56Efforts.includes("between_tools"), false, "Claude 5.6 must NOT expose between_tools (400 error upstream)");

  const s55Efforts = getReasoningEffortOptions({ provider: "anthropic", apiFormat: "anthropic_messages", model: "claude-sonnet-5-5" }).map((o) => o.value);
  assert.ok(s55Efforts.includes("between_tools"), "Sonnet 5.5 must retain between_tools");
  assert.equal(s55Efforts.includes("xhigh"), false);

  // 5. Gemini Helium supports multimodal function responses & minimal thinkingLevel
  assert.equal(supportsGeminiMultimodalFunctionResponse("gemini-helium"), true);
  const heliumEfforts = getReasoningEffortOptions({ provider: "gemini", apiFormat: "gemini", model: "gemini-helium" }).map((o) => o.value);
  assert.ok(heliumEfforts.includes("minimal"));

  // 6. DeepSeek wire hint and payload mapping (thinking disabled on none, enabled + reasoning_effort on max)
  assert.equal(getReasoningWireHint({ provider: "deepseek", apiFormat: "openai_chat" }), "thinking + reasoning_effort");
  const dsEfforts = getReasoningEffortOptions({ provider: "deepseek", apiFormat: "openai_chat", model: "deepseek-v4-pro" }).map((o) => o.value);
  assert.deepEqual(dsEfforts, ["default", "none", "low", "high", "max"]);

  const capturedPayloads = [];
  const mockFetch = async (_url, init) => {
    capturedPayloads.push(JSON.parse(init.body));
    return { ok: true, status: 200, text: async () => JSON.stringify({ choices: [{ message: { role: "assistant", content: "ok" } }], content: [{ type: "text", text: "ok" }] }) };
  };
  const chatAdapter = getWireAdapter("openai_chat");
  await chatAdapter.callModel({
    session: { messages: [{ role: "user", content: "hi" }] },
    url: "https://api.deepseek.com/v1/chat/completions",
    apiKey: "sk-ds-test",
    model: "deepseek-v4-pro",
    provider: "deepseek",
    systemPrompt: "sys",
    tools: [],
    reasoningEffort: "none",
    fetchImpl: mockFetch,
  });
  await chatAdapter.callModel({
    session: { messages: [{ role: "user", content: "hi" }] },
    url: "https://api.deepseek.com/v1/chat/completions",
    apiKey: "sk-ds-test",
    model: "deepseek-v4-pro",
    provider: "deepseek",
    systemPrompt: "sys",
    tools: [],
    reasoningEffort: "max",
    fetchImpl: mockFetch,
  });
  assert.deepEqual(capturedPayloads[0].thinking, { type: "disabled" });
  assert.equal(capturedPayloads[0].reasoning_effort, undefined);
  assert.deepEqual(capturedPayloads[1].thinking, { type: "enabled" });
  assert.equal(capturedPayloads[1].reasoning_effort, "max");

  // Anthropic xhigh bumps max_tokens to 32768 and sets adaptive thinking + output_config.effort
  const anthAdapter = getWireAdapter("anthropic_messages");
  await anthAdapter.callModel({
    session: { messages: [{ role: "user", content: "hi" }] },
    url: "https://api.anthropic.com/v1/messages",
    apiKey: "sk-ant-test",
    model: "claude-opus-5-6",
    systemPrompt: "sys",
    tools: [],
    reasoningEffort: "xhigh",
    fetchImpl: mockFetch,
  });
  assert.equal(capturedPayloads[2].max_tokens, 32768);
  assert.deepEqual(capturedPayloads[2].thinking, { type: "adaptive" });
  assert.deepEqual(capturedPayloads[2].output_config, { effort: "xhigh" });
});
