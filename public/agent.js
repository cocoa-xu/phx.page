// ============================================================================
// BYOK Zero-Trust Browser AI Agent + Tidewave MCP Client
//
// Security guarantees:
//   - API key stays strictly in browser memory (never enters the Linux VM).
//   - Browser fetch() calls Anthropic / OpenAI / Gemini / OpenRouter / custom
//     validated endpoints directly with `credentials: "omit"` and
//     `redirect: "error"` (zero backend proxy, zero Wisp relay).
//   - Custom endpoints validated via validateEndpointUrl(): https:// only, OR
//     http:// strictly on loopback (127.0.0.1 / localhost / [::1]); empty API
//     keys allowed ONLY on loopback endpoints.
//   - Speaks MCP JSON-RPC directly to Tidewave inside the VM at
//     /__vm/4000/tidewave/mcp and exposes VM file read/write tools.
// ============================================================================

import {
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  DEFAULT_FORMAT_BY_PROVIDER,
  isLoopbackHost,
  isOpenRouterTarget,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  getReasoningWireHint,
  validateEndpointUrl,
  resolveEndpointUrl,
} from "./llm_bridge.js";

export {
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  DEFAULT_FORMAT_BY_PROVIDER,
  isLoopbackHost,
  isOpenRouterTarget,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  getReasoningWireHint,
  validateEndpointUrl,
  resolveEndpointUrl,
};

const nativeFetch = globalThis.fetch.bind(globalThis);
const LLM_REQUEST_TIMEOUT_MS = 300000;
const MAX_TOOL_RESULT_CHARS = 24000;
const MAX_STEP_LIMIT_MESSAGE = "Stopped after reaching the maximum tool step limit";

function createAbortError(message = "Agent turn stopped") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function throwIfAborted(signal) {
  if (signal?.aborted) {
    const reason = signal.reason;
    if (reason instanceof Error) throw reason;
    throw createAbortError(typeof reason === "string" && reason ? reason : "Agent turn stopped");
  }
}

function truncateToolResultForLlm(text, maxChars = MAX_TOOL_RESULT_CHARS) {
  const str = String(text ?? "");
  if (str.length <= maxChars) return str;
  const omitted = str.length - maxChars;
  return `${str.slice(0, maxChars)}\n... (truncated ${omitted} chars to fit context limit)`;
}

async function fetchJsonWithTimeout({
  url,
  init,
  label,
  apiKey = "",
  signal = null,
  timeoutMs = LLM_REQUEST_TIMEOUT_MS,
}) {
  throwIfAborted(signal);
  const controller = new AbortController();
  let timedOut = false;
  const onExternalAbort = () => {
    try {
      controller.abort(signal.reason || createAbortError("Agent turn stopped"));
    } catch {
      controller.abort();
    }
  };
  if (signal) {
    signal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      controller.abort(
        createAbortError(`${label} request timed out after ${Math.round(timeoutMs / 1000)} seconds`)
      );
    } catch {
      controller.abort();
    }
  }, timeoutMs);

  try {
    const res = await nativeFetch(url, { ...init, signal: controller.signal });
    return await readJsonResponse(res, label, apiKey);
  } catch (err) {
    if (timedOut) {
      throw new Error(`${label} request timed out after ${Math.round(timeoutMs / 1000)} seconds`);
    }
    if (signal?.aborted) {
      throw createAbortError("Agent turn stopped");
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (signal) {
      signal.removeEventListener("abort", onExternalAbort);
    }
  }
}

export const BLOCKED_TIDEWAVE_TOOLS = Object.freeze(["browser_eval", "tidewave__browser_eval"]);
const BLOCKED_TIDEWAVE_TOOL_SET = new Set(BLOCKED_TIDEWAVE_TOOLS);

export function isBlockedTidewaveTool(name) {
  if (typeof name !== "string") return false;
  return BLOCKED_TIDEWAVE_TOOL_SET.has(name.trim().toLowerCase());
}

export function filterTidewaveTools(tools) {
  if (!Array.isArray(tools)) return [];
  return tools.filter(
    (t) => t && typeof t.name === "string" && !isBlockedTidewaveTool(t.name)
  );
}

export function formatToolSummaryHint(name, args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return "";
  const compact = (val, maxLen = 64) => {
    if (val === undefined || val === null) return "";
    const s = String(val).replace(/\s+/g, " ").trim();
    if (!s) return "";
    return s.length > maxLen ? `${s.slice(0, maxLen - 3)}...` : s;
  };
  if (name === "live_debugger_get_trace_detail" && args.pid != null) {
    const pid = compact(args.pid, 24);
    const tid = args.trace_id != null ? ` #${args.trace_id}` : "";
    return compact(`${pid}${tid}`, 64);
  }
  if (name === "hexdocs_llms_txt" && args.package) {
    const pkg = compact(args.package, 32);
    const page = compact(args.page, 32);
    return page ? compact(`${pkg}/${page}`, 64) : pkg;
  }
  const priorityKeys = [
    "path",
    "file",
    "reference",
    "module",
    "package",
    "pid",
    "url",
    "query",
    "sql",
    "code",
    "expression",
    "pattern",
    "name",
  ];
  for (const key of priorityKeys) {
    if (typeof args[key] === "string" || typeof args[key] === "number") {
      const hit = compact(args[key], 64);
      if (hit) return hit;
    }
  }
  for (const val of Object.values(args)) {
    if (typeof val === "string" || typeof val === "number") {
      const hit = compact(val, 64);
      if (hit) return hit;
    }
  }
  return "";
}

let mcpReqId = 1;

export class TidewaveMcpClient {
  constructor(endpoint = "/__vm/4000/tidewave/mcp") {
    this.endpoint = endpoint;
    this.sessionId = null;
    this.initialized = false;
    this.tools = [];
  }

  async rpc(method, params = {}, signal = null) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (this.sessionId) headers["Mcp-Session-Id"] = this.sessionId;
    const fetchInit = {
      method: "POST",
      headers,
      redirect: "error",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: mcpReqId++,
        method,
        params,
      }),
    };
    if (signal) fetchInit.signal = signal;
    const res = await fetch(this.endpoint, fetchInit);
    const sid = res.headers.get("mcp-session-id");
    if (sid) this.sessionId = sid;
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Tidewave MCP HTTP ${res.status} (${text.slice(0, 300)})`);
    }
    // Handle JSON or SSE data: {...}
    const trimmed = text.trim();
    if (trimmed.startsWith("{")) {
      const json = JSON.parse(trimmed);
      if (json.error) throw new Error(`MCP error (${JSON.stringify(json.error)})`);
      return json.result;
    }
    const lines = trimmed.split("\n").filter((l) => l.startsWith("data:"));
    if (lines.length) {
      const last = lines[lines.length - 1].slice(5).trim();
      const json = JSON.parse(last);
      if (json.error) throw new Error(`MCP error (${JSON.stringify(json.error)})`);
      return json.result;
    }
    return { raw: trimmed };
  }

  async connect(signal = null) {
    await this.rpc(
      "initialize",
      {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "phx.page", version: "0.1.0" },
      },
      signal
    );
    this.initialized = true;
    const listed = await this.rpc("tools/list", {}, signal);
    this.tools = filterTidewaveTools(listed?.tools || []);
    return this.tools;
  }

  async callTool(name, args = {}, signal = null) {
    if (!this.initialized) await this.connect(signal);
    return this.rpc("tools/call", { name, arguments: args }, signal);
  }
}

const LOCAL_FILE_TOOLS = [
  {
    name: "vm_list_files",
    description: "List editable Elixir/HEEx/config files in /workspace/app.",
    inputSchema: { type: "object", properties: {}, required: [] },
  },
  {
    name: "vm_read_file",
    description: "Read a file inside /workspace/app by relative path (e.g. lib/demo_web/live/home_live.ex).",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
  },
  {
    name: "vm_write_file",
    description: "Write full updated contents to a file inside /workspace/app. Phoenix code_reloader recompiles automatically.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        content: { type: "string" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "live_debugger_list_views",
    description: "List active Phoenix LiveView processes tracked by LiveDebugger (PIDs, modules, socket IDs, trace counts).",
    inputSchema: { type: "object", properties: {}, required: [] },
  },
  {
    name: "live_debugger_get_state",
    description: "Inspect full untruncated assigns, temporary assigns, and component tree of a LiveView PID (or LiveComponent CID).",
    inputSchema: {
      type: "object",
      properties: {
        pid: { type: "string", description: "PID string like 0.512.0" },
        cid: { type: "integer", description: "Optional LiveComponent CID integer" },
      },
      required: ["pid"],
    },
  },
  {
    name: "live_debugger_get_traces",
    description: "List recent callback traces (handle_event, handle_info, mount, render) and diffs captured by LiveDebugger for a PID, with execution times in microseconds.",
    inputSchema: {
      type: "object",
      properties: {
        pid: { type: "string", description: "PID string like 0.512.0" },
        limit: { type: "integer", description: "Max traces to return (default 20)" },
      },
      required: ["pid"],
    },
  },
  {
    name: "live_debugger_get_trace_detail",
    description: "Fetch full untruncated details of a single LiveDebugger trace by ID, including args, return_value, pre/post assigns diff, exact clause file:line, and error stacktrace.",
    inputSchema: {
      type: "object",
      properties: {
        pid: { type: "string" },
        trace_id: { type: "integer", description: "Non-positive trace ID such as 0, -1, -42" },
        include_private: { type: "boolean", description: "Include socket.private (default false)" },
      },
      required: ["pid", "trace_id"],
    },
  },
  {
    name: "hexdocs_llms_txt",
    description: "Fetch official ExDoc v0.40+ llms.txt or Markdown doc page directly from hexdocs.pm/<package>/llms.txt.",
    inputSchema: {
      type: "object",
      properties: {
        package: { type: "string", description: "Hex package name, e.g. phoenix_live_view, ecto_sqlite3, ash, req_llm" },
        page: { type: "string", description: "Optional doc page path without .md (leave empty for llms.txt index)" },
      },
      required: ["package"],
    },
  },
  {
    name: "cdp_screenshot",
    description: "Capture a 100% pixel-exact PNG screenshot of the running Phoenix app via in-VM Headless Chromium CDP (requires Headless CDP enabled).",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "URL inside VM, default http://127.0.0.1:4000/" },
        width: { type: "integer", description: "Viewport width (default 1280)" },
        height: { type: "integer", description: "Viewport height (default 800)" },
        full_page: { type: "boolean", description: "Capture full scrollable page" },
      },
    },
  },
  {
    name: "cdp_eval",
    description: "Evaluate JavaScript inside in-VM Headless Chromium via CDP Runtime.evaluate (for DOM checks, styles, or browser assertions).",
    inputSchema: {
      type: "object",
      properties: { expression: { type: "string" } },
      required: ["expression"],
    },
  },
  {
    name: "cdp_perf_metrics",
    description: "Read real Chrome DevTools Protocol Performance.getMetrics (JSHeapUsedSize, LayoutCount, RecalcStyleCount, Nodes, etc.) from in-VM Headless Chromium.",
    inputSchema: { type: "object", properties: {} },
  },
];

const SYSTEM_PROMPT = [
  "You are an expert Elixir & Phoenix LiveView engineer running inside a browser-native Phoenix IDE.",
  "You have direct access to Tidewave MCP tools (tidewave__project_eval, tidewave__execute_sql_query, tidewave__get_logs, tidewave__get_source_location, tidewave__get_docs), LiveDebugger runtime inspection tools (live_debugger_list_views, live_debugger_get_state, live_debugger_get_traces, live_debugger_get_trace_detail), HexDocs llms.txt (hexdocs_llms_txt), optional Headless Chromium CDP tools (cdp_screenshot, cdp_eval, cdp_perf_metrics), and workspace file tools (vm_list_files, vm_read_file, vm_write_file).",
  "When the user sends Live Preview annotations or LiveDebugger traces or assigns, inspect the exact HEEx @caller or callback clause location provided, read the relevant file with vm_read_file, and update it cleanly with vm_write_file.",
  "Keep edits clean, minimal, and valid Elixir/HEEx. Tailwind v4 browser runtime is loaded so any standard Tailwind v4 class works immediately.",
].join("\n");

function parseImageDataUrl(dataUrl) {
  if (typeof dataUrl !== "string") return null;
  const trimmed = dataUrl.trim();
  const m = /^data:(image\/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$/.exec(trimmed);
  if (!m) return null;
  const base64 = m[2].replace(/\s+/g, "");
  if (!base64) return null;
  const mediaType = m[1].toLowerCase();
  return {
    mediaType,
    base64,
    dataUrl: `data:${mediaType};base64,${base64}`,
  };
}

function parseToolArgs(rawArgs) {
  if (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    return rawArgs;
  }
  if (typeof rawArgs === "string" && rawArgs.trim()) {
    try {
      const parsed = JSON.parse(rawArgs);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch {
      // Fall through to empty object
    }
  }
  return {};
}

function extractMessageText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === "string" ? part : typeof part?.text === "string" ? part.text : ""))
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function sanitizeGeminiSchema(schema) {
  if (!schema || typeof schema !== "object") return undefined;
  const out = {};

  if (Array.isArray(schema.type)) {
    const nonNull = schema.type.find((t) => t !== "null");
    if (nonNull) out.type = nonNull;
    if (schema.type.includes("null")) out.nullable = true;
  } else if (typeof schema.type === "string") {
    out.type = schema.type;
  }

  if (typeof schema.description === "string" && schema.description) {
    out.description = schema.description;
  }
  if (typeof schema.format === "string" && schema.format) {
    out.format = schema.format;
  }
  if (typeof schema.nullable === "boolean") {
    out.nullable = schema.nullable;
  }
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    out.enum = schema.enum.map((v) => String(v));
  }
  if (typeof schema.minimum === "number") out.minimum = schema.minimum;
  if (typeof schema.maximum === "number") out.maximum = schema.maximum;

  if (schema.items && typeof schema.items === "object") {
    const cleanItems = sanitizeGeminiSchema(schema.items);
    if (cleanItems) out.items = cleanItems;
  }

  if (schema.properties && typeof schema.properties === "object") {
    const cleanProps = {};
    for (const [k, v] of Object.entries(schema.properties)) {
      const cleanVal = sanitizeGeminiSchema(v);
      if (cleanVal) cleanProps[k] = cleanVal;
    }
    const propKeys = Object.keys(cleanProps);
    if (propKeys.length > 0) {
      out.properties = cleanProps;
      if (Array.isArray(schema.required)) {
        const validReq = schema.required.filter((r) => Object.hasOwn(cleanProps, r));
        if (validReq.length > 0) out.required = validReq;
      }
    }
  }

  // Gemini REST API rejects OBJECT schemas with empty/missing properties on function parameters
  if (out.type === "object" && !out.properties) {
    return undefined;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function redactSecrets(text, apiKey = "") {
  let out = String(text ?? "");
  if (typeof apiKey === "string" && apiKey.length >= 8) {
    out = out.split(apiKey).join("[REDACTED]");
    try {
      const encoded = encodeURIComponent(apiKey);
      if (encoded && encoded !== apiKey) {
        out = out.split(encoded).join("[REDACTED]");
      }
    } catch {
      // Ignore URI encoding edge cases
    }
  }
  out = out.replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, "sk-[REDACTED]");
  out = out.replace(/\bAIza[0-9A-Za-z_-]{8,}\b/g, "AIza[REDACTED]");
  return out;
}

async function readJsonResponse(res, label, apiKey = "") {
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    const safeText = redactSecrets(text, apiKey);
    if (!res.ok) {
      throw new Error(`${label} HTTP ${res.status} (${safeText.slice(0, 300)})`);
    }
    throw new Error(`${label} returned invalid JSON (HTTP ${res.status}, ${safeText.slice(0, 200)})`);
  }
  if (!res.ok) {
    const msg =
      data?.error?.message ||
      (typeof data?.error === "string" ? data.error : null) ||
      data?.message ||
      `${label} HTTP ${res.status}`;
    throw new Error(redactSecrets(msg, apiKey));
  }
  return data;
}

async function callAnthropicMessages({
  url,
  apiKey,
  model,
  systemPrompt,
  messages,
  tools,
  reasoningEffort = "default",
  signal = null,
}) {
  const anthropicTools = tools.map((t) => ({
    name: t.name,
    description: t.description || "",
    input_schema: t.inputSchema || { type: "object", properties: {} },
  }));
  const headers = {
    "Content-Type": "application/json",
    "anthropic-version": "2023-06-01",
    "anthropic-dangerous-direct-browser-access": "true",
  };
  if (apiKey) headers["x-api-key"] = apiKey;

  const hasEffort = Boolean(reasoningEffort && reasoningEffort !== "default");
  const payload = {
    model,
    max_tokens: hasEffort ? 16384 : 8192,
    system: systemPrompt,
    messages,
  };
  if (reasoningEffort === "between_tools") {
    payload.thinking = { type: "between_tools" };
  } else if (hasEffort) {
    payload.thinking = { type: "adaptive" };
    payload.output_config = { effort: reasoningEffort };
  }
  if (anthropicTools.length > 0) payload.tools = anthropicTools;

  return fetchJsonWithTimeout({
    url,
    init: {
      method: "POST",
      headers,
      credentials: "omit",
      redirect: "error",
      body: JSON.stringify(payload),
    },
    label: "Anthropic",
    apiKey,
    signal,
  });
}

async function callOpenAiChat({
  url,
  apiKey,
  model,
  provider = "openai",
  systemPrompt,
  messages,
  tools,
  reasoningEffort = "default",
  signal = null,
}) {
  const oaTools = tools.map((t) => ({
    type: "function",
    function: {
      name: t.name,
      description: t.description || "",
      parameters: t.inputSchema || { type: "object", properties: {} },
    },
  }));
  const headers = {
    "Content-Type": "application/json",
  };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const payload = {
    model,
    messages: [{ role: "system", content: systemPrompt }, ...messages],
  };
  if (reasoningEffort && reasoningEffort !== "default") {
    if (isOpenRouterTarget(provider, url)) {
      payload.reasoning = { effort: reasoningEffort };
    } else {
      payload.reasoning_effort = reasoningEffort;
    }
  }
  if (oaTools.length > 0) payload.tools = oaTools;

  return fetchJsonWithTimeout({
    url,
    init: {
      method: "POST",
      headers,
      credentials: "omit",
      redirect: "error",
      body: JSON.stringify(payload),
    },
    label: "OpenAI Chat",
    apiKey,
    signal,
  });
}

async function callOpenAiResponses({
  url,
  apiKey,
  model,
  systemPrompt,
  input,
  tools,
  reasoningEffort = "default",
  signal = null,
}) {
  const respTools = tools.map((t) => ({
    type: "function",
    name: t.name,
    description: t.description || "",
    parameters: t.inputSchema || { type: "object", properties: {} },
    strict: false,
  }));
  const headers = {
    "Content-Type": "application/json",
  };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const payload = {
    model,
    instructions: systemPrompt,
    input,
  };
  if (reasoningEffort && reasoningEffort !== "default") {
    payload.reasoning = { effort: reasoningEffort };
  }
  if (respTools.length > 0) payload.tools = respTools;

  return fetchJsonWithTimeout({
    url,
    init: {
      method: "POST",
      headers,
      credentials: "omit",
      redirect: "error",
      body: JSON.stringify(payload),
    },
    label: "OpenAI Responses",
    apiKey,
    signal,
  });
}

async function callGemini({
  url,
  apiKey,
  model = "",
  systemPrompt,
  contents,
  tools,
  reasoningEffort = "default",
  signal = null,
}) {
  const declarations = tools.map((t) => {
    const decl = {
      name: t.name,
      description: t.description || "",
    };
    const params = sanitizeGeminiSchema(t.inputSchema);
    if (params) decl.parameters = params;
    return decl;
  });

  const headers = {
    "Content-Type": "application/json",
  };
  if (apiKey) headers["x-goog-api-key"] = apiKey;

  const payload = {
    systemInstruction: {
      parts: [{ text: systemPrompt }],
    },
    contents,
  };
  if (reasoningEffort && reasoningEffort !== "default") {
    const legacy25Re = /(?:^|[/:])gemini-2\.5(?:[.-]|[:/?]|$)/i;
    if (legacy25Re.test(String(model || "")) || legacy25Re.test(String(url || ""))) {
      const budgets = { minimal: 0, low: 2048, medium: 8192, high: 24576, xhigh: 32768 };
      payload.generationConfig = {
        thinkingConfig: { thinkingBudget: budgets[reasoningEffort] ?? 8192 },
      };
    } else {
      payload.generationConfig = {
        thinkingConfig: { thinkingLevel: reasoningEffort.toUpperCase() },
      };
    }
  }
  if (declarations.length > 0) {
    payload.tools = [{ functionDeclarations: declarations }];
  }

  return fetchJsonWithTimeout({
    url,
    init: {
      method: "POST",
      headers,
      credentials: "omit",
      redirect: "error",
      body: JSON.stringify(payload),
    },
    label: "Gemini",
    apiKey,
    signal,
  });
}

export async function runAgentTurn({
  provider = "openai", // "anthropic" | "openai" | "gemini" | "openrouter" | "custom" | "custom_<slug>"
  providerLabel = null, // optional human-friendly profile display name (e.g. "DeepSeek", "Local Ollama")
  apiFormat = null, // "openai_chat" | "openai_responses" | "anthropic_messages" | "gemini"
  baseUrl = null, // optional custom base URL (defaults from DEFAULT_ENDPOINTS[provider])
  apiKey = "",
  model,
  reasoningEffort = "default",
  userPrompt,
  annotationPayload = null,
  annotatedPng = null,
  liveDebuggerContexts = [],
  cdpScreenshotDataUrl = null,
  cdpPng = null,
  tidewave = null,
  ldBridge = null,
  cdpManager = null,
  expertLsp = null,
  fetchHexDocs = null,
  vmFileOps = null,
  maxSteps = Infinity,
  systemPrompt = SYSTEM_PROMPT,
  signal = null,
  onEvent = () => {},
  onTurnEnd = null,
}) {
  throwIfAborted(signal);
  const stepLimit =
    typeof maxSteps === "number" && Number.isFinite(maxSteps) && maxSteps > 0
      ? Math.floor(maxSteps)
      : Infinity;
  const normalizedProvider = String(provider || "openai").trim().toLowerCase();
  const displayProvider =
    (typeof providerLabel === "string" && providerLabel.trim()) || normalizedProvider;
  const defaultFormat = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, normalizedProvider)
    ? DEFAULT_FORMAT_BY_PROVIDER[normalizedProvider]
    : "openai_chat";
  const resolvedFormat =
    (typeof apiFormat === "string" && apiFormat.trim()) || defaultFormat;

  if (!Object.hasOwn(API_FORMATS, resolvedFormat)) {
    throw new Error(
      `Unsupported apiFormat "${resolvedFormat}". Expected one of ${Object.keys(API_FORMATS).join(", ")}.`
    );
  }

  const defaultEndpoint = Object.hasOwn(DEFAULT_ENDPOINTS, normalizedProvider)
    ? DEFAULT_ENDPOINTS[normalizedProvider]
    : "";
  const rawBaseUrl =
    (typeof baseUrl === "string" && baseUrl.trim()) || defaultEndpoint || "";
  if (!rawBaseUrl) {
    throw new Error(
      "Enter a custom API Base URL first (e.g. https://relay.example.com/v1 or http://localhost:11434/v1)."
    );
  }

  const validated = validateEndpointUrl(rawBaseUrl);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  const trimmedKey = typeof apiKey === "string" ? apiKey.trim() : "";
  if (!trimmedKey && !validated.isLoopback) {
    throw new Error(
      "Enter your own API key first (kept only in browser memory). Empty keys are only allowed for local loopback endpoints (localhost / 127.0.0.1 / [::1])."
    );
  }
  if (trimmedKey && /[\u0000-\u001f\u007f]/.test(trimmedKey)) {
    throw new Error("API key contains invalid control characters.");
  }

  const trimmedModel = typeof model === "string" ? model.trim() : "";
  if (!trimmedModel) {
    throw new Error("Select or enter a model ID first.");
  }

  const endpointUrl = resolveEndpointUrl(validated.url, resolvedFormat, trimmedModel);
  const effectiveEffort = normalizeReasoningEffort(reasoningEffort, {
    provider: normalizedProvider,
    apiFormat: resolvedFormat,
    model: trimmedModel,
    baseUrl: validated.url,
  });
  const effortTag = effectiveEffort !== "default" ? `, ${effectiveEffort}` : "";

  let twTools = [];
  if (tidewave && typeof tidewave.connect === "function") {
    try {
      throwIfAborted(signal);
      const rawTwTools = await tidewave.connect(signal);
      throwIfAborted(signal);
      twTools = filterTidewaveTools(rawTwTools);
      onEvent({
        type: "status",
        phase: "mcp",
        text: `Tidewave MCP connected (${twTools.length} tools)`,
      });
    } catch (err) {
      if (signal?.aborted || err?.name === "AbortError") throw err;
      onEvent({
        type: "status",
        phase: "mcp",
        text: `Tidewave MCP unavailable (${err.message}), using file tools`,
      });
    }
  }

  const allTools = [
    ...LOCAL_FILE_TOOLS,
    ...twTools.map((t) => {
      const rawName = t.name.startsWith("tidewave__")
        ? t.name.slice("tidewave__".length)
        : t.name;
      return {
        name: `tidewave__${rawName}`,
        rawName,
        description: `[Tidewave MCP] ${t.description || rawName}`,
        inputSchema: t.inputSchema || { type: "object", properties: {} },
      };
    }),
  ];

  let promptText = userPrompt || "";
  const images = [];
  const pushImage = (rawDataUrl) => {
    const parsed = parseImageDataUrl(rawDataUrl);
    if (parsed && !images.some((img) => img.dataUrl === parsed.dataUrl)) {
      images.push(parsed);
    }
  };

  if (annotationPayload && (annotationPayload.count > 0 || annotationPayload.strokeCount > 0)) {
    const compactEls = (annotationPayload.elements || []).map((e, idx) => ({
      index: idx + 1,
      tag: e.tag,
      id: e.id,
      classes: e.classes,
      text: e.text,
      phxAttrs: e.phxAttrs,
      heexCallers: e.heexCallers,
    }));
    promptText += `\n\n[Live Preview Annotations]\n${JSON.stringify(compactEls, null, 2)}`;
    if (typeof annotationPayload.capturePng === "function") {
      pushImage(annotationPayload.capturePng());
    }
  }
  if (annotatedPng) {
    pushImage(annotatedPng);
  }
  const cdpImg = cdpScreenshotDataUrl || cdpPng;
  if (cdpImg) {
    pushImage(cdpImg);
    promptText += "\n\n[Attached 100% pixel-exact Headless Chromium CDP screenshot]";
  }
  if (Array.isArray(liveDebuggerContexts) && liveDebuggerContexts.length > 0) {
    const ldPayloads = liveDebuggerContexts.map((c) => ({
      kind: c.kind,
      label: c.label,
      data: c.data,
    }));
    promptText += `\n\n[LiveDebugger Runtime Context (Full Untruncated BEAM State)]\n${JSON.stringify(ldPayloads, null, 2)}`;
  }

  let pendingLspWrites = [];
  const flushLspWrites = () => {
    if (pendingLspWrites.length > 0 && expertLsp) {
      expertLsp.syncExternalWrites(pendingLspWrites);
    }
    pendingLspWrites = [];
  };

  let toolCallSeq = 0;

  async function executeTool(name, args) {
    throwIfAborted(signal);
    const id = `tc_${++toolCallSeq}`;
    const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};
    const hint = formatToolSummaryHint(name, safeArgs);
    onEvent({ type: "tool_call", id, name, args: safeArgs, hint });
    try {
      let result;
      let visionImage = null;
      if (name === "vm_list_files") {
        result = await vmFileOps.listFiles();
      } else if (name === "vm_read_file") {
        result = await vmFileOps.readFile(safeArgs.path);
      } else if (name === "vm_write_file") {
        if (typeof safeArgs.content !== "string") {
          result = {
            ok: false,
            isError: true,
            error: "vm_write_file requires a string content argument",
          };
        } else {
          result = await vmFileOps.writeFile(safeArgs.path, safeArgs.content);
          pendingLspWrites.push({ path: result?.path || safeArgs.path, content: safeArgs.content });
        }
      } else if (name === "live_debugger_list_views" && ldBridge) {
        result = await ldBridge.listViews();
      } else if (name === "live_debugger_get_state" && ldBridge) {
        result = await ldBridge.getState(safeArgs.pid, safeArgs.cid ?? null);
      } else if (name === "live_debugger_get_traces" && ldBridge) {
        result = await ldBridge.getTraces(safeArgs.pid, safeArgs.limit ?? 20);
      } else if (name === "live_debugger_get_trace_detail" && ldBridge) {
        result = await ldBridge.getTraceDetail(
          safeArgs.pid,
          safeArgs.trace_id,
          Boolean(safeArgs.include_private)
        );
      } else if (name === "hexdocs_llms_txt" && fetchHexDocs) {
        result = await fetchHexDocs(safeArgs.package, safeArgs.page || "");
      } else if (name === "cdp_screenshot" && cdpManager) {
        const targetUrl = safeArgs.url || "http://127.0.0.1:4000/";
        const shot = await cdpManager.captureScreenshot({
          url: targetUrl,
          width: safeArgs.width || 1280,
          height: safeArgs.height || 800,
          fullPage: Boolean(safeArgs.full_page),
        });
        const parsedShot =
          (shot?.dataUrl && parseImageDataUrl(shot.dataUrl)) ||
          (typeof shot?.base64 === "string" && shot.base64.trim()
            ? parseImageDataUrl(`data:image/png;base64,${shot.base64.trim()}`)
            : null);
        if (parsedShot) {
          visionImage = {
            mimeType: parsedShot.mediaType,
            base64: parsedShot.base64,
            dataUrl: parsedShot.dataUrl,
            label: `cdp_screenshot (${shot.width}x${shot.height}, ${targetUrl})`,
          };
        }
        result = {
          ok: shot?.ok ?? true,
          ms: shot?.ms,
          width: shot?.width,
          height: shot?.height,
          image_attached: Boolean(visionImage),
          note: visionImage
            ? "Pixel-exact PNG captured via Headless Chromium CDP and attached as an image."
            : "Pixel-exact PNG captured via Headless Chromium CDP",
        };
      } else if (name === "cdp_eval" && cdpManager) {
        result = await cdpManager.evaluateJs(safeArgs.expression);
      } else if (name === "cdp_perf_metrics" && cdpManager) {
        result = await cdpManager.getPerfMetrics();
      } else if (name.startsWith("tidewave__") && tidewave) {
        const raw = name.slice("tidewave__".length);
        if (isBlockedTidewaveTool(name) || isBlockedTidewaveTool(raw)) {
          throw new Error(`Tool ${name} is disabled in this browser IDE`);
        }
        result = await tidewave.callTool(raw, safeArgs, signal);
      } else {
        throw new Error(`Unknown tool ${name}`);
      }
      throwIfAborted(signal);
      const str = typeof result === "string" ? result : (JSON.stringify(result, null, 2) ?? "null");
      const isMcpError = Boolean(result && typeof result === "object" && result.isError === true);
      onEvent({
        type: "tool_result",
        id,
        name,
        ok: !isMcpError,
        isError: isMcpError,
        result: str.length > 16000 ? `${str.slice(0, 16000)}\n...(truncated)` : str,
        preview: str.slice(0, 400),
      });
      return { text: truncateToolResultForLlm(str), __visionImage: visionImage };
    } catch (err) {
      const errMsg = String(err?.message || err || "Tool execution failed");
      onEvent({
        type: "tool_result",
        id,
        name,
        ok: false,
        isError: true,
        error: errMsg,
        result: errMsg,
        preview: errMsg.slice(0, 400),
      });
      throw err;
    }
  }

  const formatLabel = API_FORMATS[resolvedFormat].label;

  try {
  // -------------------------------------------------------------------------
  // 1. Anthropic Messages API (`anthropic_messages`)
  // -------------------------------------------------------------------------
  if (resolvedFormat === "anthropic_messages") {
    const userContent = [];
    for (const img of images) {
      userContent.push({
        type: "image",
        source: {
          type: "base64",
          media_type: img.mediaType,
          data: img.base64,
        },
      });
    }
    userContent.push({ type: "text", text: promptText });
    const messages = [{ role: "user", content: userContent }];

    for (let step = 0; step < stepLimit; step++) {
      throwIfAborted(signal);
      onEvent({
        type: "status",
        phase: "thinking",
        step: step + 1,
        model: trimmedModel,
        provider: displayProvider,
        format: formatLabel,
        effort: effectiveEffort,
        text: `Thinking (${trimmedModel}${effortTag}, step ${step + 1})`,
      });
      const data = await callAnthropicMessages({
        url: endpointUrl,
        apiKey: trimmedKey,
        model: trimmedModel,
        systemPrompt,
        messages,
        tools: allTools,
        reasoningEffort: effectiveEffort,
        signal,
      });
      throwIfAborted(signal);
      const contentBlocks = Array.isArray(data?.content) ? data.content : [];
      messages.push({ role: "assistant", content: contentBlocks });

      const textParts = contentBlocks
        .filter((b) => b?.type === "text" && typeof b.text === "string")
        .map((b) => b.text)
        .join("\n");
      const toolUses = contentBlocks.filter((b) => b?.type === "tool_use");
      if (textParts) onEvent({ type: "assistant", text: textParts });
      if (toolUses.length === 0) return textParts;

      const toolResults = [];
      for (const tu of toolUses) {
        throwIfAborted(signal);
        try {
          const out = await executeTool(tu.name, parseToolArgs(tu.input));
          const content = out.__visionImage
            ? [
                { type: "text", text: out.text },
                {
                  type: "image",
                  source: {
                    type: "base64",
                    media_type: out.__visionImage.mimeType,
                    data: out.__visionImage.base64,
                  },
                },
              ]
            : out.text;
          toolResults.push({ type: "tool_result", tool_use_id: tu.id, content });
        } catch (err) {
          if (signal?.aborted || err?.name === "AbortError") throw err;
          toolResults.push({
            type: "tool_result",
            tool_use_id: tu.id,
            content: `Error (${err.message})`,
            is_error: true,
          });
        }
      }
      messages.push({ role: "user", content: toolResults });
      flushLspWrites();
    }
    onEvent({ type: "assistant", text: MAX_STEP_LIMIT_MESSAGE });
    return MAX_STEP_LIMIT_MESSAGE;
  }

  // -------------------------------------------------------------------------
  // 2. OpenAI Responses API (`openai_responses`)
  //    Stateless full `input` history works universally across OpenAI AND
  //    third-party relay stations that do not persist `previous_response_id`.
  // -------------------------------------------------------------------------
  if (resolvedFormat === "openai_responses") {
    const userContent = [{ type: "input_text", text: promptText }];
    for (const img of images) {
      userContent.push({
        type: "input_image",
        image_url: img.dataUrl,
      });
    }
    const input = [{ role: "user", content: userContent }];

    for (let step = 0; step < stepLimit; step++) {
      throwIfAborted(signal);
      onEvent({
        type: "status",
        phase: "thinking",
        step: step + 1,
        model: trimmedModel,
        provider: displayProvider,
        format: formatLabel,
        effort: effectiveEffort,
        text: `Thinking (${trimmedModel}${effortTag}, step ${step + 1})`,
      });
      const data = await callOpenAiResponses({
        url: endpointUrl,
        apiKey: trimmedKey,
        model: trimmedModel,
        systemPrompt,
        input,
        tools: allTools,
        reasoningEffort: effectiveEffort,
        signal,
      });
      throwIfAborted(signal);

      const outputItems = Array.isArray(data?.output) ? data.output : [];
      const textChunks = [];
      const pendingCalls = [];
      let fcIdx = 0;

      for (const item of outputItems) {
        if (!item || typeof item !== "object") continue;
        if (item.type === "reasoning") {
          input.push({
            type: "reasoning",
            ...(item.id ? { id: item.id } : {}),
            summary: Array.isArray(item.summary) ? item.summary : [],
            ...(item.encrypted_content ? { encrypted_content: item.encrypted_content } : {}),
          });
        } else if (item.type === "message") {
          const normalizedParts = [];
          if (Array.isArray(item.content)) {
            for (const part of item.content) {
              if (typeof part?.text === "string" && part.text) {
                textChunks.push(part.text);
                normalizedParts.push({ type: "output_text", text: part.text });
              }
            }
          } else if (typeof item.content === "string" && item.content) {
            textChunks.push(item.content);
            normalizedParts.push({ type: "output_text", text: item.content });
          }
          if (normalizedParts.length > 0) {
            input.push({ role: "assistant", content: normalizedParts });
          }
        } else if (item.type === "function_call") {
          const callId = item.call_id || item.id || `call_${step}_${fcIdx++}`;
          const argsStr =
            typeof item.arguments === "string"
              ? item.arguments
              : JSON.stringify(item.arguments ?? {});
          input.push({
            type: "function_call",
            call_id: callId,
            name: item.name,
            arguments: argsStr,
          });
          pendingCalls.push({ callId, name: item.name, arguments: item.arguments });
        }
      }

      if (textChunks.length === 0 && typeof data?.output_text === "string" && data.output_text) {
        textChunks.push(data.output_text);
        input.push({
          role: "assistant",
          content: [{ type: "output_text", text: data.output_text }],
        });
      }

      const textParts = textChunks.join("\n");
      if (textParts) onEvent({ type: "assistant", text: textParts });
      if (pendingCalls.length === 0) return textParts;

      const turnVisionImages = [];
      for (const fc of pendingCalls) {
        throwIfAborted(signal);
        try {
          const out = await executeTool(fc.name, parseToolArgs(fc.arguments));
          input.push({
            type: "function_call_output",
            call_id: fc.callId,
            output: out.text,
          });
          if (out.__visionImage) {
            turnVisionImages.push(out.__visionImage);
          }
        } catch (err) {
          if (signal?.aborted || err?.name === "AbortError") throw err;
          input.push({
            type: "function_call_output",
            call_id: fc.callId,
            output: `Error (${err.message})`,
          });
        }
      }
      if (turnVisionImages.length > 0) {
        input.push({
          role: "user",
          content: [
            {
              type: "input_text",
              text:
                turnVisionImages.length === 1
                  ? "Attached screenshot from cdp_screenshot."
                  : `Attached ${turnVisionImages.length} screenshots from cdp_screenshot.`,
            },
            ...turnVisionImages.map((img) => ({
              type: "input_image",
              image_url: img.dataUrl,
            })),
          ],
        });
      }
      flushLspWrites();
    }
    onEvent({ type: "assistant", text: MAX_STEP_LIMIT_MESSAGE });
    return MAX_STEP_LIMIT_MESSAGE;
  }

  // -------------------------------------------------------------------------
  // 3. Google Gemini `generateContent` API (`gemini`)
  // -------------------------------------------------------------------------
  function supportsGeminiMultimodalFunctionResponse(modelOrUrl) {
    const s = String(modelOrUrl || "");
    return /(?:^|[/:])gemini-(?:[3-9]|\d{2,})(?:[.-]|[:/?]|$)/i.test(s) || /computer-use/i.test(s);
  }

  if (resolvedFormat === "gemini") {
    const useInlineFnParts =
      supportsGeminiMultimodalFunctionResponse(trimmedModel) ||
      supportsGeminiMultimodalFunctionResponse(endpointUrl);
    const userParts = [{ text: promptText }];
    for (const img of images) {
      userParts.push({
        inlineData: {
          mimeType: img.mediaType,
          data: img.base64,
        },
      });
    }
    const contents = [{ role: "user", parts: userParts }];

    for (let step = 0; step < stepLimit; step++) {
      throwIfAborted(signal);
      onEvent({
        type: "status",
        phase: "thinking",
        step: step + 1,
        model: trimmedModel,
        provider: displayProvider,
        format: formatLabel,
        effort: effectiveEffort,
        text: `Thinking (${trimmedModel}${effortTag}, step ${step + 1})`,
      });
      const data = await callGemini({
        url: endpointUrl,
        apiKey: trimmedKey,
        model: trimmedModel,
        systemPrompt,
        contents,
        tools: allTools,
        reasoningEffort: effectiveEffort,
        signal,
      });
      throwIfAborted(signal);

      const candidate = data?.candidates?.[0];
      const modelContent = candidate?.content;
      if (!modelContent) {
        if (data?.promptFeedback?.blockReason) {
          throw new Error(`Gemini blocked prompt (${data.promptFeedback.blockReason})`);
        }
        throw new Error("Empty response from Gemini API");
      }

      const parts = Array.isArray(modelContent.parts) ? modelContent.parts : [];
      // Preserve exact model parts (including thoughtSignature if present)
      contents.push({ role: modelContent.role || "model", parts });

      const textParts = parts
        .filter((p) => typeof p?.text === "string" && !p.thought)
        .map((p) => p.text)
        .join("\n");
      const functionCalls = parts.filter((p) => p && p.functionCall);
      if (textParts) onEvent({ type: "assistant", text: textParts });
      if (functionCalls.length === 0) return textParts;

      const responseParts = [];
      const turnVisionImages = [];
      for (const part of functionCalls) {
        throwIfAborted(signal);
        const fc = part.functionCall;
        const fr = { name: fc.name, response: {} };
        if (fc.id) fr.id = fc.id;
        try {
          const out = await executeTool(fc.name, parseToolArgs(fc.args));
          fr.response = { result: out.text };
          const img = out.__visionImage;
          if (img) {
            if (useInlineFnParts) {
              fr.parts = [
                {
                  inlineData: {
                    mimeType: img.mimeType || "image/png",
                    data: img.base64,
                  },
                },
              ];
            } else {
              turnVisionImages.push(img);
            }
          }
        } catch (err) {
          if (signal?.aborted || err?.name === "AbortError") throw err;
          fr.response = { error: err.message };
        }
        responseParts.push({ functionResponse: fr });
      }
      contents.push({ role: "user", parts: responseParts });
      if (turnVisionImages.length > 0) {
        contents.push({
          role: "user",
          parts: [
            {
              text:
                turnVisionImages.length === 1
                  ? "Attached screenshot from cdp_screenshot."
                  : `Attached ${turnVisionImages.length} screenshots from cdp_screenshot.`,
            },
            ...turnVisionImages.map((img) => ({
              inlineData: {
                mimeType: img.mimeType || "image/png",
                data: img.base64,
              },
            })),
          ],
        });
      }
      flushLspWrites();
    }
    onEvent({ type: "assistant", text: MAX_STEP_LIMIT_MESSAGE });
    return MAX_STEP_LIMIT_MESSAGE;
  }

  // -------------------------------------------------------------------------
  // 4. OpenAI Chat Completions API (`openai_chat`)
  // -------------------------------------------------------------------------
  const userContent =
    images.length > 0
      ? [
          { type: "text", text: promptText },
          ...images.map((img) => ({
            type: "image_url",
            image_url: { url: img.dataUrl },
          })),
        ]
      : promptText;
  const messages = [{ role: "user", content: userContent }];

  for (let step = 0; step < stepLimit; step++) {
    throwIfAborted(signal);
    onEvent({
      type: "status",
      phase: "thinking",
      step: step + 1,
      model: trimmedModel,
      provider: displayProvider,
      format: formatLabel,
      effort: effectiveEffort,
      text: `Thinking (${trimmedModel}${effortTag}, step ${step + 1})`,
    });
    const data = await callOpenAiChat({
      url: endpointUrl,
      apiKey: trimmedKey,
      model: trimmedModel,
      provider: normalizedProvider,
      systemPrompt,
      messages,
      tools: allTools,
      reasoningEffort: effectiveEffort,
      signal,
    });
    throwIfAborted(signal);
    const msg = data?.choices?.[0]?.message;
    if (!msg) throw new Error("Empty response from LLM");

    const assistantMsg = {
      role: msg.role || "assistant",
      content: msg.content ?? null,
    };
    if (typeof msg.reasoning_content === "string") {
      assistantMsg.reasoning_content = msg.reasoning_content;
    }
    if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
      assistantMsg.tool_calls = msg.tool_calls;
    }
    messages.push(assistantMsg);

    const textParts = extractMessageText(msg.content);
    if (textParts) onEvent({ type: "assistant", text: textParts });
    const toolCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
    if (toolCalls.length === 0) return textParts;

    const turnVisionImages = [];
    for (const tc of toolCalls) {
      throwIfAborted(signal);
      const fnName = tc?.function?.name;
      const args = parseToolArgs(tc?.function?.arguments);
      try {
        const out = await executeTool(fnName, args);
        messages.push({ role: "tool", tool_call_id: tc.id, content: out.text });
        if (out.__visionImage) {
          turnVisionImages.push(out.__visionImage);
        }
      } catch (err) {
        if (signal?.aborted || err?.name === "AbortError") throw err;
        messages.push({ role: "tool", tool_call_id: tc.id, content: `Error (${err.message})` });
      }
    }
    if (turnVisionImages.length > 0) {
      messages.push({
        role: "user",
        content: [
          {
            type: "text",
            text:
              turnVisionImages.length === 1
                ? "Attached screenshot from cdp_screenshot."
                : `Attached ${turnVisionImages.length} screenshots from cdp_screenshot.`,
          },
          ...turnVisionImages.map((img) => ({
            type: "image_url",
            image_url: { url: img.dataUrl },
          })),
        ],
      });
    }
    flushLspWrites();
  }
  onEvent({ type: "assistant", text: MAX_STEP_LIMIT_MESSAGE });
  return MAX_STEP_LIMIT_MESSAGE;
  } finally {
    flushLspWrites();
    if (typeof onTurnEnd === "function") {
      Promise.resolve()
        .then(() => onTurnEnd())
        .catch(() => {});
    }
  }
}

export const runAgentLoop = runAgentTurn;
