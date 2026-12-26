// ============================================================================
// BYOK Zero-Trust Browser AI Agent Generic Step Loop
// ============================================================================
// Single provider-agnostic step loop consuming ./wire_adapters.js,
// ./tool_hints.js, ./provider_catalog.js, and ../shared/tidewave_mcp.js.
// Keeps API keys strictly in browser memory, executes VM/LiveDebugger/CDP/
// HexDocs/Tidewave tools, and runs onTurnEnd fire-and-forget in finally.

import { filterTidewaveTools, isBlockedTidewaveTool } from "../shared/tidewave_mcp.js";
import { LOCAL_FILE_TOOLS } from "../shared/local_tools.js";
import { runLocalApplyPatch, runMixTask, runVmSearchFiles } from "../shared/workspace_agent_tools.js";
export { LOCAL_FILE_TOOLS };
import {
  API_FORMATS,
  DEFAULT_ENDPOINTS,
  DEFAULT_FORMAT_BY_PROVIDER,
  normalizeReasoningEffort,
  resolveEndpointUrl,
  validateEndpointUrl,
} from "./provider_catalog.js";
import { formatToolSummaryHint } from "./tool_hints.js";
import { getWireAdapter, throwIfAborted } from "./wire_adapters.js";

const MAX_TOOL_RESULT_CHARS = 24000;
const MAX_STEP_LIMIT_MESSAGE = "Stopped after reaching the maximum tool step limit";

export const SYSTEM_PROMPT = [
  "You are an expert Elixir & Phoenix LiveView engineer running inside a browser-native Phoenix IDE.",
  "You have direct access to Tidewave MCP tools (tidewave__project_eval, tidewave__execute_sql_query, tidewave__get_logs, tidewave__get_source_location, tidewave__get_docs), LiveDebugger runtime inspection tools (live_debugger_list_views, live_debugger_get_state, live_debugger_get_traces, live_debugger_get_trace_detail), Hex package and docs tools (hex_search_packages, hex_list_deps, hex_add_packages, hex_remove_packages, hexdocs_llms_txt), optional Headless Chromium CDP tools (cdp_screenshot, cdp_eval, cdp_perf_metrics), and workspace tools (vm_list_files, vm_search_files, vm_read_file, vm_apply_patch, vm_write_file, mix_task).",
  "Prefer vm_search_files to locate definitions and call sites, vm_apply_patch for targeted incremental edits, and mix_task for allowlisted Mix workflows (compile, format, phx.routes, test, ecto.migrate).",
  "When adding or removing Elixir dependencies, prefer hex_search_packages, hex_list_deps, hex_add_packages (batching multiple packages in one call so Mix fetches and compiles once), and hex_remove_packages instead of manually rewriting mix.exs.",
  "When the user sends Live Preview annotations or LiveDebugger traces or assigns, inspect the exact HEEx @caller or callback clause location provided, read the relevant file with vm_read_file, and update it cleanly with vm_apply_patch or vm_write_file.",
  "Keep edits clean, minimal, and valid Elixir/HEEx. Tailwind v4 browser runtime is loaded so any standard Tailwind v4 class works immediately.",
].join("\n");

export function truncateToolResultForLlm(text, maxChars = MAX_TOOL_RESULT_CHARS) {
  const str = String(text ?? "");
  if (str.length <= maxChars) return str;
  const omitted = str.length - maxChars;
  return `${str.slice(0, maxChars)}\n... (truncated ${omitted} chars to fit context limit)`;
}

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

function buildInitialPromptAndImages({
  userPrompt,
  annotationPayload,
  annotatedPng,
  liveDebuggerContexts,
  cdpScreenshotDataUrl,
  cdpPng,
}) {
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

  return { promptText, images };
}

export async function runAgentTurn({
  provider = "openai",
  providerLabel = null,
  apiFormat = null,
  baseUrl = null,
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
  hexTools = null,
  vmFileOps = null,
  fetchImpl = null,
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

  const { promptText, images } = buildInitialPromptAndImages({
    userPrompt,
    annotationPayload,
    annotatedPng,
    liveDebuggerContexts,
    cdpScreenshotDataUrl,
    cdpPng,
  });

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
      } else if (name === "vm_search_files") {
        result =
          typeof vmFileOps?.searchFiles === "function"
            ? await vmFileOps.searchFiles(safeArgs, signal)
            : await runVmSearchFiles({
                vm: vmFileOps?.vm || null,
                execArgv: vmFileOps?.execArgv || null,
                vmFileOps,
                args: safeArgs,
                signal,
              });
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
      } else if (name === "vm_apply_patch") {
        const patchRes =
          typeof vmFileOps?.applyPatch === "function"
            ? await vmFileOps.applyPatch(safeArgs, signal)
            : await runLocalApplyPatch({
                path: safeArgs.path,
                edits: safeArgs.edits,
                expectedRevision: safeArgs.expected_revision,
                readFile: vmFileOps?.readFile,
                writeFile: vmFileOps?.writeFile,
                signal,
              });
        if (typeof patchRes?.content === "string") {
          pendingLspWrites.push({ path: patchRes.path || safeArgs.path, content: patchRes.content });
          const { content: _patchedContent, ...publicPatchRes } = patchRes;
          result = publicPatchRes;
        } else {
          result = patchRes;
        }
      } else if (name === "mix_task") {
        result =
          typeof vmFileOps?.runMixTask === "function"
            ? await vmFileOps.runMixTask(safeArgs, signal)
            : await runMixTask({
                vm: vmFileOps?.vm || null,
                execArgv: vmFileOps?.execArgv || null,
                args: safeArgs,
                runWorkspaceExclusive: vmFileOps?.runWorkspaceExclusive || null,
                onAfterFormat: vmFileOps?.onAfterFormat || null,
                signal,
              });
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
      } else if (name === "hex_search_packages" && hexTools?.searchPackages) {
        result = await hexTools.searchPackages(safeArgs, signal);
      } else if (name === "hex_list_deps" && hexTools?.listDeps) {
        result = await hexTools.listDeps(signal);
      } else if (name === "hex_add_packages" && hexTools?.addPackages) {
        result = await hexTools.addPackages(safeArgs, signal);
        if (result?.mix_write?.content) {
          pendingLspWrites.push({ path: "mix.exs", content: result.mix_write.content });
          delete result.mix_write;
        }
      } else if (name === "hex_remove_packages" && hexTools?.removePackages) {
        result = await hexTools.removePackages(safeArgs, signal);
        if (result?.mix_write?.content) {
          pendingLspWrites.push({ path: "mix.exs", content: result.mix_write.content });
          delete result.mix_write;
        }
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
  const adapter = getWireAdapter(resolvedFormat);

  try {
    const session = adapter.createSession({
      promptText,
      images,
      model: trimmedModel,
      endpointUrl,
    });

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

      const data = await adapter.callModel({
        session,
        url: endpointUrl,
        apiKey: trimmedKey,
        model: trimmedModel,
        provider: normalizedProvider,
        systemPrompt,
        tools: allTools,
        reasoningEffort: effectiveEffort,
        signal,
        fetchImpl,
      });
      throwIfAborted(signal);

      const { text, toolCalls } = adapter.parseResponse({ session, data, step });
      if (text) onEvent({ type: "assistant", text });
      if (toolCalls.length === 0) return text;

      const toolResults = [];
      for (const call of toolCalls) {
        throwIfAborted(signal);
        try {
          const out = await executeTool(call.name, call.args);
          toolResults.push({
            call,
            ok: true,
            text: out.text,
            visionImage: out.__visionImage || null,
            errorMessage: null,
          });
        } catch (err) {
          if (signal?.aborted || err?.name === "AbortError") throw err;
          toolResults.push({
            call,
            ok: false,
            text: "",
            visionImage: null,
            errorMessage: err.message,
          });
        }
      }
      adapter.appendToolResults({ session, toolResults });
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
