// ============================================================================
// Unified Tidewave MCP JSON-RPC + SSE Client & Response Parsers
// ============================================================================
// Shared across the browser AI agent, Database Viewer, Workspace DB, and
// injectable into cluster BEAM bootstrap. Accepts an injectable fetchImpl
// (defaulting safely to globalThis.fetch at call time) with zero top-level I/O.

export const DEFAULT_TIDEWAVE_MCP_ENDPOINT = "/__vm/4000/tidewave/mcp";

export const BLOCKED_TIDEWAVE_TOOLS = Object.freeze([
  "browser_eval",
  "tidewave__browser_eval",
]);

const BLOCKED_TIDEWAVE_TOOL_SET = new Set(BLOCKED_TIDEWAVE_TOOLS);

export function isBlockedTidewaveTool(name) {
  if (typeof name !== "string") return false;
  const norm = name.trim().toLowerCase();
  if (BLOCKED_TIDEWAVE_TOOL_SET.has(norm)) return true;
  return /(^|__)browser_eval$/.test(norm);
}

export function filterTidewaveTools(tools) {
  if (!Array.isArray(tools)) return [];
  return tools.filter(
    (t) => t && typeof t.name === "string" && !isBlockedTidewaveTool(t.name)
  );
}

/**
 * Parses an MCP HTTP response body supporting both plain JSON and SSE
 * (text/event-stream data: frames).
 */
export function parseMcpHttpBody(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("{")) {
    const json = JSON.parse(trimmed);
    if (json.error) {
      const msg =
        typeof json.error === "object" && json.error.message
          ? json.error.message
          : JSON.stringify(json.error);
      const err = new Error(`MCP error (${msg})`);
      err.rpcError = json.error;
      throw err;
    }
    return json.result;
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("data:"));

  for (let i = lines.length - 1; i >= 0; i--) {
    const payload = lines[i].slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    try {
      const json = JSON.parse(payload);
      if (json.error) {
        const msg =
          typeof json.error === "object" && json.error.message
            ? json.error.message
            : JSON.stringify(json.error);
        const err = new Error(`MCP error (${msg})`);
        err.rpcError = json.error;
        throw err;
      }
      return "result" in json ? json.result : json;
    } catch (e) {
      if (e && e.rpcError) throw e;
    }
  }

  return { raw: trimmed };
}

function tryParseNestedJson(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  try {
    const first = JSON.parse(trimmed);
    if (typeof first === "string") {
      try {
        return JSON.parse(first);
      } catch {
        return first;
      }
    }
    return first;
  } catch {
    const match = /\{[\s\S]*\}/.exec(trimmed);
    if (match) {
      try {
        return JSON.parse(match[0]);
      } catch {
        try {
          return JSON.parse(match[0].replace(/\\"/g, '"'));
        } catch {
          return null;
        }
      }
    }
    return null;
  }
}

/**
 * Unwraps a Tidewave project_eval tool response across all envelope formats:
 * - Tidewave json: true envelope: { success: true, result: <json string | obj> }
 * - Direct JSON text block or Elixir inspect-quoted JSON string
 * - Tidewave error envelopes (success: false or isError: true)
 */
export function parseMcpEvalResponse(toolResult) {
  if (toolResult === null || toolResult === undefined) {
    throw new Error("Empty MCP response");
  }

  const res =
    typeof toolResult === "object" && "jsonrpc" in toolResult && "result" in toolResult
      ? toolResult.result
      : toolResult;

  let rawText;
  if (typeof res === "string") {
    rawText = res;
  } else if (Array.isArray(res?.content)) {
    rawText = res.content
      .filter((p) => p && typeof p.text === "string")
      .map((p) => p.text)
      .join("\n");
  } else if (
    res &&
    typeof res === "object" &&
    ("ok" in res || "engine" in res || "tables" in res)
  ) {
    return res;
  } else {
    rawText = JSON.stringify(res);
  }

  const parsed = tryParseNestedJson(rawText);

  if (parsed && typeof parsed === "object") {
    if (parsed.success === false) {
      const detail = parsed.error || parsed.stderr || parsed.result || "Elixir query failed";
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    if ("result" in parsed) {
      let inner = parsed.result;
      if (typeof inner === "string") {
        const decoded = tryParseNestedJson(inner);
        if (decoded !== null && typeof decoded === "object") {
          inner = decoded;
        }
      }
      if (res?.isError) {
        const msg =
          typeof inner === "string"
            ? inner
            : inner?.error || rawText || "Elixir query failed";
        throw new Error(String(msg));
      }
      return inner;
    }
    if (res?.isError && parsed.ok !== false) {
      throw new Error(parsed.error || rawText || "Elixir query failed");
    }
    return parsed;
  }

  if (res?.isError) {
    throw new Error(rawText || "Elixir query failed");
  }

  throw new Error(`Failed to parse JSON from Tidewave output (${String(rawText).slice(0, 240)})`);
}

export function isMcpSessionResetError(err) {
  if (!err) return false;
  if (err.httpStatus === 400 || err.httpStatus === 404 || err.httpStatus === 410) {
    return true;
  }
  const msg = String(err.message || "").toLowerCase();
  return (
    msg.includes("session") ||
    msg.includes("not initialized") ||
    msg.includes("invalid session") ||
    msg.includes("unknown session")
  );
}

let globalMcpReqId = 1;

export class TidewaveMcpClient {
  constructor(endpointOrOptions = DEFAULT_TIDEWAVE_MCP_ENDPOINT, maybeOptions = {}) {
    const opts =
      endpointOrOptions && typeof endpointOrOptions === "object"
        ? endpointOrOptions
        : { ...maybeOptions, endpoint: endpointOrOptions };

    this.endpoint =
      typeof opts.endpoint === "string" && opts.endpoint.trim()
        ? opts.endpoint.trim()
        : DEFAULT_TIDEWAVE_MCP_ENDPOINT;
    this._fetchImpl = typeof opts.fetchImpl === "function" ? opts.fetchImpl : null;
    this._timeoutMs =
      typeof opts.timeoutMs === "number" && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
        ? opts.timeoutMs
        : 0;
    this._clientInfo = opts.clientInfo || { name: "phx.page", version: "0.1.0" };
    this._onLog = typeof opts.onLog === "function" ? opts.onLog : null;

    this.sessionId = null;
    this.initialized = false;
    this.tools = [];
    this._initPromise = null;
  }

  _resolveFetch() {
    if (this._fetchImpl) return this._fetchImpl;
    if (typeof globalThis.fetch === "function") {
      return (url, init) => globalThis.fetch(url, init);
    }
    throw new Error("fetch is not available in this environment");
  }

  resetSession() {
    this.sessionId = null;
    this.initialized = false;
    this._initPromise = null;
  }

  async rpc(method, params = {}, signalOrOptions = null) {
    const isSignalObj =
      signalOrOptions &&
      typeof signalOrOptions === "object" &&
      ("aborted" in signalOrOptions || typeof signalOrOptions.addEventListener === "function");
    const signal = isSignalObj ? signalOrOptions : signalOrOptions?.signal || null;
    const timeoutMs =
      !isSignalObj &&
      typeof signalOrOptions?.timeoutMs === "number" &&
      Number.isFinite(signalOrOptions.timeoutMs) &&
      signalOrOptions.timeoutMs > 0
        ? signalOrOptions.timeoutMs
        : this._timeoutMs;

    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (this.sessionId) headers["Mcp-Session-Id"] = this.sessionId;

    const doFetch = this._resolveFetch();
    const useController = timeoutMs > 0 && typeof AbortController === "function";
    const controller = useController ? new AbortController() : null;
    let timedOut = false;
    let onExternalAbort = null;
    let timer = null;

    if (controller) {
      if (signal) {
        if (signal.aborted) {
          controller.abort(signal.reason);
        } else {
          onExternalAbort = () => {
            try {
              controller.abort(signal.reason);
            } catch {
              controller.abort();
            }
          };
          signal.addEventListener("abort", onExternalAbort, { once: true });
        }
      }
      timer = setTimeout(() => {
        timedOut = true;
        try {
          controller.abort();
        } catch {}
      }, timeoutMs);
      timer?.unref?.();
    }

    const fetchInit = {
      method: "POST",
      headers,
      redirect: "error",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: globalMcpReqId++,
        method,
        params,
      }),
    };
    if (controller) {
      fetchInit.signal = controller.signal;
    } else if (signal) {
      fetchInit.signal = signal;
    }

    try {
      const res = await doFetch(this.endpoint, fetchInit);
      const sid = res.headers?.get?.("mcp-session-id");
      if (sid) this.sessionId = sid;

      const text = await res.text();
      if (!res.ok) {
        const err = new Error(`Tidewave MCP HTTP ${res.status} (${text.slice(0, 300)})`);
        err.httpStatus = res.status;
        throw err;
      }
      return parseMcpHttpBody(text);
    } catch (err) {
      if (timedOut) {
        throw new Error(
          `Tidewave MCP request timed out after ${Math.round(timeoutMs / 1000)} seconds`
        );
      }
      throw err;
    } finally {
      if (timer !== null) clearTimeout(timer);
      if (signal && onExternalAbort) {
        signal.removeEventListener("abort", onExternalAbort);
      }
    }
  }

  async ensureSession(signalOrOptions = null) {
    if (this.initialized) return this.sessionId;
    if (this._initPromise) return this._initPromise;

    this._initPromise = (async () => {
      try {
        await this.rpc(
          "initialize",
          {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: this._clientInfo,
          },
          signalOrOptions
        );
        this.initialized = true;
        return this.sessionId;
      } catch (err) {
        this.sessionId = null;
        this.initialized = false;
        throw err;
      } finally {
        this._initPromise = null;
      }
    })();

    return this._initPromise;
  }

  async connect(signal = null) {
    await this.rpc(
      "initialize",
      {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: this._clientInfo,
      },
      signal
    );
    this.initialized = true;
    const listed = await this.rpc("tools/list", {}, signal);
    this.tools = filterTidewaveTools(listed?.tools || []);
    return this.tools;
  }

  async callTool(name, args = {}, signal = null) {
    if (isBlockedTidewaveTool(name)) {
      throw new Error(`Tidewave tool "${name}" is blocked for host browser security`);
    }
    if (!this.initialized) await this.connect(signal);
    try {
      return await this.rpc("tools/call", { name, arguments: args }, signal);
    } catch (err) {
      if (isMcpSessionResetError(err)) {
        this.initialized = false;
        this.sessionId = null;
        await this.connect(signal);
        return this.rpc("tools/call", { name, arguments: args }, signal);
      }
      throw err;
    }
  }

  async callProjectEval(
    code,
    { json = true, signal = null, timeoutMs = null, retryOnSessionReset = true } = {}
  ) {
    const rpcOpts = timeoutMs ? { signal, timeoutMs } : signal;
    const hadSession = this.initialized || Boolean(this.sessionId);
    await this.ensureSession(rpcOpts);

    const invoke = async () => {
      const args = json ? { code, json: true } : { code };
      const toolRes = await this.rpc(
        "tools/call",
        { name: "project_eval", arguments: args },
        rpcOpts
      );
      return parseMcpEvalResponse(toolRes);
    };

    try {
      return await invoke();
    } catch (err) {
      if (retryOnSessionReset && hadSession && isMcpSessionResetError(err)) {
        this._onLog?.("Tidewave MCP session reset; re-initializing...");
        this.resetSession();
        await this.ensureSession(rpcOpts);
        return await invoke();
      }
      throw err;
    }
  }
}

export function createTidewaveMcpClient(options = {}) {
  return new TidewaveMcpClient(options);
}
