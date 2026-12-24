// ============================================================================
// AI Agent Wire HTTP Transport, Abort, Redaction & Schema Helpers
// ============================================================================
// Shared sibling utilities for ./wire_adapters.js and ./agent_step_loop.js.

const defaultFetch =
  typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;

export const LLM_REQUEST_TIMEOUT_MS = 300000;

export function createAbortError(message = "Agent turn stopped") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

export function throwIfAborted(signal) {
  if (signal?.aborted) {
    const reason = signal.reason;
    if (reason instanceof Error) throw reason;
    throw createAbortError(typeof reason === "string" && reason ? reason : "Agent turn stopped");
  }
}

export function parseToolArgs(rawArgs) {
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

export function extractMessageText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === "string" ? part : typeof part?.text === "string" ? part.text : ""))
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

export function sanitizeGeminiSchema(schema) {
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

export function redactSecrets(text, apiKey = "") {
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

export async function readJsonResponse(res, label, apiKey = "") {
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

export async function fetchJsonWithTimeout({
  url,
  init,
  label,
  apiKey = "",
  signal = null,
  timeoutMs = LLM_REQUEST_TIMEOUT_MS,
  fetchImpl = null,
}) {
  throwIfAborted(signal);
  const doFetch =
    typeof fetchImpl === "function"
      ? fetchImpl
      : defaultFetch || (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null);
  if (!doFetch) {
    throw new Error("fetch is not available in this environment");
  }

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
  timer?.unref?.();

  try {
    const res = await doFetch(url, { ...init, signal: controller.signal });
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

export function supportsGeminiMultimodalFunctionResponse(modelOrUrl) {
  const s = String(modelOrUrl || "");
  return (
    /(?:^|[/:])gemini-(?:[3-9]|\d{2,})(?:[.-]|[:/?]|$)/i.test(s) ||
    /(?:^|[/:])gemini-helium(?:[.-]|[:/?]|$)/i.test(s) ||
    /computer-use/i.test(s)
  );
}
