// ============================================================================
// AI Provider Catalog, Reasoning Effort Options & Endpoint URL Resolution
// ============================================================================
// Canonical built-in provider definitions, model lists, custom profile
// templates, reasoning effort normalization, and validated wire-format URL
// resolution powered by ../shared/url_ssrf.js.

import {
  BLOCKED_SECRET_QUERY_PARAMS,
  checkBlockedHost,
  effectivePort,
  extractRawHostname,
  hasPathTraversal,
  isLoopbackAlias,
  isLoopbackHost,
  normalizeHostname,
} from "../shared/url_ssrf.js";

export { isLoopbackHost };

export const DEFAULT_ENDPOINTS = Object.freeze({
  anthropic: "https://api.anthropic.com/v1",
  openai: "https://api.openai.com/v1",
  gemini: "https://generativelanguage.googleapis.com/v1beta",
  openrouter: "https://openrouter.ai/api/v1",
  custom: "",
});

export const API_FORMATS = Object.freeze({
  openai_responses: Object.freeze({
    id: "openai_responses",
    label: "OpenAI Responses",
    pathHint: "/v1/responses",
  }),
  anthropic_messages: Object.freeze({
    id: "anthropic_messages",
    label: "Anthropic",
    pathHint: "/v1/messages",
  }),
  gemini: Object.freeze({
    id: "gemini",
    label: "Google Gemini",
    pathHint: "/v1beta/models",
  }),
  openai_chat: Object.freeze({
    id: "openai_chat",
    label: "OpenAI-Compatible",
    pathHint: "/v1/chat/completions",
  }),
});

export const DEFAULT_FORMAT_BY_PROVIDER = Object.freeze({
  anthropic: "anthropic_messages",
  openai: "openai_chat",
  gemini: "gemini",
  openrouter: "openai_chat",
  custom: "openai_chat",
});

export const BUILTIN_AI_PROVIDERS = Object.freeze([
  Object.freeze({ id: "anthropic", label: "Anthropic", sub: "Anthropic Messages API" }),
  Object.freeze({ id: "openai", label: "OpenAI", sub: "OpenAI Chat / Responses" }),
  Object.freeze({ id: "gemini", label: "Gemini", sub: "Google Gemini API" }),
  Object.freeze({ id: "openrouter", label: "OpenRouter", sub: "Multi-model gateway" }),
]);

export const BUILTIN_PROVIDER_IDS = Object.freeze(BUILTIN_AI_PROVIDERS.map((p) => p.id));

export const MAX_MODEL_ID_LEN = 128;

export const PROVIDER_MODELS = Object.freeze({
  anthropic: Object.freeze([
    Object.freeze({ value: "claude-sonnet-5-5", label: "claude-sonnet-5-5", sub: "Best speed & intelligence" }),
    Object.freeze({ value: "claude-opus-5-5", label: "claude-opus-5-5", sub: "Agentic coding flagship" }),
    Object.freeze({ value: "claude-fable-5-2", label: "claude-fable-5-2", sub: "Deep long-horizon reasoning" }),
    Object.freeze({ value: "claude-haiku-5-5", label: "claude-haiku-5-5", sub: "Ultra-fast & lightweight" }),
  ]),
  openai: Object.freeze([
    Object.freeze({ value: "gpt-6.3-astra", label: "gpt-6.3-astra", sub: "Flagship coding & agents" }),
    Object.freeze({ value: "gpt-6.2-sol", label: "gpt-6.2-sol", sub: "Everyday engineering" }),
    Object.freeze({ value: "gpt-6.1-terra", label: "gpt-6.1-terra", sub: "Fast visual & code" }),
  ]),
  gemini: Object.freeze([
    Object.freeze({ value: "gemini-4-neon", label: "gemini-4-neon", sub: "Flagship coding & vision" }),
    Object.freeze({ value: "gemini-4-carbon", label: "gemini-4-carbon", sub: "Fast & balanced" }),
    Object.freeze({ value: "gemini-4-hydrogen", label: "gemini-4-hydrogen", sub: "Lightweight & low latency" }),
    Object.freeze({ value: "gemini-3.8-flash", label: "gemini-3.8-flash", sub: "High-throughput flash" }),
  ]),
  openrouter: Object.freeze([
    Object.freeze({ value: "anthropic/claude-opus-5.5", label: "anthropic/claude-opus-5.5", sub: "via OpenRouter" }),
    Object.freeze({ value: "anthropic/claude-sonnet-5.5", label: "anthropic/claude-sonnet-5.5", sub: "via OpenRouter" }),
    Object.freeze({ value: "openai/gpt-6.3-astra", label: "openai/gpt-6.3-astra", sub: "via OpenRouter" }),
    Object.freeze({ value: "google/gemini-4-neon", label: "google/gemini-4-neon", sub: "via OpenRouter" }),
    Object.freeze({ value: "deepseek/deepseek-v4-pro-0813", label: "deepseek/deepseek-v4-pro-0813", sub: "via OpenRouter" }),
  ]),
});

const OPENAI_CUSTOM_MODELS = Object.freeze([
  Object.freeze({ value: "gpt-6.3-astra", label: "gpt-6.3-astra", sub: "OpenAI GPT-6 flagship" }),
  Object.freeze({ value: "gpt-6.2-sol", label: "gpt-6.2-sol", sub: "OpenAI GPT-6 everyday" }),
  Object.freeze({ value: "deepseek-v4-pro", label: "deepseek-v4-pro", sub: "DeepSeek V4 API" }),
  Object.freeze({ value: "deepseek-flash", label: "deepseek-flash", sub: "DeepSeek V4.1 Flash" }),
  Object.freeze({ value: "qwen3-coder:30b", label: "qwen3-coder:30b", sub: "Local Ollama / vLLM" }),
  Object.freeze({ value: "claude-opus-5-5", label: "claude-opus-5-5", sub: "Relay alias" }),
]);

export const CUSTOM_MODELS_BY_FORMAT = Object.freeze({
  openai_chat: OPENAI_CUSTOM_MODELS,
  openai_responses: OPENAI_CUSTOM_MODELS,
  anthropic_messages: PROVIDER_MODELS.anthropic,
  gemini: PROVIDER_MODELS.gemini,
});

export const CUSTOM_PROFILE_TEMPLATES = Object.freeze([
  Object.freeze({
    id: "deepseek",
    name: "DeepSeek",
    apiFormat: "openai_chat",
    baseUrl: "https://api.deepseek.com/v1",
    model: "deepseek-v4-pro",
    reasoningEffort: "default",
  }),
  Object.freeze({
    id: "ollama",
    name: "Local Ollama",
    apiFormat: "openai_chat",
    baseUrl: "http://127.0.0.1:11434/v1",
    model: "qwen3-coder:30b",
    reasoningEffort: "default",
  }),
  Object.freeze({
    id: "lm_studio",
    name: "LM Studio",
    apiFormat: "openai_chat",
    baseUrl: "http://127.0.0.1:1234/v1",
    model: "qwen3-coder:30b",
    reasoningEffort: "default",
  }),
  Object.freeze({
    id: "custom_relay",
    name: "Custom Relay",
    apiFormat: "openai_chat",
    baseUrl: "",
    model: "claude-opus-5-5",
    reasoningEffort: "default",
  }),
]);

export function isBuiltinProviderId(id) {
  return typeof id === "string" && BUILTIN_PROVIDER_IDS.includes(id);
}

export function sanitizeModelId(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, MAX_MODEL_ID_LEN).trim();
}

export function getDefaultModelForFormat(apiFormat, providerId = null) {
  if (providerId && isBuiltinProviderId(providerId)) {
    return PROVIDER_MODELS[providerId]?.[0]?.value || "";
  }
  const list =
    typeof apiFormat === "string" && Object.hasOwn(CUSTOM_MODELS_BY_FORMAT, apiFormat)
      ? CUSTOM_MODELS_BY_FORMAT[apiFormat]
      : CUSTOM_MODELS_BY_FORMAT.openai_chat;
  return list[0]?.value || "gpt-6.3-astra";
}

export function getModelsForProfile(profileId, cfg = null) {
  const isBuiltin = isBuiltinProviderId(profileId);
  const fmt =
    typeof cfg?.apiFormat === "string" && Object.hasOwn(CUSTOM_MODELS_BY_FORMAT, cfg.apiFormat)
      ? cfg.apiFormat
      : isBuiltin
        ? DEFAULT_FORMAT_BY_PROVIDER[profileId]
        : "openai_chat";
  const baseList = isBuiltin
    ? PROVIDER_MODELS[profileId] || []
    : CUSTOM_MODELS_BY_FORMAT[fmt] || CUSTOM_MODELS_BY_FORMAT.openai_chat;
  const savedModel = sanitizeModelId(cfg?.model);
  if (savedModel && !baseList.some((m) => m.value === savedModel)) {
    return [
      { value: savedModel, label: savedModel, sub: isBuiltin ? "Custom model" : "Saved profile model" },
      ...baseList,
    ];
  }
  return baseList.slice();
}

const FORMAT_SHORT_LABEL = Object.freeze({
  openai_chat: "OpenAI Chat",
  openai_responses: "Responses API",
  anthropic_messages: "Anthropic",
  gemini: "Gemini",
});

export function formatProfileEndpointSub(cfg) {
  const fmt =
    typeof cfg?.apiFormat === "string" && Object.hasOwn(FORMAT_SHORT_LABEL, cfg.apiFormat)
      ? FORMAT_SHORT_LABEL[cfg.apiFormat]
      : "Custom";
  const rawUrl = typeof cfg?.baseUrl === "string" ? cfg.baseUrl.trim() : "";
  if (!rawUrl) return fmt;
  try {
    const u = new URL(rawUrl);
    const hostPort = u.host || u.hostname;
    return hostPort ? `${hostPort} (${fmt})` : fmt;
  } catch {
    return fmt;
  }
}

export function createDefaultBuiltinConfig(id) {
  const safeId = isBuiltinProviderId(id) ? id : "anthropic";
  return {
    apiFormat: DEFAULT_FORMAT_BY_PROVIDER[safeId] || "openai_chat",
    baseUrl: DEFAULT_ENDPOINTS[safeId] || "",
    model: PROVIDER_MODELS[safeId]?.[0]?.value || "",
    reasoningEffort: "default",
  };
}

export function shouldOpenAdvancedProtocol(provider, cfg = null) {
  if (!isBuiltinProviderId(provider)) return true;
  const defaultUrl = (DEFAULT_ENDPOINTS[provider] || "").trim().replace(/\/+$/, "");
  const defaultFmt = DEFAULT_FORMAT_BY_PROVIDER[provider] || "openai_chat";
  const curUrl = typeof cfg?.baseUrl === "string" ? cfg.baseUrl.trim().replace(/\/+$/, "") : defaultUrl;
  const curFmt =
    typeof cfg?.apiFormat === "string" && cfg.apiFormat.trim()
      ? cfg.apiFormat.trim()
      : defaultFmt;
  return curUrl !== defaultUrl || curFmt !== defaultFmt;
}

export function isOpenRouterTarget(provider, url = "") {
  if (String(provider || "").trim().toLowerCase() === "openrouter") return true;
  if (typeof url === "string" && url.trim()) {
    try {
      const host = new URL(url.trim()).hostname.toLowerCase();
      if (host === "openrouter.ai" || host.endsWith(".openrouter.ai")) return true;
    } catch {}
  }
  return false;
}

export function getReasoningEffortOptions({
  provider = "openai",
  apiFormat = null,
  model = "",
  baseUrl = "",
} = {}) {
  const p = String(provider || "openai").trim().toLowerCase();
  const defaultFmt = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, p)
    ? DEFAULT_FORMAT_BY_PROVIDER[p]
    : "openai_chat";
  const fmt = (typeof apiFormat === "string" && apiFormat.trim()) || defaultFmt;
  const m = String(model || "").trim().toLowerCase();

  const isOpenAiFmt = fmt === "openai_chat" || fmt === "openai_responses";
  if (isOpenAiFmt && isOpenRouterTarget(p, baseUrl)) {
    return [
      { value: "default", label: "Default", sub: "Provider default (omit param)" },
      { value: "none", label: "None", sub: "Disable reasoning if supported" },
      { value: "minimal", label: "Minimal", sub: "Lightest thinking" },
      { value: "low", label: "Low", sub: "Fast & economical" },
      { value: "medium", label: "Medium", sub: "Balanced depth" },
      { value: "high", label: "High", sub: "Deep coding & planning" },
      { value: "xhigh", label: "XHigh", sub: "Extended deep reasoning" },
      { value: "max", label: "Max", sub: "Maximum reasoning budget" },
    ];
  }

  if (fmt === "anthropic_messages") {
    const isSonnet5 = /claude-sonnet-5/.test(m);
    const opts = [
      { value: "default", label: "Default", sub: "Model default adaptive thinking" },
    ];
    if (isSonnet5) {
      opts.push({
        value: "between_tools",
        label: "Between Tools",
        sub: "Skip upfront thinking (Sonnet 5.5)",
      });
    }
    opts.push(
      { value: "low", label: "Low", sub: "Minimal overhead (output_config.effort)" },
      { value: "medium", label: "Medium", sub: "Balanced adaptive thinking" },
      { value: "high", label: "High", sub: "Deep coding & multi-step reasoning" },
      { value: "max", label: "Max", sub: "Maximum adaptive reasoning depth" }
    );
    return opts;
  }

  if (fmt === "gemini") {
    const isGemini3 = /(?:^|[/:])gemini-3(?:\.|[-/:]|$)/i.test(m);
    const opts = [
      { value: "default", label: "Default", sub: "Model default thinkingLevel" },
    ];
    if (isGemini3) {
      opts.push({ value: "minimal", label: "Minimal", sub: "Lowest latency (Gemini 3.x)" });
    }
    opts.push(
      { value: "low", label: "Low", sub: "Light reasoning (LOW)" },
      { value: "medium", label: "Medium", sub: "Medium reasoning (MEDIUM)" },
      { value: "high", label: "High", sub: "High reasoning (HIGH)" },
      { value: "xhigh", label: "XHigh", sub: "Max reasoning (XHIGH)" }
    );
    return opts;
  }

  // openai_responses or openai_chat (OpenAI direct or Custom OpenAI-compatible)
  const opts = [
    { value: "default", label: "Default", sub: "Omit param (safe for all models)" },
  ];
  const isCustom = !BUILTIN_PROVIDER_IDS.includes(p);
  if (isCustom) {
    opts.push({ value: "none", label: "None", sub: "Disable reasoning if supported" });
  }
  opts.push(
    { value: "low", label: "Low", sub: "Fast responses" },
    { value: "medium", label: "Medium", sub: "Balanced reasoning" },
    { value: "high", label: "High", sub: "Deep coding & agents" },
    { value: "xhigh", label: "XHigh", sub: "Extra-high reasoning depth" }
  );
  if (p !== "openai" || fmt === "openai_responses") {
    opts.push({ value: "max", label: "Max", sub: "Maximum reasoning depth" });
  }
  return opts;
}

export function normalizeReasoningEffort(effort, opts = {}) {
  const raw = typeof effort === "string" ? effort.trim().toLowerCase() : "";
  if (!raw || raw === "default") return "default";
  const allowed = getReasoningEffortOptions(opts);
  return allowed.some((o) => o.value === raw) ? raw : "default";
}

export function getReasoningWireHint({ provider = "openai", apiFormat = null, baseUrl = "" } = {}) {
  const p = String(provider || "openai").trim().toLowerCase();
  const defaultFmt = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, p)
    ? DEFAULT_FORMAT_BY_PROVIDER[p]
    : "openai_chat";
  const fmt = (typeof apiFormat === "string" && apiFormat.trim()) || defaultFmt;
  if ((fmt === "openai_chat" || fmt === "openai_responses") && isOpenRouterTarget(p, baseUrl)) {
    return "reasoning.effort";
  }
  if (fmt === "anthropic_messages") return "thinking + output_config.effort";
  if (fmt === "gemini") return "thinkingConfig.thinkingLevel";
  if (fmt === "openai_responses") return "reasoning.effort";
  return "reasoning_effort";
}

const VERSION_SEGMENT_RE = /\/v\d+(?:alpha\d*|beta\d*)?(?:\/|$)/i;

function stripSseAltQuery(search) {
  if (!search) return "";
  const raw = search.startsWith("?") ? search.slice(1) : search;
  const params = new URLSearchParams(raw);
  const kept = new URLSearchParams();
  let changed = false;
  for (const [k, v] of params.entries()) {
    if (k.toLowerCase() === "alt" && v.toLowerCase() === "sse") {
      changed = true;
      continue;
    }
    kept.append(k, v);
  }
  if (!changed) return search;
  const qs = kept.toString();
  return qs ? `?${qs}` : "";
}

/**
 * Validate and normalize a custom or built-in LLM API base URL.
 * Allows https:// or loopback http:// (127.0.0.1, localhost, [::1]), while
 * blocking metadata hosts, embedded credentials, fragments, secret query
 * params, traversal segments, and same-origin IDE targets.
 */
export function validateEndpointUrl(rawUrl, options = {}) {
  if (typeof rawUrl !== "string") {
    return { ok: false, error: "Endpoint URL must be a string." };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: "Endpoint URL is required." };
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return { ok: false, error: "Endpoint URL contains invalid control characters." };
  }
  if (trimmed.includes("\\")) {
    return { ok: false, error: "Endpoint URL must not contain backslashes." };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Endpoint URL is not a valid URL." };
  }

  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed);
  if (parsed.username || parsed.password || (authorityMatch && authorityMatch[1].includes("@"))) {
    return { ok: false, error: "Endpoint URL must not contain embedded credentials." };
  }

  if (parsed.hash) {
    return { ok: false, error: "Endpoint URL must not contain a URL fragment." };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return {
      ok: false,
      error: `Unsupported URL scheme "${parsed.protocol}". Use https:// (or http:// for localhost, 127.0.0.1, [::1]).`,
    };
  }

  const blockedHostError = checkBlockedHost(parsed.hostname);
  if (blockedHostError) {
    return { ok: false, error: blockedHostError };
  }

  const rawHostname = extractRawHostname(trimmed);
  const loopback = isLoopbackHost(parsed.hostname) && isLoopbackHost(rawHostname);
  if (parsed.protocol === "http:" && !loopback) {
    return {
      ok: false,
      error:
        "Insecure http:// endpoints are only allowed for local loopback hosts (localhost, 127.0.0.1, [::1]). Use https:// for remote endpoints.",
    };
  }

  if (parsed.search) {
    const params = new URLSearchParams(parsed.search);
    for (const k of params.keys()) {
      const lk = k.toLowerCase();
      if (BLOCKED_SECRET_QUERY_PARAMS.has(lk)) {
        return {
          ok: false,
          error: `Endpoint URL must not contain a "${k}" query parameter. Enter your API key in the API Key field instead (kept only in browser memory).`,
        };
      }
    }
  }

  const schemeEnd = trimmed.indexOf("://");
  if (schemeEnd !== -1) {
    const afterAuthority = trimmed.slice(schemeEnd + 3);
    const pathStart = afterAuthority.indexOf("/");
    if (pathStart !== -1) {
      const rawPathPart = afterAuthority.slice(pathStart).split(/[?#]/)[0];
      if (hasPathTraversal(rawPathPart)) {
        return { ok: false, error: "Endpoint URL must not contain path traversal segments." };
      }
    }
  }

  const selfOrigin =
    options?.selfOrigin !== undefined
      ? options.selfOrigin
      : typeof location !== "undefined" && location?.origin && location.origin !== "null"
        ? location.origin
        : null;

  if (selfOrigin) {
    if (parsed.origin === selfOrigin) {
      return { ok: false, error: "Endpoint URL cannot match the IDE's own origin." };
    }
    try {
      const selfParsed = new URL(selfOrigin);
      if (
        parsed.protocol === selfParsed.protocol &&
        effectivePort(parsed) === effectivePort(selfParsed)
      ) {
        if (normalizeHostname(parsed.hostname) === normalizeHostname(selfParsed.hostname)) {
          return { ok: false, error: "Endpoint URL cannot match the IDE's own origin." };
        }
        if (isLoopbackAlias(parsed.hostname) && isLoopbackAlias(selfParsed.hostname)) {
          return { ok: false, error: "Endpoint URL cannot target the IDE's own local origin/port." };
        }
      }
    } catch {
      // Ignore unparseable selfOrigin
    }
  }

  const normPathname = parsed.pathname.replace(/\/+$/, "");
  const normalizedUrl = `${parsed.origin}${normPathname}${parsed.search}`;

  return {
    ok: true,
    url: normalizedUrl,
    origin: parsed.origin,
    pathname: normPathname,
    search: parsed.search,
    isLoopback: loopback,
    parsed,
  };
}

/**
 * Resolve a validated base URL into the exact wire-format endpoint URL without
 * duplicating version segments (e.g. never producing /v1/v1/chat/completions).
 */
export function resolveEndpointUrl(rawBaseUrl, apiFormat, model = "", options = {}) {
  const check = validateEndpointUrl(rawBaseUrl, options);
  if (!check.ok) {
    throw new Error(check.error);
  }

  const fmt = typeof apiFormat === "string" ? apiFormat.trim() : "";
  if (!Object.hasOwn(API_FORMATS, fmt)) {
    throw new Error(
      `Unsupported apiFormat "${apiFormat}". Expected one of ${Object.keys(API_FORMATS).join(", ")}.`
    );
  }

  const p = check.pathname;
  const hasVer = VERSION_SEGMENT_RE.test(p);
  let finalPath;
  let finalSearch = check.search;

  if (fmt === "openai_chat") {
    if (p.endsWith("/chat/completions")) {
      finalPath = p;
    } else if (hasVer) {
      finalPath = `${p}/chat/completions`;
    } else {
      finalPath = `${p}/v1/chat/completions`;
    }
  } else if (fmt === "openai_responses") {
    if (p.endsWith("/responses")) {
      finalPath = p;
    } else if (hasVer) {
      finalPath = `${p}/responses`;
    } else {
      finalPath = `${p}/v1/responses`;
    }
  } else if (fmt === "anthropic_messages") {
    if (p.endsWith("/messages")) {
      finalPath = p;
    } else if (hasVer) {
      finalPath = `${p}/messages`;
    } else {
      finalPath = `${p}/v1/messages`;
    }
  } else if (fmt === "gemini") {
    finalSearch = stripSseAltQuery(finalSearch);
    if (/:streamGenerateContent$/i.test(p)) {
      finalPath = p.replace(/:streamGenerateContent$/i, ":generateContent");
    } else if (/:generateContent$/i.test(p)) {
      finalPath = p;
    } else {
      const cleanModel = String(model || "").trim().replace(/^models\//, "");
      if (!cleanModel) {
        throw new Error("Gemini apiFormat requires a non-empty model name.");
      }
      if (cleanModel.includes("..") || cleanModel.includes("/") || cleanModel.includes("\\")) {
        throw new Error(`Invalid Gemini model name "${model}".`);
      }
      const encodedModel = encodeURIComponent(cleanModel);
      if (p.endsWith("/models")) {
        finalPath = `${p}/${encodedModel}:generateContent`;
      } else if (hasVer) {
        finalPath = `${p}/models/${encodedModel}:generateContent`;
      } else {
        finalPath = `${p}/v1beta/models/${encodedModel}:generateContent`;
      }
    }
  }

  const finalUrl = `${check.origin}${finalPath}${finalSearch}`;
  const verified = new URL(finalUrl);
  if (verified.origin !== check.origin) {
    throw new Error("Resolved endpoint URL escaped origin.");
  }
  return finalUrl;
}
