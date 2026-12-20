// ============================================================================
// Zero-Leakage Host-Side BYOK LLM Bridge over unkernel vsock (port 4099)
// + Shared Endpoint Security Validation & Smart Wire-Format URL Normalization
//
// Security model:
//   - Runs strictly on the browser main thread (works in worker: true & inline).
//   - API keys NEVER enter Wasm, Linux, Elixir, or Web Worker memory.
//   - Strictly allowlists provider URL prefixes (/anthropic/, /openai/, /gemini/,
//     /openrouter/, /custom/); rejects path traversal and unknown routes with
//     403, missing keys with 401 (except local loopback endpoints).
//   - Custom endpoints MUST pass validateEndpointUrl(): https:// only, OR
//     http:// strictly on loopback (127.0.0.1 / localhost / [::1]); embedded
//     credentials, fragments, traversal, and same-origin IDE targets rejected.
//   - Strips all guest auth headers + accept-encoding on requests, injects the
//     host-held provider key, and strips framing/encoding headers on responses.
//   - Supports HTTP/1.1 keep-alive (Finch/Mint pooling), Content-Length and
//     Transfer-Encoding: chunked request bodies, Expect: 100-continue, full
//     zero-buffer SSE chunked streaming, and immediate AbortController abort
//     when the guest disconnects.
// ============================================================================

const nativeFetch = globalThis.fetch.bind(globalThis);

export const LLM_BRIDGE_PORT = 4099;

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

export const AI_PROFILES_STORAGE_KEY = "phx_page_ai_profiles_v1";
export const MAX_CUSTOM_PROFILES = 20;
export const MAX_PROFILE_NAME_LEN = 32;
export const MAX_MODEL_ID_LEN = 128;
export const CUSTOM_PROFILE_ID_RE = /^custom_[a-z0-9_-]{1,32}$/;

const FORBIDDEN_PROFILE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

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

export function isCustomProfileId(id) {
  return (
    typeof id === "string" &&
    !FORBIDDEN_PROFILE_KEYS.has(id) &&
    CUSTOM_PROFILE_ID_RE.test(id)
  );
}

export function sanitizeProfileName(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, MAX_PROFILE_NAME_LEN).trim();
}

export function sanitizeModelId(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, MAX_MODEL_ID_LEN).trim();
}

export function makeUniqueCustomProfileId(name, existingIds = []) {
  const used = new Set(BUILTIN_PROVIDER_IDS);
  if (existingIds) {
    for (const id of existingIds) {
      if (typeof id === "string") used.add(id);
    }
  }
  const clean = sanitizeProfileName(name)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  const baseSlug = (clean || "profile").slice(0, 24).replace(/_+$/, "") || "profile";
  let candidate = `custom_${baseSlug}`;
  if (!used.has(candidate) && isCustomProfileId(candidate)) {
    return candidate;
  }
  for (let n = 2; n < 10000; n++) {
    const suffix = `_${n}`;
    const trimmedBase =
      baseSlug.slice(0, Math.max(1, 32 - suffix.length)).replace(/_+$/, "") || "p";
    candidate = `custom_${trimmedBase}${suffix}`;
    if (!used.has(candidate) && isCustomProfileId(candidate)) {
      return candidate;
    }
  }
  return `custom_p_${Date.now().toString(36).slice(-10)}`;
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

const BLOCKED_METADATA_HOSTS = Object.freeze([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "metadata.azure.internal",
]);

const BLOCKED_SECRET_QUERY_PARAMS = new Set([
  "key",
  "api_key",
  "apikey",
  "x-goog-api-key",
  "token",
  "access_token",
]);

export function isLoopbackHost(hostname) {
  if (typeof hostname !== "string") return false;
  const h = hostname.toLowerCase();
  if (h.endsWith(".")) return false;
  return h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1";
}

function extractRawHostname(rawUrl) {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(String(rawUrl || ""));
  if (!m) return "";
  let authority = m[1];
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    return closeIdx !== -1 ? authority.slice(0, closeIdx + 1) : authority;
  }
  const colonIdx = authority.indexOf(":");
  return colonIdx !== -1 ? authority.slice(0, colonIdx) : authority;
}

function normalizeHostname(hostname) {
  return String(hostname || "").toLowerCase().replace(/\.+$/, "");
}

function parseIpv4Octets(hostname) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function parseIpv6Groups(hostname) {
  let raw = String(hostname || "").toLowerCase();
  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1);
  }
  if (!raw || !raw.includes(":") || raw.includes("%")) return null;

  let tailGroups = [];
  const lastColon = raw.lastIndexOf(":");
  const tail = raw.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    tailGroups = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    raw = raw.slice(0, lastColon);
    if (raw.endsWith(":")) raw += ":";
  }

  const targetCount = 8 - tailGroups.length;
  const halves = raw.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part) => {
    if (!part) return [];
    const segs = part.split(":");
    const out = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };

  let groups;
  if (halves.length === 2) {
    const left = parsePart(halves[0]);
    const right = parsePart(halves[1]);
    if (!left || !right) return null;
    const missing = targetCount - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right, ...tailGroups];
  } else {
    const all = parsePart(halves[0]);
    if (!all || all.length !== targetCount) return null;
    groups = [...all, ...tailGroups];
  }
  return groups.length === 8 ? groups : null;
}

function extractEmbeddedIpv4(ipv6) {
  const isIpv4Mapped =
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    ipv6[5] === 0xffff;
  const isCanonicalLoopback =
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    ipv6[5] === 0 &&
    ipv6[6] === 0 &&
    ipv6[7] === 1;
  const isIpv4Compatible =
    !isCanonicalLoopback &&
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    ipv6[5] === 0;
  const isIpv4Translated =
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0xffff &&
    ipv6[5] === 0;
  const isNat64WellKnown =
    ipv6[0] === 0x0064 &&
    ipv6[1] === 0xff9b &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    ipv6[5] === 0;

  if (isIpv4Mapped || isIpv4Compatible || isIpv4Translated || isNat64WellKnown) {
    return [
      (ipv6[6] >> 8) & 0xff,
      ipv6[6] & 0xff,
      (ipv6[7] >> 8) & 0xff,
      ipv6[7] & 0xff,
    ];
  }
  return null;
}

function checkBlockedHost(hostname) {
  const lower = String(hostname || "").toLowerCase();
  const normalized = normalizeHostname(lower);

  for (const blocked of BLOCKED_METADATA_HOSTS) {
    if (normalized === blocked || normalized.endsWith(`.${blocked}`)) {
      return `Endpoint URL must not target cloud metadata host (${blocked}).`;
    }
  }

  const ipv4 = parseIpv4Octets(normalized);
  if (ipv4) {
    const [a, b] = ipv4;
    if (a === 0) {
      return "Endpoint URL must not target an unspecified address (0.0.0.0/8).";
    }
    if (a === 169 && b === 254) {
      return "Endpoint URL must not target a link-local or cloud metadata address (169.254.0.0/16).";
    }
    return null;
  }

  const ipv6 = parseIpv6Groups(lower);
  if (ipv6) {
    if (ipv6.every((g) => g === 0)) {
      return "Endpoint URL must not target the unspecified IPv6 address ([::]).";
    }
    if ((ipv6[0] & 0xffc0) === 0xfe80) {
      return "Endpoint URL must not target a link-local IPv6 address ([fe80::]/10).";
    }
    if (
      ipv6[0] === 0xfd00 &&
      ipv6[1] === 0x0ec2 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0 &&
      ipv6[6] === 0 &&
      ipv6[7] === 0x0254
    ) {
      return "Endpoint URL must not target the AWS EC2 IPv6 metadata address ([fd00:ec2::254]).";
    }
    if (ipv6[0] === 0x0064 && ipv6[1] === 0xff9b && ipv6[2] === 0x0001) {
      return "Endpoint URL must not target a local-use NAT64 address ([64:ff9b:1::]/48).";
    }
    const embedded = extractEmbeddedIpv4(ipv6);
    if (embedded) {
      const [a, b] = embedded;
      if (a === 0) {
        return "Endpoint URL must not target an IPv6-embedded unspecified address.";
      }
      if (a === 127) {
        return "Endpoint URL must not target an IPv6-embedded loopback address.";
      }
      if (a === 169 && b === 254) {
        return "Endpoint URL must not target an IPv6-embedded link-local or metadata address.";
      }
    }
  }
  return null;
}

function isLoopbackAlias(hostname) {
  if (typeof hostname !== "string") return false;
  const lower = hostname.toLowerCase();
  const normalized = normalizeHostname(lower);
  if (normalized === "localhost" || normalized.endsWith(".localhost")) return true;
  const ipv4 = parseIpv4Octets(normalized);
  if (ipv4 && ipv4[0] === 127) return true;
  const ipv6 = parseIpv6Groups(lower);
  if (ipv6) {
    if (
      ipv6[0] === 0 &&
      ipv6[1] === 0 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0 &&
      ipv6[6] === 0 &&
      ipv6[7] === 1
    ) {
      return true;
    }
    const embedded = extractEmbeddedIpv4(ipv6);
    if (embedded && embedded[0] === 127) {
      return true;
    }
  }
  return false;
}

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

function effectivePort(parsedUrl) {
  if (parsedUrl.port) return parsedUrl.port;
  if (parsedUrl.protocol === "https:") return "443";
  if (parsedUrl.protocol === "http:") return "80";
  return "";
}

/**
 * Validate and normalize a custom or built-in LLM API base URL.
 *
 * Security rules:
 * - Must parse cleanly with `new URL(trimmed)`.
 * - Allows ONLY `https:` OR loopback `http:` (`127.0.0.1`, `localhost`, `[::1]`).
 * - Rejects all other schemes (`file:`, `javascript:`, `data:`, non-loopback `http:`, etc.).
 * - Rejects embedded credentials (`user:pass@`, `user@`, `@host`), fragments (`#...`),
 *   control characters, backslashes, and path traversal segments.
 * - Rejects same-origin (and loopback aliases targeting the IDE's own scheme+port)
 *   so outbound LLM calls can never hit `/__vm/` endpoints.
 * - Strips trailing slashes cleanly (`pathname` is `""` for root or `"/v1"`).
 *
 * @param {string} rawUrl
 * @param {{ selfOrigin?: string | null }} [options]
 * @returns {{ ok: true, url: string, origin: string, pathname: string, search: string, isLoopback: boolean, parsed: URL } | { ok: false, error: string }}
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

  // Reject embedded credentials (including empty `https://@host`)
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

  // Reject API key / token query parameters so secrets are never persisted in the Base URL setting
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

  // Reject explicit or encoded traversal segments in raw URL path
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

  // Reject same-origin (and loopback aliases on the IDE's own scheme+port) to protect /__vm/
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
 * duplicating version segments (e.g. never producing `/v1/v1/chat/completions`).
 *
 * Joining rules (after stripping trailing slashes from base pathname `p`):
 * - `openai_chat`:
 *     1. `p` ends with `/chat/completions` -> use `p` as-is
 *     2. `p` has a version segment (`/v1`, `/v1beta`, `/api/v1`, `/v4`, `/v1beta/openai`) -> `${p}/chat/completions`
 *     3. otherwise -> `${p}/v1/chat/completions`
 * - `openai_responses`:
 *     1. `p` ends with `/responses` -> use `p` as-is
 *     2. `p` has a version segment -> `${p}/responses`
 *     3. otherwise -> `${p}/v1/responses`
 * - `anthropic_messages`:
 *     1. `p` ends with `/messages` -> use `p` as-is
 *     2. `p` has a version segment -> `${p}/messages`
 *     3. otherwise -> `${p}/v1/messages`
 * - `gemini`:
 *     1. `p` ends with `:streamGenerateContent` -> normalize to `:generateContent` and strip `alt=sse`
 *     2. `p` ends with `:generateContent` -> use `p` as-is (and strip `alt=sse` if present)
 *     3. `p` ends with `/models` -> `${p}/${encodeURIComponent(cleanModel)}:generateContent`
 *     4. `p` has a version segment -> `${p}/models/${encodeURIComponent(cleanModel)}:generateContent`
 *     5. otherwise -> `${p}/v1beta/models/${encodeURIComponent(cleanModel)}:generateContent`
 *
 * @param {string} rawBaseUrl
 * @param {"openai_chat" | "openai_responses" | "anthropic_messages" | "gemini"} apiFormat
 * @param {string} [model]
 * @param {{ selfOrigin?: string | null }} [options]
 * @returns {string}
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

/**
 * Strictly sanitize persisted non-secret AI profile metadata loaded from localStorage.
 * NEVER reads, retains, or emits any API keys or secret fields.
 *
 * @param {string | object | null | undefined} rawInput
 * @param {{ selfOrigin?: string | null }} [options]
 * @returns {{ v: 1, activeId: string, builtins: Record<string, { apiFormat: string, baseUrl: string, model: string, reasoningEffort: string }>, custom: Array<{ id: string, name: string, apiFormat: string, baseUrl: string, model: string, reasoningEffort: string }> }}
 */
export function sanitizeAiProfilesState(rawInput, options = {}) {
  let parsed = null;
  if (typeof rawInput === "string") {
    const trimmed = rawInput.trim();
    if (trimmed) {
      try {
        const candidate = JSON.parse(trimmed);
        if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
          parsed = candidate;
        }
      } catch {
        parsed = null;
      }
    }
  } else if (rawInput && typeof rawInput === "object" && !Array.isArray(rawInput)) {
    parsed = rawInput;
  }

  const rawBuiltins =
    parsed &&
    Object.hasOwn(parsed, "builtins") &&
    parsed.builtins &&
    typeof parsed.builtins === "object" &&
    !Array.isArray(parsed.builtins)
      ? parsed.builtins
      : null;

  const builtins = {};
  for (const id of BUILTIN_PROVIDER_IDS) {
    const def = createDefaultBuiltinConfig(id);
    const rawEntry =
      rawBuiltins &&
      Object.hasOwn(rawBuiltins, id) &&
      rawBuiltins[id] &&
      typeof rawBuiltins[id] === "object" &&
      !Array.isArray(rawBuiltins[id])
        ? rawBuiltins[id]
        : null;

    let apiFormat = def.apiFormat;
    if (rawEntry && Object.hasOwn(rawEntry, "apiFormat") && typeof rawEntry.apiFormat === "string") {
      const f = rawEntry.apiFormat.trim();
      if (Object.hasOwn(API_FORMATS, f)) apiFormat = f;
    }

    // Always pin built-in providers to their official endpoint when hydrating from localStorage
    // so untrusted same-origin contexts cannot silently redirect built-in API keys.
    let baseUrl = def.baseUrl;

    let model = def.model;
    if (rawEntry && Object.hasOwn(rawEntry, "model") && typeof rawEntry.model === "string") {
      const cleanModel = sanitizeModelId(rawEntry.model);
      if (cleanModel) model = cleanModel;
    }

    try {
      resolveEndpointUrl(baseUrl, apiFormat, model, options);
    } catch {
      model = getDefaultModelForFormat(apiFormat, id);
      try {
        resolveEndpointUrl(baseUrl, apiFormat, model, options);
      } catch {
        apiFormat = def.apiFormat;
        baseUrl = def.baseUrl;
        model = def.model;
      }
    }

    const rawEffort =
      rawEntry && Object.hasOwn(rawEntry, "reasoningEffort") ? rawEntry.reasoningEffort : "default";
    const reasoningEffort = normalizeReasoningEffort(rawEffort, {
      provider: id,
      apiFormat,
      model,
      baseUrl,
    });

    builtins[id] = { apiFormat, baseUrl, model, reasoningEffort };
  }

  const custom = [];
  const seenIds = new Set(BUILTIN_PROVIDER_IDS);
  const rawCustom =
    parsed && Object.hasOwn(parsed, "custom") && Array.isArray(parsed.custom) ? parsed.custom : [];

  for (const rawItem of rawCustom) {
    if (custom.length >= MAX_CUSTOM_PROFILES) break;
    if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) continue;

    const rawId =
      Object.hasOwn(rawItem, "id") && typeof rawItem.id === "string" ? rawItem.id.trim() : "";
    if (!isCustomProfileId(rawId) || seenIds.has(rawId)) continue;

    const rawName =
      Object.hasOwn(rawItem, "name") && typeof rawItem.name === "string" ? rawItem.name : "";
    const name = sanitizeProfileName(rawName);
    if (!name) continue;

    const rawFormat =
      Object.hasOwn(rawItem, "apiFormat") && typeof rawItem.apiFormat === "string"
        ? rawItem.apiFormat.trim()
        : "";
    if (!Object.hasOwn(API_FORMATS, rawFormat)) continue;

    const rawUrl =
      Object.hasOwn(rawItem, "baseUrl") && typeof rawItem.baseUrl === "string"
        ? rawItem.baseUrl
        : "";
    const urlCheck = validateEndpointUrl(rawUrl, options);
    if (!urlCheck.ok) continue;

    const rawModel =
      Object.hasOwn(rawItem, "model") && typeof rawItem.model === "string" ? rawItem.model : "";
    let model = sanitizeModelId(rawModel) || getDefaultModelForFormat(rawFormat);

    try {
      resolveEndpointUrl(urlCheck.url, rawFormat, model, options);
    } catch {
      const fallbackModel = getDefaultModelForFormat(rawFormat);
      try {
        resolveEndpointUrl(urlCheck.url, rawFormat, fallbackModel, options);
        model = fallbackModel;
      } catch {
        continue;
      }
    }

    const rawEffort =
      Object.hasOwn(rawItem, "reasoningEffort") ? rawItem.reasoningEffort : "default";
    const reasoningEffort = normalizeReasoningEffort(rawEffort, {
      provider: rawId,
      apiFormat: rawFormat,
      model,
      baseUrl: urlCheck.url,
    });

    seenIds.add(rawId);
    custom.push({
      id: rawId,
      name,
      apiFormat: rawFormat,
      baseUrl: urlCheck.url,
      model,
      reasoningEffort,
    });
  }

  const rawActiveId =
    parsed && Object.hasOwn(parsed, "activeId") && typeof parsed.activeId === "string"
      ? parsed.activeId.trim()
      : "";
  const validIds = new Set([...BUILTIN_PROVIDER_IDS, ...custom.map((c) => c.id)]);
  const activeId = validIds.has(rawActiveId) ? rawActiveId : "anthropic";

  return { v: 1, activeId, builtins, custom };
}

/**
 * Serialize strictly non-secret AI profile metadata for localStorage persistence.
 * API keys are NEVER accepted or serialized.
 */
export function serializeAiProfilesState({
  activeId = "anthropic",
  configsByProvider,
  customProfiles = [],
  selfOrigin,
} = {}) {
  const urlOpts = selfOrigin !== undefined ? { selfOrigin } : {};
  const getCfg = (id) =>
    configsByProvider instanceof Map
      ? configsByProvider.get(id)
      : configsByProvider && Object.hasOwn(configsByProvider, id)
        ? configsByProvider[id]
        : null;

  const builtins = {};
  for (const id of BUILTIN_PROVIDER_IDS) {
    const def = createDefaultBuiltinConfig(id);
    const cfg = getCfg(id);
    let apiFormat =
      typeof cfg?.apiFormat === "string" && Object.hasOwn(API_FORMATS, cfg.apiFormat)
        ? cfg.apiFormat
        : def.apiFormat;
    // Always pin built-in providers to their official endpoint when persisting to localStorage
    let baseUrl = def.baseUrl;
    let model = sanitizeModelId(cfg?.model) || def.model;
    try {
      resolveEndpointUrl(baseUrl, apiFormat, model, urlOpts);
    } catch {
      model = getDefaultModelForFormat(apiFormat, id);
      try {
        resolveEndpointUrl(baseUrl, apiFormat, model, urlOpts);
      } catch {
        apiFormat = def.apiFormat;
        baseUrl = def.baseUrl;
        model = def.model;
      }
    }
    const reasoningEffort = normalizeReasoningEffort(cfg?.reasoningEffort, {
      provider: id,
      apiFormat,
      model,
      baseUrl,
    });
    builtins[id] = { apiFormat, baseUrl, model, reasoningEffort };
  }

  const custom = [];
  const seen = new Set(BUILTIN_PROVIDER_IDS);
  for (const p of Array.isArray(customProfiles) ? customProfiles : []) {
    if (custom.length >= MAX_CUSTOM_PROFILES) break;
    const id = typeof p?.id === "string" ? p.id.trim() : "";
    if (!isCustomProfileId(id) || seen.has(id)) continue;
    const name = sanitizeProfileName(p?.name);
    if (!name) continue;
    const cfg = getCfg(id) || p;
    const apiFormat =
      typeof cfg?.apiFormat === "string" && Object.hasOwn(API_FORMATS, cfg.apiFormat)
        ? cfg.apiFormat
        : "openai_chat";
    const rawUrl = typeof cfg?.baseUrl === "string" ? cfg.baseUrl.trim() : "";
    const urlCheck = validateEndpointUrl(rawUrl, urlOpts);
    if (!urlCheck.ok) continue;
    let model = sanitizeModelId(cfg?.model) || getDefaultModelForFormat(apiFormat);
    try {
      resolveEndpointUrl(urlCheck.url, apiFormat, model, urlOpts);
    } catch {
      const fallbackModel = getDefaultModelForFormat(apiFormat);
      try {
        resolveEndpointUrl(urlCheck.url, apiFormat, fallbackModel, urlOpts);
        model = fallbackModel;
      } catch {
        continue;
      }
    }
    const reasoningEffort = normalizeReasoningEffort(cfg?.reasoningEffort, {
      provider: id,
      apiFormat,
      model,
      baseUrl: urlCheck.url,
    });
    seen.add(id);
    custom.push({
      id,
      name,
      apiFormat,
      baseUrl: urlCheck.url,
      model,
      reasoningEffort,
    });
  }

  const validIds = new Set([...BUILTIN_PROVIDER_IDS, ...custom.map((c) => c.id)]);
  const safeActiveId = validIds.has(activeId) ? activeId : "anthropic";

  return JSON.stringify({
    v: 1,
    activeId: safeActiveId,
    builtins,
    custom,
  });
}

const MAX_HEADER_BYTES = 64 * 1024;
const MAX_BODY_BYTES = 128 * 1024 * 1024;
const MAX_TRAILER_LINES = 64;
const MAX_TRAILER_BYTES = 16384;

const utf8Enc = new TextEncoder();

const latin1Enc = (s) => {
  if (typeof s !== "string") {
    throw new TypeError("latin1Enc expects a string");
  }
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) {
      throw new Error(
        `Invalid non-Latin1 code unit U+${c.toString(16).toUpperCase().padStart(4, "0")} in HTTP wire data`
      );
    }
    b[i] = c;
  }
  return b;
};

const latin1Dec = (b) => {
  let out = "";
  for (let i = 0; i < b.length; i += 8192) {
    out += String.fromCharCode(...b.subarray(i, i + 8192));
  }
  return out;
};

function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function concatList(chunks) {
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0];
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function indexOfBytes(haystack, needle, startOffset = 0, haystackLen = haystack.length) {
  const start = Math.max(0, startOffset);
  const limit = haystackLen - needle.length;
  outer: for (let i = start; i <= limit; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

const CRLF = new Uint8Array([13, 10]);
const CRLF2 = new Uint8Array([13, 10, 13, 10]);
const CONTINUE_100 = latin1Enc("HTTP/1.1 100 Continue\r\n\r\n");
const ZERO_CHUNK = latin1Enc("0\r\n\r\n");

const STATUS_TEXT = {
  100: "Continue",
  200: "OK",
  201: "Created",
  202: "Accepted",
  204: "No Content",
  205: "Reset Content",
  206: "Partial Content",
  301: "Moved Permanently",
  302: "Found",
  304: "Not Modified",
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  408: "Request Timeout",
  413: "Payload Too Large",
  422: "Unprocessable Entity",
  429: "Too Many Requests",
  431: "Request Header Fields Too Large",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

function injectAuthHeadersForFormat(headers, apiFormat, apiKey) {
  if (apiFormat === "anthropic_messages") {
    if (apiKey) headers.set("x-api-key", apiKey);
    if (!headers.has("anthropic-version")) {
      headers.set("anthropic-version", "2023-06-01");
    }
    headers.set("anthropic-dangerous-direct-browser-access", "true");
  } else if (apiFormat === "gemini") {
    if (apiKey) headers.set("x-goog-api-key", apiKey);
  } else {
    // openai_chat and openai_responses
    if (apiKey) headers.set("authorization", `Bearer ${apiKey}`);
  }
}

const ROUTES = [
  {
    provider: "anthropic",
    prefix: "/anthropic/",
    baseUrl: "https://api.anthropic.com/",
    origin: "https://api.anthropic.com",
    basePathname: "/",
    defaultApiFormat: "anthropic_messages",
    stripKeyQuery: false,
  },
  {
    provider: "openai",
    prefix: "/openai/",
    baseUrl: "https://api.openai.com/",
    origin: "https://api.openai.com",
    basePathname: "/",
    defaultApiFormat: "openai_chat",
    stripKeyQuery: false,
  },
  {
    provider: "gemini",
    prefix: "/gemini/",
    baseUrl: "https://generativelanguage.googleapis.com/",
    origin: "https://generativelanguage.googleapis.com",
    basePathname: "/",
    defaultApiFormat: "gemini",
    stripKeyQuery: true,
  },
  {
    provider: "openrouter",
    prefix: "/openrouter/",
    baseUrl: "https://openrouter.ai/api/",
    origin: "https://openrouter.ai",
    basePathname: "/api/",
    defaultApiFormat: "openai_chat",
    stripKeyQuery: false,
  },
  {
    provider: "custom",
    prefix: "/custom/",
    baseUrl: null,
    origin: null,
    basePathname: null,
    defaultApiFormat: "openai_chat",
    stripKeyQuery: false,
  },
];

export const LLM_PROVIDERS = ROUTES.map((r) => r.provider);

const STRIP_REQUEST_HEADERS = new Set([
  // Guest auth headers — NEVER forwarded to upstream
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-goog-api-key",
  // Force uncompressed / browser-managed encoding
  "accept-encoding",
  // Hop-by-hop, framing, host, and browser-managed headers
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "content-length",
  "te",
  "trailer",
  "upgrade",
  "expect",
  "cookie",
  "origin",
  "referer",
]);

const STRIP_RESPONSE_HEADERS = new Set([
  "content-encoding",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
]);

class StreamBuffer {
  constructor(reader) {
    this.reader = reader;
    this.buf = new Uint8Array(0);
    this.eof = false;
  }

  _compactBuf() {
    if (this.buf.byteLength === 0) {
      this.buf = new Uint8Array(0);
    } else if (
      this.buf.buffer.byteLength > 65536 &&
      this.buf.byteLength < this.buf.buffer.byteLength / 4
    ) {
      this.buf = this.buf.slice();
    }
  }

  async readUntil(markerBytes, maxBytes = MAX_HEADER_BYTES) {
    // Fast path: check already-buffered bytes first
    if (this.buf.byteLength > 0) {
      const idx = indexOfBytes(this.buf, markerBytes, 0, this.buf.byteLength);
      if (idx !== -1) {
        if (idx > maxBytes) {
          const err = new Error("HTTP header too large");
          err.code = "HEADER_TOO_LARGE";
          throw err;
        }
        const chunk = this.buf.slice(0, idx);
        this.buf = this.buf.subarray(idx + markerBytes.length);
        this._compactBuf();
        return chunk;
      }
      if (this.buf.byteLength > maxBytes) {
        const err = new Error("HTTP header too large");
        err.code = "HEADER_TOO_LARGE";
        throw err;
      }
    }
    if (this.eof) {
      if (this.buf.byteLength === 0) return null;
      const err = new Error("Unexpected EOF while reading HTTP header");
      err.code = "UNEXPECTED_EOF";
      throw err;
    }

    // Growable power-of-two accumulation + incremental scanOffset -> strictly O(N) on 1-byte trickles
    let cap = Math.max(256, this.buf.byteLength * 2);
    let arr = new Uint8Array(cap);
    let len = this.buf.byteLength;
    if (len > 0) arr.set(this.buf, 0);
    this.buf = new Uint8Array(0);
    let scanOffset = Math.max(0, len - (markerBytes.length - 1));

    while (true) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        if (len === 0) return null;
        const err = new Error("Unexpected EOF while reading HTTP header");
        err.code = "UNEXPECTED_EOF";
        throw err;
      }
      if (!value || !value.byteLength) continue;

      const needed = len + value.byteLength;
      if (needed > cap) {
        while (cap < needed) cap *= 2;
        const next = new Uint8Array(cap);
        if (len > 0) next.set(arr.subarray(0, len), 0);
        arr = next;
      }
      arr.set(value, len);
      len = needed;

      const searchLimit = Math.min(len, maxBytes + markerBytes.length);
      const idx = indexOfBytes(arr, markerBytes, scanOffset, searchLimit);
      if (idx !== -1) {
        if (idx > maxBytes) {
          const err = new Error("HTTP header too large");
          err.code = "HEADER_TOO_LARGE";
          throw err;
        }
        const chunk = arr.slice(0, idx);
        const remStart = idx + markerBytes.length;
        this.buf = remStart < len ? arr.slice(remStart, len) : new Uint8Array(0);
        return chunk;
      }
      if (len > maxBytes) {
        const err = new Error("HTTP header too large");
        err.code = "HEADER_TOO_LARGE";
        throw err;
      }
      scanOffset = Math.max(0, len - (markerBytes.length - 1));
    }
  }

  async readExact(n) {
    if (n === 0) return new Uint8Array(0);
    if (this.buf.byteLength >= n) {
      const out = this.buf.slice(0, n);
      this.buf = this.buf.subarray(n);
      this._compactBuf();
      return out;
    }

    const chunks = [];
    let collected = 0;
    if (this.buf.byteLength > 0) {
      chunks.push(this.buf);
      collected += this.buf.byteLength;
      this.buf = new Uint8Array(0);
    }

    while (collected < n && !this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength > 0) {
        const needed = n - collected;
        if (value.byteLength <= needed) {
          chunks.push(value);
          collected += value.byteLength;
        } else {
          chunks.push(value.subarray(0, needed));
          collected += needed;
          this.buf = value.subarray(needed);
          this._compactBuf();
        }
      }
    }

    if (collected < n) {
      const err = new Error("Unexpected EOF while reading HTTP body");
      err.code = "UNEXPECTED_EOF";
      throw err;
    }

    return concatList(chunks);
  }
}

function hasPathTraversal(rawPath) {
  if (!rawPath || !rawPath.startsWith("/")) return true;

  const hasBad = (s) =>
    s.includes("\\") ||
    s.includes("\0") ||
    s.includes("..") ||
    s.split("/").some((seg) => seg === "." || seg === "..");

  if (hasBad(rawPath)) return true;

  // Guard against multi-encoded traversal (up to 4 decode passes; fail-closed if non-converging)
  let cur = rawPath;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(cur);
    } catch {
      return true;
    }
    if (hasBad(next)) return true;
    if (next === cur) {
      converged = true;
      break;
    }
    cur = next;
  }

  return !converged;
}

function stripKeyQueryParam(rawQuery) {
  if (!rawQuery) return "";
  const params = new URLSearchParams(rawQuery);
  for (const k of Array.from(params.keys())) {
    const lk = k.toLowerCase();
    if (BLOCKED_SECRET_QUERY_PARAMS.has(lk)) {
      params.delete(k);
    }
  }
  return params.toString();
}

function sanitizeHeaderValue(v) {
  return String(v).replace(/[\r\n\0]+/g, " ");
}

function encodeChunk(bytes) {
  const head = latin1Enc(`${bytes.byteLength.toString(16)}\r\n`);
  const frame = new Uint8Array(head.byteLength + bytes.byteLength + 2);
  frame.set(head, 0);
  frame.set(bytes, head.byteLength);
  frame[head.byteLength + bytes.byteLength] = 13;
  frame[head.byteLength + bytes.byteLength + 1] = 10;
  return frame;
}

async function writeJsonResponse(writer, status, payload, { keepAlive = false, headOnly = false } = {}) {
  const body = utf8Enc.encode(JSON.stringify(payload));
  const reason = STATUS_TEXT[status] || "Error";
  const head =
    `HTTP/1.1 ${status} ${reason}\r\n` +
    `Content-Type: application/json; charset=utf-8\r\n` +
    `Content-Length: ${body.byteLength}\r\n` +
    `Cache-Control: no-store\r\n` +
    `Connection: ${keepAlive ? "keep-alive" : "close"}\r\n\r\n`;
  const headBytes = latin1Enc(head);
  if (headOnly) {
    await writer.write(headBytes);
  } else {
    await writer.write(concatBytes(headBytes, body));
  }
}

async function readChunkedBody(sb) {
  const chunks = [];
  let total = 0;

  while (true) {
    const sizeLineBytes = await sb.readUntil(CRLF, 4096);
    if (sizeLineBytes === null) {
      const err = new Error("Unexpected EOF in chunked body");
      err.code = "UNEXPECTED_EOF";
      throw err;
    }
    const sizeText = latin1Dec(sizeLineBytes).split(";")[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeText)) {
      const err = new Error(`Malformed chunk size: ${sizeText}`);
      err.code = "BAD_REQUEST";
      throw err;
    }
    const size = parseInt(sizeText, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      const err = new Error("Invalid chunk size");
      err.code = "BAD_REQUEST";
      throw err;
    }
    if (size === 0) {
      // Drain optional trailer headers until the terminating empty CRLF line
      let trailerLines = 0;
      let trailerBytes = 0;
      while (true) {
        const trailerLine = await sb.readUntil(CRLF, 4096);
        if (trailerLine === null) {
          const err = new Error("Unexpected EOF in chunked trailers");
          err.code = "UNEXPECTED_EOF";
          throw err;
        }
        if (trailerLine.length === 0) break;
        trailerLines += 1;
        trailerBytes += trailerLine.byteLength + 2;
        if (trailerLines > MAX_TRAILER_LINES || trailerBytes > MAX_TRAILER_BYTES) {
          const err = new Error("Chunked trailer headers exceed limit");
          err.code = "BAD_REQUEST";
          throw err;
        }
      }
      break;
    }
    total += size;
    if (total > MAX_BODY_BYTES) {
      const err = new Error("Request body too large");
      err.code = "PAYLOAD_TOO_LARGE";
      throw err;
    }
    const data = await sb.readExact(size);
    const term = await sb.readExact(2);
    if (term[0] !== 13 || term[1] !== 10) {
      const err = new Error("Malformed chunk terminator");
      err.code = "BAD_REQUEST";
      throw err;
    }
    chunks.push(data);
  }

  return concatList(chunks);
}

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function sanitizeUpstreamErrorMessage(err, secretKey = null) {
  const raw =
    typeof err?.message === "string" && err.message ? err.message : String(err || "Network error");
  if (secretKey) {
    const encodedKey = encodeURIComponent(secretKey);
    if (raw.includes(secretKey) || (encodedKey && raw.includes(encodedKey))) {
      return "Upstream request failed";
    }
  }
  let msg = raw
    .replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;'"`]+/gi, "$1[REDACTED]")
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]")
    .replace(/((?:x-api-key|x-goog-api-key|api[_-]?key)\s*[:=]\s*)[^\s&;,'"`]+/gi, "$1[REDACTED]")
    .replace(/([?&]key=)[^&#\s]+/gi, "$1[REDACTED]")
    .replace(
      /\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{12,}|gsk_[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9_-]{8,})\b/g,
      "[REDACTED]"
    )
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim();
  if (!msg) return "Upstream request failed";
  if (msg.length > 240) msg = msg.slice(0, 240);
  return msg;
}

function parseRequestHead(rawHead) {
  const headText = latin1Dec(rawHead);
  const withoutCrlf = headText.replace(/\r\n/g, "");
  if (withoutCrlf.includes("\r") || withoutCrlf.includes("\n")) {
    return { error: "Bare CR or LF in HTTP request head" };
  }
  const lines = headText.split("\r\n");
  if (!lines.length || !lines[0]) return { error: "Empty request line" };

  const m = /^([A-Z]+) ([^\s\r\n]+) HTTP\/(1)\.([01])$/.exec(lines[0]);
  if (!m) return { error: "Malformed HTTP request line" };

  const method = m[1];
  const rawTarget = m[2];
  const httpMajor = Number(m[3]);
  const httpMinor = Number(m[4]);

  const headerPairs = [];
  const headerMap = new Map();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) return { error: "Empty line inside HTTP headers" };
    const colon = line.indexOf(":");
    if (colon <= 0) return { error: "Malformed HTTP header line" };
    const name = line.slice(0, colon);
    if (!HTTP_HEADER_NAME_RE.test(name)) {
      return { error: "Invalid HTTP header name" };
    }
    const val = line.slice(colon + 1).trim();
    const lk = name.toLowerCase();
    headerPairs.push([name, val, lk]);
    const list = headerMap.get(lk);
    if (list) list.push(val);
    else headerMap.set(lk, [val]);
  }

  const isHttp11 = httpMajor > 1 || (httpMajor === 1 && httpMinor >= 1);
  if (isHttp11) {
    const hostValues = headerMap.get("host") || [];
    if (hostValues.length !== 1) {
      return { error: "HTTP/1.1 requires exactly one Host header" };
    }
    const hostVal = hostValues[0];
    if (!hostVal || /[\u0000-\u0020\u007f/?#@\\]/.test(hostVal)) {
      return { error: "Invalid Host header" };
    }
  }

  // Parse Connection tokens
  const connValues = headerMap.get("connection") || [];
  const connTokens = new Set();
  for (const v of connValues) {
    for (const tok of v.split(",")) {
      const t = tok.trim().toLowerCase();
      if (t) connTokens.add(t);
    }
  }

  let keepAlive;
  if (httpMajor > 1 || (httpMajor === 1 && httpMinor >= 1)) {
    keepAlive = !connTokens.has("close");
  } else {
    keepAlive = connTokens.has("keep-alive");
  }

  // Transfer-Encoding / Content-Length (RFC 9112 request smuggling defense)
  const teValues = headerMap.get("transfer-encoding") || [];
  const clValues = headerMap.get("content-length") || [];

  if (teValues.length > 0 && clValues.length > 0) {
    return { error: "Both Transfer-Encoding and Content-Length headers are forbidden" };
  }

  let isChunked = false;
  if (teValues.length > 0) {
    const teTokens = [];
    for (const v of teValues) {
      for (const tok of v.split(",")) {
        const t = tok.trim().toLowerCase();
        if (t) teTokens.push(t);
      }
    }
    if (teTokens.length !== 1 || teTokens[0] !== "chunked") {
      return { error: "Unsupported Transfer-Encoding (only 'chunked' is allowed)" };
    }
    isChunked = true;
  }

  let contentLength = null;
  if (!isChunked && clValues.length > 0) {
    for (const rawCl of clValues) {
      const trimmed = rawCl.trim();
      if (!/^\d+$/.test(trimmed)) return { error: "Invalid Content-Length" };
      const parsed = Number(trimmed);
      if (!Number.isSafeInteger(parsed)) return { error: "Content-Length overflow" };
      if (contentLength !== null && contentLength !== parsed) {
        return { error: "Conflicting Content-Length headers" };
      }
      contentLength = parsed;
    }
  }

  const expectValues = headerMap.get("expect") || [];
  const expectsContinue = expectValues.some((v) => v.toLowerCase().includes("100-continue"));

  return {
    method,
    rawTarget,
    httpMajor,
    httpMinor,
    headerPairs,
    connTokens,
    keepAlive,
    isChunked,
    contentLength,
    expectsContinue,
  };
}

function joinBridgeUpstreamPath(basePathnameNoTrail, restPath) {
  const baseSegs = basePathnameNoTrail
    ? basePathnameNoTrail.slice(1).split("/").filter(Boolean)
    : [];
  const hasTrailingSlash = restPath.length > 0 && restPath.endsWith("/");
  const restSegs = restPath ? restPath.split("/").filter(Boolean) : [];

  // Deduplicate longest suffix of baseSegs matching prefix of restSegs so custom
  // baseUrls like https://relay.example.com/v1 + guest /openai/v1/chat/completions
  // never produce /v1/v1/chat/completions.
  let overlap = 0;
  const maxOverlap = Math.min(baseSegs.length, restSegs.length);
  for (let k = maxOverlap; k >= 1; k--) {
    let match = true;
    for (let i = 0; i < k; i++) {
      if (baseSegs[baseSegs.length - k + i] !== restSegs[i]) {
        match = false;
        break;
      }
    }
    if (match) {
      overlap = k;
      break;
    }
  }

  const combined = [...baseSegs, ...restSegs.slice(overlap)];
  if (combined.length === 0) return "/";
  return "/" + combined.join("/") + (hasTrailingSlash && restSegs.length > overlap ? "/" : "");
}

function mergeQueryStrings(baseSearch, requestQuery) {
  if (!baseSearch) return requestQuery ? `?${requestQuery}` : "";
  const merged = new URLSearchParams(baseSearch.startsWith("?") ? baseSearch.slice(1) : baseSearch);
  if (requestQuery) {
    const reqParams = new URLSearchParams(requestQuery);
    for (const [k, v] of reqParams.entries()) {
      if (!merged.has(k)) merged.append(k, v);
    }
  }
  const s = merged.toString();
  return s ? `?${s}` : "";
}

function matchRoute(rawPath) {
  for (const route of ROUTES) {
    if (rawPath.startsWith(route.prefix)) return route;
  }
  return null;
}

export function attachLlmProxy(vm, getConfigOrKey, port = LLM_BRIDGE_PORT) {
  if (!vm?.vsock?.listen) {
    throw new Error("attachLlmProxy: vm.vsock.listen is not available");
  }

  const activeConns = new Set();
  const activeControllers = new Set();
  let closed = false;

  async function resolveProviderConfig(provider) {
    if (typeof getConfigOrKey !== "function") return null;
    try {
      const val = await getConfigOrKey(provider);
      if (typeof val === "string") {
        const trimmed = val.trim();
        return {
          apiKey: trimmed.length > 0 ? trimmed : null,
          baseUrl: null,
          apiFormat: null,
        };
      }
      if (val && typeof val === "object") {
        const apiKey = typeof val.apiKey === "string" ? val.apiKey.trim() || null : null;
        const baseUrl = typeof val.baseUrl === "string" ? val.baseUrl.trim() || null : null;
        const apiFormat = typeof val.apiFormat === "string" ? val.apiFormat.trim() || null : null;
        return { apiKey, baseUrl, apiFormat };
      }
      return null;
    } catch {
      return null;
    }
  }

  async function isProviderConfigured(provider) {
    const route = ROUTES.find((r) => r.provider === provider);
    if (!route) return false;
    const cfg = await resolveProviderConfig(provider);
    if (!cfg) return false;
    if (cfg.baseUrl) {
      const check = validateEndpointUrl(cfg.baseUrl);
      if (!check.ok) return false;
      return Boolean(cfg.apiKey) || check.isLoopback;
    }
    if (!route.baseUrl) return false;
    return Boolean(cfg.apiKey);
  }

  async function handleConn(conn) {
    activeConns.add(conn);
    const reader = conn.readable.getReader();
    const writer = conn.writable.getWriter();
    const sb = new StreamBuffer(reader);

    let connClosed = false;
    let currentAc = null;
    conn.closed
      ?.then(() => {
        connClosed = true;
        if (currentAc) currentAc.abort();
      })
      .catch(() => {});

    try {
      for (;;) {
        if (closed || connClosed) break;

        let rawHead;
        try {
          rawHead = await sb.readUntil(CRLF2, MAX_HEADER_BYTES);
        } catch (err) {
          if (err?.code === "HEADER_TOO_LARGE") {
            await writeJsonResponse(writer, 431, { error: "Request header fields too large" }).catch(() => {});
          }
          break;
        }
        // Clean EOF between keep-alive requests
        if (rawHead === null) break;

        const parsed = parseRequestHead(rawHead);
        if (parsed.error) {
          await writeJsonResponse(writer, 400, { error: parsed.error }).catch(() => {});
          break;
        }

        const {
          method,
          rawTarget,
          headerPairs,
          connTokens,
          keepAlive,
          isChunked,
          contentLength,
          expectsContinue,
        } = parsed;

        const hasBody = isChunked || (contentLength !== null && contentLength > 0);
        const headOnly = method === "HEAD";

        if (contentLength !== null && contentLength > MAX_BODY_BYTES) {
          await writeJsonResponse(writer, 413, { error: "Request body too large" }).catch(() => {});
          break;
        }

        // Split origin-form target into path & query
        if (!rawTarget.startsWith("/")) {
          await writeJsonResponse(writer, 403, { error: "Forbidden: origin-form path required" }).catch(() => {});
          break;
        }
        const qIdx = rawTarget.indexOf("?");
        const rawPath = qIdx === -1 ? rawTarget : rawTarget.slice(0, qIdx);
        const rawQuery = qIdx === -1 ? "" : rawTarget.slice(qIdx + 1);

        // Reject path traversal immediately (before Expect: 100-continue or body read)
        if (hasPathTraversal(rawPath)) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: "Forbidden: path traversal rejected" },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        // Built-in health / ping endpoint (no API key required)
        if (rawPath === "/health" || rawPath === "/ping") {
          if (hasBody) {
            if (expectsContinue) await writer.write(CONTINUE_100);
            if (isChunked) {
              try {
                await readChunkedBody(sb);
              } catch (err) {
                const status = err?.code === "PAYLOAD_TOO_LARGE" ? 413 : 400;
                if (err?.code !== "UNEXPECTED_EOF") {
                  await writeJsonResponse(writer, status, { error: err.message }, { keepAlive: false }).catch(() => {});
                }
                break;
              }
            } else {
              await sb.readExact(contentLength);
            }
          }
          const configured = [];
          for (const p of LLM_PROVIDERS) {
            if (await isProviderConfigured(p)) configured.push(p);
          }
          await writeJsonResponse(
            writer,
            200,
            { ok: true, providers: LLM_PROVIDERS, configured },
            { keepAlive, headOnly }
          );
          if (!keepAlive) break;
          continue;
        }

        // Strict allowlist prefix routing
        const route = matchRoute(rawPath);
        if (!route) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: `Forbidden: route not allowlisted (${rawPath})` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        // Host-only provider config / key lookup (keys NEVER enter guest/Wasm/Worker memory)
        const cfg = await resolveProviderConfig(route.provider);

        let targetOrigin;
        let targetProtocol;
        let targetBasePath; // "" for root, or "/v1", "/api", etc. (no trailing slash)
        let baseSearch = "";
        let isLoopback = false;

        if (cfg?.baseUrl) {
          const check = validateEndpointUrl(cfg.baseUrl);
          if (!check.ok) {
            const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
            await writeJsonResponse(
              writer,
              403,
              { error: `Forbidden: invalid baseUrl for ${route.provider}: ${check.error}` },
              { keepAlive: canKeepAlive, headOnly }
            );
            if (!canKeepAlive) break;
            continue;
          }
          targetOrigin = check.origin;
          targetProtocol = check.parsed.protocol;
          targetBasePath = check.pathname;
          baseSearch = check.search;
          isLoopback = check.isLoopback;
        } else if (route.baseUrl) {
          targetOrigin = route.origin;
          targetProtocol = "https:";
          targetBasePath =
            route.basePathname === "/" ? "" : route.basePathname.replace(/\/+$/, "");
          isLoopback = false;
        } else {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: `Forbidden: no endpoint baseUrl configured for ${route.provider}` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        const effectiveApiFormat =
          cfg?.apiFormat && Object.hasOwn(API_FORMATS, cfg.apiFormat)
            ? cfg.apiFormat
            : route.defaultApiFormat;
        const shouldStripKeyQuery = route.stripKeyQuery || effectiveApiFormat === "gemini";

        // Resolve upstream URL and verify origin + protocol + basePathname containment
        const restPath = rawPath.slice(route.prefix.length).replace(/^\/+/, "");
        const finalQuery = shouldStripKeyQuery ? stripKeyQueryParam(rawQuery) : rawQuery;
        const joinedPath = joinBridgeUpstreamPath(targetBasePath, restPath);
        const mergedSearch = mergeQueryStrings(baseSearch, finalQuery);
        let upstreamUrl;
        try {
          upstreamUrl = new URL(`${joinedPath}${mergedSearch}`, targetOrigin);
        } catch {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: "Forbidden: invalid upstream URL" },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        const requiredBasePrefix = targetBasePath === "" ? "/" : `${targetBasePath}/`;
        const pathContained =
          targetBasePath === ""
            ? upstreamUrl.pathname.startsWith("/")
            : upstreamUrl.pathname === targetBasePath ||
              upstreamUrl.pathname.startsWith(requiredBasePrefix);
        const protocolAllowed =
          upstreamUrl.protocol === targetProtocol &&
          (upstreamUrl.protocol === "https:" ||
            (upstreamUrl.protocol === "http:" && isLoopback));

        if (!protocolAllowed || upstreamUrl.origin !== targetOrigin || !pathContained) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: "Forbidden: upstream origin escape rejected" },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        const apiKey = cfg?.apiKey || null;
        if (!apiKey && !isLoopback) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            401,
            { error: `Unauthorized: missing API key for ${route.provider}` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }
        if (apiKey && /[\u0000-\u001f\u007f]/.test(apiKey)) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            401,
            { error: `Unauthorized: invalid API key characters for ${route.provider}` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        // Route & key validated — acknowledge Expect: 100-continue before reading body
        if (expectsContinue) {
          await writer.write(CONTINUE_100);
        }

        // Read full request body (Content-Length or Transfer-Encoding: chunked)
        let reqBody = null;
        if (isChunked) {
          try {
            reqBody = await readChunkedBody(sb);
          } catch (err) {
            const status = err?.code === "PAYLOAD_TOO_LARGE" ? 413 : 400;
            if (err?.code !== "UNEXPECTED_EOF") {
              await writeJsonResponse(writer, status, { error: err.message }).catch(() => {});
            }
            break;
          }
        } else if (contentLength !== null && contentLength > 0) {
          reqBody = await sb.readExact(contentLength);
        }

        // Build sanitized upstream request headers
        const outHeaders = new Headers();
        for (const [name, val, lk] of headerPairs) {
          if (STRIP_REQUEST_HEADERS.has(lk) || connTokens.has(lk)) continue;
          try {
            outHeaders.append(name, val);
          } catch {
            // Skip any header name/value disallowed by Fetch API
          }
        }
        // Inject provider auth headers AFTER stripping all guest auth headers
        // (Omit auth header on keyless local loopback endpoints)
        try {
          injectAuthHeadersForFormat(outHeaders, effectiveApiFormat, apiKey);
        } catch {
          await writeJsonResponse(
            writer,
            401,
            { error: `Unauthorized: invalid API key characters for ${route.provider}` },
            { keepAlive, headOnly }
          ).catch(() => {});
          if (!keepAlive) break;
          continue;
        }

        const fetchInit = {
          method,
          headers: outHeaders,
          credentials: "omit",
          redirect: "error",
        };
        if (method !== "GET" && method !== "HEAD" && reqBody !== null) {
          fetchInit.body = reqBody;
        }

        const ac = new AbortController();
        currentAc = ac;
        activeControllers.add(ac);
        fetchInit.signal = ac.signal;
        if (closed || connClosed) {
          ac.abort();
          break;
        }

        let res;
        try {
          res = await nativeFetch(upstreamUrl.href, fetchInit);
        } catch (err) {
          activeControllers.delete(ac);
          currentAc = null;
          if (closed || connClosed || ac.signal.aborted) break;
          await writeJsonResponse(
            writer,
            502,
            { error: `Upstream fetch failed (${sanitizeUpstreamErrorMessage(err, apiKey)})` },
            { keepAlive: false, headOnly }
          ).catch(() => {});
          break;
        }

        // Build HTTP/1.1 response headers (strip encoding/framing headers for chunked streaming)
        const noBody =
          headOnly ||
          res.status === 204 ||
          res.status === 205 ||
          res.status === 304 ||
          (res.status >= 100 && res.status < 200);
        const reason = res.statusText || STATUS_TEXT[res.status] || "OK";
        let respHead = `HTTP/1.1 ${res.status} ${sanitizeHeaderValue(reason)}\r\n`;

        for (const [name, val] of res.headers.entries()) {
          const lk = name.toLowerCase();
          if (STRIP_RESPONSE_HEADERS.has(lk)) continue;
          respHead += `${name}: ${sanitizeHeaderValue(val)}\r\n`;
        }

        if (!noBody) {
          respHead += "Transfer-Encoding: chunked\r\n";
        }
        respHead += `Connection: ${keepAlive ? "keep-alive" : "close"}\r\n\r\n`;

        let streamOk = true;
        let bodyReader = null;
        try {
          await writer.write(latin1Enc(respHead));

          if (noBody) {
            try { await res.body?.cancel(); } catch {}
          } else if (res.body) {
            bodyReader = res.body.getReader();
            while (true) {
              const { value, done } = await bodyReader.read();
              if (done) break;
              if (value && value.byteLength > 0) {
                await writer.write(encodeChunk(value));
              }
            }
            await writer.write(ZERO_CHUNK);
          } else {
            await writer.write(ZERO_CHUNK);
          }
        } catch {
          streamOk = false;
          ac.abort();
          try { await bodyReader?.cancel(); } catch {}
        } finally {
          try { bodyReader?.releaseLock(); } catch {}
          activeControllers.delete(ac);
          currentAc = null;
        }

        if (!streamOk) {
          // Reset connection so guest sees incomplete chunked stream instead of clean EOF
          try { conn.reset(); } catch {}
          break;
        }
        if (!keepAlive) break;
      }
    } catch {
      // Connection reset / EOF — cleaned up in finally
    } finally {
      if (currentAc) {
        currentAc.abort();
        activeControllers.delete(currentAc);
        currentAc = null;
      }
      try { reader.releaseLock(); } catch {}
      try { writer.releaseLock(); } catch {}
      try { conn.close(); } catch {}
      activeConns.delete(conn);
    }
  }

  const listener = vm.vsock.listen(port, (conn) => {
    if (closed) {
      try { conn.reset(); } catch {}
      return;
    }
    handleConn(conn).catch(() => {});
  });

  return {
    port,
    listener,
    close() {
      if (closed) return;
      closed = true;
      try { listener.close(); } catch {}
      for (const ac of activeControllers) {
        try { ac.abort(); } catch {}
      }
      activeControllers.clear();
      for (const conn of activeConns) {
        try { conn.close(); } catch {}
      }
      activeConns.clear();
    },
  };
}
