// ============================================================================
// Built-In AI Model Presets, Tiers & Ergonomic Tokenized Search
// ============================================================================
// Keeps primary current-generation models in a clean 2x2 grid while folding
// previous-generation or extra models behind a collapsible Older/More toggle,
// and supports instant human-friendly search (e.g. "5.6", "opus 5.6", "5.5",
// "6.2", "helium", "v4.1") across model IDs, display names, aliases, and roles.

export const PROVIDER_MODELS = Object.freeze({
  anthropic: Object.freeze([
    Object.freeze({
      value: "claude-sonnet-5-6",
      label: "claude-sonnet-5-6",
      displayName: "Claude Sonnet 5.6",
      sub: "Everyday flagship & speed",
      tier: "primary",
    }),
    Object.freeze({
      value: "claude-opus-5-6",
      label: "claude-opus-5-6",
      displayName: "Claude Opus 5.6",
      sub: "Deep coding & analysis",
      tier: "primary",
    }),
    Object.freeze({
      value: "claude-fable-5-2",
      label: "claude-fable-5-2",
      displayName: "Claude Fable 5.2",
      sub: "Long-horizon reasoning",
      tier: "primary",
    }),
    Object.freeze({
      value: "claude-haiku-5-5",
      label: "claude-haiku-5-5",
      displayName: "Claude Haiku 5.5",
      sub: "Ultra-fast & lightweight",
      tier: "primary",
    }),
    Object.freeze({
      value: "claude-sonnet-5-5",
      label: "claude-sonnet-5-5",
      displayName: "Claude Sonnet 5.5",
      sub: "Previous Sonnet generation",
      tier: "older",
    }),
    Object.freeze({
      value: "claude-opus-5-5",
      label: "claude-opus-5-5",
      displayName: "Claude Opus 5.5",
      sub: "Previous Opus generation",
      tier: "older",
    }),
  ]),
  openai: Object.freeze([
    Object.freeze({
      value: "gpt-6.3-astra",
      label: "gpt-6.3-astra",
      displayName: "GPT-6.3 Astra",
      sub: "Flagship coding & agents",
      tier: "primary",
    }),
    Object.freeze({
      value: "gpt-6.2-sol",
      label: "gpt-6.2-sol",
      displayName: "GPT-6.2 Sol",
      sub: "Everyday engineering",
      tier: "primary",
    }),
    Object.freeze({
      value: "gpt-6.1-terra",
      label: "gpt-6.1-terra",
      displayName: "GPT-6.1 Terra",
      sub: "Visual & computer use",
      tier: "primary",
    }),
    Object.freeze({
      value: "gpt-6-luna",
      label: "gpt-6-luna",
      displayName: "GPT-6 Luna",
      sub: "Fast & lightweight",
      tier: "primary",
    }),
    Object.freeze({
      value: "gpt-6.2-astra",
      label: "gpt-6.2-astra",
      displayName: "GPT-6.2 Astra",
      sub: "Previous Astra flagship",
      tier: "older",
    }),
  ]),
  gemini: Object.freeze([
    Object.freeze({
      value: "gemini-4-neon",
      label: "gemini-4-neon",
      displayName: "Gemini 4 Neon",
      sub: "Balanced flagship & speed",
      tier: "primary",
    }),
    Object.freeze({
      value: "gemini-4-carbon",
      label: "gemini-4-carbon",
      displayName: "Gemini 4 Carbon",
      sub: "Deep engineering & science",
      tier: "primary",
    }),
    Object.freeze({
      value: "gemini-helium",
      label: "gemini-helium",
      displayName: "Gemini Helium",
      aliases: Object.freeze(["gemini-4-helium", "helion"]),
      sub: "Fast high-throughput successor",
      tier: "primary",
    }),
    Object.freeze({
      value: "gemini-4-hydrogen",
      label: "gemini-4-hydrogen",
      displayName: "Gemini 4 Hydrogen",
      sub: "Lightweight & low latency",
      tier: "primary",
    }),
    Object.freeze({
      value: "gemini-3.8-flash",
      label: "gemini-3.8-flash",
      displayName: "Gemini 3.8 Flash",
      sub: "Previous flash tier",
      tier: "older",
    }),
  ]),
  deepseek: Object.freeze([
    Object.freeze({
      value: "deepseek-v4-pro",
      label: "deepseek-v4-pro",
      displayName: "DeepSeek V4 Pro",
      sub: "Flagship coding & reasoning",
      tier: "primary",
    }),
    Object.freeze({
      value: "deepseek-flash",
      label: "deepseek-flash",
      displayName: "DeepSeek V4.1 Flash",
      aliases: Object.freeze(["deepseek-v4.1-flash", "v4.1", "v4"]),
      sub: "Fast 1M context & vision",
      tier: "primary",
    }),
  ]),
  openrouter: Object.freeze([
    Object.freeze({
      value: "anthropic/claude-opus-5.6",
      label: "anthropic/claude-opus-5.6",
      displayName: "Claude Opus 5.6",
      sub: "Anthropic via OpenRouter",
      tier: "primary",
    }),
    Object.freeze({
      value: "anthropic/claude-sonnet-5.6",
      label: "anthropic/claude-sonnet-5.6",
      displayName: "Claude Sonnet 5.6",
      sub: "Anthropic via OpenRouter",
      tier: "primary",
    }),
    Object.freeze({
      value: "openai/gpt-6.3-astra",
      label: "openai/gpt-6.3-astra",
      displayName: "GPT-6.3 Astra",
      sub: "OpenAI via OpenRouter",
      tier: "primary",
    }),
    Object.freeze({
      value: "google/gemini-4-neon",
      label: "google/gemini-4-neon",
      displayName: "Gemini 4 Neon",
      sub: "Google via OpenRouter",
      tier: "primary",
    }),
    Object.freeze({
      value: "google/gemini-helium",
      label: "google/gemini-helium",
      displayName: "Gemini Helium",
      aliases: Object.freeze(["gemini-4-helium", "helion"]),
      sub: "Google via OpenRouter",
      tier: "more",
    }),
    Object.freeze({
      value: "deepseek/deepseek-v4-pro-0813",
      label: "deepseek/deepseek-v4-pro-0813",
      displayName: "DeepSeek V4 Pro",
      sub: "DeepSeek via OpenRouter",
      tier: "more",
    }),
    Object.freeze({
      value: "deepseek/deepseek-v4.1-flash",
      label: "deepseek/deepseek-v4.1-flash",
      displayName: "DeepSeek V4.1 Flash",
      aliases: Object.freeze(["deepseek-flash"]),
      sub: "DeepSeek via OpenRouter",
      tier: "more",
    }),
    Object.freeze({
      value: "anthropic/claude-opus-5.5",
      label: "anthropic/claude-opus-5.5",
      displayName: "Claude Opus 5.5",
      sub: "Previous Anthropic",
      tier: "more",
    }),
    Object.freeze({
      value: "anthropic/claude-sonnet-5.5",
      label: "anthropic/claude-sonnet-5.5",
      displayName: "Claude Sonnet 5.5",
      sub: "Previous Anthropic",
      tier: "more",
    }),
  ]),
});

const OPENAI_CUSTOM_MODELS = Object.freeze([
  Object.freeze({ value: "gpt-6.3-astra", label: "gpt-6.3-astra", displayName: "GPT-6.3 Astra", sub: "OpenAI GPT-6 flagship", tier: "primary" }),
  Object.freeze({ value: "deepseek-v4-pro", label: "deepseek-v4-pro", displayName: "DeepSeek V4 Pro", sub: "DeepSeek V4 API", tier: "primary" }),
  Object.freeze({ value: "deepseek-flash", label: "deepseek-flash", displayName: "DeepSeek V4.1 Flash", sub: "DeepSeek V4.1 Flash", tier: "primary" }),
  Object.freeze({ value: "qwen3-coder:30b", label: "qwen3-coder:30b", displayName: "Qwen3 Coder 30B", sub: "Local Ollama / vLLM", tier: "primary" }),
  Object.freeze({ value: "claude-opus-5-6", label: "claude-opus-5-6", displayName: "Claude Opus 5.6", sub: "Relay alias", tier: "more" }),
  Object.freeze({ value: "gpt-6.2-sol", label: "gpt-6.2-sol", displayName: "GPT-6.2 Sol", sub: "OpenAI GPT-6 everyday", tier: "more" }),
]);

export const CUSTOM_MODELS_BY_FORMAT = Object.freeze({
  openai_chat: OPENAI_CUSTOM_MODELS,
  openai_responses: OPENAI_CUSTOM_MODELS,
  anthropic_messages: PROVIDER_MODELS.anthropic,
  gemini: PROVIDER_MODELS.gemini,
});

export const CUSTOM_PROFILE_TEMPLATES = Object.freeze([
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
    model: "claude-opus-5-6",
    reasoningEffort: "default",
  }),
]);

const SEP_RE = /[-_./:+]+/g;

function normalizeSearchPhrase(raw) {
  return String(raw || "")
    .toLowerCase()
    .replace(SEP_RE, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function compactSearchPhrase(raw) {
  return String(raw || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "");
}

export function splitModelPresetsByTier(models) {
  const primary = [];
  const secondary = [];
  let secondaryKind = "older";
  for (const m of Array.isArray(models) ? models : []) {
    if (!m || !m.value) continue;
    if (m.tier === "older" || m.tier === "more") {
      if (m.tier === "more") secondaryKind = "more";
      secondary.push(m);
    } else {
      primary.push(m);
    }
  }
  return { primary, secondary, secondaryKind };
}

export function filterModelsByQuery(models, rawQuery) {
  const list = Array.isArray(models) ? models.filter((m) => m && m.value) : [];
  const trimmed = String(rawQuery || "").trim();
  if (!trimmed) return list;

  const rawChunks = trimmed.toLowerCase().split(/\s+/).filter(Boolean);
  const chunks = rawChunks.map((c) => ({
    norm: normalizeSearchPhrase(c),
    compact: compactSearchPhrase(c),
  })).filter((c) => c.norm || c.compact);
  if (chunks.length === 0) return list;

  const qLower = trimmed.toLowerCase();
  const scored = [];
  for (let i = 0; i < list.length; i += 1) {
    const m = list[i];
    const fields = [m.value, m.displayName || "", ...(Array.isArray(m.aliases) ? m.aliases : []), m.sub || ""];
    const normFields = fields.map(normalizeSearchPhrase).filter(Boolean);
    const compactFields = fields.map(compactSearchPhrase).filter(Boolean);
    const normHay = normFields.join(" | ");
    const compactHay = compactFields.join(" ");

    let allMatch = true;
    for (const ch of chunks) {
      const normHit = ch.norm && normHay.includes(ch.norm);
      const compactHit = ch.compact && compactHay.includes(ch.compact);
      if (!normHit && !compactHit) {
        allMatch = false;
        break;
      }
    }
    if (!allMatch) continue;

    const valLower = m.value.toLowerCase();
    let score = 0;
    if (valLower === qLower) score += 1000;
    else if (valLower.startsWith(qLower)) score += 300;
    if (m.tier !== "older" && m.tier !== "more") score += 120;
    if (normFields[0] && chunks.every((c) => c.norm && normFields[0].includes(c.norm))) score += 80;
    if (normFields[1] && chunks.every((c) => c.norm && normFields[1].includes(c.norm))) score += 50;
    scored.push({ model: m, score, idx: i });
  }

  scored.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.idx - b.idx));
  return scored.map((s) => s.model);
}
