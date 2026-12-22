// ============================================================================
// Non-Secret AI Profile Metadata Store Sanitizers & Serializers
// ============================================================================
// Pure metadata sanitization and serialization for localStorage persistence.
// API keys are NEVER read, retained, or emitted by this module, and built-in
// providers are always pinned to their official endpoints during hydration
// and serialization.

import {
  API_FORMATS,
  BUILTIN_PROVIDER_IDS,
  MAX_MODEL_ID_LEN,
  createDefaultBuiltinConfig,
  getDefaultModelForFormat,
  isBuiltinProviderId,
  normalizeReasoningEffort,
  resolveEndpointUrl,
  sanitizeModelId,
  validateEndpointUrl,
} from "./provider_catalog.js";

export { MAX_MODEL_ID_LEN, isBuiltinProviderId, sanitizeModelId };

export const AI_PROFILES_STORAGE_KEY = "phx_page_ai_profiles_v1";
export const MAX_CUSTOM_PROFILES = 20;
export const MAX_PROFILE_NAME_LEN = 32;
export const CUSTOM_PROFILE_ID_RE = /^custom_[a-z0-9_-]{1,32}$/;

const FORBIDDEN_PROFILE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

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

/**
 * Strictly sanitize persisted non-secret AI profile metadata loaded from storage.
 * NEVER reads, retains, or emits any API keys or secret fields.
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

    // Always pin built-in providers to their official endpoint when hydrating from storage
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
 * Serialize strictly non-secret AI profile metadata for storage persistence.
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
    // Always pin built-in providers to their official endpoint when persisting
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
