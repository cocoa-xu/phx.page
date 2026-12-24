// AI provider, model, and reasoning dropdowns plus non-secret profile hydration.
// Zero top-level storage or DOM access; API keys remain strictly RAM-only in
// ctx.state.apiKeysByProvider and built-in baseUrls stay pinned on storage I/O.

import {
  DEFAULT_ENDPOINTS,
  DEFAULT_FORMAT_BY_PROVIDER,
  BUILTIN_AI_PROVIDERS,
  isBuiltinProviderId,
  sanitizeModelId,
  getModelsForProfile,
  splitModelPresetsByTier,
  formatProfileEndpointSub,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  validateEndpointUrl,
} from "./provider_catalog.js";
import {
  AI_PROFILES_STORAGE_KEY,
  MAX_CUSTOM_PROFILES,
  isCustomProfileId,
  sanitizeAiProfilesState,
  serializeAiProfilesState,
} from "./ai_profile_store.js";

export const NEW_PROFILE_ID = "__new_profile__";

const BUILTIN_LABEL_BY_ID = Object.fromEntries(
  BUILTIN_AI_PROVIDERS.map((p) => [p.id, p.label])
);

function ensureMapState(state, key) {
  if (!(state[key] instanceof Map)) {
    state[key] = new Map();
  }
  return state[key];
}

export function createAiDropdownsController(ctx, { createDropdown = null } = {}) {
  const runtimeEnv = ctx.stores?.runtimeEnv;
  const apiKeysByProvider = ensureMapState(ctx.state, "apiKeysByProvider");
  const aiConfigsByProvider = new Map();
  ctx.state.aiConfigsByProvider = aiConfigsByProvider;

  // Hydrate strictly non-secret profile metadata (API keys stay RAM-only)
  const initialProfilesState = sanitizeAiProfilesState(
    runtimeEnv?.readPref?.(AI_PROFILES_STORAGE_KEY)
  );

  ctx.state.customProfiles = initialProfilesState.custom.map(({ id, name }) => ({ id, name }));
  for (const { id } of BUILTIN_AI_PROVIDERS) {
    aiConfigsByProvider.set(id, { ...initialProfilesState.builtins[id] });
  }
  for (const p of initialProfilesState.custom) {
    aiConfigsByProvider.set(p.id, {
      apiFormat: p.apiFormat,
      baseUrl: p.baseUrl,
      model: p.model,
      reasoningEffort: p.reasoningEffort,
    });
  }
  ctx.state.currentProvider = initialProfilesState.activeId;

  const btnAiMobileModel = ctx.$("btn-ai-mobile-model");
  const aiMobileModelLabelEl = ctx.$("ai-mobile-model-label");

  function getProviderDisplayName(id) {
    if (isBuiltinProviderId(id)) return BUILTIN_LABEL_BY_ID[id] || id;
    const custom = ctx.state.customProfiles.find((p) => p.id === id);
    if (custom?.name) return custom.name;
    return String(id || "AI");
  }

  function saveAiProfilesToStorage() {
    // Zero-trust invariant, persist strictly non-secret metadata ONLY (ZERO API keys)
    const serialized = serializeAiProfilesState({
      activeId: ctx.state.currentProvider,
      configsByProvider: aiConfigsByProvider,
      customProfiles: ctx.state.customProfiles,
    });
    runtimeEnv?.writePref?.(AI_PROFILES_STORAGE_KEY, serialized);
  }

  function buildProviderDropdownOptions() {
    const opts = BUILTIN_AI_PROVIDERS.map((p) => ({
      value: p.id,
      label: p.label,
      sub: p.sub,
    }));
    if (ctx.state.customProfiles.length > 0) {
      opts.push({ divider: true });
      for (const p of ctx.state.customProfiles) {
        opts.push({
          value: p.id,
          label: p.name,
          sub: formatProfileEndpointSub(aiConfigsByProvider.get(p.id)),
        });
      }
    }
    opts.push(
      { divider: true },
      {
        value: "__add_profile__",
        label: "+ Add Custom Preset...",
        sub:
          ctx.state.customProfiles.length >= MAX_CUSTOM_PROFILES
            ? `Limit reached (${MAX_CUSTOM_PROFILES}/${MAX_CUSTOM_PROFILES})`
            : "Ollama, LM Studio, vLLM, relay",
      },
      {
        value: "__configure__",
        label: "AI Provider Settings...",
        sub: "Edit endpoints, formats & RAM keys",
      }
    );
    return opts;
  }

  function syncReasoningDropdown(provider = ctx.state.currentProvider) {
    const cfg = aiConfigsByProvider.get(provider);
    if (!cfg) return;
    const spec = {
      provider,
      apiFormat: cfg.apiFormat,
      model: cfg.model,
      baseUrl: cfg.baseUrl,
    };
    const opts = getReasoningEffortOptions(spec);
    const clamped = normalizeReasoningEffort(cfg.reasoningEffort, spec);
    cfg.reasoningEffort = clamped;
    ctx.state.reasoningDropdown?.setOptions(opts, clamped);
    syncMobileAiModelTrigger();
  }

  function syncModelDropdownForProvider(provider = ctx.state.currentProvider) {
    const cfg = aiConfigsByProvider.get(provider);
    const list = getModelsForProfile(provider, cfg);
    const nextModel = cfg?.model || list[0]?.value || "";
    if (cfg && !cfg.model && nextModel) cfg.model = nextModel;
    const { primary, secondary } = splitModelPresetsByTier(list);
    const grouped = secondary.length > 0 && primary.length > 0
      ? [...primary, { divider: true }, ...secondary]
      : list;
    ctx.state.modelDropdown?.setOptions(grouped, nextModel);
    syncMobileAiModelTrigger();
  }

  function syncProviderDropdown() {
    ctx.state.providerDropdown?.setOptions(
      buildProviderDropdownOptions(),
      ctx.state.currentProvider
    );
    syncMobileAiModelTrigger();
  }

  function syncMobileAiModelTrigger() {
    if (!btnAiMobileModel) return;
    const current = ctx.state.currentProvider;
    const cfg = aiConfigsByProvider.get(current);
    const list = getModelsForProfile(current, cfg);
    const activeModel = cfg?.model || list[0]?.value || "";
    const matchedModel = list.find((o) => !o.divider && o.value === activeModel);
    const modelDisplay = matchedModel
      ? matchedModel.shortLabel || matchedModel.label
      : activeModel || "Model";
    const providerDisplay = getProviderDisplayName(current);
    const spec = cfg
      ? {
          provider: current,
          apiFormat: cfg.apiFormat,
          model: activeModel,
          baseUrl: cfg.baseUrl,
        }
      : null;
    const reasoningOpts = spec ? getReasoningEffortOptions(spec) : [];
    const reasoningVal = cfg?.reasoningEffort || "default";
    const matchedReasoning = reasoningOpts.find((o) => !o.divider && o.value === reasoningVal);
    const reasoningDisplay = matchedReasoning
      ? matchedReasoning.shortLabel || matchedReasoning.label
      : reasoningVal;

    if (aiMobileModelLabelEl) {
      aiMobileModelLabelEl.textContent = modelDisplay;
    }
    btnAiMobileModel.title = `${providerDisplay} / ${modelDisplay} (${reasoningDisplay})`;
    btnAiMobileModel.setAttribute(
      "aria-label",
      `AI options, ${providerDisplay}, ${modelDisplay}, ${reasoningDisplay}`
    );
  }

  function mountDropdowns(factory) {
    const activeCfg =
      aiConfigsByProvider.get(ctx.state.currentProvider) ||
      aiConfigsByProvider.get("anthropic");

    const reasoningEl = ctx.$("reasoning-dropdown");
    if (reasoningEl && !ctx.state.reasoningDropdown) {
      ctx.state.reasoningDropdown = factory(reasoningEl, {
        value: activeCfg.reasoningEffort || "default",
        direction: "up",
        prefixIcon: "reasoning",
        options: getReasoningEffortOptions({
          provider: ctx.state.currentProvider,
          apiFormat: activeCfg.apiFormat,
          model: activeCfg.model,
          baseUrl: activeCfg.baseUrl,
        }),
        onChange: (effort) => {
          const activeId = ctx.state.currentProvider;
          const cfg = aiConfigsByProvider.get(activeId);
          if (!cfg) return;
          cfg.reasoningEffort = normalizeReasoningEffort(effort, {
            provider: activeId,
            apiFormat: cfg.apiFormat,
            model: cfg.model,
            baseUrl: cfg.baseUrl,
          });
          saveAiProfilesToStorage();
          syncMobileAiModelTrigger();
        },
      });
    }

    const modelEl = ctx.$("model-dropdown");
    if (modelEl && !ctx.state.modelDropdown) {
      ctx.state.modelDropdown = factory(modelEl, {
        value: activeCfg.model,
        direction: "up",
        allowCustom: true,
        customPlaceholder: "Enter custom model ID...",
        options: getModelsForProfile(ctx.state.currentProvider, activeCfg),
        onChange: (modelId) => {
          const activeId = ctx.state.currentProvider;
          const trimmed = sanitizeModelId(modelId);
          const cfg = aiConfigsByProvider.get(activeId);
          if (cfg && trimmed) {
            cfg.model = trimmed;
            if (trimmed !== modelId) ctx.state.modelDropdown?.setValue(trimmed, true);
            syncReasoningDropdown(activeId);
            saveAiProfilesToStorage();
            syncMobileAiModelTrigger();
          }
        },
      });
    }

    const providerEl = ctx.$("provider-dropdown");
    if (providerEl && !ctx.state.providerDropdown) {
      ctx.state.providerDropdown = factory(providerEl, {
        value: ctx.state.currentProvider,
        direction: "up",
        options: buildProviderDropdownOptions(),
        onChange: (provider) => {
          const current = ctx.state.currentProvider;
          if (provider === "__add_profile__") {
            ctx.state.providerDropdown?.setValue(current, true);
            if (ctx.state.customProfiles.length >= MAX_CUSTOM_PROFILES) {
              ctx.actions.openAiSettingsModal?.(current, {
                errorMsg: `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached. Delete an existing profile to add another.`,
              });
            } else {
              ctx.actions.openAiSettingsModal?.(NEW_PROFILE_ID);
            }
            return;
          }
          if (provider === "__configure__") {
            ctx.state.providerDropdown?.setValue(current, true);
            ctx.actions.openAiSettingsModal?.(current);
            return;
          }
          if (!aiConfigsByProvider.has(provider)) {
            ctx.state.providerDropdown?.setValue(current, true);
            return;
          }
          ctx.state.currentProvider = provider;
          syncModelDropdownForProvider(provider);
          syncReasoningDropdown(provider);
          ctx.actions.syncKeyPill?.();
          saveAiProfilesToStorage();
          const cfg = aiConfigsByProvider.get(provider);
          if (!(cfg?.baseUrl || "").trim()) {
            ctx.actions.openAiSettingsModal?.(provider, { focusField: "url" });
          }
        },
      });
    }
  }

  const hasDropdownHost = Boolean(
    ctx.$("reasoning-dropdown") || ctx.$("model-dropdown") || ctx.$("provider-dropdown")
  );
  if (hasDropdownHost) {
    const createDropdownFn =
      typeof createDropdown === "function"
        ? createDropdown
        : typeof ctx.createDropdown === "function"
          ? ctx.createDropdown
          : typeof ctx.ui?.createDropdown === "function"
            ? ctx.ui.createDropdown
            : typeof ctx.actions.createDropdown === "function"
              ? ctx.actions.createDropdown
              : null;
    if (createDropdownFn) {
      mountDropdowns(createDropdownFn);
    } else if (ctx.doc && ctx.win) {
      void import("../../../ui_dropdown.js")
        .then((mod) => {
          if (typeof mod?.createDropdown === "function") {
            mountDropdowns(mod.createDropdown);
          }
        })
        .catch(() => {});
    }
  }

  syncMobileAiModelTrigger();

  function resolveEffectiveCustomProfileId() {
    const current = ctx.state.currentProvider;
    if (isCustomProfileId(current) && aiConfigsByProvider.has(current)) {
      return current;
    }
    for (const p of ctx.state.customProfiles) {
      if (getProviderReadiness(p.id).ready) return p.id;
    }
    for (const p of ctx.state.customProfiles) {
      const cfg = aiConfigsByProvider.get(p.id);
      if (cfg?.baseUrl?.trim()) return p.id;
    }
    return null;
  }

  function getProviderConfig(provider) {
    if (ctx.isLlmProxyDisabled()) {
      return { apiKey: null, baseUrl: null, apiFormat: "openai_chat" };
    }
    const p = String(provider || "").trim().toLowerCase();
    const targetId = p === "custom" ? resolveEffectiveCustomProfileId() : p;
    if (!targetId) {
      return { apiKey: null, baseUrl: null, apiFormat: "openai_chat" };
    }
    const cfg = aiConfigsByProvider.get(targetId);
    const apiKey = apiKeysByProvider.get(targetId);
    const defaultUrl = Object.hasOwn(DEFAULT_ENDPOINTS, targetId)
      ? DEFAULT_ENDPOINTS[targetId]
      : "";
    const defaultFmt = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, targetId)
      ? DEFAULT_FORMAT_BY_PROVIDER[targetId]
      : "openai_chat";
    const rawBaseUrl = typeof cfg?.baseUrl === "string" ? cfg.baseUrl.trim() : defaultUrl;
    const apiFormat = cfg?.apiFormat || defaultFmt;
    return {
      apiKey: apiKey && apiKey.trim() ? apiKey.trim() : null,
      baseUrl: rawBaseUrl || null,
      apiFormat,
    };
  }

  function getProviderReadiness(provider) {
    const p = String(provider || "").trim().toLowerCase();
    const defaultUrl = Object.hasOwn(DEFAULT_ENDPOINTS, p) ? DEFAULT_ENDPOINTS[p] : "";
    const defaultFmt = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, p)
      ? DEFAULT_FORMAT_BY_PROVIDER[p]
      : "openai_chat";
    const cfg = aiConfigsByProvider.get(p) || {
      apiFormat: defaultFmt,
      baseUrl: defaultUrl,
      model: "",
    };
    const baseUrl = (cfg.baseUrl || "").trim();
    const key = (apiKeysByProvider.get(p) || "").trim();
    if (!baseUrl) {
      return { ready: false, hasKey: Boolean(key), isLoopback: false, reason: "missing_url", cfg };
    }
    const check = validateEndpointUrl(baseUrl);
    if (!check.ok) {
      return {
        ready: false,
        hasKey: Boolean(key),
        isLoopback: false,
        reason: "invalid_url",
        error: check.error,
        cfg,
      };
    }
    const ready = Boolean(key) || check.isLoopback;
    return {
      ready,
      hasKey: Boolean(key),
      isLoopback: check.isLoopback,
      reason: ready ? "ok" : "missing_key",
      url: check.url,
      cfg,
    };
  }

  const actions = {
    getProviderDisplayName,
    saveAiProfilesToStorage,
    buildProviderDropdownOptions,
    syncReasoningDropdown,
    syncModelDropdownForProvider,
    syncProviderDropdown,
    syncMobileAiModelTrigger,
    resolveEffectiveCustomProfileId,
    getProviderConfig,
    getProviderReadiness,
  };

  ctx.register(actions);

  return {
    NEW_PROFILE_ID,
    get providerDropdown() {
      return ctx.state.providerDropdown;
    },
    get modelDropdown() {
      return ctx.state.modelDropdown;
    },
    get reasoningDropdown() {
      return ctx.state.reasoningDropdown;
    },
    ...actions,
  };
}
