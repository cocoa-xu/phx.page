// ============================================================================
// Zero-Leakage Host-Side BYOK LLM Bridge + Provider Catalog & Profile Store
// ============================================================================
// Thin barrel re-exporting 100% of the public LLM bridge API from modular
// implementations under ./__phx/ide/.

export {
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  DEFAULT_FORMAT_BY_PROVIDER,
  BUILTIN_AI_PROVIDERS,
  BUILTIN_PROVIDER_IDS,
  MAX_MODEL_ID_LEN,
  PROVIDER_MODELS,
  CUSTOM_MODELS_BY_FORMAT,
  CUSTOM_PROFILE_TEMPLATES,
  isBuiltinProviderId,
  sanitizeModelId,
  getDefaultModelForFormat,
  getModelsForProfile,
  formatProfileEndpointSub,
  createDefaultBuiltinConfig,
  shouldOpenAdvancedProtocol,
  isOpenRouterTarget,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  getReasoningWireHint,
  isLoopbackHost,
  validateEndpointUrl,
  resolveEndpointUrl,
} from "./__phx/ide/ai/provider_catalog.js";

export {
  AI_PROFILES_STORAGE_KEY,
  MAX_CUSTOM_PROFILES,
  MAX_PROFILE_NAME_LEN,
  CUSTOM_PROFILE_ID_RE,
  isCustomProfileId,
  sanitizeProfileName,
  makeUniqueCustomProfileId,
  sanitizeAiProfilesState,
  serializeAiProfilesState,
} from "./__phx/ide/ai/ai_profile_store.js";

export {
  LLM_BRIDGE_PORT,
  LLM_PROVIDERS,
  attachLlmProxy,
} from "./__phx/ide/vm/llm_vsock_proxy.js";
