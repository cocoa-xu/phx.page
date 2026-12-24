// Frosted-Glass AI Settings Modal controller (Zero Trust, RAM-Only Keys,
// Custom Endpoints, 4 Wire Formats). Keeps #llm-key plaintext cleared on blur
// into a closure-private RAM draft and enforces API-key lock invariants.

import {
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  DEFAULT_FORMAT_BY_PROVIDER,
  isBuiltinProviderId,
  sanitizeModelId,
  shouldOpenAdvancedProtocol,
  normalizeReasoningEffort,
  validateEndpointUrl,
  resolveEndpointUrl,
} from "./provider_catalog.js";
import {
  MAX_CUSTOM_PROFILES,
  isCustomProfileId,
  sanitizeProfileName,
  makeUniqueCustomProfileId,
} from "./ai_profile_store.js";
import { NEW_PROFILE_ID } from "./ai_dropdowns.js";
import {
  createAiSettingsModalView,
  formatEndpointOriginPath,
} from "./ai_settings_modal_view.js";

export { formatEndpointOriginPath };

export function createAiSettingsModalController(ctx, { closeAllDropdowns = null } = {}) {
  const view = createAiSettingsModalView(ctx);
  const { els } = view;
  const trustStore = ctx.stores?.trustStore;
  const modalManager = ctx.stores?.modalManager;

  let modalEditingProvider = "anthropic";
  let modalEditingFormat = DEFAULT_FORMAT_BY_PROVIDER.anthropic;
  let modalEditingReasoning = "default";
  // Closure-private RAM-only draft key while modal is open (captured & wiped from DOM on blur)
  let modalDraftKey = null;

  const ensureMap = (key) => {
    if (!(ctx.state[key] instanceof Map)) ctx.state[key] = new Map();
    return ctx.state[key];
  };

  const scheduleFrame = (fn) => {
    if (typeof ctx.win?.requestAnimationFrame === "function") ctx.win.requestAnimationFrame(fn);
    else if (typeof requestAnimationFrame === "function") requestAnimationFrame(fn);
    else fn();
  };

  const closeOpenDropdowns = () => {
    const fn =
      closeAllDropdowns ||
      ctx.closeAllDropdowns ||
      ctx.ui?.closeAllDropdowns ||
      ctx.actions.closeAllDropdowns;
    fn?.();
  };

  function isAiSettingsModalOpen() {
    return Boolean(els.aiSettingsModal && !els.aiSettingsModal.classList.contains("hidden"));
  }

  const syncKeyPill = () => view.syncKeyPill();
  const setAiFormError = (msg) => view.setAiFormError(msg);

  function renderProviderTabs() {
    view.renderModalProviderTabs({
      modalEditingProvider,
      onSelectProvider: (id) => loadProviderIntoModal(id),
      onSelectNewProfile: () => loadNewProfileIntoModal({ focusName: true }),
    });
  }

  function renderReasoningChips() {
    modalEditingReasoning = view.renderModalReasoningChips({
      modalEditingProvider,
      modalEditingFormat,
      modalEditingReasoning,
      onSelectEffort: (effort) => {
        modalEditingReasoning = effort;
      },
    });
  }

  function renderModelChips(provider, activeModel, { isFiltering = false } = {}) {
    view.renderModalModelChips({
      provider,
      apiFormat: modalEditingFormat,
      activeModel,
      isFiltering,
      onSelectModel: (modelValue) => {
        if (els.aiModelInputEl) els.aiModelInputEl.value = modelValue;
        renderModelChips(provider, modelValue, { isFiltering: false });
        renderReasoningChips();
        setAiFormError("");
        refreshEndpointPreview();
      },
    });
  }

  function syncKeyField(isLoopback) {
    view.syncModalKeyField({
      isLoopback,
      modalEditingProvider,
      hasDraftKey: Boolean(modalDraftKey),
    });
  }

  function refreshEndpointPreview() {
    return view.refreshEndpointPreview({
      modalEditingProvider,
      modalEditingFormat,
      hasDraftKey: Boolean(modalDraftKey),
    });
  }

  function captureKeyDraftFromInput() {
    if (!els.llmKeyEl) return;
    const typed = els.llmKeyEl.value.trim();
    // Zero-trust invariant, immediately wipe plaintext key from DOM .value
    els.llmKeyEl.value = "";
    if (typed) modalDraftKey = typed;
    const urlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
    syncKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
  }

  const hasModalDraftKey = () => Boolean(modalDraftKey);

  function clearModalDraftKey() {
    modalDraftKey = null;
    if (els.llmKeyEl) els.llmKeyEl.value = "";
  }

  function refreshOpenModalAfterKeyClear() {
    if (!isAiSettingsModalOpen()) return;
    const urlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
    syncKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
    renderProviderTabs();
  }

  function loadNewProfileIntoModal({ focusName = false } = {}) {
    const configs = ensureMap("aiConfigsByProvider");
    if (ctx.state.customProfiles.length >= MAX_CUSTOM_PROFILES) {
      if (!configs.has(modalEditingProvider)) loadProviderIntoModal(ctx.state.currentProvider);
      setAiFormError(
        `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached. Delete an existing profile to add another.`
      );
      return;
    }
    if (els.llmKeyEl) els.llmKeyEl.value = "";
    modalDraftKey = null;
    modalEditingProvider = NEW_PROFILE_ID;
    modalEditingFormat = "openai_chat";
    modalEditingReasoning = "default";

    els.aiProfileNameFieldEl?.classList.remove("hidden");
    if (els.aiProfileNameEl) els.aiProfileNameEl.value = "";
    if (els.aiStarterChipsEl) {
      els.aiStarterChipsEl.classList.remove("hidden");
      view.renderModalStarterChips({
        activeTemplateId: null,
        onSelectTemplate: (tpl) => {
          if (els.aiProfileNameEl) els.aiProfileNameEl.value = tpl.name;
          modalEditingFormat = tpl.apiFormat;
          modalEditingReasoning = tpl.reasoningEffort || "default";
          if (els.aiBaseUrlEl) els.aiBaseUrlEl.value = tpl.baseUrl;
          if (els.aiModelInputEl) els.aiModelInputEl.value = tpl.model;
          setAiFormError("");
          view.syncModalFormatButtons(modalEditingFormat);
          renderModelChips(modalEditingProvider, tpl.model);
          renderReasoningChips();
          const preview = refreshEndpointPreview();
          if (!tpl.baseUrl) {
            if (els.aiAdvancedProtocolEl) els.aiAdvancedProtocolEl.open = true;
            els.aiBaseUrlEl?.focus();
          } else if (preview.isLoopback) {
            els.aiModelInputEl?.focus();
          } else {
            els.llmKeyEl?.focus();
          }
        },
      });
    }
    els.btnAiDeleteProfile?.classList.add("hidden");
    if (els.aiAdvancedProtocolEl) els.aiAdvancedProtocolEl.open = true;
    if (els.aiBaseUrlEl) {
      els.aiBaseUrlEl.value = "";
      els.aiBaseUrlEl.placeholder = "https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1";
    }
    if (els.aiModelInputEl) els.aiModelInputEl.value = "";

    setAiFormError("");
    renderProviderTabs();
    view.syncModalFormatButtons(modalEditingFormat);
    renderModelChips(NEW_PROFILE_ID, "");
    renderReasoningChips();
    refreshEndpointPreview();
    if (focusName) scheduleFrame(() => els.aiProfileNameEl?.focus());
  }

  function loadProviderIntoModal(provider) {
    if (provider === NEW_PROFILE_ID) {
      loadNewProfileIntoModal({ focusName: false });
      return;
    }
    if (els.llmKeyEl) els.llmKeyEl.value = "";
    modalDraftKey = null;

    const configs = ensureMap("aiConfigsByProvider");
    modalEditingProvider = configs.has(provider) ? provider : "anthropic";
    const isCustom = isCustomProfileId(modalEditingProvider);
    const defaultFmt = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, modalEditingProvider)
      ? DEFAULT_FORMAT_BY_PROVIDER[modalEditingProvider]
      : "openai_chat";
    const defaultUrl = Object.hasOwn(DEFAULT_ENDPOINTS, modalEditingProvider)
      ? DEFAULT_ENDPOINTS[modalEditingProvider]
      : "";
    const cfg = configs.get(modalEditingProvider) || {
      apiFormat: defaultFmt,
      baseUrl: defaultUrl,
      model: "",
      reasoningEffort: "default",
    };

    modalEditingFormat = cfg.apiFormat || defaultFmt;
    modalEditingReasoning = cfg.reasoningEffort || "default";

    els.aiProfileNameFieldEl?.classList.toggle("hidden", !isCustom);
    if (els.aiProfileNameEl) {
      els.aiProfileNameEl.value = isCustom
        ? ctx.actions.getProviderDisplayName?.(modalEditingProvider) || modalEditingProvider
        : "";
    }
    if (els.aiStarterChipsEl) {
      els.aiStarterChipsEl.classList.add("hidden");
      els.aiStarterChipsEl.replaceChildren();
    }
    els.btnAiDeleteProfile?.classList.toggle("hidden", !isCustom);
    if (els.aiAdvancedProtocolEl) {
      els.aiAdvancedProtocolEl.open = shouldOpenAdvancedProtocol(modalEditingProvider, cfg);
    }
    if (els.aiBaseUrlEl) {
      els.aiBaseUrlEl.value = cfg.baseUrl || "";
      els.aiBaseUrlEl.placeholder =
        defaultUrl || "https://relay.example.com/v1 or http://127.0.0.1:11434/v1";
    }
    if (els.aiModelInputEl) els.aiModelInputEl.value = cfg.model || "";

    setAiFormError("");
    view.resetModelPickerState();
    renderProviderTabs();
    view.syncModalFormatButtons(modalEditingFormat);
    renderModelChips(modalEditingProvider, els.aiModelInputEl?.value || "");
    renderReasoningChips();
    refreshEndpointPreview();
  }

  function openAiSettingsModal(
    provider = ctx.state.currentProvider,
    { focusField = null, errorMsg = "" } = {}
  ) {
    closeOpenDropdowns();
    ctx.actions.setMobileAiOptionsSheetOpen?.(false);
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    loadProviderIntoModal(provider);
    if (errorMsg) {
      setAiFormError(errorMsg);
    } else if (ctx.isApiKeysLocked()) {
      setAiFormError(trustStore?.getApiKeysLockedErrorMessage?.() || "API keys are locked.");
    }
    modalManager?.noteOpened?.("aiSettings");
    els.aiSettingsModal?.classList.remove("hidden");

    const apiKeysByProvider = ensureMap("apiKeysByProvider");
    scheduleFrame(() => {
      if (focusField === "name" || modalEditingProvider === NEW_PROFILE_ID) {
        els.aiProfileNameEl?.focus();
      } else if (focusField === "url") {
        if (els.aiAdvancedProtocolEl) els.aiAdvancedProtocolEl.open = true;
        els.aiBaseUrlEl?.focus();
      } else if (focusField === "model") {
        els.aiModelInputEl?.focus();
      } else if (focusField === "key") {
        els.llmKeyEl?.focus();
      } else if (!els.aiBaseUrlEl?.value?.trim()) {
        if (els.aiAdvancedProtocolEl) els.aiAdvancedProtocolEl.open = true;
        els.aiBaseUrlEl?.focus();
      } else {
        const check = validateEndpointUrl(els.aiBaseUrlEl.value.trim());
        if (!apiKeysByProvider.has(modalEditingProvider) && !(check.ok && check.isLoopback)) {
          els.llmKeyEl?.focus();
        } else {
          els.aiModelInputEl?.focus();
        }
      }
    });
  }

  function closeAiSettingsModal({ restoreFocus = true } = {}) {
    if (els.llmKeyEl) els.llmKeyEl.value = "";
    modalDraftKey = null;
    els.aiKeyInputWrapEl?.classList.remove("has-saved-key");
    els.aiKeySavedBadgeEl?.classList.add("hidden");
    setAiFormError("");
    els.aiBaseUrlEl?.classList.remove("invalid");
    view.resetModelPickerState();
    els.aiSettingsModal?.classList.add("hidden");
    modalManager?.noteClosed?.("aiSettings", { restoreFocus });
  }

  function deleteCustomProfile(profileId) {
    if (!isCustomProfileId(profileId)) return;
    if (!ctx.state.customProfiles.some((p) => p.id === profileId)) return;

    ensureMap("apiKeysByProvider").delete(profileId);
    ensureMap("aiConfigsByProvider").delete(profileId);
    ctx.state.customProfiles = ctx.state.customProfiles.filter((p) => p.id !== profileId);
    if (ctx.state.currentProvider === profileId) ctx.state.currentProvider = "anthropic";

    ctx.actions.saveAiProfilesToStorage?.();
    ctx.actions.syncProviderDropdown?.();
    ctx.actions.syncModelDropdownForProvider?.(ctx.state.currentProvider);
    ctx.actions.syncReasoningDropdown?.(ctx.state.currentProvider);
    syncKeyPill();
    if (isAiSettingsModalOpen()) loadProviderIntoModal(ctx.state.currentProvider);
  }

  function saveAiSettingsModal() {
    // Wipe DOM key value immediately into closure-private RAM draft before validation
    captureKeyDraftFromInput();

    if (modalDraftKey && ctx.isApiKeysLocked()) {
      modalDraftKey = null;
      if (els.llmKeyEl) els.llmKeyEl.value = "";
      const draftUrlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
      syncKeyField(Boolean(draftUrlCheck.ok && draftUrlCheck.isLoopback));
      setAiFormError(trustStore?.getApiKeysLockedErrorMessage?.() || "API keys are locked.");
      return;
    }

    if (modalDraftKey && /[\u0000-\u001f\u007f]/.test(modalDraftKey)) {
      modalDraftKey = null;
      const draftUrlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
      syncKeyField(Boolean(draftUrlCheck.ok && draftUrlCheck.isLoopback));
      setAiFormError("API key contains invalid control characters.");
      els.llmKeyEl?.focus();
      return;
    }

    const configs = ensureMap("aiConfigsByProvider");
    const apiKeysByProvider = ensureMap("apiKeysByProvider");
    const isNewProfile = modalEditingProvider === NEW_PROFILE_ID;
    const isExistingCustom = isCustomProfileId(modalEditingProvider);
    let profileName = "";

    if (isNewProfile || isExistingCustom) {
      if (isNewProfile && ctx.state.customProfiles.length >= MAX_CUSTOM_PROFILES) {
        setAiFormError(
          `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached. Delete an existing profile to add another.`
        );
        return;
      }
      profileName = sanitizeProfileName(els.aiProfileNameEl?.value || "");
      if (!profileName) {
        setAiFormError("Enter a Profile Name first (e.g. DeepSeek, Work Relay, Local Ollama).");
        els.aiProfileNameEl?.focus();
        return;
      }
    }

    const urlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
    if (!urlCheck.ok) {
      if (els.aiAdvancedProtocolEl) els.aiAdvancedProtocolEl.open = true;
      els.aiBaseUrlEl?.classList.add("invalid");
      if (els.aiEndpointPreviewEl) {
        els.aiEndpointPreviewEl.className = "ai-endpoint-preview error";
        els.aiEndpointPreviewEl.textContent = urlCheck.error;
      }
      setAiFormError(urlCheck.error);
      els.aiBaseUrlEl?.focus();
      return;
    }

    const modelVal = sanitizeModelId(els.aiModelInputEl?.value || "");
    if (!modelVal) {
      setAiFormError("Enter or select a Model ID first.");
      els.aiModelInputEl?.focus();
      return;
    }

    try {
      resolveEndpointUrl(urlCheck.url, modalEditingFormat, modelVal);
    } catch (err) {
      if (els.aiEndpointPreviewEl) {
        els.aiEndpointPreviewEl.className = "ai-endpoint-preview error";
        els.aiEndpointPreviewEl.textContent = err.message;
      }
      setAiFormError(err.message);
      els.aiModelInputEl?.focus();
      return;
    }

    let targetProviderId = modalEditingProvider;
    if (isNewProfile) {
      targetProviderId = makeUniqueCustomProfileId(profileName, Array.from(configs.keys()));
      ctx.state.customProfiles = [
        ...ctx.state.customProfiles,
        { id: targetProviderId, name: profileName },
      ];
    } else if (isExistingCustom) {
      ctx.state.customProfiles = ctx.state.customProfiles.map((p) =>
        p.id === targetProviderId ? { id: p.id, name: profileName } : p
      );
    }

    const normalizedEffort = normalizeReasoningEffort(modalEditingReasoning, {
      provider: targetProviderId,
      apiFormat: modalEditingFormat,
      model: modelVal,
      baseUrl: urlCheck.url,
    });

    configs.set(targetProviderId, {
      apiFormat: modalEditingFormat,
      baseUrl: urlCheck.url,
      model: modelVal,
      reasoningEffort: normalizedEffort,
    });

    if (modalDraftKey && !ctx.isApiKeysLocked()) {
      apiKeysByProvider.set(targetProviderId, modalDraftKey);
    }
    modalDraftKey = null;
    if (els.llmKeyEl) els.llmKeyEl.value = "";

    ctx.state.currentProvider = targetProviderId;
    ctx.actions.saveAiProfilesToStorage?.();
    ctx.actions.syncProviderDropdown?.();
    ctx.actions.syncModelDropdownForProvider?.(ctx.state.currentProvider);
    ctx.actions.syncReasoningDropdown?.(ctx.state.currentProvider);
    syncKeyPill();
    closeAiSettingsModal();
  }

  if (modalManager && !modalManager.getRegisteredIds?.().includes("aiSettings")) {
    modalManager.registerModal("aiSettings", {
      el: els.aiSettingsModal,
      isOpen: () => isAiSettingsModalOpen(),
      close: (opts) => closeAiSettingsModal(opts),
      closeOnVmTeardown: false,
    });
  }

  els.btnToggleKey?.addEventListener("click", () => openAiSettingsModal(ctx.state.currentProvider));
  els.btnOpenAiSettings?.addEventListener("click", () =>
    openAiSettingsModal(ctx.state.currentProvider)
  );
  els.btnAiModalClose?.addEventListener("click", () => closeAiSettingsModal());
  els.btnAiModalCancel?.addEventListener("click", () => closeAiSettingsModal());
  els.btnAiDeleteProfile?.addEventListener("click", () => {
    if (isCustomProfileId(modalEditingProvider)) deleteCustomProfile(modalEditingProvider);
  });
  els.aiSettingsModal?.addEventListener("click", (ev) => {
    if (ev.target === els.aiSettingsModal) closeAiSettingsModal();
  });
  els.aiProfileNameEl?.addEventListener("input", () => setAiFormError(""));

  els.aiFormatSelectEl?.querySelectorAll(".ai-format-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      const fmt = btn.dataset.format;
      if (!fmt || !Object.hasOwn(API_FORMATS, fmt)) return;
      modalEditingFormat = fmt;
      view.syncModalFormatButtons(modalEditingFormat);
      if (!isBuiltinProviderId(modalEditingProvider)) {
        renderModelChips(modalEditingProvider, els.aiModelInputEl?.value || "");
      }
      renderReasoningChips();
      setAiFormError("");
      refreshEndpointPreview();
    });
  });

  els.aiBaseUrlEl?.addEventListener("input", () => {
    setAiFormError("");
    renderReasoningChips();
    refreshEndpointPreview();
  });
  els.btnAiResetUrl?.addEventListener("click", () => {
    const defUrl = isBuiltinProviderId(modalEditingProvider)
      ? DEFAULT_ENDPOINTS[modalEditingProvider] || ""
      : "";
    if (!defUrl || !els.aiBaseUrlEl) return;
    els.aiBaseUrlEl.value = defUrl;
    setAiFormError("");
    renderReasoningChips();
    refreshEndpointPreview();
    els.aiBaseUrlEl.focus();
  });

  els.aiModelInputEl?.addEventListener("input", () => {
    setAiFormError("");
    renderModelChips(modalEditingProvider, els.aiModelInputEl.value, { isFiltering: true });
    renderReasoningChips();
    refreshEndpointPreview();
  });

  els.llmKeyEl?.addEventListener("input", () => {
    const urlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
    syncKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
  });
  els.llmKeyEl?.addEventListener("blur", captureKeyDraftFromInput);
  els.btnKeyClear?.addEventListener("click", () => {
    if (modalEditingProvider !== NEW_PROFILE_ID) {
      ensureMap("apiKeysByProvider").delete(modalEditingProvider);
    }
    modalDraftKey = null;
    if (els.llmKeyEl) els.llmKeyEl.value = "";
    const urlCheck = validateEndpointUrl(els.aiBaseUrlEl?.value?.trim() || "");
    syncKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
    renderProviderTabs();
    syncKeyPill();
    els.llmKeyEl?.focus();
  });
  els.btnKeyDone?.addEventListener("click", saveAiSettingsModal);

  [els.aiProfileNameEl, els.aiBaseUrlEl, els.llmKeyEl].forEach((inp) => {
    inp?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        saveAiSettingsModal();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        closeAiSettingsModal();
      }
    });
  });

  els.aiModelInputEl?.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      if (view.moveModelSearchHighlight(1)) ev.preventDefault();
    } else if (ev.key === "ArrowUp") {
      if (view.moveModelSearchHighlight(-1)) ev.preventDefault();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (!view.acceptModelSearchHighlight()) saveAiSettingsModal();
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      if (!view.clearModelSearchIfActive()) closeAiSettingsModal();
    }
  });

  const controller = {
    isAiSettingsModalOpen,
    formatEndpointOriginPath,
    syncKeyPill,
    setAiFormError,
    captureKeyDraftFromInput,
    refreshEndpointPreview,
    loadNewProfileIntoModal,
    loadProviderIntoModal,
    openAiSettingsModal,
    closeAiSettingsModal,
    deleteCustomProfile,
    saveAiSettingsModal,
    hasModalDraftKey,
    clearModalDraftKey,
    refreshOpenModalAfterKeyClear,
  };

  ctx.register({
    isAiSettingsModalOpen,
    formatEndpointOriginPath,
    syncKeyPill,
    setAiFormError,
    openAiSettingsModal,
    closeAiSettingsModal,
    deleteCustomProfile,
    saveAiSettingsModal,
    hasModalDraftKey,
    clearModalDraftKey,
    refreshOpenModalAfterKeyClear,
  });

  return controller;
}
