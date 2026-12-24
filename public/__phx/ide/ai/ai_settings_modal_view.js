// DOM rendering helpers for the Frosted-Glass AI Settings Modal.
// Pure DOM construction with zero HTML sinks and zero top-level DOM/storage access.

import {
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  BUILTIN_AI_PROVIDERS,
  CUSTOM_PROFILE_TEMPLATES,
  isBuiltinProviderId,
  getModelsForProfile,
  filterModelsByQuery,
  splitModelPresetsByTier,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  getReasoningWireHint,
  validateEndpointUrl,
  resolveEndpointUrl,
} from "./provider_catalog.js";
import { MAX_CUSTOM_PROFILES, isCustomProfileId } from "./ai_profile_store.js";
import { NEW_PROFILE_ID } from "./ai_dropdowns.js";

export const KEY_PLACEHOLDER_DEFAULT = "Paste API key (cleared on close)";
export const KEY_PLACEHOLDER_SAVED = "Saved in RAM (paste to replace)";
export const KEY_PLACEHOLDER_STAGED = "Staged in RAM (click Save)";
export const KEY_PLACEHOLDER_LOOPBACK = "Optional for localhost";

export function formatEndpointOriginPath(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  } catch {
    return String(rawUrl || "").split(/[?#]/)[0];
  }
}

export function createAiSettingsModalView(ctx) {
  const doc = ctx.doc;
  const runtimeEnv = ctx.stores?.runtimeEnv;

  const els = {
    btnToggleKey: ctx.$("btn-toggle-key"),
    keyPillDot: ctx.$("key-pill-dot"),
    keyPillLabel: ctx.$("key-pill-label"),
    mpAiMetaEl: ctx.$("mp-ai-meta"),
    btnOpenAiSettings: ctx.$("btn-open-ai-settings"),
    aiSettingsModal: ctx.$("ai-settings-modal"),
    btnAiModalClose: ctx.$("btn-ai-modal-close"),
    btnAiModalCancel: ctx.$("btn-ai-modal-cancel"),
    btnAiDeleteProfile: ctx.$("btn-ai-delete-profile"),
    aiProviderTabsEl: ctx.$("ai-provider-tabs"),
    aiProfileNameFieldEl: ctx.$("ai-profile-name-field"),
    aiProfileNameEl: ctx.$("ai-profile-name"),
    aiStarterChipsEl: ctx.$("ai-starter-chips"),
    aiAdvancedProtocolEl: ctx.$("ai-advanced-protocol"),
    aiFormatSelectEl: ctx.$("ai-format-select"),
    aiBaseUrlEl: ctx.$("ai-base-url"),
    btnAiResetUrl: ctx.$("btn-ai-reset-url"),
    aiEndpointPreviewEl: ctx.$("ai-endpoint-preview"),
    aiKeyInputWrapEl: ctx.$("ai-key-input-wrap"),
    aiKeySavedBadgeEl: ctx.$("ai-key-saved-badge"),
    llmKeyEl: ctx.$("llm-key"),
    btnKeyClear: ctx.$("btn-key-clear"),
    btnKeyDone: ctx.$("btn-key-done"),
    aiModelInputEl: ctx.$("ai-model-input"),
    aiModelChipsEl: ctx.$("ai-model-chips"),
    aiReasoningHintEl: ctx.$("ai-reasoning-hint"),
    aiReasoningChipsEl: ctx.$("ai-reasoning-chips"),
    aiFormErrorEl: ctx.$("ai-form-error"),
  };

  function getApiKeysMap() {
    if (!(ctx.state.apiKeysByProvider instanceof Map)) {
      ctx.state.apiKeysByProvider = new Map();
    }
    return ctx.state.apiKeysByProvider;
  }

  function getConfigsMap() {
    if (!(ctx.state.aiConfigsByProvider instanceof Map)) {
      ctx.state.aiConfigsByProvider = new Map();
    }
    return ctx.state.aiConfigsByProvider;
  }

  function syncKeyPill() {
    const current = ctx.state.currentProvider;
    const readiness = ctx.actions.getProviderReadiness?.(current) || {
      ready: false,
      hasKey: false,
      url: "",
      cfg: { apiFormat: "openai_chat" },
    };
    const providerLabel = ctx.actions.getProviderDisplayName?.(current) || String(current || "AI");
    const formatLabel = API_FORMATS[readiness.cfg.apiFormat]?.label || readiness.cfg.apiFormat;

    if (els.btnToggleKey) {
      els.btnToggleKey.classList.toggle("ready", readiness.ready);
      els.btnToggleKey.classList.toggle("empty", !readiness.ready);
      const safeUrl = readiness.url ? formatEndpointOriginPath(readiness.url) : "";
      els.btnToggleKey.title = readiness.ready
        ? `${providerLabel}, ${formatLabel}, ${safeUrl}${readiness.hasKey ? " (API key in RAM)" : " (Local loopback, no key required)"}`
        : `Configure AI provider, endpoint, format & RAM-only API key (${providerLabel}, ${formatLabel})`;
    }
    if (els.keyPillDot) {
      els.keyPillDot.classList.toggle("hidden", !readiness.ready);
    }
    if (els.keyPillLabel) {
      els.keyPillLabel.textContent = readiness.ready ? providerLabel : "Configure AI";
    }
    if (els.mpAiMetaEl) {
      els.mpAiMetaEl.textContent = readiness.ready ? providerLabel : "BYOK";
    }
  }

  function setAiFormError(msg) {
    if (!els.aiFormErrorEl) return;
    if (msg) {
      els.aiFormErrorEl.textContent = msg;
      els.aiFormErrorEl.classList.remove("hidden");
    } else {
      els.aiFormErrorEl.textContent = "";
      els.aiFormErrorEl.classList.add("hidden");
    }
  }

  function renderModalProviderTabs({
    modalEditingProvider,
    onSelectProvider,
    onSelectNewProfile,
  }) {
    if (!els.aiProviderTabsEl || !doc) return;
    const frag = doc.createDocumentFragment();
    const customProfiles = Array.isArray(ctx.state.customProfiles) ? ctx.state.customProfiles : [];

    const appendProfileTab = (id, label) => {
      const active = id === modalEditingProvider;
      const ready = Boolean(ctx.actions.getProviderReadiness?.(id)?.ready);
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = `ai-provider-tab${active ? " active" : ""}${ready ? " configured" : ""}`;
      btn.dataset.provider = id;
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.title = label;

      const dot = doc.createElement("span");
      dot.className = "ai-pt-dot";
      dot.setAttribute("aria-hidden", "true");

      const text = doc.createElement("span");
      text.className = "ai-pt-label";
      text.textContent = label;

      btn.append(dot, text);
      btn.addEventListener("click", () => {
        if (id === modalEditingProvider) return;
        onSelectProvider(id);
      });
      frag.appendChild(btn);
    };

    for (const p of BUILTIN_AI_PROVIDERS) {
      appendProfileTab(p.id, p.label);
    }
    for (const p of customProfiles) {
      appendProfileTab(p.id, p.name);
    }

    const isAdding = modalEditingProvider === NEW_PROFILE_ID;
    const atCap = customProfiles.length >= MAX_CUSTOM_PROFILES;
    const addBtn = doc.createElement("button");
    addBtn.type = "button";
    addBtn.className = `ai-provider-tab ai-provider-tab-add${isAdding ? " active" : ""}`;
    addBtn.dataset.action = "add-profile";
    addBtn.setAttribute("role", "tab");
    addBtn.setAttribute("aria-selected", isAdding ? "true" : "false");
    addBtn.disabled = atCap && !isAdding;
    addBtn.title = atCap
      ? `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached`
      : "Add a named custom AI provider preset";

    const addLabel = doc.createElement("span");
    addLabel.textContent = "+ Add";
    addBtn.appendChild(addLabel);

    addBtn.addEventListener("click", () => {
      if (modalEditingProvider === NEW_PROFILE_ID) return;
      onSelectNewProfile();
    });
    frag.appendChild(addBtn);

    els.aiProviderTabsEl.replaceChildren(frag);
  }

  function renderModalStarterChips({ activeTemplateId = null, onSelectTemplate }) {
    if (!els.aiStarterChipsEl || !doc) return;
    const frag = doc.createDocumentFragment();
    for (const tpl of CUSTOM_PROFILE_TEMPLATES) {
      const active = tpl.id === activeTemplateId;
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = `ai-model-chip ai-starter-chip${active ? " active" : ""}`;
      btn.dataset.template = tpl.id;
      btn.title = tpl.baseUrl
        ? `${tpl.name}, ${tpl.baseUrl} (${tpl.model})`
        : `${tpl.name}, ${tpl.model}`;
      btn.textContent = tpl.name;
      btn.addEventListener("click", () => {
        onSelectTemplate(tpl);
        els.aiStarterChipsEl.querySelectorAll(".ai-starter-chip").forEach((c) => {
          c.classList.toggle("active", c.dataset.template === tpl.id);
        });
      });
      frag.appendChild(btn);
    }
    els.aiStarterChipsEl.replaceChildren(frag);
  }

  function syncModalFormatButtons(modalEditingFormat) {
    if (!els.aiFormatSelectEl) return;
    els.aiFormatSelectEl.querySelectorAll(".ai-format-opt").forEach((btn) => {
      const active = btn.dataset.format === modalEditingFormat;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-checked", active ? "true" : "false");
    });
  }

  const olderExpandedByProvider = new Set();
  let lastSearchCtx = null; // { active, matches, highlightedIdx, onSelectModel, rerender }

  function createMiniChevronSvg() {
    if (!doc || typeof doc.createElementNS !== "function") return null;
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("class", "ai-older-chevron");
    svg.setAttribute("width", "12");
    svg.setAttribute("height", "12");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.65");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    const path = doc.createElementNS(ns, "path");
    path.setAttribute("d", "M4.5 6.25L8 9.75l3.5-3.5");
    svg.appendChild(path);
    return svg;
  }

  function makeModelCardButton(preset, { active = false, highlighted = false, showTierTag = false, onSelect }) {
    const btn = doc.createElement("button");
    btn.type = "button";
    btn.className = `ai-model-card${active ? " active" : ""}${highlighted ? " is-highlighted" : ""}`;
    btn.dataset.model = preset.value;
    btn.title = preset.sub
      ? `${preset.displayName || preset.value} (${preset.sub})`
      : preset.displayName || preset.value;

    const top = doc.createElement("span");
    top.className = "ai-model-card-top";
    const idEl = doc.createElement("span");
    idEl.className = "ai-model-card-id";
    idEl.textContent = preset.value;
    top.appendChild(idEl);
    if (showTierTag && (preset.tier === "older" || preset.tier === "more")) {
      const badge = doc.createElement("span");
      badge.className = "ai-model-card-tag";
      badge.textContent = preset.tier === "older" ? "Older" : "More";
      top.appendChild(badge);
    }
    btn.appendChild(top);

    if (preset.sub) {
      const subEl = doc.createElement("span");
      subEl.className = "ai-model-card-sub";
      subEl.textContent = preset.sub;
      btn.appendChild(subEl);
    }
    btn.addEventListener("click", () => onSelect(preset.value));
    return btn;
  }

  function renderModalModelChips({
    provider,
    apiFormat,
    activeModel,
    isFiltering = false,
    highlightedIdx = 0,
    onSelectModel,
  }) {
    if (!els.aiModelChipsEl || !doc) return;
    const configs = getConfigsMap();
    const savedModel = isCustomProfileId(provider) ? configs.get(provider)?.model || "" : "";
    const presets = getModelsForProfile(provider, { apiFormat, model: savedModel });
    const trimmedActive = String(activeModel || "").trim();
    const exactMatch = presets.some((p) => p.value === trimmedActive);
    const liveSearch = Boolean(isFiltering && trimmedActive && !exactMatch);

    const frag = doc.createDocumentFragment();
    if (liveSearch) {
      const matches = filterModelsByQuery(presets, trimmedActive);
      const safeIdx = matches.length > 0 ? Math.max(0, Math.min(highlightedIdx, matches.length - 1)) : 0;
      const head = doc.createElement("div");
      head.className = "ai-model-search-head";
      const label = doc.createElement("span");
      label.textContent = matches.length > 0 ? `Matching presets (${matches.length})` : "Custom model ID";
      const hint = doc.createElement("span");
      hint.className = "ai-model-search-hint";
      hint.textContent = matches.length > 0 ? "Enter to pick" : "Press Save to use as entered";
      head.appendChild(label);
      head.appendChild(hint);
      frag.appendChild(head);

      if (matches.length > 0) {
        const grid = doc.createElement("div");
        grid.className = "ai-model-grid";
        for (let i = 0; i < matches.length; i += 1) {
          grid.appendChild(
            makeModelCardButton(matches[i], {
              active: matches[i].value === trimmedActive,
              highlighted: i === safeIdx,
              showTierTag: true,
              onSelect: onSelectModel,
            })
          );
        }
        frag.appendChild(grid);
      } else {
        const empty = doc.createElement("div");
        empty.className = "ai-model-empty";
        empty.textContent = `No built-in preset matches "${trimmedActive}".`;
        frag.appendChild(empty);
      }

      lastSearchCtx = {
        active: true,
        matches,
        highlightedIdx: safeIdx,
        onSelectModel,
        rerender: (nextIdx) =>
          renderModalModelChips({
            provider,
            apiFormat,
            activeModel: trimmedActive,
            isFiltering: true,
            highlightedIdx: nextIdx,
            onSelectModel,
          }),
        exitSearch: () =>
          renderModalModelChips({
            provider,
            apiFormat,
            activeModel: trimmedActive,
            isFiltering: false,
            onSelectModel,
          }),
      };
      els.aiModelChipsEl.replaceChildren(frag);
      return;
    }

    lastSearchCtx = null;
    const { primary, secondary, secondaryKind } = splitModelPresetsByTier(presets);
    if (primary.length > 0) {
      const grid = doc.createElement("div");
      grid.className = "ai-model-grid";
      for (const preset of primary) {
        grid.appendChild(
          makeModelCardButton(preset, {
            active: preset.value === trimmedActive,
            onSelect: onSelectModel,
          })
        );
      }
      frag.appendChild(grid);
    }

    if (secondary.length > 0) {
      const activeInSecondary = secondary.some((m) => m.value === trimmedActive);
      const isOpen = activeInSecondary || olderExpandedByProvider.has(provider);
      const toggleBtn = doc.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = `ai-model-older-toggle${isOpen ? " is-open" : ""}`;
      toggleBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
      const textSpan = doc.createElement("span");
      const groupName = secondaryKind === "more" ? "More models" : "Older models";
      textSpan.textContent = `${groupName} (${secondary.length})`;
      toggleBtn.appendChild(textSpan);
      const chev = createMiniChevronSvg();
      if (chev) toggleBtn.appendChild(chev);
      toggleBtn.addEventListener("click", () => {
        if (olderExpandedByProvider.has(provider)) olderExpandedByProvider.delete(provider);
        else olderExpandedByProvider.add(provider);
        renderModalModelChips({ provider, apiFormat, activeModel: trimmedActive, isFiltering: false, onSelectModel });
      });
      frag.appendChild(toggleBtn);

      if (isOpen) {
        const secGrid = doc.createElement("div");
        secGrid.className = "ai-model-grid is-secondary";
        for (const preset of secondary) {
          secGrid.appendChild(
            makeModelCardButton(preset, {
              active: preset.value === trimmedActive,
              onSelect: onSelectModel,
            })
          );
        }
        frag.appendChild(secGrid);
      }
    }

    els.aiModelChipsEl.replaceChildren(frag);
  }

  function syncModalModelChipSelection() {
    if (!els.aiModelChipsEl || !els.aiModelInputEl) return;
    const cur = els.aiModelInputEl.value.trim();
    els.aiModelChipsEl.querySelectorAll(".ai-model-card, .ai-model-chip").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.model === cur);
    });
  }

  function moveModelSearchHighlight(delta) {
    if (!lastSearchCtx?.active || !lastSearchCtx.matches.length) return false;
    const len = lastSearchCtx.matches.length;
    const nextIdx = (lastSearchCtx.highlightedIdx + delta + len) % len;
    lastSearchCtx.rerender(nextIdx);
    return true;
  }

  function acceptModelSearchHighlight() {
    if (!lastSearchCtx?.active || !lastSearchCtx.matches.length) return false;
    const picked = lastSearchCtx.matches[lastSearchCtx.highlightedIdx];
    if (!picked?.value) return false;
    lastSearchCtx.onSelectModel(picked.value);
    return true;
  }

  function clearModelSearchIfActive() {
    if (!lastSearchCtx?.active) return false;
    const exit = lastSearchCtx.exitSearch;
    lastSearchCtx = null;
    exit?.();
    return true;
  }

  function resetModelPickerState() {
    olderExpandedByProvider.clear();
    lastSearchCtx = null;
  }

  function renderModalReasoningChips({
    modalEditingProvider,
    modalEditingFormat,
    modalEditingReasoning,
    onSelectEffort,
  }) {
    if (!els.aiReasoningChipsEl || !doc) return modalEditingReasoning;
    const spec = {
      provider: modalEditingProvider === NEW_PROFILE_ID ? "custom" : modalEditingProvider,
      apiFormat: modalEditingFormat,
      model: els.aiModelInputEl?.value?.trim() || "",
      baseUrl: els.aiBaseUrlEl?.value?.trim() || "",
    };
    const opts = getReasoningEffortOptions(spec);
    const normalized = normalizeReasoningEffort(modalEditingReasoning, spec);
    if (els.aiReasoningHintEl) {
      els.aiReasoningHintEl.textContent = getReasoningWireHint(spec);
    }
    const frag = doc.createDocumentFragment();
    for (const opt of opts) {
      const active = opt.value === normalized;
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = `ai-model-chip${active ? " active" : ""}`;
      btn.dataset.effort = opt.value;
      btn.setAttribute("role", "radio");
      btn.setAttribute("aria-checked", active ? "true" : "false");
      btn.title = opt.sub ? `${opt.label} (${opt.sub})` : opt.label;
      btn.textContent = opt.label;
      btn.addEventListener("click", () => {
        onSelectEffort(opt.value);
        els.aiReasoningChipsEl.querySelectorAll(".ai-model-chip").forEach((b) => {
          const isOn = b.dataset.effort === opt.value;
          b.classList.toggle("active", isOn);
          b.setAttribute("aria-checked", isOn ? "true" : "false");
        });
      });
      frag.appendChild(btn);
    }
    els.aiReasoningChipsEl.replaceChildren(frag);
    return normalized;
  }

  function syncModalKeyField({ isLoopback, modalEditingProvider, hasDraftKey }) {
    const keysLocked = ctx.isApiKeysLocked();
    const apiKeysByProvider = getApiKeysMap();
    const hasStoredKey =
      !keysLocked &&
      modalEditingProvider !== NEW_PROFILE_ID &&
      apiKeysByProvider.has(modalEditingProvider);
    const stagedKey = !keysLocked && Boolean(hasDraftKey);
    const hasAnyKey = hasStoredKey || stagedKey;
    const isInputEmpty = !els.llmKeyEl || els.llmKeyEl.value.length === 0;
    const showSavedBadge = hasStoredKey && !stagedKey && isInputEmpty;

    if (els.llmKeyEl) {
      els.llmKeyEl.disabled = keysLocked;
      if (keysLocked) {
        els.llmKeyEl.value = "";
        els.llmKeyEl.placeholder = runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN
          ? "Disabled in isolated sandbox origin"
          : "Locked after untrusted import (reload tab)";
      } else {
        els.llmKeyEl.placeholder = stagedKey
          ? KEY_PLACEHOLDER_STAGED
          : hasStoredKey
            ? KEY_PLACEHOLDER_SAVED
            : isLoopback
              ? KEY_PLACEHOLDER_LOOPBACK
              : KEY_PLACEHOLDER_DEFAULT;
      }
    }
    if (els.aiKeyInputWrapEl) {
      els.aiKeyInputWrapEl.classList.toggle("has-saved-key", showSavedBadge);
    }
    if (els.aiKeySavedBadgeEl) {
      els.aiKeySavedBadgeEl.classList.toggle("hidden", !showSavedBadge);
    }
    if (els.btnKeyClear) {
      els.btnKeyClear.classList.toggle("hidden", !hasAnyKey);
    }
  }

  function refreshEndpointPreview({ modalEditingProvider, modalEditingFormat, hasDraftKey }) {
    const rawUrl = els.aiBaseUrlEl?.value?.trim() || "";
    const modelVal = els.aiModelInputEl?.value?.trim() || "";
    const defUrl = isBuiltinProviderId(modalEditingProvider)
      ? DEFAULT_ENDPOINTS[modalEditingProvider] || ""
      : "";

    if (els.btnAiResetUrl) {
      els.btnAiResetUrl.classList.toggle("hidden", !defUrl || rawUrl === defUrl);
    }

    if (!rawUrl) {
      els.aiBaseUrlEl?.classList.remove("invalid");
      if (els.aiEndpointPreviewEl) {
        els.aiEndpointPreviewEl.className = "ai-endpoint-preview";
        els.aiEndpointPreviewEl.textContent =
          "Enter an https:// relay URL or http://127.0.0.1:... local endpoint";
      }
      syncModalKeyField({ isLoopback: false, modalEditingProvider, hasDraftKey });
      return { ok: false, error: "Endpoint URL is required." };
    }

    const check = validateEndpointUrl(rawUrl);
    if (!check.ok) {
      els.aiBaseUrlEl?.classList.add("invalid");
      if (els.aiEndpointPreviewEl) {
        els.aiEndpointPreviewEl.className = "ai-endpoint-preview error";
        els.aiEndpointPreviewEl.textContent = check.error;
      }
      syncModalKeyField({ isLoopback: false, modalEditingProvider, hasDraftKey });
      return { ok: false, error: check.error };
    }

    els.aiBaseUrlEl?.classList.remove("invalid");
    syncModalKeyField({ isLoopback: check.isLoopback, modalEditingProvider, hasDraftKey });

    try {
      const resolved = resolveEndpointUrl(check.url, modalEditingFormat, modelVal);
      if (els.aiEndpointPreviewEl) {
        els.aiEndpointPreviewEl.className = check.isLoopback
          ? "ai-endpoint-preview local"
          : "ai-endpoint-preview ok";
        els.aiEndpointPreviewEl.textContent = check.isLoopback
          ? `\u2192 ${resolved} (local loopback, key optional)`
          : `\u2192 ${resolved}`;
      }
      return { ok: true, url: check.url, resolvedUrl: resolved, isLoopback: check.isLoopback };
    } catch (err) {
      if (els.aiEndpointPreviewEl) {
        els.aiEndpointPreviewEl.className = "ai-endpoint-preview error";
        els.aiEndpointPreviewEl.textContent = err.message;
      }
      return { ok: false, error: err.message, modelError: true };
    }
  }

  return {
    els,
    syncKeyPill,
    setAiFormError,
    renderModalProviderTabs,
    renderModalStarterChips,
    syncModalFormatButtons,
    renderModalModelChips,
    syncModalModelChipSelection,
    moveModelSearchHighlight,
    acceptModelSearchHighlight,
    clearModelSearchIfActive,
    resetModelPickerState,
    renderModalReasoningChips,
    syncModalKeyField,
    refreshEndpointPreview,
  };
}
