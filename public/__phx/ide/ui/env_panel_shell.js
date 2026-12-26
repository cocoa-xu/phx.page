// Environment Panel controller wiring local Effective env and Cluster Staged slot env.

import {
  VALID_SLOTS,
  MAX_CUSTOM_ENV_VARS,
  MAX_CUSTOM_ENV_VAL_LEN,
  capitalizeSlot,
  normalizeState,
  isDraftModified,
  getSlotNodes,
  getStaleNodesInSlot,
  validateCustomEnvEntry,
  splitFirstEquals,
  computeClusterScopeKey,
  buildEffectiveRows,
  buildSlotEnvEntries,
  computeDbPreviewModel,
  buildProviderOptions,
  computeTeachingFooterState,
} from "./env_panel_parse.js";
import {
  clearChildren,
  buildEnvPanelDom,
  renderEffectiveEnvRows,
  renderCustomVarRows,
  applyDbPreviewDom,
  applyTeachingFooterDom,
} from "./env_panel_ui.js";

export function createEnvPanel({
  containerEl,
  getState = () => ({}),
  onStageSlotEnv = null,
  onApplySlotEnv = null,
  onSwitchToPostgres = null,
  onOpenClusterConsole = null,
  doc = typeof document !== "undefined" ? document : null,
  createDropdown = null,
  closeAllDropdowns = null,
} = {}) {
  if (!doc || !containerEl) {
    throw new Error("createEnvPanel requires containerEl and doc");
  }

  let currentState = normalizeState(typeof getState === "function" ? getState() : {});
  let lastClusterScopeKey = computeClusterScopeKey(currentState);
  let selectedSlot = currentState.effectiveSlot || "blue";
  let userPickedSlot = false;
  let explicitVisible = null;
  let dirtyWhileHidden = false;
  let destroyed = false;
  let renderCount = 0;

  const revealedEffectiveKeys = new Set();
  const revealedStagedKeys = new Set();
  let revealPreviewUrl = false;
  let currentPreviewRawUrl = "";
  const inFlight = new Set();
  const copyFeedbackTimers = new Set();
  let noticeTimer = null;
  let noticeText = "";
  let noticeIsError = false;

  const drafts = {
    blue: { pgProviderNodeId: "", env: {}, dirty: false },
    green: { pgProviderNodeId: "", env: {}, dirty: false },
    canary: { pgProviderNodeId: "", env: {}, dirty: false },
  };

  let lastOverallFp = "";
  let lastEffectiveTableFp = "";
  let lastProviderDropdownFp = "";
  let lastCustomVarsFp = "";

  clearChildren(containerEl);

  const dom = buildEnvPanelDom({
    doc,
    createDropdown,
    onSelectSlot(slotKey) {
      if (selectedSlot === slotKey) return;
      selectedSlot = slotKey;
      userPickedSlot = true;
      clearFormError();
      render(true);
    },
    onDbTargetChange(nextVal) {
      const slot = selectedSlot;
      const saved = currentState.cluster.slotEnvConfig.slots[slot];
      drafts[slot].pgProviderNodeId = typeof nextVal === "string" ? nextVal : "";
      drafts[slot].dirty = isDraftModified(drafts[slot], saved);
      render(true);
    },
    onTogglePreviewReveal() {
      revealPreviewUrl = !revealPreviewUrl;
      render(true);
    },
    getPreviewRawUrl: () => currentPreviewRawUrl,
    copyFeedbackTimers,
    isDestroyed: () => destroyed,
  });

  containerEl.appendChild(dom.root);

  function setFormError(msg) {
    if (!msg) {
      dom.formErrorEl.textContent = "";
      dom.formErrorEl.classList.add("hidden");
      return;
    }
    dom.formErrorEl.textContent = msg;
    dom.formErrorEl.classList.remove("hidden");
  }

  function clearFormError() {
    setFormError("");
  }

  function setNotice(msg, isError = false) {
    if (noticeTimer) {
      clearTimeout(noticeTimer);
      noticeTimer = null;
    }
    noticeText = msg || "";
    noticeIsError = Boolean(isError);
    syncNoticeEl();
    if (noticeText && !noticeIsError) {
      noticeTimer = setTimeout(() => {
        noticeTimer = null;
        noticeText = "";
        noticeIsError = false;
        syncNoticeEl();
      }, 3600);
      noticeTimer.unref?.();
    }
  }

  function syncNoticeEl() {
    if (!noticeText) {
      dom.noticeEl.textContent = "";
      dom.noticeEl.classList.add("hidden");
      dom.noticeEl.classList.remove("is-error", "is-ok");
      return;
    }
    dom.noticeEl.textContent = noticeText;
    dom.noticeEl.classList.remove("hidden", "is-error", "is-ok");
    dom.noticeEl.classList.add(noticeIsError ? "is-error" : "is-ok");
  }

  async function runExclusive(key, fn) {
    if (inFlight.has(key)) return false;
    inFlight.add(key);
    render(true);
    try {
      await fn();
      return true;
    } finally {
      inFlight.delete(key);
      if (!destroyed) render(true);
    }
  }

  function handleAddVar() {
    if (!currentState.cluster.isController) return;
    const slot = selectedSlot;
    const draft = drafts[slot];
    let rawKey = dom.keyInput.value;
    let rawVal = dom.valInput.value;
    if (rawKey.includes("=") && !rawVal) {
      const parsed = splitFirstEquals(rawKey);
      if (parsed) {
        rawKey = parsed.key;
        rawVal = parsed.value;
      }
    }
    const check = validateCustomEnvEntry(rawKey, rawVal, draft.env);
    if (!check.ok) {
      setFormError(check.error);
      return;
    }
    clearFormError();
    draft.env = { ...draft.env, [check.key]: check.value };
    const saved = currentState.cluster.slotEnvConfig.slots[slot];
    draft.dirty = isDraftModified(draft, saved);
    dom.keyInput.value = "";
    dom.valInput.value = "";
    render(true);
    try {
      dom.keyInput.focus();
    } catch {}
  }

  dom.btnOpenCluster.addEventListener("click", () => {
    onOpenClusterConsole?.();
  });

  const handleSwitchPg = (btn) => {
    if (btn.disabled || typeof onSwitchToPostgres !== "function") return;
    void Promise.resolve(onSwitchToPostgres()).catch((err) => {
      const pgMajor = currentState.dbInfo?.pgMajor;
      const pgLabel = pgMajor ? `PostgreSQL ${pgMajor}` : "PostgreSQL";
      setNotice(err?.message || `Failed to switch to ${pgLabel}`, true);
    });
  };
  dom.btnEmptySwitchPg.addEventListener("click", () => handleSwitchPg(dom.btnEmptySwitchPg));
  dom.btnTeachingSwitchPg.addEventListener("click", () => handleSwitchPg(dom.btnTeachingSwitchPg));

  dom.keyInput.addEventListener("paste", (ev) => {
    const pasted = ev?.clipboardData?.getData?.("text") ?? "";
    const parsed = splitFirstEquals(pasted);
    if (!parsed) return;
    if (typeof ev.preventDefault === "function") ev.preventDefault();
    dom.keyInput.value = parsed.key.slice(0, 80);
    dom.valInput.value = parsed.value.slice(0, MAX_CUSTOM_ENV_VAL_LEN + 16);
    clearFormError();
    try {
      dom.valInput.focus();
    } catch {}
  });

  dom.keyInput.addEventListener("input", () => {
    const raw = dom.keyInput.value;
    const parsed = splitFirstEquals(raw);
    if (parsed) {
      dom.keyInput.value = parsed.key.slice(0, 80);
      dom.valInput.value = dom.valInput.value
        ? (parsed.value + dom.valInput.value).slice(0, MAX_CUSTOM_ENV_VAL_LEN + 16)
        : parsed.value.slice(0, MAX_CUSTOM_ENV_VAL_LEN + 16);
      if (!dom.formErrorEl.classList.contains("hidden")) clearFormError();
      return;
    }
    const upper = raw.toUpperCase();
    if (upper !== raw) {
      const pos = typeof dom.keyInput.selectionStart === "number" ? dom.keyInput.selectionStart : null;
      dom.keyInput.value = upper;
      if (pos !== null && typeof dom.keyInput.setSelectionRange === "function") {
        try {
          dom.keyInput.setSelectionRange(pos, pos);
        } catch {}
      }
    }
    if (!dom.formErrorEl.classList.contains("hidden")) clearFormError();
  });

  dom.valInput.addEventListener("input", () => {
    if (!dom.formErrorEl.classList.contains("hidden")) clearFormError();
  });

  const onEnterAdd = (ev) => {
    if (ev && ev.key === "Enter") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      handleAddVar();
    }
  };
  dom.keyInput.addEventListener("keydown", onEnterAdd);
  dom.valInput.addEventListener("keydown", onEnterAdd);
  dom.btnAddVar.addEventListener("click", handleAddVar);

  dom.btnSaveStaged.addEventListener("click", () => {
    if (dom.btnSaveStaged.disabled || !currentState.cluster.isController) return;
    if (typeof onStageSlotEnv !== "function") return;
    const slot = selectedSlot;
    const payload = {
      pgProviderNodeId: drafts[slot].pgProviderNodeId,
      env: { ...drafts[slot].env },
    };
    void runExclusive(`stage:${slot}`, async () => {
      try {
        await onStageSlotEnv(slot, payload);
        drafts[slot].dirty = false;
        setNotice(`Saved staged config for ${capitalizeSlot(slot)}`);
        refreshFromGetter();
      } catch (err) {
        setNotice(err?.message || "Failed to save staged slot config", true);
      }
    });
  });

  dom.btnApplySlot.addEventListener("click", () => {
    if (dom.btnApplySlot.disabled || !currentState.cluster.isController) return;
    if (typeof onApplySlotEnv !== "function") return;
    const slot = selectedSlot;
    void runExclusive(`apply:${slot}`, async () => {
      try {
        await onApplySlotEnv(slot);
        setNotice(`Applied staged config to ${capitalizeSlot(slot)}`);
        refreshFromGetter();
      } catch (err) {
        setNotice(err?.message || "Failed to apply slot config", true);
      }
    });
  });

  function isHidden() {
    if (destroyed) return true;
    if (explicitVisible === false) return true;
    if (containerEl.classList && containerEl.classList.contains("hidden")) return true;
    if (
      typeof globalThis.document !== "undefined" &&
      doc === globalThis.document &&
      typeof containerEl.closest === "function"
    ) {
      if (!containerEl.isConnected) return true;
      if (containerEl.closest(".hidden, .dock-park, .dock-hidden")) return true;
    }
    return false;
  }

  function resetIfClusterScopeChanged() {
    const nextScope = computeClusterScopeKey(currentState);
    if (nextScope === lastClusterScopeKey) return false;
    lastClusterScopeKey = nextScope;
    for (const slot of VALID_SLOTS) {
      drafts[slot] = { pgProviderNodeId: "", env: {}, dirty: false };
    }
    revealedEffectiveKeys.clear();
    revealedStagedKeys.clear();
    revealPreviewUrl = false;
    userPickedSlot = false;
    selectedSlot = currentState.effectiveSlot || "blue";
    dom.keyInput.value = "";
    dom.valInput.value = "";
    clearFormError();
    setNotice("");
    dom.dbTargetDropdown?.close?.();
    lastOverallFp = "";
    lastEffectiveTableFp = "";
    lastProviderDropdownFp = "";
    lastCustomVarsFp = "";
    return true;
  }

  function syncDraftsFromState() {
    for (const slot of VALID_SLOTS) {
      const saved = currentState.cluster.slotEnvConfig.slots[slot];
      if (!drafts[slot].dirty) {
        drafts[slot].pgProviderNodeId = saved.pgProviderNodeId;
        drafts[slot].env = { ...saved.env };
      }
    }
  }

  function renderEffectiveTable(effectiveEnv) {
    const rows = buildEffectiveRows(effectiveEnv);
    const revealedList = Array.from(revealedEffectiveKeys).sort();
    const fp = JSON.stringify({ rows, revealedList });
    if (fp === lastEffectiveTableFp) return;
    lastEffectiveTableFp = fp;

    renderEffectiveEnvRows({
      doc,
      tableEl: dom.effectiveTable,
      rows,
      revealedEffectiveKeys,
      onToggleReveal(key) {
        if (revealedEffectiveKeys.has(key)) revealedEffectiveKeys.delete(key);
        else revealedEffectiveKeys.add(key);
        render(true);
      },
      copyFeedbackTimers,
      isDestroyed: () => destroyed,
    });
  }

  function renderCustomVarsTable(slot, draft, savedSlot, slotNodes, staleNodes) {
    const isController = currentState.cluster.isController;
    const entries = buildSlotEnvEntries({
      slot,
      draft,
      savedSlot,
      slotNodes,
      staleNodes,
      currentState,
    });
    const revealedList = Array.from(revealedStagedKeys).sort();
    const fp = JSON.stringify({ slot, isController, entries, revealedList });
    if (fp === lastCustomVarsFp) return;
    lastCustomVarsFp = fp;

    dom.customCountHint.textContent = `${entries.length} of ${MAX_CUSTOM_ENV_VARS}`;
    renderCustomVarRows({
      doc,
      tableEl: dom.customVarsTable,
      slot,
      entries,
      isController,
      revealedStagedKeys,
      onToggleReveal(revKey) {
        if (revealedStagedKeys.has(revKey)) revealedStagedKeys.delete(revKey);
        else revealedStagedKeys.add(revKey);
        render(true);
      },
      onRemoveVar(targetSlot, key) {
        const nextEnv = { ...drafts[targetSlot].env };
        delete nextEnv[key];
        drafts[targetSlot].env = nextEnv;
        drafts[targetSlot].dirty = isDraftModified(
          drafts[targetSlot],
          currentState.cluster.slotEnvConfig.slots[targetSlot]
        );
        render(true);
      },
      copyFeedbackTimers,
      isDestroyed: () => destroyed,
    });
  }

  function render(force = false) {
    if (destroyed) return;
    resetIfClusterScopeChanged();
    if (isHidden()) {
      dirtyWhileHidden = true;
      return;
    }
    dirtyWhileHidden = false;

    const st = currentState;
    const cl = st.cluster;
    const db = st.dbInfo;

    if (cl.active && !userPickedSlot && st.effectiveSlot) {
      selectedSlot = st.effectiveSlot;
    }

    syncDraftsFromState();

    const overallFp = JSON.stringify({
      st,
      selectedSlot,
      drafts,
      revealedEffective: Array.from(revealedEffectiveKeys).sort(),
      revealedStaged: Array.from(revealedStagedKeys).sort(),
      revealPreviewUrl,
      inFlight: Array.from(inFlight).sort(),
      noticeText,
      noticeIsError,
    });
    if (!force && overallFp === lastOverallFp) return;
    lastOverallFp = overallFp;
    renderCount += 1;

    // Section 1 header pills
    const slotClass = st.effectiveSlot ? `is-${st.effectiveSlot}` : "is-local";
    dom.effectiveSlotPill.className = `env-pill ${slotClass}`;
    dom.effectiveSlotPill.textContent = st.effectiveSlot ? capitalizeSlot(st.effectiveSlot) : "Local";

    const isRemotePg = Boolean(db.remoteClusterPg && db.remoteClusterPg.active !== false);
    const isLocalPg = !isRemotePg && (db.engine === "postgres" || db.postgresRunning);
    const activePgMajor = Number.isInteger(db.pgMajor) && db.pgMajor > 0 ? db.pgMajor : null;
    const pgTag = activePgMajor ? `PG ${activePgMajor}` : "PG";
    if (isRemotePg) {
      dom.effectiveDbPill.className = "env-pill is-cluster-pg";
      dom.effectiveDbPill.textContent = `Cluster ${pgTag}`;
    } else if (isLocalPg) {
      dom.effectiveDbPill.className = "env-pill is-local-pg";
      dom.effectiveDbPill.textContent = `Local ${pgTag}`;
    } else {
      dom.effectiveDbPill.className = "env-pill is-sqlite";
      dom.effectiveDbPill.textContent = "SQLite";
    }

    const mySlotCfg = st.effectiveSlot ? cl.slotEnvConfig.slots[st.effectiveSlot] : null;
    const myStagedEpoch = Number.isFinite(mySlotCfg?.stagedEpoch) ? mySlotCfg.stagedEpoch : 0;
    const selfNode = cl.nodes.find((n) => n.nodeId === cl.nodeId) || null;
    const isSelfStale = Boolean(
      cl.active &&
        ((myStagedEpoch > 0 && st.effectiveEnvEpoch < myStagedEpoch) || Boolean(selfNode?.stale))
    );
    dom.effectiveStalePill.classList.toggle("hidden", !isSelfStale);

    renderEffectiveTable(st.effectiveEnv);

    // Section 2 Staged (Cluster Slots)
    syncNoticeEl();
    dom.clusterEmptyCard.classList.toggle("hidden", cl.active);
    dom.clusterStagedWrap.classList.toggle("hidden", !cl.active);

    if (!cl.active) {
      dom.stagedEpochPill.classList.add("hidden");
      const showEmptySwitch = Boolean(
        !isRemotePg && !isLocalPg && db.canUsePostgres && typeof onSwitchToPostgres === "function"
      );
      dom.btnEmptySwitchPg.classList.toggle("hidden", !showEmptySwitch);
      dom.btnEmptySwitchPg.disabled = Boolean(db.busy);
      dom.btnEmptySwitchPg.textContent = db.busy
        ? "Switching..."
        : activePgMajor
          ? `Switch to PG ${activePgMajor}`
          : "Switch to PostgreSQL";
      return;
    }

    if (cl.slotEnvConfig.epoch > 0) {
      dom.stagedEpochPill.textContent = `Rev ${cl.slotEnvConfig.epoch}`;
      dom.stagedEpochPill.classList.remove("hidden");
    } else {
      dom.stagedEpochPill.classList.add("hidden");
    }

    for (const slotKey of VALID_SLOTS) {
      const ref = dom.slotTabRefs.get(slotKey);
      if (!ref) continue;
      const isAct = slotKey === selectedSlot;
      const slotNodes = getSlotNodes(cl.nodes, slotKey);
      const slotCfg = cl.slotEnvConfig.slots[slotKey];
      const staleNodes = getStaleNodesInSlot(slotNodes, slotCfg);
      ref.btn.classList.toggle("active", isAct);
      ref.btn.setAttribute("aria-selected", isAct ? "true" : "false");
      ref.countSpan.textContent = String(slotNodes.length);
      if (staleNodes.length > 0) {
        ref.staleSpan.textContent = `${staleNodes.length} stale`;
        ref.staleSpan.classList.remove("hidden");
      } else {
        ref.staleSpan.textContent = "";
        ref.staleSpan.classList.add("hidden");
      }
    }

    const slot = selectedSlot;
    const savedSlot = cl.slotEnvConfig.slots[slot];
    const draft = drafts[slot];
    const slotNodes = getSlotNodes(cl.nodes, slot);
    const staleNodes = getStaleNodesInSlot(slotNodes, savedSlot);
    const isBusy = inFlight.has(`stage:${slot}`) || inFlight.has(`apply:${slot}`);

    const providerOptions = buildProviderOptions(cl, draft.pgProviderNodeId, activePgMajor);

    const ddFp = JSON.stringify({
      slot,
      val: draft.pgProviderNodeId,
      opts: providerOptions.map((o) => [o.value, o.label, o.sub || ""]),
    });
    if (ddFp !== lastProviderDropdownFp) {
      lastProviderDropdownFp = ddFp;
      dom.dbTargetDropdown.setOptions(providerOptions, draft.pgProviderNodeId);
    }
    dom.dbTargetDropdown.setDisabled(!cl.isController || isBusy);

    const preview = computeDbPreviewModel({
      st, slot, draft, savedSlot, slotNodes, staleNodes, isSelfStale, isRemotePg, isLocalPg, revealPreviewUrl,
    });
    currentPreviewRawUrl = preview.rawPreviewUrl;
    applyDbPreviewDom(dom, preview, revealPreviewUrl);

    renderCustomVarsTable(slot, draft, savedSlot, slotNodes, staleNodes);
    dom.addFormWrap.classList.toggle("hidden", !cl.isController);
    dom.keyInput.disabled = !cl.isController || isBusy;
    dom.valInput.disabled = !cl.isController || isBusy;
    dom.btnAddVar.disabled = !cl.isController || isBusy;

    dom.actionRow.classList.toggle("hidden", !cl.isController);
    dom.memberNoteEl.classList.toggle("hidden", cl.isController);
    if (cl.isController) {
      dom.btnSaveStaged.disabled = isBusy || typeof onStageSlotEnv !== "function";
      dom.btnSaveStaged.textContent = inFlight.has(`stage:${slot}`) ? "Saving..." : "Save Staged";

      const staleCount = staleNodes.length;
      dom.btnApplySlot.classList.toggle("hidden", staleCount === 0);
      dom.btnApplySlot.disabled = staleCount === 0 || isBusy || typeof onApplySlotEnv !== "function";
      dom.btnApplySlot.textContent = inFlight.has(`apply:${slot}`)
        ? `Applying ${capitalizeSlot(slot)}...`
        : `Apply to ${capitalizeSlot(slot)} (${staleCount} stale)`;
      syncNoticeEl();
    }

    applyTeachingFooterDom(
      dom,
      computeTeachingFooterState({
        cl,
        db,
        isRemotePg,
        isLocalPg,
        hasSwitchPg: typeof onSwitchToPostgres === "function",
      })
    );
  }

  function refreshFromGetter() {
    if (destroyed) return;
    if (typeof getState === "function") {
      currentState = normalizeState(getState());
    }
    const scopeChanged = resetIfClusterScopeChanged();
    render(scopeChanged);
  }

  function updateState(nextState) {
    if (destroyed) return;
    if (nextState !== undefined) {
      currentState = normalizeState(nextState);
    } else if (typeof getState === "function") {
      currentState = normalizeState(getState());
    }
    const scopeChanged = resetIfClusterScopeChanged();
    render(scopeChanged);
  }

  function setVisible(visible) {
    if (destroyed) return;
    explicitVisible = Boolean(visible);
    if (explicitVisible && dirtyWhileHidden) {
      if (typeof getState === "function") {
        currentState = normalizeState(getState());
      }
      render(true);
    } else if (!explicitVisible) {
      dom.dbTargetDropdown.close();
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    closeAllDropdowns?.();
    dom.dbTargetDropdown.destroy();
    if (noticeTimer) {
      clearTimeout(noticeTimer);
      noticeTimer = null;
    }
    for (const timer of copyFeedbackTimers) {
      clearTimeout(timer);
    }
    copyFeedbackTimers.clear();
    clearChildren(containerEl);
  }

  render(true);

  return {
    updateState,
    setVisible,
    getSelectedSlot: () => selectedSlot,
    getRenderCount: () => renderCount,
    destroy,
  };
}
