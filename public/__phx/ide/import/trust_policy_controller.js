// External import trust policy enforcement, import/untrusted confirmation modals,
// cluster vault lock helpers, and monotonic trustStore state transitions.

import {
  TRUST_STORAGE_DEFAULT_HELP,
  TRUST_STORAGE_LOCKED_HELP,
  TRUST_STORAGE_SANDBOX_ORIGIN_HELP,
  TRUST_APIKEYS_DEFAULT_HELP,
  TRUST_APIKEYS_LOCKED_HELP,
  TRUST_APIKEYS_SANDBOX_ORIGIN_HELP,
  TRUST_VAULT_DEFAULT_HELP,
  TRUST_VAULT_LOCKED_HELP,
  TRUST_VAULT_NEEDS_STORAGE_HELP,
  TRUST_VAULT_SANDBOX_ORIGIN_HELP,
  buildRepoImportSummaryLines,
  createTrustControlsUi,
} from "./trust_controls_ui.js";

export {
  TRUST_STORAGE_DEFAULT_HELP,
  TRUST_STORAGE_LOCKED_HELP,
  TRUST_STORAGE_SANDBOX_ORIGIN_HELP,
  TRUST_APIKEYS_DEFAULT_HELP,
  TRUST_APIKEYS_LOCKED_HELP,
  TRUST_APIKEYS_SANDBOX_ORIGIN_HELP,
  TRUST_VAULT_DEFAULT_HELP,
  TRUST_VAULT_LOCKED_HELP,
  TRUST_VAULT_NEEDS_STORAGE_HELP,
  TRUST_VAULT_SANDBOX_ORIGIN_HELP,
  buildRepoImportSummaryLines,
};

export function createTrustPolicyController(ctx) {
  const storageStore = ctx.stores?.storageStore;
  const trustStore = ctx.stores?.trustStore;
  const modalManager = ctx.stores?.modalManager;
  const controls = createTrustControlsUi(ctx);

  const importModal = ctx.$("import-modal");
  const inpImportUrl = ctx.$("inp-import-url");
  const importModalError = ctx.$("import-modal-error");
  const btnImportCancel = ctx.$("btn-import-cancel");

  const untrustedImportModal = ctx.$("untrusted-import-modal");
  const untrustedImportTitle = ctx.$("untrusted-import-title");
  const untrustedImportDesc = ctx.$("untrusted-import-desc");
  const untrustedImportList = ctx.$("untrusted-import-list");
  const untrustedImportKeyNote = ctx.$("untrusted-import-key-note");
  const btnUntrustedImportCancel = ctx.$("btn-untrusted-import-cancel");
  const btnUntrustedImportConfirm = ctx.$("btn-untrusted-import-confirm");

  if (typeof ctx.state.externalImportFlowInFlight !== "boolean") {
    ctx.state.externalImportFlowInFlight = false;
  }

  const scheduleFrame = (fn) => {
    if (typeof ctx.win?.requestAnimationFrame === "function") ctx.win.requestAnimationFrame(fn);
    else if (typeof requestAnimationFrame === "function") requestAnimationFrame(fn);
    else fn();
  };

  function hasUnlockedClusterVault() {
    return Boolean(ctx.actions.hasUnlockedClusterVault?.());
  }

  async function lockAndClearClusterVault() {
    return Boolean(await ctx.actions.lockAndClearClusterVault?.());
  }

  function setImportModalError(msg) {
    if (!importModalError) return;
    if (msg) {
      importModalError.textContent = msg;
      importModalError.classList.remove("hidden");
    } else {
      importModalError.textContent = "";
      importModalError.classList.add("hidden");
    }
  }

  function openImportModal() {
    setImportModalError("");
    controls.resetTrustControls("import");
    void ctx.modules?.getExportImport?.().catch(() => {});
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened?.("import");
    importModal?.classList.remove("hidden");
    inpImportUrl?.focus();
  }

  function closeImportModal({ restoreFocus = true } = {}) {
    setImportModalError("");
    importModal?.classList.add("hidden");
    modalManager?.noteClosed?.("import", { restoreFocus });
  }

  async function applyImportTrustPolicy({
    allowStorage = false,
    allowApiKeys = false,
    allowVault = false,
    sourceLabel = "external code",
    needsPersistentReboot = false,
  } = {}) {
    const normalized = trustStore.normalizeRequestedPolicy({
      mode: allowStorage ? "trust" : "sandbox",
      allowStorage,
      allowApiKeys,
      allowVault,
    });
    const effectiveAllowStorage = normalized.effectiveAllowStorage;
    const effectiveAllowApiKeys = normalized.effectiveAllowApiKeys;
    const effectiveAllowVault = normalized.effectiveAllowVault;
    const effectivePolicy = {
      allowStorage: effectiveAllowStorage,
      allowApiKeys: effectiveAllowApiKeys,
      allowVault: effectiveAllowVault,
    };

    // 1. Always unmount any local File System Access folder and detach active private networking
    const hadMount = Boolean(ctx.state.activeMount || ctx.state.activeMountInfo);
    const mountLabel = ctx.state.activeMountInfo?.name || "/mnt/local";
    await ctx.actions.unmountLocalFolder?.({ refreshTree: false, throwOnError: true });
    if (hadMount) {
      ctx.actions.addAgentLog?.(
        "status",
        `Unmounted local folder "${mountLabel}" before importing ${sourceLabel}.`
      );
    }
    const netDetach = ctx.actions.detachPrivateNetworking?.({
      clearSaved: effectiveAllowStorage,
    });
    if (netDetach?.hadActive) {
      ctx.actions.addAgentLog?.(
        "status",
        `Disconnected private networking before importing ${sourceLabel}.`
      );
    }

    // 2. Enforce Vault isolation whenever allowVault is false (or storage is detached)
    if (!effectiveAllowVault) {
      trustStore.taintSession();
      await ctx.actions.stopP2pShare?.({ closeModal: true });
      ctx.actions.clearTabShareClusterIds?.();
      const hadClusterVault = await lockAndClearClusterVault();
      ctx.actions.setP2pApprovalMode?.("approval");
      if (hadClusterVault) {
        ctx.actions.addAgentLog?.(
          "status",
          "Locked cluster vault and cleared in-memory cluster keys before applying external import."
        );
      }
    }

    // 3. Enforce monotonic AI API key isolation and detach llmProxy whenever allowApiKeys is false
    if (!effectiveAllowApiKeys) {
      trustStore.lockApiKeys();
      ctx.actions.detachLlmProxy?.();
      const hadKeys = Boolean(ctx.actions.hasInMemoryApiKeys?.());
      ctx.actions.clearAllInMemoryApiKeys?.();
      if (hadKeys) {
        ctx.actions.addAgentLog?.(
          "status",
          "Cleared in-memory AI API keys before applying external import. Reload this tab before re-entering API keys."
        );
      }
    }

    // 4. Enforce hard block-device sandbox isolation whenever allowStorage is false
    if (!effectiveAllowStorage) {
      trustStore.lockSandboxStorage();
      ctx.actions.detachLlmProxy?.();
      ctx.actions.closeDbConfirmModal?.({ restoreFocus: false });
      ctx.actions.closeDbResetModal?.({ restoreFocus: false });
      ctx.$("mount-modal")?.classList.add("hidden");
      storageStore.patch({
        opfsHeldByOtherTab: false,
        opfsUnavailableInSession: false,
        tempBannerDismissed: false,
      });

      const stBefore = storageStore.getState();
      const needsSandboxReboot = Boolean(
        stBefore.vmDataDiskPersistent || stBefore.opfsMountedInVm || !ctx.state.vm || netDetach?.needsVmReboot
      );
      if (needsSandboxReboot) {
        ctx.actions.addAgentLog?.(
          "status",
          `Restarting into an isolated temporary VM before importing ${sourceLabel}...`
        );
        const beforeGen = ctx.state.bootGen;
        await ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
          forceTemporary: true,
          skipDirtyConfirm: true,
        });
        if (
          !ctx.state.vm ||
          ctx.state.lastSuccessfulBootGen !== ctx.state.bootGen ||
          ctx.state.bootGen <= beforeGen
        ) {
          ctx.actions.releaseOpfsLock?.();
          ctx.actions.syncStorageBadge?.();
          ctx.actions.showTempStorageBanner?.("sandbox");
          return { ok: false, aborted: true, activeGen: ctx.state.bootGen, policy: effectivePolicy };
        }
      } else {
        ctx.actions.releaseOpfsLock?.();
      }

      ctx.actions.syncStorageBadge?.();
      ctx.actions.showTempStorageBanner?.("sandbox");

      // Verify persistent OPFS and private networking are detached before writing or executing imported files
      const stAfter = storageStore.getState();
      if (
        !ctx.state.vm ||
        stAfter.vmDataDiskPersistent ||
        stAfter.opfsMountedInVm ||
        ctx.actions.hasActivePrivateNetworking?.()
      ) {
        throw new Error(
          "Isolated sandbox verification failed because persistent storage or private networking remained attached"
        );
      }
      return { ok: true, activeGen: ctx.state.bootGen, policy: effectivePolicy };
    }

    // 5. Trusted storage path, reboot cleanly when cold URL boot started sterile or prior VM had private networking
    let persistentFallbackWarning = null;
    const stNow = storageStore.getState();
    const needsCleanTrustedReboot = Boolean(
      (needsPersistentReboot && (!ctx.state.vm || !stNow.vmDataDiskPersistent)) ||
      netDetach?.needsVmReboot
    );
    if (needsCleanTrustedReboot) {
      ctx.actions.addAgentLog?.(
        "status",
        netDetach?.needsVmReboot
          ? `Restarting VM without private networking before importing ${sourceLabel}...`
          : `Mounting persistent workspace before importing ${sourceLabel}...`
      );
      const beforeGen = ctx.state.bootGen;
      await ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
        forceTemporary: false,
        skipDirtyConfirm: true,
      });
      if (
        !ctx.state.vm ||
        ctx.state.lastSuccessfulBootGen !== ctx.state.bootGen ||
        ctx.state.bootGen <= beforeGen
      ) {
        return { ok: false, aborted: true, activeGen: ctx.state.bootGen, policy: effectivePolicy };
      }
    }

    const stFinal = storageStore.getState();
    if (effectiveAllowStorage && !stFinal.vmDataDiskPersistent) {
      persistentFallbackWarning = stFinal.opfsHeldByOtherTab
        ? "Workspace storage is in use by another tab. Imported into temporary memory instead."
        : "Persistent browser storage is unavailable in this session. Imported into temporary memory instead.";
      ctx.actions.addAgentLog?.("status", persistentFallbackWarning);
      ctx.actions.setSaveMetric?.(persistentFallbackWarning, "pending");
    }

    return {
      ok: true,
      activeGen: ctx.state.bootGen,
      policy: effectivePolicy,
      warning: persistentFallbackWarning,
    };
  }

  function showUntrustedImportConfirmation({
    title,
    desc,
    summaryLines,
    onConfirm,
    myGen,
    sourceLabel = "external code",
    isColdUrlBoot = false,
  }) {
    const trust = trustStore.getState();
    trustStore.setPendingExternalImport({
      onConfirm,
      myGen,
      sourceLabel,
      isColdUrlBoot: Boolean(isColdUrlBoot || trust.pendingColdExternalUrlBoot),
    });
    if (untrustedImportTitle) untrustedImportTitle.textContent = title;
    if (untrustedImportDesc) untrustedImportDesc.textContent = desc;
    if (untrustedImportList) untrustedImportList.textContent = summaryLines.join("\n");
    if (untrustedImportKeyNote) {
      if (ctx.state.activeMountInfo) {
        const info = ctx.state.activeMountInfo;
        untrustedImportKeyNote.textContent = `Mounted local folder "${info.name}" (${info.readOnly ? "RO" : "RW"}) at /mnt/local will be unmounted before applying this import.`;
        untrustedImportKeyNote.classList.remove("hidden");
      } else {
        untrustedImportKeyNote.textContent = "";
        untrustedImportKeyNote.classList.add("hidden");
      }
    }
    controls.resetTrustControls("untrusted");
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened?.("untrustedImport");
    untrustedImportModal?.classList.remove("hidden");
    scheduleFrame(() => {
      const refs = controls.getTrustControlRefs("untrusted");
      (refs.sandboxRadio || btnUntrustedImportConfirm)?.focus();
    });
  }

  function cancelUntrustedImport({ restoreFocus = true } = {}) {
    const trust = trustStore.getState();
    const wasColdUrlBoot = Boolean(
      trust.pendingExternalImport?.isColdUrlBoot || trust.pendingColdExternalUrlBoot
    );
    trustStore.setExternalImportHandled(true);
    trustStore.setPendingExternalImport(null);
    trustStore.setPendingColdExternalUrlBoot(false);
    untrustedImportModal?.classList.add("hidden");
    if (untrustedImportKeyNote) {
      untrustedImportKeyNote.textContent = "";
      untrustedImportKeyNote.classList.add("hidden");
    }
    modalManager?.noteClosed?.("untrustedImport", { restoreFocus });
    ctx.actions.stripExternalImportUrlParams?.();
    ctx.actions.addAgentLog?.("status", "Cancelled external code import.");
    if (wasColdUrlBoot && !trustStore.isSandboxLocked() && ctx.state.manifest) {
      void ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
        forceTemporary: false,
        skipDirtyConfirm: true,
      });
    }
  }

  async function confirmUntrustedImport() {
    if (ctx.state.externalImportFlowInFlight) return;
    const trust = trustStore.getState();
    const pending = trust.pendingExternalImport;
    const policy = controls.readTrustPolicyFromControls("untrusted");
    const wasColdUrlBoot = Boolean(
      pending?.isColdUrlBoot || trust.pendingColdExternalUrlBoot
    );

    if (policy.mode === "sandbox" || !policy.allowStorage) {
      const sandboxUrl = controls.buildDedicatedSandboxUrlFromCurrentLocation(ctx.win?.location);
      if (sandboxUrl) {
        trustStore.setExternalImportHandled(true);
        trustStore.setPendingExternalImport(null);
        trustStore.setPendingColdExternalUrlBoot(false);
        untrustedImportModal?.classList.add("hidden");
        modalManager?.noteClosed?.("untrustedImport", { restoreFocus: false });
        ctx.win?.location?.replace(sandboxUrl);
        return;
      }
    }

    trustStore.setExternalImportHandled(true);
    trustStore.setPendingExternalImport(null);
    trustStore.setPendingColdExternalUrlBoot(false);
    untrustedImportModal?.classList.add("hidden");
    if (untrustedImportKeyNote) {
      untrustedImportKeyNote.textContent = "";
      untrustedImportKeyNote.classList.add("hidden");
    }
    modalManager?.noteClosed?.("untrustedImport", { restoreFocus: false });
    if (!pending || pending.myGen !== ctx.state.bootGen) return;

    ctx.state.externalImportFlowInFlight = true;
    try {
      const st = storageStore.getState();
      const policyRes = await applyImportTrustPolicy({
        ...policy,
        sourceLabel: pending.sourceLabel || "external code",
        needsPersistentReboot: Boolean(
          wasColdUrlBoot &&
            policy.allowStorage &&
            !st.vmDataDiskPersistent &&
            !trustStore.isSandboxLocked()
        ),
      });
      if (!policyRes.ok) {
        ctx.actions.addAgentLog?.("status", "External import cancelled during workspace switch.");
        return;
      }
      await pending.onConfirm(policyRes.activeGen, policyRes.policy);
    } catch (err) {
      ctx.actions.addAgentLog?.("error", `External import failed (${err.message})`);
    } finally {
      ctx.state.externalImportFlowInFlight = false;
    }
  }

  function requestRepoImportConfirmation(spec, { title, desc, myGen, isColdUrlBoot = false }) {
    showUntrustedImportConfirmation({
      title,
      desc,
      summaryLines: buildRepoImportSummaryLines(spec),
      sourceLabel: spec.displayLabel,
      myGen,
      isColdUrlBoot,
      onConfirm: async (activeGen, policy) => {
        await ctx.modules.waitForOpfsWorkspaceReady(activeGen);
        if (ctx.state.currentOpfsWorkspaceGen === activeGen && ctx.state.currentOpfsWorkspaceTask) {
          await ctx.state.currentOpfsWorkspaceTask.catch(() => {});
        }
        if (activeGen !== ctx.state.bootGen || !ctx.state.vm) return;
        await ctx.actions.importGitRepository?.(spec, activeGen, policy);
      },
    });
  }

  if (modalManager && !modalManager.getRegisteredIds?.().includes("untrustedImport")) {
    modalManager.registerModal("untrustedImport", {
      el: untrustedImportModal,
      close: ({ restoreFocus = true } = {}) => {
        if (restoreFocus) cancelUntrustedImport({ restoreFocus: true });
        else {
          trustStore.setPendingExternalImport(null);
          untrustedImportModal?.classList.add("hidden");
          if (untrustedImportKeyNote) {
            untrustedImportKeyNote.textContent = "";
            untrustedImportKeyNote.classList.add("hidden");
          }
        }
      },
      closeOnVmTeardown: true,
    });
  }

  if (modalManager && !modalManager.getRegisteredIds?.().includes("import")) {
    modalManager.registerModal("import", {
      el: importModal,
      close: (opts) => closeImportModal(opts),
      closeOnVmTeardown: true,
    });
  }

  controls.bindTrustControls("import");
  controls.bindTrustControls("untrusted");

  btnUntrustedImportCancel?.addEventListener("click", () => cancelUntrustedImport());
  btnUntrustedImportConfirm?.addEventListener("click", () => {
    void confirmUntrustedImport();
  });
  btnImportCancel?.addEventListener("click", () => closeImportModal());

  const controller = {
    ...controls,
    setImportModalError,
    openImportModal,
    closeImportModal,
    applyImportTrustPolicy,
    showUntrustedImportConfirmation,
    cancelUntrustedImport,
    confirmUntrustedImport,
    buildRepoImportSummaryLines,
    requestRepoImportConfirmation,
  };

  ctx.register(controller);
  return controller;
}
