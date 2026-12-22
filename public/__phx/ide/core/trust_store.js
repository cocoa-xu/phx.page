// Monotonic workspace trust and sandbox isolation store.
// Once sandboxStorageLocked, sessionTaintedByUntrustedImport, or
// apiKeysLockedByUntrusted is set in a tab, it can never be escalated back to
// trusted without reloading into a clean session.
import { getOriginHostLabel } from "./runtime_env.js";

export function createTrustStore({
  isDedicatedSandboxOrigin = false,
  configuredPrimaryOrigin = "https://phx.page",
} = {}) {
  const dedicated = Boolean(isDedicatedSandboxOrigin);
  const state = {
    sandboxStorageLocked: dedicated,
    sessionTaintedByUntrustedImport: dedicated,
    apiKeysLockedByUntrusted: dedicated,
    pendingColdExternalUrlBoot: false,
    pendingExternalImport: null,
    externalImportHandled: false,
  };

  const listeners = new Set();

  function emit() {
    const snap = getState();
    for (const fn of listeners) {
      try {
        fn(snap);
      } catch {}
    }
  }

  function getState() {
    return { ...state };
  }

  function lockSandboxStorage() {
    if (state.sandboxStorageLocked) return getState();
    state.sandboxStorageLocked = true;
    emit();
    return getState();
  }

  function taintSession() {
    if (state.sessionTaintedByUntrustedImport) return getState();
    state.sessionTaintedByUntrustedImport = true;
    emit();
    return getState();
  }

  function lockApiKeys() {
    if (state.apiKeysLockedByUntrusted) return getState();
    state.apiKeysLockedByUntrusted = true;
    emit();
    return getState();
  }

  function setPendingColdExternalUrlBoot(val) {
    const next = Boolean(val);
    if (state.pendingColdExternalUrlBoot === next) return getState();
    state.pendingColdExternalUrlBoot = next;
    emit();
    return getState();
  }

  function setPendingExternalImport(val) {
    state.pendingExternalImport = val ?? null;
    emit();
    return getState();
  }

  function setExternalImportHandled(val) {
    const next = Boolean(val);
    if (state.externalImportHandled === next) return getState();
    state.externalImportHandled = next;
    emit();
    return getState();
  }

  function isSandboxLocked() {
    return Boolean(dedicated || state.sandboxStorageLocked);
  }

  function isApiKeysLocked() {
    return Boolean(dedicated || state.sandboxStorageLocked || state.apiKeysLockedByUntrusted);
  }

  function isLlmProxyDisabled() {
    return isApiKeysLocked();
  }

  function normalizeRequestedPolicy({ mode = "sandbox", allowStorage = false, allowApiKeys = false, allowVault = false } = {}) {
    const requestedTrust = mode === "trust" && !dedicated;
    const effectiveAllowStorage = Boolean(requestedTrust && allowStorage && !state.sandboxStorageLocked);
    const effectiveAllowApiKeys = Boolean(
      effectiveAllowStorage && allowApiKeys && !state.apiKeysLockedByUntrusted
    );
    const effectiveAllowVault = Boolean(
      effectiveAllowStorage && allowVault && !state.sessionTaintedByUntrustedImport
    );
    return {
      mode: effectiveAllowStorage ? "trust" : "sandbox",
      effectiveAllowStorage,
      effectiveAllowApiKeys,
      effectiveAllowVault,
    };
  }

  function getApiKeysLockedErrorMessage() {
    if (dedicated) {
      const primaryHost = getOriginHostLabel(configuredPrimaryOrigin, "phx.page");
      return `API keys are disabled in the isolated sandbox origin. Open your workspace on ${primaryHost} to use AI keys.`;
    }
    return "API keys are locked after an untrusted import. Reload this tab before entering AI API keys.";
  }

  function getSandboxUiCopy() {
    if (dedicated) {
      const primaryHost = getOriginHostLabel(configuredPrimaryOrigin, "phx.page");
      const text = `Isolated sandbox origin. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed.`;
      return {
        bannerText: text,
        buttonText: "Open my workspace",
        badgeTooltip: text,
        storageSub: "Isolated sandbox origin",
        mountLockedTitle: "Local folder mounting is disabled in the isolated sandbox origin",
      };
    }
    const lockedItems = ["saved projects", "databases"];
    if (isApiKeysLocked()) lockedItems.push("API keys");
    if (state.sessionTaintedByUntrustedImport) lockedItems.push("browser vault");
    const joined =
      lockedItems.length <= 2
        ? lockedItems.join(" and ")
        : `${lockedItems.slice(0, -1).join(", ")}, and ${lockedItems[lockedItems.length - 1]}`;
    const text = `Isolated sandbox mode. External code cannot access your ${joined} in this tab.`;
    return {
      bannerText: text,
      buttonText: "Reload into my workspace",
      badgeTooltip: text,
      storageSub: "Isolated temporary VM",
      mountLockedTitle: "Reload this tab to leave isolated sandbox mode before mounting a local folder",
    };
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  return {
    getState,
    lockSandboxStorage,
    taintSession,
    lockApiKeys,
    setPendingColdExternalUrlBoot,
    setPendingExternalImport,
    setExternalImportHandled,
    isSandboxLocked,
    isApiKeysLocked,
    isLlmProxyDisabled,
    normalizeRequestedPolicy,
    getApiKeysLockedErrorMessage,
    getSandboxUiCopy,
    subscribe,
  };
}
