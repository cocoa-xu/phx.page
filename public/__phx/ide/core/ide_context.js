// Central IDE runtime context wiring single-source-of-truth stores, lazy module
// loaders, DOM lookup helper, and cross-controller action dispatch with zero
// top-level DOM/storage I/O and zero circular imports.

export const DEFAULT_IDE_TITLE = "phx.page | Browser Sandbox for Phoenix";
const REDUNDANT_TITLE_PREFIX_RE = /^phx\.page(?:\s*[|\u00b7:\-\u2013\u2014]\s*|\s+|$)/i;

export function applyIosNoAutozoomViewport(
  doc = typeof document !== "undefined" ? document : null,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null
) {
  if (!doc || !nav) return false;
  const ua = String(nav.userAgent || "");
  const isIos =
    (/iPad|iPhone|iPod/.test(ua) ||
      (nav.platform === "MacIntel" && (nav.maxTouchPoints || 0) > 1)) &&
    !(win && win.MSStream);
  if (!isIos) return false;
  const meta = doc.querySelector('meta[name="viewport"]');
  if (!meta) return false;
  const current = String(meta.getAttribute("content") || "").trim();
  if (/(?:^|,\s*)maximum-scale\s*=/i.test(current)) return true;
  const next = current
    ? `${current}, maximum-scale=1.0`
    : "width=device-width, initial-scale=1.0, viewport-fit=cover, maximum-scale=1.0";
  meta.setAttribute("content", next);
  return true;
}

export function sanitizeGuestTitle(rawTitle) {
  if (typeof rawTitle !== "string") return "";
  const cleaned = rawTitle
    .replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "";
  const stripped = cleaned.replace(REDUNDANT_TITLE_PREFIX_RE, "").trim();
  if (!stripped) return "";
  const chars = Array.from(stripped);
  return chars.length > 80 ? chars.slice(0, 80).join("").trimEnd() : stripped;
}

export function createIdeContext({
  runtimeEnv,
  storageStore,
  trustStore,
  dbStore,
  fileBus,
  modalManager,
  createKernel = null,
  bridge = null,
  doc = typeof document !== "undefined" ? document : null,
  win = typeof window !== "undefined" ? window : null,
  nav = typeof navigator !== "undefined" ? navigator : null,
} = {}) {
  const tabInstanceId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `tab_${Math.random().toString(36).slice(2, 12)}_${Date.now().toString(36)}`;

  const state = {
    vm: null,
    llmProxy: null,
    pkgProxy: null,
    manifest: null,
    activeMount: null,
    activeMountInfo: null,
    bootGen: 0,
    lastSuccessfulBootGen: 0,
    bootAbortController: null,
    activeTeardownPromise: null,
    teardownVm: null,
    vmStopPromise: null,
    stoppedStaleVms: new WeakSet(),
    activeVmState: null,
    currentOpfsWorkspaceTask: Promise.resolve(),
    currentOpfsWorkspaceGen: 0,
    currentOpfsInitOnlyPromise: Promise.resolve(),
    currentOpfsInitOnlyGen: 0,
    opfsWorkspaceInitDone: false,
    opfsWorkspaceInitSettled: false,
    currentSessionSecretKeyBase: "",
    currentActiveSnapFileName: null,
    currentPresetKey: win?.crossOriginIsolated ? "4c-1g" : "1c-1g",
    activeBootedPresetKey: null,
    phoenixServerState: "starting",
    phoenixRestartInFlightGen: 0,
    queuedPhoenixRestart: null,
    templateSwitchInFlightGen: 0,
    repoImportInFlightGen: 0,
    dbActionInFlightGen: 0,
    pgActionInFlightGen: 0,
    bridge,
    dock: null,
    lastActivePanelId: "preview",
    pendingReopenFilePaths: null,
    previewInitialLoadGen: 0,
    debuggerLoadedGen: 0,
    debuggerLazyTimer: null,
    workbenchInstance: null,
    annotatorInstance: null,
    pendingAnnotMode: null,
    tidewaveInstance: null,
    ldBridgeInstance: null,
    expertLspInstance: null,
    cdpManagerInstance: null,
    workspaceDbInstance: null,
    workspaceDbGen: 0,
    workspaceDbVm: null,
    dbViewerInstance: null,
    dbViewerFirstRefreshDone: false,
    dbViewerDeferredRefreshGen: 0,
    envPanelInstance: null,
    clusterManagerInstance: null,
    clusterConsoleInstance: null,
    clusterJoinDialogInstance: null,
    mcpHostInstance: null,
    networkControllerInstance: null,
    networkModalInstance: null,
    p2pRenderQrSvg: null,
    p2pCancelGen: 0,
    terminalSessions: new Map(),
    nextTerminalNum: 1,
    attachedCdpShot: null,
    cdpConsentGranted: false,
    ldContexts: [],
    nextLdCtxId: 1,
    knownPermanentClusterCount: -1,
    knownVaultWasEncryptedIdb: false,
    lastStorageResilienceState: null,
    currentProvider: "anthropic",
    customProfiles: [],
    apiKeysByProvider: Object.create(null),
    providerModels: Object.create(null),
    providerCustomUrls: Object.create(null),
    providerCustomFormats: Object.create(null),
    providerReasoning: Object.create(null),
    agentTurnInFlight: false,
    agentAbortController: null,
    agentTurnSeq: 0,
    providerDropdown: null,
    modelDropdown: null,
    reasoningDropdown: null,
    presetDropdown: null,
    exportDropdown: null,
    exportDropdownOpen: false,
    projectMenuDropdown: null,
    mobileActiveMode: "desktop",
    mobileExplorerOpen: false,
    mobileToolsSheetOpen: false,
    mobileMenuSheetOpen: false,
    mobilePanePickerOpen: false,
    mobileAiOptionsSheetOpen: false,
    liveQrHoverOpen: false,
    vmFileOps: null,
  };

  const actions = Object.create(null);

  function $(id) {
    return doc ? doc.getElementById(id) : null;
  }

  function register(map) {
    if (!map || typeof map !== "object") return;
    Object.assign(actions, map);
  }

  function isPersistentOpfsActive() {
    const trust = trustStore.getState();
    return storageStore.isPersistentOpfsActive({
      isDedicatedSandboxOrigin: Boolean(runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN),
      sandboxStorageLocked: Boolean(trust.sandboxStorageLocked),
    });
  }

  function isSandboxLocked() {
    return trustStore.isSandboxLocked();
  }

  function isApiKeysLocked() {
    return trustStore.isApiKeysLocked();
  }

  function isMcpDevActive() {
    const ms = state.mcpHostInstance?.getState?.();
    return Boolean(ms?.dispatcher?.effectiveScopes?.dev);
  }

  function isLlmProxyDisabled() {
    return trustStore.isLlmProxyDisabled() || isMcpDevActive();
  }

  const ctx = {
    tabInstanceId,
    doc,
    win,
    nav,
    $,
    createKernel,
    stores: {
      runtimeEnv,
      storageStore,
      trustStore,
      dbStore,
      fileBus,
      modalManager,
    },
    state,
    actions,
    modules: null,
    register,
    isPersistentOpfsActive,
    isSandboxLocked,
    isApiKeysLocked,
    isMcpDevActive,
    isLlmProxyDisabled,
  };

  return ctx;
}
