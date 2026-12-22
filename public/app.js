import { createKernel } from "/unkernel/dist/web.mjs";
import { createMultiPortBridge } from "/bridge.js";
import { createDropdown, closeAllDropdowns } from "/ui_dropdown.js";
import {
  createDockLayout,
  DEFAULT_DOCK_STORAGE_KEY,
  MIN_SIDEBAR_RATIO,
  MAX_SIDEBAR_RATIO,
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "/dock_layout.js";
import { attachPkgProxy } from "/pkg_proxy.js";
import {
  attachLlmProxy,
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  DEFAULT_FORMAT_BY_PROVIDER,
  BUILTIN_AI_PROVIDERS,
  AI_PROFILES_STORAGE_KEY,
  MAX_CUSTOM_PROFILES,
  CUSTOM_PROFILE_TEMPLATES,
  isBuiltinProviderId,
  isCustomProfileId,
  sanitizeProfileName,
  sanitizeModelId,
  makeUniqueCustomProfileId,
  getModelsForProfile,
  formatProfileEndpointSub,
  shouldOpenAdvancedProtocol,
  sanitizeAiProfilesState,
  serializeAiProfilesState,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  getReasoningWireHint,
  validateEndpointUrl,
  resolveEndpointUrl,
} from "./llm_bridge.js";
import {
  normalizePreviewRouteInput,
  formatPreviewLocalUrl,
  extractSafePreviewPath,
  createPreviewHistory,
} from "./preview_nav.js";
import {
  MAX_SYNC_FILE_BYTES,
  isSyncablePath,
  validateBatch,
  classifyPostApply,
  shouldMigrate,
  buildManifestScanCommand,
  parseManifestScanOutput,
  buildGuestPathGuardSh as buildCodeSyncGuestPathGuardSh,
  applyOpfsGuardAfterCodeSync,
} from "./cluster_code_sync.js";
import {
  createSha256,
  getCachedSnapPath,
  writeCachedSnap,
  writeCachedSnapStream,
  removeCachedSnap,
  isOpfsSnapCacheSupported,
  hasKwsnMagic,
  makeSnapCacheFileName,
  formatStorageQuota,
  formatStorageBytes,
  getStorageResilienceState,
  requestStoragePersistence,
  shouldShowSafariStorageTip,
  dismissSafariStorageTip,
  pruneOpfsSnapshotCache,
  isTier1APressure,
  isTier3Pressure,
} from "/opfs_snap_cache.js";

const RUNTIME_CFG = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
const MANIFEST_URL =
  typeof RUNTIME_CFG.manifestUrl === "string" && RUNTIME_CFG.manifestUrl.trim()
    ? RUNTIME_CFG.manifestUrl.trim()
    : "/dist/manifest.json";
const MANIFEST_BASE_URL = new URL(MANIFEST_URL, window.location.href);
const P2P_SIGNAL_URL =
  typeof RUNTIME_CFG.signalUrl === "string" && RUNTIME_CFG.signalUrl.trim()
    ? RUNTIME_CFG.signalUrl.trim()
    : `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/__signal`;
const P2P_SHARE_ORIGIN =
  typeof RUNTIME_CFG.shareOrigin === "string" && RUNTIME_CFG.shareOrigin.trim()
    ? RUNTIME_CFG.shareOrigin.trim().replace(/\/+$/, "")
    : window.location.origin;
const CLUSTER_SHARE_BASE_HOST =
  typeof RUNTIME_CFG.clusterShareBaseHost === "string" && RUNTIME_CFG.clusterShareBaseHost.trim()
    ? RUNTIME_CFG.clusterShareBaseHost.trim().toLowerCase()
    : "";
const PKG_MIRROR_BASE =
  typeof RUNTIME_CFG.pkgMirrorBase === "string" && RUNTIME_CFG.pkgMirrorBase.trim()
    ? RUNTIME_CFG.pkgMirrorBase.trim().replace(/\/+$/, "")
    : "/__pkg";
const GIT_MIRROR_BASE =
  typeof RUNTIME_CFG.gitMirrorBase === "string" && RUNTIME_CFG.gitMirrorBase.trim()
    ? RUNTIME_CFG.gitMirrorBase.trim().replace(/\/+$/, "")
    : /\/__pkg$/.test(PKG_MIRROR_BASE)
      ? PKG_MIRROR_BASE.replace(/\/__pkg$/, "/__git")
      : "/__git";

function normalizeHttpsOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

const CURRENT_HOST = String(window.location?.hostname || "").trim().toLowerCase();
const IS_LOCAL_DEV_HOST =
  CURRENT_HOST === "localhost" || CURRENT_HOST === "127.0.0.1" || CURRENT_HOST === "[::1]";
const IS_DEDICATED_SANDBOX_ORIGIN = Boolean(
  RUNTIME_CFG.isSandboxOrigin === true || /^sandbox(?:-staging)?\.phx\.page$/i.test(CURRENT_HOST)
);
const CONFIGURED_SANDBOX_ORIGIN = IS_LOCAL_DEV_HOST
  ? null
  : normalizeHttpsOrigin(RUNTIME_CFG.sandboxOrigin) ||
    (CURRENT_HOST === "staging.phx.page"
      ? "https://sandbox-staging.phx.page"
      : CURRENT_HOST === "phx.page"
        ? "https://sandbox.phx.page"
        : null);
const CONFIGURED_PRIMARY_ORIGIN =
  normalizeHttpsOrigin(RUNTIME_CFG.primaryOrigin) ||
  (CURRENT_HOST === "sandbox-staging.phx.page" || CURRENT_HOST === "staging.phx.page"
    ? "https://staging.phx.page"
    : "https://phx.page");

function getCrossOriginSandboxBase() {
  if (IS_DEDICATED_SANDBOX_ORIGIN) return null;
  if (!CONFIGURED_SANDBOX_ORIGIN) return null;
  if (CONFIGURED_SANDBOX_ORIGIN === window.location.origin) return null;
  return CONFIGURED_SANDBOX_ORIGIN;
}

function getOriginHostLabel(origin, fallback = "phx.page") {
  try {
    return new URL(origin).hostname || fallback;
  } catch {
    return fallback;
  }
}

// Scrub residual browser storage on dedicated sandbox origin boot so sequential tabs share zero state
if (IS_DEDICATED_SANDBOX_ORIGIN) {
  try {
    window.localStorage.clear();
  } catch {}
  try {
    const swReloadGuard = window.sessionStorage.getItem("phx_sw_claim_reload_ts");
    window.sessionStorage.clear();
    if (swReloadGuard !== null) {
      window.sessionStorage.setItem("phx_sw_claim_reload_ts", swReloadGuard);
    }
  } catch {}
}

function resolveManifestAssetUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return rawUrl;
  try {
    const resolved = new URL(rawUrl, MANIFEST_BASE_URL);
    if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
      return null;
    }
    if (
      resolved.origin !== window.location.origin &&
      resolved.origin !== MANIFEST_BASE_URL.origin
    ) {
      return null;
    }
    if (resolved.origin === window.location.origin) {
      return resolved.pathname + resolved.search + resolved.hash;
    }
    return resolved.href;
  } catch {
    return null;
  }
}

function assetFetchInit(url, extra = {}) {
  return {
    credentials: "same-origin",
    ...extra,
  };
}

function normalizeManifestUrls(raw) {
  if (!raw || typeof raw !== "object") return raw;
  if (raw.kernels && typeof raw.kernels === "object") {
    for (const k of Object.values(raw.kernels)) {
      if (k && typeof k.url === "string") k.url = resolveManifestAssetUrl(k.url);
    }
  }
  if (raw.images && typeof raw.images === "object") {
    for (const img of Object.values(raw.images)) {
      if (img && typeof img.url === "string") img.url = resolveManifestAssetUrl(img.url);
    }
  }
  if (raw.presets && typeof raw.presets === "object") {
    for (const p of Object.values(raw.presets)) {
      if (!p || typeof p !== "object") continue;
      if (typeof p.url === "string") p.url = resolveManifestAssetUrl(p.url);
      if (typeof p.rawUrl === "string") p.rawUrl = resolveManifestAssetUrl(p.rawUrl);
      if (p.postgres && typeof p.postgres === "object") {
        if (typeof p.postgres.url === "string") {
          p.postgres.url = resolveManifestAssetUrl(p.postgres.url);
        }
        if (typeof p.postgres.rawUrl === "string") {
          p.postgres.rawUrl = resolveManifestAssetUrl(p.postgres.rawUrl);
        }
      }
    }
  }
  if (raw.cdpHeadless && typeof raw.cdpHeadless.url === "string") {
    raw.cdpHeadless.url = resolveManifestAssetUrl(raw.cdpHeadless.url);
  }
  if (raw.postgres && typeof raw.postgres.url === "string") {
    raw.postgres.url = resolveManifestAssetUrl(raw.postgres.url);
  }
  return raw;
}

function readPref(key) {
  if (IS_DEDICATED_SANDBOX_ORIGIN) return null;
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writePref(key, val) {
  if (IS_DEDICATED_SANDBOX_ORIGIN) return false;
  try {
    window.localStorage.setItem(key, String(val));
    return true;
  } catch {
    return false;
  }
}

function removePref(key) {
  if (IS_DEDICATED_SANDBOX_ORIGIN) return false;
  try {
    window.localStorage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}

const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";
const CODE_FONT_SIZE_STEPS = [10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20];
const DEFAULT_CODE_FONT_SIZE = 12.5;

function normalizeCodeFontSizePref(raw) {
  const parsed = raw !== null && raw !== undefined && raw !== "" ? Number(raw) : NaN;
  if (!Number.isFinite(parsed)) return DEFAULT_CODE_FONT_SIZE;
  const minStep = CODE_FONT_SIZE_STEPS[0];
  const maxStep = CODE_FONT_SIZE_STEPS[CODE_FONT_SIZE_STEPS.length - 1];
  const clamped = Math.max(minStep, Math.min(maxStep, parsed));
  return CODE_FONT_SIZE_STEPS.reduce(
    (best, step) => (Math.abs(step - clamped) < Math.abs(best - clamped) ? step : best),
    minStep
  );
}

function applySavedCodeFontSize(doc = typeof document !== "undefined" ? document : null) {
  const size = normalizeCodeFontSizePref(readPref(CODE_FONT_SIZE_STORAGE_KEY));
  doc?.documentElement?.style?.setProperty("--code-font-size", `${size}px`);
  return size;
}

function applyIosNoAutozoomViewport(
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

applyIosNoAutozoomViewport();
applySavedCodeFontSize();

const $ = (id) => document.getElementById(id);

const vmStatusEl = $("vm-status");
const vmStatusTextEl = $("vm-status-text");
const machineControlEl = $("machine-control");
const btnMachineControl = $("btn-machine-control");
const machinePopoverEl = $("machine-popover");
const machinePresetLabelEl = $("machine-preset-label");
const machineMountDotEl = $("machine-mount-dot");
const mpStatusDotEl = $("mp-status-dot");
const machineTelemetryEl = $("machine-telemetry");
const presetSegmentedEl = $("preset-segmented");
const mpPresetDescEl = $("mp-preset-desc");
const btnOpenAiSettings = $("btn-open-ai-settings");
const mpAiMetaEl = $("mp-ai-meta");
const btnResetLayout = $("btn-reset-layout");
const mpPanelsGrid = $("mp-panels-grid");
const btnMpTerminalChip = $("btn-mp-terminal-chip");
const mpPortsRowEl = $("mp-ports-row");
const storageBadgeEl = $("storage-badge");
const storagePill = $("storage-pill");
const storageLabel = $("storage-label");
const storageSub = $("storage-sub");
const btnStorageClaim = $("btn-storage-claim");
const btnMountLocal = $("btn-mount-local");
const btnUnmountLocal = $("btn-unmount-local");
const storageResilienceRowEl = $("storage-resilience-row");
const storagePersistBadgeEl = $("storage-persist-badge");
const storageQuotaTextEl = $("storage-quota-text");
const btnStorageProtect = $("btn-storage-protect");
const btnStorageFreeCache = $("btn-storage-free-cache");
const storagePressureWarnEl = $("storage-pressure-warn");
const btnStorageWarnZip = $("btn-storage-warn-zip");
const storageSafariNoteEl = $("storage-safari-note");
const btnStorageSafariZip = $("btn-storage-safari-zip");
const safariStorageBannerEl = $("safari-storage-banner");
const btnSafariTipZip = $("btn-safari-tip-zip");
const btnSafariTipDismiss = $("btn-safari-tip-dismiss");
const btnToggleSidebar = $("btn-toggle-sidebar");
const btnShortcuts = $("btn-shortcuts");
const btnMobileMoreMenu = $("btn-mobile-more-menu");
const mpMobileLayoutTile = $("mp-mobile-layout-tile");
const mpLayoutSegmentedEl = $("mp-layout-segmented");
const btnMpMobileLayout = $("btn-mp-mobile-layout");
const btnMobileCloseExplorer = $("btn-mobile-close-explorer");
const mobileTabbarEl = $("mobile-tabbar");
const mobileTabPreviewBtn = $("mobile-tab-preview");
const mobileTabCodeBtn = $("mobile-tab-code");
const mobileTabMoreBtn = $("mobile-tab-more");
const mobileTabMoreDot = $("mobile-tab-more-dot");
const mobileSheetBackdropEl = $("mobile-sheet-backdrop");
const mobileToolsSheetEl = $("mobile-tools-sheet");
const btnMobileToolsClose = $("btn-mobile-tools-close");
const mobileToolsListEl = $("mobile-tools-list");
const mobileMenuSheetEl = $("mobile-menu-sheet");
const btnMobileMenuClose = $("btn-mobile-menu-close");
const mobileLayoutSegmentedEl = $("mobile-layout-segmented");
const btnMobileMenuCluster = $("btn-mobile-menu-cluster");
const btnMobileMenuMachine = $("btn-mobile-menu-machine");
const btnMobileMenuImport = $("btn-mobile-menu-import");
const btnMobileMenuShortcuts = $("btn-mobile-menu-shortcuts");
const mobilePanePickerSheetEl = $("mobile-pane-picker-sheet");
const mobilePanePickerTitleEl = $("mobile-pane-picker-title");
const btnMobilePanePickerClose = $("btn-mobile-pane-picker-close");
const mobilePanePickerListEl = $("mobile-pane-picker-list");
const btnMobilePanePickerFullscreen = $("btn-mobile-pane-picker-fullscreen");
const mobileAiOptionsSheetEl = $("mobile-ai-options-sheet");
const btnMobileAiOptionsClose = $("btn-mobile-ai-options-close");
const btnMobileAiOptionsSettings = $("btn-mobile-ai-options-settings");
const btnMobileAiOptionsDone = $("btn-mobile-ai-options-done");
const mobileAiSlotProviderEl = $("mobile-ai-slot-provider");
const mobileAiSlotModelEl = $("mobile-ai-slot-model");
const mobileAiSlotReasoningEl = $("mobile-ai-slot-reasoning");

const dbStatusTextEl = $("db-status-text");
const mpDbProgressEl = $("mp-db-progress");
const mpDbProgressTextEl = $("mp-db-progress-text");
const btnStopManualPg = $("btn-stop-manual-pg");
const btnCopyDbConfig = $("btn-copy-db-config");
const dbEngineSegmentedEl = $("db-engine-segmented");
const btnDbSqlite = $("btn-db-sqlite");
const btnDbPostgres = $("btn-db-postgres");
const mpDbNameEl = $("mp-db-name");
const mpDbPortEl = $("mp-db-port");
const mpDbSizeEl = $("mp-db-size");
const mpDbManualNoteEl = $("mp-db-manual-note");
const btnMpDbInspect = $("btn-mp-db-inspect");
const btnMpDbDownload = $("btn-mp-db-download");
const btnMpDbReset = $("btn-mp-db-reset");
const btnMpDbDelete = $("btn-mp-db-delete");
const phxServerBadge = $("phx-server-badge");
const btnMpRestartPhoenix = $("btn-mp-restart-phoenix");

const tempStorageBannerEl = $("temp-storage-banner");
const tempStorageBannerTextEl = $("temp-storage-banner-text");
const btnClaimOpfs = $("btn-claim-opfs");
const btnDismissTempBanner = $("btn-dismiss-temp-banner");

const dbResetModal = $("db-reset-modal");
const dbResetScopeEl = $("db-reset-scope");
const btnDbResetClose = $("btn-db-reset-close");
const btnDbResetMigrate = $("btn-db-reset-migrate");
const btnDbResetEmpty = $("btn-db-reset-empty");
const btnDbResetCancel = $("btn-db-reset-cancel");

const dbConfirmModal = $("db-confirm-modal");
const dbConfirmTitleEl = $("db-confirm-title");
const dbConfirmBodyEl = $("db-confirm-body");
const btnDbConfirmClose = $("btn-db-confirm-close");
const btnDbConfirmCancel = $("btn-db-confirm-cancel");
const btnDbConfirmOk = $("btn-db-confirm-ok");

const shortcutsModal = $("shortcuts-modal");
const btnShortcutsClose = $("btn-shortcuts-close");
const shortcutsGridEl = $("shortcuts-grid");

const explorerPane = $("explorer-pane");
const explorerFooterEl = $("explorer-footer");
const dragSidebar = $("drag-sidebar");
const dockRootEl = $("dock-root");
const dockPortalHostEl = $("dock-portal-host");
const panelDatabaseEl = $("panel-database");
const panelEnvEl = $("panel-env");
const agentZone = $("agent-zone");
const agentHeaderToolsEl = $("agent-header-tools");
const panelLogsEl = $("panel-logs");
const logsHeaderToolsEl = $("logs-header-tools");
const btnRestartServer = $("btn-restart-server");
const btnRestartServerLabel = $("logs-restart-label");
const previewHeaderToolsEl = $("preview-header-tools");

const mixDepsBannerEl = $("mix-deps-banner");
const mixDepsBannerTextEl = $("mix-deps-banner-text");
const btnMixInstallRestart = $("btn-mix-install-restart");
const btnMixBannerDismiss = $("btn-mix-banner-dismiss");

const reloadMetricEl = $("reload-metric");
const btnNewFile = $("btn-new-file");
const btnNewFolder = $("btn-new-folder");
const btnUploadFiles = $("btn-upload-files");
const btnOpenHex = $("btn-open-hex");
const btnCollapseFiles = $("btn-collapse-files");
const btnRefreshFiles = $("btn-refresh-files");
const inpUploadFiles = $("inp-upload-files");
const inpUploadFolder = $("inp-upload-folder");

const hexPickerModal = $("hex-picker-modal");
const btnHexModalClose = $("btn-hex-modal-close");
const btnHexModalDone = $("btn-hex-modal-done");
const btnHexInstallRestart = $("btn-hex-install-restart");
const hexSearchInput = $("hex-search-input");
const hexStatusMsg = $("hex-status-msg");
const hexResultsList = $("hex-results-list");
const hexFooterNote = $("hex-footer-note");

const btnToggleKey = $("btn-toggle-key");
const keyPillDot = $("key-pill-dot");
const keyPillLabel = $("key-pill-label");
const btnAiClear = $("btn-ai-clear");

const aiSettingsModal = $("ai-settings-modal");
const btnAiModalClose = $("btn-ai-modal-close");
const btnAiModalCancel = $("btn-ai-modal-cancel");
const btnAiDeleteProfile = $("btn-ai-delete-profile");
const aiProviderTabsEl = $("ai-provider-tabs");
const aiProfileNameFieldEl = $("ai-profile-name-field");
const aiProfileNameEl = $("ai-profile-name");
const aiStarterChipsEl = $("ai-starter-chips");
const aiAdvancedProtocolEl = $("ai-advanced-protocol");
const aiFormatSelectEl = $("ai-format-select");
const aiBaseUrlEl = $("ai-base-url");
const btnAiResetUrl = $("btn-ai-reset-url");
const aiEndpointPreviewEl = $("ai-endpoint-preview");
const aiKeyInputWrapEl = $("ai-key-input-wrap");
const aiKeySavedBadgeEl = $("ai-key-saved-badge");
const llmKeyEl = $("llm-key");
const btnKeyClear = $("btn-key-clear");
const btnKeyDone = $("btn-key-done");
const aiModelInputEl = $("ai-model-input");
const aiModelChipsEl = $("ai-model-chips");
const aiReasoningHintEl = $("ai-reasoning-hint");
const aiReasoningChipsEl = $("ai-reasoning-chips");
const aiFormErrorEl = $("ai-form-error");

const annotChipsEl = $("annot-chips");
const agentLogEl = $("agent-log");
const agentPromptEl = $("agent-prompt");
const composerPickersEl = document.querySelector(".composer-pickers");
const providerDropdownEl = $("provider-dropdown");
const modelDropdownEl = $("model-dropdown");
const reasoningDropdownEl = $("reasoning-dropdown");
const btnAiMobileModel = $("btn-ai-mobile-model");
const aiMobileModelLabelEl = $("ai-mobile-model-label");
const btnSendAgent = $("btn-send-agent");
const btnSendAgentLabel = $("btn-send-agent-label");
const btnSendAgentIcon = $("btn-send-agent-icon");
const btnStopAgentIcon = $("btn-stop-agent-icon");

const panelPreviewEl = $("panel-preview");
const panelDebuggerEl = $("panel-debugger");
const previewFrame = $("preview-frame");
const previewUrlForm = $("preview-url-form");
const previewUrlInput = $("preview-url-input");
const btnPreviewBack = $("btn-preview-back");
const btnPreviewForward = $("btn-preview-forward");
const btnPreviewCopyUrl = $("btn-preview-copy-url");
const btnPreviewShareStart = $("btn-preview-share-start");
const previewShareIconLock = $("preview-share-icon-lock");
const previewShareIconOpen = $("preview-share-icon-open");
const previewShareStartLabel = $("preview-share-start-label");
const btnPreviewShareCopy = $("btn-preview-share-copy");
const previewShareCopyLabel = $("preview-share-copy-label");
const btnPreviewSharePending = $("btn-preview-share-pending");
const previewSharePendingLabel = $("preview-share-pending-label");
const btnPreviewShareStop = $("btn-preview-share-stop");
const btnPreviewShareNodeRole = $("btn-preview-share-node-role");
const previewBootOverlayEl = $("preview-boot-overlay");
const previewBootSpinnerEl = previewBootOverlayEl?.querySelector(".preview-boot-spinner") || null;
const previewBootErrorIconEl = previewBootOverlayEl?.querySelector(".preview-boot-error-icon") || null;
const previewBootTitleEl = $("preview-boot-title");
const previewBootMetaEl = $("preview-boot-meta");
const previewBootProgressEl = $("preview-boot-progress");
const previewBootProgressBarEl = $("preview-boot-progress-bar");
const previewBootSubEl = $("preview-boot-sub");
const btnPreviewBootReload = $("btn-preview-boot-reload");
const previewBusyOverlayEl = $("preview-busy-overlay");
const previewBusyTitleEl = $("preview-busy-title");
const previewBusyStepsEl = $("preview-busy-steps");
const debuggerFrame = $("debugger-frame");
const annotCanvas = $("annot-canvas");
const overlayLayer = $("overlay-layer");
const hoverBox = $("hover-box");
const hoverTip = $("hover-tip");
const vmLogsEl = $("vm-logs");

const mountModal = $("mount-modal");
const btnMountCancel = $("btn-mount-cancel");
const btnMountConfirm = $("btn-mount-confirm");

const btnLspPill = $("btn-lsp-pill");
const lspPillText = $("lsp-pill-text");
const lspErrorBox = $("lsp-error-box");
const lspPopTitle = $("lsp-pop-title");
const lspPopStderr = $("lsp-pop-stderr");
const btnLspRestart = $("btn-lsp-restart");

const btnCdpPill = $("btn-cdp-pill");
const cdpPillText = $("cdp-pill-text");
const btnCdpShot = $("btn-cdp-shot");
const cdpModal = $("cdp-modal");
const btnCdpCancel = $("btn-cdp-cancel");
const btnCdpConfirm = $("btn-cdp-confirm");

const importModal = $("import-modal");
const inpImportUrl = $("inp-import-url");
const importModalError = $("import-modal-error");
const btnImportCancel = $("btn-import-cancel");
const btnImportConfirm = $("btn-import-confirm");

const untrustedImportModal = $("untrusted-import-modal");
const untrustedImportTitle = $("untrusted-import-title");
const untrustedImportDesc = $("untrusted-import-desc");
const untrustedImportList = $("untrusted-import-list");
const untrustedImportKeyNote = $("untrusted-import-key-note");
const btnUntrustedImportCancel = $("btn-untrusted-import-cancel");
const btnUntrustedImportConfirm = $("btn-untrusted-import-confirm");

const btnP2pLivePill = $("btn-p2p-live-pill");
const p2pLivePillLabel = $("p2p-live-pill-label");
const p2pShareModal = $("p2p-share-modal");
const p2pModalCard = $("p2p-modal-card");
const p2pHeaderMain = $("p2p-header-main");
const p2pHeaderSub = $("p2p-header-sub");
const btnP2pSubBack = $("btn-p2p-sub-back");
const p2pSubTitle = $("p2p-sub-title");
const p2pLinkKindBadge = $("p2p-link-kind-badge");
const p2pStatusBadge = $("p2p-status-badge");
const p2pStatusDot = $("p2p-status-dot");
const p2pStatusText = $("p2p-status-text");
const p2pViewerCount = $("p2p-viewer-count");
const btnP2pModalClose = $("btn-p2p-modal-close");
const p2pViewMain = $("p2p-view-main");
const p2pViewPromote = $("p2p-view-promote");
const p2pViewUnlock = $("p2p-view-unlock");
const p2pViewBackup = $("p2p-view-backup");
const p2pShareError = $("p2p-share-error");
const p2pSignalingOfflineRow = $("p2p-signaling-offline-row");
const btnP2pResumeSignal = $("btn-p2p-resume-signal");
const p2pNonwebPanel = $("p2p-nonweb-panel");
const p2pNonwebCopy = $("p2p-nonweb-copy");
const btnP2pNonwebCluster = $("btn-p2p-nonweb-cluster");
const p2pUrlSection = $("p2p-url-section");
const p2pShareUrlEl = $("p2p-share-url");
const btnP2pCopy = $("btn-p2p-copy");
const linkP2pOpen = $("link-p2p-open");
const p2pMainGrid = $("p2p-main-grid");
const p2pPermanenceSection = $("p2p-permanence-section");
const p2pEphemeralStrip = $("p2p-ephemeral-strip");
const p2pEphemeralCopy = $("p2p-ephemeral-copy");
const btnP2pPromoteToggle = $("btn-p2p-promote-toggle");
const p2pPermanentStrip = $("p2p-permanent-strip");
const p2pPermanentCopy = $("p2p-permanent-copy");
const btnP2pBackupOpen = $("btn-p2p-backup-open");
const btnP2pOpenKeys = $("btn-p2p-open-keys");
const p2pAccessBox = $("p2p-access-box");
const p2pAccessHint = $("p2p-access-hint");
const p2pAccessSegmented = $("p2p-access-segmented");
const p2pAccessMultinodeNote = $("p2p-access-multinode-note");
const p2pPendingSection = $("p2p-pending-section");
const p2pPendingTitle = $("p2p-pending-title");
const btnP2pAdmitAll = $("btn-p2p-admit-all");
const p2pPendingList = $("p2p-pending-list");
const p2pViewersSection = $("p2p-viewers-section");
const p2pViewersTitle = $("p2p-viewers-title");
const p2pViewersList = $("p2p-viewers-list");
const p2pScaleRow = $("p2p-scale-row");
const btnP2pScaleUp = $("btn-p2p-scale-up");
const p2pQrWrap = $("p2p-qr-wrap");
const p2pQrBox = $("p2p-qr-box");
const p2pRotateWarn = $("p2p-rotate-warn");
const p2pMainFooter = $("p2p-main-footer");
const btnP2pStop = $("btn-p2p-stop");
const btnP2pRotate = $("btn-p2p-rotate");
const btnP2pDone = $("btn-p2p-done");
const p2pPromoteForm = $("p2p-promote-form");
const p2pPromoteName = $("p2p-promote-name");
const p2pPromoteUnlockedNote = $("p2p-promote-unlocked-note");
const p2pPromotePassWrap = $("p2p-promote-pass-wrap");
const p2pPromotePassLabel = $("p2p-promote-pass-label");
const p2pPromotePassHint = $("p2p-promote-pass-hint");
const p2pPromotePass = $("p2p-promote-pass");
const btnP2pPromoteGenKey = $("btn-p2p-promote-gen-key");
const p2pPromoteRecoveryBox = $("p2p-promote-recovery-box");
const p2pPromoteRecoveryCode = $("p2p-promote-recovery-code");
const btnP2pPromoteCopyKey = $("btn-p2p-promote-copy-key");
const p2pPromoteError = $("p2p-promote-error");
const btnP2pPromoteCancel = $("btn-p2p-promote-cancel");
const btnP2pPromoteSubmit = $("btn-p2p-promote-submit");
const p2pUnlockCopy = $("p2p-unlock-copy");
const p2pUnlockError = $("p2p-unlock-error");
const p2pUnlockForm = $("p2p-unlock-form");
const p2pUnlockPass = $("p2p-unlock-pass");
const btnP2pUnlockSubmit = $("btn-p2p-unlock-submit");
const btnP2pUseTemp = $("btn-p2p-use-temp");
const btnP2pReplaceVaultToggle = $("btn-p2p-replace-vault-toggle");
const p2pReplaceVaultBox = $("p2p-replace-vault-box");
const p2pReplaceVaultPass = $("p2p-replace-vault-pass");
const btnP2pReplaceGenKey = $("btn-p2p-replace-gen-key");
const p2pReplaceRecoveryBox = $("p2p-replace-recovery-box");
const p2pReplaceRecoveryCode = $("p2p-replace-recovery-code");
const btnP2pReplaceCopyKey = $("btn-p2p-replace-copy-key");
const btnP2pReplaceCancel = $("btn-p2p-replace-cancel");
const btnP2pReplaceConfirm = $("btn-p2p-replace-confirm");
const p2pBackupTabs = $("p2p-backup-tabs");
const p2pBackupExportPane = $("p2p-backup-export-pane");
const p2pExportPass = $("p2p-export-pass");
const btnP2pExportGenKey = $("btn-p2p-export-gen-key");
const p2pExportRecoveryBox = $("p2p-export-recovery-box");
const p2pExportRecoveryCode = $("p2p-export-recovery-code");
const btnP2pExportCopyKey = $("btn-p2p-export-copy-key");
const btnP2pExportDownload = $("btn-p2p-export-download");
const p2pBackupImportPane = $("p2p-backup-import-pane");
const p2pImportFileInput = $("p2p-import-file");
const p2pImportPass = $("p2p-import-pass");
const btnP2pImportSubmit = $("btn-p2p-import-submit");
const p2pBackupMsg = $("p2p-backup-msg");
const p2pKnockToast = $("p2p-knock-toast");

const flyGraduateModal = $("fly-graduate-modal");
const btnFlyModalClose = $("btn-fly-modal-close");
const flyGraduateError = $("fly-graduate-error");
const btnFlyDownload = $("btn-fly-download");
const flyDownloadBadge = $("fly-download-badge");
const flyLaunchCmdEl = $("fly-launch-cmd");
const btnFlyCopyCmd = $("btn-fly-copy-cmd");

const btnClusterConsole = $("btn-cluster-console");
const clusterBtnLabel = $("cluster-btn-label");
const clusterBtnDot = $("cluster-btn-dot");
const clusterConsoleModal = $("cluster-console-modal");
const clusterConsoleRoot = $("cluster-console-root");
const clusterJoinModal = $("cluster-join-modal");

let pendingExternalImport = null;
let externalImportHandled = false;

let vm = null;
let llmProxy = null;
let pkgProxy = null;
let manifest = null;
let activeMount = null;
let activeMountInfo = null; // { name, readOnly }
let bootGen = 0;
let workspaceMutationChain = Promise.resolve();
const codeSyncHashCache = new Map();
let applyingRemoteCodeSync = 0;
const suppressedLocalWritePaths = new Set();

function runWorkspaceExclusive(kind, fn) {
  const run = workspaceMutationChain.then(
    () => fn(kind),
    () => fn(kind)
  );
  workspaceMutationChain = run.catch(() => {});
  return run;
}

function evictCodeSyncCacheAndNotify(paths, { isDir = false } = {}) {
  const list = Array.isArray(paths) ? paths : [paths];
  const syncableChanged = [];
  for (const raw of list) {
    const clean = normalizeWorkspaceRel(raw);
    if (!clean || clean === "mnt" || clean.startsWith("mnt/")) continue;
    if (isDir) {
      const prefix = `${clean}/`;
      for (const k of Array.from(codeSyncHashCache.keys())) {
        if (k === clean || k.startsWith(prefix)) {
          codeSyncHashCache.delete(k);
        }
      }
      syncableChanged.push(clean);
    } else {
      codeSyncHashCache.delete(clean);
      if (isSyncablePath(clean)) {
        syncableChanged.push(clean);
      }
    }
  }
  if (syncableChanged.length > 0) {
    if (applyingRemoteCodeSync > 0) {
      for (const p of syncableChanged) {
        suppressedLocalWritePaths.add(p);
      }
      return;
    }
    clusterManagerInstance?.notifyLocalCodeChange?.(syncableChanged);
  }
}
let currentOpfsWorkspaceTask = Promise.resolve();
let currentOpfsWorkspaceGen = 0;
let currentOpfsInitOnlyPromise = Promise.resolve();
let currentOpfsInitOnlyGen = 0;
let opfsWorkspaceInitDone = false;
let opfsWorkspaceInitSettled = false;
let activeVmState = null; // { vm, initDone }
let activeTeardownPromise = null;
let teardownVm = null;
let bootAbortController = null;
let vmStopPromise = null;
const stoppedStaleVms = new WeakSet();

// Multi-tab OPFS ownership (Web Locks + authenticated Service Worker handoff)
const OPFS_LOCK_NAME = "phx_page_opfs_workspace_v1";
const tabInstanceId =
  typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : `tab_${Math.random().toString(36).slice(2, 12)}_${Date.now().toString(36)}`;
let opfsLockOwned = false;
let opfsLockSupported =
  typeof navigator !== "undefined" && Boolean(navigator.locks && typeof navigator.locks.request === "function");
let opfsLockReleaseFn = null;
let opfsLockInFlightPromise = null;
let opfsHeldByOtherTab = false;
let opfsUnavailableInSession = false;
let vmDataDiskPersistent = false;
let opfsMountedInVm = false;
let sandboxStorageLocked = IS_DEDICATED_SANDBOX_ORIGIN;
let sessionTaintedByUntrustedImport = IS_DEDICATED_SANDBOX_ORIGIN;
let apiKeysLockedByUntrusted = IS_DEDICATED_SANDBOX_ORIGIN;
let pendingColdExternalUrlBoot = false;
let lastSuccessfulBootGen = 0;
let storageLostToOtherTab = false;
let tempBannerDismissed = false;
let tempBannerMode = null; // "other-tab" | "handoff-lost" | "busy" | "unavailable" | "retry" | "sandbox"
let opfsHandoffInProgress = false;
let opfsClaimInFlight = false;
let opfsSwListenerAttached = false;
let opfsReleasedOnPagehide = false;
let pagehideTeardownPromise = null;
const opfsHandoffWaiters = new Set();

function isApiKeysLocked() {
  return Boolean(IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked || apiKeysLockedByUntrusted);
}

function isLlmProxyDisabled() {
  return isApiKeysLocked();
}

function detachLlmProxy() {
  if (llmProxy) {
    try {
      llmProxy.close();
    } catch {}
    llmProxy = null;
  }
}

function getApiKeysLockedErrorMessage() {
  if (IS_DEDICATED_SANDBOX_ORIGIN) {
    const primaryHost = getOriginHostLabel(CONFIGURED_PRIMARY_ORIGIN, "phx.page");
    return `API keys are disabled in the isolated sandbox origin. Open your workspace on ${primaryHost} to use AI keys.`;
  }
  return "API keys are locked after an untrusted import. Reload this tab before entering AI API keys.";
}

function getSandboxUiCopy() {
  if (IS_DEDICATED_SANDBOX_ORIGIN) {
    const primaryHost = getOriginHostLabel(CONFIGURED_PRIMARY_ORIGIN, "phx.page");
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
  if (sessionTaintedByUntrustedImport) lockedItems.push("browser vault");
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

function isPersistentOpfsActive() {
  if (IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked || opfsHeldByOtherTab || storageLostToOtherTab) {
    return false;
  }
  return Boolean(vmDataDiskPersistent && opfsMountedInVm && (opfsLockOwned || !opfsLockSupported));
}

function closeTransientWorkstationModals() {
  cdpModal?.classList.add("hidden");
  mountModal?.classList.add("hidden");
  pendingExternalImport = null;
  untrustedImportModal?.classList.add("hidden");
  if (untrustedImportKeyNote) {
    untrustedImportKeyNote.textContent = "";
    untrustedImportKeyNote.classList.add("hidden");
  }
}

function releaseOpfsLock({ notifySw = true } = {}) {
  const wasOwned = opfsLockOwned;
  const fn = opfsLockReleaseFn;
  opfsLockReleaseFn = null;
  opfsLockOwned = false;
  if (wasOwned && notifySw) {
    postSwOpfsMessage({ type: "phx-opfs-owner-release" });
  }
  if (typeof fn === "function") {
    try {
      fn();
    } catch {}
  }
}

function handleOpfsLockExternallyStolen() {
  opfsLockOwned = false;
  opfsLockReleaseFn = null;
  storageLostToOtherTab = true;
  opfsHeldByOtherTab = true;
  opfsUnavailableInSession = false;
  vmDataDiskPersistent = false;
  opfsMountedInVm = false;
  tempBannerDismissed = false;
  try {
    workspaceDbInstance?.dispose?.();
  } catch {}
  postSwOpfsMessage({ type: "phx-opfs-owner-release" });
  if (agentAbortController) {
    try { agentAbortController.abort(); } catch {}
    agentAbortController = null;
  }
  if (agentTurnInFlight) {
    agentTurnSeq++;
    resetAgentTurnUi();
  }
  closeDbResetModal({ restoreFocus: false });
  closeDbConfirmModal({ restoreFocus: false });
  closeTransientWorkstationModals();
  clearCachedDbConfigSnippet();
  codeSyncHashCache.clear();
  suppressedLocalWritePaths.clear();
  bootGen++;
  if (bootAbortController) {
    try { bootAbortController.abort(); } catch {}
    bootAbortController = null;
  }
  lastDbInfo = {
    ...lastDbInfo,
    postgresRunning: false,
    manualPostgresMode: false,
  };
  renderMachineDbStatus();
  syncStorageBadge();
  setStatus("Storage moved to another tab", "neutral", "Paused");
  if (previewBootPhase === "loading") {
    showPreviewBootError(
      "Another tab took ownership of persistent storage. Use the banner above or reload this tab.",
      { title: "Workspace paused" }
    );
  }
  logVm("[storage] Persistent OPFS lock was externally stolen; tearing down VM to protect data integrity.");
  void teardownActiveVm({ skipOpfsFlush: true });
  showTempStorageBanner("handoff-lost");
}

function tryAcquireOpfsLock() {
  if (opfsLockOwned && opfsLockReleaseFn) {
    return Promise.resolve({ acquired: true, supported: true });
  }
  if (opfsLockInFlightPromise) {
    return opfsLockInFlightPromise;
  }
  if (!(typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function")) {
    opfsLockSupported = false;
    return Promise.resolve({ acquired: false, supported: false });
  }
  opfsLockSupported = true;
  const lockOpts = { mode: "exclusive", ifAvailable: true };
  const reqPromise = new Promise((resolve) => {
    let settled = false;
    let lockWasGranted = false;
    let releasedDeliberately = false;
    let releaseLockResolve = null;
    const done = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    const handleLockBroken = () => {
      if (lockWasGranted && opfsLockOwned && !releasedDeliberately) {
        releasedDeliberately = true;
        try { releaseLockResolve?.(); } catch {}
        handleOpfsLockExternallyStolen();
      }
    };
    try {
      navigator.locks
        .request(OPFS_LOCK_NAME, lockOpts, (lock) => {
          if (!lock) {
            done({ acquired: false, supported: true });
            return;
          }
          return new Promise((releaseLock) => {
            lockWasGranted = true;
            releaseLockResolve = releaseLock;
            opfsLockOwned = true;
            opfsHeldByOtherTab = false;
            storageLostToOtherTab = false;
            postSwOpfsMessage({ type: "phx-opfs-owner-claim" });
            opfsLockReleaseFn = () => {
              releasedDeliberately = true;
              opfsLockOwned = false;
              opfsLockReleaseFn = null;
              releaseLock();
            };
            done({ acquired: true, supported: true });
          });
        })
        .catch((err) => {
          handleLockBroken();
          if (err?.name === "NotSupportedError") {
            opfsLockSupported = false;
            done({ acquired: false, supported: false });
          } else {
            done({ acquired: false, supported: true });
          }
        })
        .finally(() => {
          handleLockBroken();
        });
    } catch (err) {
      handleLockBroken();
      if (err?.name === "NotSupportedError") {
        opfsLockSupported = false;
        done({ acquired: false, supported: false });
      } else {
        done({ acquired: false, supported: true });
      }
    }
  }).finally(() => {
    if (opfsLockInFlightPromise === reqPromise) {
      opfsLockInFlightPromise = null;
    }
  });
  opfsLockInFlightPromise = reqPromise;
  return reqPromise;
}

function showTempStorageBanner(mode = "other-tab") {
  tempBannerMode = mode;
  opfsUnavailableInSession = mode === "unavailable";
  if (!tempStorageBannerEl) return;
  tempStorageBannerEl.classList.toggle("is-sandbox", mode === "sandbox");
  if (mode === "sandbox") {
    const copy = getSandboxUiCopy();
    if (tempStorageBannerTextEl) {
      tempStorageBannerTextEl.textContent = copy.bannerText;
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.textContent = copy.buttonText;
      btnClaimOpfs.disabled = false;
      btnClaimOpfs.classList.remove("hidden");
    }
    if (btnDismissTempBanner) {
      btnDismissTempBanner.classList.add("hidden");
    }
  } else if (mode === "handoff-lost") {
    if (tempStorageBannerTextEl) {
      tempStorageBannerTextEl.textContent =
        "Storage moved to another tab. Reload to reconnect or keep this tab in temporary mode.";
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.textContent = "Reload";
      btnClaimOpfs.disabled = false;
      btnClaimOpfs.classList.remove("hidden");
    }
    if (btnDismissTempBanner) {
      btnDismissTempBanner.textContent = "Keep temporary";
      btnDismissTempBanner.disabled = false;
      btnDismissTempBanner.classList.remove("hidden");
    }
  } else if (mode === "busy") {
    if (tempStorageBannerTextEl) {
      tempStorageBannerTextEl.textContent =
        "Another tab is busy updating its database. Try again in a moment.";
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.textContent = "Retry";
      btnClaimOpfs.disabled = false;
      btnClaimOpfs.classList.remove("hidden");
    }
    if (btnDismissTempBanner) {
      btnDismissTempBanner.textContent = "Keep temporary";
      btnDismissTempBanner.disabled = false;
      btnDismissTempBanner.classList.remove("hidden");
    }
  } else if (mode === "retry") {
    if (tempStorageBannerTextEl) {
      tempStorageBannerTextEl.textContent = "Close the other phx.page tab and click Retry.";
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.textContent = "Retry";
      btnClaimOpfs.disabled = false;
      btnClaimOpfs.classList.remove("hidden");
    }
    if (btnDismissTempBanner) {
      btnDismissTempBanner.textContent = "Keep temporary";
      btnDismissTempBanner.disabled = false;
      btnDismissTempBanner.classList.remove("hidden");
    }
  } else if (mode === "unavailable") {
    if (tempStorageBannerTextEl) {
      tempStorageBannerTextEl.textContent =
        "Browser persistent storage is unavailable in this session. This tab runs in temporary memory.";
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.classList.add("hidden");
    }
    if (btnDismissTempBanner) {
      btnDismissTempBanner.textContent = "Dismiss";
      btnDismissTempBanner.disabled = false;
      btnDismissTempBanner.classList.remove("hidden");
    }
  } else {
    if (tempStorageBannerTextEl) {
      tempStorageBannerTextEl.textContent =
        "Another tab owns persistent storage. This tab runs in temporary memory so your saved files and databases stay safe.";
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.textContent = "Use storage here";
      btnClaimOpfs.disabled = false;
      btnClaimOpfs.classList.remove("hidden");
    }
    if (btnDismissTempBanner) {
      btnDismissTempBanner.textContent = "Keep temporary";
      btnDismissTempBanner.disabled = false;
      btnDismissTempBanner.classList.remove("hidden");
    }
  }
  tempStorageBannerEl.classList.remove("hidden");
  syncStorageBadge();
  requestAnimationFrame(() => {
    dock?.syncPortals();
    annotatorInstance?.syncCanvasSize();
  });
}

function hideTempStorageBanner() {
  if (sandboxStorageLocked && tempBannerMode === "sandbox") return;
  tempBannerMode = null;
  if (!tempStorageBannerEl) return;
  tempStorageBannerEl.classList.remove("is-sandbox");
  tempStorageBannerEl.classList.add("hidden");
  requestAnimationFrame(() => {
    dock?.syncPortals();
    annotatorInstance?.syncCanvasSize();
  });
}

function trackVmStopPromise(promise) {
  if (!promise) return vmStopPromise;
  const safeNext = Promise.resolve(promise).catch(() => {});
  const prev = vmStopPromise;
  let stopTracked = null;
  stopTracked = (prev ? Promise.all([prev, safeNext]).then(() => {}) : safeNext).finally(() => {
    if (vmStopPromise === stopTracked) vmStopPromise = null;
  });
  vmStopPromise = stopTracked;
  return stopTracked;
}
let pendingReopenFilePaths = null;
let attachedCdpShot = null; // { dataUrl, ms, width, height }
let cdpConsentGranted = false;

// Lazy debugger iframe tracking (Q2: never compete with :4000 first paint)
let debuggerLoadedGen = 0;
let debuggerLazyTimer = null;
let lastActivePanelId = "preview";
let dock = null;

// Strictly in-memory BYOK API key store (RAM-only: NEVER persisted, NEVER enters VM/Wasm/Worker memory)
const apiKeysByProvider = new Map();

const bridge = createMultiPortBridge({
  getVm: () => vm,
  getPreviewFrame: () => previewFrame,
  getDebuggerFrame: () => debuggerFrame,
});

function buildGuestFrameUrl(port, extraParams = {}) {
  const params = new URLSearchParams();
  params.set("__vm", String(port));
  const hostToken = bridge.getHostToken?.() || window.__PHX_HOST_TOKEN__ || "";
  if (hostToken) {
    params.set("__host", hostToken);
  }
  if (Number(port) === 4007) {
    const debuggerToken = bridge.getDebuggerToken?.() || "";
    if (debuggerToken) {
      params.set("__dbg", debuggerToken);
    }
  }
  if (extraParams && typeof extraParams === "object") {
    for (const [key, value] of Object.entries(extraParams)) {
      if (value !== undefined && value !== null) {
        params.set(key, String(value));
      }
    }
  }
  return `/?${params.toString()}`;
}

function isPreviewFrameParkedOrUnloaded() {
  if (!previewFrame) return true;
  const navUrl = previewFrame.dataset?.navUrl || "";
  if (navUrl === "about:blank") return true;
  if (!navUrl) {
    const attr = previewFrame.getAttribute("src") || "";
    return !attr || attr === "about:blank";
  }
  return false;
}

function isPreviewFrameLoadedDocumentBlank() {
  if (isPreviewFrameParkedOrUnloaded()) return true;
  try {
    if (previewFrame.contentWindow?.location?.href === "about:blank") return true;
  } catch {}
  return false;
}

function replaceFrameUrl(frameEl, url) {
  if (!frameEl || !url) return;
  const resolvedUrl =
    url === "about:blank" ? "about:blank" : new URL(url, window.location.href).href;
  frameEl.dataset.navUrl = resolvedUrl;
  try {
    const win = frameEl.contentWindow;
    if (win && win.location && typeof win.location.replace === "function") {
      win.location.replace(resolvedUrl);
      return;
    }
  } catch {}
  frameEl.src = resolvedUrl;
}

function navigatePreviewFrame(url) {
  replaceFrameUrl(previewFrame, url);
}

function applyGuestOverscrollGuard(frameEl) {
  if (!frameEl) return;
  try {
    const gDoc = frameEl.contentDocument;
    if (!gDoc || gDoc.location?.href === "about:blank") return;
    if (gDoc.getElementById("phx-ide-overscroll-guard")) return;
    const style = gDoc.createElement("style");
    style.id = "phx-ide-overscroll-guard";
    style.textContent = "html, body { overscroll-behavior-x: none !important; }";
    (gDoc.head || gDoc.documentElement)?.appendChild(style);
  } catch {}
}

const previewHistory = createPreviewHistory("/");
// Keyed on per-document win.history (NOT contentWindow WindowProxy, which persists across loads)
const previewObservedHistories = new WeakSet();
let previewPendingNavKind = null;
let previewUrlCopyTimer = null;
let previewUrlInvalidTimer = null;

function buildGuestRouteUrl(port, cleanPath = "/", extraParams = {}) {
  const norm = normalizePreviewRouteInput(typeof cleanPath === "string" ? cleanPath : "/");
  const safePath = norm.ok ? norm.path : "/";
  const u = new URL(safePath, window.location.origin);
  if (extraParams && typeof extraParams === "object") {
    for (const [key, value] of Object.entries(extraParams)) {
      if (value !== undefined && value !== null) {
        u.searchParams.set(key, String(value));
      }
    }
  }
  // Pin reserved SW routing parameters LAST so extraParams can never override them
  u.searchParams.delete("__vm");
  u.searchParams.delete("__host");
  u.searchParams.delete("__dbg");
  u.searchParams.set("__vm", String(port));
  const hostToken = bridge.getHostToken?.() || window.__PHX_HOST_TOKEN__ || "";
  if (hostToken) {
    u.searchParams.set("__host", hostToken);
  }
  if (Number(port) === 4007) {
    const debuggerToken = bridge.getDebuggerToken?.() || "";
    if (debuggerToken) {
      u.searchParams.set("__dbg", debuggerToken);
    }
  }
  if (u.origin !== window.location.origin) {
    return buildGuestFrameUrl(port, extraParams);
  }
  return `${u.pathname}${u.search}${u.hash}`;
}

function clearPreviewUrlInvalid() {
  if (previewUrlInvalidTimer) {
    clearTimeout(previewUrlInvalidTimer);
    previewUrlInvalidTimer = null;
  }
  previewUrlForm?.classList.remove("is-invalid");
  if (previewUrlInput) {
    previewUrlInput.title = "Enter a local Phoenix route on port 4000 and press Enter";
  }
}

function flashPreviewUrlInvalid(reason) {
  clearPreviewUrlInvalid();
  previewUrlForm?.classList.add("is-invalid");
  const msg = String(reason || "Only local port 4000 routes are supported");
  if (previewUrlInput) {
    previewUrlInput.title = msg;
  }
  logVm(`[preview] ${msg}`);
  previewUrlInvalidTimer = setTimeout(() => {
    previewUrlInvalidTimer = null;
    clearPreviewUrlInvalid();
  }, 2400);
}

function syncPreviewAddressBarUi({ forceInput = false } = {}) {
  if (btnPreviewBack) btnPreviewBack.disabled = !previewHistory.canBack();
  if (btnPreviewForward) btnPreviewForward.disabled = !previewHistory.canForward();
  const fullUrl = formatPreviewLocalUrl(previewHistory.current());
  if (previewUrlInput && (forceInput || document.activeElement !== previewUrlInput)) {
    previewUrlInput.value = fullUrl;
  }
}

function navigatePreviewToLocalPath(rawPath, { navKind = "goto", cacheBust = false } = {}) {
  const norm = normalizePreviewRouteInput(rawPath);
  if (!norm.ok) {
    flashPreviewUrlInvalid(norm.error);
    return false;
  }
  clearPreviewUrlInvalid();
  previewPendingNavKind = navKind;
  if (navKind === "goto") {
    previewHistory.push(norm.path);
  }
  syncPreviewAddressBarUi({ forceInput: true });
  annotatorInstance?.clear();
  navigatePreviewFrame(buildGuestRouteUrl(4000, norm.path, cacheBust ? { _t: Date.now() } : {}));
  return true;
}

function attachPreviewRouteObserver(frameEl) {
  if (!frameEl) return;
  try {
    const win = frameEl.contentWindow;
    if (!win || win.location?.href === "about:blank") return;
    const path = extractSafePreviewPath(win.location, window.location.origin);
    if (path) {
      if (
        previewPendingNavKind === "back" ||
        previewPendingNavKind === "forward" ||
        previewPendingNavKind === "reload" ||
        previewPendingNavKind === "goto"
      ) {
        previewHistory.replace(path);
      } else {
        previewHistory.push(path);
      }
      syncPreviewAddressBarUi();
    }
    const hist = win.history;
    if (hist && !previewObservedHistories.has(hist)) {
      previewObservedHistories.add(hist);
      if (typeof hist.pushState === "function" && typeof hist.replaceState === "function") {
        const origPushState = hist.pushState.bind(hist);
        const origReplaceState = hist.replaceState.bind(hist);
        try {
          hist.pushState = function wrappedPreviewPushState(...args) {
            const ret = origPushState(...args);
            try {
              const p = extractSafePreviewPath(win.location, window.location.origin);
              if (p && p !== previewHistory.current()) {
                previewHistory.push(p);
                syncPreviewAddressBarUi();
              }
            } catch {}
            return ret;
          };
          hist.replaceState = function wrappedPreviewReplaceState(...args) {
            const ret = origReplaceState(...args);
            try {
              const p = extractSafePreviewPath(win.location, window.location.origin);
              if (p && p !== previewHistory.current()) {
                previewHistory.replace(p);
                syncPreviewAddressBarUi();
              }
            } catch {}
            return ret;
          };
        } catch {}
      }
      const onGuestLocationChange = () => {
        try {
          const p = extractSafePreviewPath(win.location, window.location.origin);
          if (p) {
            if (previewPendingNavKind) {
              previewHistory.replace(p);
              previewPendingNavKind = null;
            } else if (p !== previewHistory.current()) {
              previewHistory.push(p);
            }
            syncPreviewAddressBarUi();
          }
        } catch {}
      };
      win.addEventListener("popstate", onGuestLocationChange);
      win.addEventListener("hashchange", onGuestLocationChange);
    }
  } catch {
  } finally {
    // Always release the pending navigation latch on every load so a blank/failed load never leaks it
    previewPendingNavKind = null;
  }
}

let previewInitialLoadGen = 0;

previewFrame?.addEventListener("load", () => {
  applyGuestOverscrollGuard(previewFrame);
  attachPreviewRouteObserver(previewFrame);
  if (!vm || isPreviewFrameLoadedDocumentBlank()) return;
  if (previewBootPhase === "loading") hidePreviewBootOverlay();
  previewInitialLoadGen = bootGen;
});
debuggerFrame?.addEventListener("load", () => applyGuestOverscrollGuard(debuggerFrame));

function reloadPreviewFramePreservingPath() {
  if (!previewFrame) return;
  try {
    const win = previewFrame.contentWindow;
    const safePath = extractSafePreviewPath(win?.location, window.location.origin);
    if (safePath) {
      previewPendingNavKind = "reload";
      navigatePreviewFrame(buildGuestRouteUrl(4000, safePath, { _t: Date.now() }));
      return;
    }
  } catch {}
  previewPendingNavKind = "reload";
  navigatePreviewFrame(buildGuestRouteUrl(4000, previewHistory.current(), { _t: Date.now() }));
}

function isPreviewShowingPlugDebuggerAction(frameEl = previewFrame) {
  if (!frameEl) return false;
  try {
    const doc = frameEl.contentDocument;
    if (!doc || typeof doc.querySelector !== "function") return false;
    return Boolean(doc.querySelector('form[action*="/__plug__/debugger/action"]'));
  } catch {
    return false;
  }
}

function refreshStalePlugDebuggerPreviewIfNeeded(expectedGen, expectedVm) {
  if (!previewFrame || expectedGen !== bootGen || vm !== expectedVm) return false;
  if (isPreviewShowingPlugDebuggerAction(previewFrame)) {
    logVm("[security] Reloading stale Plug.Debugger preview after session secret rotation");
    reloadPreviewFramePreservingPath();
    return true;
  }
  let readyState = "";
  try {
    readyState = String(previewFrame.contentDocument?.readyState || "");
  } catch {
    readyState = "";
  }
  const docLoading =
    previewInitialLoadGen !== expectedGen ||
    isPreviewFrameLoadedDocumentBlank() ||
    readyState !== "complete";
  if (docLoading) {
    const onPreviewLoad = () => {
      if (expectedGen !== bootGen || vm !== expectedVm) {
        previewFrame.removeEventListener("load", onPreviewLoad);
        return;
      }
      if (isPreviewFrameLoadedDocumentBlank()) {
        return;
      }
      previewFrame.removeEventListener("load", onPreviewLoad);
      if (isPreviewShowingPlugDebuggerAction(previewFrame)) {
        logVm("[security] Reloading stale Plug.Debugger preview after session secret rotation");
        reloadPreviewFramePreservingPath();
      }
    };
    previewFrame.addEventListener("load", onPreviewLoad);
  }
  return false;
}

let nextLdCtxId = 1;
let ldContexts = []; // Array<{ id, kind, label, source, data }>

// ---- Pre-Patched Standalone Wasm Streaming Compiler (M3) ----

const compiledWasmCache = new Map(); // `${key}:${ver}` -> Promise<WebAssembly.Module | null>

function withVersionQuery(url, ver) {
  if (!url || !ver) return url;
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}v=${encodeURIComponent(ver)}`;
}

function getKernelVersionToken(useSmp) {
  const k = useSmp ? "smp" : "up";
  return manifest?.kernels?.[k]?.sha256 || manifest?.version || "";
}

function getCompiledKernelModule(useSmp) {
  const key = useSmp ? "smp" : "up";
  const ver = getKernelVersionToken(useSmp);
  const cacheKey = `${key}:${ver}`;
  if (compiledWasmCache.has(cacheKey)) return compiledWasmCache.get(cacheKey);

  const expectedBytes =
    typeof manifest?.kernels?.[key]?.bytes === "number" && manifest.kernels[key].bytes > 0
      ? manifest.kernels[key].bytes
      : 0;
  const baseUrl = resolveManifestAssetUrl(
    manifest?.kernels?.[key]?.url ||
      (useSmp ? "unkernel-smp.wasm" : "unkernel-up.wasm")
  );
  const url = withVersionQuery(baseUrl, ver);
  const p = (async () => {
    try {
      const resp = await fetch(url, assetFetchInit(url));
      if (!resp.ok) {
        if (resp.status === 404) {
          compiledWasmCache.delete(cacheKey);
          return null;
        }
        throw new Error(`HTTP ${resp.status} fetching ${url}`);
      }
      const ct = (resp.headers.get("content-type") || "").toLowerCase();
      let sourceResp = resp;
      if (resp.body && typeof resp.body.getReader === "function") {
        const hasEncoding = Boolean(resp.headers.get("content-encoding"));
        const headerLen = Number(resp.headers.get("content-length")) || 0;
        const totalBytes = hasEncoding ? expectedBytes : (headerLen || expectedBytes);
        const reader = resp.body.getReader();
        let loaded = 0;
        let lastReportAt = 0;
        reportKernelWasmBootProgress(0, totalBytes, false);
        const trackedStream = new ReadableStream({
          async pull(controller) {
            const { value, done } = await reader.read();
            if (done) {
              reportKernelWasmBootProgress(loaded, totalBytes, true);
              controller.close();
              return;
            }
            if (value && value.byteLength > 0) {
              loaded += value.byteLength;
              const now = performance.now();
              if (now - lastReportAt >= 60) {
                lastReportAt = now;
                reportKernelWasmBootProgress(loaded, totalBytes, false);
              }
              controller.enqueue(value);
            }
          },
          cancel(reason) {
            return reader.cancel(reason);
          },
        });
        sourceResp = new Response(trackedStream, {
          status: resp.status,
          headers: new Headers({
            "content-type": resp.headers.get("content-type") || "application/wasm",
          }),
        });
      }
      if (typeof WebAssembly.compileStreaming === "function" && ct.includes("application/wasm")) {
        return await WebAssembly.compileStreaming(sourceResp);
      }
      const buf = await sourceResp.arrayBuffer();
      return await WebAssembly.compile(buf);
    } catch {
      compiledWasmCache.delete(cacheKey);
      return null;
    }
  })();
  compiledWasmCache.set(cacheKey, p);
  return p;
}

// ---- Off-Main-Thread Zstd Decompression Fallback (Q4) ----

function hasZstdMagic(bytes) {
  return (
    bytes instanceof Uint8Array &&
    bytes.byteLength >= 4 &&
    bytes[0] === 0x28 &&
    bytes[1] === 0xb5 &&
    bytes[2] === 0x2f &&
    bytes[3] === 0xfd
  );
}

function deriveNativeSnapUrl(urlStr) {
  if (!urlStr || typeof urlStr !== "string") return null;
  try {
    const resolved = new URL(urlStr, MANIFEST_BASE_URL);
    if (
      !resolved.pathname.endsWith(".kwsnap.zst") &&
      !resolved.pathname.endsWith(".kwsnap3.zst")
    ) {
      return null;
    }
    resolved.pathname = resolved.pathname.slice(0, -".zst".length);
    if (resolved.origin === window.location.origin) {
      return resolved.pathname + resolved.search;
    }
    if (resolved.origin === MANIFEST_BASE_URL.origin) {
      return resolved.href;
    }
    return null;
  } catch {
    return null;
  }
}

function resolveNativeSnapUrl(preset) {
  const candidate = preset?.rawUrl || deriveNativeSnapUrl(preset?.url);
  if (!candidate) return null;
  try {
    const resolved = new URL(candidate, MANIFEST_BASE_URL);
    if (resolved.origin === window.location.origin) {
      return resolved.pathname + resolved.search;
    }
    if (resolved.origin === MANIFEST_BASE_URL.origin) {
      return resolved.href;
    }
    return null;
  } catch {
    return null;
  }
}

let zstdWorkerReqId = 1;

function createAbortError(message = "Snapshot operation aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

async function verifySnapshotSha256(bytes, expectedRawSha256, computedSha = null, signal = null) {
  const expected =
    typeof expectedRawSha256 === "string" ? expectedRawSha256.trim().toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(expected)) {
    throw new Error("Snapshot manifest is missing a valid 64-hex rawSha256 digest");
  }
  let actual = typeof computedSha === "string" && computedSha ? computedSha.trim().toLowerCase() : null;
  if (!actual) {
    const hasher = createSha256();
    const CHUNK = 4 * 1024 * 1024;
    for (let off = 0; off < bytes.byteLength; off += CHUNK) {
      if (signal?.aborted) {
        throw createAbortError("Snapshot SHA-256 verification aborted");
      }
      const end = Math.min(off + CHUNK, bytes.byteLength);
      hasher.update(bytes.subarray(off, end));
      if (end < bytes.byteLength) {
        await new Promise((r) => setTimeout(r, 0));
      }
    }
    actual = hasher.digestHex();
  }
  if (signal?.aborted) {
    throw createAbortError("Snapshot SHA-256 verification aborted");
  }
  if (actual !== expected) {
    throw new Error(
      `Snapshot SHA-256 mismatch (got ${actual.slice(0, 12)}..., expected ${expected.slice(0, 12)}...)`
    );
  }
}

async function decompressZstdOffMainThread(zstBytes, { signal = null } = {}) {
  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  if (!(zstBytes instanceof Uint8Array) || zstBytes.byteLength === 0) {
    throw new Error("Empty zstd snapshot buffer");
  }
  let fallbackBytes = zstBytes;

  if (typeof Worker === "function") {
    let worker = null;
    let activeTimer = null;
    let activeReject = null;
    const onAbort = () => {
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      if (worker) {
        try { worker.terminate(); } catch {}
        worker = null;
      }
      const rej = activeReject;
      activeReject = null;
      if (rej) rej(createAbortError("Snapshot decompression aborted"));
    };
    try {
      if (signal?.aborted) {
        throw createAbortError("Snapshot decompression aborted");
      }
      worker = new Worker("/zstd_worker.js", { type: "module" });
      if (signal) {
        if (signal.aborted) {
          onAbort();
          throw createAbortError("Snapshot decompression aborted");
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      // Phase 1: Wait for worker to signal "ready" BEFORE transferring buffer (prevents detaching on load failure)
      await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(createAbortError("Snapshot decompression aborted"));
          return;
        }
        activeReject = reject;
        const finish = (fn, val) => {
          if (activeTimer !== null) {
            clearTimeout(activeTimer);
            activeTimer = null;
          }
          activeReject = null;
          fn(val);
        };
        activeTimer = setTimeout(() => {
          finish(reject, new Error("Zstd worker ready handshake timed out"));
        }, 5000);
        worker.onmessage = (ev) => {
          if (ev.data?.type === "ready") {
            finish(resolve);
          }
        };
        worker.onerror = (ev) => {
          finish(reject, new Error(ev?.message || "Zstd worker failed to load"));
        };
        worker.onmessageerror = () => {
          finish(reject, new Error("Zstd worker message deserialization error"));
        };
      });

      if (signal?.aborted) {
        throw createAbortError("Snapshot decompression aborted");
      }

      // Phase 2: Transfer owned buffer for off-main-thread decompression + SHA-256
      const id = zstdWorkerReqId++;
      const owned =
        fallbackBytes.byteOffset === 0 && fallbackBytes.byteLength === fallbackBytes.buffer.byteLength
          ? fallbackBytes
          : fallbackBytes.slice();
      const transferBuf = owned.buffer;
      const ownedLen = owned.byteLength;

      const workerRes = await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(createAbortError("Snapshot decompression aborted"));
          return;
        }
        activeReject = reject;
        const finish = (fn, val) => {
          if (activeTimer !== null) {
            clearTimeout(activeTimer);
            activeTimer = null;
          }
          activeReject = null;
          fn(val);
        };
        activeTimer = setTimeout(() => {
          finish(reject, new Error("Zstd worker decompression timed out (30s)"));
        }, 30000);
        worker.onmessage = (ev) => {
          const m = ev.data;
          if (!m || m.id !== id) return;
          if (m.ok && m.buffer) {
            finish(resolve, {
              bytes: new Uint8Array(m.buffer),
              sha256: typeof m.sha256 === "string" ? m.sha256 : null,
            });
          } else {
            // Recover input buffer transferred back by worker so JS fallback never touches a detached buffer
            if (m.buffer instanceof ArrayBuffer && m.buffer.byteLength > 0) {
              fallbackBytes = new Uint8Array(
                m.buffer,
                m.byteOffset || 0,
                m.byteLength ?? m.buffer.byteLength
              );
            }
            finish(reject, new Error(m.error || "Zstd worker decompression failed"));
          }
        };
        worker.onerror = (ev) => {
          finish(reject, new Error(ev?.message || "Zstd worker runtime error"));
        };
        worker.onmessageerror = () => {
          finish(reject, new Error("Zstd worker response deserialization error"));
        };
        worker.postMessage(
          { id, buffer: transferBuf, byteOffset: 0, byteLength: ownedLen },
          [transferBuf]
        );
      });
      return workerRes;
    } catch (workerErr) {
      if (workerErr?.name === "AbortError" || signal?.aborted) {
        throw workerErr?.name === "AbortError" ? workerErr : createAbortError("Snapshot decompression aborted");
      }
      if (!fallbackBytes || fallbackBytes.byteLength === 0) {
        throw workerErr;
      }
      logVm(`[zstd] Worker fallback (${workerErr?.message || workerErr}); using JS decompressor`);
    } finally {
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      activeReject = null;
      signal?.removeEventListener("abort", onAbort);
      if (worker) {
        try { worker.terminate(); } catch {}
        worker = null;
      }
    }
  }

  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  if (!fallbackBytes || fallbackBytes.byteLength === 0) {
    throw new Error("Zstd snapshot buffer is empty or detached");
  }
  const { decompress } = await import("/vendor/fzstd.mjs");
  if (signal?.aborted) {
    throw createAbortError("Snapshot decompression aborted");
  }
  return { bytes: decompress(fallbackBytes), sha256: null };
}

async function acquireSnapshot(presetKey, preset, { skipNative = false, signal = null, onProgress = null } = {}) {
  const snapCacheKey = preset.rawSha256 || preset.sha256 || "";
  const expectedRawBytes =
    typeof preset.rawBytes === "number" && preset.rawBytes > 0 ? preset.rawBytes : null;

  // Network fetch: try versioned native HTTP Content-Encoding (.kwsnap?v=...) unless skipped,
  // fallback to preset.url?v=...
  const tFetch = performance.now();
  const baseNativeUrl = resolveNativeSnapUrl(preset);
  const nativeUrl = !skipNative && baseNativeUrl ? withVersionQuery(baseNativeUrl, snapCacheKey) : null;
  const fallbackUrl = withVersionQuery(preset.url, snapCacheKey);
  const extraOpts = signal ? { signal } : {};

  let snapResp = null;
  if (nativeUrl) {
    try {
      const r = await fetch(nativeUrl, assetFetchInit(nativeUrl, extraOpts));
      if (r.ok) {
        snapResp = r;
      } else {
        r.body?.cancel?.().catch(() => {});
      }
    } catch (err) {
      if (signal?.aborted) throw err;
    }
  }
  if (!snapResp) {
    snapResp = await fetch(fallbackUrl, assetFetchInit(fallbackUrl, extraOpts));
  }
  if (!snapResp.ok) {
    snapResp.body?.cancel?.().catch(() => {});
    throw new Error(`HTTP ${snapResp.status} fetching ${snapResp.url || fallbackUrl}`);
  }

  let bytes;
  if (snapResp.body && typeof snapResp.body.getReader === "function") {
    const hasEncoding = Boolean(snapResp.headers.get("content-encoding"));
    const headerLen = Number(snapResp.headers.get("content-length")) || 0;
    const decodedHint =
      Number(snapResp.headers.get("x-decoded-length")) ||
      (hasEncoding && expectedRawBytes ? expectedRawBytes : 0);
    const totalBytes = hasEncoding ? decodedHint : headerLen;
    const reader = snapResp.body.getReader();
    const chunks = [];
    let loaded = 0;
    let lastReportAt = 0;
    onProgress?.({ stage: "download", loaded: 0, total: totalBytes, done: false });
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (signal?.aborted) {
          try { await reader.cancel(); } catch {}
          throw createAbortError("Snapshot fetch aborted");
        }
        if (done) break;
        if (value && value.byteLength > 0) {
          chunks.push(value);
          loaded += value.byteLength;
          const now = performance.now();
          if (now - lastReportAt >= 60) {
            lastReportAt = now;
            onProgress?.({ stage: "download", loaded, total: totalBytes, done: false });
          }
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    onProgress?.({ stage: "download", loaded, total: totalBytes || loaded, done: true });
    bytes = new Uint8Array(loaded);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    bytes = new Uint8Array(await snapResp.arrayBuffer());
  }
  if (signal?.aborted) {
    bytes = null;
    throw createAbortError("Snapshot fetch aborted");
  }
  const fetchMs = Math.round(performance.now() - tFetch);

  // Browser already natively decoded Content-Encoding: zstd / br -> raw "KWSN" bytes
  if (hasKwsnMagic(bytes)) {
    if (expectedRawBytes != null && bytes.byteLength !== expectedRawBytes) {
      throw new Error(
        `Snapshot byte length mismatch (got ${bytes.byteLength}, expected ${expectedRawBytes})`
      );
    }
    onProgress?.({ stage: "verify" });
    await verifySnapshotSha256(bytes, preset.rawSha256, null, signal);
    return {
      rawSnap: bytes,
      source: "http-native",
      fetchMs,
      decMs: 0,
      shouldCacheOpfs: true,
    };
  }

  // Raw zstd payload (static host or browser without Content-Encoding: zstd) -> off-main-thread Worker
  if (hasZstdMagic(bytes)) {
    setStatus(`Decompressing ${(bytes.byteLength / 1048576).toFixed(1)} MB...`, "neutral", "Decompressing...");
    onProgress?.({ stage: "decompress", bytes: bytes.byteLength });
    const tDec = performance.now();
    const { bytes: rawSnap, sha256: workerSha256 } = await decompressZstdOffMainThread(bytes, { signal });
    bytes = null;
    if (signal?.aborted) {
      throw createAbortError("Snapshot decompression aborted");
    }
    const decMs = Math.round(performance.now() - tDec);
    if (!hasKwsnMagic(rawSnap)) {
      throw new Error("Decompressed snapshot failed KWSN magic check");
    }
    if (expectedRawBytes != null && rawSnap.byteLength !== expectedRawBytes) {
      throw new Error(
        `Decompressed snapshot byte length mismatch (got ${rawSnap.byteLength}, expected ${expectedRawBytes})`
      );
    }
    onProgress?.({ stage: "verify" });
    await verifySnapshotSha256(rawSnap, preset.rawSha256, workerSha256, signal);
    return {
      rawSnap,
      source: "http-worker-zstd",
      fetchMs,
      decMs,
      shouldCacheOpfs: true,
    };
  }

  throw new Error(`Unexpected snapshot magic bytes from ${snapResp.url || fallbackUrl}`);
}

function collectActiveManifestSnapShas(manifestObj) {
  const activeShas = new Set();
  for (const p of Object.values(manifestObj?.presets || {})) {
    const baseSha = p?.rawSha256 || p?.sha256;
    if (baseSha) activeShas.add(baseSha);
    const pgSha = p?.postgres?.rawSha256 || p?.postgres?.sha256;
    if (pgSha) activeShas.add(pgSha);
  }
  return activeShas;
}

function generateBrowserEntropyPayload() {
  if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
    return { entropyB64: "", secretKeyBase: "", seedWords: null };
  }
  const entropy = new Uint8Array(64);
  const secretBytes = new Uint8Array(64);
  const seedU32 = new Uint32Array(3);
  crypto.getRandomValues(entropy);
  crypto.getRandomValues(secretBytes);
  crypto.getRandomValues(seedU32);
  let bin = "";
  for (let i = 0; i < entropy.length; i++) bin += String.fromCharCode(entropy[i]);
  let secretHex = "";
  for (let i = 0; i < secretBytes.length; i++) {
    secretHex += secretBytes[i].toString(16).padStart(2, "0");
  }
  return {
    entropyB64: btoa(bin),
    secretKeyBase: secretHex,
    seedWords: [
      Math.max(1, seedU32[0] & 0x7fffffff),
      Math.max(1, seedU32[1] & 0x7fffffff),
      Math.max(1, seedU32[2] & 0x7fffffff),
    ],
  };
}

function scheduleBackgroundOpfsCacheFromUrl(
  presetKey,
  sha256,
  versionedUrl,
  expectedBytes,
  paintPromise,
  myGen,
  signal = null
) {
  if (!versionedUrl || !sha256 || !isOpfsSnapCacheSupported() || signal?.aborted) return;

  const activeShas = collectActiveManifestSnapShas(manifest);

  let scheduledHandle = null;
  let scheduledIsIdle = false;
  const onAbort = () => {
    if (scheduledHandle !== null) {
      if (scheduledIsIdle && typeof cancelIdleCallback === "function") {
        cancelIdleCallback(scheduledHandle);
      } else {
        clearTimeout(scheduledHandle);
      }
      scheduledHandle = null;
    }
  };
  signal?.addEventListener("abort", onAbort, { once: true });

  const runWarmCache = async () => {
    scheduledHandle = null;
    signal?.removeEventListener("abort", onAbort);
    if (myGen !== bootGen || signal?.aborted) return;
    let res = null;
    try {
      const resolvedUrl = new URL(versionedUrl, window.location.href);
      const isSameOrigin = resolvedUrl.origin === window.location.origin;
      if (!isSameOrigin && resolvedUrl.origin !== MANIFEST_BASE_URL.origin) return;
      // Same-origin: strictly "only-if-cached" + "same-origin" guarantees ZERO double network download
      // if the browser HTTP cache evicted or disabled caching for this response.
      // Cross-origin (MANIFEST_BASE_URL.origin): Fetch forbids "only-if-cached" with mode "cors",
      // so use "force-cache" + "cors" + "same-origin" credentials to warm OPFS from the HTTP cache.
      res = await fetch(
        versionedUrl,
        isSameOrigin
          ? {
              cache: "only-if-cached",
              mode: "same-origin",
              ...(signal ? { signal } : {}),
            }
          : {
              cache: "force-cache",
              mode: "cors",
              credentials: "same-origin",
              ...(signal ? { signal } : {}),
            }
      );
      if (myGen !== bootGen || signal?.aborted || !res.ok || !res.body) {
        res?.body?.cancel?.().catch(() => {});
        return;
      }
      const tW = performance.now();
      const ok = await writeCachedSnapStream(presetKey, sha256, res.body, {
        expectedBytes,
        activeShas,
        onLog: logVm,
        signal,
      });
      if (ok && myGen === bootGen) {
        const sizeLabel =
          typeof expectedBytes === "number" && expectedBytes > 0
            ? ` (${(expectedBytes / 1048576).toFixed(1)} MiB)`
            : "";
        logVm(
          `[opfs-cache] Cached ${presetKey}${sizeLabel} (SHA-256 verified) in ${Math.round(performance.now() - tW)} ms`
        );
      }
    } catch {
      // Expected on HTTP cache miss ("only-if-cached" throws TypeError) or preset switch abort
      if (res?.body && !res.body.locked) {
        res.body.cancel().catch(() => {});
      }
    }
  };

  paintPromise
    .then(() => {
      if (myGen !== bootGen || signal?.aborted) {
        onAbort();
        return;
      }
      if (typeof requestIdleCallback === "function") {
        scheduledIsIdle = true;
        scheduledHandle = requestIdleCallback(() => { void runWarmCache(); }, { timeout: 3000 });
      } else {
        scheduledIsIdle = false;
        scheduledHandle = setTimeout(() => { void runWarmCache(); }, 250);
      }
    })
    .catch(() => {
      onAbort();
    });
}

// ---- Lazy Dynamic Module Loaders (Q6: Zero Tick-0 Critical Path Bloat) ----

let workbenchInstance = null;
let workbenchPromise = null;

let annotatorInstance = null;
let annotatorPromise = null;
let pendingAnnotMode = null;

let agentSuitePromise = null;
let tidewaveInstance = null;
let ldBridgeInstance = null;

let expertLspInstance = null;
let expertLspPromise = null;

let cdpManagerInstance = null;
let cdpManagerPromise = null;

let exportImportPromise = null;
let browserFsPromise = null;

// Strictly on-demand SVG QR renderer and unified Live Preview cancellation state
let p2pRenderQrSvg = null;
let p2pCancelGen = 0;

// Lazy workstation module singletons (Database Explorer, OPFS/DB controller, Terminal, Hex.pm)
let workspaceDbModule = null;
let workspaceDbModulePromise = null;
let workspaceDbInstance = null;
let workspaceDbGen = 0;
let workspaceDbVm = null;
let dbViewerInstance = null;
let dbViewerPromise = null;
let dbViewerFirstRefreshDone = false;
let dbViewerDeferredRefreshGen = 0;
let envPanelInstance = null;
let envPanelPromise = null;
let terminalModulePromise = null;
let hexPickerModulePromise = null;

// Active multi-tab Linux terminal sessions (panelId -> { session, paneEl, num })
const terminalSessions = new Map();
let nextTerminalNum = 1;

function getTerminalModule() {
  if (!terminalModulePromise) {
    terminalModulePromise = import("/terminal_panel.js").catch((err) => {
      terminalModulePromise = null;
      throw err;
    });
  }
  return terminalModulePromise;
}

function getHexPickerModule() {
  if (!hexPickerModulePromise) {
    hexPickerModulePromise = import("/hex_picker.js").catch((err) => {
      hexPickerModulePromise = null;
      throw err;
    });
  }
  return hexPickerModulePromise;
}

function loadWorkspaceDbModule() {
  if (workspaceDbModule) return Promise.resolve(workspaceDbModule);
  if (!workspaceDbModulePromise) {
    workspaceDbModulePromise = import("/workspace_db.js")
      .then((mod) => {
        workspaceDbModule = mod;
        return mod;
      })
      .catch((err) => {
        workspaceDbModulePromise = null;
        throw err;
      });
  }
  return workspaceDbModulePromise;
}

function disposeWorkspaceDbInstance() {
  if (workspaceDbInstance) {
    try {
      workspaceDbInstance.dispose?.();
    } catch {}
    workspaceDbInstance = null;
  }
  workspaceDbGen = 0;
  workspaceDbVm = null;
}

async function waitForOpfsWorkspaceReady(expectedGen = bootGen) {
  if (currentOpfsInitOnlyGen === expectedGen && currentOpfsInitOnlyPromise) {
    await currentOpfsInitOnlyPromise.catch(() => {});
  }
  if (expectedGen !== bootGen || !vm) {
    throw new Error("VM is not running");
  }
}

let currentSessionSecretKeyBase = "";
let currentBootedDbEngine = "sqlite";

async function getWorkspaceDb(expectedGen = bootGen, expectedVm = vm) {
  if (!expectedVm || expectedGen !== bootGen || vm !== expectedVm) {
    throw new Error("VM is not running");
  }
  if (workspaceDbInstance && workspaceDbGen === expectedGen && workspaceDbVm === expectedVm) {
    return workspaceDbInstance;
  }
  const mod = await loadWorkspaceDbModule();
  if (!expectedVm || expectedGen !== bootGen || vm !== expectedVm) {
    throw new Error("VM boot generation changed");
  }
  if (workspaceDbInstance && workspaceDbGen === expectedGen && workspaceDbVm === expectedVm) {
    return workspaceDbInstance;
  }
  disposeWorkspaceDbInstance();
  const isStale = () => !expectedVm || (vm !== expectedVm && teardownVm !== expectedVm);
  const assertActive = () => {
    if (isStale()) throw new Error("VM instance is no longer active");
  };
  workspaceDbInstance = mod.createWorkspaceDbController({
    isStale,
    isDataDiskPersistent: () => vmDataDiskPersistent,
    sessionSecretKeyBase: currentSessionSecretKeyBase,
    prebootDbEngine: currentBootedDbEngine,
    execInVm: async (cmd) => {
      assertActive();
      const r = await expectedVm.exec("sh", ["-c", cmd], { user: "root" });
      assertActive();
      return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
    },
    spawnInVm: (file, args, opts) => {
      assertActive();
      return expectedVm.spawn(file, args, opts);
    },
    readFileBytes: (relPath, opts) => {
      assertActive();
      return vmFileOps.readFileBytes(relPath, opts);
    },
    fetchInVm: async (url, init) => {
      assertActive();
      return init !== undefined ? expectedVm.fetch(url, init) : expectedVm.fetch(url);
    },
    logVm,
    onDbChange: (info) => {
      if (!isStale() && expectedGen === bootGen) renderMachineDbStatus(info);
    },
    onServerState: (state, detail, meta) => {
      if (!isStale() && expectedGen === bootGen) handlePhoenixServerState(state, detail, meta);
    },
  });
  workspaceDbGen = expectedGen;
  workspaceDbVm = expectedVm;
  return workspaceDbInstance;
}

function getWorkbench() {
  if (workbenchInstance) return Promise.resolve(workbenchInstance);
  if (!workbenchPromise) {
    workbenchPromise = import("/editor_workbench.js")
      .then(({ createEditorWorkbench }) => {
        workbenchInstance = createEditorWorkbench({
          treeEl: $("file-tree"),
          dock,
          readFile: (p) => vmFileOps.readFile(p),
          writeFile: (p, content) =>
            vmFileOps.writeFile(p, content, {
              syncWorkbench: false,
              triggerReload: p !== "mix.exs" && p !== "mix.lock",
            }),
          onSaveMetric: (msg, cls) => setSaveMetric(msg, cls),
          onDocOpened: (path, content) => expertLspInstance?.ensureDocOpened(path, content),
          onDocSaved: (path, content) => expertLspInstance?.notifyDidSave(path, content),
          onDocClosed: (path) => expertLspInstance?.notifyDidClose?.(path),
          onCreateFile: (relPath) => vmFileOps.createFile(relPath),
          onCreateFolder: (relPath) => vmFileOps.createFolder(relPath),
          onRenamePath: (oldPath, newPath, isDir) => vmFileOps.renamePath(oldPath, newPath, isDir),
          onDeletePath: (relPath, isDir) => vmFileOps.deletePath(relPath, isDir),
          onDuplicateFile: (relPath) => vmFileOps.duplicateFile(relPath),
          onDownloadPath: (relPath, isDir) => vmFileOps.downloadPath(relPath, isDir),
          onUploadToDir: (dirPath) => triggerUploadPicker(dirPath),
          onDropEntries: (dt, targetDir) => vmFileOps.uploadDroppedEntries(dt, targetDir),
          renderStatusSlot: (relPath, slotEl) => {
            if (relPath !== "mix.exs") return;
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "cm-dock-hex-btn";
            btn.title = "Search Hex.pm and add a dependency to mix.exs";
            btn.textContent = "Add Hex Package";
            btn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              void openHexPickerModal();
            });
            slotEl.appendChild(btn);
          },
        });
        return workbenchInstance;
      })
      .catch((err) => {
        workbenchPromise = null;
        throw err;
      });
  }
  return workbenchPromise;
}

function getAnnotator() {
  if (annotatorInstance) return Promise.resolve(annotatorInstance);
  if (!annotatorPromise) {
    annotatorPromise = import("/annotator.js")
      .then(({ createPreviewAnnotator }) => {
        annotatorInstance = createPreviewAnnotator({
          iframe: previewFrame,
          canvas: annotCanvas,
          overlayLayer,
          hoverBox,
          hoverTip,
          onChange: renderAnnotChips,
          onJumpToSource: ({ file, line }) => {
            focusEditorPanel();
            getWorkbench()
              .then((wb) => wb.revealLocation(file, line))
              .catch((err) => logVm(`Jump error (${err.message})`));
            setSaveMetric(`Jumped to ${file}:${line}`, "ok");
          },
          onAskAi: () => {
            focusAgentPanel();
          },
        });
        if (pendingAnnotMode) {
          annotatorInstance.setMode(pendingAnnotMode);
          pendingAnnotMode = null;
        }
        return annotatorInstance;
      })
      .catch((err) => {
        annotatorPromise = null;
        throw err;
      });
  }
  return annotatorPromise;
}

function getAgentSuite() {
  if (!agentSuitePromise) {
    agentSuitePromise = Promise.all([
      import("/agent.js"),
      import("/live_debugger_bridge.js"),
    ])
      .then(([agentMod, ldMod]) => {
        tidewaveInstance = new agentMod.TidewaveMcpClient("/__vm/4000/tidewave/mcp");
        ldBridgeInstance = ldMod.createLiveDebuggerBridge(tidewaveInstance);
        return {
          tidewave: tidewaveInstance,
          ldBridge: ldBridgeInstance,
          runAgentTurn: agentMod.runAgentTurn,
        };
      })
      .catch((err) => {
        agentSuitePromise = null;
        throw err;
      });
  }
  return agentSuitePromise;
}

function getExpertLsp() {
  if (expertLspInstance) return Promise.resolve(expertLspInstance);
  if (!expertLspPromise) {
    expertLspPromise = Promise.all([import("/expert_lsp.js"), getWorkbench()])
      .then(([{ createExpertLspManager }, wb]) => {
        let lspAttached = false;
        expertLspInstance = createExpertLspManager({
          getVm: () => vm || teardownVm,
          execInVm: execInVmOrTeardown,
          getPresetKey: () => presetDropdown.getValue(),
          getOpenDocs: () => wb.getOpenDocs(),
          getViewsForPath: (p) => wb.getViewsForPath(p),
          onJumpToLocation: ({ file, line }) => {
            focusEditorPanel();
            wb.revealLocation(file, line).catch((err) => logVm(`LSP jump error (${err.message})`));
            setSaveMetric(`LSP -> ${file}:${line}`, "ok");
          },
          onLog: (line) => logVm(line),
          onStateChange: ({ state, message, errors, warnings, stderrTail }) => {
            const isOn = state === "starting" || state === "indexing" || state === "ready";
            btnLspPill.className = `mp-cc-tile lsp-${state}`;
            btnLspPill.setAttribute("aria-checked", isOn ? "true" : "false");
            btnLspRestart?.classList.toggle("hidden", state !== "error");

            if (state === "off") {
              lspPillText.textContent = "Off";
              lspPillText.className = "mp-cc-sub";
              if (lspAttached) {
                lspAttached = false;
                wb.setLspExtensionFactory(null);
              }
            } else if (state === "starting") {
              lspPillText.textContent = "Starting";
              lspPillText.className = "mp-cc-sub";
            } else if (state === "indexing") {
              lspPillText.textContent = "Indexing";
              lspPillText.className = "mp-cc-sub";
            } else if (state === "ready") {
              const counts = errors || warnings ? ` (${errors}E ${warnings}W)` : "";
              lspPillText.textContent = `Ready${counts}`;
              lspPillText.className = "mp-cc-sub";
              if (!lspAttached) {
                lspAttached = true;
                wb.setLspExtensionFactory((path) => expertLspInstance.createCmExtensions(path));
              }
            } else {
              lspPillText.textContent = "Error";
              lspPillText.className = "mp-cc-sub";
              if (lspAttached) {
                lspAttached = false;
                wb.setLspExtensionFactory(null);
              }
            }

            const showErr = state === "error";
            lspPopTitle.textContent = message ? `Expert LSP (${message})` : "Expert LSP Error";
            if (showErr && stderrTail) {
              lspPopStderr.textContent = stderrTail;
              lspPopStderr.classList.remove("hidden");
            } else {
              lspPopStderr.textContent = "";
              lspPopStderr.classList.add("hidden");
            }
            lspErrorBox?.classList.toggle("hidden", !showErr);
          },
        });
        return expertLspInstance;
      })
      .catch((err) => {
        expertLspPromise = null;
        throw err;
      });
  }
  return expertLspPromise;
}

function getCdpManager() {
  if (cdpManagerInstance) return Promise.resolve(cdpManagerInstance);
  if (!cdpManagerPromise) {
    cdpManagerPromise = import("/cdp_client.js")
      .then(({ createHeadlessCdpManager }) => {
        cdpManagerInstance = createHeadlessCdpManager({
          getVm: () => vm || teardownVm,
          execInVm: execInVmOrTeardown,
          getCdpDevice: () => getCdpConfig()?.device || "/dev/wde",
          onLog: (line) => logVm(line),
          onStateChange: ({ state, message }) => {
            const isOn = state === "starting" || state === "ready";
            btnCdpPill.className = `mp-cc-tile cdp-${state}`;
            btnCdpPill.setAttribute("aria-checked", isOn ? "true" : "false");
            if (state === "off") {
              cdpPillText.textContent = "Off";
              cdpPillText.className = "mp-cc-sub";
              btnCdpShot.classList.add("hidden");
            } else if (state === "starting") {
              cdpPillText.textContent = "Starting";
              cdpPillText.className = "mp-cc-sub";
              btnCdpShot.classList.add("hidden");
            } else if (state === "ready") {
              cdpPillText.textContent = "Ready";
              cdpPillText.className = "mp-cc-sub";
              btnCdpShot.classList.remove("hidden");
            } else {
              cdpPillText.textContent = "Error";
              cdpPillText.className = "mp-cc-sub";
              btnCdpShot.classList.add("hidden");
            }
            btnCdpPill.title = message || "In-VM Headless Chromium CDP";
          },
        });
        return cdpManagerInstance;
      })
      .catch((err) => {
        cdpManagerPromise = null;
        throw err;
      });
  }
  return cdpManagerPromise;
}

function getExportImport() {
  if (!exportImportPromise) {
    exportImportPromise = import("/export_import.js").catch((err) => {
      exportImportPromise = null;
      throw err;
    });
  }
  return exportImportPromise;
}

function getBrowserFs() {
  if (!browserFsPromise) {
    browserFsPromise = import("/browser_fs.js")
      .then((m) => m.browserFs)
      .catch((err) => {
        browserFsPromise = null;
        throw err;
      });
  }
  return browserFsPromise;
}

function preloadUiModulesInBackground() {
  getWorkbench().catch(() => {});
  getAnnotator().catch(() => {});
  getAgentSuite().catch(() => {});
  getCdpManager().catch(() => {});
}

// ---- Custom Dropdowns (zero native <select>) & Named Multi-Profile AI Presets ----

const BUILTIN_LABEL_BY_ID = Object.fromEntries(BUILTIN_AI_PROVIDERS.map((p) => [p.id, p.label]));
const NEW_PROFILE_ID = "__new_profile__";

// Hydrate strictly NON-SECRET profile metadata from localStorage (API keys stay RAM-only in apiKeysByProvider)
const initialProfilesState = sanitizeAiProfilesState(readPref(AI_PROFILES_STORAGE_KEY));

// Ordered named custom profiles ({ id, name }, capped at MAX_CUSTOM_PROFILES)
let customProfiles = initialProfilesState.custom.map(({ id, name }) => ({ id, name }));

// Per-profile non-secret config ({ apiFormat, baseUrl, model, reasoningEffort })
const aiConfigsByProvider = new Map();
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

function getProviderDisplayName(id) {
  if (isBuiltinProviderId(id)) return BUILTIN_LABEL_BY_ID[id] || id;
  const custom = customProfiles.find((p) => p.id === id);
  if (custom?.name) return custom.name;
  return String(id || "AI");
}

function saveAiProfilesToStorage() {
  // Zero-trust invariant: persist strictly non-secret metadata ONLY (ZERO API keys)
  const serialized = serializeAiProfilesState({
    activeId: currentProvider,
    configsByProvider: aiConfigsByProvider,
    customProfiles,
  });
  writePref(AI_PROFILES_STORAGE_KEY, serialized);
}

function buildProviderDropdownOptions() {
  const opts = BUILTIN_AI_PROVIDERS.map((p) => ({
    value: p.id,
    label: p.label,
    sub: p.sub,
  }));
  if (customProfiles.length > 0) {
    opts.push({ divider: true });
    for (const p of customProfiles) {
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
        customProfiles.length >= MAX_CUSTOM_PROFILES
          ? `Limit reached (${MAX_CUSTOM_PROFILES}/${MAX_CUSTOM_PROFILES})`
          : "DeepSeek, relay, Ollama, vLLM",
    },
    {
      value: "__configure__",
      label: "AI Provider Settings...",
      sub: "Edit endpoints, formats & RAM keys",
    }
  );
  return opts;
}

// ---- Unified Workspace Control Center Popover & Segmented Compute Control ----

const PRESET_META = {
  "1c-1g": {
    trigger: "1C / 1G",
    title: "1 vCPU, 1 GiB RAM",
  },
  "4c-1g": {
    trigger: "4C / 1G",
    title: "4 vCPU, 1 GiB RAM",
  },
  "8c-2g": {
    trigger: "8C / 2G",
    title: "8 vCPU, 2 GiB RAM",
  },
};

let currentPresetKey = window.crossOriginIsolated ? "4c-1g" : "1c-1g";
let activeBootedPresetKey = null;

function getDirtyEditorFiles() {
  if (!workbenchInstance) return [];
  if (typeof workbenchInstance.getDirtyFiles === "function") {
    return workbenchInstance.getDirtyFiles();
  }
  if (typeof workbenchInstance.getOpenDocs === "function") {
    return workbenchInstance.getOpenDocs().filter((d) => d?.dirty).map((d) => d.path);
  }
  return (workbenchInstance.getAllFiles?.() || []).filter((f) => f && f.dirty);
}

function isMachinePopoverOpen() {
  return Boolean(machinePopoverEl && !machinePopoverEl.classList.contains("hidden"));
}

function setMachinePopoverOpen(open) {
  if (!machinePopoverEl || !machineControlEl || !btnMachineControl) return;
  const next = Boolean(open);
  if (next) {
    closeAllDropdowns();
    closeMobileSheetsAndDrawer();
    hideLiveQrHoverPopover();
    syncPanelToggleChips();
    syncMobileLayoutControls();
    void refreshStorageResilienceUi();
    if (vm && workspaceDbInstance) {
      workspaceDbInstance.inspectDatabase().catch(() => {});
      if (lastDbInfo.engine === "postgres" || lastDbInfo.manualPostgresMode || lastDbInfo.postgresRunning) {
        void prefetchDbConfigSnippet();
      }
    }
  }
  machinePopoverEl.classList.toggle("hidden", !next);
  machineControlEl.classList.toggle("open", next);
  btnMachineControl.setAttribute("aria-expanded", next ? "true" : "false");
  syncMobileBackdrop();
}

btnMachineControl?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMachinePopoverOpen(!isMachinePopoverOpen());
});

document.addEventListener("pointerdown", (ev) => {
  if (
    isMachinePopoverOpen() &&
    !machineControlEl.contains(ev.target) &&
    !ev.target?.closest?.("#btn-mobile-menu-machine")
  ) {
    setMachinePopoverOpen(false);
  }
});

function renderPresetControl() {
  const canSmp = Boolean(window.crossOriginIsolated);
  const meta = PRESET_META[currentPresetKey] || {
    trigger: currentPresetKey,
    title: "Custom compute preset",
  };
  if (machinePresetLabelEl) machinePresetLabelEl.textContent = meta.trigger;
  if (mpPresetDescEl) {
    if (!canSmp) {
      mpPresetDescEl.textContent = "Single-core mode (SharedArrayBuffer unavailable)";
      mpPresetDescEl.classList.remove("hidden");
    } else {
      mpPresetDescEl.textContent = "";
      mpPresetDescEl.classList.add("hidden");
    }
  }
  if (presetSegmentedEl) {
    presetSegmentedEl.querySelectorAll(".mp-seg-btn").forEach((btn) => {
      const presetId = btn.dataset.preset;
      const requiresCoi = presetId === "4c-1g" || presetId === "8c-2g";
      const disabled = !canSmp && requiresCoi;
      const active = presetId === currentPresetKey;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-checked", active ? "true" : "false");
      btn.disabled = disabled;
      btn.title = disabled
        ? "Requires Cross-Origin Isolation / SharedArrayBuffer"
        : PRESET_META[presetId]?.title || "";
    });
  }
}

const presetDropdown = {
  getValue: () => currentPresetKey,
  setValue(val, silent = true) {
    if (!val) return;
    const effective = !window.crossOriginIsolated && val !== "1c-1g" ? "1c-1g" : val;
    const changed = currentPresetKey !== effective;
    currentPresetKey = effective;
    renderPresetControl();
    if (!silent && changed && manifest) {
      bootPreset(effective);
    }
  },
};

presetSegmentedEl?.querySelectorAll(".mp-seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (btn.disabled) return;
    const val = btn.dataset.preset;
    if (!val || val === currentPresetKey) return;
    setMachinePopoverOpen(false);
    presetDropdown.setValue(val, false);
  });
});
renderPresetControl();

let currentProvider = initialProfilesState.activeId;

const initialActiveCfg =
  aiConfigsByProvider.get(currentProvider) || aiConfigsByProvider.get("anthropic");

const reasoningDropdown = createDropdown($("reasoning-dropdown"), {
  value: initialActiveCfg.reasoningEffort || "default",
  direction: "up",
  prefixIcon: "reasoning",
  options: getReasoningEffortOptions({
    provider: currentProvider,
    apiFormat: initialActiveCfg.apiFormat,
    model: initialActiveCfg.model,
    baseUrl: initialActiveCfg.baseUrl,
  }),
  onChange: (effort) => {
    const cfg = aiConfigsByProvider.get(currentProvider);
    if (!cfg) return;
    cfg.reasoningEffort = normalizeReasoningEffort(effort, {
      provider: currentProvider,
      apiFormat: cfg.apiFormat,
      model: cfg.model,
      baseUrl: cfg.baseUrl,
    });
    saveAiProfilesToStorage();
    syncMobileAiModelTrigger();
  },
});

function syncReasoningDropdown(provider = currentProvider) {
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
  reasoningDropdown.setOptions(opts, clamped);
  syncMobileAiModelTrigger();
}

const modelDropdown = createDropdown($("model-dropdown"), {
  value: initialActiveCfg.model,
  direction: "up",
  allowCustom: true,
  customPlaceholder: "Enter custom model ID...",
  options: getModelsForProfile(currentProvider, initialActiveCfg),
  onChange: (modelId) => {
    const trimmed = sanitizeModelId(modelId);
    const cfg = aiConfigsByProvider.get(currentProvider);
    if (cfg && trimmed) {
      cfg.model = trimmed;
      if (trimmed !== modelId) modelDropdown.setValue(trimmed, true);
      syncReasoningDropdown(currentProvider);
      saveAiProfilesToStorage();
      syncMobileAiModelTrigger();
    }
  },
});

function syncModelDropdownForProvider(provider = currentProvider) {
  const cfg = aiConfigsByProvider.get(provider);
  const list = getModelsForProfile(provider, cfg);
  const nextModel = cfg?.model || list[0]?.value || "";
  if (cfg && !cfg.model && nextModel) cfg.model = nextModel;
  modelDropdown.setOptions(list, nextModel);
  syncMobileAiModelTrigger();
}

const providerDropdown = createDropdown($("provider-dropdown"), {
  value: currentProvider,
  direction: "up",
  options: buildProviderDropdownOptions(),
  onChange: (provider) => {
    if (provider === "__add_profile__") {
      providerDropdown.setValue(currentProvider, true);
      if (customProfiles.length >= MAX_CUSTOM_PROFILES) {
        openAiSettingsModal(currentProvider, {
          errorMsg: `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached. Delete an existing profile to add another.`,
        });
      } else {
        openAiSettingsModal(NEW_PROFILE_ID);
      }
      return;
    }
    if (provider === "__configure__") {
      providerDropdown.setValue(currentProvider, true);
      openAiSettingsModal(currentProvider);
      return;
    }
    if (!aiConfigsByProvider.has(provider)) {
      providerDropdown.setValue(currentProvider, true);
      return;
    }
    currentProvider = provider;
    syncModelDropdownForProvider(provider);
    syncReasoningDropdown(provider);
    syncKeyPill();
    saveAiProfilesToStorage();
    const cfg = aiConfigsByProvider.get(provider);
    if (!(cfg?.baseUrl || "").trim()) {
      openAiSettingsModal(provider, { focusField: "url" });
    }
  },
});

function syncProviderDropdown() {
  providerDropdown.setOptions(buildProviderDropdownOptions(), currentProvider);
  syncMobileAiModelTrigger();
}

function syncMobileAiModelTrigger() {
  if (!btnAiMobileModel) return;
  const cfg = aiConfigsByProvider.get(currentProvider);
  const list = getModelsForProfile(currentProvider, cfg);
  const activeModel = cfg?.model || list[0]?.value || "";
  const matchedModel = list.find((o) => !o.divider && o.value === activeModel);
  const modelDisplay = matchedModel ? (matchedModel.shortLabel || matchedModel.label) : (activeModel || "Model");
  const providerDisplay = getProviderDisplayName(currentProvider);
  const spec = cfg
    ? {
        provider: currentProvider,
        apiFormat: cfg.apiFormat,
        model: activeModel,
        baseUrl: cfg.baseUrl,
      }
    : null;
  const reasoningOpts = spec ? getReasoningEffortOptions(spec) : [];
  const reasoningVal = cfg?.reasoningEffort || "default";
  const matchedReasoning = reasoningOpts.find((o) => !o.divider && o.value === reasoningVal);
  const reasoningDisplay = matchedReasoning ? (matchedReasoning.shortLabel || matchedReasoning.label) : reasoningVal;

  if (aiMobileModelLabelEl) {
    aiMobileModelLabelEl.textContent = modelDisplay;
  }
  btnAiMobileModel.title = `${providerDisplay} / ${modelDisplay} (${reasoningDisplay})`;
  btnAiMobileModel.setAttribute(
    "aria-label",
    `AI options, ${providerDisplay}, ${modelDisplay}, ${reasoningDisplay}`
  );
}
syncMobileAiModelTrigger();

function resolveEffectiveCustomProfileId() {
  if (isCustomProfileId(currentProvider) && aiConfigsByProvider.has(currentProvider)) {
    return currentProvider;
  }
  for (const p of customProfiles) {
    if (getProviderReadiness(p.id).ready) return p.id;
  }
  for (const p of customProfiles) {
    const cfg = aiConfigsByProvider.get(p.id);
    if (cfg?.baseUrl?.trim()) return p.id;
  }
  return null;
}

function getProviderConfig(provider) {
  if (isLlmProxyDisabled()) {
    return { apiKey: null, baseUrl: null, apiFormat: "openai_chat" };
  }
  const p = String(provider || "").trim().toLowerCase();
  const targetId = p === "custom" ? resolveEffectiveCustomProfileId() : p;
  if (!targetId) {
    return { apiKey: null, baseUrl: null, apiFormat: "openai_chat" };
  }
  const cfg = aiConfigsByProvider.get(targetId);
  const apiKey = apiKeysByProvider.get(targetId);
  const defaultUrl = Object.hasOwn(DEFAULT_ENDPOINTS, targetId) ? DEFAULT_ENDPOINTS[targetId] : "";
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

function getCdpConfig() {
  const top = manifest?.cdpHeadless || null;
  const img = manifest?.images?.cdpHeadless || null;
  if (!top && !img) return null;
  return {
    url: img?.url || top?.url || null,
    sha256: img?.sha256 || top?.sha256 || undefined,
    bytes: img?.bytes || top?.bytes || null,
    device: top?.device || img?.device || "/dev/wde",
  };
}

function getPostgresConfig() {
  const top = manifest?.postgres || null;
  const img = manifest?.images?.postgres || null;
  if (!top && !img) return null;
  return {
    url: img?.url || top?.url || null,
    sha256: img?.sha256 || top?.sha256 || undefined,
    bytes: img?.bytes || top?.bytes || null,
    device: top?.device || img?.device || "/dev/wdf",
  };
}

// ---- VS Code-Style Unified Free-Docking Workspace, Terminals, DB Viewer & Fullscreen ----

const DOCK_STORAGE_KEY = DEFAULT_DOCK_STORAGE_KEY;
const DEFAULT_ENTRY_FILE = "lib/demo_web/live/home_live.ex";
const DEFAULT_ENTRY_PANEL_ID = `file:${DEFAULT_ENTRY_FILE}`;
const MOBILE_LAYOUT_STORAGE_KEY = "phx_mobile_layout_mode";
const MOBILE_SPLIT_RATIO_STORAGE_KEY = "phx_mobile_split_ratio";
const MOBILE_SPLIT_PRIMARY_STORAGE_KEY = "phx_mobile_split_primary";
const MOBILE_SPLIT_SECONDARY_STORAGE_KEY = "phx_mobile_split_secondary";
const VALID_MOBILE_LAYOUT_MODES = new Set(["single", "split-v", "split-h", "desktop"]);
const VALID_MOBILE_PANEL_KEYS = new Set([
  "preview",
  "code",
  "database",
  "env",
  "logs",
  "debugger",
  "terminal",
  "agent",
]);
const MOBILE_SECONDARY_PANELS = new Set(["database", "env", "logs", "debugger", "agent"]);

const mobilePhoneMql =
  typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(max-width: 768px)")
    : null;
const mobileTabletMql =
  typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(max-width: 1024px)")
    : null;
const mobileCoarseMql =
  typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(hover: none) and (pointer: coarse)")
    : null;

const AGENT_PROMPT_PLACEHOLDER_DESKTOP =
  "Ask AI to inspect Tidewave or edit picked elements... (Cmd+Enter to send)";
const AGENT_PROMPT_PLACEHOLDER_MOBILE =
  "Ask AI to inspect Tidewave or edit picked elements...";

let mobileActiveMode = "desktop";
let lastNonDesktopMobileMode = "single";
let mobileSinglePanelId = "preview";
let mobileSecondaryPanelId = DEFAULT_ENTRY_PANEL_ID;
let mobileSplitPrimaryKey = null;
let mobileSplitSecondaryKey = null;
let mobileSplitPairCustomized = false;
let mobileSplitPrimaryPanelId = "preview";
let mobileSplitSecondaryPanelId = DEFAULT_ENTRY_PANEL_ID;
let mobileSplitFocusedSlot = "primary";
let mobileSplitCollapsedSlot = null;
let lastFilePanelId = DEFAULT_ENTRY_PANEL_ID;
let lastTermPanelId = null;
let mobileSplitRatio = DEFAULT_MOBILE_SPLIT_RATIO;
let mobileExplorerOpen = false;
let mobileToolsSheetOpen = false;
let mobileMenuSheetOpen = false;
let mobilePanePickerOpen = false;
let mobileAiOptionsSheetOpen = false;
let mobilePanePickerSlot = "primary";
let mobileApplyingLayout = false;
let exportDropdown = null;
let exportDropdownOpen = false;
let mobileBaselineViewportHeight = 0;
let mobileBaselineOrientation = "";
let mobileTextInputFocused = false;
let mobileFocusOutTimer = null;
let mobileKbdSawShrink = false;
let mobileKbdDismissedWhileFocused = false;

function clearMobileKbdFocusState() {
  if (mobileFocusOutTimer) {
    clearTimeout(mobileFocusOutTimer);
    mobileFocusOutTimer = null;
  }
  mobileTextInputFocused = false;
  mobileKbdSawShrink = false;
  mobileKbdDismissedWhileFocused = false;
}

const MOBILE_TEXT_INPUT_TYPES = new Set([
  "",
  "text",
  "search",
  "url",
  "email",
  "tel",
  "password",
  "number",
]);

function isTextEditableElement(el) {
  if (!el || el.nodeType !== 1 || !Boolean(el.isConnected)) return false;
  if (el.disabled || el.readOnly) return false;
  const tag = (el.tagName || "").toUpperCase();
  if (tag === "TEXTAREA") return true;
  if (tag === "INPUT") {
    const type = String(el.getAttribute("type") || el.type || "text").toLowerCase().trim();
    return MOBILE_TEXT_INPUT_TYPES.has(type);
  }
  if (el.isContentEditable || el.getAttribute("contenteditable") === "true") {
    return true;
  }
  if (typeof el.classList?.contains === "function" && el.classList.contains("cm-content")) {
    return true;
  }
  if (typeof el.closest === "function" && el.closest('[contenteditable="true"], .cm-content')) {
    return true;
  }
  return false;
}

function isCoarseTouchDevice() {
  if (typeof window === "undefined") return false;
  if (typeof window.matchMedia === "function") {
    return Boolean(window.matchMedia("(hover: none) and (pointer: coarse)")?.matches);
  }
  const hasTouch =
    (typeof navigator !== "undefined" && Number(navigator.maxTouchPoints) > 0) ||
    "ontouchstart" in window;
  return Boolean(hasTouch && isCompactViewport());
}

function clampMobileSplitRatio(val) {
  const n = typeof val === "number" ? val : Number(val);
  if (!Number.isFinite(n)) return DEFAULT_MOBILE_SPLIT_RATIO;
  return Math.max(MIN_MOBILE_SPLIT_RATIO, Math.min(MAX_MOBILE_SPLIT_RATIO, n));
}

function readSavedMobileLayoutMode() {
  const raw = readPref(MOBILE_LAYOUT_STORAGE_KEY, "");
  return VALID_MOBILE_LAYOUT_MODES.has(raw) ? raw : "";
}

function saveMobileLayoutMode(mode) {
  if (!VALID_MOBILE_LAYOUT_MODES.has(mode)) return;
  writePref(MOBILE_LAYOUT_STORAGE_KEY, mode);
}

function readSavedMobileSplitRatio() {
  const raw = readPref(MOBILE_SPLIT_RATIO_STORAGE_KEY, "");
  if (!raw) return DEFAULT_MOBILE_SPLIT_RATIO;
  return clampMobileSplitRatio(Number(raw));
}

function saveMobileSplitRatio(ratio) {
  const clamped = clampMobileSplitRatio(ratio);
  mobileSplitRatio = clamped;
  writePref(MOBILE_SPLIT_RATIO_STORAGE_KEY, clamped.toFixed(4));
}

function readSavedMobileSplitPair() {
  const primary = readPref(MOBILE_SPLIT_PRIMARY_STORAGE_KEY);
  const secondary = readPref(MOBILE_SPLIT_SECONDARY_STORAGE_KEY);
  if (
    VALID_MOBILE_PANEL_KEYS.has(primary) &&
    VALID_MOBILE_PANEL_KEYS.has(secondary) &&
    primary !== secondary
  ) {
    return { primaryKey: primary, secondaryKey: secondary, customized: true };
  }
  return { primaryKey: null, secondaryKey: null, customized: false };
}

function saveMobileSplitPair(primaryKey, secondaryKey) {
  if (
    !VALID_MOBILE_PANEL_KEYS.has(primaryKey) ||
    !VALID_MOBILE_PANEL_KEYS.has(secondaryKey) ||
    primaryKey === secondaryKey
  ) {
    return;
  }
  mobileSplitPrimaryKey = primaryKey;
  mobileSplitSecondaryKey = secondaryKey;
  mobileSplitPairCustomized = true;
  writePref(MOBILE_SPLIT_PRIMARY_STORAGE_KEY, primaryKey);
  writePref(MOBILE_SPLIT_SECONDARY_STORAGE_KEY, secondaryKey);
}

function clearSavedMobileSplitPair() {
  mobileSplitPrimaryKey = null;
  mobileSplitSecondaryKey = null;
  mobileSplitPairCustomized = false;
  removePref(MOBILE_SPLIT_PRIMARY_STORAGE_KEY);
  removePref(MOBILE_SPLIT_SECONDARY_STORAGE_KEY);
}

mobileSplitRatio = readSavedMobileSplitRatio();
{
  const savedPair = readSavedMobileSplitPair();
  mobileSplitPrimaryKey = savedPair.primaryKey;
  mobileSplitSecondaryKey = savedPair.secondaryKey;
  mobileSplitPairCustomized = savedPair.customized;
}

function isPhoneViewport() {
  if (mobilePhoneMql) return Boolean(mobilePhoneMql.matches);
  return typeof window !== "undefined" && window.innerWidth <= 768;
}

function isCompactViewport() {
  if (mobileTabletMql) return Boolean(mobileTabletMql.matches);
  return typeof window !== "undefined" && window.innerWidth <= 1024;
}

function isMobileModeActive() {
  return mobileActiveMode !== "desktop";
}

function isMobileSplitMode(mode = mobileActiveMode) {
  return mode === "split-v" || mode === "split-h";
}

function resolveEffectiveMobileLayoutMode() {
  if (!isCompactViewport()) return "desktop";
  const saved = readSavedMobileLayoutMode();
  if (isPhoneViewport()) {
    return saved || "single";
  }
  if (saved === "single" || saved === "split-v" || saved === "split-h") {
    return saved;
  }
  return "desktop";
}

function panelIdToLogicalKey(panelId) {
  if (typeof panelId !== "string" || !panelId) return null;
  if (panelId === "preview") return "preview";
  if (panelId === "code" || panelId.startsWith("file:")) return "code";
  if (panelId === "terminal" || panelId.startsWith("term:")) return "terminal";
  if (MOBILE_SECONDARY_PANELS.has(panelId)) return panelId;
  return null;
}

function isSecondaryMobilePanel(panelId) {
  if (typeof panelId !== "string" || !panelId) return false;
  return MOBILE_SECONDARY_PANELS.has(panelId) || panelId.startsWith("term:");
}

function getDefaultMobileSplitKeys(mode) {
  if (mode === "split-h") {
    return { primaryKey: "code", secondaryKey: "preview" };
  }
  return { primaryKey: "preview", secondaryKey: "code" };
}

function getEffectiveMobileSplitKeys(mode) {
  if (
    mobileSplitPairCustomized &&
    VALID_MOBILE_PANEL_KEYS.has(mobileSplitPrimaryKey) &&
    VALID_MOBILE_PANEL_KEYS.has(mobileSplitSecondaryKey) &&
    mobileSplitPrimaryKey !== mobileSplitSecondaryKey
  ) {
    return { primaryKey: mobileSplitPrimaryKey, secondaryKey: mobileSplitSecondaryKey };
  }
  return getDefaultMobileSplitKeys(mode);
}

function syncAgentPromptPlaceholder() {
  if (!agentPromptEl) return;
  const compactOrTouch = isMobileModeActive() || isPhoneViewport() || isCoarseTouchDevice();
  agentPromptEl.placeholder = compactOrTouch
    ? AGENT_PROMPT_PLACEHOLDER_MOBILE
    : AGENT_PROMPT_PLACEHOLDER_DESKTOP;
}

function restoreComposerDropdownsToFooter() {
  if (!composerPickersEl) return;
  if (providerDropdownEl && providerDropdownEl.parentNode !== composerPickersEl) {
    composerPickersEl.appendChild(providerDropdownEl);
  }
  if (modelDropdownEl && modelDropdownEl.parentNode !== composerPickersEl) {
    composerPickersEl.appendChild(modelDropdownEl);
  }
  if (reasoningDropdownEl && reasoningDropdownEl.parentNode !== composerPickersEl) {
    composerPickersEl.appendChild(reasoningDropdownEl);
  }
}

function mountComposerDropdownsInMobileSheet() {
  if (mobileAiSlotProviderEl && providerDropdownEl && providerDropdownEl.parentNode !== mobileAiSlotProviderEl) {
    mobileAiSlotProviderEl.appendChild(providerDropdownEl);
  }
  if (mobileAiSlotModelEl && modelDropdownEl && modelDropdownEl.parentNode !== mobileAiSlotModelEl) {
    mobileAiSlotModelEl.appendChild(modelDropdownEl);
  }
  if (mobileAiSlotReasoningEl && reasoningDropdownEl && reasoningDropdownEl.parentNode !== mobileAiSlotReasoningEl) {
    mobileAiSlotReasoningEl.appendChild(reasoningDropdownEl);
  }
}

function syncMobileBackdrop() {
  if (!mobileSheetBackdropEl) return;
  const machineOpenMobile = (isMobileModeActive() || isPhoneViewport()) && isMachinePopoverOpen();
  const shareOpenMobile = (isMobileModeActive() || isPhoneViewport()) && exportDropdownOpen;
  const menuOpenCompact = isCompactViewport() && mobileMenuSheetOpen;
  const aiOptionsOpenMobile = (isMobileModeActive() || isPhoneViewport()) && mobileAiOptionsSheetOpen;
  const anyOverlay =
    mobileExplorerOpen ||
    mobileToolsSheetOpen ||
    mobilePanePickerOpen ||
    aiOptionsOpenMobile ||
    menuOpenCompact ||
    machineOpenMobile ||
    shareOpenMobile;
  mobileSheetBackdropEl.classList.toggle("hidden", !anyOverlay);
}

function setMobileAiOptionsSheetOpen(open) {
  const next = Boolean(open) && (isMobileModeActive() || isPhoneViewport());
  if (next) {
    closeAllDropdowns();
    setMobileExplorerOpen(false);
    setMobileToolsSheetOpen(false);
    setMobileMenuSheetOpen(false);
    setMobilePanePickerOpen(false);
    setMachinePopoverOpen(false);
    mountComposerDropdownsInMobileSheet();
  } else {
    if (mobileAiOptionsSheetOpen) {
      closeAllDropdowns();
    }
    restoreComposerDropdownsToFooter();
  }
  mobileAiOptionsSheetOpen = next;
  mobileAiOptionsSheetEl?.classList.toggle("hidden", !next);
  btnAiMobileModel?.setAttribute("aria-expanded", next ? "true" : "false");
  syncMobileAiModelTrigger();
  syncMobileBackdrop();
}

function setMobileExplorerOpen(open) {
  const next = Boolean(open) && isMobileModeActive();
  if (next) {
    closeAllDropdowns();
    setMobileToolsSheetOpen(false);
    setMobileMenuSheetOpen(false);
    setMobilePanePickerOpen(false);
    setMobileAiOptionsSheetOpen(false);
    setMachinePopoverOpen(false);
  }
  mobileExplorerOpen = next;
  document.body.classList.toggle("mobile-explorer-open", next);
  syncMobileBackdrop();
}

function setMobileToolsSheetOpen(open) {
  const next = Boolean(open) && isMobileModeActive();
  if (next) {
    closeAllDropdowns();
    setMobileExplorerOpen(false);
    setMobileMenuSheetOpen(false);
    setMobilePanePickerOpen(false);
    setMobileAiOptionsSheetOpen(false);
    setMachinePopoverOpen(false);
    syncMobileToolsSheet();
  }
  mobileToolsSheetOpen = next;
  mobileToolsSheetEl?.classList.toggle("hidden", !next);
  mobileTabMoreBtn?.setAttribute("aria-expanded", next ? "true" : "false");
  syncMobileBackdrop();
  syncMobileTabBar();
}

function setMobileMenuSheetOpen(open) {
  const next = Boolean(open) && isCompactViewport();
  if (next) {
    closeAllDropdowns();
    setMobileExplorerOpen(false);
    setMobileToolsSheetOpen(false);
    setMobilePanePickerOpen(false);
    setMobileAiOptionsSheetOpen(false);
    setMachinePopoverOpen(false);
    syncMobileLayoutControls();
  }
  mobileMenuSheetOpen = next;
  mobileMenuSheetEl?.classList.toggle("hidden", !next);
  btnMobileMoreMenu?.setAttribute("aria-expanded", next ? "true" : "false");
  syncMobileBackdrop();
}

function getMobileSplitSlotTitle(slot, mode = mobileActiveMode) {
  if (mode === "split-h") {
    return slot === "secondary" ? "Right pane" : "Left pane";
  }
  return slot === "secondary" ? "Bottom pane" : "Top pane";
}

function syncMobilePanePickerSheet() {
  if (!mobilePanePickerSheetEl || !mobilePanePickerListEl) return;
  if (mobilePanePickerTitleEl) {
    mobilePanePickerTitleEl.textContent = getMobileSplitSlotTitle(mobilePanePickerSlot, mobileActiveMode);
  }
  const split = dock?.getMobileSplit?.();
  const primaryId = split?.primaryPanelId || mobileSplitPrimaryPanelId;
  const secondaryId = split?.secondaryPanelId || mobileSplitSecondaryPanelId;
  const currentKey = panelIdToLogicalKey(
    mobilePanePickerSlot === "secondary" ? secondaryId : primaryId
  );
  const otherKey = panelIdToLogicalKey(
    mobilePanePickerSlot === "secondary" ? primaryId : secondaryId
  );
  mobilePanePickerListEl.querySelectorAll(".mobile-pane-picker-item[data-picker-panel]").forEach((btn) => {
    const key = btn.dataset.pickerPanel;
    const isActive = key === currentKey;
    const isSwap = !isActive && key === otherKey;
    btn.classList.toggle("active", isActive);
    btn.classList.toggle("is-swap", isSwap);
    btn.setAttribute("aria-current", isActive ? "true" : "false");
    const badge = btn.querySelector(".mobile-pane-picker-badge");
    if (badge) {
      if (isActive) {
        badge.textContent = "Active";
        badge.className = "mobile-pane-picker-badge is-active";
      } else if (isSwap) {
        badge.textContent = "Swap";
        badge.className = "mobile-pane-picker-badge is-swap";
      } else {
        badge.textContent = "";
        badge.className = "mobile-pane-picker-badge hidden";
      }
    }
  });
}

function setMobilePanePickerOpen(open, slot = null) {
  const next = Boolean(open) && isMobileSplitMode();
  if (next) {
    if (slot === "primary" || slot === "secondary") {
      mobilePanePickerSlot = slot;
    }
    closeAllDropdowns();
    setMobileExplorerOpen(false);
    setMobileToolsSheetOpen(false);
    setMobileMenuSheetOpen(false);
    setMobileAiOptionsSheetOpen(false);
    setMachinePopoverOpen(false);
    syncMobilePanePickerSheet();
  }
  mobilePanePickerOpen = next;
  mobilePanePickerSheetEl?.classList.toggle("hidden", !next);
  syncMobileBackdrop();
}

function hideAllMobileSheets() {
  mobileToolsSheetEl?.classList.add("hidden");
  mobileMenuSheetEl?.classList.add("hidden");
  mobilePanePickerSheetEl?.classList.add("hidden");
  mobileAiOptionsSheetEl?.classList.add("hidden");
}

function closeMobileSheetsAndDrawer() {
  const hadAiSheetOpen = mobileAiOptionsSheetOpen;
  mobileExplorerOpen = false;
  mobileToolsSheetOpen = false;
  mobileMenuSheetOpen = false;
  mobilePanePickerOpen = false;
  mobileAiOptionsSheetOpen = false;
  if (hadAiSheetOpen) {
    closeAllDropdowns();
  }
  restoreComposerDropdownsToFooter();
  document.body.classList.remove("mobile-explorer-open");
  hideAllMobileSheets();
  mobileTabMoreBtn?.setAttribute("aria-expanded", "false");
  btnMobileMoreMenu?.setAttribute("aria-expanded", "false");
  btnAiMobileModel?.setAttribute("aria-expanded", "false");
  syncMobileBackdrop();
  syncMobileTabBar();
}

function resolveMobileCodePanelId() {
  if (!dock) return lastFilePanelId;
  if (lastFilePanelId && lastFilePanelId.startsWith("file:") && dock.isPanelOpen(lastFilePanelId)) {
    return lastFilePanelId;
  }
  const openFiles = dock.getDynamicPanelIds("file:");
  if (openFiles.length > 0) {
    lastFilePanelId = openFiles[0];
    return lastFilePanelId;
  }
  const pendingFiles = dock
    .getPendingDynamicPanelIds()
    .filter((id) => id.startsWith("file:"));
  if (pendingFiles.length > 0) {
    lastFilePanelId = pendingFiles[0];
    return lastFilePanelId;
  }
  return null;
}

function resolveMobileTerminalPanelId() {
  if (!dock) return lastTermPanelId;
  if (lastTermPanelId && lastTermPanelId.startsWith("term:") && dock.isPanelOpen(lastTermPanelId)) {
    return lastTermPanelId;
  }
  const openTerms = dock.getDynamicPanelIds("term:");
  if (openTerms.length > 0) {
    lastTermPanelId = openTerms[0];
    return lastTermPanelId;
  }
  const pendingTerms = dock
    .getPendingDynamicPanelIds()
    .filter((id) => id.startsWith("term:"));
  if (pendingTerms.length > 0) {
    lastTermPanelId = pendingTerms[0];
    return lastTermPanelId;
  }
  return null;
}

function resolveMobilePanelIdForKey(logicalKey, excludePanelId = null) {
  if (!VALID_MOBILE_PANEL_KEYS.has(logicalKey)) return null;
  if (logicalKey === "code") {
    const codeId = resolveMobileCodePanelId();
    return codeId && codeId !== excludePanelId ? codeId : null;
  }
  if (logicalKey === "terminal") {
    const termId = resolveMobileTerminalPanelId();
    return termId && termId !== excludePanelId ? termId : null;
  }
  return logicalKey !== excludePanelId ? logicalKey : null;
}

function pickFallbackMobilePanelId(excludePanelId = null) {
  const candidates = ["preview", "agent", "logs", "database", "env", "debugger"];
  for (const id of candidates) {
    if (id !== excludePanelId) return id;
  }
  return "agent";
}

async function ensureMobileCodeFileOpen({ focus = true } = {}) {
  const existing = resolveMobileCodePanelId();
  if (existing && dock && !dock.getPendingDynamicPanelIds().includes(existing)) {
    return existing;
  }
  try {
    const wb = await getWorkbench();
    const available = wb.getAllFiles();
    const target = available.includes(DEFAULT_ENTRY_FILE)
      ? DEFAULT_ENTRY_FILE
      : available[0] || DEFAULT_ENTRY_FILE;
    const opened = await wb.openFile(target, { focus });
    const panelId = typeof opened === "string" && opened.startsWith("file:")
      ? opened
      : `file:${target}`;
    lastFilePanelId = panelId;
    return panelId;
  } catch {
    return existing || null;
  }
}

function getActiveMobileContentPanelId() {
  if (mobileActiveMode === "single") {
    return mobileSinglePanelId || "preview";
  }
  const split = dock?.getMobileSplit?.();
  if (split) {
    const activeSlot =
      split.collapsedSlot === "primary"
        ? "secondary"
        : split.collapsedSlot === "secondary"
          ? "primary"
          : split.focusedSlot === "secondary"
            ? "secondary"
            : "primary";
    return activeSlot === "secondary" ? split.secondaryPanelId : split.primaryPanelId;
  }
  return mobileSplitFocusedSlot === "secondary"
    ? mobileSplitSecondaryPanelId || lastFilePanelId
    : mobileSplitPrimaryPanelId || "preview";
}

function syncMobileTabBar() {
  if (!mobileTabbarEl) return;
  const active = isMobileModeActive();
  mobileTabbarEl.classList.toggle("hidden", !active);
  if (!active) return;

  const currentId = getActiveMobileContentPanelId();
  const previewActive = currentId === "preview";
  const codeActive = typeof currentId === "string" && currentId.startsWith("file:");
  const moreActive = isSecondaryMobilePanel(currentId);

  mobileTabPreviewBtn?.classList.toggle("active", previewActive);
  mobileTabPreviewBtn?.setAttribute("aria-pressed", previewActive ? "true" : "false");
  mobileTabCodeBtn?.classList.toggle("active", codeActive);
  mobileTabCodeBtn?.setAttribute("aria-pressed", codeActive ? "true" : "false");
  mobileTabMoreBtn?.classList.toggle("active", moreActive || mobileToolsSheetOpen);
  mobileTabMoreDot?.classList.toggle("hidden", !moreActive);
}

function syncMobileToolsSheet() {
  if (!mobileToolsListEl) return;
  const currentId = getActiveMobileContentPanelId();
  mobileToolsListEl.querySelectorAll(".mobile-tool-item[data-mobile-panel]").forEach((btn) => {
    const target = btn.dataset.mobilePanel;
    const isActive =
      target === "terminal"
        ? typeof currentId === "string" && currentId.startsWith("term:")
        : currentId === target;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-current", isActive ? "true" : "false");
  });
}

function syncMobileLayoutControls() {
  const compact = isCompactViewport();
  if (mpMobileLayoutTile) {
    mpMobileLayoutTile.classList.toggle("hidden", !compact);
  }
  if (btnMpMobileLayout) {
    btnMpMobileLayout.classList.toggle("hidden", !(compact && mobileActiveMode === "desktop"));
  }
  for (const container of [mobileLayoutSegmentedEl, mpLayoutSegmentedEl]) {
    if (!container) continue;
    container.querySelectorAll(".mobile-layout-opt[data-layout-mode]").forEach((btn) => {
      const active = btn.dataset.layoutMode === mobileActiveMode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-checked", active ? "true" : "false");
    });
  }
}

function scheduleMobileLayoutRefresh() {
  requestAnimationFrame(() => {
    dock?.syncPortals();
    annotatorInstance?.syncCanvasSize();
    for (const entry of terminalSessions.values()) {
      entry?.session?.fit?.();
    }
  });
}

function buildMobileSplitSpec(mode, primaryPanelId, secondaryPanelId) {
  const direction = mode === "split-h" ? "horizontal" : "vertical";
  const collapsedSlot =
    mobileSplitCollapsedSlot === "primary" || mobileSplitCollapsedSlot === "secondary"
      ? mobileSplitCollapsedSlot
      : null;
  let focusedSlot = mobileSplitFocusedSlot === "secondary" ? "secondary" : "primary";
  if (collapsedSlot && focusedSlot === collapsedSlot) {
    focusedSlot = collapsedSlot === "primary" ? "secondary" : "primary";
  }
  return {
    direction,
    primaryPanelId,
    secondaryPanelId,
    ratio: mobileSplitRatio,
    focusedSlot,
    collapsedSlot,
  };
}

function commitMobileSplit(mode, primaryPanelId, secondaryPanelId, { persistPair = false } = {}) {
  if (!dock || !primaryPanelId || !secondaryPanelId || primaryPanelId === secondaryPanelId) {
    return null;
  }
  if (primaryPanelId.startsWith("file:")) lastFilePanelId = primaryPanelId;
  else if (primaryPanelId.startsWith("term:")) lastTermPanelId = primaryPanelId;
  if (secondaryPanelId.startsWith("file:")) lastFilePanelId = secondaryPanelId;
  else if (secondaryPanelId.startsWith("term:")) lastTermPanelId = secondaryPanelId;

  mobileSplitPrimaryPanelId = primaryPanelId;
  mobileSplitSecondaryPanelId = secondaryPanelId;
  if (secondaryPanelId !== "preview") {
    mobileSecondaryPanelId = secondaryPanelId;
  } else if (primaryPanelId !== "preview") {
    mobileSecondaryPanelId = primaryPanelId;
  }

  if (persistPair) {
    const pKey = panelIdToLogicalKey(primaryPanelId);
    const sKey = panelIdToLogicalKey(secondaryPanelId);
    if (pKey && sKey && pKey !== sKey) {
      saveMobileSplitPair(pKey, sKey);
    }
  }

  let applied = null;
  mobileApplyingLayout = true;
  try {
    applied = dock.setMobileSplit(buildMobileSplitSpec(mode, primaryPanelId, secondaryPanelId));
  } finally {
    mobileApplyingLayout = false;
  }
  if (applied) {
    mobileSplitPrimaryPanelId = applied.primaryPanelId;
    mobileSplitSecondaryPanelId = applied.secondaryPanelId;
    mobileSplitFocusedSlot = applied.focusedSlot === "secondary" ? "secondary" : "primary";
    mobileSplitCollapsedSlot = applied.collapsedSlot || null;
    const focusedPanelId =
      mobileSplitFocusedSlot === "secondary" ? applied.secondaryPanelId : applied.primaryPanelId;
    blurUnfocusedMobileSplitIframes(focusedPanelId);
  }
  syncMobileTabBar();
  syncMobileToolsSheet();
  if (mobilePanePickerOpen) {
    syncMobilePanePickerSheet();
  }
  scheduleMobileLayoutRefresh();
  return applied;
}

function assignMobileSplitSlot(
  slot,
  panelOrKey,
  { persistPair = true, expandIfCollapsed = true, allowSwap = true } = {}
) {
  if (!dock || !isMobileSplitMode() || !panelOrKey) return false;
  const targetSlot = slot === "secondary" ? "secondary" : "primary";
  const otherSlot = targetSlot === "primary" ? "secondary" : "primary";
  const targetKey = panelIdToLogicalKey(panelOrKey);
  if (!targetKey) return false;

  const isConcreteDynamic =
    typeof panelOrKey === "string" &&
    (panelOrKey.startsWith("file:") || panelOrKey.startsWith("term:"));

  if (targetKey === "code" && !isConcreteDynamic) {
    const existingCode = resolveMobileCodePanelId();
    if (!existingCode) {
      void ensureMobileCodeFileOpen({ focus: false }).then((openedId) => {
        if (openedId && isMobileSplitMode()) {
          assignMobileSplitSlot(targetSlot, openedId, { persistPair, expandIfCollapsed, allowSwap });
        }
      });
      return true;
    }
    return assignMobileSplitSlot(targetSlot, existingCode, { persistPair, expandIfCollapsed, allowSwap });
  }

  if (targetKey === "terminal" && !isConcreteDynamic) {
    const existingTerm = resolveMobileTerminalPanelId();
    if (!existingTerm) {
      void openNewTerminalPanel({
        open: true,
        focus: true,
        mobileSplitSlot: targetSlot,
        allowSwap,
        persistPair,
        expandIfCollapsed,
      }).catch((err) =>
        logVm(`[terminal] Failed to open terminal (${err.message})`)
      );
      return true;
    }
    return assignMobileSplitSlot(targetSlot, existingTerm, { persistPair, expandIfCollapsed, allowSwap });
  }

  const nextPanelId = isConcreteDynamic ? panelOrKey : resolveMobilePanelIdForKey(targetKey);
  if (!nextPanelId) return false;

  let cur = dock.getMobileSplit();
  if (!cur) {
    const defaults = getEffectiveMobileSplitKeys(mobileActiveMode);
    const pInit = resolveMobilePanelIdForKey(defaults.primaryKey) || pickFallbackMobilePanelId(null);
    const sInit = resolveMobilePanelIdForKey(defaults.secondaryKey, pInit) || pickFallbackMobilePanelId(pInit);
    cur = { primaryPanelId: pInit, secondaryPanelId: sInit };
  }

  const curPrimary = cur.primaryPanelId;
  const curSecondary = cur.secondaryPanelId;
  const targetCurId = targetSlot === "primary" ? curPrimary : curSecondary;
  const otherCurId = otherSlot === "primary" ? curPrimary : curSecondary;
  const targetCurKey = panelIdToLogicalKey(targetCurId);
  const otherCurKey = panelIdToLogicalKey(otherCurId);

  let nextPrimary = curPrimary;
  let nextSecondary = curSecondary;
  let nextFocus = targetSlot;
  let shouldPersist = persistPair;

  if (targetKey === targetCurKey) {
    if (targetSlot === "primary") nextPrimary = nextPanelId;
    else nextSecondary = nextPanelId;
    if (expandIfCollapsed && mobileSplitCollapsedSlot === targetSlot) {
      mobileSplitCollapsedSlot = null;
    }
    shouldPersist = false;
  } else if (targetKey === otherCurKey) {
    if (allowSwap) {
      if (targetSlot === "primary") {
        nextPrimary = nextPanelId;
        nextSecondary = targetCurId;
      } else {
        nextSecondary = nextPanelId;
        nextPrimary = targetCurId;
      }
      if (expandIfCollapsed && mobileSplitCollapsedSlot === targetSlot) {
        mobileSplitCollapsedSlot = null;
      }
    } else {
      if (otherSlot === "primary") nextPrimary = nextPanelId;
      else nextSecondary = nextPanelId;
      nextFocus = otherSlot;
      if (expandIfCollapsed && mobileSplitCollapsedSlot === otherSlot) {
        mobileSplitCollapsedSlot = null;
      }
      shouldPersist = false;
    }
  } else {
    if (targetSlot === "primary") nextPrimary = nextPanelId;
    else nextSecondary = nextPanelId;
    if (expandIfCollapsed && mobileSplitCollapsedSlot === targetSlot) {
      mobileSplitCollapsedSlot = null;
    }
  }

  if (nextPrimary === nextSecondary) {
    if (targetSlot === "primary") {
      nextSecondary = pickFallbackMobilePanelId(nextPrimary);
    } else {
      nextPrimary = pickFallbackMobilePanelId(nextSecondary);
    }
  }

  mobileSplitFocusedSlot = nextFocus;
  return Boolean(commitMobileSplit(mobileActiveMode, nextPrimary, nextSecondary, { persistPair: shouldPersist }));
}

function swapMobileSplitPanes() {
  if (!dock || !isMobileSplitMode() || mobileSplitCollapsedSlot) return false;
  const cur = dock.getMobileSplit();
  if (!cur) return false;
  mobileSplitFocusedSlot = mobileSplitFocusedSlot === "primary" ? "secondary" : "primary";
  return Boolean(
    commitMobileSplit(mobileActiveMode, cur.secondaryPanelId, cur.primaryPanelId, { persistPair: true })
  );
}

function collapseMobileSplitPane(slot) {
  if (!dock || !isMobileSplitMode()) return false;
  if (slot !== "primary" && slot !== "secondary") return false;
  if (mobileSplitCollapsedSlot !== null) return false;
  const cur = dock.getMobileSplit();
  if (!cur) return false;
  mobileSplitCollapsedSlot = slot;
  mobileSplitFocusedSlot = slot === "primary" ? "secondary" : "primary";
  return Boolean(
    commitMobileSplit(mobileActiveMode, cur.primaryPanelId, cur.secondaryPanelId, { persistPair: false })
  );
}

function restoreMobileSplitPane(slot) {
  if (!dock || !isMobileSplitMode()) return false;
  const cur = dock.getMobileSplit();
  if (!cur) return false;
  mobileSplitCollapsedSlot = null;
  mobileSplitFocusedSlot = slot === "secondary" ? "secondary" : "primary";
  return Boolean(
    commitMobileSplit(mobileActiveMode, cur.primaryPanelId, cur.secondaryPanelId, { persistPair: false })
  );
}

function closeMobileSplitPane(slot) {
  if (!dock || !isMobileSplitMode()) return false;
  const cur = dock.getMobileSplit();
  const remainingId =
    slot === "primary"
      ? cur?.secondaryPanelId || mobileSplitSecondaryPanelId
      : cur?.primaryPanelId || mobileSplitPrimaryPanelId;
  mobileSplitCollapsedSlot = null;
  mobileSinglePanelId = remainingId || "preview";
  applyMobileLayoutMode("single", { persist: true });
  return true;
}

function focusMobileSplitSlotForPanel(panelId) {
  if (!dock || !isMobileSplitMode() || !panelId) return;
  const split = dock.getMobileSplit();
  if (!split) return;
  const slot =
    split.primaryPanelId === panelId
      ? "primary"
      : split.secondaryPanelId === panelId
        ? "secondary"
        : null;
  if (!slot || split.collapsedSlot === slot || split.focusedSlot === slot) return;
  mobileSplitFocusedSlot = slot;
  blurUnfocusedMobileSplitIframes(panelId);
  mobileApplyingLayout = true;
  try {
    dock.setMobileSplit({ ...split, focusedSlot: slot });
  } finally {
    mobileApplyingLayout = false;
  }
  syncMobileTabBar();
  syncMobileToolsSheet();
}

function blurUnfocusedMobileSplitIframes(focusedPanelId) {
  try {
    if (focusedPanelId !== "preview" && document.activeElement === previewFrame) {
      previewFrame?.blur?.();
    }
    if (focusedPanelId !== "debugger" && document.activeElement === debuggerFrame) {
      debuggerFrame?.blur?.();
    }
  } catch {}
}

function syncMobileSplitFocusFromActiveElement() {
  if (
    !isMobileSplitMode() ||
    document.hidden ||
    mobilePanePickerOpen ||
    mobileToolsSheetOpen ||
    mobileMenuSheetOpen ||
    mobileExplorerOpen ||
    isMachinePopoverOpen()
  ) {
    return;
  }
  if (exportDropdownOpen) return;
  if (mobileAiOptionsSheetOpen) return;
  const ae = document.activeElement;
  if (ae === previewFrame) {
    focusMobileSplitSlotForPanel("preview");
  } else if (ae === debuggerFrame) {
    focusMobileSplitSlotForPanel("debugger");
  }
}

function showMobilePanel(panelId, opts = {}) {
  if (!dock || !isMobileModeActive() || !panelId) return false;
  clearMobileKbdFocusState();
  if (panelId.startsWith("file:")) {
    lastFilePanelId = panelId;
  } else if (panelId.startsWith("term:")) {
    lastTermPanelId = panelId;
  }

  if (mobileActiveMode === "single") {
    mobileApplyingLayout = true;
    try {
      mobileSinglePanelId = panelId;
      if (panelId !== "preview") {
        mobileSecondaryPanelId = panelId;
      }
      dock.setMaximized(panelId, { transient: true });
    } finally {
      mobileApplyingLayout = false;
    }
    handleMobileViewportResize();
    syncMobileTabBar();
    syncMobileToolsSheet();
    scheduleMobileLayoutRefresh();
    return true;
  }

  const targetSlot =
    opts.slot === "primary" || opts.slot === "secondary"
      ? opts.slot
      : mobileSplitFocusedSlot;
  const ok = assignMobileSplitSlot(targetSlot, panelId, {
    persistPair: opts.persistPair !== false,
    expandIfCollapsed: opts.expandIfCollapsed !== false,
    allowSwap: Boolean(opts.allowSwap),
  });
  handleMobileViewportResize();
  return ok;
}

function applyMobileLayoutMode(nextMode, { persist = false } = {}) {
  const mode = VALID_MOBILE_LAYOUT_MODES.has(nextMode) ? nextMode : "desktop";
  if (persist) {
    saveMobileLayoutMode(mode);
  }
  if (mode !== "desktop") {
    lastNonDesktopMobileMode = mode;
  }

  const prevMode = mobileActiveMode;
  mobileActiveMode = mode;
  closeMobileSheetsAndDrawer();

  if (mode === "desktop") {
    clearMobileKbdFocusState();
    mobileSplitCollapsedSlot = null;
    document.body.classList.remove(
      "mobile-mode",
      "mobile-mode-single",
      "mobile-mode-split-v",
      "mobile-mode-split-h",
      "mobile-explorer-open",
      "mobile-kbd-open"
    );
    document.documentElement.style.removeProperty("--mobile-vh");
    document.documentElement.style.removeProperty("--mobile-vv-top");
    mobileApplyingLayout = true;
    try {
      dock?.setMobileSplit(null);
      if (!document.body.classList.contains("stage-fullscreen")) {
        dock?.setMaximized(null);
      }
    } finally {
      mobileApplyingLayout = false;
    }
    applySidebarFromDock();
    syncMobileTabBar();
    syncMobileLayoutControls();
    syncAgentPromptPlaceholder();
    scheduleMobileLayoutRefresh();
    return;
  }

  document.body.classList.add("mobile-mode");
  document.body.classList.toggle("mobile-mode-single", mode === "single");
  document.body.classList.toggle("mobile-mode-split-v", mode === "split-v");
  document.body.classList.toggle("mobile-mode-split-h", mode === "split-h");
  if (explorerPane) {
    explorerPane.style.width = "";
  }

  let pendingCodeSlot = null;
  let pendingCodeFallbackId = null;
  let pendingTermSlot = null;
  let pendingTermFallbackId = null;

  mobileApplyingLayout = true;
  try {
    if (mode === "single") {
      mobileSplitCollapsedSlot = null;
      if (prevMode === "desktop" && !mobileSinglePanelId) {
        mobileSinglePanelId = "preview";
      }
      const target =
        mobileSinglePanelId &&
        (mobileSinglePanelId === "preview" ||
          MOBILE_SECONDARY_PANELS.has(mobileSinglePanelId) ||
          dock?.isPanelOpen(mobileSinglePanelId))
          ? mobileSinglePanelId
          : "preview";
      mobileSinglePanelId = target;
      dock?.setMobileSplit(null);
      dock?.setMaximized(target, { transient: true });
    } else {
      if (prevMode !== mode) {
        mobileSplitCollapsedSlot = null;
      }
      const desired = getEffectiveMobileSplitKeys(mode);
      let primaryId = resolveMobilePanelIdForKey(desired.primaryKey);
      let secondaryId = resolveMobilePanelIdForKey(desired.secondaryKey, primaryId);

      if (!primaryId) {
        primaryId = pickFallbackMobilePanelId(secondaryId);
        if (desired.primaryKey === "code") {
          pendingCodeSlot = "primary";
          pendingCodeFallbackId = primaryId;
        } else if (desired.primaryKey === "terminal") {
          pendingTermSlot = "primary";
          pendingTermFallbackId = primaryId;
        }
      }
      if (!secondaryId) {
        secondaryId = pickFallbackMobilePanelId(primaryId);
        if (desired.secondaryKey === "code") {
          pendingCodeSlot = "secondary";
          pendingCodeFallbackId = secondaryId;
        } else if (desired.secondaryKey === "terminal") {
          pendingTermSlot = "secondary";
          pendingTermFallbackId = secondaryId;
        }
      }

      mobileSplitPrimaryPanelId = primaryId;
      mobileSplitSecondaryPanelId = secondaryId;
      const applied = dock?.setMobileSplit(buildMobileSplitSpec(mode, primaryId, secondaryId));
      if (applied) {
        mobileSplitPrimaryPanelId = applied.primaryPanelId;
        mobileSplitSecondaryPanelId = applied.secondaryPanelId;
        mobileSplitFocusedSlot = applied.focusedSlot === "secondary" ? "secondary" : "primary";
        mobileSplitCollapsedSlot = applied.collapsedSlot || null;
      }
    }
  } finally {
    mobileApplyingLayout = false;
  }

  if (pendingCodeSlot) {
    const expectedSlot = pendingCodeSlot;
    const expectedFallback = pendingCodeFallbackId;
    void ensureMobileCodeFileOpen({ focus: false }).then((openedId) => {
      if (!openedId || !isMobileSplitMode()) return;
      const cur = dock?.getMobileSplit?.();
      const curSlotId = expectedSlot === "primary" ? cur?.primaryPanelId : cur?.secondaryPanelId;
      if (curSlotId === expectedFallback) {
        assignMobileSplitSlot(expectedSlot, openedId, {
          persistPair: false,
          expandIfCollapsed: false,
          allowSwap: false,
        });
      }
    });
  }
  if (pendingTermSlot) {
    const expectedSlot = pendingTermSlot;
    const expectedFallback = pendingTermFallbackId;
    void openNewTerminalPanel({ open: true, focus: false })
      .then((openedId) => {
        if (!openedId || !isMobileSplitMode()) return;
        const cur = dock?.getMobileSplit?.();
        const curSlotId = expectedSlot === "primary" ? cur?.primaryPanelId : cur?.secondaryPanelId;
        if (curSlotId === expectedFallback) {
          assignMobileSplitSlot(expectedSlot, openedId, {
            persistPair: false,
            expandIfCollapsed: false,
            allowSwap: false,
          });
        }
      })
      .catch(() => {});
  }

  handleMobileViewportResize();
  syncMobileTabBar();
  syncMobileToolsSheet();
  syncMobileLayoutControls();
  syncAgentPromptPlaceholder();
  scheduleMobileLayoutRefresh();
}

function syncResponsiveLayoutMode() {
  const effective = resolveEffectiveMobileLayoutMode();
  if (effective !== mobileActiveMode || (effective !== "desktop" && !document.body.classList.contains("mobile-mode"))) {
    applyMobileLayoutMode(effective, { persist: false });
  } else {
    if (!isCompactViewport() && mobileMenuSheetOpen) {
      setMobileMenuSheetOpen(false);
    }
    if (!isMobileModeActive() && !isPhoneViewport() && mobileAiOptionsSheetOpen) {
      setMobileAiOptionsSheetOpen(false);
    }
    syncMobileBackdrop();
    syncMobileLayoutControls();
    syncMobileTabBar();
    syncAgentPromptPlaceholder();
  }
}

function handleMobileViewportResize() {
  if (typeof window === "undefined") return;
  const mobileActive = isMobileModeActive();
  const vv = window.visualViewport;
  const wasKbdOpen = Boolean(document.body?.classList?.contains("mobile-kbd-open"));
  const orientKey = (window.innerWidth || 0) > (window.innerHeight || 0) ? "landscape" : "portrait";
  if (orientKey !== mobileBaselineOrientation) {
    mobileBaselineOrientation = orientKey;
    mobileBaselineViewportHeight = 0;
  }
  const activeEditable = isTextEditableElement(document.activeElement);
  if (!mobileFocusOutTimer) {
    mobileTextInputFocused = activeEditable;
  }
  const isFocusedEditable =
    activeEditable || (Boolean(mobileFocusOutTimer) && mobileTextInputFocused);
  if (!isFocusedEditable) {
    mobileKbdSawShrink = false;
    mobileKbdDismissedWhileFocused = false;
  }
  let kbdOpen = false;
  let pinchZoomed = false;
  if (mobileActive) {
    const coarseTouch = isCoarseTouchDevice();
    const coarseOrCompact = isCompactViewport() || coarseTouch;
    if (vv && Number.isFinite(vv.height) && vv.height > 0) {
      const scale = Number.isFinite(vv.scale) && vv.scale > 0 ? vv.scale : 1;
      const isPinchZoomed = scale > 1.05;
      pinchZoomed = isPinchZoomed;
      if (isPinchZoomed) {
        // Keep full layout height while the user manually pinch-zooms so panning stays intact.
        document.documentElement.style.removeProperty("--mobile-vh");
        document.documentElement.style.removeProperty("--mobile-vv-top");
      } else {
        document.documentElement.style.setProperty("--mobile-vh", `${Math.round(vv.height)}px`);
      }
      const effectiveHeight = isPinchZoomed ? vv.height * scale : vv.height;
      const innerH = window.innerHeight || 0;
      const vvDeltaFromInner = innerH - effectiveHeight;
      if (!isFocusedEditable && !isPinchZoomed && vvDeltaFromInner <= 120) {
        const currentUnfocusedHeight = Math.max(innerH, Math.round(vv.height));
        if (currentUnfocusedHeight > 0) {
          mobileBaselineViewportHeight = currentUnfocusedHeight;
        }
      }
      const baselineHeight = Math.max(mobileBaselineViewportHeight || 0, innerH);
      const viewportShrunk =
        !isPinchZoomed &&
        coarseOrCompact &&
        (vvDeltaFromInner > 120 || baselineHeight - vv.height > 120);
      if (isFocusedEditable && !isPinchZoomed) {
        if (viewportShrunk) {
          mobileKbdSawShrink = true;
          mobileKbdDismissedWhileFocused = false;
        } else if (mobileKbdSawShrink) {
          mobileKbdDismissedWhileFocused = true;
        }
      }
      kbdOpen = (isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused) || viewportShrunk;
      if (isPinchZoomed) kbdOpen = false;
    } else {
      document.documentElement.style.removeProperty("--mobile-vh");
      document.documentElement.style.removeProperty("--mobile-vv-top");
      if (!isFocusedEditable && (window.innerHeight || 0) > 0) {
        mobileBaselineViewportHeight = window.innerHeight;
      }
      kbdOpen = isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused;
    }
  } else {
    document.documentElement.style.removeProperty("--mobile-vh");
    document.documentElement.style.removeProperty("--mobile-vv-top");
    if (!isFocusedEditable && (window.innerHeight || 0) > 0) {
      mobileBaselineViewportHeight = window.innerHeight;
    }
  }
  if (mobileActive && !pinchZoomed && kbdOpen && vv && Number.isFinite(vv.height) && vv.height > 0) {
    // --mobile-vh is already synced from vv.height above when not pinch-zoomed.
    const vvOffsetTop = Number.isFinite(vv.offsetTop) ? Math.max(0, Math.round(vv.offsetTop)) : 0;
    document.documentElement.style.setProperty("--mobile-vv-top", `${vvOffsetTop}px`);
  } else {
    document.documentElement.style.removeProperty("--mobile-vv-top");
  }
  document.body?.classList?.toggle("mobile-kbd-open", kbdOpen);
  if (wasKbdOpen && !kbdOpen && !pinchZoomed) {
    requestAnimationFrame(() => {
      if (!document.body?.classList?.contains("mobile-kbd-open")) {
        try {
          window.scrollTo(0, 0);
        } catch {}
      }
    });
  }
  scheduleMobileLayoutRefresh();
}

function createWorkstationDefaultLayout() {
  return {
    type: "split",
    id: "root",
    dir: "row",
    ratio: 0.48,
    first: {
      type: "split",
      id: "left-col",
      dir: "col",
      ratio: 0.62,
      first: {
        type: "leaf",
        id: "leaf-files",
        tabs: [DEFAULT_ENTRY_PANEL_ID],
        activeTab: DEFAULT_ENTRY_PANEL_ID,
      },
      second: {
        type: "leaf",
        id: "leaf-agent",
        tabs: ["agent"],
        activeTab: "agent",
      },
    },
    second: {
      type: "leaf",
      id: "leaf-stage",
      tabs: ["preview", "debugger", "database", "env", "logs"],
      activeTab: "preview",
    },
  };
}

function buildDatabaseTabIcon(doc = document) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = doc.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.45");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const top = doc.createElementNS(ns, "ellipse");
  top.setAttribute("cx", "8");
  top.setAttribute("cy", "4");
  top.setAttribute("rx", "5");
  top.setAttribute("ry", "2");
  const mid = doc.createElementNS(ns, "path");
  mid.setAttribute("d", "M3 4v8c0 1.1 2.24 2 5 2s5-.9 5-2V4");
  const band = doc.createElementNS(ns, "path");
  band.setAttribute("d", "M3 8c0 1.1 2.24 2 5 2s5-.9 5-2");
  svg.append(top, mid, band);
  return svg;
}

function buildEnvTabIcon(doc = document) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = doc.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.45");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const lines = doc.createElementNS(ns, "path");
  lines.setAttribute("d", "M2.5 4.5h3.5M9.5 4.5h4M2.5 8h7M13 8h.5M2.5 11.5h2M8 11.5h5.5");
  const c1 = doc.createElementNS(ns, "circle");
  c1.setAttribute("cx", "7.75");
  c1.setAttribute("cy", "4.5");
  c1.setAttribute("r", "1.5");
  const c2 = doc.createElementNS(ns, "circle");
  c2.setAttribute("cx", "11.25");
  c2.setAttribute("cy", "8");
  c2.setAttribute("r", "1.5");
  const c3 = doc.createElementNS(ns, "circle");
  c3.setAttribute("cx", "6.25");
  c3.setAttribute("cy", "11.5");
  c3.setAttribute("r", "1.5");
  svg.append(lines, c1, c2, c3);
  return svg;
}

const btnStageFullscreen = $("btn-stage-fullscreen");

function syncFullscreenButton(isFs) {
  if (!btnStageFullscreen) return;
  const active = Boolean(isFs);
  btnStageFullscreen.classList.toggle("active", active);
  btnStageFullscreen.setAttribute("aria-pressed", active ? "true" : "false");
  btnStageFullscreen.title = active
    ? "Exit Fullscreen Preview (Esc)"
    : "Fullscreen Preview (Cmd+Shift+F)";
  btnStageFullscreen.setAttribute(
    "aria-label",
    active ? "Exit Fullscreen Preview" : "Fullscreen Preview"
  );
}

function computeSidebarWidthPx(ratio) {
  const vw = Math.max(320, window.innerWidth || 1280);
  const minPx = Math.max(120, Math.round(vw * MIN_SIDEBAR_RATIO));
  const maxPx = Math.min(480, Math.max(minPx, Math.round(vw * MAX_SIDEBAR_RATIO)));
  const target = Math.round(vw * ratio);
  return Math.max(minPx, Math.min(maxPx, target));
}

function applySidebarFromDock() {
  if (!dock) return;
  if (isMobileModeActive()) {
    dock.syncPortals();
    return;
  }
  const { sidebarOpen, sidebarRatio } = dock.getSidebarState();
  explorerPane.classList.toggle("collapsed", !sidebarOpen);
  dragSidebar.classList.toggle("collapsed", !sidebarOpen);
  if (sidebarOpen) {
    explorerPane.style.width = `${computeSidebarWidthPx(sidebarRatio)}px`;
  }
  btnToggleSidebar?.setAttribute("aria-expanded", sidebarOpen ? "true" : "false");
  dock.syncPortals();
}

function toggleExplorerSidebar() {
  if (!dock) return;
  if (isMobileModeActive()) {
    setMobileExplorerOpen(!mobileExplorerOpen);
    return;
  }
  const { sidebarOpen } = dock.getSidebarState();
  dock.setSidebarState({ sidebarOpen: !sidebarOpen });
  applySidebarFromDock();
  requestAnimationFrame(() => annotatorInstance?.syncCanvasSize());
}

function syncPanelToggleChips() {
  if (!dock || !mpPanelsGrid) return;
  const openCount = dock.getOpenPanels().length;
  mpPanelsGrid.querySelectorAll(".mp-panel-chip[data-panel]").forEach((btn) => {
    const panelId = btn.dataset.panel;
    if (!panelId) return;
    const isOpen = dock.isPanelOpen(panelId);
    const lockedLast = isOpen && openCount <= 1;
    btn.classList.toggle("active", isOpen);
    btn.setAttribute("aria-pressed", isOpen ? "true" : "false");
    btn.disabled = lockedLast;
    const label = btn.querySelector(".mp-panel-tile-label")?.textContent?.trim() || btn.textContent.trim();
    if (panelId === "preview" && isOpen) {
      btn.title = "Focus Live Preview";
    } else if (lockedLast) {
      btn.title = "At least one panel must stay open";
    } else {
      btn.title = isOpen ? `Hide ${label}` : `Show ${label}`;
    }
  });
  if (btnMpTerminalChip) {
    const hasTerm = dock.getDynamicPanelIds("term:").length > 0;
    btnMpTerminalChip.classList.toggle("active", hasTerm);
    btnMpTerminalChip.setAttribute("aria-pressed", hasTerm ? "true" : "false");
  }
}

function setStageFullscreen(on, targetPanelId = null) {
  const active = Boolean(on);
  if (active) {
    closeMobileSheetsAndDrawer();
    const target =
      targetPanelId ||
      (dock?.isPanelVisible("preview")
        ? "preview"
        : dock?.isPanelOpen(lastActivePanelId)
          ? lastActivePanelId
          : dock?.isPanelOpen("preview")
            ? "preview"
            : dock?.getOpenPanels()[0] || "preview");
    document.body.classList.add("stage-fullscreen");
    mobileApplyingLayout = true;
    try {
      dock?.setMaximized(target, { transient: isMobileModeActive() });
    } finally {
      mobileApplyingLayout = false;
    }
    syncFullscreenButton(true);
  } else {
    const wasFullscreen = document.body.classList.contains("stage-fullscreen");
    document.body.classList.remove("stage-fullscreen");
    syncFullscreenButton(false);
    if (isMobileModeActive()) {
      if (wasFullscreen) {
        mobileApplyingLayout = true;
        try {
          applyMobileLayoutMode(mobileActiveMode, { persist: false });
        } finally {
          mobileApplyingLayout = false;
        }
      }
      dock?.syncPortals();
      requestAnimationFrame(() => {
        dock?.syncPortals();
        annotatorInstance?.syncCanvasSize();
      });
      return;
    }
    if (dock?.getMaximized()) {
      dock.setMaximized(null);
    }
    applySidebarFromDock();
  }
  dock?.syncPortals();
  requestAnimationFrame(() => {
    dock?.syncPortals();
    annotatorInstance?.syncCanvasSize();
  });
}

function toggleStageFullscreen(targetPanelId = null) {
  setStageFullscreen(!document.body.classList.contains("stage-fullscreen"), targetPanelId);
}

function focusEditorPanel() {
  setStageFullscreen(false);
  if (isMobileModeActive()) {
    closeMobileSheetsAndDrawer();
    const codeId = resolveMobileCodePanelId();
    if (codeId) {
      showMobilePanel(codeId);
    } else {
      void ensureMobileCodeFileOpen({ focus: true }).then((openedId) => {
        if (openedId && isMobileModeActive()) showMobilePanel(openedId);
      });
    }
    return;
  }
  const maxId = dock?.getMaximized();
  if (maxId && !maxId.startsWith("file:")) {
    dock.setMaximized(null);
  }
}

function focusAgentPanel() {
  setStageFullscreen(false);
  if (isMobileModeActive()) {
    closeMobileSheetsAndDrawer();
    showMobilePanel("agent");
    requestAnimationFrame(() => agentPromptEl?.focus());
    return;
  }
  if (dock?.getMaximized() && dock.getMaximized() !== "agent") {
    dock.setMaximized(null);
  }
  dock?.openPanel("agent");
  dock?.activatePanel("agent");
  requestAnimationFrame(() => agentPromptEl?.focus());
}

function focusLogsPanel() {
  setStageFullscreen(false);
  if (isMobileModeActive()) {
    closeMobileSheetsAndDrawer();
    showMobilePanel("logs");
    return;
  }
  if (dock?.getMaximized() && dock.getMaximized() !== "logs") {
    dock.setMaximized(null);
  }
  dock?.openPanel("logs");
  dock?.activatePanel("logs");
}

function focusDatabasePanel() {
  setStageFullscreen(false);
  if (isMobileModeActive()) {
    closeMobileSheetsAndDrawer();
    showMobilePanel("database");
    return;
  }
  if (dock?.getMaximized() && dock.getMaximized() !== "database") {
    dock.setMaximized(null);
  }
  dock?.openPanel("database");
  dock?.activatePanel("database");
}

function focusEnvPanel() {
  setStageFullscreen(false);
  if (isMobileModeActive()) {
    closeMobileSheetsAndDrawer();
    showMobilePanel("env");
    return;
  }
  if (dock?.getMaximized() && dock.getMaximized() !== "env") {
    dock.setMaximized(null);
  }
  dock?.openPanel("env");
  dock?.activatePanel("env");
}

function resolveClusterNodeSlot(node, policy) {
  const validSlots = ["blue", "green", "canary"];
  const slotsMap = policy?.payload?.nodeSlots || policy?.nodeSlots || null;
  const nid = typeof node?.nodeId === "string" ? node.nodeId : "";
  if (slotsMap && nid && Object.prototype.hasOwnProperty.call(slotsMap, nid)) {
    const ov = slotsMap[nid];
    if (validSlots.includes(ov)) return ov;
  }
  if (validSlots.includes(node?.variant)) return node.variant;
  return "blue";
}

function buildEnvPanelState() {
  const dbInfo = buildClusterDbInfo();
  const clState = clusterManagerInstance?.getState?.() || null;
  const activeCluster = clState?.activeCluster || null;
  const isClusterConnected = Boolean(activeCluster && clState?.connectionState === "connected");
  const mesh = clState?.mesh || null;
  const myNodeId = activeCluster?.nodeId || "";
  const myRole = activeCluster?.role || "";
  const routingPolicy = clState?.routingPolicy || null;

  const effectiveSlot =
    isClusterConnected && myRole !== "db"
      ? mesh?.localSlot ||
        resolveClusterNodeSlot({ nodeId: myNodeId, variant: activeCluster?.variant }, routingPolicy)
      : "";

  const effectiveEnv = {};
  const remotePg = dbInfo.remoteClusterPg || (isClusterConnected ? mesh?.pg?.remote || null : null);
  const isRemotePg = Boolean(remotePg && remotePg.active !== false);
  const isLocalPg = !isRemotePg && (dbInfo.engine === "postgres" || dbInfo.postgresRunning);

  if (isRemotePg) {
    const dbName = remotePg.dbName || dbInfo.dbName || "demo_dev";
    const pgHost = remotePg.host || "127.0.0.1";
    const pgPort = String(remotePg.port || 15432);
    effectiveEnv.DATABASE_URL = `postgres://postgres:postgres@${pgHost}:${pgPort}/${dbName}`;
    effectiveEnv.PGHOST = pgHost;
    effectiveEnv.PGPORT = pgPort;
    effectiveEnv.PGDATABASE = dbName;
  } else if (isLocalPg) {
    const dbName = dbInfo.dbName || "demo_dev";
    effectiveEnv.DATABASE_URL = `postgres://postgres:postgres@127.0.0.1:5432/${dbName}`;
    effectiveEnv.PGHOST = "127.0.0.1";
    effectiveEnv.PGPORT = "5432";
    effectiveEnv.PGDATABASE = dbName;
  } else if (dbInfo.pathOrHost) {
    effectiveEnv.PHX_DB_PATH = dbInfo.pathOrHost;
  }

  if (effectiveSlot) {
    effectiveEnv.CLUSTER_SLOT = effectiveSlot;
  }

  const activeCustomEnv =
    isClusterConnected && mesh?.appliedEnv && typeof mesh.appliedEnv === "object"
      ? mesh.appliedEnv
      : workspaceDbInstance?.getClusterCustomEnv?.() || {};
  for (const [k, v] of Object.entries(activeCustomEnv)) {
    if (typeof k === "string" && typeof v === "string") {
      effectiveEnv[k] = v;
    }
  }

  const rawNodes = Array.isArray(clState?.nodes) ? clState.nodes : [];
  const nodesById = new Map();
  for (const n of rawNodes) {
    if (!n || !n.nodeId) continue;
    const isSelf = n.nodeId === myNodeId;
    const peerMesh = !isSelf ? mesh?.peers?.[n.nodeId] || null : null;
    nodesById.set(n.nodeId, {
      ...n,
      effectiveSlot: resolveClusterNodeSlot(n, routingPolicy),
      appliedEnvEpoch: isSelf
        ? Number.isFinite(mesh?.appliedEnvEpoch)
          ? mesh.appliedEnvEpoch
          : 0
        : Number.isFinite(peerMesh?.appliedEnvEpoch)
          ? peerMesh.appliedEnvEpoch
          : 0,
      stale: isSelf ? Boolean(mesh?.localStale) : Boolean(peerMesh?.stale),
    });
  }
  if (isClusterConnected && myNodeId && !nodesById.has(myNodeId)) {
    const selfStub = {
      nodeId: myNodeId,
      label: activeCluster?.label || myNodeId,
      role: myRole || "web",
      variant: activeCluster?.variant || "blue",
    };
    nodesById.set(myNodeId, {
      ...selfStub,
      effectiveSlot: resolveClusterNodeSlot(selfStub, routingPolicy),
      appliedEnvEpoch: Number.isFinite(mesh?.appliedEnvEpoch) ? mesh.appliedEnvEpoch : 0,
      stale: Boolean(mesh?.localStale),
    });
  }

  const rawProviders = Array.isArray(mesh?.pg?.providers) ? mesh.pg.providers : [];
  const pgProviders = rawProviders.map((p) => {
    const nodeMeta = nodesById.get(p.nodeId) || activeCluster?.knownNodes?.[p.nodeId] || null;
    const label = (p.isSelf ? activeCluster?.label : null) || nodeMeta?.label || p.nodeId;
    return { ...p, label };
  });

  const slotEnvConfig = mesh?.slotEnvConfig || clState?.slotEnvConfig || null;

  return {
    dbInfo,
    effectiveEnv,
    effectiveSlot,
    effectiveEnvEpoch: Number.isFinite(mesh?.appliedEnvEpoch) ? mesh.appliedEnvEpoch : 0,
    cluster: {
      active: isClusterConnected,
      connected: isClusterConnected,
      isController: Boolean(activeCluster?.isController),
      clusterId: activeCluster?.clusterId || "",
      nodeId: myNodeId,
      role: myRole,
      nodes: Array.from(nodesById.values()),
      pgProviders,
      slotEnvConfig,
    },
  };
}

async function ensureEnvPanelMounted() {
  if (!panelEnvEl) return null;
  if (!envPanelInstance) {
    if (!envPanelPromise) {
      envPanelPromise = import("/env_panel.js")
        .then(({ createEnvPanel }) => {
          envPanelInstance = createEnvPanel({
            containerEl: panelEnvEl,
            getState: buildEnvPanelState,
            onStageSlotEnv: async (slot, payload) => {
              const suite = await getClusterSuite();
              return suite.manager.stageSlotEnv(slot, payload);
            },
            onApplySlotEnv: async (slot) => {
              const suite = await getClusterSuite();
              return suite.manager.applySlotEnv(slot);
            },
            onSwitchToPostgres: async () => {
              await handleSwitchDatabaseEngine("postgres");
            },
            onOpenClusterConsole: () => {
              void openClusterConsoleModal();
            },
          });
          envPanelInstance.setVisible(dock?.isPanelVisible("env") ?? false);
          return envPanelInstance;
        })
        .catch((err) => {
          envPanelPromise = null;
          logVm(`[env] Failed to load Env panel (${err.message})`);
          throw err;
        });
    }
    await envPanelPromise;
  }
  envPanelInstance?.updateState();
  return envPanelInstance;
}

function handleEnvPanelVisibility(visible) {
  if (visible) {
    void ensureEnvPanelMounted()
      .then((panel) => {
        if (!panel) return;
        panel.setVisible(true);
        panel.updateState();
      })
      .catch(() => {});
  } else if (envPanelInstance) {
    envPanelInstance.setVisible(false);
  }
}

// ---- Lazy Database Explorer Panel ----

function scheduleDeferredDatabaseRefresh(expectedGen = bootGen) {
  if (!expectedGen || dbViewerDeferredRefreshGen === expectedGen) return;
  dbViewerDeferredRefreshGen = expectedGen;
  void (async () => {
    try {
      await waitForOpfsWorkspaceReady(expectedGen);
    } catch {
      return;
    } finally {
      if (dbViewerDeferredRefreshGen === expectedGen) {
        dbViewerDeferredRefreshGen = 0;
      }
    }
    if (expectedGen !== bootGen || !vm || !opfsWorkspaceInitSettled) return;
    if (!dbViewerInstance) return;
    if (!(dock?.isPanelVisible("database") ?? false)) return;
    const wasVisible = Boolean(dbViewerInstance.getState?.().visible);
    dbViewerInstance.setVisible(true);
    dbViewerFirstRefreshDone = true;
    if (wasVisible) {
      dbViewerInstance.refresh().catch(() => {});
    }
  })();
}

async function ensureDatabaseViewerMounted(triggerRefresh = false) {
  if (!panelDatabaseEl) return null;
  const myGen = bootGen;
  if (!dbViewerInstance) {
    if (!dbViewerPromise) {
      dbViewerPromise = import("/db_viewer.js")
        .then(({ createDatabaseViewer }) => {
          dbViewerInstance = createDatabaseViewer(panelDatabaseEl, {
            onDownloadDb: () => handleDownloadDatabase(),
            onResetDb: () => handleResetDatabase(),
            onDeleteDb: () => handleDeleteDatabase(),
            onLog: (line) => logVm(line),
          });
          dbViewerInstance.setVisible(false);
          return dbViewerInstance;
        })
        .catch((err) => {
          dbViewerPromise = null;
          logVm(`[db] Failed to load Database Explorer (${err.message})`);
          throw err;
        });
    }
    await dbViewerPromise;
  }
  if (!dbViewerInstance || myGen !== bootGen) return dbViewerInstance;
  const isVisible = dock?.isPanelVisible("database") ?? false;
  if ((!vm || !opfsWorkspaceInitSettled) && previewBootPhase !== "error") {
    // Keep viewer in loading state without hitting Tidewave until OPFS init settles
    dbViewerInstance.setVisible(false);
    if (vm && (triggerRefresh || isVisible)) {
      scheduleDeferredDatabaseRefresh(myGen);
    }
    return dbViewerInstance;
  }
  if (isVisible) {
    const wasVisible = Boolean(dbViewerInstance.getState?.().visible);
    dbViewerInstance.setVisible(true);
    if (!wasVisible) {
      dbViewerFirstRefreshDone = true;
    } else if (triggerRefresh) {
      dbViewerFirstRefreshDone = true;
      dbViewerInstance.refresh().catch(() => {});
    }
  } else if (triggerRefresh) {
    dbViewerFirstRefreshDone = true;
    dbViewerInstance.refresh().catch(() => {});
  }
  return dbViewerInstance;
}

function handleDatabasePanelVisibility(visible) {
  if (visible) {
    const myGen = bootGen;
    void ensureDatabaseViewerMounted(false)
      .then((viewer) => {
        if (!viewer) return;
        if (myGen !== bootGen || !(dock?.isPanelVisible("database") ?? false)) return;
        if ((!vm || !opfsWorkspaceInitSettled) && previewBootPhase !== "error") {
          viewer.setVisible(false);
          if (vm) {
            scheduleDeferredDatabaseRefresh(myGen);
          }
          return;
        }
        const wasVisible = Boolean(viewer.getState?.().visible);
        viewer.setVisible(true);
        if (!wasVisible) {
          dbViewerFirstRefreshDone = true;
        } else if (!dbViewerFirstRefreshDone) {
          dbViewerFirstRefreshDone = true;
          viewer.refresh().catch(() => {});
        }
      })
      .catch(() => {});
  } else if (dbViewerInstance) {
    dbViewerInstance.setVisible(false);
  }
}

// ---- Multi-Tab Dockable Linux Terminals (term:<n>) ----

function allocateTerminalId(preferredId = null) {
  if (typeof preferredId === "string" && /^term:(\d+)$/.test(preferredId) && !terminalSessions.has(preferredId)) {
    const n = Number(preferredId.slice(5));
    if (Number.isFinite(n) && n >= nextTerminalNum) {
      nextTerminalNum = n + 1;
    }
    return { panelId: preferredId, num: n };
  }
  const pendingTermIds = dock
    ? dock.getPendingDynamicPanelIds().filter((id) => id.startsWith("term:"))
    : [];
  const existing = new Set([
    ...terminalSessions.keys(),
    ...(dock ? dock.getDynamicPanelIds("term:") : []),
    ...pendingTermIds,
  ]);
  while (existing.has(`term:${nextTerminalNum}`)) {
    nextTerminalNum += 1;
  }
  const num = nextTerminalNum++;
  return { panelId: `term:${num}`, num };
}

function openTerminalInDock(
  specOrId,
  {
    targetLeafId = null,
    focus = true,
    mobileSplitSlot = null,
    allowSwap = false,
    persistPair = true,
    expandIfCollapsed = true,
  } = {}
) {
  const panelId = typeof specOrId === "string" ? specOrId : specOrId?.id;
  mobileApplyingLayout = isMobileModeActive();
  try {
    dock.openDynamicPanel(specOrId, { targetLeafId, preferredGroupKind: "terminal", focus });
  } finally {
    mobileApplyingLayout = false;
  }
  if (panelId && isMobileModeActive() && (focus || (mobileSplitSlot && isMobileSplitMode()))) {
    showMobilePanel(panelId, { slot: mobileSplitSlot, allowSwap, persistPair, expandIfCollapsed });
  }
}

async function openNewTerminalPanel({
  targetLeafId = null,
  preferredId = null,
  open = true,
  focus = true,
  skipWaitWorkspaceInit = false,
  mobileSplitSlot = null,
  allowSwap = false,
  persistPair = true,
  expandIfCollapsed = true,
} = {}) {
  if (!dock) return null;
  const myGen = bootGen;
  if (preferredId && terminalSessions.has(preferredId)) {
    if (open) {
      openTerminalInDock(preferredId, { targetLeafId, focus, mobileSplitSlot, allowSwap, persistPair, expandIfCollapsed });
      const entry = terminalSessions.get(preferredId);
      requestAnimationFrame(() => {
        entry?.session?.fit();
        if (focus) entry?.session?.focus();
      });
    }
    return preferredId;
  }

  const { createTerminalSession } = await getTerminalModule();
  if (!skipWaitWorkspaceInit && vm) {
    try {
      await waitForOpfsWorkspaceReady(myGen);
    } catch {
      return null;
    }
  }
  if (!dock || myGen !== bootGen) return null;

  if (preferredId) {
    if (terminalSessions.has(preferredId)) {
      if (open) {
        openTerminalInDock(preferredId, { targetLeafId, focus, mobileSplitSlot, allowSwap, persistPair, expandIfCollapsed });
        const entry = terminalSessions.get(preferredId);
        requestAnimationFrame(() => {
          entry?.session?.fit();
          if (focus) entry?.session?.focus();
        });
      }
      return preferredId;
    }
    if (!open && !dock.isPanelOpen(preferredId)) {
      return null;
    }
  }

  const { panelId, num } = allocateTerminalId(preferredId);
  if (!open && !dock.isPanelOpen(panelId)) {
    return null;
  }
  const title = `Terminal ${num}`;
  const paneEl = document.createElement("div");
  paneEl.className = "term-dock-pane";
  paneEl.dataset.termId = panelId;

  const session = createTerminalSession(paneEl, {
    id: panelId,
    getVm: () => vm,
    cwd: "/workspace/app",
  });

  terminalSessions.set(panelId, { session, paneEl, num });

  const spec = {
    id: panelId,
    title,
    tooltip: `${title} (Linux bash)`,
    icon: "terminal",
    kind: "terminal",
    closable: true,
    contentEl: paneEl,
    onActivate: () => {
      requestAnimationFrame(() => {
        session.fit();
        session.focus();
      });
    },
    onMountResize: () => {
      session.fit();
    },
    onVisibilityChange: (visible) => {
      if (visible) {
        requestAnimationFrame(() => session.fit());
      }
    },
    onClose: () => {
      terminalSessions.delete(panelId);
      session.destroy();
      syncPanelToggleChips();
    },
  };

  if (open) {
    setStageFullscreen(false);
    openTerminalInDock(spec, {
      targetLeafId,
      focus,
      mobileSplitSlot,
      allowSwap,
      persistPair,
      expandIfCollapsed,
    });
    requestAnimationFrame(() => {
      session.fit();
      if (focus) session.focus();
    });
  } else {
    dock.registerDynamicPanel(spec);
  }
  syncPanelToggleChips();
  return panelId;
}

async function openOrFocusTerminal({ mobileSplitSlot = null, allowSwap = false } = {}) {
  if (!dock) return;
  const openTermIds = dock.getDynamicPanelIds("term:");
  if (openTermIds.length > 0) {
    const firstId =
      lastTermPanelId && openTermIds.includes(lastTermPanelId)
        ? lastTermPanelId
        : openTermIds[0];
    setStageFullscreen(false);
    openTerminalInDock(firstId, { focus: true, mobileSplitSlot, allowSwap });
    const entry = terminalSessions.get(firstId);
    requestAnimationFrame(() => {
      entry?.session?.fit();
      entry?.session?.focus();
    });
    return;
  }
  const pendingTermIds = dock
    .getPendingDynamicPanelIds()
    .filter((id) => id.startsWith("term:"));
  if (pendingTermIds.length > 0) {
    await openNewTerminalPanel({
      preferredId: pendingTermIds[0],
      open: true,
      focus: true,
      mobileSplitSlot,
      allowSwap,
    });
    return;
  }
  await openNewTerminalPanel({ focus: true, mobileSplitSlot, allowSwap });
}

function rebindAllTerminals({ forceRespawn = false } = {}) {
  for (const entry of terminalSessions.values()) {
    entry.session.rebindVm({ forceRespawn }).catch(() => {});
  }
}

async function restoreAllPendingDockPanels(wb, { skipWaitWorkspaceInit = false } = {}) {
  if (!dock) return { restored: [], pruned: [] };
  const pending = dock.getPendingDynamicPanelIds();
  if (pending.length === 0) return { restored: [], pruned: [] };
  return dock.restorePendingDynamicPanels(async (panelId) => {
    if (panelId.startsWith("file:")) {
      return wb.restoreFilePanel(panelId);
    }
    if (panelId.startsWith("term:")) {
      const opened = await openNewTerminalPanel({
        preferredId: panelId,
        open: false,
        focus: false,
        skipWaitWorkspaceInit,
      });
      return Boolean(opened);
    }
    return null;
  });
}

function syncMobileSplitStateFromSpec(spec) {
  mobileSplitPrimaryPanelId = spec.primaryPanelId;
  mobileSplitSecondaryPanelId = spec.secondaryPanelId;
  mobileSplitFocusedSlot = spec.focusedSlot === "secondary" ? "secondary" : "primary";
  mobileSplitCollapsedSlot = spec.collapsedSlot || null;
  if (spec.primaryPanelId?.startsWith("file:")) lastFilePanelId = spec.primaryPanelId;
  else if (spec.primaryPanelId?.startsWith("term:")) lastTermPanelId = spec.primaryPanelId;
  if (spec.secondaryPanelId?.startsWith("file:")) lastFilePanelId = spec.secondaryPanelId;
  else if (spec.secondaryPanelId?.startsWith("term:")) lastTermPanelId = spec.secondaryPanelId;
  syncMobileTabBar();
  syncMobileToolsSheet();
  if (mobilePanePickerOpen) syncMobilePanePickerSheet();
}

function recoverMobileSplitAfterRemoval() {
  if (!dock || !isMobileSplitMode()) return;
  const isAvailable = (id) =>
    Boolean(
      id &&
        (id === "preview" ||
          MOBILE_SECONDARY_PANELS.has(id) ||
          dock.isPanelOpen(id))
    );
  let nextPrimary = isAvailable(mobileSplitPrimaryPanelId) ? mobileSplitPrimaryPanelId : null;
  let nextSecondary = isAvailable(mobileSplitSecondaryPanelId) ? mobileSplitSecondaryPanelId : null;
  if (!nextPrimary) {
    if (mobileSplitCollapsedSlot === "primary") mobileSplitCollapsedSlot = null;
    nextPrimary =
      (nextSecondary !== "preview" ? "preview" : null) ||
      pickFallbackMobilePanelId(nextSecondary);
  }
  if (!nextSecondary || nextSecondary === nextPrimary) {
    if (mobileSplitCollapsedSlot === "secondary") mobileSplitCollapsedSlot = null;
    const openCode = resolveMobileCodePanelId();
    nextSecondary =
      (openCode && openCode !== nextPrimary ? openCode : null) ||
      pickFallbackMobilePanelId(nextPrimary);
  }
  commitMobileSplit(mobileActiveMode, nextPrimary, nextSecondary, { persistPair: false });
}

dock = createDockLayout({
  container: dockRootEl,
  portalHost: dockPortalHostEl,
  storageKey: DOCK_STORAGE_KEY,
  defaultLayoutFactory: createWorkstationDefaultLayout,
  onNewTerminal: ({ targetLeafId, slot } = {}) => {
    void openNewTerminalPanel({
      targetLeafId,
      focus: true,
      mobileSplitSlot: slot || null,
      allowSwap: false,
    }).catch((err) =>
      logVm(`[terminal] Failed to open terminal (${err.message})`)
    );
  },
  onMobileFilesToggle: ({ slot } = {}) => {
    if (slot === "primary" || slot === "secondary") {
      mobileSplitFocusedSlot = slot;
    }
    setMobileExplorerOpen(!mobileExplorerOpen);
  },
  onMobileSplitRatioChange: (ratio) => {
    saveMobileSplitRatio(ratio);
  },
  onMobileSplitPickerOpen: ({ slot } = {}) => {
    setMobilePanePickerOpen(true, slot);
  },
  onMobileSplitSwap: () => {
    swapMobileSplitPanes();
  },
  onMobileSplitCollapse: (slot) => {
    collapseMobileSplitPane(slot);
  },
  onMobileSplitRestore: (slot) => {
    restoreMobileSplitPane(slot);
  },
  onMobileSplitClose: (slot) => {
    closeMobileSplitPane(slot);
  },
  onMobileSplitFocus: (slot, info) => {
    if (slot === "primary" || slot === "secondary") {
      mobileSplitFocusedSlot = slot;
      const focusedPanelId =
        info?.panelId ||
        (slot === "secondary" ? mobileSplitSecondaryPanelId : mobileSplitPrimaryPanelId);
      blurUnfocusedMobileSplitIframes(focusedPanelId);
      syncMobileTabBar();
      syncMobileToolsSheet();
    }
  },
  onMobileSplitChange: (spec) => {
    if (mobileApplyingLayout) return;
    if (spec) {
      syncMobileSplitStateFromSpec(spec);
      return;
    }
    if (
      isMobileSplitMode() &&
      !document.body.classList.contains("stage-fullscreen")
    ) {
      recoverMobileSplitAfterRemoval();
    }
  },
  panels: {
    agent: {
      title: "AI Agent",
      el: agentZone,
      headerToolsEl: agentHeaderToolsEl,
      closable: true,
      defaultPlacement: { anchorPanelId: "preview", position: "left", ratio: 0.48 },
    },
    preview: {
      title: "Live Preview",
      portalEl: panelPreviewEl,
      headerToolsEl: previewHeaderToolsEl,
      closable: false,
      onVisibilityChange: (visible) => {
        if (visible) {
          requestAnimationFrame(() => annotatorInstance?.syncCanvasSize());
        }
      },
    },
    debugger: {
      title: "LiveDebugger",
      portalEl: panelDebuggerEl,
      closable: true,
      defaultPlacement: { anchorPanelId: "preview", position: "center" },
      onActivate: () => ensureDebuggerLoaded(),
      onVisibilityChange: (visible) => {
        if (visible) ensureDebuggerLoaded();
      },
    },
    database: {
      title: "Database",
      el: panelDatabaseEl,
      icon: buildDatabaseTabIcon,
      closable: true,
      defaultPlacement: { anchorPanelId: "preview", position: "center" },
      onActivate: () => {
        void ensureDatabaseViewerMounted(false).catch(() => {});
      },
      onVisibilityChange: (visible) => {
        handleDatabasePanelVisibility(visible);
      },
    },
    env: {
      title: "Env",
      el: panelEnvEl,
      icon: buildEnvTabIcon,
      closable: true,
      defaultPlacement: { anchorPanelId: "preview", position: "center" },
      onActivate: () => {
        void ensureEnvPanelMounted().catch(() => {});
      },
      onVisibilityChange: (visible) => {
        handleEnvPanelVisibility(visible);
      },
    },
    logs: {
      title: "Logs",
      el: panelLogsEl,
      headerToolsEl: logsHeaderToolsEl,
      closable: true,
      defaultPlacement: { anchorPanelId: "preview", position: "center" },
    },
  },
  onLayoutChange: ({ reason }) => {
    syncPanelToggleChips();
    if (reason === "reset" || reason === "sidebar") {
      applySidebarFromDock();
    }
    requestAnimationFrame(() => {
      dock?.syncPortals();
      annotatorInstance?.syncCanvasSize();
    });
  },
  onActivePanelChange: ({ panelId }) => {
    if (!panelId) return;
    lastActivePanelId = panelId;
    if (panelId.startsWith("file:")) {
      lastFilePanelId = panelId;
    } else if (panelId.startsWith("term:")) {
      lastTermPanelId = panelId;
    }
    if (isMobileModeActive() && !mobileApplyingLayout) {
      if (panelId.startsWith("file:")) {
        setMobileExplorerOpen(false);
        if (isMobileSplitMode()) {
          const cur = dock?.getMobileSplit?.();
          if (cur && cur.primaryPanelId === panelId) {
            if (cur.collapsedSlot === "primary") {
              restoreMobileSplitPane("primary");
            } else {
              focusMobileSplitSlotForPanel(panelId);
            }
          } else if (cur && cur.secondaryPanelId === panelId) {
            if (cur.collapsedSlot === "secondary") {
              restoreMobileSplitPane("secondary");
            } else {
              focusMobileSplitSlotForPanel(panelId);
            }
          } else {
            showMobilePanel(panelId, { allowSwap: false });
          }
        } else {
          showMobilePanel(panelId);
        }
      } else if (panelId.startsWith("term:")) {
        if (isMobileSplitMode()) {
          const cur = dock?.getMobileSplit?.();
          if (cur && cur.primaryPanelId === panelId) {
            if (cur.collapsedSlot === "primary") {
              restoreMobileSplitPane("primary");
            } else {
              focusMobileSplitSlotForPanel(panelId);
            }
          } else if (cur && cur.secondaryPanelId === panelId) {
            if (cur.collapsedSlot === "secondary") {
              restoreMobileSplitPane("secondary");
            } else {
              focusMobileSplitSlotForPanel(panelId);
            }
          } else {
            showMobilePanel(panelId, { allowSwap: false });
          }
        } else {
          showMobilePanel(panelId);
        }
      }
    }
  },
  onMaximizeChange: (panelId) => {
    if (!panelId && document.body.classList.contains("stage-fullscreen")) {
      document.body.classList.remove("stage-fullscreen");
      syncFullscreenButton(false);
      if (isMobileModeActive()) {
        applyMobileLayoutMode(mobileActiveMode, { persist: false });
      } else {
        applySidebarFromDock();
      }
    } else if (isMobileModeActive() && mobileActiveMode === "single" && !mobileApplyingLayout) {
      if (panelId) {
        mobileSinglePanelId = panelId;
        if (panelId !== "preview") mobileSecondaryPanelId = panelId;
        syncMobileTabBar();
        syncMobileToolsSheet();
      } else {
        const fallback = resolveMobileCodePanelId() || "preview";
        mobileSinglePanelId = fallback;
        showMobilePanel(fallback);
      }
    }
    requestAnimationFrame(() => {
      dock?.syncPortals();
      annotatorInstance?.syncCanvasSize();
    });
  },
});

$("dock-initial-panels")?.remove();
applySidebarFromDock();
syncPanelToggleChips();
syncResponsiveLayoutMode();
document.body?.classList.add("dock-ready");

if (mobilePhoneMql) {
  if (typeof mobilePhoneMql.addEventListener === "function") {
    mobilePhoneMql.addEventListener("change", syncResponsiveLayoutMode);
  } else if (typeof mobilePhoneMql.addListener === "function") {
    mobilePhoneMql.addListener(syncResponsiveLayoutMode);
  }
}
if (mobileTabletMql) {
  if (typeof mobileTabletMql.addEventListener === "function") {
    mobileTabletMql.addEventListener("change", syncResponsiveLayoutMode);
  } else if (typeof mobileTabletMql.addListener === "function") {
    mobileTabletMql.addListener(syncResponsiveLayoutMode);
  }
}
if (mobileCoarseMql) {
  if (typeof mobileCoarseMql.addEventListener === "function") {
    mobileCoarseMql.addEventListener("change", syncAgentPromptPlaceholder);
  } else if (typeof mobileCoarseMql.addListener === "function") {
    mobileCoarseMql.addListener(syncAgentPromptPlaceholder);
  }
}
window.visualViewport?.addEventListener("resize", handleMobileViewportResize);
window.visualViewport?.addEventListener("scroll", handleMobileViewportResize);
window.addEventListener("orientationchange", () => {
  mobileBaselineViewportHeight = 0;
  mobileBaselineOrientation = "";
  handleMobileViewportResize();
});
document.addEventListener("focusin", (ev) => {
  if (mobileFocusOutTimer) {
    clearTimeout(mobileFocusOutTimer);
    mobileFocusOutTimer = null;
  }
  mobileTextInputFocused = isTextEditableElement(ev.target);
  mobileKbdSawShrink = false;
  mobileKbdDismissedWhileFocused = false;
  if (isMobileModeActive()) {
    handleMobileViewportResize();
  }
});
document.addEventListener("focusout", () => {
  if (mobileFocusOutTimer) {
    clearTimeout(mobileFocusOutTimer);
  }
  mobileFocusOutTimer = setTimeout(() => {
    mobileFocusOutTimer = null;
    mobileTextInputFocused = isTextEditableElement(document.activeElement);
    if (!mobileTextInputFocused) {
      mobileKbdSawShrink = false;
      mobileKbdDismissedWhileFocused = false;
    }
    if (isMobileModeActive()) {
      handleMobileViewportResize();
    }
  }, 80);
});
window.addEventListener("blur", () => {
  clearMobileKbdFocusState();
  if (isMobileModeActive()) {
    handleMobileViewportResize();
  }
  syncMobileSplitFocusFromActiveElement();
  requestAnimationFrame(() => syncMobileSplitFocusFromActiveElement());
});

btnMobilePanePickerClose?.addEventListener("click", () => {
  setMobilePanePickerOpen(false);
});

mobilePanePickerListEl?.addEventListener("click", (ev) => {
  const btn = ev.target?.closest?.(".mobile-pane-picker-item[data-picker-panel]");
  if (!btn) return;
  const targetKey = btn.dataset.pickerPanel;
  const slot = mobilePanePickerSlot;
  setMobilePanePickerOpen(false);
  if (!targetKey || !VALID_MOBILE_PANEL_KEYS.has(targetKey)) return;
  assignMobileSplitSlot(slot, targetKey, {
    persistPair: true,
    expandIfCollapsed: true,
    allowSwap: true,
  });
});

btnMobilePanePickerFullscreen?.addEventListener("click", () => {
  const split = dock?.getMobileSplit?.();
  const targetId =
    mobilePanePickerSlot === "secondary"
      ? split?.secondaryPanelId || mobileSplitSecondaryPanelId
      : split?.primaryPanelId || mobileSplitPrimaryPanelId;
  setMobilePanePickerOpen(false);
  mobileSplitCollapsedSlot = null;
  mobileSinglePanelId = targetId || "preview";
  applyMobileLayoutMode("single", { persist: true });
});

mobileTabPreviewBtn?.addEventListener("click", () => {
  closeMobileSheetsAndDrawer();
  showMobilePanel("preview");
});

mobileTabCodeBtn?.addEventListener("click", () => {
  closeMobileSheetsAndDrawer();
  const codeId = resolveMobileCodePanelId();
  if (codeId) {
    showMobilePanel(codeId);
  } else {
    void ensureMobileCodeFileOpen({ focus: true }).then((openedId) => {
      if (openedId && isMobileModeActive()) {
        showMobilePanel(openedId);
      }
    });
  }
});

mobileTabMoreBtn?.addEventListener("click", () => {
  setMobileToolsSheetOpen(!mobileToolsSheetOpen);
});

btnMobileToolsClose?.addEventListener("click", () => {
  setMobileToolsSheetOpen(false);
});

mobileToolsListEl?.addEventListener("click", (ev) => {
  const btn = ev.target?.closest?.(".mobile-tool-item[data-mobile-panel]");
  if (!btn) return;
  const target = btn.dataset.mobilePanel;
  setMobileToolsSheetOpen(false);
  if (!target) return;
  if (target === "terminal") {
    void openOrFocusTerminal().catch((err) =>
      logVm(`[terminal] Failed to open terminal (${err.message})`)
    );
    return;
  }
  showMobilePanel(target);
});

btnMobileMoreMenu?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMobileMenuSheetOpen(!mobileMenuSheetOpen);
});

btnMobileMenuClose?.addEventListener("click", () => {
  setMobileMenuSheetOpen(false);
});

btnMobileCloseExplorer?.addEventListener("click", () => {
  setMobileExplorerOpen(false);
});

btnAiMobileModel?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMobileAiOptionsSheetOpen(!mobileAiOptionsSheetOpen);
});

btnMobileAiOptionsClose?.addEventListener("click", () => {
  setMobileAiOptionsSheetOpen(false);
});

btnMobileAiOptionsDone?.addEventListener("click", () => {
  setMobileAiOptionsSheetOpen(false);
});

btnMobileAiOptionsSettings?.addEventListener("click", () => {
  setMobileAiOptionsSheetOpen(false);
  openAiSettingsModal(currentProvider);
});

mobileSheetBackdropEl?.addEventListener("click", () => {
  closeMobileSheetsAndDrawer();
  if (isMachinePopoverOpen()) {
    setMachinePopoverOpen(false);
  }
  exportDropdown?.close();
});

for (const segEl of [mobileLayoutSegmentedEl, mpLayoutSegmentedEl]) {
  segEl?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.(".mobile-layout-opt[data-layout-mode]");
    if (!btn) return;
    const mode = btn.dataset.layoutMode;
    if (!VALID_MOBILE_LAYOUT_MODES.has(mode)) return;
    setMobileMenuSheetOpen(false);
    setMachinePopoverOpen(false);
    applyMobileLayoutMode(mode, { persist: true });
  });
}

btnMpMobileLayout?.addEventListener("click", () => {
  setMachinePopoverOpen(false);
  const preferred =
    lastNonDesktopMobileMode && lastNonDesktopMobileMode !== "desktop"
      ? lastNonDesktopMobileMode
      : isPhoneViewport()
        ? "single"
        : "split-h";
  applyMobileLayoutMode(preferred, { persist: true });
});

btnMobileMenuCluster?.addEventListener("click", () => {
  setMobileMenuSheetOpen(false);
  btnClusterConsole?.click();
});

btnMobileMenuMachine?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMobileMenuSheetOpen(false);
  setMachinePopoverOpen(true);
});

btnMobileMenuImport?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMobileMenuSheetOpen(false);
  const trigger = $("export-dropdown")?.querySelector(".cdd-trigger");
  trigger?.click();
});

btnMobileMenuShortcuts?.addEventListener("click", () => {
  setMobileMenuSheetOpen(false);
  btnShortcuts?.click();
});

$("file-tree")?.addEventListener("click", (ev) => {
  if (!mobileExplorerOpen) return;
  const row = ev.target?.closest?.(".tree-file");
  if (!row) return;
  if (ev.target?.closest?.(".tree-more-btn, .tree-inline-input")) return;
  setMobileExplorerOpen(false);
});
if (dock?.isPanelVisible("env")) {
  void ensureEnvPanelMounted().catch(() => {});
}

if (typeof ResizeObserver !== "undefined" && panelPreviewEl) {
  const previewResizeObserver = new ResizeObserver(() => {
    annotatorInstance?.syncCanvasSize();
  });
  previewResizeObserver.observe(panelPreviewEl);
}

// Explorer proportional sidebar splitter (persisted via dock.setSidebarState, with pointer capture + blur cleanup)
let activeSidebarDragCleanup = null;
dragSidebar.addEventListener("pointerdown", (ev) => {
  if (ev.button !== 0) return;
  ev.preventDefault();
  activeSidebarDragCleanup?.();

  const pointerId = ev.pointerId;
  const startX = ev.clientX;
  const startW = explorerPane.getBoundingClientRect().width;
  let lastW = startW;
  let finished = false;
  let dragPortalRaf = 0;

  try {
    dragSidebar.setPointerCapture?.(pointerId);
  } catch {}

  document.body.classList.add("resizing", "resizing-col");
  dragSidebar.classList.add("dragging");

  const scheduleDragPortalSync = () => {
    if (dragPortalRaf) return;
    dragPortalRaf = requestAnimationFrame(() => {
      dragPortalRaf = 0;
      if (!finished) dock?.syncPortals();
    });
  };

  const onMove = (mEv) => {
    if (finished || mEv.pointerId !== pointerId) return;
    const vw = Math.max(320, window.innerWidth || 1280);
    const minPx = Math.max(120, Math.round(vw * MIN_SIDEBAR_RATIO));
    const maxPx = Math.min(480, Math.max(minPx, Math.round(vw * MAX_SIDEBAR_RATIO)));
    lastW = Math.max(minPx, Math.min(maxPx, startW + (mEv.clientX - startX)));
    explorerPane.style.width = `${lastW}px`;
    scheduleDragPortalSync();
  };
  const finish = () => {
    if (finished) return;
    finished = true;
    if (dragPortalRaf) {
      cancelAnimationFrame(dragPortalRaf);
      dragPortalRaf = 0;
    }
    activeSidebarDragCleanup = null;
    try {
      if (dragSidebar.hasPointerCapture?.(pointerId)) {
        dragSidebar.releasePointerCapture(pointerId);
      }
    } catch {}
    document.body.classList.remove("resizing", "resizing-col");
    dragSidebar.classList.remove("dragging");
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", onPointerEnd);
    window.removeEventListener("pointercancel", onPointerEnd);
    window.removeEventListener("blur", finish);
    dragSidebar.removeEventListener("lostpointercapture", finish);
    const vw = Math.max(320, window.innerWidth || 1280);
    dock?.setSidebarState({ sidebarRatio: lastW / vw });
    dock?.syncPortals();
    annotatorInstance?.syncCanvasSize();
  };
  const onPointerEnd = (endEv) => {
    if (finished || endEv.pointerId !== pointerId) return;
    finish();
  };

  activeSidebarDragCleanup = finish;
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onPointerEnd);
  window.addEventListener("pointercancel", onPointerEnd);
  window.addEventListener("blur", finish);
  dragSidebar.addEventListener("lostpointercapture", finish);
});

btnToggleSidebar.addEventListener("click", () => {
  toggleExplorerSidebar();
});

window.addEventListener(
  "resize",
  () => {
    syncResponsiveLayoutMode();
    applySidebarFromDock();
    handleMobileViewportResize();
  },
  { passive: true }
);

mpPanelsGrid?.querySelectorAll(".mp-panel-chip[data-panel]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const panelId = btn.dataset.panel;
    if (!panelId || !dock) return;
    if (isMobileModeActive()) {
      setMachinePopoverOpen(false);
      showMobilePanel(panelId);
      return;
    }
    if (panelId === "preview" && dock.isPanelOpen("preview")) {
      dock.activatePanel("preview");
    } else {
      dock.togglePanel(panelId);
    }
    syncPanelToggleChips();
  });
});

btnMpTerminalChip?.addEventListener("click", () => {
  setMachinePopoverOpen(false);
  void openOrFocusTerminal().catch((err) =>
    logVm(`[terminal] Failed to open terminal (${err.message})`)
  );
});

btnResetLayout?.addEventListener("click", () => {
  setStageFullscreen(false);
  const inMobileMode = isMobileModeActive();
  const preservedSinglePanelId = mobileSinglePanelId;
  if (inMobileMode) {
    saveMobileSplitRatio(DEFAULT_MOBILE_SPLIT_RATIO);
    clearSavedMobileSplitPair();
    mobileSplitCollapsedSlot = null;
    mobileSplitFocusedSlot = "primary";
    mobileApplyingLayout = true;
    try {
      dock.resetLayout();
    } finally {
      mobileApplyingLayout = false;
    }
  } else {
    dock.resetLayout();
  }
  applySidebarFromDock();
  syncPanelToggleChips();
  setMachinePopoverOpen(false);
  if (inMobileMode) {
    mobileSinglePanelId = preservedSinglePanelId || "preview";
    applyMobileLayoutMode(mobileActiveMode, { persist: false });
  }
  if (vm) {
    getWorkbench()
      .then(async (wb) => {
        await restoreAllPendingDockPanels(wb);
        if (dock.getDynamicPanelIds("file:").length === 0) {
          const available = wb.getAllFiles();
          const target = available.includes(DEFAULT_ENTRY_FILE)
            ? DEFAULT_ENTRY_FILE
            : available[0];
          if (target) await wb.openFile(target, { focus: false });
        }
      })
      .catch(() => {});
  }
});

// ---- Helpers & VM File Ops ----

const MAX_VM_LOG_LINES = 400;
const vmLogLines = [];
const pendingLogRenderLines = [];
let vmLogRenderRaf = 0;

function flushVmLogRender() {
  vmLogRenderRaf = 0;
  if (!vmLogsEl || pendingLogRenderLines.length === 0) return;
  let batch;
  if (pendingLogRenderLines.length >= MAX_VM_LOG_LINES) {
    batch = pendingLogRenderLines.slice(-MAX_VM_LOG_LINES);
    pendingLogRenderLines.length = 0;
    vmLogsEl.replaceChildren();
  } else {
    batch = pendingLogRenderLines.splice(0, pendingLogRenderLines.length);
  }
  const frag = document.createDocumentFragment();
  for (let i = 0; i < batch.length; i++) {
    frag.appendChild(document.createTextNode(`${batch[i]}\n`));
  }
  vmLogsEl.appendChild(frag);
  while (vmLogsEl.childNodes.length > MAX_VM_LOG_LINES && vmLogsEl.firstChild) {
    vmLogsEl.removeChild(vmLogsEl.firstChild);
  }
  vmLogsEl.scrollTop = vmLogsEl.scrollHeight;
}

function logVm(line) {
  const ts = new Date().toLocaleTimeString();
  const parts = String(line ?? "").split("\n");
  for (let i = 0; i < parts.length; i++) {
    const entry = i === 0 ? `[${ts}] ${parts[i]}` : parts[i];
    vmLogLines.push(entry);
    pendingLogRenderLines.push(entry);
  }
  if (vmLogLines.length > MAX_VM_LOG_LINES) {
    vmLogLines.splice(0, vmLogLines.length - MAX_VM_LOG_LINES);
  }
  if (pendingLogRenderLines.length > MAX_VM_LOG_LINES) {
    pendingLogRenderLines.splice(0, pendingLogRenderLines.length - MAX_VM_LOG_LINES);
  }
  if (!vmLogRenderRaf) {
    if (typeof requestAnimationFrame === "function") {
      vmLogRenderRaf = requestAnimationFrame(flushVmLogRender);
    } else {
      flushVmLogRender();
    }
  }
}

const AGENT_EMPTY_TEXT =
  "Pick or circle any element in Live Preview, or send any assign or trace from LiveDebugger, then describe what you want to change.";
let agentLiveStatusEl = null;
const activeToolDisclosures = new Map();

function clearAgentEmpty() {
  const empty = agentLogEl.querySelector(".agent-empty");
  if (empty) empty.remove();
}

function restoreAgentEmpty() {
  const empty = document.createElement("div");
  empty.className = "agent-empty";
  empty.textContent = AGENT_EMPTY_TEXT;
  agentLogEl.appendChild(empty);
}

function appendAgentNode(node) {
  clearAgentEmpty();
  if (agentLiveStatusEl && agentLiveStatusEl.parentNode === agentLogEl) {
    agentLogEl.insertBefore(node, agentLiveStatusEl);
  } else {
    agentLogEl.appendChild(node);
  }
  agentLogEl.scrollTop = agentLogEl.scrollHeight;
}

function addAgentLog(kind, text) {
  const div = document.createElement("div");
  div.className = `log-item ${kind}`;
  div.textContent = text;
  appendAgentNode(div);
}

function setAgentLiveStatus(text) {
  const msg = String(text || "").trim();
  if (!msg) return;
  clearAgentEmpty();
  if (!agentLiveStatusEl || agentLiveStatusEl.parentNode !== agentLogEl) {
    const row = document.createElement("div");
    row.className = "ai-live-status";
    row.setAttribute("role", "status");
    row.setAttribute("aria-live", "polite");

    const dot = document.createElement("span");
    dot.className = "ai-live-status-dot";
    dot.setAttribute("aria-hidden", "true");

    const label = document.createElement("span");
    label.className = "ai-live-status-text";

    row.append(dot, label);
    agentLiveStatusEl = row;
    agentLogEl.appendChild(row);
  }
  const labelEl = agentLiveStatusEl.querySelector(".ai-live-status-text");
  if (labelEl) labelEl.textContent = msg;
  if (agentLogEl.lastElementChild !== agentLiveStatusEl) {
    agentLogEl.appendChild(agentLiveStatusEl);
  }
  agentLogEl.scrollTop = agentLogEl.scrollHeight;
}

function clearAgentLiveStatus() {
  if (agentLiveStatusEl && agentLiveStatusEl.parentNode) {
    agentLiveStatusEl.remove();
  }
  agentLiveStatusEl = null;
}

function formatToolArgsHint(name, args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return "";
  const compact = (val, maxLen = 64) => {
    if (val === undefined || val === null) return "";
    const s = String(val).replace(/\s+/g, " ").trim();
    if (!s) return "";
    return s.length > maxLen ? `${s.slice(0, maxLen - 3)}...` : s;
  };
  if (name === "live_debugger_get_trace_detail" && args.pid != null) {
    const pid = compact(args.pid, 24);
    const tid = args.trace_id != null ? ` #${args.trace_id}` : "";
    return compact(`${pid}${tid}`, 64);
  }
  if (name === "hexdocs_llms_txt" && args.package) {
    const pkg = compact(args.package, 32);
    const page = compact(args.page, 32);
    return page ? compact(`${pkg}/${page}`, 64) : pkg;
  }
  const priorityKeys = [
    "path",
    "file",
    "reference",
    "module",
    "package",
    "pid",
    "url",
    "query",
    "sql",
    "code",
    "expression",
    "pattern",
    "name",
  ];
  for (const key of priorityKeys) {
    if (typeof args[key] === "string" || typeof args[key] === "number") {
      const hit = compact(args[key], 64);
      if (hit) return hit;
    }
  }
  for (const val of Object.values(args)) {
    if (typeof val === "string" || typeof val === "number") {
      const hit = compact(val, 64);
      if (hit) return hit;
    }
  }
  return "";
}

function formatToolPrettyPayload(raw) {
  if (raw === undefined) return "";
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2);
      } catch {
        // Fall through to raw text
      }
    }
    return raw;
  }
  try {
    return JSON.stringify(raw, null, 2) ?? "null";
  } catch {
    return String(raw);
  }
}

function createToolDisclosure({ name, hint = "", args = {}, resultText = "Running...", state = "running" }) {
  const details = document.createElement("details");
  details.className = `ai-tool-disclosure is-${state}`;

  const summary = document.createElement("summary");
  summary.className = "ai-tool-summary";
  const fullLabel = hint ? `${name} ${hint}` : String(name || "tool");
  summary.title = fullLabel;

  const chevron = document.createElement("span");
  chevron.className = "ai-tool-chevron";
  chevron.setAttribute("aria-hidden", "true");
  chevron.textContent = "▸";

  const dot = document.createElement("span");
  dot.className = "ai-tool-dot";
  dot.setAttribute("aria-hidden", "true");

  const nameSpan = document.createElement("span");
  nameSpan.className = "ai-tool-name";
  nameSpan.textContent = String(name || "tool");

  summary.append(chevron, dot, nameSpan);
  if (hint) {
    const hintSpan = document.createElement("span");
    hintSpan.className = "ai-tool-hint";
    hintSpan.textContent = hint;
    summary.appendChild(hintSpan);
  }

  const body = document.createElement("div");
  body.className = "ai-tool-body";

  const argsSection = document.createElement("div");
  argsSection.className = "ai-tool-section";
  const argsLabel = document.createElement("div");
  argsLabel.className = "ai-tool-section-label";
  argsLabel.textContent = "Arguments";
  const argsPre = document.createElement("pre");
  argsPre.className = "ai-tool-pre";
  argsPre.textContent = formatToolPrettyPayload(args ?? {});
  argsSection.append(argsLabel, argsPre);

  const resSection = document.createElement("div");
  resSection.className = "ai-tool-section";
  const resLabel = document.createElement("div");
  resLabel.className = "ai-tool-section-label";
  resLabel.textContent = "Result";
  const resultPre = document.createElement("pre");
  resultPre.className = "ai-tool-pre";
  resultPre.textContent = formatToolPrettyPayload(resultText);
  resSection.append(resLabel, resultPre);

  body.append(argsSection, resSection);
  details.append(summary, body);
  appendAgentNode(details);

  return { details, resultPre };
}

function startAgentToolDisclosure(ev) {
  const name = String(ev?.name || "tool");
  const args = ev?.args && typeof ev.args === "object" ? ev.args : {};
  const hint = typeof ev?.hint === "string" ? ev.hint : formatToolArgsHint(name, args);
  const entry = createToolDisclosure({ name, hint, args, resultText: "Running...", state: "running" });
  const key = ev?.id || `${name}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  activeToolDisclosures.set(key, { ...entry, name });
}

function finishAgentToolDisclosure(ev) {
  const name = String(ev?.name || "tool");
  let key = ev?.id && activeToolDisclosures.has(ev.id) ? ev.id : null;
  if (!key) {
    for (const [k, item] of activeToolDisclosures.entries()) {
      if (item.name === name) {
        key = k;
        break;
      }
    }
  }
  const payloadText =
    typeof ev?.result === "string"
      ? ev.result
      : typeof ev?.preview === "string"
        ? ev.preview
        : "";
  const isError = Boolean(ev?.isError || ev?.ok === false);
  if (key) {
    const entry = activeToolDisclosures.get(key);
    activeToolDisclosures.delete(key);
    entry.details.classList.remove("is-running", "is-ok", "is-error");
    entry.details.classList.add(isError ? "is-error" : "is-ok");
    entry.resultPre.textContent = formatToolPrettyPayload(payloadText || (isError ? "Error" : "OK"));
    agentLogEl.scrollTop = agentLogEl.scrollHeight;
  } else {
    createToolDisclosure({
      name,
      args: {},
      resultText: payloadText || (isError ? "Error" : "OK"),
      state: isError ? "error" : "ok",
    });
  }
}

function clearAgentChat() {
  if (agentTurnInFlight) return;
  clearAgentLiveStatus();
  activeToolDisclosures.clear();
  agentLogEl.replaceChildren();
  restoreAgentEmpty();
}

function setStatus(detail, cls = "neutral", telemetry = "", inlineLabel = "") {
  const stateCls = cls === "ok" || cls === "err" ? cls : "neutral";
  if (vmStatusEl) {
    vmStatusEl.className = `vm-status ${stateCls}${stateCls === "ok" ? " hidden" : ""}`;
    vmStatusEl.title = detail || (stateCls === "ok" ? "Ready" : stateCls === "err" ? "Error" : "Starting...");
  }
  if (vmStatusTextEl) {
    // Keep #vm-status hidden when Ready; show quiet inline indicator only during Starting, Saving, or Error
    vmStatusTextEl.textContent =
      stateCls === "ok" ? "" : stateCls === "err" ? "Error" : inlineLabel || "Starting...";
  }
  if (mpStatusDotEl) {
    mpStatusDotEl.className = `mp-status-dot ${stateCls}`;
  }
  if (machineTelemetryEl) {
    machineTelemetryEl.textContent =
      telemetry || (stateCls === "ok" ? "Ready" : stateCls === "err" ? "Error" : detail || "Starting...");
    machineTelemetryEl.title = detail || "";
  }
}

function setSaveMetric(text, cls = "") {
  const msg = String(text || "");
  if (reloadMetricEl) {
    reloadMetricEl.textContent = msg;
    reloadMetricEl.title = msg;
    reloadMetricEl.className = `status-metric ${cls}`;
  }
  if (explorerFooterEl) {
    explorerFooterEl.classList.toggle("hidden", !msg);
  }
}

function formatByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

function syncStorageBadge() {
  const isSandboxed = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked);
  const copy = getSandboxUiCopy();
  if (storageBadgeEl) {
    storageBadgeEl.classList.toggle("hidden", !isSandboxed);
    storageBadgeEl.title = copy.badgeTooltip;
  }
  if (typeof refreshProjectMenuOptions === "function" && projectMenuDropdown) {
    refreshProjectMenuOptions();
  }
  if (!storagePill || !storageLabel) return;
  if (isSandboxed) {
    storagePill.className = "mp-tile mp-storage-tile storage-temp storage-sandbox";
    storagePill.title = copy.badgeTooltip;
    storageLabel.textContent = "Sandbox";
    if (storageSub) storageSub.textContent = copy.storageSub;
    if (machineMountDotEl) {
      machineMountDotEl.className = "mc-mount-dot temp";
      machineMountDotEl.title = copy.badgeTooltip;
    }
    if (btnStorageClaim) {
      btnStorageClaim.classList.add("hidden");
      btnStorageClaim.disabled = true;
    }
    btnMountLocal.classList.remove("hidden");
    btnUnmountLocal.classList.add("hidden");
    btnMountLocal.textContent = "Mount";
    btnMountLocal.disabled = true;
    btnMountLocal.title = copy.mountLockedTitle;
    return;
  }
  if (!activeMountInfo) {
    const isTemporary =
      opfsHeldByOtherTab ||
      storageLostToOtherTab ||
      pendingColdExternalUrlBoot ||
      (vm && !isPersistentOpfsActive());
    if (isTemporary) {
      storagePill.className = "mp-tile mp-storage-tile storage-temp";
      storagePill.title = "Running in temporary memory, saved workspace is untouched";
      storageLabel.textContent = "Temporary";
      if (storageSub) storageSub.textContent = "Memory only";
      if (machineMountDotEl) {
        machineMountDotEl.className = "mc-mount-dot temp";
        machineMountDotEl.title = "Running in temporary memory, saved workspace is untouched";
      }
    } else {
      storagePill.className = "mp-tile mp-storage-tile storage-browser";
      storagePill.title = "All files stay isolated inside browser OPFS";
      storageLabel.textContent = "Browser OPFS";
      if (storageSub) storageSub.textContent = "Persistent";
      if (machineMountDotEl) {
        machineMountDotEl.className = "mc-mount-dot hidden";
        machineMountDotEl.title = "";
      }
    }
    if (btnStorageClaim) {
      const showClaim = Boolean(
        isTemporary && !opfsUnavailableInSession && !pendingColdExternalUrlBoot && !sandboxStorageLocked
      );
      btnStorageClaim.classList.toggle("hidden", !showClaim);
      btnStorageClaim.disabled = Boolean(opfsClaimInFlight);
    }
    btnMountLocal.classList.remove("hidden");
    btnUnmountLocal.classList.add("hidden");
    if (typeof window.showDirectoryPicker !== "function") {
      btnMountLocal.textContent = "Mount";
      btnMountLocal.disabled = true;
      btnMountLocal.title = "Mounting a local folder requires Chromium";
    } else {
      btnMountLocal.textContent = "Mount";
      btnMountLocal.disabled = false;
      btnMountLocal.title = "Mount a local host folder at /mnt/local";
    }
  } else if (activeMountInfo.readOnly) {
    storagePill.className = "mp-tile mp-storage-tile storage-ro";
    storagePill.title = `Mounted read-only at /mnt/local (${activeMountInfo.name})`;
    storageLabel.textContent = `${activeMountInfo.name} (RO)`;
    if (storageSub) storageSub.textContent = "Read-only local mount";
    if (btnStorageClaim) btnStorageClaim.classList.add("hidden");
    btnMountLocal.classList.add("hidden");
    btnUnmountLocal.classList.remove("hidden");
    if (machineMountDotEl) {
      machineMountDotEl.className = "mc-mount-dot ro";
      machineMountDotEl.title = `Local folder mounted RO (${activeMountInfo.name})`;
    }
  } else {
    storagePill.className = "mp-tile mp-storage-tile storage-rw";
    storagePill.title = `Mounted read-write at /mnt/local (${activeMountInfo.name})`;
    storageLabel.textContent = `${activeMountInfo.name} (RW)`;
    if (storageSub) storageSub.textContent = "Read-write local mount";
    if (btnStorageClaim) btnStorageClaim.classList.add("hidden");
    btnMountLocal.classList.add("hidden");
    btnUnmountLocal.classList.remove("hidden");
    if (machineMountDotEl) {
      machineMountDotEl.className = "mc-mount-dot rw";
      machineMountDotEl.title = `Local folder mounted RW (${activeMountInfo.name})`;
    }
  }
}

storageBadgeEl?.addEventListener("click", () => {
  if (!sandboxStorageLocked) return;
  showTempStorageBanner("sandbox");
  btnClaimOpfs?.focus();
});

function updateStoragePill() {
  syncStorageBadge();
}

// ---- Storage Resilience (Persistence, Quota UI, Safari 7-Day Tip, 3-Tier GC) ----
const STORAGE_VM_GC_DEBOUNCE_MS = 60_000;
const STORAGE_SYNC_CHECK_DEBOUNCE_MS = 30_000;
const STORAGE_NEARLY_FULL_MSG =
  "Browser storage is nearly full. Export .zip or free disk space to protect your database.";

let currentActiveSnapFileName = null;
let lastStorageResilienceState = null;
let lastVmStorageGcAtMs = 0;
let lastSyncStorageCheckAtMs = 0;
let storagePressureSweepInFlight = null;
let storageFreeCacheInFlight = false;
let safariStorageTipShownThisSession = false;
let knownPermanentClusterCount = -1;
let knownVaultWasEncryptedIdb = false;

function hideSafariStorageBanner() {
  safariStorageBannerEl?.classList.add("hidden");
}

function showSafariStorageBannerOnce() {
  if (!safariStorageBannerEl || safariStorageTipShownThisSession) return;
  safariStorageTipShownThisSession = true;
  safariStorageBannerEl.classList.remove("hidden");
}

function renderStorageResilienceUi(state) {
  if (!state) return;
  lastStorageResilienceState = state;
  const showRow = Boolean(state.supported);
  storageResilienceRowEl?.classList.toggle("hidden", !showRow);

  if (storagePersistBadgeEl) {
    if (state.persisted === true) {
      storagePersistBadgeEl.textContent = "Protected";
      storagePersistBadgeEl.className = "mp-storage-persist-badge is-protected";
      storagePersistBadgeEl.title = "Browser granted persistent storage protection";
    } else {
      storagePersistBadgeEl.textContent = "Best-effort";
      storagePersistBadgeEl.className = "mp-storage-persist-badge is-best-effort";
      storagePersistBadgeEl.title = "Browser may clear unused site data under disk pressure";
    }
  }

  if (storageQuotaTextEl) {
    const formatted = formatStorageQuota(state.usage, state.quota);
    storageQuotaTextEl.textContent = formatted;
    storageQuotaTextEl.title = formatted || "";
  }

  if (btnStorageProtect) {
    const showProtect = Boolean(state.canPersist && state.persisted === false);
    btnStorageProtect.classList.toggle("hidden", !showProtect);
  }

  if (btnStorageFreeCache) {
    btnStorageFreeCache.disabled = storageFreeCacheInFlight;
  }

  const tier3Full = isTier3Pressure(state);
  storagePressureWarnEl?.classList.toggle("hidden", !tier3Full);

  const showSafariPopoverNote = Boolean(
    state.isSafari && !state.isStandalone && state.persisted === false
  );
  storageSafariNoteEl?.classList.toggle("hidden", !showSafariPopoverNote);
  if (state.persisted === true) {
    hideSafariStorageBanner();
  }
}

async function refreshStorageResilienceUi() {
  try {
    const state = await getStorageResilienceState();
    renderStorageResilienceUi(state);
    return state;
  } catch {
    return lastStorageResilienceState;
  }
}

async function runStoragePressureGc(targetVm = vm, { force = false } = {}) {
  if (!targetVm) return { ran: false, skipped: "no-vm" };
  const nowMs = Date.now();
  if (!force && nowMs - lastVmStorageGcAtMs < STORAGE_VM_GC_DEBOUNCE_MS) {
    return { ran: false, skipped: "debounced" };
  }
  lastVmStorageGcAtMs = nowMs;
  const vmGcScript = `
    set -u
    for dir in /var/log /tmp /data/logs; do
      [ -d "$dir" ] && [ ! -L "$dir" ] || continue
      find -P "$dir" -maxdepth 2 -type f -size +256k \\( -name '*.log' -o -path '/var/log/*' \\) -exec sh -c 'for f do [ -f "$f" ] && [ ! -L "$f" ] && : > "$f" 2>/dev/null || true; done' _ {} + 2>/dev/null || true
    done
    if [ -d /tmp ] && [ ! -L /tmp ]; then
      find -P /tmp -maxdepth 1 -type f -name 'phx-*' -mmin +5 -exec rm -f -- {} + 2>/dev/null || true
    fi
    if [ -d /data/pgdata/log ] && [ ! -L /data/pgdata/log ]; then
      find -P /data/pgdata/log -maxdepth 1 -type f -mmin +5 -exec rm -f -- {} + 2>/dev/null || true
    fi
  `;
  try {
    await targetVm.exec("sh", ["-c", vmGcScript], { user: "root" });
    return { ran: true };
  } catch {
    return { ran: false, skipped: "exec-error" };
  }
}

async function runStoragePressureSweep({
  atBoot = false,
  keepCurrent = true,
  forceVmGc = false,
  targetVm = vm,
} = {}) {
  void atBoot;
  const isStrongSweep = !keepCurrent || forceVmGc;
  if (storagePressureSweepInFlight) {
    if (!isStrongSweep) return storagePressureSweepInFlight;
    while (storagePressureSweepInFlight) {
      await storagePressureSweepInFlight.catch(() => {});
    }
  }
  const run = async () => {
    try {
      const pruneRes = await pruneOpfsSnapshotCache({
        activeFileName: currentActiveSnapFileName,
        keepCurrent,
        onlyIfPressured: keepCurrent,
        onLog: logVm,
      });
      let state = pruneRes.stateAfter || (await getStorageResilienceState());
      if (forceVmGc || isTier1APressure(state)) {
        await runStoragePressureGc(targetVm, { force: forceVmGc });
        state = await getStorageResilienceState();
      }
      renderStorageResilienceUi(state);
      if (isTier3Pressure(state)) {
        setSaveMetric(STORAGE_NEARLY_FULL_MSG, "pending");
      }
      return { pruneRes, state };
    } catch {
      return { pruneRes: null, state: lastStorageResilienceState };
    }
  };
  let sweepPromise;
  sweepPromise = run().finally(() => {
    if (storagePressureSweepInFlight === sweepPromise) {
      storagePressureSweepInFlight = null;
    }
  });
  storagePressureSweepInFlight = sweepPromise;
  return sweepPromise;
}

function maybeCheckStoragePressureBeforeSync() {
  const nowMs = Date.now();
  if (nowMs - lastSyncStorageCheckAtMs < STORAGE_SYNC_CHECK_DEBOUNCE_MS) return;
  lastSyncStorageCheckAtMs = nowMs;
  void (async () => {
    const state = await getStorageResilienceState().catch(() => null);
    if (!state) return;
    renderStorageResilienceUi(state);
    if (isTier1APressure(state)) {
      await runStoragePressureSweep({ atBoot: false, keepCurrent: true });
    }
  })();
}

async function onRealUserPersistAction() {
  try {
    await requestStoragePersistence({ interactive: false });
    const state = await refreshStorageResilienceUi();
    if (shouldShowSafariStorageTip(state)) {
      showSafariStorageBannerOnce();
    }
  } catch {}
}

btnStorageProtect?.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  if (btnStorageProtect.disabled) return;
  btnStorageProtect.disabled = true;
  try {
    const res = await requestStoragePersistence({ interactive: true });
    const state = await refreshStorageResilienceUi();
    if (res.persisted || state?.persisted) {
      setSaveMetric("Browser storage protected", "ok");
    } else {
      setSaveMetric("Browser kept best-effort storage", "pending");
    }
  } finally {
    btnStorageProtect.disabled = false;
  }
});

btnStorageFreeCache?.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  if (storageFreeCacheInFlight) return;
  storageFreeCacheInFlight = true;
  btnStorageFreeCache.disabled = true;
  try {
    const { pruneRes } = await runStoragePressureSweep({
      atBoot: false,
      keepCurrent: false,
      forceVmGc: true,
    });
    const freed = pruneRes?.freedBytes || 0;
    const msg =
      freed > 0
        ? `Freed ${formatStorageBytes(freed)} cached snapshot storage`
        : "Cleaned temporary logs and snapshot cache";
    setSaveMetric(msg, "ok");
    logVm(`[storage] ${msg}`);
  } finally {
    storageFreeCacheInFlight = false;
    btnStorageFreeCache.disabled = false;
  }
});

btnSafariTipDismiss?.addEventListener("click", () => {
  dismissSafariStorageTip();
  hideSafariStorageBanner();
});

btnSafariTipZip?.addEventListener("click", () => {
  dismissSafariStorageTip();
  hideSafariStorageBanner();
  exportFullZip().catch((err) => setSaveMetric(err?.message || "Export failed", "err"));
});

btnStorageSafariZip?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMachinePopoverOpen(false);
  exportFullZip().catch((err) => setSaveMetric(err?.message || "Export failed", "err"));
});

btnStorageWarnZip?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setMachinePopoverOpen(false);
  exportFullZip().catch((err) => setSaveMetric(err?.message || "Export failed", "err"));
});

async function execInVm(cmd) {
  if (!vm) throw new Error("VM is not running");
  const r = await vm.exec("sh", ["-c", cmd], { user: "root" });
  return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
}

async function execInVmOrTeardown(cmd) {
  const targetVm = vm || teardownVm;
  if (!targetVm) throw new Error("VM is not running");
  const r = await targetVm.exec("sh", ["-c", cmd], { user: "root" });
  return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
}

function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

const PROTECTED_MOUNT_ROOTS = new Set(["mnt", "mnt/local"]);

function safeWorkspacePath(relPath, { allowLocalMount = true, allowMountRoot = false } = {}) {
  const raw = String(relPath ?? "");
  if (!raw || /[\u0000-\u001f\u007f]/.test(raw) || raw.includes("\\")) {
    throw new Error("Invalid relative path");
  }
  const normalized = raw.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!normalized) throw new Error("Invalid relative path");
  const segments = normalized.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error("Invalid relative path");
    }
  }
  const clean = segments.join("/");
  if (clean === "mnt") {
    throw new Error("Protected mount root path is not allowed");
  }
  if (clean === "mnt/local") {
    if (!allowLocalMount || !allowMountRoot) {
      throw new Error("Protected mount root path is not allowed");
    }
    return "/mnt/local";
  }
  if (clean.startsWith("mnt/local/")) {
    if (!allowLocalMount) throw new Error("Local mount paths are not allowed");
    return "/" + clean;
  }
  return `/workspace/app/${clean}`;
}

function isManagedSqliteWorkspacePath(absPath) {
  if (typeof absPath !== "string" || !absPath.startsWith("/workspace/app/")) {
    return false;
  }
  const rel = absPath.slice("/workspace/app/".length);
  const segments = rel.split("/");
  const firstSegLower = (segments[0] || "").toLowerCase();
  const leafLower = (segments[segments.length - 1] || "").toLowerCase();
  if (
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(firstSegLower) ||
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(leafLower) ||
    /\.(?:db-wal|db-shm|db-journal)$/.test(leafLower)
  ) {
    return true;
  }
  return false;
}

function assertNotManagedSqlitePath(absPath) {
  if (isManagedSqliteWorkspacePath(absPath)) {
    throw new Error(
      "Managed SQLite database files cannot be modified through workspace file operations"
    );
  }
}

function buildGuestPathGuardSh(targetExpr, absPath) {
  const root = absPath.startsWith("/mnt/local/") ? "/mnt/local" : "/workspace/app";
  const parts = [
    `if [ -L "${targetExpr}" ]; then echo "Symlink path blocked" >&2; exit 1; fi`,
    `_gp_parent="$(realpath -m -- "$(dirname -- "${targetExpr}")")" || exit 1`,
    `case "$_gp_parent" in ${root}|${root}/*) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac`,
    `_gp_target="$(realpath -m -- "${targetExpr}")" || exit 1`,
    `case "$_gp_target" in ${root}/*) ;; *) echo "Path escapes allowed root" >&2; exit 1 ;; esac`,
  ];
  return parts.join("; ") + "; ";
}

function captureDataTransferSnapshot(dataTransferOrSnapshot) {
  if (!dataTransferOrSnapshot) {
    return { rootEntries: [], fallbackFiles: [], items: [], files: [] };
  }
  const hasPreCaptured =
    Array.isArray(dataTransferOrSnapshot.rootEntries) ||
    Array.isArray(dataTransferOrSnapshot.fallbackFiles);

  let rootEntries = [];
  let fallbackFiles = [];

  if (hasPreCaptured) {
    if (Array.isArray(dataTransferOrSnapshot.rootEntries)) {
      rootEntries = dataTransferOrSnapshot.rootEntries.filter(Boolean);
    }
    if (Array.isArray(dataTransferOrSnapshot.fallbackFiles)) {
      fallbackFiles = dataTransferOrSnapshot.fallbackFiles.filter(Boolean);
    }
  } else {
    const dt = dataTransferOrSnapshot;
    if (dt.items && dt.items.length > 0) {
      for (let i = 0; i < dt.items.length; i += 1) {
        const it = dt.items[i];
        if (!it || (it.kind && it.kind !== "file")) continue;
        if (typeof it.webkitGetAsEntry === "function") {
          const entry = it.webkitGetAsEntry();
          if (entry) {
            rootEntries.push(entry);
            continue;
          }
        }
        if (typeof it.getAsFile === "function") {
          const f = it.getAsFile();
          if (f) fallbackFiles.push(f);
        }
      }
    }
    if (rootEntries.length === 0 && fallbackFiles.length === 0 && dt.files && dt.files.length > 0) {
      for (let i = 0; i < dt.files.length; i += 1) {
        const f = dt.files[i];
        if (f) fallbackFiles.push(f);
      }
    }
  }

  const items = rootEntries.map((entry) => ({
    kind: "file",
    webkitGetAsEntry: () => entry,
  }));
  for (const f of fallbackFiles) {
    items.push({
      kind: "file",
      getAsFile: () => f,
    });
  }
  return {
    rootEntries,
    fallbackFiles,
    items,
    files: rootEntries.length === 0 ? fallbackFiles : [],
  };
}

function normalizeWorkspaceRel(relPath) {
  const raw = String(relPath ?? "");
  if (/[\u0000-\u001f\u007f]/.test(raw)) return raw;
  return raw
    .trim()
    .replace(/^\/workspace\/app(?:\/+|$)/, "")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

function isMixConfigPath(relPath) {
  const clean = normalizeWorkspaceRel(relPath);
  return clean === "mix.exs" || clean === "mix.lock";
}

function isReloadableCodePath(relPath) {
  const clean = normalizeWorkspaceRel(relPath).toLowerCase();
  return (
    clean.endsWith(".ex") ||
    clean.endsWith(".heex") ||
    clean.endsWith(".css") ||
    clean.endsWith(".js")
  );
}

const CRITICAL_ROOT_DIRS = new Set(["lib", "config", "priv", "priv/repo", "priv/static"]);

const EXCLUDED_WORKSPACE_SEGMENTS = new Set([
  "_build",
  "deps",
  ".git",
  ".expert",
  ".elixir_ls",
  "node_modules",
  ".opfs_deps",
  ".opfs_build",
]);

const WORKSPACE_FIND_PRUNE =
  '\\( -path "./mnt" -o -name "_build" -o -name "deps" -o -name ".git" -o -name ".elixir_ls" -o -name ".expert" -o -name "node_modules" -o -name ".opfs_deps" -o -name ".opfs_build" \\) -prune';

function isExcludedWorkspaceRel(rel) {
  if (!rel) return true;
  const clean = String(rel).replace(/^\.\//, "").replace(/^\/+/, "");
  if (!clean) return true;
  if (clean === "mnt" || clean.startsWith("mnt/")) return true;
  const segments = clean.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") return true;
    if (EXCLUDED_WORKSPACE_SEGMENTS.has(seg)) return true;
  }
  const leaf = segments[segments.length - 1];
  if (leaf === ".DS_Store" || leaf === ".phx_project.json") return true;
  if (/\.(?:db|db-shm|db-wal|db-journal)$/i.test(leaf)) return true;
  return false;
}

function splitDuplicateStem(name) {
  if (name.endsWith(".html.heex") && name.length > ".html.heex".length) {
    return { stem: name.slice(0, -".html.heex".length), ext: ".html.heex" };
  }
  const dot = name.lastIndexOf(".");
  if (dot > 0) {
    return { stem: name.slice(0, dot), ext: name.slice(dot) };
  }
  return { stem: name, ext: "" };
}

const UPLOAD_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

function resolveUploadTarget(targetDir) {
  const cleanTarget = normalizeWorkspaceRel(targetDir || "");
  const targetIsLocalMount = cleanTarget === "mnt/local" || cleanTarget.startsWith("mnt/local/");
  return { cleanTarget, targetIsLocalMount };
}

function resolveUploadDest(cleanTarget, relPath, targetIsLocalMount) {
  const rawRel = String(relPath ?? "");
  if (rawRel.includes("\\")) throw new Error("Invalid relative path");
  const cleanRel = normalizeWorkspaceRel(rawRel);
  const destRel = cleanTarget ? `${cleanTarget}/${cleanRel}` : cleanRel;
  if (!targetIsLocalMount && (destRel === "mnt" || destRel.startsWith("mnt/"))) {
    return null;
  }
  return destRel;
}

const pendingFileWrites = new Map();

const vmFileOps = {
  async listFiles() {
    const r = await execInVm(
      `cd /workspace/app && find . -maxdepth 8 ${WORKSPACE_FIND_PRUNE} -o -type f ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.db-journal' ! -name '.DS_Store' ! -name '.phx_project.json' -print 2>/dev/null | sed 's|^\\./||' | LC_ALL=C sort -u`
    );
    const files = r.stdout
      .split("\n")
      .map((s) => s.trim())
      .filter((rel) => !isExcludedWorkspaceRel(rel));
    if (activeMountInfo) {
      const lr = await execInVm("find /mnt/local -maxdepth 3 -type f 2>/dev/null | head -n 80 | sort");
      for (const p of lr.stdout.split("\n").map((s) => s.trim()).filter(Boolean)) {
        files.push(p.replace(/^\/+/, ""));
      }
    }
    return files;
  },

  async listEmptyDirs() {
    const r = await execInVm(
      `cd /workspace/app && find . -maxdepth 8 ${WORKSPACE_FIND_PRUNE} -o -type d -empty -print 2>/dev/null | sed 's|^\\./||' | grep -v '^\\.$' | LC_ALL=C sort -u`
    );
    return r.stdout
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => Boolean(s) && s !== "." && !isExcludedWorkspaceRel(s));
  },

  async listExportFiles() {
    const r = await execInVm(
      `cd /workspace/app && find . -maxdepth 12 ${WORKSPACE_FIND_PRUNE} -o -type f ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.db-journal' ! -name '.DS_Store' ! -name '.phx_project.json' -print 2>/dev/null | sed 's|^\\./||' | LC_ALL=C sort -u`
    );
    return r.stdout
      .split("\n")
      .map((s) => s.trim().replace(/^\.\//, ""))
      .filter((rel) => !isExcludedWorkspaceRel(rel));
  },

  async readFile(relPath, { allowLocalMount = true } = {}) {
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount });
    const guard = buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(`set -- ${shellQuote(abs)}; ${guard} cat -- "$1"`);
    if (r.code !== 0) throw new Error(r.stderr || `Failed to read ${abs}`);
    return r.stdout;
  },

  async readFileBytes(relPath, { allowLocalMount = true } = {}) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount });
    const guard = buildGuestPathGuardSh("$1", abs);
    const proc = await vm.spawn(
      "sh",
      ["-c", `${guard} cat -- "$1"`, "--", abs],
      { pty: false, user: "root" }
    );

    const drainBytes = async (stream) => {
      if (!stream) return new Uint8Array(0);
      const reader = stream.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength) {
            const copy = value instanceof Uint8Array ? value.slice() : new Uint8Array(value);
            chunks.push(copy);
            total += copy.byteLength;
          }
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.byteLength;
      }
      return out;
    };

    const drainStderr = async (stream) => {
      if (!stream) return "";
      const reader = stream.getReader();
      const dec = new TextDecoder();
      let text = "";
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength) text += dec.decode(value, { stream: true });
        }
        text += dec.decode();
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      return text;
    };

    try {
      const closeStdin = (async () => {
        if (!proc.stdin) return;
        const writer = proc.stdin.getWriter();
        try {
          await writer.close();
        } catch {
        } finally {
          try { writer.releaseLock(); } catch {}
        }
      })();
      const [bytes, errText] = await Promise.all([
        drainBytes(proc.stdout),
        drainStderr(proc.stderr),
        closeStdin,
      ]);
      const end = await proc.ended;
      const exitCode = end?.type === "exit" ? end.code : null;
      if (exitCode !== 0) {
        throw new Error(
          errText.trim() || `Failed to read ${abs} (exit=${exitCode ?? end?.signal ?? "unknown"})`
        );
      }
      return bytes;
    } finally {
      try { await proc.close?.(); } catch {}
    }
  },

  async writeFileBytes(relPath, uint8Array, options = {}) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, {
      allowLocalMount: options?.allowLocalMount !== undefined ? Boolean(options.allowLocalMount) : true,
    });
    const syncOpfs = options?.syncOpfs !== undefined ? Boolean(options.syncOpfs) : true;
    assertNotManagedSqlitePath(abs);
    const myGen = bootGen;
    const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array || 0);

    const run = async () => {
      await waitForOpfsWorkspaceReady(myGen);
      if (myGen !== bootGen || !vm) throw new Error("VM is not running");
      const guard = buildGuestPathGuardSh("$1", abs);
      const atomicWriteSh =
        guard +
        'mkdir -p -- "$(dirname -- "$1")" || exit $?; ' +
        '_tmp="${1}.tmp.$$"; ' +
        'cat > "$_tmp" && mv -f -- "$_tmp" "$1" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }';
      const proc = await vm.spawn(
        "sh",
        ["-c", atomicWriteSh, "--", abs],
        { pty: false, user: "root" }
      );

      const drainStream = async (stream) => {
        if (!stream) return "";
        const reader = stream.getReader();
        const dec = new TextDecoder();
        let text = "";
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength) text += dec.decode(value, { stream: true });
          }
          text += dec.decode();
        } finally {
          try { reader.releaseLock(); } catch {}
        }
        return text;
      };

      const feedStdin = async () => {
        const writer = proc.stdin.getWriter();
        try {
          if (bytes.byteLength > 0) {
            await writer.write(bytes);
          }
          await writer.close();
        } finally {
          try { writer.releaseLock(); } catch {}
        }
      };

      try {
        const [, errText] = await Promise.all([
          drainStream(proc.stdout),
          drainStream(proc.stderr),
          feedStdin(),
        ]);
        const end = await proc.ended;
        const exitCode = end?.type === "exit" ? end.code : null;
        if (exitCode !== 0) {
          throw new Error(
            errText.trim() || `Failed to write ${abs} (exit=${exitCode ?? end?.signal ?? "unknown"})`
          );
        }
      } finally {
        try { await proc.close?.(); } catch {}
      }

      if (syncOpfs && !abs.startsWith("/mnt/local") && myGen === bootGen) {
        maybeCheckStoragePressureBeforeSync();
        workspaceDbInstance?.scheduleSyncToOpfs([cleanRel]);
      }
      const notifyCodeSync =
        options?.notifyCodeSync !== undefined ? Boolean(options.notifyCodeSync) : true;
      if (notifyCodeSync && !abs.startsWith("/mnt/local") && myGen === bootGen) {
        evictCodeSyncCacheAndNotify([cleanRel]);
      }
      return { ok: true, path: cleanRel, bytes: bytes.byteLength };
    };

    const prev = pendingFileWrites.get(abs) || Promise.resolve();
    const next = prev.then(run, run);
    const settled = next
      .then(
        () => {},
        () => {}
      )
      .finally(() => {
        if (pendingFileWrites.get(abs) === settled) {
          pendingFileWrites.delete(abs);
        }
      });
    pendingFileWrites.set(abs, settled);
    return next;
  },

  async writeFile(
    relPath,
    content,
    { allowLocalMount = true, syncWorkbench = true, triggerReload = true } = {}
  ) {
    if (!vm) throw new Error("VM is not running");
    const cleanRelInput = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRelInput, { allowLocalMount });
    assertNotManagedSqlitePath(abs);
    await waitForOpfsWorkspaceReady();
    const t0 = performance.now();
    const text = String(content ?? "");
    const bytes = new TextEncoder().encode(text);
    const { path: cleanRel } = await vmFileOps.writeFileBytes(cleanRelInput, bytes, {
      allowLocalMount,
      syncOpfs: true,
    });

    let compileDt = 0;
    if (triggerReload) {
      const tCompile0 = performance.now();
      await fetch("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
      compileDt = Math.round(performance.now() - tCompile0);
      reloadPreviewFramePreservingPath();
    }

    const dt = Math.round(performance.now() - t0);
    logVm(`write ${cleanRel} (total=${dt}ms, reloader=${compileDt}ms)`);
    if (syncWorkbench) {
      workbenchInstance?.syncExternalFile(cleanRel, text);
    }
    if (isMixConfigPath(cleanRel)) {
      showMixDepsBanner(`${cleanRel} changed`);
    }
    void onRealUserPersistAction();
    return { ok: true, path: cleanRel, totalMs: dt, reloaderMs: compileDt };
  },

  async createFile(relPath) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel);
    assertNotManagedSqlitePath(abs);
    await waitForOpfsWorkspaceReady();
    const guard = buildGuestPathGuardSh("$1", abs);
    const existsRes = await execInVm(
      `set -- ${shellQuote(abs)}; ${guard} [ -e "$1" ] && echo EXISTS || echo FREE`
    );
    if (existsRes.code !== 0) {
      throw new Error(existsRes.stderr.trim() || `Blocked create path (${cleanRel})`);
    }
    if (existsRes.stdout.includes("EXISTS")) {
      throw new Error(`Already exists (${cleanRel})`);
    }
    await vmFileOps.writeFileBytes(cleanRel, new Uint8Array(0), { syncOpfs: true });
    await refreshFileTree({ defaultOpen: null });
    const wb = await getWorkbench();
    await wb.openFile(cleanRel, { focus: true });
    setSaveMetric(`Created ${cleanRel}`, "ok");
    void onRealUserPersistAction();
    if (isMixConfigPath(cleanRel)) {
      showMixDepsBanner(`${cleanRel} changed`);
    }
    return { ok: true, path: cleanRel };
  },

  async createFolder(relPath) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel);
    assertNotManagedSqlitePath(abs);
    const myGen = bootGen;
    await waitForOpfsWorkspaceReady(myGen);
    const guard = buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(`set -- ${shellQuote(abs)}; ${guard} mkdir -p -- "$1"`);
    if (r.code !== 0) {
      throw new Error(r.stderr || `Failed to create folder ${cleanRel}`);
    }
    if (!abs.startsWith("/mnt/local") && myGen === bootGen) {
      workspaceDbInstance?.scheduleSyncToOpfs([cleanRel]);
      evictCodeSyncCacheAndNotify([cleanRel], { isDir: true });
    }
    await refreshFileTree({ defaultOpen: null });
    setSaveMetric(`Created folder ${cleanRel}`, "ok");
    return { ok: true, path: cleanRel };
  },

  async renamePath(oldPath, newPath, isDir = false) {
    if (!vm) throw new Error("VM is not running");
    const cleanOld = normalizeWorkspaceRel(oldPath);
    const cleanNew = normalizeWorkspaceRel(newPath);
    if (!cleanOld || !cleanNew || cleanOld === cleanNew) return { ok: false };
    if (PROTECTED_MOUNT_ROOTS.has(cleanOld) || PROTECTED_MOUNT_ROOTS.has(cleanNew)) {
      throw new Error("Cannot rename protected mount root");
    }
    const srcAbs = safeWorkspacePath(cleanOld);
    const dstAbs = safeWorkspacePath(cleanNew);
    assertNotManagedSqlitePath(srcAbs);
    assertNotManagedSqlitePath(dstAbs);
    const myGen = bootGen;
    await waitForOpfsWorkspaceReady(myGen);
    const srcGuard = buildGuestPathGuardSh("$1", srcAbs);
    const dstGuard = buildGuestPathGuardSh("$2", dstAbs);
    const check = await execInVm(
      `set -- ${shellQuote(srcAbs)} ${shellQuote(dstAbs)}; ${srcGuard} ${dstGuard} [ -e "$2" ] && echo EXISTS || echo FREE`
    );
    if (check.code !== 0) {
      throw new Error(check.stderr.trim() || `Blocked rename path`);
    }
    if (check.stdout.includes("EXISTS")) {
      throw new Error(`Target already exists (${cleanNew})`);
    }
    const r = await execInVm(
      `set -- ${shellQuote(srcAbs)} ${shellQuote(dstAbs)}; ${srcGuard} ${dstGuard} mkdir -p -- "$(dirname -- "$2")" && mv -- "$1" "$2"`
    );
    if (r.code !== 0) {
      throw new Error(r.stderr || `Failed to rename ${cleanOld}`);
    }
    workbenchInstance?.handleRenamedPath(cleanOld, cleanNew, isDir);
    const srcInWorkspace = srcAbs.startsWith("/workspace/app/");
    const dstInWorkspace = dstAbs.startsWith("/workspace/app/");
    if ((srcInWorkspace || dstInWorkspace) && myGen === bootGen) {
      const syncPaths = isDir
        ? null
        : [
            ...(srcInWorkspace ? [cleanOld] : []),
            ...(dstInWorkspace ? [cleanNew] : []),
          ];
      workspaceDbInstance?.scheduleSyncToOpfs(syncPaths);
      evictCodeSyncCacheAndNotify(
        [
          ...(srcInWorkspace ? [cleanOld] : []),
          ...(dstInWorkspace ? [cleanNew] : []),
        ],
        { isDir }
      );
    }
    await refreshFileTree({ defaultOpen: null });
    if (isMixConfigPath(cleanOld) || isMixConfigPath(cleanNew)) {
      showMixDepsBanner("mix.exs changed");
    } else if (isDir || isReloadableCodePath(cleanOld) || isReloadableCodePath(cleanNew)) {
      await fetch("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
      reloadPreviewFramePreservingPath();
    }
    setSaveMetric(`Renamed to ${cleanNew}`, "ok");
    return { ok: true, oldPath: cleanOld, newPath: cleanNew };
  },

  async deletePath(relPath, isDir = false) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    if (PROTECTED_MOUNT_ROOTS.has(cleanRel)) {
      throw new Error("Cannot delete protected mount root");
    }
    const abs = safeWorkspacePath(cleanRel);
    assertNotManagedSqlitePath(abs);
    const myGen = bootGen;
    await waitForOpfsWorkspaceReady(myGen);
    const guard = buildGuestPathGuardSh("$1", abs);
    const isCritical = isDir && CRITICAL_ROOT_DIRS.has(cleanRel);
    const sizeCheck = await execInVm(
      isDir
        ? `set -- ${shellQuote(abs)}; ${guard} [ -n "$(ls -A -- "$1" 2>/dev/null)" ] && echo NONEMPTY || echo EMPTY`
        : `set -- ${shellQuote(abs)}; ${guard} [ -s "$1" ] && echo NONEMPTY || echo EMPTY`
    );
    if (sizeCheck.code !== 0) {
      throw new Error(sizeCheck.stderr.trim() || `Blocked delete path (${cleanRel})`);
    }
    const nonEmpty = sizeCheck.stdout.includes("NONEMPTY");
    if (isCritical) {
      const ok = window.confirm(
        `Delete core project directory "${cleanRel}" and all files inside it? This may break your Phoenix app.`
      );
      if (!ok) return { ok: false, cancelled: true };
    } else if (nonEmpty || isDir) {
      const kindLabel = isDir ? "folder" : "file";
      const ok = window.confirm(`Delete ${kindLabel} "${cleanRel}"?`);
      if (!ok) return { ok: false, cancelled: true };
    }
    const r = await execInVm(`set -- ${shellQuote(abs)}; ${guard} rm -rf -- "$1"`);
    if (r.code !== 0) {
      throw new Error(r.stderr || `Failed to delete ${cleanRel}`);
    }
    workbenchInstance?.handleDeletedPath(cleanRel, isDir);
    if (!abs.startsWith("/mnt/local") && myGen === bootGen) {
      workspaceDbInstance?.scheduleSyncToOpfs(isDir ? null : [cleanRel]);
      evictCodeSyncCacheAndNotify([cleanRel], { isDir });
    }
    await refreshFileTree({ defaultOpen: null });
    if (isMixConfigPath(cleanRel)) {
      showMixDepsBanner("mix.exs changed");
    } else if (isDir || isReloadableCodePath(cleanRel)) {
      await fetch("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
      reloadPreviewFramePreservingPath();
    }
    setSaveMetric(`Deleted ${cleanRel}`, "ok");
    return { ok: true, path: cleanRel };
  },

  async duplicateFile(relPath) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    assertNotManagedSqlitePath(safeWorkspacePath(cleanRel));
    await waitForOpfsWorkspaceReady();
    const slash = cleanRel.lastIndexOf("/");
    const parent = slash === -1 ? "" : cleanRel.slice(0, slash);
    const base = slash === -1 ? cleanRel : cleanRel.slice(slash + 1);
    const { stem, ext } = splitDuplicateStem(base);

    let candidate = "";
    for (let i = 1; i <= 50; i += 1) {
      const suffix = i === 1 ? "_copy" : `_copy_${i}`;
      const rel = parent ? `${parent}/${stem}${suffix}${ext}` : `${stem}${suffix}${ext}`;
      const abs = safeWorkspacePath(rel);
      const guard = buildGuestPathGuardSh("$1", abs);
      const chk = await execInVm(
        `set -- ${shellQuote(abs)}; ${guard} if [ -e "$1" ] || [ -L "$1" ]; then echo EXISTS; else echo FREE; fi`
      );
      if (chk.code !== 0) {
        if (chk.stderr.includes("Symlink path blocked")) continue;
        throw new Error(chk.stderr.trim() || `Blocked duplicate path (${rel})`);
      }
      if (!chk.stdout.includes("EXISTS")) {
        candidate = rel;
        break;
      }
    }
    if (!candidate) throw new Error("Could not find a free filename for duplicate");

    const bytes = await vmFileOps.readFileBytes(cleanRel);
    await vmFileOps.writeFileBytes(candidate, bytes, { syncOpfs: true });
    await refreshFileTree({ defaultOpen: null });
    const wb = await getWorkbench();
    await wb.openFile(candidate, { focus: true });
    setSaveMetric(`Duplicated to ${candidate}`, "ok");
    void onRealUserPersistAction();
    return { ok: true, path: candidate };
  },

  async downloadPath(relPath, isDir = false) {
    if (!vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, { allowMountRoot: isDir });
    const base = cleanRel.split("/").pop() || "download";
    const exp = await getExportImport();

    if (!isDir) {
      const bytes = await vmFileOps.readFileBytes(cleanRel);
      exp.triggerDownload(new Blob([bytes], { type: "application/octet-stream" }), base);
      setSaveMetric(`Downloaded ${base}`, "ok");
      return { ok: true, filename: base };
    }

    const MAX_ZIP_FILES = 500;
    const MAX_ZIP_BYTES = 64 * 1024 * 1024;
    const dirGuard = abs === "/mnt/local" ? "" : buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(
      `set -- ${shellQuote(abs)}; ${dirGuard} find "$1" \\( -name "_build" -o -name "deps" -o -name ".git" -o -name ".elixir_ls" -o -name ".expert" -o -name "node_modules" \\) -prune -o -type f -print 2>/dev/null | LC_ALL=C sort | head -n ${MAX_ZIP_FILES + 1}`
    );
    if (r.code !== 0) {
      throw new Error(r.stderr.trim() || `Blocked folder download (${cleanRel})`);
    }
    const absFiles = r.stdout.split("\n").map((s) => s.trim()).filter(Boolean);
    if (absFiles.length === 0) {
      setSaveMetric(`Folder ${base} is empty`, "pending");
      return { ok: false, empty: true };
    }
    if (absFiles.length > MAX_ZIP_FILES) {
      const msg = `Folder ${base} exceeds the ${MAX_ZIP_FILES} file ZIP download limit`;
      setSaveMetric(msg, "err");
      throw new Error(msg);
    }
    const sizeRes = await execInVm(
      `stat -c '%s' -- ${absFiles.map(shellQuote).join(" ")} 2>/dev/null || true`
    );
    const estBytes = sizeRes.stdout
      .split("\n")
      .map((s) => Number(s.trim()) || 0)
      .reduce((acc, n) => acc + n, 0);
    if (estBytes > MAX_ZIP_BYTES) {
      const msg = `Folder ${base} exceeds the 64 MiB ZIP download limit`;
      setSaveMetric(msg, "err");
      throw new Error(msg);
    }

    const entries = [];
    let totalBytes = 0;
    for (const fileAbs of absFiles) {
      const subRel = fileAbs.startsWith(`${abs}/`) ? fileAbs.slice(abs.length + 1) : fileAbs.split("/").pop();
      const wsRel = fileAbs.startsWith("/workspace/app/")
        ? fileAbs.slice("/workspace/app/".length)
        : fileAbs.replace(/^\/+/, "");
      const bytes = await vmFileOps.readFileBytes(wsRel);
      totalBytes += bytes.byteLength;
      if (totalBytes > MAX_ZIP_BYTES) {
        const msg = `Folder ${base} exceeds the 64 MiB ZIP download limit`;
        setSaveMetric(msg, "err");
        throw new Error(msg);
      }
      entries.push({ name: `${base}/${subRel}`, content: bytes });
    }
    const blob = exp.createZipBlob(entries);
    const zipName = `${base}.zip`;
    exp.triggerDownload(blob, zipName);
    setSaveMetric(`Downloaded ${zipName} (${entries.length} files)`, "ok");
    return { ok: true, filename: zipName, count: entries.length };
  },

  async uploadDroppedEntries(dataTransferOrSnapshot, targetDir = "") {
    const captured = captureDataTransferSnapshot(dataTransferOrSnapshot);
    if (!vm) throw new Error("VM is not running");
    await waitForOpfsWorkspaceReady();
    const { collectDroppedEntries } = await loadWorkspaceDbModule();
    const { files, skipped } = await collectDroppedEntries(captured);
    if (files.length === 0) {
      setSaveMetric("No supported files to import", "pending");
      return { ok: false, count: 0, skipped };
    }
    return vmFileOps.applyUploadedFiles(files, targetDir, skipped);
  },

  async applyUploadedFiles(files, targetDir = "", skipped = 0) {
    const myGen = bootGen;
    await waitForOpfsWorkspaceReady(myGen);
    const { cleanTarget, targetIsLocalMount } = resolveUploadTarget(targetDir);
    const writtenPaths = [];
    const lspWrites = [];
    let reloadCode = false, touchedMix = false;
    for (const f of files) {
      const destRel = resolveUploadDest(cleanTarget, f.relPath, targetIsLocalMount);
      if (!destRel) { skipped += 1; continue; }
      assertNotManagedSqlitePath(
        safeWorkspacePath(destRel, { allowLocalMount: targetIsLocalMount })
      );
      const rawBytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
      await vmFileOps.writeFileBytes(destRel, rawBytes, {
        allowLocalMount: targetIsLocalMount,
        syncOpfs: false,
      });
      writtenPaths.push(destRel);
      if (isMixConfigPath(destRel)) touchedMix = true;
      if (isReloadableCodePath(destRel)) reloadCode = true;

      if (rawBytes.byteLength <= 1024 * 1024 && !rawBytes.includes(0)) {
        try {
          const text = UPLOAD_UTF8_DECODER.decode(rawBytes);
          if (myGen === bootGen) {
            workbenchInstance?.syncExternalFile(destRel, text);
            lspWrites.push({ path: destRel, content: text });
          }
        } catch {
          // Binary or non-UTF-8 file; skip editor/LSP text sync
        }
      }
    }

    if (lspWrites.length > 0 && myGen === bootGen) {
      expertLspInstance?.syncExternalWrites(lspWrites);
    }

    if (writtenPaths.length === 0) {
      const msg =
        skipped > 0
          ? `No files imported (${skipped} skipped)`
          : "No supported files to import";
      setSaveMetric(msg, "pending");
      logVm(`[upload] ${msg}`);
      return { ok: false, count: 0, skipped };
    }

    const opfsPaths = writtenPaths.filter((p) => !p.startsWith("mnt/local/") && p !== "mnt/local");
    const targetingMountedFolder =
      targetIsLocalMount ||
      (opfsPaths.length === 0 && writtenPaths.length > 0);
    if (opfsPaths.length > 0 && myGen === bootGen) {
      maybeCheckStoragePressureBeforeSync();
      workspaceDbInstance?.scheduleSyncToOpfs(opfsPaths);
      evictCodeSyncCacheAndNotify(opfsPaths);
      void onRealUserPersistAction();
    }

    await refreshFileTree({ defaultOpen: null });

    const countLabel = `${writtenPaths.length} file${writtenPaths.length === 1 ? "" : "s"}`;
    const skipNote = skipped > 0 ? `, ${skipped} skipped` : "";
    const msg = targetingMountedFolder
      ? `Saved ${countLabel} to mounted folder${skipped > 0 ? ` (${skipped} skipped)` : ""}`
      : `Saved ${countLabel} locally in browser OPFS (never uploaded${skipNote})`;
    setSaveMetric(msg, "ok");
    logVm(`[upload] ${msg}`);

    if (touchedMix) {
      showMixDepsBanner("mix.exs changed");
    }
    if (reloadCode) {
      await fetch("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
      reloadPreviewFramePreservingPath();
    }
    return { ok: true, count: writtenPaths.length, skipped };
  },
};

// ---- Live Preview Annotation Chips (100% safe DOM creation) ----

function renderAnnotChips(payload) {
  const curPayload = payload || annotatorInstance?.getPayload() || null;
  annotChipsEl.textContent = "";
  const hasPreview = curPayload && (curPayload.count > 0 || curPayload.strokeCount > 0);
  const hasLd = ldContexts.length > 0;
  const hasCdpShot = Boolean(attachedCdpShot);
  if (!hasPreview && !hasLd && !hasCdpShot) {
    annotChipsEl.classList.add("hidden");
    return;
  }
  annotChipsEl.classList.remove("hidden");

  for (let i = 0; i < (curPayload?.items || []).length; i++) {
    const { id, info } = curPayload.items[i];
    const src = info.source;
    const label = src?.file ? `#${i + 1} ${src.file.split("/").pop()}:${src.line}` : `#${i + 1} <${info.tag}>`;

    const chip = document.createElement("span");
    chip.className = "annot-chip";

    const jumpBtn = document.createElement("button");
    jumpBtn.className = "annot-chip-jump";
    jumpBtn.type = "button";
    jumpBtn.title = src?.file ? `Jump to ${src.file}:${src.line}` : label;
    jumpBtn.textContent = label;
    jumpBtn.addEventListener("click", () => {
      if (src?.file) {
        focusEditorPanel();
        getWorkbench()
          .then((wb) => wb.revealLocation(src.file, src.line))
          .catch((e) => logVm(e.message));
      }
    });

    const delBtn = document.createElement("button");
    delBtn.className = "annot-chip-del";
    delBtn.type = "button";
    delBtn.title = "Remove";
    delBtn.textContent = "×";
    delBtn.addEventListener("click", () => {
      annotatorInstance?.removePickedById(id);
    });

    chip.append(jumpBtn, delBtn);
    annotChipsEl.appendChild(chip);
  }

  if (curPayload?.strokeCount > 0) {
    const chip = document.createElement("span");
    chip.className = "annot-chip";

    const span = document.createElement("span");
    span.textContent = `✎ ${curPayload.strokeCount} stroke(s)`;

    const delBtn = document.createElement("button");
    delBtn.className = "annot-chip-del";
    delBtn.type = "button";
    delBtn.title = "Clear annotations";
    delBtn.textContent = "×";
    delBtn.addEventListener("click", () => annotatorInstance?.clearStrokes());

    chip.append(span, delBtn);
    annotChipsEl.appendChild(chip);
  }

  for (const ctx of ldContexts) {
    const chip = document.createElement("span");
    chip.className = "annot-chip ld-chip";

    const jumpBtn = document.createElement("button");
    jumpBtn.className = "annot-chip-jump";
    jumpBtn.type = "button";
    jumpBtn.title = ctx.source?.file ? `Jump to ${ctx.source.file}:${ctx.source.line}` : ctx.label;
    jumpBtn.textContent = `LD ${ctx.label}`;
    jumpBtn.addEventListener("click", () => {
      if (ctx.source?.file) {
        focusEditorPanel();
        getWorkbench()
          .then((wb) => wb.revealLocation(ctx.source.file, ctx.source.line))
          .catch((e) => logVm(e.message));
      } else {
        createToolDisclosure({
          name: "live_debugger",
          hint: ctx.label || "",
          args: { kind: ctx.kind || "context", label: ctx.label || "" },
          resultText: ctx.data,
          state: "ok",
        });
      }
    });

    const delBtn = document.createElement("button");
    delBtn.className = "annot-chip-del";
    delBtn.type = "button";
    delBtn.title = "Remove LiveDebugger context";
    delBtn.textContent = "×";
    delBtn.addEventListener("click", () => {
      ldContexts = ldContexts.filter((c) => c.id !== ctx.id);
      renderAnnotChips();
    });

    chip.append(jumpBtn, delBtn);
    annotChipsEl.appendChild(chip);
  }

  if (attachedCdpShot) {
    const chip = document.createElement("span");
    chip.className = "annot-chip ld-chip";

    const span = document.createElement("span");
    span.textContent = `CDP Pixel PNG (${attachedCdpShot.width}x${attachedCdpShot.height})`;

    const delBtn = document.createElement("button");
    delBtn.className = "annot-chip-del";
    delBtn.type = "button";
    delBtn.title = "Remove CDP screenshot";
    delBtn.textContent = "×";
    delBtn.addEventListener("click", () => {
      attachedCdpShot = null;
      renderAnnotChips();
    });

    chip.append(span, delBtn);
    annotChipsEl.appendChild(chip);
  }
}

// ---- Lazy LiveDebugger Loader (Q2) ----

function ensureDebuggerLoaded(forGen = bootGen) {
  if (!vm || forGen !== bootGen || debuggerLoadedGen === forGen) return;
  if (debuggerLazyTimer) {
    clearTimeout(debuggerLazyTimer);
    debuggerLazyTimer = null;
  }
  debuggerLoadedGen = forGen;
  replaceFrameUrl(debuggerFrame, buildGuestFrameUrl(4007, { _t: Date.now() }));
}

// ---- Boot VM Preset (Q1, Q2, Q3, Q4, Q6, M3, M5) ----

function isCorruptSnapshotRestoreError(err) {
  if (!err) return false;
  const name = String(err?.name || "");
  const causeName = String(err?.cause?.name || "");
  if (
    name === "AbortError" ||
    causeName === "AbortError" ||
    name === "NoModificationAllowedError" ||
    causeName === "NoModificationAllowedError" ||
    name === "RangeError"
  ) {
    return false;
  }
  const msg = `${err?.message || err || ""} ${err?.cause?.message || ""}`.toLowerCase();
  if (
    msg.includes("aborted") ||
    msg.includes("nomodificationallowed") ||
    msg.includes("out of memory") ||
    msg.includes("cannot allocate") ||
    msg.includes("could not allocate") ||
    msg.includes("createsyncaccesshandle")
  ) {
    return false;
  }
  return (
    msg.includes("not an unkernel snapshot") ||
    msg.includes("not a kernel snapshot") ||
    msg.includes("bad magic") ||
    msg.includes("magic") ||
    msg.includes("sha256") ||
    msg.includes("unexpected end") ||
    msg.includes("eof") ||
    msg.includes("trailing data") ||
    msg.includes("truncated") ||
    msg.includes("invalid header") ||
    msg.includes("corrupt") ||
    msg.includes("malformed") ||
    msg.includes("invalid snapshot")
  );
}

async function refreshFileTree({ defaultOpen = DEFAULT_ENTRY_FILE } = {}) {
  if (!vm) return;
  const gen = bootGen;
  const [files, emptyDirs, wb] = await Promise.all([
    vmFileOps.listFiles(),
    vmFileOps.listEmptyDirs().catch(() => []),
    getWorkbench(),
  ]);
  if (gen !== bootGen) return;
  wb.setEmptyDirs(emptyDirs);
  await wb.setFiles(files, defaultOpen);
}

const DEFAULT_IDE_TITLE = "phx.page | Browser Sandbox for Phoenix";
const REDUNDANT_TITLE_PREFIX_RE = /^phx\.page(?:\s*[|·:\-–—]\s*|\s+|$)/i;

function sanitizeGuestTitle(rawTitle) {
  if (typeof rawTitle !== "string" || !rawTitle) return "";
  let clean = rawTitle
    .slice(0, 2048)
    .replace(/[\t\n\v\f\r]+/g, " ")
    .replace(/[\u0000-\u001F\u007F-\u009F\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  while (REDUNDANT_TITLE_PREFIX_RE.test(clean)) {
    clean = clean.replace(REDUNDANT_TITLE_PREFIX_RE, "").trim();
  }
  if (!clean) return "";
  return Array.from(clean).slice(0, 72).join("").trim();
}

async function teardownActiveVm({ skipOpfsFlush = false } = {}) {
  resetPreviewBusyOverlay();
  closeDbResetModal({ restoreFocus: false });
  closeDbConfirmModal({ restoreFocus: false });
  clearCachedDbConfigSnippet();
  if (skipOpfsFlush) {
    try { workspaceDbInstance?.dispose?.(); } catch {}
  }
  if (activeTeardownPromise) {
    await activeTeardownPromise;
  }
  if (!(vm || workspaceDbInstance || llmProxy || pkgProxy || expertLspInstance || cdpManagerInstance)) {
    return;
  }
  const teardownOp = (async () => {
    const prevState = activeVmState;
    const prevVm = prevState?.vm || vm;
    const prevWdb = workspaceDbInstance;
    const prevWdbVm = workspaceDbVm;
    const prevInitDone = Boolean(prevState ? prevState.initDone : opfsWorkspaceInitDone);

    teardownVm = prevVm || null;
    vm = null;
    activeVmState = null;
    opfsWorkspaceInitDone = false;
    opfsWorkspaceInitSettled = false;
    previewInitialLoadGen = 0;
    currentOpfsWorkspaceTask = Promise.resolve();
    currentOpfsInitOnlyPromise = Promise.resolve();
    dbViewerInstance?.setVisible(false);
    dbViewerDeferredRefreshGen = 0;
    clusterManagerInstance?.setLocalPgProvider?.({ active: false });
    clusterManagerInstance?.setVm(null);
    clusterDbAutoStartAttemptedKey = "";
    clusterCtrlPgAutoShareKey = "";

    if (skipOpfsFlush) {
      try { prevWdb?.dispose?.(); } catch {}
      disposeWorkspaceDbInstance();
    }

    try {
      if (expertLspInstance) {
        let lspTimer = null;
        try {
          await Promise.race([
            expertLspInstance.stop().catch(() => {}),
            new Promise((r) => { lspTimer = setTimeout(r, 2000); }),
          ]);
        } finally {
          if (lspTimer) clearTimeout(lspTimer);
        }
      }
      if (cdpManagerInstance) {
        let cdpTimer = null;
        try {
          await Promise.race([
            cdpManagerInstance.stop().catch(() => {}),
            new Promise((r) => { cdpTimer = setTimeout(r, 2000); }),
          ]);
        } finally {
          if (cdpTimer) clearTimeout(cdpTimer);
        }
      }

      if (!skipOpfsFlush && prevWdb && prevVm && prevWdbVm === prevVm) {
        const prevActiveProj = prevWdb.getActiveProject?.() || null;
        if (prevInitDone) {
          try {
            setStatus("Saving workspace...", "neutral", "Saving workspace...", "Saving workspace...");
            let flushTimer = null;
            try {
              await Promise.race([
                prevWdb.flushSync?.() || Promise.resolve(),
                new Promise((r) => {
                  flushTimer = setTimeout(r, 20000);
                }),
              ]);
            } finally {
              if (flushTimer) clearTimeout(flushTimer);
            }
          } catch {}

          if (prevActiveProj?.dbEngine !== "postgres" && !prevActiveProj?.dbDeleted) {
            let sqlitePaused = false;
            try {
              let sqlitePauseTimer = null;
              try {
                const pauseRes = await Promise.race([
                  prevWdb.pauseDemoRepo?.().catch(() => ({ ok: false })) || Promise.resolve({ ok: false }),
                  new Promise((r) => {
                    sqlitePauseTimer = setTimeout(() => r({ ok: false, timedOut: true }), 2000);
                  }),
                ]);
                sqlitePaused = Boolean(pauseRes?.ok);
              } finally {
                if (sqlitePauseTimer) clearTimeout(sqlitePauseTimer);
              }
            } catch {}

            if (!sqlitePaused && typeof prevVm.exec === "function") {
              try {
                let fallbackTimer = null;
                try {
                  const fallbackCmd =
                    'pkill -TERM -f "[p]hx-server-loop" 2>/dev/null || true; ' +
                    'pkill -TERM -f "[p]hx\\.server" 2>/dev/null || true; ' +
                    "sleep 0.2; " +
                    'if command -v sqlite3 >/dev/null 2>&1; then ' +
                    'for db in /data/databases/sqlite/*_dev.db; do [ -f "$db" ] && sqlite3 "$db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true; done; ' +
                    "fi";
                  await Promise.race([
                    prevVm.exec("sh", ["-c", fallbackCmd], { user: "root" }).catch(() => null),
                    new Promise((r) => {
                      fallbackTimer = setTimeout(r, 1500);
                    }),
                  ]);
                } finally {
                  if (fallbackTimer) clearTimeout(fallbackTimer);
                }
              } catch {}
            }
          }
        }

        if (
          lastDbInfo.postgresRunning ||
          prevActiveProj?.dbEngine === "postgres"
        ) {
          let pgStopped = false;
          try {
            let pgStopTimer = null;
            try {
              const pgRes = await Promise.race([
                prevWdb.stopPostgres?.().then(
                  () => ({ ok: true }),
                  () => ({ ok: false })
                ) || Promise.resolve({ ok: false }),
                new Promise((r) => {
                  pgStopTimer = setTimeout(() => r({ ok: false, timedOut: true }), 3000);
                }),
              ]);
              pgStopped = Boolean(pgRes?.ok);
            } finally {
              if (pgStopTimer) clearTimeout(pgStopTimer);
            }
          } catch {}

          if (!pgStopped && typeof prevVm.exec === "function") {
            try {
              let pgFallbackTimer = null;
              try {
                const pgFallbackCmd =
                  "PGDATA='/data/databases/postgres/17/main'; " +
                  'if [ -x /opt/postgres/bin/pg-stop ]; then /opt/postgres/bin/pg-stop "$PGDATA" >/dev/null 2>&1 || true; ' +
                  'elif [ -x /opt/postgres/bin/pg_ctl ] && [ -d "$PGDATA" ]; then ' +
                  'su -s /bin/sh postgres -c "[ -f /opt/postgres/bin/pg-env.sh ] && . /opt/postgres/bin/pg-env.sh; /opt/postgres/bin/pg_ctl -D /data/databases/postgres/17/main -m fast -t 3 stop" >/dev/null 2>&1 || true; ' +
                  "else pkill -TERM postgres 2>/dev/null || true; " +
                  "fi";
                await Promise.race([
                  prevVm.exec("sh", ["-c", pgFallbackCmd], { user: "root" }).catch(() => null),
                  new Promise((r) => {
                    pgFallbackTimer = setTimeout(r, 2500);
                  }),
                ]);
              } finally {
                if (pgFallbackTimer) clearTimeout(pgFallbackTimer);
              }
            } catch {}
          }
        }
      }

      disposeWorkspaceDbInstance();
      teardownVm = null;

      if (llmProxy) {
        try { llmProxy.close(); } catch {}
        llmProxy = null;
      }
      if (pkgProxy) {
        try { pkgProxy.detach(); } catch {}
        pkgProxy = null;
      }

      if (prevVm) {
        if (!skipOpfsFlush) {
          try {
            let vmSyncTimer = null;
            try {
              const syncOp =
                typeof prevVm.sync === "function"
                  ? prevVm.sync({ timeout: 2000 }).catch(() => false)
                  : typeof prevVm.exec === "function"
                    ? prevVm.exec("sh", ["-c", "sync"], { user: "root" }).catch(() => null)
                    : Promise.resolve();
              await Promise.race([
                syncOp,
                new Promise((r) => {
                  vmSyncTimer = setTimeout(r, 2200);
                }),
              ]);
            } finally {
              if (vmSyncTimer) clearTimeout(vmSyncTimer);
            }
          } catch {}
        }

        const stopTracked = trackVmStopPromise(
          Promise.resolve().then(() => prevVm.stop())
        );
        let stopTimer = null;
        try {
          await Promise.race([
            stopTracked,
            new Promise((r) => {
              stopTimer = setTimeout(r, 2500);
            }),
          ]);
        } finally {
          if (stopTimer) clearTimeout(stopTimer);
        }
      }
    } finally {
      teardownVm = null;
      if (activeTeardownPromise === teardownOp) {
        activeTeardownPromise = null;
      }
    }
  })();
  activeTeardownPromise = teardownOp;
  await activeTeardownPromise;
}

function getActiveOpfsSwController() {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return null;
  return navigator.serviceWorker.controller || null;
}

function postSwOpfsMessage(payload) {
  const ctrl = getActiveOpfsSwController();
  if (!ctrl) return false;
  try {
    ctrl.postMessage(payload);
    return true;
  } catch {
    return false;
  }
}

function isBusyForOpfsHandoff() {
  return Boolean(
    bootGen > 0 &&
      (pgActionInFlightGen === bootGen ||
        dbActionInFlightGen === bootGen ||
        templateSwitchInFlightGen === bootGen)
  );
}

async function waitForVmStopBounded(timeoutMs = 15000) {
  const deadline = Date.now() + Math.max(100, Number(timeoutMs) || 15000);
  while (vmStopPromise) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      return false;
    }
    const pendingStop = vmStopPromise;
    let stopWaitTimer = null;
    let timedOut = false;
    try {
      await Promise.race([
        pendingStop,
        new Promise((r) => {
          stopWaitTimer = setTimeout(() => {
            timedOut = true;
            r();
          }, remainingMs);
        }),
      ]);
    } finally {
      if (stopWaitTimer !== null) clearTimeout(stopWaitTimer);
    }
    if (timedOut && vmStopPromise) {
      return false;
    }
  }
  return true;
}

async function handleIncomingOpfsHandoff(requesterId, fromClientId = null) {
  if (!opfsLockOwned) {
    // Non-owner tab received a handoff request because SW had stale owner state; release cleanly
    postSwOpfsMessage({ type: "phx-opfs-owner-release" });
    return;
  }
  if (opfsHandoffInProgress) return;
  // Re-assert SW owner mapping in case SW idle-restarted while this tab held the Web Lock
  postSwOpfsMessage({ type: "phx-opfs-owner-claim" });
  if (isBusyForOpfsHandoff()) {
    postSwOpfsMessage({
      type: "phx-opfs-handoff-busy",
      requesterId,
      ...(fromClientId ? { targetClientId: fromClientId } : {}),
    });
    return;
  }
  opfsHandoffInProgress = true;
  try {
    postSwOpfsMessage({
      type: "phx-opfs-handoff-ack",
      requesterId,
      ...(fromClientId ? { targetClientId: fromClientId } : {}),
    });
    logVm("[storage] Handing off persistent OPFS storage to another tab...");

    // Flush dirty editor files BEFORE advancing bootGen so writes persist to OPFS during teardown
    await flushDirtyEditorFiles().catch(() => ({ ok: false, failedPaths: [] }));

    if (!opfsLockOwned) return;
    if (isBusyForOpfsHandoff()) {
      logVm("[storage] Postponed OPFS handoff because a database or template operation started during flush.");
      postSwOpfsMessage({
        type: "phx-opfs-handoff-busy",
        requesterId,
        ...(fromClientId ? { targetClientId: fromClientId } : {}),
      });
      return;
    }

    if (agentAbortController) {
      try { agentAbortController.abort(); } catch {}
      agentAbortController = null;
    }
    if (agentTurnInFlight) {
      agentTurnSeq++;
      resetAgentTurnUi();
    }
    closeDbResetModal({ restoreFocus: false });
    closeDbConfirmModal({ restoreFocus: false });
    closeTransientWorkstationModals();
    clearCachedDbConfigSnippet();
    codeSyncHashCache.clear();
    suppressedLocalWritePaths.clear();

    const myHandoffGen = ++bootGen;
    if (bootAbortController) {
      try { bootAbortController.abort(); } catch {}
      bootAbortController = null;
    }
    await teardownActiveVm({ skipOpfsFlush: false });

    // Wait for old VM worker shutdown to fully settle (bounded to 15000ms) before releasing OPFS Web Lock
    const stopSettled = await waitForVmStopBounded(15000);

    if (!stopSettled) {
      logVm("[storage] VM shutdown timed out after 15s during OPFS handoff; keeping lock held to prevent split-brain.");
      postSwOpfsMessage({
        type: "phx-opfs-handoff-busy",
        requesterId,
        ...(fromClientId ? { targetClientId: fromClientId } : {}),
      });
      setStatus("VM shutdown timed out, reload tab to recover", "err", "Reload needed");
      showTempStorageBanner("handoff-lost");
      return;
    }

    // Re-check bootGen in case a concurrent boot started in this tab during handoff
    if (!opfsLockOwned || myHandoffGen !== bootGen) {
      postSwOpfsMessage({
        type: "phx-opfs-handoff-busy",
        requesterId,
        ...(fromClientId ? { targetClientId: fromClientId } : {}),
      });
      return;
    }

    releaseOpfsLock({ notifySw: false });
    const readySent = postSwOpfsMessage({
      type: "phx-opfs-handoff-ready",
      requesterId,
      ...(fromClientId ? { targetClientId: fromClientId } : {}),
    });
    if (!readySent) {
      postSwOpfsMessage({ type: "phx-opfs-owner-release" });
    }
    storageLostToOtherTab = true;
    opfsHeldByOtherTab = true;
    opfsUnavailableInSession = false;
    vmDataDiskPersistent = false;
    opfsMountedInVm = false;
    tempBannerDismissed = false;
    lastDbInfo = {
      ...lastDbInfo,
      postgresRunning: false,
      manualPostgresMode: false,
    };
    renderMachineDbStatus();
    syncStorageBadge();
    setStatus("Storage moved to another tab", "neutral", "Paused");
    showTempStorageBanner("handoff-lost");
  } finally {
    opfsHandoffInProgress = false;
  }
}

function handleSwOpfsHandoffMessage(ev) {
  if (ev?.isTrusted !== true) return;
  if (typeof ServiceWorker !== "undefined" && !(ev.source instanceof ServiceWorker)) return;
  if (ev.origin && ev.origin !== window.location.origin) return;
  const msg = ev?.data;
  if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;
  if (msg.type === "phx-opfs-handoff-request") {
    if (typeof msg.requesterId !== "string" || msg.requesterId.length < 1 || msg.requesterId.length > 80) {
      return;
    }
    if (msg.requesterId === tabInstanceId) return;
    const fromClientId =
      typeof msg.fromClientId === "string" && msg.fromClientId ? msg.fromClientId : null;
    void handleIncomingOpfsHandoff(msg.requesterId, fromClientId);
    return;
  }
  if (
    msg.type === "phx-opfs-handoff-ack" ||
    msg.type === "phx-opfs-handoff-busy" ||
    msg.type === "phx-opfs-handoff-ready" ||
    msg.type === "phx-opfs-handoff-no-peer"
  ) {
    if (msg.requesterId !== tabInstanceId) return;
    let handledByWaiter = false;
    for (const notify of Array.from(opfsHandoffWaiters)) {
      try {
        notify(msg);
        handledByWaiter = true;
      } catch {}
    }
    if (
      msg.type === "phx-opfs-handoff-ready" &&
      !handledByWaiter &&
      !opfsClaimInFlight &&
      !opfsLockOwned &&
      !sandboxStorageLocked &&
      tempBannerMode === "retry"
    ) {
      void claimOpfsStorageHere();
    }
  }
}

function initOpfsHandoffListener() {
  if (opfsSwListenerAttached) return;
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  opfsSwListenerAttached = true;
  navigator.serviceWorker.addEventListener("message", handleSwOpfsHandoffMessage);
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (opfsLockOwned) {
      postSwOpfsMessage({ type: "phx-opfs-owner-claim" });
    }
  });
  navigator.serviceWorker.startMessages?.();
}

async function claimOpfsStorageHere() {
  if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
    addAgentLog(
      "status",
      IS_DEDICATED_SANDBOX_ORIGIN
        ? "Persistent workspace storage is disabled in the isolated sandbox origin."
        : "Reload this tab to leave isolated sandbox mode and return to your saved workspace."
    );
    logVm("[storage] Blocked persistent storage claim while isolated sandbox mode is active.");
    return;
  }
  if (opfsClaimInFlight) return;
  if (tempBannerMode === "handoff-lost") {
    window.location.reload();
    return;
  }
  const wasRetryMode = tempBannerMode === "retry";
  if (!opfsLockSupported && !wasRetryMode) {
    tempBannerDismissed = false;
    showTempStorageBanner("retry");
    return;
  }

  const runClaim = async () => {
    if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
      logVm("[storage] Aborted persistent storage claim because isolated sandbox mode became active.");
      return;
    }
    if (opfsClaimInFlight) return;
    opfsClaimInFlight = true;
    tempBannerDismissed = false;
    if (tempStorageBannerEl && tempStorageBannerEl.classList.contains("hidden")) {
      showTempStorageBanner(wasRetryMode ? "retry" : "other-tab");
    }
    if (btnClaimOpfs) {
      btnClaimOpfs.disabled = true;
      btnClaimOpfs.textContent = "Switching...";
    }
    syncStorageBadge();
    try {
      if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
        return;
      }
      if (!opfsLockSupported && wasRetryMode) {
        opfsHeldByOtherTab = false;
        storageLostToOtherTab = false;
        opfsUnavailableInSession = false;
        hideTempStorageBanner();
        syncStorageBadge();
        logVm("[storage] Retrying persistent OPFS storage in this tab, restarting workspace...");
        await bootPreset(currentPresetKey || "4c-1g", { skipDirtyConfirm: true });
        return;
      }

      let lockRes = await tryAcquireOpfsLock();
      if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
        if (lockRes.acquired) releaseOpfsLock();
        return;
      }
      if (!lockRes.supported) {
        opfsLockSupported = false;
        showTempStorageBanner("retry");
        return;
      }

      let peerBusy = false;
      if (!lockRes.acquired) {
        const swCtrl = getActiveOpfsSwController();
        if (!swCtrl) {
          showTempStorageBanner("retry");
          return;
        }
        initOpfsHandoffListener();
        let deadline = Date.now() + 5000;
        let handoffSignaled = false;
        let ackReceived = false;
        let noPeer = false;
        let resolveSignal = null;
        let wakeTimer = null;
        const wake = () => {
          if (wakeTimer !== null) {
            clearTimeout(wakeTimer);
            wakeTimer = null;
          }
          const fn = resolveSignal;
          resolveSignal = null;
          fn?.();
        };
        const onHandoffEvent = (msg) => {
          if (msg.type === "phx-opfs-handoff-ack") {
            if (!ackReceived) {
              ackReceived = true;
              deadline = Math.max(deadline, Date.now() + 40000);
              if (btnClaimOpfs && !sandboxStorageLocked && !IS_DEDICATED_SANDBOX_ORIGIN) {
                btnClaimOpfs.textContent = "Transferring...";
              }
            }
            wake();
          } else if (msg.type === "phx-opfs-handoff-busy") {
            peerBusy = true;
            wake();
          } else if (msg.type === "phx-opfs-handoff-ready") {
            handoffSignaled = true;
            wake();
          } else if (msg.type === "phx-opfs-handoff-no-peer") {
            noPeer = true;
            wake();
          }
        };
        opfsHandoffWaiters.add(onHandoffEvent);
        try {
          const sent = postSwOpfsMessage({
            type: "phx-opfs-handoff-request",
            requesterId: tabInstanceId,
          });
          if (!sent) {
            showTempStorageBanner("retry");
            return;
          }

          while (!lockRes.acquired && !peerBusy && Date.now() < deadline) {
            if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
              break;
            }
            if (noPeer) {
              if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) break;
              lockRes = await tryAcquireOpfsLock();
              if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
                if (lockRes.acquired) releaseOpfsLock();
                break;
              }
              if (!lockRes.supported) {
                opfsLockSupported = false;
              }
              break;
            }
            const waitMs = Math.min(handoffSignaled ? 120 : 250, Math.max(20, deadline - Date.now()));
            await new Promise((r) => {
              resolveSignal = r;
              wakeTimer = setTimeout(() => {
                wakeTimer = null;
                resolveSignal = null;
                r();
              }, waitMs);
            });
            if (peerBusy || sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) break;
            lockRes = await tryAcquireOpfsLock();
            if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
              if (lockRes.acquired) releaseOpfsLock();
              break;
            }
            if (!lockRes.supported) {
              opfsLockSupported = false;
              break;
            }
          }
        } finally {
          if (wakeTimer !== null) {
            clearTimeout(wakeTimer);
            wakeTimer = null;
          }
          resolveSignal = null;
          opfsHandoffWaiters.delete(onHandoffEvent);
        }
      }

      if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
        if (lockRes.acquired) releaseOpfsLock();
        return;
      }

      if (lockRes.acquired) {
        opfsHeldByOtherTab = false;
        storageLostToOtherTab = false;
        opfsUnavailableInSession = false;
        tempBannerDismissed = false;
        hideTempStorageBanner();
        syncStorageBadge();
        logVm("[storage] Acquired persistent OPFS storage in this tab, restarting workspace...");
        await bootPreset(currentPresetKey || "4c-1g", { skipDirtyConfirm: true });
      } else if (peerBusy) {
        showTempStorageBanner("busy");
      } else {
        showTempStorageBanner("retry");
      }
    } finally {
      opfsClaimInFlight = false;
      if (
        btnClaimOpfs &&
        tempStorageBannerEl &&
        !tempStorageBannerEl.classList.contains("hidden") &&
        !sandboxStorageLocked &&
        !IS_DEDICATED_SANDBOX_ORIGIN &&
        tempBannerMode !== "sandbox"
      ) {
        btnClaimOpfs.disabled = false;
        if (tempBannerMode === "retry" || tempBannerMode === "busy") btnClaimOpfs.textContent = "Retry";
        else if (tempBannerMode === "handoff-lost") btnClaimOpfs.textContent = "Reload";
        else btnClaimOpfs.textContent = "Use storage here";
      }
      syncStorageBadge();
    }
  };

  const dirty = getDirtyEditorFiles();
  if (vm && dirty.length > 0) {
    openDbConfirmModal({
      title: "Use persistent storage here",
      body: "Unsaved edits in this temporary tab will be discarded when switching to persistent storage.",
      confirmLabel: "Use storage here",
      danger: false,
      onConfirm: () => {
        void runClaim();
      },
    });
    return;
  }
  await runClaim();
}

btnClaimOpfs?.addEventListener("click", () => {
  if (IS_DEDICATED_SANDBOX_ORIGIN) {
    window.location.assign(`${CONFIGURED_PRIMARY_ORIGIN}/`);
    return;
  }
  if (tempBannerMode === "sandbox" || sandboxStorageLocked) {
    window.location.assign(window.location.origin + window.location.pathname);
    return;
  }
  void claimOpfsStorageHere();
});

btnStorageClaim?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  if (btnStorageClaim.disabled) return;
  setMachinePopoverOpen(false);
  void claimOpfsStorageHere();
});

btnDismissTempBanner?.addEventListener("click", () => {
  if (sandboxStorageLocked || tempBannerMode === "sandbox") return;
  const wasLost = tempBannerMode === "handoff-lost";
  tempBannerDismissed = true;
  hideTempStorageBanner();
  if (wasLost && !vm && manifest) {
    void bootPreset(currentPresetKey || "4c-1g", { forceTemporary: true, skipDirtyConfirm: true });
  }
});

async function bootPreset(presetKey, { forceTemporary = false, skipDirtyConfirm = false } = {}) {
  const effectiveForceTemporary = Boolean(
    forceTemporary || sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN
  );
  const shouldBootTemporary = Boolean(effectiveForceTemporary || pendingColdExternalUrlBoot);
  if (vm && !skipDirtyConfirm) {
    const dirtyFiles = getDirtyEditorFiles();
    if (
      dirtyFiles.length > 0 &&
      !window.confirm(
        "You have unsaved edits in the editor. Discard unsaved edits and switch compute preset?"
      )
    ) {
      if (activeBootedPresetKey) {
        presetDropdown.setValue(activeBootedPresetKey, true);
      }
      return;
    }
  }

  if (agentAbortController) {
    try { agentAbortController.abort(); } catch {}
    agentAbortController = null;
  }
  if (agentTurnInFlight) {
    agentTurnSeq++;
    resetAgentTurnUi();
  }

  document.title = DEFAULT_IDE_TITLE;
  if (bootAbortController) {
    try { bootAbortController.abort(); } catch {}
  }
  bootAbortController = new AbortController();
  const bootSignal = bootAbortController.signal;
  codeSyncHashCache.clear();
  suppressedLocalWritePaths.clear();
  const myGen = ++bootGen;

  phoenixRestartInFlightGen = 0;
  queuedPhoenixRestart = null;
  phoenixServerState = "starting";
  templateSwitchInFlightGen = 0;
  dbActionInFlightGen = 0;
  pgActionInFlightGen = 0;
  dbStatusOverride = null;
  resetPhoenixRestartButtons();
  closeDbResetModal({ restoreFocus: false });
  closeDbConfirmModal({ restoreFocus: false });
  clearCachedDbConfigSnippet();
  clusterDbAutoStartAttemptedKey = "";
  clusterCtrlPgAutoShareKey = "";
  lastDbInfo = {
    ...lastDbInfo,
    engine: "sqlite",
    manualPostgresMode: false,
    postgresRunning: false,
    exists: false,
    sizeBytes: 0,
    remoteClusterPg: null,
  };
  renderMachineDbStatus();

  if (!window.crossOriginIsolated && presetKey !== "1c-1g") {
    presetKey = "1c-1g";
    if (currentPresetKey !== "1c-1g") {
      currentPresetKey = "1c-1g";
      renderPresetControl();
    }
  }
  activeBootedPresetKey = presetKey;

  if (debuggerLazyTimer) {
    clearTimeout(debuggerLazyTimer);
    debuggerLazyTimer = null;
  }
  debuggerLoadedGen = 0;
  if (debuggerFrame.dataset?.navUrl || debuggerFrame.getAttribute("src")) {
    replaceFrameUrl(debuggerFrame, "about:blank");
  }

  // Dismiss any pending transient modals (CDP, mount, external import) from a superseded boot
  closeTransientWorkstationModals();

  // Serialize VM teardown across rapid preset switches (A -> B -> C)
  // Await any in-flight teardown first so rapid clicks never double-stop vmA,
  // never clobber per-VM initDone mid-flush, and never hard-kill vmA during OPFS/Postgres flush.
  await teardownActiveVm();
  if (myGen !== bootGen) return;

  const capturedOpenFilePaths =
    workbenchInstance && dock
      ? dock
          .getDynamicPanelIds("file:")
          .map((id) => id.slice(5))
          .filter(Boolean)
      : [];
  if (capturedOpenFilePaths.length > 0) {
    pendingReopenFilePaths = capturedOpenFilePaths;
  }

  currentOpfsWorkspaceTask = Promise.resolve();
  currentOpfsWorkspaceGen = myGen;
  currentOpfsInitOnlyPromise = Promise.resolve();
  currentOpfsInitOnlyGen = myGen;
  opfsWorkspaceInitDone = false;
  opfsWorkspaceInitSettled = false;
  previewInitialLoadGen = 0;

  annotatorInstance?.clear();
  activeMount = null;
  activeMountInfo = null;
  attachedCdpShot = null;
  ldContexts = [];
  renderAnnotChips();
  updateStoragePill();
  hideMixDepsBanner();
  const prevSavedDockLayout =
    pendingReopenFilePaths && pendingReopenFilePaths.length > 0
      ? readPref(DOCK_STORAGE_KEY)
      : null;
  workbenchInstance?.clearCache();
  if (prevSavedDockLayout && pendingReopenFilePaths && pendingReopenFilePaths.length > 0) {
    writePref(DOCK_STORAGE_KEY, prevSavedDockLayout);
  }
  dbViewerInstance?.setVisible(false);
  dbViewerInstance?.resetSession();
  dbViewerFirstRefreshDone = false;
  dbViewerDeferredRefreshGen = 0;
  lastDbInfo = {
    ...lastDbInfo,
    engine: "sqlite",
    manualPostgresMode: false,
    postgresRunning: false,
    exists: false,
    sizeBytes: 0,
    remoteClusterPg: null,
  };
  clearCachedDbConfigSnippet();
  renderMachineDbStatus();
  bridge.resetCookies();
  if (tidewaveInstance) {
    tidewaveInstance.initialized = false;
    tidewaveInstance.sessionId = null;
  }

  const preset = manifest.presets[presetKey];
  if (!preset) {
    setStatus(`Missing preset ${presetKey}`, "err", "Missing preset");
    showPreviewBootError(`Compute preset ${presetKey} is unavailable. Tap Reload to try again.`);
    return;
  }

  const isNoSab = presetKey === "1c-1g" || !window.crossOriginIsolated || preset.shm === false;
  const bootCpus = isNoSab ? 1 : preset.cpus;
  const bootShm = isNoSab ? false : (preset.shm ?? true);
  const wantSmp = bootCpus > 1;
  const cdpCfg = getCdpConfig();
  const pgCfg = getPostgresConfig();

  // Keep stable OPFS disk name "phx_poc_data": unkernel's openOpfsDataDisk() grows 4 GiB -> 8 GiB in-place safely.
  const dataDiskBytes =
    typeof manifest?.dataDiskBytes === "number" && manifest.dataDiskBytes > 0
      ? manifest.dataDiskBytes
      : typeof manifest?.images?.dataDisk?.bytes === "number" && manifest.images.dataDisk.bytes > 0
        ? manifest.images.dataDisk.bytes
        : pgCfg?.url
          ? 8 * 1024 * 1024 * 1024
          : 4 * 1024 * 1024 * 1024;
  const dataDiskName =
    typeof manifest?.dataDiskName === "string" && manifest.dataDiskName.trim()
      ? manifest.dataDiskName.trim()
      : "phx_poc_data";

  // Multi-tab OPFS ownership check before attaching persistent OPFS data disk
  initOpfsHandoffListener();
  opfsUnavailableInSession = false;
  if (shouldBootTemporary) {
    await waitForVmStopBounded(15000);
    if (myGen !== bootGen || bootSignal.aborted) {
      releaseOpfsLock();
      return;
    }
    releaseOpfsLock();
    opfsHeldByOtherTab = !sandboxStorageLocked && !pendingColdExternalUrlBoot;
  } else if (!opfsLockOwned) {
    let lockRes = await tryAcquireOpfsLock();
    if (myGen !== bootGen || bootSignal.aborted) {
      if (lockRes.acquired) releaseOpfsLock();
      return;
    }
    if (lockRes.acquired && !opfsLockOwned) {
      lockRes = await tryAcquireOpfsLock();
      if (myGen !== bootGen || bootSignal.aborted) {
        if (lockRes.acquired) releaseOpfsLock();
        return;
      }
    }
    opfsLockSupported = lockRes.supported;
    opfsHeldByOtherTab = lockRes.supported && !lockRes.acquired;
  }
  const usePersistentOpfsDisk =
    !shouldBootTemporary &&
    !sandboxStorageLocked &&
    !IS_DEDICATED_SANDBOX_ORIGIN &&
    (opfsLockOwned || !opfsLockSupported);
  vmDataDiskPersistent = usePersistentOpfsDisk;
  opfsMountedInVm = usePersistentOpfsDisk;
  syncStorageBadge();

  const lastDbPref = readPref("phx_poc_last_db_engine");
  const pgPrebootShaValid =
    typeof preset.postgres?.rawSha256 === "string" &&
    /^[a-f0-9]{64}$/i.test(preset.postgres.rawSha256.trim());
  const usePgPreboot = Boolean(
    usePersistentOpfsDisk &&
      !effectiveForceTemporary &&
      !sandboxStorageLocked &&
      lastDbPref === "postgres" &&
      pgCfg?.url &&
      preset.postgres &&
      typeof preset.postgres.url === "string" &&
      preset.postgres.url.length > 0 &&
      pgPrebootShaValid
  );
  const activeSnapCfg = usePgPreboot
    ? {
        cpus: preset.cpus,
        memoryMiB: preset.memoryMiB,
        shm: preset.shm,
        label: preset.label,
        url: preset.postgres.url,
        rawUrl: preset.postgres.rawUrl || undefined,
        sha256: preset.postgres.sha256 || undefined,
        rawSha256: preset.postgres.rawSha256 || undefined,
        rawBytes: preset.postgres.rawBytes,
      }
    : preset;
  const snapPresetCacheId = usePgPreboot ? `${presetKey}-pg` : presetKey;
  const bootedDbEngine = usePgPreboot ? "postgres" : "sqlite";
  currentBootedDbEngine = bootedDbEngine;
  const sessionEntropy = generateBrowserEntropyPayload();
  currentSessionSecretKeyBase = sessionEntropy.secretKeyBase;

  const rawSnapShaCandidate =
    typeof activeSnapCfg.rawSha256 === "string" ? activeSnapCfg.rawSha256.trim().toLowerCase() : "";
  const hasValidRawSnapSha = /^[a-f0-9]{64}$/.test(rawSnapShaCandidate);
  const expectedRawSha256 = hasValidRawSnapSha ? rawSnapShaCandidate : null;
  const snapCacheKey = expectedRawSha256 || "";
  currentActiveSnapFileName = makeSnapCacheFileName(snapPresetCacheId, snapCacheKey);
  const expectedRawBytes =
    typeof activeSnapCfg.rawBytes === "number" && activeSnapCfg.rawBytes > 0
      ? activeSnapCfg.rawBytes
      : null;
  const baseNativeUrl = resolveNativeSnapUrl(activeSnapCfg);
  const versionedNativeUrl = baseNativeUrl ? withVersionQuery(baseNativeUrl, snapCacheKey) : null;

  const dataDiskSpec = usePersistentOpfsDisk
    ? {
        kind: "data",
        template: "bundled",
        backend: "opfs",
        name: dataDiskName,
        size: dataDiskBytes,
        optional: true,
      }
    : {
        kind: "data",
        template: "bundled",
        backend: "idb",
        mode: "snapshot",
        snapshotLimit: -1,
        name: "phx_poc_sandbox_ephemeral",
        size: dataDiskBytes,
      };

  // N3 Zero-Probe lazyOpen: true on all read-only HTTP EROFS disks (NEVER append ?v= to EROFS URLs!)
  const debianImg = manifest.images.debian;
  const livemdImg = manifest.images.livemdRuntime;
  const phxPocImg = manifest.images.phxPoc;
  const distroSpec = {
    kind: "http",
    url: debianImg.url,
    readOnly: true,
    sha256: debianImg.sha256,
    prefetch: false,
    ...(typeof debianImg.bytes === "number" && debianImg.bytes > 0 && debianImg.identity
      ? { size: debianImg.bytes, identity: debianImg.identity, lazyOpen: true }
      : {}),
  };
  const diskSpecs = [
    {
      kind: "http",
      url: livemdImg.url,
      readOnly: true,
      sha256: livemdImg.sha256,
      ...(typeof livemdImg.bytes === "number" && livemdImg.bytes > 0 && livemdImg.sha256
        ? { size: livemdImg.bytes, lazyOpen: true }
        : {}),
    },
    {
      kind: "http",
      url: phxPocImg.url,
      readOnly: true,
      sha256: phxPocImg.sha256,
      ...(typeof phxPocImg.bytes === "number" && phxPocImg.bytes > 0 && phxPocImg.sha256
        ? { size: phxPocImg.bytes, lazyOpen: true }
        : {}),
    },
    dataDiskSpec,
    ...(cdpCfg?.url
      ? [
          {
            kind: "http",
            url: cdpCfg.url,
            readOnly: true,
            sha256: cdpCfg.sha256,
            ...(typeof cdpCfg.bytes === "number" && cdpCfg.bytes > 0 && cdpCfg.sha256
              ? { size: cdpCfg.bytes, lazyOpen: true }
              : {}),
          },
        ]
      : []),
    ...(pgCfg?.url
      ? [
          {
            kind: "http",
            url: pgCfg.url,
            readOnly: true,
            sha256: pgCfg.sha256,
            ...(typeof pgCfg.bytes === "number" && pgCfg.bytes > 0 && pgCfg.sha256
              ? { size: pgCfg.bytes, lazyOpen: true }
              : {}),
          },
        ]
      : []),
  ];

  const tTotal = performance.now();
  resetPreviewBusyOverlay();
  previewBootLockedBySnapshot = false;
  if (previewBootPhase !== "loading") {
    setPreviewBootState({ title: "Starting Elixir VM...", meta: "", percent: null });
  }
  setStatus(`Loading ${presetKey}...`, "neutral", "Loading...");
  logVm(
    `Booting preset ${presetKey} (${bootCpus} vCPU, ${preset.memoryMiB} MiB, shm=${bootShm}${!window.crossOriginIsolated ? ", no-SAB" : ""})...`
  );

  let rawSnap = null;
  let resolveOpfsInitOnly = null;
  let opfsInitTaskStarted = false;

  try {
    if (myGen !== bootGen || bootSignal.aborted) return;
    if (!expectedRawSha256) {
      throw new Error(`Preset ${presetKey} is missing a valid 64-hex rawSha256 integrity digest`);
    }

    // M3 + N1: Compile pre-patched standalone Wasm IN PARALLEL with lightweight 8-byte OPFS cache probe
    const tWasm0 = performance.now();
    const kernelModPromise = getCompiledKernelModule(wantSmp).then((mod) => ({
      mod,
      ms: Math.round(performance.now() - tWasm0),
    }));
    const tOpfsProbe0 = performance.now();
    const opfsProbePromise = snapCacheKey
      ? getCachedSnapPath(snapPresetCacheId, snapCacheKey, expectedRawBytes).then((hit) => ({
          hit,
          ms: Math.round(performance.now() - tOpfsProbe0),
        }))
      : Promise.resolve({ hit: null, ms: 0 });

    // Q6: Start dynamic-importing non-critical UI modules in parallel with Wasm/OPFS probe
    preloadUiModulesInBackground();

    const [opfsRes, wasmRes] = await Promise.all([opfsProbePromise, kernelModPromise]);
    if (myGen !== bootGen || bootSignal.aborted) return;
    previewBootLockedBySnapshot = true;

    // Ensure previous VM worker has released exclusive OPFS data disk handles before creating next kernel
    if (vmStopPromise) {
      const waitDeadline = Date.now() + 8000;
      let stopTimedOut = false;
      while (vmStopPromise && !stopTimedOut) {
        const remaining = waitDeadline - Date.now();
        if (remaining <= 0) {
          stopTimedOut = true;
          break;
        }
        const pendingStop = vmStopPromise;
        let waitStopTimer = null;
        try {
          await Promise.race([
            pendingStop,
            new Promise((r) => {
              waitStopTimer = setTimeout(() => {
                stopTimedOut = true;
                r();
              }, remaining);
            }),
          ]);
        } finally {
          if (waitStopTimer) clearTimeout(waitStopTimer);
        }
        if (!stopTimedOut && vmStopPromise === pendingStop) {
          vmStopPromise = null;
        }
        if (myGen !== bootGen || bootSignal.aborted) return;
      }
      if (stopTimedOut) {
        logVm("Previous VM shutdown timed out after 8000 ms before acquiring OPFS data disk");
      }
      if (myGen !== bootGen || bootSignal.aborted) return;
    }

    const createKernelWithRestore = (
      restoreSource,
      { transferRestore = true, isUrlStream = false, isOpfsCache = false } = {}
    ) => {
      const pendingKernelBoot = createKernel({
        ...(wasmRes.mod ? { kernel: wasmRes.mod } : {}),
        distro: distroSpec,
        disks: diskSpecs,
        cpus: bootCpus,
        memoryMiB: preset.memoryMiB,
        worker: true,
        transferRestore,
        shm: bootShm,
        restore: restoreSource,
        signal: bootSignal,
        onProgress: (p) => {
          if (myGen !== bootGen || bootSignal.aborted) return;
          handleKernelBootProgress(p, { isUrlStream, isOpfsCache });
        },
      });

      let stopRegistered = false;
      const registerStaleBootCleanup = () => {
        if (stopRegistered) return;
        stopRegistered = true;
        trackVmStopPromise(
          pendingKernelBoot.then(
            (staleVm) => {
              if (!staleVm || stoppedStaleVms.has(staleVm)) return;
              stoppedStaleVms.add(staleVm);
              return Promise.resolve().then(() => staleVm.stop?.()).catch(() => {});
            },
            () => new Promise((r) => setTimeout(r, 50))
          )
        );
      };

      const onBootAbort = () => registerStaleBootCleanup();
      if (bootSignal.aborted) {
        registerStaleBootCleanup();
      } else {
        bootSignal.addEventListener("abort", onBootAbort, { once: true });
      }

      return pendingKernelBoot.then(
        (createdVm) => {
          bootSignal.removeEventListener("abort", onBootAbort);
          if (myGen !== bootGen || bootSignal.aborted) {
            registerStaleBootCleanup();
          }
          return createdVm;
        },
        (err) => {
          bootSignal.removeEventListener("abort", onBootAbort);
          if (myGen !== bootGen || bootSignal.aborted) {
            registerStaleBootCleanup();
          }
          throw err;
        }
      );
    };

    let nextVm = null;
    let vmMs = 0;
    let snapSource = "unknown";
    let snapFetchMs = 0;
    let snapDecMs = 0;
    let shouldWarmOpfsFromUrl = false;
    let tier2TriedNative = false;

    // Tier 1 (N1): Warm OPFS Direct Worker SyncAccessHandle Restore (0 main-thread read, 0 copy!)
    if (opfsRes.hit) {
      setStatus("Restoring Phoenix VM...", "neutral", "Restoring...");
      setPreviewBootState({
        title: "Restoring Phoenix snapshot...",
        meta: "From local cache",
        percent: null,
      });
      const tVm = performance.now();
      try {
        nextVm = await createKernelWithRestore(
          {
            kind: "opfs",
            path: opfsRes.hit.path,
            ...(expectedRawSha256 ? { sha256: expectedRawSha256 } : {}),
          },
          { isOpfsCache: true }
        );
        vmMs = Math.round(performance.now() - tVm);
        snapSource = "opfs-direct";
        snapFetchMs = opfsRes.ms;
      } catch (opfsErr) {
        if (myGen !== bootGen || bootSignal.aborted) return;
        if (isCorruptSnapshotRestoreError(opfsErr)) {
          logVm(
            `[opfs-cache] Direct OPFS restore failed (${opfsErr?.message || opfsErr}); evicting corrupt cache and retrying from network...`
          );
          await removeCachedSnap(snapPresetCacheId, snapCacheKey);
        } else {
          logVm(
            `[opfs-cache] Direct OPFS restore skipped (${opfsErr?.message || opfsErr}); keeping cached file and retrying from network...`
          );
        }
        if (myGen !== bootGen || bootSignal.aborted) return;
      }
    }

    // Tier 2 (N1 + N4): Cold Direct-to-Wasm Worker HTTP Streaming (parallel with worker prepare!)
    if (!nextVm && versionedNativeUrl) {
      tier2TriedNative = true;
      setStatus(`Streaming ${presetKey}...`, "neutral", "Streaming...");
      setPreviewBootState({
        title: "Downloading VM image...",
        meta: "",
        percent: null,
      });
      const tVm = performance.now();
      try {
        nextVm = await createKernelWithRestore(
          {
            kind: "url",
            url: versionedNativeUrl,
            ...(expectedRawSha256 ? { sha256: expectedRawSha256 } : {}),
            cache: expectedRawSha256 ? "default" : "no-cache",
          },
          { isUrlStream: true }
        );
        vmMs = Math.round(performance.now() - tVm);
        snapSource = "http-worker-stream";
        shouldWarmOpfsFromUrl = Boolean(expectedRawSha256 && isOpfsSnapCacheSupported());
      } catch (urlErr) {
        if (myGen !== bootGen || bootSignal.aborted) return;
        const errMsg = `${urlErr?.message || urlErr || ""} ${urlErr?.cause?.message || ""}`.toLowerCase();
        const canFallbackToZstd =
          errMsg.includes("not an unkernel snapshot") ||
          errMsg.includes("not a kernel snapshot") ||
          errMsg.includes("bad magic") ||
          errMsg.includes("magic") ||
          errMsg.includes("invalid header") ||
          errMsg.includes("truncated or invalid header") ||
          errMsg.includes("unexpected end of data") ||
          errMsg.includes("<!doctype") ||
          errMsg.includes("<html") ||
          errMsg.includes("text/html") ||
          errMsg.includes("http 403") ||
          errMsg.includes("http 404") ||
          errMsg.includes("http 405") ||
          errMsg.includes("http 406") ||
          errMsg.includes("http 415") ||
          errMsg.includes("http 501") ||
          errMsg.includes("failed to fetch") ||
          errMsg.includes("networkerror") ||
          errMsg.includes("load failed");
        if (!canFallbackToZstd) throw urlErr;
        logVm(
          `[restore] Direct worker HTTP stream fallback (${urlErr?.message || urlErr}); using zstd worker...`
        );
      }
    }

    // Tier 3 (Fallback): Fetch + off-main-thread zstd_worker.js -> persist verified buffer to OPFS (if supported)
    // BEFORE transferring ownership to worker (zero s.slice() 2x spike, zero 251 MiB retained on main thread!)
    if (!nextVm) {
      setStatus(`Loading ${presetKey}...`, "neutral", "Loading...");
      setPreviewBootState({
        title: "Downloading VM image...",
        meta: "",
        percent: null,
      });
      const snapRes = await acquireSnapshot(snapPresetCacheId, activeSnapCfg, {
        skipNative: tier2TriedNative,
        signal: bootSignal,
        onProgress: (ev) => {
          if (myGen !== bootGen || bootSignal.aborted || !ev) return;
          if (ev.stage === "download") {
            const loaded = Number(ev.loaded) || 0;
            const total = Number(ev.total) || 0;
            const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : null;
            const meta =
              total > 0
                ? `${pct}% (${formatBootMb(loaded)} / ${formatBootMb(total)})`
                : loaded > 0
                  ? formatBootMb(loaded)
                  : "";
            setPreviewBootState({
              title: "Downloading VM image...",
              meta,
              percent: pct,
            });
          } else if (ev.stage === "decompress") {
            setPreviewBootState({
              title: "Decompressing VM image...",
              meta: ev.bytes > 0 ? formatBootMb(ev.bytes) : "",
              percent: null,
            });
          } else if (ev.stage === "verify") {
            setPreviewBootState({
              title: "Verifying Phoenix snapshot...",
              meta: "",
              percent: null,
            });
          }
        },
      });
      if (myGen !== bootGen || bootSignal.aborted) {
        snapRes.rawSnap = null;
        return;
      }
      rawSnap = snapRes.rawSnap;
      snapRes.rawSnap = null;
      snapSource = snapRes.source;
      snapFetchMs = snapRes.fetchMs;
      snapDecMs = snapRes.decMs;

      if (usePersistentOpfsDisk && snapRes.shouldCacheOpfs && expectedRawSha256 && isOpfsSnapCacheSupported()) {
        setPreviewBootState({
          title: "Caching VM locally...",
          meta: "",
          percent: null,
        });
        const activeShas = collectActiveManifestSnapShas(manifest);
        const byteLen = rawSnap.byteLength;
        const tW = performance.now();
        const cached = await writeCachedSnap(snapPresetCacheId, expectedRawSha256, rawSnap, {
          expectedBytes: expectedRawBytes,
          activeShas,
          onLog: logVm,
          signal: bootSignal,
        });
        if (myGen !== bootGen || bootSignal.aborted) {
          rawSnap = null;
          return;
        }
        if (cached) {
          logVm(
            `[opfs-cache] Cached ${snapPresetCacheId} (${(byteLen / 1048576).toFixed(1)} MiB, SHA-256 verified) in ${Math.round(performance.now() - tW)} ms`
          );
        }
      }

      setStatus("Restoring Phoenix VM...", "neutral", "Restoring...");
      setPreviewBootState({
        title: "Restoring Phoenix snapshot...",
        meta: "",
        percent: null,
      });
      const tVm = performance.now();
      nextVm = await createKernelWithRestore(rawSnap, {
        transferRestore: true,
      });
      vmMs = Math.round(performance.now() - tVm);
      rawSnap = null;
    }

    if (myGen !== bootGen || bootSignal.aborted) {
      if (nextVm && !stoppedStaleVms.has(nextVm)) {
        stoppedStaleVms.add(nextVm);
        trackVmStopPromise(Promise.resolve().then(() => nextVm.stop?.()));
      }
      return;
    }

    vm = nextVm;
    lastSuccessfulBootGen = myGen;
    activeVmState = { vm: nextVm, initDone: false };
    const opfsInitOnlyPromise = new Promise((resolve) => {
      resolveOpfsInitOnly = resolve;
    });
    currentOpfsInitOnlyPromise = opfsInitOnlyPromise;
    currentOpfsInitOnlyGen = myGen;
    previewPendingNavKind = null;
    previewHistory.reset("/");
    syncPreviewAddressBarUi({ forceInput: true });
    clusterManagerInstance?.setVm(vm);
    const dataDiskState = Array.isArray(nextVm.disks)
      ? nextVm.disks.find((d) => d && d.index === 2) || null
      : null;
    vmDataDiskPersistent = Boolean(
      usePersistentOpfsDisk &&
        !sandboxStorageLocked &&
        (dataDiskState
          ? Boolean(dataDiskState.persistent)
          : !(Array.isArray(nextVm.disks) && nextVm.disks.length > 0))
    );
    if (!vmDataDiskPersistent) {
      opfsMountedInVm = false;
      if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
        opfsHeldByOtherTab = false;
        opfsUnavailableInSession = false;
        syncStorageBadge();
        showTempStorageBanner("sandbox");
        logVm(
          IS_DEDICATED_SANDBOX_ORIGIN
            ? "[storage] Running on isolated sandbox origin, persistent OPFS disk is detached"
            : "[storage] Running in isolated sandbox mode, persistent OPFS disk is detached"
        );
      } else if (pendingColdExternalUrlBoot && shouldBootTemporary) {
        opfsHeldByOtherTab = false;
        opfsUnavailableInSession = false;
        syncStorageBadge();
        hideTempStorageBanner();
        logVm("[storage] Staging external URL import in sterile temporary VM pending trust decision");
      } else {
        const noticeStr = String(dataDiskState?.notice || "");
        const looksLikeOtherTab = opfsHeldByOtherTab || /in use|another tab|DiskInUse/i.test(noticeStr);
        opfsUnavailableInSession = !looksLikeOtherTab;
        syncStorageBadge();
        if (!tempBannerDismissed) {
          showTempStorageBanner(looksLikeOtherTab ? "other-tab" : "unavailable");
        }
        logVm(
          opfsHeldByOtherTab
            ? "[storage] Another tab owns persistent storage, running in temporary memory"
            : "[storage] Persistent browser storage unavailable, running in temporary memory"
        );
      }
    } else {
      hideTempStorageBanner();
      syncStorageBadge();
    }
    if (isLlmProxyDisabled()) {
      detachLlmProxy();
    } else {
      llmProxy = attachLlmProxy(vm, getProviderConfig, 4099);
    }
    pkgProxy = attachPkgProxy(vm, {
      mirrorBase: PKG_MIRROR_BASE,
      port: 4098,
      onLog: (evt) => {
        if (!evt || typeof evt !== "object") return;
        const suffix = evt.error
          ? ` (${evt.error})`
          : evt.bytes != null
            ? ` (${formatByteSize(evt.bytes)}, ${evt.durationMs ?? 0} ms)`
            : "";
        logVm(`[pkg] ${evt.method || "GET"} ${evt.path || ""} -> ${evt.status ?? ""}${suffix}`);
      },
    });
    const readyMs = Math.round(performance.now() - tTotal);
    const wasmLabel = wasmRes.mod ? `prepatched(${wasmRes.ms}ms)` : "bundled";

    // Q2: Set previewFrame.src IMMEDIATELY — ZERO serial post-restore blockers!
    const previewPaintPromise = new Promise((resolve) => {
      let settled = false;
      const done = (reason) => {
        if (settled) return;
        settled = true;
        previewFrame.removeEventListener("load", onLoad);
        clearTimeout(fallbackTimer);
        resolve(reason);
      };
      const onLoad = () => done("load");
      const fallbackTimer = setTimeout(() => done("timeout"), 2500);
      previewFrame.addEventListener("load", onLoad, { once: true });
    });

    if (usePgPreboot) {
      // PG preboot snapshot keeps Demo.Repo paused until /data is mounted and pg-start finishes (~0.8s).
      // Hold previewFrame behind the 2-step overlay so the user never sees a transient Ecto repo error.
      showPreviewBusyOverlay(
        {
          title: "Restoring PostgreSQL 17 workspace",
          steps: ["Start PostgreSQL 17", "Connect PostgreSQL 17"],
          activeIndex: 0,
        },
        { parkFrame: true }
      );
      setStatus(`Ready (${vmMs} ms)`, "ok", `${vmMs} ms`);
    } else {
      setPreviewBootState({
        title: "Starting Phoenix server...",
        meta: "",
        percent: 90,
      });
      // Rotate per-session entropy & DemoWeb.Endpoint secret_key_base BEFORE initial :4000 paint (~35ms, 800ms cap)
      let prePaintEntropyOk = false;
      let prePaintSecretRotated = false;
      let prePaintEntropyPromise = null;
      if (sessionEntropy.entropyB64 || sessionEntropy.secretKeyBase) {
        prePaintEntropyPromise = (async () => {
          const wdbEarly = await getWorkspaceDb(myGen, nextVm);
          return wdbEarly.reseedSessionEntropy({
            entropyB64: sessionEntropy.entropyB64,
            secretKeyBase: sessionEntropy.secretKeyBase,
            seedWords: sessionEntropy.seedWords,
          });
        })().catch(() => ({ ok: false, kernelMixed: false, beamReseeded: false, secretRotated: false }));
        const earlyRes = await Promise.race([
          prePaintEntropyPromise,
          new Promise((r) => setTimeout(() => r(null), 800)),
        ]);
        prePaintSecretRotated = Boolean(earlyRes && earlyRes.secretRotated);
        prePaintEntropyOk = Boolean(
          earlyRes && earlyRes.kernelMixed && earlyRes.beamReseeded && earlyRes.secretRotated
        );
      }
      if (myGen !== bootGen || vm !== nextVm) return;
      nextVm.__phxPrePaintEntropyDone = prePaintEntropyOk;
      nextVm.__phxPrePaintSecretRotated = prePaintSecretRotated;
      nextVm.__phxPrePaintEntropyPromise = prePaintEntropyPromise;
      setPreviewBootState({
        title: "Loading LiveView preview...",
        meta: "",
        percent: 96,
      });
      armPreviewBootRevealOnLoad(myGen);
      navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
      setStatus(`Ready (${vmMs} ms)`, "ok", `${vmMs} ms`);
      handlePhoenixServerState("ready", "Running");
    }

    // Q2: Lazy-load LiveDebugger ONLY if visible in dock layout OR 500ms AFTER previewFrame paints (when open)
    if (dock?.isPanelVisible("debugger")) {
      ensureDebuggerLoaded(myGen);
    } else if (dock?.isPanelOpen("debugger")) {
      previewPaintPromise
        .then(() => {
          if (myGen !== bootGen || debuggerLoadedGen === myGen || !dock?.isPanelOpen("debugger")) return;
          debuggerLazyTimer = setTimeout(() => {
            if (myGen !== bootGen || debuggerLoadedGen === myGen || !dock?.isPanelOpen("debugger")) return;
            ensureDebuggerLoaded(myGen);
          }, 500);
        })
        .catch(() => {});
    }

    // Q4 + N1: Persist raw .kwsnap into OPFS strictly AFTER :4000 paints (idle background task)
    if (usePersistentOpfsDisk && shouldWarmOpfsFromUrl && versionedNativeUrl && expectedRawSha256) {
      scheduleBackgroundOpfsCacheFromUrl(
        snapPresetCacheId,
        expectedRawSha256,
        versionedNativeUrl,
        expectedRawBytes,
        previewPaintPromise,
        myGen,
        bootSignal
      );
    }

    // Q2: Mount /data + OPFS workspace restore, file tree hydrate, memory probe, and URL import IN PARALLEL in background
    opfsInitTaskStarted = true;
    const opfsWorkspaceTask = (async () => {
      let initRes = null;
      let lateSecretRotated = false;
      try {
        await execInVm(`
          set -e
          mkdir -p /data /mnt/local
          if [ -b /dev/wdd ] && ! mountpoint -q /data; then
            mount -t ext4 -o noatime,commit=1 /dev/wdd /data 2>/dev/null || mount /dev/wdd /data 2>/dev/null || true
          fi
        `);
        if (myGen !== bootGen || vm !== nextVm) return;
        const wdb = await getWorkspaceDb(myGen, nextVm);
        // Mix fresh browser CSPRNG entropy into /dev/urandom and rotate snapshot BEAM :rand + secret_key_base
        if (!nextVm.__phxPrePaintEntropyDone && (sessionEntropy.entropyB64 || sessionEntropy.secretKeyBase)) {
          let entropyRes = nextVm.__phxPrePaintEntropyPromise
            ? await nextVm.__phxPrePaintEntropyPromise
            : await wdb
                .reseedSessionEntropy({
                  entropyB64: sessionEntropy.entropyB64,
                  secretKeyBase: sessionEntropy.secretKeyBase,
                  seedWords: sessionEntropy.seedWords,
                })
                .catch(() => ({ ok: false, kernelMixed: false, beamReseeded: false, secretRotated: false }));
          if (
            (!entropyRes?.beamReseeded || !entropyRes?.secretRotated || !entropyRes?.kernelMixed) &&
            myGen === bootGen &&
            vm === nextVm
          ) {
            await new Promise((r) => setTimeout(r, 400));
            if (myGen === bootGen && vm === nextVm) {
              const retryRes = await wdb
                .reseedSessionEntropy({
                  entropyB64: entropyRes?.kernelMixed ? "" : sessionEntropy.entropyB64,
                  secretKeyBase: sessionEntropy.secretKeyBase,
                  seedWords: sessionEntropy.seedWords,
                })
                .catch(() => ({ ok: false, kernelMixed: false, beamReseeded: false, secretRotated: false }));
              entropyRes = {
                ok: Boolean(entropyRes?.ok || retryRes?.ok),
                kernelMixed: Boolean(entropyRes?.kernelMixed || retryRes?.kernelMixed),
                beamReseeded: Boolean(entropyRes?.beamReseeded || retryRes?.beamReseeded),
                secretRotated: Boolean(entropyRes?.secretRotated || retryRes?.secretRotated),
              };
            }
          }
          if (!nextVm.__phxPrePaintSecretRotated && entropyRes?.secretRotated) {
            lateSecretRotated = true;
          }
          if ((!entropyRes?.beamReseeded || !entropyRes?.secretRotated || !entropyRes?.kernelMixed) && myGen === bootGen) {
            logVm("[security] BEAM session entropy rotation deferred until Phoenix restart");
          }
        }
        if (myGen !== bootGen || vm !== nextVm) return;
        initRes = await wdb.initOpfsWorkspace();
        if (myGen === bootGen && vm === nextVm) {
          opfsWorkspaceInitDone = true;
          void execInVm("rm -rf -- /workspace/.phx_sync_stage").catch(() => {});
          if (activeVmState && activeVmState.vm === nextVm) {
            activeVmState.initDone = true;
          }
          const mounted =
            typeof initRes?.opfsMounted === "boolean"
              ? initRes.opfsMounted
              : typeof initRes?.db?.opfsMounted === "boolean"
                ? initRes.db.opfsMounted
                : typeof wdb.isOpfsMounted === "function"
                  ? Boolean(wdb.isOpfsMounted())
                  : true;
          opfsMountedInVm = Boolean(mounted && vmDataDiskPersistent);
          if (!mounted && vmDataDiskPersistent) {
            vmDataDiskPersistent = false;
            opfsUnavailableInSession = !opfsHeldByOtherTab;
            if (!tempBannerDismissed) {
              showTempStorageBanner(opfsHeldByOtherTab ? "other-tab" : "unavailable");
            }
          }
          syncStorageBadge();
          if (initRes?.db) {
            renderMachineDbStatus(initRes.db);
          }
          syncClusterPgWithCurrentState();
          if (!sandboxStorageLocked && opfsMountedInVm && (initRes?.project?.dbEngine === "postgres" || initRes?.project?.dbEngine === "sqlite")) {
            writePref("phx_poc_last_db_engine", initRes.project.dbEngine);
          }
        }
      } catch (err) {
        if (err?.code === "WORKSPACE_DISPOSED" || myGen !== bootGen) return;
        logVm(`OPFS workspace warning (${err.message})`);
      } finally {
        if (myGen === bootGen && vm === nextVm) opfsWorkspaceInitSettled = true;
        resolveOpfsInitOnly?.();
        // Rebind terminals AFTER /data mount & /tmp/phx_env.sh
        if (myGen === bootGen && vm === nextVm) {
          rebindAllTerminals({ forceRespawn: true });
          if (
            dock?.isPanelVisible("database") &&
            dbViewerInstance &&
            !dbViewerFirstRefreshDone &&
            !dbViewerInstance.getState?.().visible
          ) {
            scheduleDeferredDatabaseRefresh(myGen);
          }
        }
      }

      if (myGen !== bootGen || vm !== nextVm) return;

      if (initRes?.mode === "seeded" && typeof nextVm.sync === "function") {
        await nextVm.sync({ timeout: 2000 }).catch(() => false);
      }

      // Refresh stale Plug.Debugger 503 page if secret_key_base rotated after the preboot 800ms cap
      if (
        lateSecretRotated &&
        !usePgPreboot &&
        !initRes?.isNonPhoenixRepo &&
        !initRes?.needsRecompile &&
        !initRes?.needsRestart &&
        !(initRes?.restoredExisting || initRes?.dbRebound)
      ) {
        refreshStalePlugDebuggerPreviewIfNeeded(myGen, nextVm);
      }

      // On PG preboot hot-rebind, reveal :4000 immediately once initOpfsWorkspace completes
      // instead of blocking behind file-tree and dock restoration.
      if (
        usePgPreboot &&
        initRes &&
        !initRes.needsRecompile &&
        !initRes.needsRestart &&
        !initRes.codeChanged &&
        (initRes.restoredExisting || initRes.dbRebound)
      ) {
        if (previewParkedForRestart || isPreviewFrameParkedOrUnloaded()) {
          navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
          handlePhoenixServerState("ready", "PostgreSQL 17 ready");
        }
      }

      try {
      await refreshFileTree({ defaultOpen: null }).catch((err) =>
        logVm(`File tree warning (${err.message})`)
      );
      if (myGen !== bootGen || vm !== nextVm) return;

      const wb = await getWorkbench().catch(() => null);
      if (wb && myGen === bootGen && vm === nextVm) {
        await restoreAllPendingDockPanels(wb, { skipWaitWorkspaceInit: true }).catch(() => {});
        if (myGen !== bootGen || vm !== nextVm) return;
        const filesToReopen = Array.isArray(pendingReopenFilePaths) ? pendingReopenFilePaths : [];
        if (filesToReopen.length > 0 && dock.getDynamicPanelIds("file:").length === 0) {
          for (const rel of filesToReopen) {
            if (myGen !== bootGen || vm !== nextVm) return;
            await wb.openFile(rel, { focus: false }).catch(() => {});
          }
        }
        if (myGen === bootGen && vm === nextVm) {
          pendingReopenFilePaths = null;
        }
        if (myGen === bootGen && vm === nextVm && dock.getDynamicPanelIds("file:").length === 0) {
          const available = wb.getAllFiles();
          const target = available.includes(DEFAULT_ENTRY_FILE)
            ? DEFAULT_ENTRY_FILE
            : available[0] || DEFAULT_ENTRY_FILE;
          await wb.openFile(target, { focus: false }).catch(() => {});
        }
      }

      if (myGen !== bootGen || vm !== nextVm) return;

      if (initRes?.isNonPhoenixRepo) {
        hideMixDepsBanner();
        hidePreviewBootOverlay();
        resetPreviewBusyOverlay();
        const repoLabel = initRes.project?.name || initRes.project?.slug || "repository";
        const nonPhxMsg = `Restored ${repoLabel}. Not a Phoenix project, so Live Preview is unavailable. Opened Terminal so you can inspect or run it directly.`;
        setSaveMetric(`Restored ${repoLabel} (opened Terminal)`, "ok");
        logVm(`[repo] ${nonPhxMsg}`);
        addAgentLog("status", nonPhxMsg);
        await openOrFocusTerminal().catch(() => {});
        if (
          myGen === bootGen &&
          vm === nextVm &&
          dock?.isPanelVisible("database") &&
          (!dbViewerFirstRefreshDone || !dbViewerInstance?.getState?.().visible) &&
          dbViewerDeferredRefreshGen !== myGen
        ) {
          void ensureDatabaseViewerMounted(true).catch(() => {});
        }
      } else if (initRes?.needsRecompile || initRes?.needsRestart) {
        const fetchDeps = Boolean(initRes.mixExsChanged && initRes.needsRecompile);
        const needCompile = initRes.appBuildCached
          ? Boolean(initRes.needsRecompile)
          : Boolean(initRes.needsRecompile || initRes.configChanged || initRes.codeChanged);
        await restartPhoenixServer({
          fetchDeps,
          needCompile,
          skipStop: Boolean(initRes.stoppedPhoenixBeforeRestore),
          openLogs: fetchDeps,
          skipWaitWorkspaceInit: true,
        });
        if (myGen !== bootGen || vm !== nextVm) return;
        if (dock?.isPanelVisible("database")) {
          void ensureDatabaseViewerMounted(true).catch(() => {});
        }
      } else if (initRes?.restoredExisting || initRes?.dbRebound) {
        if (initRes.codeChanged) {
          await fetch("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
        }
        if (myGen !== bootGen || vm !== nextVm) return;
        if (usePgPreboot) {
          const frameUnloaded = previewParkedForRestart || isPreviewFrameParkedOrUnloaded();
          if (frameUnloaded || initRes.codeChanged) {
            navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
          }
          if (previewParkedForRestart || frameUnloaded) {
            handlePhoenixServerState("ready", "PostgreSQL 17 ready");
          }
        } else {
          navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
        }
        dbViewerInstance?.resetSession();
        if (dock?.isPanelVisible("database")) {
          void ensureDatabaseViewerMounted(true).catch(() => {});
        }
      } else {
        if (usePgPreboot) {
          navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
          handlePhoenixServerState("ready", "Ready");
        }
        if (
          myGen === bootGen &&
          vm === nextVm &&
          dock?.isPanelVisible("database") &&
          (!dbViewerFirstRefreshDone || !dbViewerInstance?.getState?.().visible) &&
          dbViewerDeferredRefreshGen !== myGen
        ) {
          void ensureDatabaseViewerMounted(true).catch(() => {});
        }
      }
      if (myGen === bootGen && vm === nextVm) {
        void clusterManagerInstance?.notifyCodeSyncVmReady?.();
      }
      } finally {
        // Safety net: never leave the preview parked on about:blank if a post-init step throws
        if (myGen === bootGen && vm === nextVm && previewParkedForRestart) {
          revealPreviewAfterRestart({ isError: true });
        }
      }
    })();
    currentOpfsWorkspaceTask = opfsWorkspaceTask;
    currentOpfsWorkspaceGen = myGen;

    const memTask = execInVm("free -m | awk 'NR==2{print $3\"/\"$2\" MiB\"}'")
      .then((memRes) => {
        if (myGen !== bootGen) return;
        const memInfo = memRes.stdout.trim();
        if (memInfo) setStatus(`Ready (${memInfo}, ${vmMs} ms)`, "ok", `${memInfo}, ${vmMs} ms`);
        logVm(
          `READY preset=${presetKey} (src=${snapSource}, fetch=${snapFetchMs}ms, zstd=${snapDecMs}ms, wasm=${wasmLabel}, restore=${vmMs}ms, ready=${readyMs}ms, RAM=${memInfo})`
        );
      })
      .catch(() => {
        if (myGen !== bootGen) return;
        logVm(
          `READY preset=${presetKey} (src=${snapSource}, fetch=${snapFetchMs}ms, zstd=${snapDecMs}ms, wasm=${wasmLabel}, restore=${vmMs}ms, ready=${readyMs}ms)`
        );
      });

    const bootSearchParams = new URLSearchParams(location.search);
    const hasExternalImport =
      !externalImportHandled &&
      ((location.hash || "").startsWith("#repro=") ||
        Boolean(bootSearchParams.get("repo")) ||
        Boolean(bootSearchParams.get("url")));
    const importTask = hasExternalImport
      ? maybeImportFromUrlOrHash(myGen).catch(() => {})
      : Promise.resolve();

    Promise.allSettled([opfsWorkspaceTask, memTask, importTask]).then(() => {
      if (myGen !== bootGen || vm !== nextVm) return;
      const runBootStorageCheck = () => {
        if (myGen !== bootGen || vm !== nextVm) return;
        void runStoragePressureSweep({ atBoot: true, keepCurrent: true, targetVm: nextVm });
      };
      if (typeof requestIdleCallback === "function") {
        requestIdleCallback(runBootStorageCheck, { timeout: 4000 });
      } else {
        setTimeout(runBootStorageCheck, 2000);
      }
    });

    // Zero-config baseline, auto-start Expert LSP on 8c-2g unless opted out, Off by default on 4c-1g
    const prefKey = `phx_poc_lsp_pref_${presetKey}`;
    const savedPref = readPref(prefKey);
    const shouldAutoStartLsp = savedPref !== null ? savedPref === "1" : presetKey === "8c-2g";
    if (shouldAutoStartLsp) {
      setTimeout(() => {
        if (myGen !== bootGen) return;
        getExpertLsp()
          .then((lsp) => {
            if (myGen === bootGen && lsp.getState() === "off") {
              lsp.start().catch(() => {});
            }
          })
          .catch(() => {});
      }, 1500);
    }
  } catch (err) {
    rawSnap = null;
    if (myGen !== bootGen || bootSignal.aborted) return;
    console.error(err);
    setStatus(`Boot failed (${err.message})`, "err", "Boot failed");
    showPreviewBootError(formatFriendlyBootError(err));
    logVm(`BOOT ERROR (${err.stack || err.message})`);
    if (myGen === bootGen && dock?.isPanelVisible("database") && dbViewerInstance) {
      const wasDbVisible = Boolean(dbViewerInstance.getState?.().visible);
      dbViewerInstance.setVisible(true);
      if (wasDbVisible) {
        void dbViewerInstance.refresh();
      }
    }
  } finally {
    if (!opfsInitTaskStarted) {
      resolveOpfsInitOnly?.();
    }
  }
}

// ---- Explorer Header Toolbar, Upload Picker & Project Template Menu ----

function buildMoreDotsSvg() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "13");
  svg.setAttribute("height", "13");
  svg.setAttribute("fill", "currentColor");
  svg.setAttribute("aria-hidden", "true");
  for (const cx of ["3.5", "8", "12.5"]) {
    const c = document.createElementNS(ns, "circle");
    c.setAttribute("cx", cx);
    c.setAttribute("cy", "8");
    c.setAttribute("r", "1.25");
    svg.appendChild(c);
  }
  return svg;
}

let pendingUploadTargetDir = "";

function triggerUploadPicker(targetDir = "", { directory = false } = {}) {
  pendingUploadTargetDir = normalizeWorkspaceRel(targetDir);
  const input = directory ? inpUploadFolder : inpUploadFiles;
  if (!input) return;
  input.value = "";
  input.click();
}

async function handleFileInputUpload(fileList, targetDir = "") {
  if (!vm || !fileList || fileList.length === 0) return;
  await waitForOpfsWorkspaceReady();
  const { validateRelativeUploadPath } = await loadWorkspaceDbModule();
  const MAX_FILES = 250;
  const MAX_BYTES = 32 * 1024 * 1024;
  const files = [];
  let skipped = 0;
  let totalBytes = 0;

  for (let i = 0; i < fileList.length; i += 1) {
    const f = fileList[i];
    if (!f) continue;
    const rawRel = String(f.webkitRelativePath || f.name || "");
    const check = validateRelativeUploadPath(rawRel);
    if (!check.ok) {
      skipped += 1;
      continue;
    }
    if (files.length + 1 > MAX_FILES) {
      throw new Error(`Upload limit exceeded (maximum ${MAX_FILES} files)`);
    }
    if (totalBytes + (Number(f.size) || 0) > MAX_BYTES) {
      throw new Error("Upload size limit exceeded (maximum 32 MiB)");
    }
    const bytes = new Uint8Array(await f.arrayBuffer());
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_BYTES) {
      throw new Error("Upload size limit exceeded (maximum 32 MiB)");
    }
    files.push({ relPath: check.path, bytes, size: bytes.byteLength });
  }

  if (files.length === 0) {
    setSaveMetric("No supported files selected", "pending");
    return;
  }
  await vmFileOps.applyUploadedFiles(files, targetDir, skipped);
}

inpUploadFiles?.addEventListener("change", () => {
  const list = inpUploadFiles.files;
  const target = pendingUploadTargetDir;
  void handleFileInputUpload(list, target)
    .catch((err) => {
      setSaveMetric(err.message, "err");
      logVm(`[upload] ${err.message}`);
    })
    .finally(() => {
      inpUploadFiles.value = "";
    });
});

inpUploadFolder?.addEventListener("change", () => {
  const list = inpUploadFolder.files;
  const target = pendingUploadTargetDir;
  void handleFileInputUpload(list, target)
    .catch((err) => {
      setSaveMetric(err.message, "err");
      logVm(`[upload] ${err.message}`);
    })
    .finally(() => {
      inpUploadFolder.value = "";
    });
});

btnNewFile?.addEventListener("click", () => {
  getWorkbench()
    .then((wb) => wb.startInlineCreate("", "file"))
    .catch((err) => logVm(`New file failed (${err.message})`));
});

btnNewFolder?.addEventListener("click", () => {
  getWorkbench()
    .then((wb) => wb.startInlineCreate("", "folder"))
    .catch((err) => logVm(`New folder failed (${err.message})`));
});

btnUploadFiles?.addEventListener("click", () => {
  triggerUploadPicker("", { directory: false });
});

btnOpenHex?.addEventListener("click", () => {
  void openHexPickerModal();
});

btnCollapseFiles?.addEventListener("click", () => {
  getWorkbench()
    .then((wb) => wb.collapseAll())
    .catch((err) => logVm(`Collapse failed (${err.message})`));
});

btnRefreshFiles.addEventListener("click", () => {
  refreshFileTree({ defaultOpen: null }).catch((err) =>
    logVm(`File tree refresh failed (${err.message})`)
  );
});

let templateSwitchInFlightGen = 0;
let repoImportInFlightGen = 0;

async function applyProjectTemplate(templateId) {
  if (!vm || templateSwitchInFlightGen === bootGen) return;
  const labelMap = {
    "example-sqlite": "Reset Example Project (Task Board, SQLite)",
    "blank-sqlite": "New Blank Skeleton (SQLite)",
    "blank-postgres": "New Blank Skeleton (PostgreSQL 17)",
  };
  const label = labelMap[templateId] || templateId;
  const ok = window.confirm(
    `${label} will replace the current workspace source files and database. Continue?`
  );
  if (!ok) return;

  const myGen = bootGen;
  if (!vm || templateSwitchInFlightGen === myGen) return;
  templateSwitchInFlightGen = myGen;
  focusLogsPanel();
  setSaveMetric("Applying template...", "pending");
  try {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen) return;
    await stopP2pShare({ closeModal: true });
    clearTabShareClusterIds();
    maybeCheckStoragePressureBeforeSync();
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen) return;
    const res = await wdb.applyTemplate(templateId, {
      onOutput: (chunk) => appendStreamingVmLog(chunk),
    });
    if (myGen !== bootGen) return;
    clearTabShareClusterIds(res?.project?.slug);
    void onRealUserPersistAction();
    hideMixDepsBanner();
    workbenchInstance?.clearCache();
    await refreshFileTree({ defaultOpen: DEFAULT_ENTRY_FILE });
    if (myGen !== bootGen) return;
    const wb = await getWorkbench();
    if (myGen !== bootGen) return;
    await wb.openFile(DEFAULT_ENTRY_FILE, { focus: true }).catch(() => {});
    if (myGen !== bootGen) return;
    afterPhoenixServerReload(res.ok, res.restart?.error, res.restart?.nifHint);
    if (templateId === "blank-postgres") {
      writePref("phx_pg_pref", "1");
      refreshProjectMenuOptions();
    } else if (templateId === "blank-sqlite" || templateId === "example-sqlite") {
      writePref("phx_pg_pref", "0");
      refreshProjectMenuOptions();
    }
    clearCachedDbConfigSnippet();
    if (res.db) renderMachineDbStatus(res.db);
    dbViewerInstance?.resetSession();
    if (dbViewerInstance) {
      dbViewerInstance.refresh().catch(() => {});
    }
    setSaveMetric(res.ok ? `Applied ${label}` : "Template applied with server error", res.ok ? "ok" : "err");
  } catch (err) {
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
    const msg = err?.message || String(err);
    logVm(`[template] Failed (${msg})`);
    setSaveMetric(msg, "err");
    addAgentLog("error", `Template switch failed (${msg})`);
  } finally {
    flushStreamingVmLog();
    if (templateSwitchInFlightGen === myGen) {
      templateSwitchInFlightGen = 0;
    }
  }
}

function buildProjectMenuOptions() {
  const isSandboxed = Boolean(sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN);
  const preferPostgres = readPref("phx_pg_pref") === "1";
  const blankSqliteOpt = {
    value: "tpl-blank-sqlite",
    label: "New Blank Skeleton (SQLite)",
    sub: "Minimal LiveView app with SQLite",
  };
  const blankPgOpt = {
    value: "tpl-blank-pg",
    label: "New Blank Skeleton (PostgreSQL 17)",
    sub: preferPostgres
      ? "Minimal LiveView app with PostgreSQL 17 (last used)"
      : "Minimal LiveView app with PostgreSQL 17",
  };
  const blankOptions = preferPostgres ? [blankPgOpt, blankSqliteOpt] : [blankSqliteOpt, blankPgOpt];
  const opts = [
    { value: "tpl-example", label: "Reset Example Project (Task Board)", sub: "Restore Task Board with SQLite" },
    ...blankOptions,
    { divider: true },
    {
      value: "upload-folder",
      label: "Upload Folder...",
      sub: isSandboxed ? "Copy local folder into temporary VM" : "Copy local folder into browser OPFS",
    },
  ];
  if (!isSandboxed) {
    opts.push({ value: "mount-local", label: "Mount Local Folder...", sub: "Attach host directory at /mnt/local" });
  }
  return opts;
}

let projectMenuDropdown = null;

function refreshProjectMenuOptions() {
  projectMenuDropdown?.setOptions(buildProjectMenuOptions());
}

const projectMenuDropdownEl = $("project-menu-dropdown");
if (projectMenuDropdownEl) {
  projectMenuDropdown = createDropdown(projectMenuDropdownEl, {
    value: "",
    staticLabel: "Project",
    actionMenu: true,
    variant: "explorer-more",
    align: "right",
    prefixIcon: buildMoreDotsSvg(),
    onOpen: () => {
      setMachinePopoverOpen(false);
      refreshProjectMenuOptions();
    },
    options: buildProjectMenuOptions(),
    onChange: (act) => {
      if (act === "tpl-example") void applyProjectTemplate("example-sqlite");
      else if (act === "tpl-blank-sqlite") void applyProjectTemplate("blank-sqlite");
      else if (act === "tpl-blank-pg") void applyProjectTemplate("blank-postgres");
      else if (act === "upload-folder") triggerUploadPicker("", { directory: true });
      else if (act === "mount-local") {
        if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
          logVm("[mount] Blocked local folder mount from Project menu in isolated sandbox mode.");
          addAgentLog(
            "status",
            IS_DEDICATED_SANDBOX_ORIGIN
              ? "Local folder mounting is disabled in the isolated sandbox origin."
              : "Reload this tab to leave isolated sandbox mode before mounting a local folder."
          );
          return;
        }
        if (typeof window.showDirectoryPicker === "function") {
          setMachinePopoverOpen(false);
          hideLiveQrHoverPopover();
          mountModal?.classList.remove("hidden");
        } else {
          setSaveMetric("Mount Local Folder requires Chromium", "pending");
        }
      }
    },
  });
}

// ---- mix.exs Change Banner & Phoenix Server Restart ----

let phoenixRestartInFlightGen = 0;
let queuedPhoenixRestart = null;
let phoenixServerState = "starting";
let streamLogLineBuf = "";

function disablePhoenixRestartButtons(fetchDeps = false) {
  if (btnMixInstallRestart) {
    btnMixInstallRestart.disabled = true;
    btnMixInstallRestart.textContent = fetchDeps ? "Installing..." : "Restarting...";
  }
  if (btnRestartServer) {
    btnRestartServer.disabled = true;
    (btnRestartServerLabel || btnRestartServer).textContent = "Restarting...";
    btnRestartServer.setAttribute("aria-label", "Restarting Phoenix server");
  }
  if (btnMpRestartPhoenix) {
    btnMpRestartPhoenix.disabled = true;
    btnMpRestartPhoenix.textContent = "Restarting...";
  }
}

function resetPhoenixRestartButtons() {
  if (btnMixInstallRestart) {
    btnMixInstallRestart.disabled = false;
    btnMixInstallRestart.textContent = "Install Deps & Restart";
  }
  if (btnRestartServer) {
    btnRestartServer.disabled = false;
    (btnRestartServerLabel || btnRestartServer).textContent = "Restart Server";
    btnRestartServer.setAttribute("aria-label", "Restart Phoenix server");
  }
  if (btnMpRestartPhoenix) {
    btnMpRestartPhoenix.disabled = false;
    btnMpRestartPhoenix.textContent = "Restart Server";
  }
}

function appendStreamingVmLog(chunk) {
  const text = String(chunk || "").replace(/\r/g, "");
  if (!text) return;
  streamLogLineBuf += text;
  const lines = streamLogLineBuf.split("\n");
  streamLogLineBuf = lines.pop() ?? "";
  for (const line of lines) {
    if (line.length > 0) logVm(line);
  }
}

function flushStreamingVmLog() {
  if (streamLogLineBuf.trim()) {
    logVm(streamLogLineBuf.trim());
  }
  streamLogLineBuf = "";
}

function showMixDepsBanner(message = "mix.exs changed", { isError = false } = {}) {
  if (!mixDepsBannerEl) return;
  mixDepsBannerEl.classList.remove("hidden");
  mixDepsBannerEl.classList.toggle("is-error", Boolean(isError));
  if (mixDepsBannerTextEl) {
    mixDepsBannerTextEl.textContent = message;
    mixDepsBannerTextEl.title = message;
  }
  requestAnimationFrame(() => dock?.syncPortals());
}

function hideMixDepsBanner() {
  if (!mixDepsBannerEl) return;
  mixDepsBannerEl.classList.add("hidden");
  mixDepsBannerEl.classList.remove("is-error");
  requestAnimationFrame(() => dock?.syncPortals());
}

const DEFAULT_PREVIEW_BOOT_SUBTITLE =
  "Running Elixir and Phoenix directly in your browser. First load caches the VM locally.";

let previewBootPhase = "loading";
let previewBootLockedBySnapshot = false;
let previewBootRevealCleanup = null;

function formatBootMb(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  return `${(n / 1048576).toFixed(1)} MB`;
}

function sanitizeBootCopy(raw) {
  return String(raw || "")
    .replace(/[\u2014\u2013\u00B7\uFF1A:]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function formatFriendlyBootError(err) {
  const raw = String(err?.message || err || "").trim();
  const lower = raw.toLowerCase();
  if (
    lower.includes("sharedarraybuffer") ||
    lower.includes("cross-origin isolated") ||
    lower.includes("crossoriginisolated")
  ) {
    return "This browser blocked isolated memory needed by the Elixir VM. Tap Reload or open in a supported browser.";
  }
  if (
    lower.includes("failed to fetch") ||
    lower.includes("networkerror") ||
    lower.includes("network error") ||
    lower.includes("load failed") ||
    lower.includes("http 5") ||
    lower.includes("http 4")
  ) {
    return "Network error while downloading the Elixir VM image. Check your connection and tap Reload.";
  }
  if (
    lower.includes("out of memory") ||
    lower.includes("cannot allocate") ||
    lower.includes("memory") && lower.includes("rangeerror")
  ) {
    return "Not enough browser memory to start the Elixir VM. Close extra tabs and tap Reload.";
  }
  if (lower.includes("service worker") || lower.includes("serviceworker")) {
    return "Browser service worker could not start. Check private browsing settings and tap Reload.";
  }
  const clean = sanitizeBootCopy(raw);
  if (!clean) {
    return "Could not start the Elixir VM. Tap Reload to try again.";
  }
  return clean.length > 180 ? `${clean.slice(0, 177).trimEnd()}...` : clean;
}

function clearPreviewBootRevealWaiter() {
  if (previewBootRevealCleanup) {
    try {
      previewBootRevealCleanup();
    } catch {}
    previewBootRevealCleanup = null;
  }
}

function setPreviewBootState({
  title = "Starting Elixir VM...",
  meta = "",
  percent = null,
  subtitle = DEFAULT_PREVIEW_BOOT_SUBTITLE,
} = {}) {
  if (!previewBootOverlayEl) return;
  previewBootPhase = "loading";
  previewBootOverlayEl.classList.remove("hidden", "is-error");
  previewBootOverlayEl.setAttribute("role", "status");
  previewBootOverlayEl.setAttribute("aria-busy", "true");
  previewBootSpinnerEl?.classList.remove("hidden");
  previewBootErrorIconEl?.classList.add("hidden");
  btnPreviewBootReload?.classList.add("hidden");
  previewBootProgressEl?.classList.remove("hidden");

  if (previewBootTitleEl) {
    previewBootTitleEl.textContent = sanitizeBootCopy(title) || "Starting Elixir VM...";
  }
  if (previewBootMetaEl) {
    previewBootMetaEl.textContent = sanitizeBootCopy(meta);
  }
  if (previewBootSubEl) {
    previewBootSubEl.textContent = sanitizeBootCopy(subtitle) || DEFAULT_PREVIEW_BOOT_SUBTITLE;
  }
  if (previewBootProgressEl && previewBootProgressBarEl) {
    if (typeof percent === "number" && Number.isFinite(percent)) {
      const clamped = Math.max(0, Math.min(100, Math.round(percent)));
      previewBootProgressEl.classList.remove("is-indeterminate");
      previewBootProgressEl.setAttribute("aria-valuenow", String(clamped));
      previewBootProgressBarEl.style.width = `${clamped}%`;
    } else {
      previewBootProgressEl.classList.add("is-indeterminate");
      previewBootProgressEl.removeAttribute("aria-valuenow");
      previewBootProgressBarEl.style.width = "";
    }
  }
}

function reportKernelWasmBootProgress(loaded, total, done) {
  if (previewBootPhase !== "loading" || previewBootLockedBySnapshot || vm) return;
  if (done) {
    setPreviewBootState({
      title: "Compiling Elixir VM...",
      meta: "",
      percent: null,
    });
    return;
  }
  const safeLoaded = Math.max(0, Number(loaded) || 0);
  const safeTotal = Math.max(0, Number(total) || 0);
  const clampedLoaded = safeTotal > 0 ? Math.min(safeLoaded, safeTotal) : safeLoaded;
  const pct = safeTotal > 0 ? Math.min(100, Math.round((clampedLoaded / safeTotal) * 100)) : null;
  const meta =
    safeTotal > 0
      ? `${pct}% (${formatBootMb(clampedLoaded)} / ${formatBootMb(safeTotal)})`
      : safeLoaded > 0
        ? formatBootMb(safeLoaded)
        : "";
  setPreviewBootState({
    title: "Downloading Elixir VM...",
    meta,
    percent: pct,
  });
}

function handleKernelBootProgress(p, { isUrlStream = false, isOpfsCache = false } = {}) {
  if (!p || typeof p !== "object") return;
  if (p.stage === "download") {
    const loaded = Number(p.loaded) || 0;
    const total = Number(p.total) || 0;
    const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : null;
    const meta =
      total > 0
        ? `${pct}% (${formatBootMb(loaded)} / ${formatBootMb(total)})`
        : loaded > 0
          ? formatBootMb(loaded)
          : "";
    setPreviewBootState({
      title: p.what === "kernel" ? "Downloading Elixir VM..." : "Downloading VM image...",
      meta,
      percent: pct,
    });
  } else if (p.stage === "compile") {
    setPreviewBootState({
      title: "Compiling Elixir VM...",
      meta: "",
      percent: null,
    });
  } else if (p.stage === "memory" || p.stage === "instantiate") {
    setPreviewBootState({
      title: isUrlStream ? "Downloading VM image..." : "Restoring Phoenix snapshot...",
      meta: isOpfsCache ? "From local cache" : "",
      percent: null,
    });
  } else if (p.stage === "start") {
    setPreviewBootState({
      title: "Starting Phoenix server...",
      meta: "",
      percent: 88,
    });
  }
}

function showPreviewBootError(message, { title = "Could not start Elixir VM" } = {}) {
  clearPreviewBootRevealWaiter();
  resetPreviewBusyOverlay();
  if (!previewBootOverlayEl) return;
  previewBootPhase = "error";
  previewBootOverlayEl.classList.remove("hidden");
  previewBootOverlayEl.classList.add("is-error");
  previewBootOverlayEl.setAttribute("role", "alert");
  previewBootOverlayEl.setAttribute("aria-busy", "false");
  previewBootSpinnerEl?.classList.add("hidden");
  previewBootErrorIconEl?.classList.remove("hidden");
  previewBootProgressEl?.classList.add("hidden");
  btnPreviewBootReload?.classList.remove("hidden");

  if (previewBootTitleEl) {
    previewBootTitleEl.textContent = sanitizeBootCopy(title) || "Could not start Elixir VM";
  }
  if (previewBootMetaEl) {
    previewBootMetaEl.textContent = "";
  }
  if (previewBootSubEl) {
    previewBootSubEl.textContent =
      sanitizeBootCopy(message) || "Could not start the Elixir VM. Tap Reload to try again.";
  }
}

function hidePreviewBootOverlay() {
  clearPreviewBootRevealWaiter();
  previewBootPhase = "hidden";
  if (!previewBootOverlayEl) return;
  previewBootOverlayEl.classList.add("hidden");
  previewBootOverlayEl.classList.remove("is-error");
  previewBootOverlayEl.setAttribute("aria-busy", "false");
}

function armPreviewBootRevealOnLoad(expectedGen) {
  clearPreviewBootRevealWaiter();
  if (!previewFrame || !previewBootOverlayEl) {
    hidePreviewBootOverlay();
    return;
  }
  let settled = false;
  let hardTimer = null;
  const finish = () => {
    if (settled) return;
    settled = true;
    if (hardTimer !== null) {
      clearTimeout(hardTimer);
      hardTimer = null;
    }
    previewFrame.removeEventListener("load", onLoad);
    previewBootRevealCleanup = null;
    if (expectedGen === bootGen) {
      hidePreviewBootOverlay();
    }
  };
  const onLoad = () => {
    if (expectedGen !== bootGen) {
      finish();
      return;
    }
    if (!previewFrame || isPreviewFrameLoadedDocumentBlank()) return;
    finish();
  };
  previewBootRevealCleanup = () => {
    settled = true;
    if (hardTimer !== null) {
      clearTimeout(hardTimer);
      hardTimer = null;
    }
    previewFrame.removeEventListener("load", onLoad);
  };
  previewFrame.addEventListener("load", onLoad);
  hardTimer = setTimeout(finish, 4500);
}

btnPreviewBootReload?.addEventListener("click", () => {
  window.location.reload();
});

let previewParkedForRestart = false;
let previewRevealCleanup = null;
let previewReloadFallbackTimer = null;
let previewBusyPlan = null; // { title: string, steps: string[], activeIndex: number }

function clearPreviewBusyTimers() {
  if (previewReloadFallbackTimer !== null) {
    clearTimeout(previewReloadFallbackTimer);
    previewReloadFallbackTimer = null;
  }
  if (previewRevealCleanup) {
    try {
      previewRevealCleanup();
    } catch {}
    previewRevealCleanup = null;
  }
}

function resetPreviewBusyOverlay() {
  clearPreviewBusyTimers();
  previewParkedForRestart = false;
  previewBusyPlan = null;
  previewBusyOverlayEl?.classList.add("hidden");
}

function formatPreviewBusyDetail(state, detail) {
  const raw = String(detail || "").trim().replace(/\.+$/, "");
  if (raw) return raw;
  if (state === "fetching_deps" || state === "compiling") {
    return "Installing dependencies and compiling";
  }
  if (state === "starting") return "Starting Phoenix server";
  return "Restarting Phoenix server";
}

function createCheckmarkSvgEl() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "13");
  svg.setAttribute("height", "13");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.9");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "preview-busy-check");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", "M3.5 8.4l2.8 2.8L12.5 5");
  svg.appendChild(path);
  return svg;
}

function renderPreviewBusyChecklist(plan) {
  if (!plan || !previewBusyStepsEl) return;
  if (previewBusyTitleEl) {
    previewBusyTitleEl.textContent = plan.title || "Restarting Phoenix server";
  }
  const frag = document.createDocumentFragment();
  const steps = Array.isArray(plan.steps) ? plan.steps : [];
  const activeIdx = typeof plan.activeIndex === "number" ? plan.activeIndex : 0;
  for (let i = 0; i < steps.length; i++) {
    const row = document.createElement("div");
    const statusClass =
      i < activeIdx ? "is-done" : i === activeIdx ? "is-active" : "is-pending";
    row.className = `preview-busy-step ${statusClass}`;

    const iconWrap = document.createElement("span");
    iconWrap.className = "preview-busy-step-icon";
    iconWrap.setAttribute("aria-hidden", "true");
    if (i < activeIdx) {
      iconWrap.appendChild(createCheckmarkSvgEl());
    } else if (i === activeIdx) {
      const spinner = document.createElement("span");
      spinner.className = "preview-busy-spinner";
      iconWrap.appendChild(spinner);
    }

    const labelEl = document.createElement("span");
    labelEl.className = "preview-busy-step-label";
    labelEl.textContent = String(steps[i] || "");

    row.appendChild(iconWrap);
    row.appendChild(labelEl);
    frag.appendChild(row);
  }
  previewBusyStepsEl.replaceChildren(frag);
}

function showPreviewBusyOverlay(planOrLabel, { parkFrame = false } = {}) {
  hidePreviewBootOverlay();
  clearPreviewBusyTimers();
  if (planOrLabel && typeof planOrLabel === "object" && Array.isArray(planOrLabel.steps)) {
    previewBusyPlan = {
      title: String(planOrLabel.title || "Restarting Phoenix server").replace(/\.+$/, ""),
      steps: planOrLabel.steps.map((s) => String(s || "").replace(/\.+$/, "")),
      activeIndex: Math.max(0, Math.min(planOrLabel.steps.length, Number(planOrLabel.activeIndex) || 0)),
    };
  } else {
    const label = String(planOrLabel || "Restarting Phoenix server").replace(/\.+$/, "");
    previewBusyPlan = {
      title: "Restarting Phoenix server",
      steps: [label],
      activeIndex: 0,
    };
  }
  renderPreviewBusyChecklist(previewBusyPlan);
  previewBusyOverlayEl?.classList.remove("hidden");
  if (parkFrame && !previewParkedForRestart && previewFrame) {
    previewParkedForRestart = true;
    // Disconnect the existing LiveView document BEFORE SIGTERM reaches BEAM so it never
    // reconnects into a :terminating application_controller and flashes a 500 error page.
    if (!isPreviewFrameParkedOrUnloaded()) {
      navigatePreviewFrame("about:blank");
    }
  }
}

function advancePreviewBusyPlanForState(state, detail, meta) {
  if (meta && typeof meta === "object" && Array.isArray(meta.steps) && meta.steps.length > 0) {
    showPreviewBusyOverlay(meta, { parkFrame: true });
    return;
  }
  if (previewBusyPlan && previewBusyPlan.steps.length > 1) {
    const steps = previewBusyPlan.steps;
    let nextIdx = previewBusyPlan.activeIndex;
    if (state === "restarting") {
      const idx = steps.findIndex((s, i) => i >= nextIdx && /stop/i.test(s));
      if (idx >= 0) nextIdx = idx;
    } else if (state === "fetching_deps" || state === "compiling") {
      const idx = steps.findIndex((s, i) => i >= nextIdx && /fetch|compile|migrate|recreate/i.test(s));
      if (idx >= 0) nextIdx = idx;
    } else if (state === "starting") {
      const idx = steps.findIndex((s, i) => i >= nextIdx && /start phoenix|restart phoenix|connect/i.test(s));
      nextIdx = idx >= 0 ? idx : steps.length - 1;
    }
    showPreviewBusyOverlay(
      { title: previewBusyPlan.title, steps, activeIndex: nextIdx },
      { parkFrame: true }
    );
    return;
  }
  const cleanDetail = formatPreviewBusyDetail(state, detail);
  if (state === "fetching_deps") {
    showPreviewBusyOverlay(
      {
        title: "Installing dependencies",
        steps: ["Stop Phoenix server", "Fetch and compile dependencies", "Start Phoenix server"],
        activeIndex: 1,
      },
      { parkFrame: true }
    );
  } else {
    showPreviewBusyOverlay(
      {
        title: "Restarting Phoenix server",
        steps: ["Stop Phoenix server", "Start Phoenix server"],
        activeIndex: state === "starting" ? 1 : 0,
      },
      { parkFrame: true }
    );
  }
  void cleanDetail;
}

function revealPreviewAfterRestart({ isError = false } = {}) {
  const wasParked = previewParkedForRestart;
  previewParkedForRestart = false;
  clearPreviewBusyTimers();
  const expectedGen = bootGen;
  if (!wasParked || isError) {
    previewBusyPlan = null;
    previewBusyOverlayEl?.classList.add("hidden");
    if (wasParked && previewFrame && vm) {
      previewReloadFallbackTimer = setTimeout(() => {
        previewReloadFallbackTimer = null;
        if (expectedGen !== bootGen || !vm) return;
        if (isPreviewFrameParkedOrUnloaded()) {
          navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
        }
      }, 60);
    }
    return;
  }

  // Mark every checklist step completed while the fresh Phoenix page loads
  if (previewBusyPlan) {
    previewBusyPlan = { ...previewBusyPlan, activeIndex: previewBusyPlan.steps.length };
    renderPreviewBusyChecklist(previewBusyPlan);
  }

  let settled = false;
  let hardTimer = null;
  const finish = () => {
    if (settled) return;
    settled = true;
    if (hardTimer !== null) {
      clearTimeout(hardTimer);
      hardTimer = null;
    }
    previewFrame?.removeEventListener("load", onLoad);
    previewRevealCleanup = null;
    previewBusyPlan = null;
    previewBusyOverlayEl?.classList.add("hidden");
  };
  const onLoad = () => {
    if (!previewFrame || isPreviewFrameLoadedDocumentBlank()) return;
    finish();
  };
  previewRevealCleanup = () => {
    settled = true;
    if (hardTimer !== null) {
      clearTimeout(hardTimer);
      hardTimer = null;
    }
    previewBusyPlan = null;
    previewFrame?.removeEventListener("load", onLoad);
  };
  previewFrame?.addEventListener("load", onLoad);
  hardTimer = setTimeout(finish, 3000);

  previewReloadFallbackTimer = setTimeout(() => {
    previewReloadFallbackTimer = null;
    if (expectedGen !== bootGen || !vm || !previewFrame) {
      finish();
      return;
    }
    if (isPreviewFrameParkedOrUnloaded()) {
      navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
    }
  }, 60);
}

function handlePhoenixServerState(state, detail = "", meta = null) {
  if (typeof state === "string" && state) {
    phoenixServerState = state;
  }
  if (state === "restarting" || state === "fetching_deps" || state === "compiling" || state === "starting") {
    advancePreviewBusyPlanForState(state, detail, meta);
  } else if (state === "ready") {
    revealPreviewAfterRestart({ isError: false });
  } else if (state === "error") {
    revealPreviewAfterRestart({ isError: true });
  }
  if (!phxServerBadge) return;
  if (state === "ready") {
    phxServerBadge.textContent = "";
    phxServerBadge.className = "mp-inline-status hidden";
    phxServerBadge.title = detail || "Phoenix server running on port 4000";
  } else if (state === "fetching_deps" || state === "compiling") {
    phxServerBadge.textContent = "Building";
    phxServerBadge.className = "mp-inline-status is-building";
    phxServerBadge.title = detail || "Installing dependencies and compiling";
  } else if (state === "restarting" || state === "starting") {
    phxServerBadge.textContent = "Restarting";
    phxServerBadge.className = "mp-inline-status is-busy";
    phxServerBadge.title = detail || "Restarting Phoenix server";
  } else if (state === "error") {
    phxServerBadge.textContent = "Error";
    phxServerBadge.className = "mp-inline-status is-error";
    phxServerBadge.title = detail || "Phoenix server error";
  }
}

function afterPhoenixServerReload(ok, errMsg = "", nifHint = null) {
  if (tidewaveInstance) {
    tidewaveInstance.initialized = false;
    tidewaveInstance.sessionId = null;
  }
  dbViewerInstance?.resetSession();
  if (ok) {
    navigatePreviewFrame(buildGuestFrameUrl(4000, { _t: Date.now() }));
    debuggerLoadedGen = 0;
    if (dock?.isPanelVisible("debugger")) {
      ensureDebuggerLoaded(bootGen);
    }
    if (dbViewerInstance && dock?.isPanelVisible("database")) {
      dbViewerInstance.refresh().catch(() => {});
    }
    clusterManagerInstance?.notifyGuestBeamRestarted?.();
  } else {
    const hint = nifHint || errMsg || "Phoenix restart failed";
    logVm(`[phoenix] ${hint}`);
    if (nifHint) {
      showMixDepsBanner(nifHint, { isError: true });
      addAgentLog("error", nifHint);
    }
  }
}

async function restartPhoenixServerUnlocked({
  fetchDeps = false,
  runMigrations = false,
  needCompile = false,
  skipStop = false,
  openLogs = fetchDeps,
  reason = "",
  skipWaitWorkspaceInit = false,
} = {}) {
  const myGen = bootGen;
  if (!vm || phoenixRestartInFlightGen === myGen) return { ok: false };
  if (!skipWaitWorkspaceInit) {
    try {
      await waitForOpfsWorkspaceReady(myGen);
    } catch {
      return { ok: false };
    }
  }
  if (!vm || myGen !== bootGen || phoenixRestartInFlightGen === myGen) return { ok: false };
  phoenixRestartInFlightGen = myGen;
  disablePhoenixRestartButtons(fetchDeps);
  if (openLogs) {
    focusLogsPanel();
  }
  if (reason) {
    logVm(`[phoenix] ${reason}`);
  }
  setSaveMetric(fetchDeps ? "Running mix deps.get and compiling..." : "Restarting Phoenix...", "pending");
  if (!previewBusyPlan) {
    showPreviewBusyOverlay(
      fetchDeps
        ? {
            title: "Installing dependencies",
            steps: ["Stop Phoenix server", "Fetch and compile dependencies", "Start Phoenix server"],
            activeIndex: 0,
          }
        : {
            title: "Restarting Phoenix server",
            steps: ["Stop Phoenix server", "Start Phoenix server"],
            activeIndex: skipStop ? 1 : 0,
          },
      { parkFrame: true }
    );
  }
  try {
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen) return { ok: false };
    const res = await wdb.restartPhoenix({
      fetchDeps,
      runMigrations: Boolean(runMigrations),
      needCompile: Boolean(needCompile || fetchDeps),
      skipStop: Boolean(skipStop),
      onOutput: (chunk) => appendStreamingVmLog(chunk),
    });
    flushStreamingVmLog();
    if (myGen !== bootGen) return { ok: false };
    if (res.ok) {
      hideMixDepsBanner();
      setSaveMetric(`Phoenix ready (${res.ms} ms)`, "ok");
    } else {
      setSaveMetric(res.nifHint || res.error || "Phoenix restart failed", "err");
    }
    afterPhoenixServerReload(res.ok, res.error, res.nifHint);
    wdb.inspectDatabase().catch(() => {});
    return res;
  } catch (err) {
    flushStreamingVmLog();
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return { ok: false };
    const msg = err?.message || String(err);
    logVm(`[phoenix] Restart failed (${msg})`);
    setSaveMetric(msg, "err");
    revealPreviewAfterRestart({ isError: true });
    return { ok: false, error: msg };
  } finally {
    if (phoenixRestartInFlightGen === myGen) {
      phoenixRestartInFlightGen = 0;
      if (!queuedPhoenixRestart) {
        resetPhoenixRestartButtons();
      }
    }
  }
}

function restartPhoenixServer(opts = {}) {
  const reqBootGen = bootGen;
  if (queuedPhoenixRestart && queuedPhoenixRestart.reqBootGen === reqBootGen) {
    queuedPhoenixRestart.opts.fetchDeps = Boolean(queuedPhoenixRestart.opts.fetchDeps || opts.fetchDeps);
    queuedPhoenixRestart.opts.runMigrations = Boolean(
      queuedPhoenixRestart.opts.runMigrations || opts.runMigrations
    );
    queuedPhoenixRestart.opts.needCompile = Boolean(
      queuedPhoenixRestart.opts.needCompile || opts.needCompile
    );
    queuedPhoenixRestart.opts.openLogs = Boolean(queuedPhoenixRestart.opts.openLogs || opts.openLogs);
    queuedPhoenixRestart.opts.skipStop = Boolean(queuedPhoenixRestart.opts.skipStop && opts.skipStop);
    queuedPhoenixRestart.opts.skipWaitWorkspaceInit = Boolean(
      queuedPhoenixRestart.opts.skipWaitWorkspaceInit && opts.skipWaitWorkspaceInit
    );
    if (opts.reason && !queuedPhoenixRestart.opts.reason) {
      queuedPhoenixRestart.opts.reason = opts.reason;
    }
    disablePhoenixRestartButtons(queuedPhoenixRestart.opts.fetchDeps);
    return queuedPhoenixRestart.promise;
  }
  const mergedOpts = { ...opts };
  disablePhoenixRestartButtons(Boolean(mergedOpts.fetchDeps));
  const entry = { opts: mergedOpts, reqBootGen, promise: null };
  queuedPhoenixRestart = entry;
  entry.promise = runWorkspaceExclusive("phoenix_restart", async () => {
    if (queuedPhoenixRestart === entry) {
      queuedPhoenixRestart = null;
    }
    if (bootGen !== reqBootGen) {
      if (!queuedPhoenixRestart && phoenixRestartInFlightGen === 0) {
        resetPhoenixRestartButtons();
      }
      return { ok: false, aborted: true };
    }
    try {
      return await restartPhoenixServerUnlocked(entry.opts);
    } finally {
      if (!queuedPhoenixRestart && phoenixRestartInFlightGen === 0) {
        resetPhoenixRestartButtons();
      }
    }
  });
  return entry.promise;
}

btnMixInstallRestart?.addEventListener("click", () => {
  void restartPhoenixServer({ fetchDeps: true, needCompile: true, openLogs: true });
});
btnMixBannerDismiss?.addEventListener("click", hideMixDepsBanner);
btnRestartServer?.addEventListener("click", () => {
  void restartPhoenixServer({ fetchDeps: false, needCompile: true, openLogs: false });
});
btnMpRestartPhoenix?.addEventListener("click", () => {
  setMachinePopoverOpen(false);
  void restartPhoenixServer({ fetchDeps: false, needCompile: true, openLogs: true });
});

// ---- Machine Control Database, Engine Switcher & Obsidian DB Modals ----

let lastDbInfo = {
  engine: "sqlite",
  dbName: "example_task_board_dev",
  pathOrHost: "",
  sizeBytes: 0,
  exists: false,
  postgresRunning: false,
  postgresAvailable: false,
  opfsMounted: false,
  manualPostgresMode: false,
  remoteClusterPg: null,
};
let pgActionInFlightGen = 0;
let dbActionInFlightGen = 0;
let dbStatusOverride = null; // { text, kind: "busy" | "error", title? }
let dbCopyConfigTimer = null;
let cachedDbConfigSnippet = "";
let cachedDbConfigSnippetKey = "";
let dbConfigSnippetPrefetchPromise = null;
let pendingDbConfirmCallback = null;
let pendingDbConfirmContext = null; // { expectedGen, expectedDbName, expectedEngine }
let pendingDbResetContext = null; // { expectedGen, expectedDbName, expectedEngine }

const MODAL_FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
const modalPrevFocus = new WeakMap();

function getVisibleFocusableElements(modalEl) {
  if (!modalEl) return [];
  return Array.from(modalEl.querySelectorAll(MODAL_FOCUSABLE_SELECTOR)).filter((el) => {
    if (!(el instanceof HTMLElement)) return false;
    if (el.closest(".hidden")) return false;
    if (el.getAttribute("aria-hidden") === "true") return false;
    if (el.offsetParent === null && getComputedStyle(el).position !== "fixed") return false;
    return true;
  });
}

function recordModalReturnFocus(modalEl) {
  if (!modalEl) return;
  const active = document.activeElement;
  if (active instanceof HTMLElement && !modalEl.contains(active)) {
    const target =
      machinePopoverEl && machinePopoverEl.contains(active) && btnMachineControl
        ? btnMachineControl
        : active;
    modalPrevFocus.set(modalEl, target);
  }
}

function restoreModalReturnFocus(modalEl, { restore = true, keep = false } = {}) {
  if (!modalEl) return;
  const prev = modalPrevFocus.get(modalEl);
  if (!keep) {
    modalPrevFocus.delete(modalEl);
  }
  if (
    restore &&
    prev &&
    prev.isConnected &&
    typeof prev.focus === "function" &&
    !prev.closest(".hidden") &&
    prev.getAttribute("aria-hidden") !== "true"
  ) {
    try {
      prev.focus();
    } catch {}
  }
}

function trapModalTabKey(ev, modalEl) {
  if (ev.key !== "Tab" || !modalEl || modalEl.classList.contains("hidden")) return false;
  const focusables = getVisibleFocusableElements(modalEl);
  if (focusables.length === 0) {
    ev.preventDefault();
    return true;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (ev.shiftKey) {
    if (!modalEl.contains(active) || active === first) {
      ev.preventDefault();
      last.focus();
    }
  } else if (!modalEl.contains(active) || active === last) {
    ev.preventDefault();
    first.focus();
  }
  return true;
}

function getDbConfigCacheKey() {
  return `${bootGen}:${lastDbInfo.dbName || ""}:${lastDbInfo.engine || ""}:${lastDbInfo.manualPostgresMode ? 1 : 0}`;
}

function clearCachedDbConfigSnippet() {
  cachedDbConfigSnippet = "";
  cachedDbConfigSnippetKey = "";
  dbConfigSnippetPrefetchPromise = null;
}

function prefetchDbConfigSnippet(force = false) {
  const myGen = bootGen;
  if (!vm || !workspaceDbInstance || myGen <= 0) return null;
  const key = getDbConfigCacheKey();
  if (!force && cachedDbConfigSnippet && cachedDbConfigSnippetKey === key) {
    return Promise.resolve(cachedDbConfigSnippet);
  }
  if (dbConfigSnippetPrefetchPromise && !force) {
    return dbConfigSnippetPrefetchPromise;
  }
  let p = null;
  p = (async () => {
    try {
      const wdb = await getWorkspaceDb(myGen, vm);
      if (myGen !== bootGen) return "";
      const res = await wdb.getDatabaseConfigSnippet();
      if (myGen !== bootGen) return "";
      const snippet = typeof res?.snippet === "string" ? res.snippet : "";
      if (snippet) {
        cachedDbConfigSnippet = snippet;
        cachedDbConfigSnippetKey = getDbConfigCacheKey();
      }
      return snippet;
    } catch {
      return "";
    } finally {
      if (p && dbConfigSnippetPrefetchPromise === p) {
        dbConfigSnippetPrefetchPromise = null;
      }
    }
  })();
  dbConfigSnippetPrefetchPromise = p;
  return p;
}

function copyTextWithTextareaFallback(text) {
  if (typeof document === "undefined" || !document.body) return false;
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  let ok = false;
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    ok = Boolean(document.execCommand && document.execCommand("copy"));
  } catch {
    ok = false;
  } finally {
    ta.remove();
  }
  return ok;
}

function captureDbModalContext() {
  return {
    expectedGen: bootGen,
    expectedDbName: lastDbInfo.dbName,
    expectedEngine: lastDbInfo.engine,
  };
}

function isDbModalContextStillValid(ctx) {
  if (!ctx) return false;
  return (
    ctx.expectedGen === bootGen &&
    ctx.expectedDbName === lastDbInfo.dbName &&
    ctx.expectedEngine === lastDbInfo.engine
  );
}

function isDbResetModalOpen() {
  return Boolean(dbResetModal && !dbResetModal.classList.contains("hidden"));
}

function closeDbResetModal({ restoreFocus = true, keepReturnFocus = false } = {}) {
  const wasOpen = isDbResetModalOpen();
  pendingDbResetContext = null;
  dbResetModal?.classList.add("hidden");
  if (wasOpen || !keepReturnFocus) {
    restoreModalReturnFocus(dbResetModal, { restore: wasOpen && restoreFocus, keep: keepReturnFocus });
  }
}

function openDbResetModal() {
  if (!vm || dbActionInFlightGen === bootGen || pgActionInFlightGen === bootGen) return;
  if (isDbResetModalOpen()) {
    closeDbResetModal({ restoreFocus: false, keepReturnFocus: true });
  }
  recordModalReturnFocus(dbResetModal);
  closeAllDropdowns();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  pendingDbResetContext = captureDbModalContext();
  const dbName = lastDbInfo.dbName || "active database";
  if (dbResetScopeEl) {
    dbResetScopeEl.textContent = `Only affects ${dbName} in this project. Other projects and databases stay untouched.`;
  }
  dbResetModal?.classList.remove("hidden");
  btnDbResetCancel?.focus();
}

function isDbConfirmModalOpen() {
  return Boolean(dbConfirmModal && !dbConfirmModal.classList.contains("hidden"));
}

function closeDbConfirmModal({ restoreFocus = true, keepReturnFocus = false } = {}) {
  const wasOpen = isDbConfirmModalOpen();
  pendingDbConfirmCallback = null;
  pendingDbConfirmContext = null;
  dbConfirmModal?.classList.add("hidden");
  if (wasOpen || !keepReturnFocus) {
    restoreModalReturnFocus(dbConfirmModal, { restore: wasOpen && restoreFocus, keep: keepReturnFocus });
  }
}

function openDbConfirmModal({ title, body, confirmLabel = "Confirm", danger = false, onConfirm } = {}) {
  if (isDbConfirmModalOpen()) {
    closeDbConfirmModal({ restoreFocus: false, keepReturnFocus: true });
  }
  recordModalReturnFocus(dbConfirmModal);
  closeAllDropdowns();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  pendingDbConfirmCallback = typeof onConfirm === "function" ? onConfirm : null;
  pendingDbConfirmContext = captureDbModalContext();
  if (dbConfirmTitleEl) dbConfirmTitleEl.textContent = title || "Confirm action";
  if (dbConfirmBodyEl) dbConfirmBodyEl.textContent = body || "";
  if (btnDbConfirmOk) {
    btnDbConfirmOk.textContent = confirmLabel;
    btnDbConfirmOk.className = danger ? "btn danger" : "btn primary";
  }
  dbConfirmModal?.classList.remove("hidden");
  btnDbConfirmCancel?.focus();
}

btnDbResetClose?.addEventListener("click", () => closeDbResetModal());
btnDbResetCancel?.addEventListener("click", () => closeDbResetModal());
dbResetModal?.addEventListener("click", (ev) => {
  if (ev.target === dbResetModal) closeDbResetModal();
});
btnDbResetMigrate?.addEventListener("click", () => {
  const ctx = pendingDbResetContext;
  closeDbResetModal();
  if (!isDbModalContextStillValid(ctx)) {
    setSaveMetric("Workspace changed, action canceled", "pending");
    return;
  }
  void executeResetDatabase("migrate");
});
btnDbResetEmpty?.addEventListener("click", () => {
  const ctx = pendingDbResetContext;
  closeDbResetModal();
  if (!isDbModalContextStillValid(ctx)) {
    setSaveMetric("Workspace changed, action canceled", "pending");
    return;
  }
  void executeResetDatabase("empty");
});

btnDbConfirmClose?.addEventListener("click", () => closeDbConfirmModal());
btnDbConfirmCancel?.addEventListener("click", () => closeDbConfirmModal());
dbConfirmModal?.addEventListener("click", (ev) => {
  if (ev.target === dbConfirmModal) closeDbConfirmModal();
});
btnDbConfirmOk?.addEventListener("click", () => {
  const cb = pendingDbConfirmCallback;
  const ctx = pendingDbConfirmContext;
  closeDbConfirmModal();
  if (!isDbModalContextStillValid(ctx)) {
    setSaveMetric("Workspace changed, action canceled", "pending");
    return;
  }
  if (cb) void cb();
});

function renderMachineDbStatus(info = lastDbInfo) {
  if (info && typeof info === "object") {
    lastDbInfo = { ...lastDbInfo, ...info };
    if (typeof info.opfsMounted === "boolean" && vm && !info.opfsMounted) {
      opfsMountedInVm = false;
      syncStorageBadge();
    }
    if (
      !sandboxStorageLocked &&
      opfsWorkspaceInitDone &&
      opfsMountedInVm &&
      !info.remoteClusterPg &&
      (info.engine === "postgres" || info.engine === "sqlite")
    ) {
      writePref("phx_poc_last_db_engine", info.engine);
    }
  }
  const pgRun = Boolean(lastDbInfo.postgresRunning);
  const pgAvail = Boolean(lastDbInfo.postgresAvailable);
  const isRemotePg = Boolean(
    lastDbInfo.remoteClusterPg && lastDbInfo.remoteClusterPg.active !== false
  );
  const isPgEngine = lastDbInfo.engine === "postgres";
  const isManualPg = Boolean(lastDbInfo.manualPostgresMode && !isPgEngine);
  const pgVisible = isRemotePg || isPgEngine || isManualPg || pgRun;
  const showStopManualPg = Boolean(!isRemotePg && !isPgEngine && (isManualPg || pgRun));
  const pgBusy = bootGen > 0 && pgActionInFlightGen === bootGen;
  const dbBusy = bootGen > 0 && dbActionInFlightGen === bootGen;
  const anyBusy = pgBusy || dbBusy;
  const canUsePg = pgAvail || pgRun || Boolean(getPostgresConfig()?.url);
  const remotePgTip = "Connected to cluster PostgreSQL 17 (managed by control node)";

  // Keep SQLite active in segmented control during manual Postgres mode so Inspect/Download/Reset/Delete stay honest
  if (btnDbSqlite) {
    btnDbSqlite.classList.toggle("active", !isPgEngine && !isRemotePg);
    btnDbSqlite.setAttribute("aria-checked", !isPgEngine && !isRemotePg ? "true" : "false");
    btnDbSqlite.disabled = anyBusy || isRemotePg;
    btnDbSqlite.title = isRemotePg ? remotePgTip : "Switch project database to SQLite";
  }
  if (btnDbPostgres) {
    btnDbPostgres.classList.toggle("active", isPgEngine || isRemotePg);
    btnDbPostgres.setAttribute("aria-checked", isPgEngine || isRemotePg ? "true" : "false");
    btnDbPostgres.disabled = anyBusy || isRemotePg || !canUsePg;
    btnDbPostgres.title = isRemotePg
      ? remotePgTip
      : !canUsePg
        ? "PostgreSQL 17 image is not included in this build"
        : "Switch project database to PostgreSQL 17";
  }
  if (dbStatusTextEl) {
    if (dbStatusOverride?.text) {
      dbStatusTextEl.textContent = dbStatusOverride.text;
      dbStatusTextEl.className = `mp-inline-status ${dbStatusOverride.kind === "error" ? "is-error" : "is-busy"}`;
      dbStatusTextEl.title = dbStatusOverride.title || dbStatusOverride.text;
    } else {
      dbStatusTextEl.textContent = "";
      dbStatusTextEl.className = "mp-inline-status hidden";
      dbStatusTextEl.title = "";
    }
  }
  if (mpDbProgressEl && mpDbProgressTextEl) {
    const showStep = Boolean(anyBusy && dbStatusOverride?.step);
    mpDbProgressEl.classList.toggle("hidden", !showStep);
    if (showStep) {
      mpDbProgressTextEl.textContent = dbStatusOverride.step;
      mpDbProgressTextEl.title = dbStatusOverride.step;
    }
  }
  if (btnStopManualPg) {
    btnStopManualPg.classList.toggle("hidden", anyBusy || !showStopManualPg);
    btnStopManualPg.disabled = anyBusy;
  }
  if (btnCopyDbConfig) {
    btnCopyDbConfig.classList.toggle("hidden", anyBusy || !pgVisible);
    btnCopyDbConfig.disabled = anyBusy;
  }
  if (mpDbNameEl) {
    mpDbNameEl.textContent = lastDbInfo.dbName || "demo_dev";
    mpDbNameEl.title = lastDbInfo.pathOrHost || lastDbInfo.dbName || "";
  }
  if (mpDbPortEl) {
    const pgPortLabel = lastDbInfo.remoteClusterPg?.port || 5432;
    mpDbPortEl.textContent = String(pgPortLabel);
    mpDbPortEl.title = `127.0.0.1:${pgPortLabel}`;
    mpDbPortEl.classList.toggle("hidden", !pgVisible);
  }
  if (mpDbSizeEl) {
    mpDbSizeEl.textContent = lastDbInfo.exists ? formatByteSize(lastDbInfo.sizeBytes) : "Empty";
  }
  if (mpDbManualNoteEl) {
    mpDbManualNoteEl.classList.toggle("hidden", !isManualPg);
  }
  if (btnMpDbDownload) {
    btnMpDbDownload.disabled = anyBusy || isRemotePg || !lastDbInfo.exists;
    btnMpDbDownload.title = isRemotePg ? remotePgTip : "Download active database file";
  }
  if (btnMpDbReset) {
    btnMpDbReset.disabled = anyBusy || isRemotePg;
    btnMpDbReset.title = isRemotePg ? remotePgTip : "Reset active database";
  }
  if (btnMpDbDelete) {
    btnMpDbDelete.disabled = anyBusy || isRemotePg || !lastDbInfo.exists;
    btnMpDbDelete.title = isRemotePg ? remotePgTip : "Delete active database";
  }
  if (mpPortsRowEl) {
    const pgPortLabel = lastDbInfo.remoteClusterPg?.port || 5432;
    mpPortsRowEl.textContent = pgVisible
      ? `App 4000, Debugger 4007, Postgres ${pgPortLabel}`
      : "App 4000, Debugger 4007";
  }
  if (pgVisible && vm && workspaceDbInstance && !anyBusy) {
    void prefetchDbConfigSnippet();
  } else if (!pgVisible) {
    clearCachedDbConfigSnippet();
  }
  clusterConsoleInstance?.updateDbInfo?.(buildClusterDbInfo());
  envPanelInstance?.updateState();
}

function buildClusterDbInfo() {
  const pgRun = Boolean(lastDbInfo.postgresRunning);
  const pgAvail = Boolean(lastDbInfo.postgresAvailable);
  const anyBusy =
    bootGen > 0 && (pgActionInFlightGen === bootGen || dbActionInFlightGen === bootGen);
  const remotePg = workspaceDbInstance?.getRemoteClusterPg?.() || lastDbInfo.remoteClusterPg || null;
  return {
    engine: lastDbInfo.engine || "sqlite",
    dbName: remotePg?.dbName || lastDbInfo.dbName || "demo_dev",
    pathOrHost: lastDbInfo.pathOrHost || "",
    postgresRunning: pgRun,
    canUsePostgres: Boolean(pgAvail || pgRun || getPostgresConfig()?.url),
    busy: anyBusy,
    remoteClusterPg: remotePg,
  };
}

function syncWorkspaceChangedFilesToEditor(changedFiles) {
  const skippedDirtyPaths = [];
  if (Array.isArray(changedFiles) && workbenchInstance?.syncExternalFile) {
    const dirtyNow = new Set(
      getDirtyEditorFiles()
        .map((item) => (typeof item === "string" ? item : item?.path))
        .filter(Boolean)
        .map((p) => p.replace(/^\/+/, ""))
    );
    for (const entry of changedFiles) {
      if (entry && typeof entry.path === "string" && typeof entry.content === "string") {
        const cleanPath = entry.path.replace(/^\/+/, "");
        if (dirtyNow.has(cleanPath)) {
          skippedDirtyPaths.push(cleanPath);
          continue;
        }
        workbenchInstance.syncExternalFile(cleanPath, entry.content);
      }
    }
  }
  return skippedDirtyPaths;
}

async function flushDirtyEditorFiles() {
  if (!workbenchInstance || typeof workbenchInstance.savePath !== "function") {
    return { ok: true, failedPaths: [] };
  }
  const dirty = getDirtyEditorFiles();
  if (!Array.isArray(dirty) || dirty.length === 0) {
    return { ok: true, failedPaths: [] };
  }
  const failedPaths = [];
  for (const item of dirty) {
    const p = typeof item === "string" ? item : item?.path;
    if (!p) continue;
    try {
      await workbenchInstance.savePath(p);
    } catch {
      failedPaths.push(p);
    }
  }
  return { ok: failedPaths.length === 0, failedPaths };
}

async function handleSwitchDatabaseEngine(targetEngine) {
  const myGen = bootGen;
  if (!vm || pgActionInFlightGen === myGen || dbActionInFlightGen === myGen) return;
  const wasManualPg = Boolean(lastDbInfo.manualPostgresMode);
  const activeProjEngine = workspaceDbInstance?.getActiveProject?.()?.dbEngine || lastDbInfo.engine;
  const isPureManualPgStop = Boolean(
    targetEngine === "sqlite" &&
      activeProjEngine !== "postgres" &&
      (wasManualPg || lastDbInfo.postgresRunning)
  );
  pgActionInFlightGen = myGen;
  const setSwitchStep = (stepText) => {
    if (myGen !== bootGen || pgActionInFlightGen !== myGen) return;
    dbStatusOverride = {
      text: isPureManualPgStop ? "Stopping" : "Switching",
      step: stepText,
      kind: "busy",
    };
    renderMachineDbStatus();
    setSaveMetric(stepText, "pending");
  };
  setSwitchStep(
    targetEngine === "postgres"
      ? "Preparing PostgreSQL 17"
      : isPureManualPgStop
        ? "Stopping PostgreSQL 17"
        : "Preparing SQLite"
  );
  try {
    if (!isPureManualPgStop) {
      const dirtyBefore = getDirtyEditorFiles();
      if (Array.isArray(dirtyBefore) && dirtyBefore.length > 0) {
        setSwitchStep("Saving open files");
      }
      const flushRes = await flushDirtyEditorFiles();
      if (myGen !== bootGen) return;
      if (!flushRes.ok) {
        const msg = "Save failed before switch, fix or save open files first";
        logVm(`[database] ${msg} (${flushRes.failedPaths.join(", ")})`);
        setSaveMetric(msg, "err");
        dbStatusOverride = { text: "Error", kind: "error", title: msg };
        return;
      }
    }
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen) return;
    maybeCheckStoragePressureBeforeSync();
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen) return;
    const res = await wdb.switchDatabaseEngine(targetEngine, {
      onOutput: (chunk) => appendStreamingVmLog(chunk),
      onStep: (stepText) => setSwitchStep(stepText),
    });
    flushStreamingVmLog();
    if (myGen !== bootGen) return;
    if (res?.ok !== false) {
      void onRealUserPersistAction();
    }

    const skippedDirtyPaths = syncWorkspaceChangedFilesToEditor(res?.changedFiles);

    if (res?.ok !== false) {
      writePref("phx_pg_pref", targetEngine === "postgres" ? "1" : "0");
      refreshProjectMenuOptions();
    }
    dbStatusOverride = null;
    clearCachedDbConfigSnippet();
    if (res?.db) renderMachineDbStatus(res.db);
    if (res?.ok !== false) {
      if (targetEngine === "postgres") {
        clusterCtrlPgAutoShareKey = "";
        clusterManagerInstance?.setLocalPgProvider?.({
          active: true,
          dbName: res?.db?.dbName || lastDbInfo.dbName || "demo_dev",
        });
      } else if (targetEngine === "sqlite") {
        clusterCtrlPgAutoShareKey = "";
        clusterManagerInstance?.setLocalPgProvider?.({ active: false });
      }
    }
    if (typeof res?.configSnippet === "string" && res.configSnippet && targetEngine === "postgres") {
      cachedDbConfigSnippet = res.configSnippet;
      cachedDbConfigSnippetKey = getDbConfigCacheKey();
    }

    if (res?.switched || res?.restart) {
      afterPhoenixServerReload(res.ok !== false, res.restart?.error, res.restart?.nifHint);
    } else {
      dbViewerInstance?.resetSession();
    }
    if (dbViewerInstance) {
      dbViewerInstance.refresh().catch(() => {});
    }

    if (skippedDirtyPaths.length > 0) {
      logVm(`[database] Kept unsaved editor edits for ${skippedDirtyPaths.join(", ")}`);
    }

    if (targetEngine === "postgres") {
      if (res?.manualRequired) {
        setSaveMetric("PostgreSQL 17 running on 127.0.0.1:5432", "ok");
      } else if (res?.ok === false) {
        setSaveMetric(res?.restart?.error || res?.reason || "Switch to PostgreSQL 17 failed", "err");
      } else if (skippedDirtyPaths.length > 0) {
        setSaveMetric(`Switched to PostgreSQL 17, kept unsaved edits in ${skippedDirtyPaths.join(", ")}`, "pending");
      } else {
        setSaveMetric("Switched to PostgreSQL 17", "ok");
      }
    } else if (res?.ok === false) {
      setSaveMetric(res?.restart?.error || res?.reason || "Switch to SQLite failed", "err");
    } else if (skippedDirtyPaths.length > 0) {
      setSaveMetric(`Switched to SQLite, kept unsaved edits in ${skippedDirtyPaths.join(", ")}`, "pending");
    } else {
      setSaveMetric(isPureManualPgStop && !res?.switched ? "PostgreSQL 17 stopped" : "Switched to SQLite", "ok");
    }
  } catch (err) {
    flushStreamingVmLog();
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
    const msg = err?.message || String(err);
    logVm(`[database] ${msg}`);
    setSaveMetric(msg, "err");
    dbStatusOverride = { text: "Error", kind: "error", title: msg };
  } finally {
    if (pgActionInFlightGen === myGen) {
      pgActionInFlightGen = 0;
      if (dbStatusOverride?.kind !== "error") {
        dbStatusOverride = null;
      }
      renderMachineDbStatus();
    }
  }
}

async function handleDownloadDatabase() {
  const myGen = bootGen;
  if (!vm || dbActionInFlightGen === myGen || pgActionInFlightGen === myGen) return;
  dbActionInFlightGen = myGen;
  renderMachineDbStatus();
  try {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen) return;
    const [wdb, exp] = await Promise.all([getWorkspaceDb(myGen, vm), getExportImport()]);
    if (myGen !== bootGen) return;
    const { bytes, filename, mime } = await wdb.downloadDatabase();
    if (myGen !== bootGen) return;
    exp.triggerDownload(new Blob([bytes], { type: mime }), filename);
    setSaveMetric(`Downloaded ${filename} (${formatByteSize(bytes.byteLength)})`, "ok");
    logVm(`[db] Downloaded ${filename} (${formatByteSize(bytes.byteLength)})`);
  } catch (err) {
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
    const msg = err?.message || String(err);
    setSaveMetric(msg, "err");
    logVm(`[db] Download failed (${msg})`);
  } finally {
    if (dbActionInFlightGen === myGen) {
      dbActionInFlightGen = 0;
      renderMachineDbStatus();
    }
  }
}

function handleResetDatabase() {
  openDbResetModal();
}

async function executeResetDatabase(mode = "migrate") {
  const myGen = bootGen;
  if (!vm || dbActionInFlightGen === myGen || pgActionInFlightGen === myGen) return;
  dbActionInFlightGen = myGen;
  const setResetStep = (stepText) => {
    if (myGen !== bootGen || dbActionInFlightGen !== myGen) return;
    dbStatusOverride = { text: "Resetting", step: stepText, kind: "busy" };
    renderMachineDbStatus();
    setSaveMetric(stepText, "pending");
  };
  setResetStep(mode === "empty" ? "Preparing empty database" : "Preparing database reset");
  try {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen) return;
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen) return;
    const res = await wdb.resetDatabase({
      mode,
      onOutput: (chunk) => appendStreamingVmLog(chunk),
      onStep: (stepText) => setResetStep(stepText),
    });
    flushStreamingVmLog();
    if (myGen !== bootGen) return;
    dbStatusOverride = null;
    if (res.db) renderMachineDbStatus(res.db);
    afterPhoenixServerReload(res.ok, res.restart?.error, res.restart?.nifHint);
    if (dbViewerInstance) {
      dbViewerInstance.refresh().catch(() => {});
    }
    setSaveMetric(
      res.ok
        ? mode === "empty"
          ? "Database reset to empty"
          : "Database reset and migrated"
        : "Database reset finished with error",
      res.ok ? "ok" : "err"
    );
  } catch (err) {
    flushStreamingVmLog();
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
    const msg = err?.message || String(err);
    setSaveMetric(msg, "err");
    logVm(`[db] Reset failed (${msg})`);
    dbStatusOverride = { text: "Error", kind: "error", title: msg };
  } finally {
    if (dbActionInFlightGen === myGen) {
      dbActionInFlightGen = 0;
      if (dbStatusOverride?.kind !== "error") dbStatusOverride = null;
      renderMachineDbStatus();
    }
  }
}

async function executeDeleteDatabase() {
  const myGen = bootGen;
  if (!vm || dbActionInFlightGen === myGen || pgActionInFlightGen === myGen) return;
  dbActionInFlightGen = myGen;
  dbStatusOverride = { text: "Deleting", step: "Deleting database", kind: "busy" };
  renderMachineDbStatus();
  try {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen) return;
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen) return;
    const res = await wdb.deleteDatabase();
    if (myGen !== bootGen) return;
    dbStatusOverride = null;
    if (res.db) renderMachineDbStatus(res.db);
    dbViewerInstance?.resetSession();
    if (dbViewerInstance) {
      dbViewerInstance.refresh().catch(() => {});
    }
    setSaveMetric("Database deleted", "ok");
  } catch (err) {
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
    const msg = err?.message || String(err);
    setSaveMetric(msg, "err");
    logVm(`[db] Delete failed (${msg})`);
    dbStatusOverride = { text: "Error", kind: "error", title: msg };
  } finally {
    if (dbActionInFlightGen === myGen) {
      dbActionInFlightGen = 0;
      if (dbStatusOverride?.kind !== "error") dbStatusOverride = null;
      renderMachineDbStatus();
    }
  }
}

function handleDeleteDatabase() {
  if (!vm || dbActionInFlightGen === bootGen || pgActionInFlightGen === bootGen) return;
  const dbName = lastDbInfo.dbName || "active database";
  openDbConfirmModal({
    title: "Delete database",
    body: `Delete ${dbName} from this project. Other projects and databases stay untouched. You can recreate it later with Reset.`,
    confirmLabel: "Delete database",
    danger: true,
    onConfirm: () => executeDeleteDatabase(),
  });
}

btnDbPostgres?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  if (btnDbPostgres.disabled || !vm) return;
  if (lastDbInfo.engine === "postgres" && lastDbInfo.postgresRunning) return;
  if (lastDbInfo.manualPostgresMode && lastDbInfo.postgresRunning) return;
  void handleSwitchDatabaseEngine("postgres");
});

btnDbSqlite?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  if (btnDbSqlite.disabled || !vm) return;
  const activeProjEngine = workspaceDbInstance?.getActiveProject?.()?.dbEngine || lastDbInfo.engine;
  if (activeProjEngine !== "postgres" && !lastDbInfo.manualPostgresMode && !lastDbInfo.postgresRunning) {
    return;
  }
  if (activeProjEngine === "postgres") {
    const dbName = lastDbInfo.dbName || "this project";
    const persistenceNote = isPersistentOpfsActive()
      ? "Your PostgreSQL data stays saved in browser storage."
      : "This temporary session will not persist after closing the tab.";
    openDbConfirmModal({
      title: "Switch to SQLite",
      body: `Switch ${dbName} back to SQLite. ${persistenceNote}`,
      confirmLabel: "Switch to SQLite",
      danger: false,
      onConfirm: () => handleSwitchDatabaseEngine("sqlite"),
    });
  } else {
    void handleSwitchDatabaseEngine("sqlite");
  }
});

btnStopManualPg?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  if (btnStopManualPg.disabled || !vm) return;
  if (!lastDbInfo.manualPostgresMode && !lastDbInfo.postgresRunning) return;
  void handleSwitchDatabaseEngine("sqlite");
});

btnCopyDbConfig?.addEventListener("click", (ev) => {
  ev.stopPropagation();
  const myGen = bootGen;
  if (!vm || btnCopyDbConfig.disabled) return;

  const currentKey = getDbConfigCacheKey();
  const syncSnippet =
    cachedDbConfigSnippet && cachedDbConfigSnippetKey === currentKey ? cachedDbConfigSnippet : "";

  const fetchLatestSnippet = async () => {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen) return "";
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen) return "";
    const res = await wdb.getDatabaseConfigSnippet();
    if (myGen !== bootGen) return "";
    const snippet = typeof res?.snippet === "string" ? res.snippet : "";
    if (snippet) {
      cachedDbConfigSnippet = snippet;
      cachedDbConfigSnippetKey = getDbConfigCacheKey();
    }
    return snippet;
  };

  const finishCopyUi = (copied, errMsg = "") => {
    if (myGen !== bootGen) return;
    if (!copied) {
      setSaveMetric(errMsg || "Clipboard unavailable", "err");
      if (errMsg) logVm(`[db] Copy dev.exs failed (${errMsg})`);
      return;
    }
    if (dbCopyConfigTimer !== null) {
      clearTimeout(dbCopyConfigTimer);
      dbCopyConfigTimer = null;
    }
    btnCopyDbConfig.textContent = "Copied";
    dbCopyConfigTimer = setTimeout(() => {
      dbCopyConfigTimer = null;
      if (btnCopyDbConfig) btnCopyDbConfig.textContent = "Copy dev.exs";
    }, 1500);
  };

  // Path 1: Copy synchronously inside click gesture from cached snippet (Safari + Chromium safe)
  if (syncSnippet) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      let writePromise = null;
      try {
        writePromise = navigator.clipboard.writeText(syncSnippet);
      } catch {
        writePromise = null;
      }
      if (writePromise) {
        void writePromise
          .then(() => {
            finishCopyUi(true);
          })
          .catch(() => {
            const copied = copyTextWithTextareaFallback(syncSnippet);
            finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
          });
        return;
      }
    }
    const copied = copyTextWithTextareaFallback(syncSnippet);
    finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
    return;
  }

  // Path 2: Cache cold -> pass Promise<Blob> via ClipboardItem synchronously inside click gesture
  if (
    typeof ClipboardItem === "function" &&
    navigator.clipboard &&
    typeof navigator.clipboard.write === "function"
  ) {
    let resolvedSnippet = "";
    const blobPromise = fetchLatestSnippet().then((snippet) => {
      resolvedSnippet = snippet;
      if (!snippet) throw new Error("Clipboard unavailable");
      return new Blob([snippet], { type: "text/plain" });
    });
    blobPromise.catch(() => {});
    let writePromise = null;
    try {
      const item = new ClipboardItem({ "text/plain": blobPromise });
      writePromise = navigator.clipboard.write([item]);
    } catch {
      writePromise = null;
    }
    if (writePromise) {
      void writePromise
        .then(() => {
          finishCopyUi(true);
        })
        .catch((err) => {
          if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
          const copied = resolvedSnippet ? copyTextWithTextareaFallback(resolvedSnippet) : false;
          finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
        });
      return;
    }
  }

  // Path 3: Fetch snippet then copy via writeText or hidden textarea fallback
  void (async () => {
    let copied = false;
    try {
      const snippet = await fetchLatestSnippet();
      if (myGen !== bootGen) return;
      if (!snippet) {
        finishCopyUi(false, "Clipboard unavailable");
        return;
      }
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try {
          await navigator.clipboard.writeText(snippet);
          copied = true;
        } catch {
          copied = false;
        }
      }
      if (!copied) {
        copied = copyTextWithTextareaFallback(snippet);
      }
      finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
    } catch (err) {
      if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
      const msg = err?.message || String(err);
      finishCopyUi(false, msg || "Clipboard unavailable");
    }
  })();
});

btnMpDbInspect?.addEventListener("click", () => {
  setMachinePopoverOpen(false);
  focusDatabasePanel();
  void ensureDatabaseViewerMounted(true).catch(() => {});
});
btnMpDbDownload?.addEventListener("click", () => {
  void handleDownloadDatabase();
});
btnMpDbReset?.addEventListener("click", () => {
  handleResetDatabase();
});
btnMpDbDelete?.addEventListener("click", () => {
  handleDeleteDatabase();
});

// ---- Hex.pm Package Search Modal (#hex-picker-modal) ----

let hexInstalledDeps = new Map();
let hexSearchDebounce = null;
let hexSearchAbort = null;
let hexAddedAnyInSession = false;
let hexAddInFlight = false;

async function readLiveMixExs() {
  if (workbenchInstance) {
    const views = workbenchInstance.getViewsForPath?.("mix.exs");
    if (Array.isArray(views) && views.length > 0 && views[0]?.state?.doc) {
      return views[0].state.doc.toString();
    }
    const openDocs = workbenchInstance.getOpenDocs?.();
    const mixDoc = Array.isArray(openDocs) ? openDocs.find((d) => d.path === "mix.exs") : null;
    if (mixDoc && typeof mixDoc.content === "string") {
      return mixDoc.content;
    }
  }
  return vmFileOps.readFile("mix.exs");
}

function isHexPickerModalOpen() {
  return Boolean(hexPickerModal && !hexPickerModal.classList.contains("hidden"));
}

function formatDownloadCount(n) {
  const num = Number(n) || 0;
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M downloads`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1)}K downloads`;
  return `${num} downloads`;
}

function setHexStatus(msg, { isError = false } = {}) {
  if (!hexStatusMsg) return;
  hexStatusMsg.textContent = msg;
  hexStatusMsg.classList.toggle("is-error", Boolean(isError));
}

function closeHexPickerModal() {
  if (hexSearchDebounce) {
    clearTimeout(hexSearchDebounce);
    hexSearchDebounce = null;
  }
  if (hexSearchAbort) {
    try { hexSearchAbort.abort(); } catch {}
    hexSearchAbort = null;
  }
  hexPickerModal?.classList.add("hidden");
}

function renderHexResults(packages, hexMod) {
  if (!hexResultsList) return;
  const frag = document.createDocumentFragment();
  if (!Array.isArray(packages) || packages.length === 0) {
    hexResultsList.replaceChildren();
    return;
  }

  for (const pkg of packages) {
    const row = document.createElement("div");
    row.className = "hex-pkg-row";
    row.setAttribute("role", "listitem");

    const main = document.createElement("div");
    main.className = "hex-pkg-main";

    const head = document.createElement("div");
    head.className = "hex-pkg-head";

    const nameEl = document.createElement("span");
    nameEl.className = "hex-pkg-name";
    nameEl.textContent = pkg.name;
    head.appendChild(nameEl);

    let reqSpec = "";
    try {
      reqSpec = pkg.version ? hexMod.computeRequirement(pkg.version) : "";
    } catch {
      reqSpec = pkg.version ? `~> ${pkg.version}` : "";
    }

    if (reqSpec) {
      const verEl = document.createElement("span");
      verEl.className = "hex-pkg-ver";
      verEl.textContent = reqSpec;
      verEl.title = pkg.version ? `Latest ${pkg.version}` : reqSpec;
      head.appendChild(verEl);
    }

    if (pkg.downloads > 0) {
      const dlEl = document.createElement("span");
      dlEl.className = "hex-pkg-dl";
      dlEl.textContent = formatDownloadCount(pkg.downloads);
      head.appendChild(dlEl);
    }

    if (pkg.isLikelyNif) {
      const nifTag = document.createElement("span");
      nifTag.className = "hex-nif-tag";
      nifTag.textContent = "Native NIF";
      nifTag.title = "Requires a native C, C++, or Rust compiler and may not compile in browser";
      head.appendChild(nifTag);
    }

    main.appendChild(head);

    if (pkg.description) {
      const desc = document.createElement("p");
      desc.className = "hex-pkg-desc";
      desc.textContent = pkg.description;
      desc.title = pkg.description;
      main.appendChild(desc);
    }

    const actions = document.createElement("div");
    actions.className = "hex-pkg-actions";

    if (pkg.docsUrl) {
      const docsLink = document.createElement("a");
      docsLink.className = "hex-docs-link";
      docsLink.href = pkg.docsUrl;
      docsLink.target = "_blank";
      docsLink.rel = "noopener noreferrer";
      docsLink.textContent = "Docs";
      docsLink.title = `Open HexDocs for ${pkg.name}`;
      actions.appendChild(docsLink);
    }

    const isInstalled = hexInstalledDeps.has(pkg.name);
    const addBtn = document.createElement("button");
    addBtn.type = "button";
    addBtn.className = `btn sm hex-add-btn${isInstalled ? " is-installed" : " primary"}`;
    addBtn.textContent = isInstalled ? "Installed" : "Add";
    addBtn.disabled = isInstalled || !reqSpec;

    addBtn.addEventListener("click", async () => {
      if (!vm || addBtn.disabled || hexAddInFlight) return;
      hexAddInFlight = true;
      addBtn.disabled = true;
      addBtn.textContent = "Adding...";
      try {
        const curSrc = await readLiveMixExs();
        const req = hexMod.computeRequirement(pkg.version);
        const res = hexMod.addDepToMixExs(curSrc, pkg.name, req);
        if (res.changed) {
          await vmFileOps.writeFile("mix.exs", res.content, {
            syncWorkbench: true,
            triggerReload: false,
          });
          hexInstalledDeps.set(pkg.name, req);
          hexAddedAnyInSession = true;
          btnHexInstallRestart?.classList.remove("hidden");
          showMixDepsBanner(`Added ${pkg.name} (${req}) to mix.exs`);
          setHexStatus(`Added ${pkg.name} (${req}) to mix.exs`);
        } else if (res.alreadyPresent) {
          hexInstalledDeps.set(pkg.name, req);
        }
        addBtn.className = "btn sm hex-add-btn is-installed";
        addBtn.textContent = "Installed";
      } catch (err) {
        addBtn.disabled = false;
        addBtn.className = "btn sm hex-add-btn primary";
        addBtn.textContent = "Add";
        setHexStatus(err?.message || "Failed to update mix.exs", { isError: true });
      } finally {
        hexAddInFlight = false;
      }
    });

    actions.appendChild(addBtn);
    row.append(main, actions);
    frag.appendChild(row);
  }

  hexResultsList.replaceChildren(frag);
}

async function runHexSearch(query) {
  const q = String(query || "").trim();
  if (hexSearchAbort) {
    try { hexSearchAbort.abort(); } catch {}
    hexSearchAbort = null;
  }
  if (!q) {
    setHexStatus("Type a package name to search Hex.pm");
    hexResultsList?.replaceChildren();
    return;
  }
  const ac = new AbortController();
  hexSearchAbort = ac;
  setHexStatus(`Searching Hex.pm for "${q}"...`);
  try {
    const hexMod = await getHexPickerModule();
    const results = await hexMod.searchHexPackages(q, { signal: ac.signal });
    if (hexSearchAbort !== ac) return;
    if (results.length === 0) {
      setHexStatus(`No Hex packages found for "${q}"`);
      hexResultsList?.replaceChildren();
    } else {
      setHexStatus(`Showing ${results.length} package${results.length === 1 ? "" : "s"}`);
      renderHexResults(results, hexMod);
    }
  } catch (err) {
    if (err?.name === "AbortError" || ac.signal.aborted) return;
    setHexStatus(err?.message || "Hex.pm search failed", { isError: true });
  }
}

async function openHexPickerModal() {
  closeAllDropdowns();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  hexAddedAnyInSession = false;
  btnHexInstallRestart?.classList.add("hidden");
  hexPickerModal?.classList.remove("hidden");
  if (hexFooterNote) {
    hexFooterNote.textContent = "Pure-Elixir packages compile in browser";
  }

  try {
    const hexMod = await getHexPickerModule();
    if (vm) {
      const mixSrc = await readLiveMixExs().catch(() => "");
      hexInstalledDeps = hexMod.parseMixDeps(mixSrc);
    } else {
      hexInstalledDeps = new Map();
    }
  } catch {
    hexInstalledDeps = new Map();
  }

  if (hexSearchInput) {
    hexSearchInput.focus();
    if (hexSearchInput.value.trim()) {
      void runHexSearch(hexSearchInput.value.trim());
    } else {
      setHexStatus("Type a package name to search Hex.pm");
      hexResultsList?.replaceChildren();
    }
  }
}

hexSearchInput?.addEventListener("input", () => {
  if (hexSearchDebounce) clearTimeout(hexSearchDebounce);
  const val = hexSearchInput.value;
  hexSearchDebounce = setTimeout(() => {
    hexSearchDebounce = null;
    void runHexSearch(val);
  }, 240);
});

btnHexModalClose?.addEventListener("click", closeHexPickerModal);
btnHexModalDone?.addEventListener("click", closeHexPickerModal);
hexPickerModal?.addEventListener("click", (ev) => {
  if (ev.target === hexPickerModal) closeHexPickerModal();
});
btnHexInstallRestart?.addEventListener("click", () => {
  closeHexPickerModal();
  void restartPhoenixServer({ fetchDeps: true, needCompile: true, openLogs: true });
});

// ---- Frosted-Glass AI Settings Modal (Zero Trust: RAM-Only Keys, Custom Endpoints, 4 Wire Formats) ----
const KEY_PLACEHOLDER_DEFAULT = "Paste API key (RAM only, zero backend)";
const KEY_PLACEHOLDER_SAVED = "Saved in RAM (paste to replace)";
const KEY_PLACEHOLDER_STAGED = "Staged in RAM (click Save)";
const KEY_PLACEHOLDER_LOOPBACK = "Optional for localhost";

let modalEditingProvider = "anthropic";
let modalEditingFormat = DEFAULT_FORMAT_BY_PROVIDER.anthropic;
let modalEditingReasoning = "default";
// Module-private RAM-only draft key while modal is open (captured & wiped from DOM on blur)
let modalDraftKey = null;

function isAiSettingsModalOpen() {
  return Boolean(aiSettingsModal && !aiSettingsModal.classList.contains("hidden"));
}

function formatEndpointOriginPath(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  } catch {
    return String(rawUrl || "").split(/[?#]/)[0];
  }
}

function syncKeyPill() {
  const readiness = getProviderReadiness(currentProvider);
  const providerLabel = getProviderDisplayName(currentProvider);
  const formatLabel = API_FORMATS[readiness.cfg.apiFormat]?.label || readiness.cfg.apiFormat;

  if (btnToggleKey) {
    btnToggleKey.classList.toggle("ready", readiness.ready);
    btnToggleKey.classList.toggle("empty", !readiness.ready);
    const safeUrl = readiness.url ? formatEndpointOriginPath(readiness.url) : "";
    btnToggleKey.title = readiness.ready
      ? `${providerLabel}, ${formatLabel}, ${safeUrl}${readiness.hasKey ? " (API key in RAM)" : " (Local loopback, no key required)"}`
      : `Configure AI provider, endpoint, format & RAM-only API key (${providerLabel}, ${formatLabel})`;
  }
  if (keyPillDot) {
    keyPillDot.classList.toggle("hidden", !readiness.ready);
  }
  if (keyPillLabel) {
    keyPillLabel.textContent = readiness.ready ? providerLabel : "Configure AI";
  }
  if (mpAiMetaEl) {
    mpAiMetaEl.textContent = readiness.ready ? providerLabel : "BYOK";
  }
}

function setAiFormError(msg) {
  if (!aiFormErrorEl) return;
  if (msg) {
    aiFormErrorEl.textContent = msg;
    aiFormErrorEl.classList.remove("hidden");
  } else {
    aiFormErrorEl.textContent = "";
    aiFormErrorEl.classList.add("hidden");
  }
}

function renderModalProviderTabs() {
  if (!aiProviderTabsEl) return;
  const frag = document.createDocumentFragment();

  const appendProfileTab = (id, label) => {
    const active = id === modalEditingProvider;
    const ready = getProviderReadiness(id).ready;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `ai-provider-tab${active ? " active" : ""}${ready ? " configured" : ""}`;
    btn.dataset.provider = id;
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.title = label;

    const dot = document.createElement("span");
    dot.className = "ai-pt-dot";
    dot.setAttribute("aria-hidden", "true");

    const text = document.createElement("span");
    text.className = "ai-pt-label";
    text.textContent = label;

    btn.append(dot, text);
    btn.addEventListener("click", () => {
      if (id === modalEditingProvider) return;
      loadProviderIntoModal(id);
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
  const addBtn = document.createElement("button");
  addBtn.type = "button";
  addBtn.className = `ai-provider-tab ai-provider-tab-add${isAdding ? " active" : ""}`;
  addBtn.dataset.action = "add-profile";
  addBtn.setAttribute("role", "tab");
  addBtn.setAttribute("aria-selected", isAdding ? "true" : "false");
  addBtn.disabled = atCap && !isAdding;
  addBtn.title = atCap
    ? `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached`
    : "Add a named custom AI provider preset";

  const addLabel = document.createElement("span");
  addLabel.textContent = "+ Add";
  addBtn.appendChild(addLabel);

  addBtn.addEventListener("click", () => {
    if (modalEditingProvider === NEW_PROFILE_ID) return;
    loadNewProfileIntoModal({ focusName: true });
  });
  frag.appendChild(addBtn);

  aiProviderTabsEl.replaceChildren(frag);
}

function renderModalStarterChips(activeTemplateId = null) {
  if (!aiStarterChipsEl) return;
  const frag = document.createDocumentFragment();
  for (const tpl of CUSTOM_PROFILE_TEMPLATES) {
    const active = tpl.id === activeTemplateId;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `ai-model-chip ai-starter-chip${active ? " active" : ""}`;
    btn.dataset.template = tpl.id;
    btn.title = tpl.baseUrl
      ? `${tpl.name}, ${tpl.baseUrl} (${tpl.model})`
      : `${tpl.name}, ${tpl.model}`;
    btn.textContent = tpl.name;
    btn.addEventListener("click", () => {
      if (aiProfileNameEl) aiProfileNameEl.value = tpl.name;
      modalEditingFormat = tpl.apiFormat;
      modalEditingReasoning = tpl.reasoningEffort || "default";
      if (aiBaseUrlEl) aiBaseUrlEl.value = tpl.baseUrl;
      if (aiModelInputEl) aiModelInputEl.value = tpl.model;
      setAiFormError("");
      syncModalFormatButtons();
      renderModalModelChips(modalEditingProvider, tpl.model);
      renderModalReasoningChips();
      const preview = refreshEndpointPreview();
      aiStarterChipsEl.querySelectorAll(".ai-starter-chip").forEach((c) => {
        c.classList.toggle("active", c.dataset.template === tpl.id);
      });
      if (!tpl.baseUrl) {
        if (aiAdvancedProtocolEl) aiAdvancedProtocolEl.open = true;
        aiBaseUrlEl?.focus();
      } else if (preview.isLoopback) {
        aiModelInputEl?.focus();
      } else {
        llmKeyEl?.focus();
      }
    });
    frag.appendChild(btn);
  }
  aiStarterChipsEl.replaceChildren(frag);
}

function syncModalFormatButtons() {
  if (!aiFormatSelectEl) return;
  aiFormatSelectEl.querySelectorAll(".ai-format-opt").forEach((btn) => {
    const active = btn.dataset.format === modalEditingFormat;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });
}

function renderModalModelChips(provider, activeModel) {
  if (!aiModelChipsEl) return;
  const savedModel = isCustomProfileId(provider) ? aiConfigsByProvider.get(provider)?.model || "" : "";
  const presets = getModelsForProfile(provider, {
    apiFormat: modalEditingFormat,
    model: savedModel,
  });
  const trimmedActive = String(activeModel || "").trim();
  const frag = document.createDocumentFragment();
  for (const preset of presets) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `ai-model-chip${preset.value === trimmedActive ? " active" : ""}`;
    btn.dataset.model = preset.value;
    btn.title = preset.sub ? `${preset.value} (${preset.sub})` : preset.value;
    btn.textContent = preset.value;
    btn.addEventListener("click", () => {
      aiModelInputEl.value = preset.value;
      syncModalModelChipSelection();
      renderModalReasoningChips();
      setAiFormError("");
      refreshEndpointPreview();
    });
    frag.appendChild(btn);
  }
  aiModelChipsEl.replaceChildren(frag);
}

function renderModalReasoningChips() {
  if (!aiReasoningChipsEl) return;
  const spec = {
    provider: modalEditingProvider === NEW_PROFILE_ID ? "custom" : modalEditingProvider,
    apiFormat: modalEditingFormat,
    model: aiModelInputEl?.value?.trim() || "",
    baseUrl: aiBaseUrlEl?.value?.trim() || "",
  };
  const opts = getReasoningEffortOptions(spec);
  modalEditingReasoning = normalizeReasoningEffort(modalEditingReasoning, spec);
  if (aiReasoningHintEl) {
    aiReasoningHintEl.textContent = getReasoningWireHint(spec);
  }
  const frag = document.createDocumentFragment();
  for (const opt of opts) {
    const active = opt.value === modalEditingReasoning;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `ai-model-chip${active ? " active" : ""}`;
    btn.dataset.effort = opt.value;
    btn.setAttribute("role", "radio");
    btn.setAttribute("aria-checked", active ? "true" : "false");
    btn.title = opt.sub ? `${opt.label} (${opt.sub})` : opt.label;
    btn.textContent = opt.label;
    btn.addEventListener("click", () => {
      modalEditingReasoning = opt.value;
      aiReasoningChipsEl.querySelectorAll(".ai-model-chip").forEach((b) => {
        const isOn = b.dataset.effort === modalEditingReasoning;
        b.classList.toggle("active", isOn);
        b.setAttribute("aria-checked", isOn ? "true" : "false");
      });
    });
    frag.appendChild(btn);
  }
  aiReasoningChipsEl.replaceChildren(frag);
}

function syncModalModelChipSelection() {
  if (!aiModelChipsEl) return;
  const cur = aiModelInputEl.value.trim();
  aiModelChipsEl.querySelectorAll(".ai-model-chip").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.model === cur);
  });
}

function syncModalKeyField(isLoopback) {
  const keysLocked = isApiKeysLocked();
  const hasStoredKey =
    !keysLocked && modalEditingProvider !== NEW_PROFILE_ID && apiKeysByProvider.has(modalEditingProvider);
  const hasDraftKey = !keysLocked && Boolean(modalDraftKey);
  const hasAnyKey = hasStoredKey || hasDraftKey;
  const isInputEmpty = !llmKeyEl || llmKeyEl.value.length === 0;
  const showSavedBadge = hasStoredKey && !hasDraftKey && isInputEmpty;
  if (llmKeyEl) {
    llmKeyEl.disabled = keysLocked;
    if (keysLocked) {
      llmKeyEl.value = "";
      llmKeyEl.placeholder = IS_DEDICATED_SANDBOX_ORIGIN
        ? "Disabled in isolated sandbox origin"
        : "Locked after untrusted import (reload tab)";
    } else {
      llmKeyEl.placeholder = hasDraftKey
        ? KEY_PLACEHOLDER_STAGED
        : hasStoredKey
          ? KEY_PLACEHOLDER_SAVED
          : isLoopback
            ? KEY_PLACEHOLDER_LOOPBACK
            : KEY_PLACEHOLDER_DEFAULT;
    }
  }
  if (aiKeyInputWrapEl) {
    aiKeyInputWrapEl.classList.toggle("has-saved-key", showSavedBadge);
  }
  if (aiKeySavedBadgeEl) {
    aiKeySavedBadgeEl.classList.toggle("hidden", !showSavedBadge);
  }
  if (btnKeyClear) {
    btnKeyClear.classList.toggle("hidden", !hasAnyKey);
  }
}

function captureKeyDraftFromInput() {
  if (!llmKeyEl) return;
  const typed = llmKeyEl.value.trim();
  // Zero-trust invariant: immediately wipe plaintext key from DOM .value
  llmKeyEl.value = "";
  if (typed) {
    modalDraftKey = typed;
  }
  const urlCheck = validateEndpointUrl(aiBaseUrlEl?.value?.trim() || "");
  syncModalKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
}

function refreshEndpointPreview() {
  const rawUrl = aiBaseUrlEl.value.trim();
  const modelVal = aiModelInputEl.value.trim();
  const defUrl = isBuiltinProviderId(modalEditingProvider)
    ? DEFAULT_ENDPOINTS[modalEditingProvider] || ""
    : "";

  if (btnAiResetUrl) {
    btnAiResetUrl.classList.toggle("hidden", !defUrl || rawUrl === defUrl);
  }

  if (!rawUrl) {
    aiBaseUrlEl.classList.remove("invalid");
    aiEndpointPreviewEl.className = "ai-endpoint-preview";
    aiEndpointPreviewEl.textContent =
      "Enter an https:// relay URL or http://127.0.0.1:... local endpoint";
    syncModalKeyField(false);
    return { ok: false, error: "Endpoint URL is required." };
  }

  const check = validateEndpointUrl(rawUrl);
  if (!check.ok) {
    aiBaseUrlEl.classList.add("invalid");
    aiEndpointPreviewEl.className = "ai-endpoint-preview error";
    aiEndpointPreviewEl.textContent = check.error;
    syncModalKeyField(false);
    return { ok: false, error: check.error };
  }

  aiBaseUrlEl.classList.remove("invalid");
  syncModalKeyField(check.isLoopback);

  try {
    const resolved = resolveEndpointUrl(check.url, modalEditingFormat, modelVal);
    aiEndpointPreviewEl.className = check.isLoopback
      ? "ai-endpoint-preview local"
      : "ai-endpoint-preview ok";
    aiEndpointPreviewEl.textContent = check.isLoopback
      ? `→ ${resolved} (local loopback, key optional)`
      : `→ ${resolved}`;
    return { ok: true, url: check.url, resolvedUrl: resolved, isLoopback: check.isLoopback };
  } catch (err) {
    aiEndpointPreviewEl.className = "ai-endpoint-preview error";
    aiEndpointPreviewEl.textContent = err.message;
    return { ok: false, error: err.message, modelError: true };
  }
}

function loadNewProfileIntoModal({ focusName = false } = {}) {
  if (customProfiles.length >= MAX_CUSTOM_PROFILES) {
    if (!aiConfigsByProvider.has(modalEditingProvider)) {
      loadProviderIntoModal(currentProvider);
    }
    setAiFormError(
      `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached. Delete an existing profile to add another.`
    );
    return;
  }
  // Always wipe DOM key input and unsaved draft when switching providers
  if (llmKeyEl) llmKeyEl.value = "";
  modalDraftKey = null;

  modalEditingProvider = NEW_PROFILE_ID;
  modalEditingFormat = "openai_chat";
  modalEditingReasoning = "default";

  if (aiProfileNameFieldEl) aiProfileNameFieldEl.classList.remove("hidden");
  if (aiProfileNameEl) aiProfileNameEl.value = "";
  if (aiStarterChipsEl) {
    aiStarterChipsEl.classList.remove("hidden");
    renderModalStarterChips(null);
  }
  if (btnAiDeleteProfile) btnAiDeleteProfile.classList.add("hidden");

  if (aiAdvancedProtocolEl) aiAdvancedProtocolEl.open = true;

  aiBaseUrlEl.value = "";
  aiBaseUrlEl.placeholder = "https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1";
  aiModelInputEl.value = "";

  setAiFormError("");
  renderModalProviderTabs();
  syncModalFormatButtons();
  renderModalModelChips(NEW_PROFILE_ID, "");
  renderModalReasoningChips();
  refreshEndpointPreview();

  if (focusName) {
    requestAnimationFrame(() => aiProfileNameEl?.focus());
  }
}

function loadProviderIntoModal(provider) {
  if (provider === NEW_PROFILE_ID) {
    loadNewProfileIntoModal({ focusName: false });
    return;
  }

  // Always wipe DOM key input and unsaved draft when switching providers
  if (llmKeyEl) llmKeyEl.value = "";
  modalDraftKey = null;

  modalEditingProvider = aiConfigsByProvider.has(provider) ? provider : "anthropic";
  const isCustom = isCustomProfileId(modalEditingProvider);
  const defaultFmt = Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, modalEditingProvider)
    ? DEFAULT_FORMAT_BY_PROVIDER[modalEditingProvider]
    : "openai_chat";
  const defaultUrl = Object.hasOwn(DEFAULT_ENDPOINTS, modalEditingProvider)
    ? DEFAULT_ENDPOINTS[modalEditingProvider]
    : "";
  const cfg = aiConfigsByProvider.get(modalEditingProvider) || {
    apiFormat: defaultFmt,
    baseUrl: defaultUrl,
    model: "",
    reasoningEffort: "default",
  };

  modalEditingFormat = cfg.apiFormat || defaultFmt;
  modalEditingReasoning = cfg.reasoningEffort || "default";

  if (aiProfileNameFieldEl) aiProfileNameFieldEl.classList.toggle("hidden", !isCustom);
  if (aiProfileNameEl) {
    aiProfileNameEl.value = isCustom ? getProviderDisplayName(modalEditingProvider) : "";
  }
  if (aiStarterChipsEl) {
    aiStarterChipsEl.classList.add("hidden");
    aiStarterChipsEl.replaceChildren();
  }
  if (btnAiDeleteProfile) btnAiDeleteProfile.classList.toggle("hidden", !isCustom);

  if (aiAdvancedProtocolEl) {
    aiAdvancedProtocolEl.open = shouldOpenAdvancedProtocol(modalEditingProvider, cfg);
  }

  aiBaseUrlEl.value = cfg.baseUrl || "";
  aiBaseUrlEl.placeholder =
    defaultUrl || "https://relay.example.com/v1 or http://127.0.0.1:11434/v1";
  aiModelInputEl.value = cfg.model || "";

  setAiFormError("");
  renderModalProviderTabs();
  syncModalFormatButtons();
  renderModalModelChips(modalEditingProvider, aiModelInputEl.value);
  renderModalReasoningChips();
  refreshEndpointPreview();
}

function openAiSettingsModal(provider = currentProvider, { focusField = null, errorMsg = "" } = {}) {
  closeAllDropdowns();
  setMobileAiOptionsSheetOpen(false);
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  loadProviderIntoModal(provider);
  if (errorMsg) {
    setAiFormError(errorMsg);
  } else if (isApiKeysLocked()) {
    setAiFormError(getApiKeysLockedErrorMessage());
  }
  aiSettingsModal.classList.remove("hidden");

  requestAnimationFrame(() => {
    if (focusField === "name" || modalEditingProvider === NEW_PROFILE_ID) {
      aiProfileNameEl?.focus();
    } else if (focusField === "url") {
      if (aiAdvancedProtocolEl) aiAdvancedProtocolEl.open = true;
      aiBaseUrlEl.focus();
    } else if (focusField === "model") {
      aiModelInputEl.focus();
    } else if (focusField === "key") {
      llmKeyEl.focus();
    } else if (!aiBaseUrlEl.value.trim()) {
      if (aiAdvancedProtocolEl) aiAdvancedProtocolEl.open = true;
      aiBaseUrlEl.focus();
    } else {
      const check = validateEndpointUrl(aiBaseUrlEl.value.trim());
      if (!apiKeysByProvider.has(modalEditingProvider) && !(check.ok && check.isLoopback)) {
        llmKeyEl.focus();
      } else {
        aiModelInputEl.focus();
      }
    }
  });
}

function closeAiSettingsModal() {
  if (llmKeyEl) llmKeyEl.value = "";
  modalDraftKey = null;
  aiKeyInputWrapEl?.classList.remove("has-saved-key");
  aiKeySavedBadgeEl?.classList.add("hidden");
  setAiFormError("");
  aiBaseUrlEl?.classList.remove("invalid");
  aiSettingsModal?.classList.add("hidden");
}

function deleteCustomProfile(profileId) {
  if (!isCustomProfileId(profileId)) return;
  if (!customProfiles.some((p) => p.id === profileId)) return;

  apiKeysByProvider.delete(profileId);
  aiConfigsByProvider.delete(profileId);
  customProfiles = customProfiles.filter((p) => p.id !== profileId);

  if (currentProvider === profileId) {
    currentProvider = "anthropic";
  }

  saveAiProfilesToStorage();
  syncProviderDropdown();
  syncModelDropdownForProvider(currentProvider);
  syncReasoningDropdown(currentProvider);
  syncKeyPill();

  if (isAiSettingsModalOpen()) {
    loadProviderIntoModal(currentProvider);
  }
}

function saveAiSettingsModal() {
  // Wipe DOM key value immediately into module-private RAM draft before validation
  captureKeyDraftFromInput();

  if (modalDraftKey && isApiKeysLocked()) {
    modalDraftKey = null;
    if (llmKeyEl) llmKeyEl.value = "";
    const draftUrlCheck = validateEndpointUrl(aiBaseUrlEl?.value?.trim() || "");
    syncModalKeyField(Boolean(draftUrlCheck.ok && draftUrlCheck.isLoopback));
    setAiFormError(getApiKeysLockedErrorMessage());
    return;
  }

  if (modalDraftKey && /[\u0000-\u001f\u007f]/.test(modalDraftKey)) {
    modalDraftKey = null;
    const draftUrlCheck = validateEndpointUrl(aiBaseUrlEl?.value?.trim() || "");
    syncModalKeyField(Boolean(draftUrlCheck.ok && draftUrlCheck.isLoopback));
    setAiFormError("API key contains invalid control characters.");
    llmKeyEl.focus();
    return;
  }

  const isNewProfile = modalEditingProvider === NEW_PROFILE_ID;
  const isExistingCustom = isCustomProfileId(modalEditingProvider);
  let profileName = "";

  if (isNewProfile || isExistingCustom) {
    if (isNewProfile && customProfiles.length >= MAX_CUSTOM_PROFILES) {
      setAiFormError(
        `Maximum of ${MAX_CUSTOM_PROFILES} custom profiles reached. Delete an existing profile to add another.`
      );
      return;
    }
    profileName = sanitizeProfileName(aiProfileNameEl?.value || "");
    if (!profileName) {
      setAiFormError("Enter a Profile Name first (e.g. DeepSeek, Work Relay, Local Ollama).");
      aiProfileNameEl?.focus();
      return;
    }
  }

  const rawUrl = aiBaseUrlEl.value.trim();
  const urlCheck = validateEndpointUrl(rawUrl);
  if (!urlCheck.ok) {
    if (aiAdvancedProtocolEl) aiAdvancedProtocolEl.open = true;
    aiBaseUrlEl.classList.add("invalid");
    aiEndpointPreviewEl.className = "ai-endpoint-preview error";
    aiEndpointPreviewEl.textContent = urlCheck.error;
    setAiFormError(urlCheck.error);
    aiBaseUrlEl.focus();
    return;
  }

  const modelVal = sanitizeModelId(aiModelInputEl.value);
  if (!modelVal) {
    setAiFormError("Enter or select a Model ID first.");
    aiModelInputEl.focus();
    return;
  }

  try {
    resolveEndpointUrl(urlCheck.url, modalEditingFormat, modelVal);
  } catch (err) {
    aiEndpointPreviewEl.className = "ai-endpoint-preview error";
    aiEndpointPreviewEl.textContent = err.message;
    setAiFormError(err.message);
    aiModelInputEl.focus();
    return;
  }

  let targetProviderId = modalEditingProvider;
  if (isNewProfile) {
    targetProviderId = makeUniqueCustomProfileId(profileName, Array.from(aiConfigsByProvider.keys()));
    customProfiles = [...customProfiles, { id: targetProviderId, name: profileName }];
  } else if (isExistingCustom) {
    customProfiles = customProfiles.map((p) =>
      p.id === targetProviderId ? { id: p.id, name: profileName } : p
    );
  }

  const normalizedEffort = normalizeReasoningEffort(modalEditingReasoning, {
    provider: targetProviderId,
    apiFormat: modalEditingFormat,
    model: modelVal,
    baseUrl: urlCheck.url,
  });

  aiConfigsByProvider.set(targetProviderId, {
    apiFormat: modalEditingFormat,
    baseUrl: urlCheck.url,
    model: modelVal,
    reasoningEffort: normalizedEffort,
  });

  if (modalDraftKey && !isApiKeysLocked()) {
    apiKeysByProvider.set(targetProviderId, modalDraftKey);
  }
  modalDraftKey = null;
  llmKeyEl.value = "";

  currentProvider = targetProviderId;
  saveAiProfilesToStorage();
  syncProviderDropdown();
  syncModelDropdownForProvider(currentProvider);
  syncReasoningDropdown(currentProvider);
  syncKeyPill();
  closeAiSettingsModal();
}

btnToggleKey?.addEventListener("click", () => {
  openAiSettingsModal(currentProvider);
});
btnOpenAiSettings?.addEventListener("click", () => {
  openAiSettingsModal(currentProvider);
});
btnAiModalClose?.addEventListener("click", closeAiSettingsModal);
btnAiModalCancel?.addEventListener("click", closeAiSettingsModal);
btnAiDeleteProfile?.addEventListener("click", () => {
  if (isCustomProfileId(modalEditingProvider)) {
    deleteCustomProfile(modalEditingProvider);
  }
});
aiSettingsModal?.addEventListener("click", (ev) => {
  if (ev.target === aiSettingsModal) closeAiSettingsModal();
});

aiProfileNameEl?.addEventListener("input", () => {
  setAiFormError("");
});

aiFormatSelectEl?.querySelectorAll(".ai-format-opt").forEach((btn) => {
  btn.addEventListener("click", () => {
    const fmt = btn.dataset.format;
    if (!fmt || !Object.hasOwn(API_FORMATS, fmt)) return;
    modalEditingFormat = fmt;
    syncModalFormatButtons();
    if (!isBuiltinProviderId(modalEditingProvider)) {
      renderModalModelChips(modalEditingProvider, aiModelInputEl.value);
    }
    renderModalReasoningChips();
    setAiFormError("");
    refreshEndpointPreview();
  });
});

aiBaseUrlEl?.addEventListener("input", () => {
  setAiFormError("");
  renderModalReasoningChips();
  refreshEndpointPreview();
});
btnAiResetUrl?.addEventListener("click", () => {
  const defUrl = isBuiltinProviderId(modalEditingProvider)
    ? DEFAULT_ENDPOINTS[modalEditingProvider] || ""
    : "";
  if (!defUrl) return;
  aiBaseUrlEl.value = defUrl;
  setAiFormError("");
  renderModalReasoningChips();
  refreshEndpointPreview();
  aiBaseUrlEl.focus();
});

aiModelInputEl?.addEventListener("input", () => {
  setAiFormError("");
  syncModalModelChipSelection();
  renderModalReasoningChips();
  refreshEndpointPreview();
});

llmKeyEl?.addEventListener("input", () => {
  const urlCheck = validateEndpointUrl(aiBaseUrlEl?.value?.trim() || "");
  syncModalKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
});
llmKeyEl?.addEventListener("blur", () => {
  captureKeyDraftFromInput();
});
btnKeyClear?.addEventListener("click", () => {
  if (modalEditingProvider !== NEW_PROFILE_ID) {
    apiKeysByProvider.delete(modalEditingProvider);
  }
  modalDraftKey = null;
  llmKeyEl.value = "";
  const urlCheck = validateEndpointUrl(aiBaseUrlEl.value.trim());
  syncModalKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
  renderModalProviderTabs();
  syncKeyPill();
  llmKeyEl.focus();
});
btnKeyDone?.addEventListener("click", saveAiSettingsModal);

[aiProfileNameEl, aiBaseUrlEl, llmKeyEl, aiModelInputEl].forEach((inp) => {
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

// ---- Preview Annotation Controls & Fullscreen Hotkeys ----

// Preview Annotation Modes (scoped strictly to #preview-header-tools)
document.querySelectorAll("#preview-header-tools .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#preview-header-tools .seg-btn").forEach((b) => {
      const isSelected = b === btn;
      b.classList.toggle("active", isSelected);
      b.setAttribute("aria-pressed", isSelected ? "true" : "false");
    });
    const mode = btn.dataset.mode;
    if (annotatorInstance) {
      annotatorInstance.setMode(mode);
    } else {
      pendingAnnotMode = mode;
      getAnnotator()
        .then((a) => {
          if (pendingAnnotMode) {
            a.setMode(pendingAnnotMode);
            pendingAnnotMode = null;
          }
        })
        .catch((err) => logVm(`Annotator load failed (${err.message})`));
    }
  });
});

$("btn-clear-annot")?.addEventListener("click", () => {
  if (annotatorInstance) annotatorInstance.clear();
  else getAnnotator().then((a) => a.clear()).catch((err) => logVm(`Annotator load failed (${err.message})`));
});
$("btn-reload-frame")?.addEventListener("click", () => {
  if (!vm && previewBootPhase === "error") {
    window.location.reload();
    return;
  }
  annotatorInstance?.clear();
  if (isPreviewFrameLoadedDocumentBlank()) {
    previewPendingNavKind = "reload";
    navigatePreviewFrame(buildGuestRouteUrl(4000, previewHistory.current(), { _t: Date.now() }));
  } else {
    reloadPreviewFramePreservingPath();
  }
});

btnPreviewBack?.addEventListener("click", () => {
  const target = previewHistory.peekBack();
  if (!target) return;
  if (!normalizePreviewRouteInput(target).ok) return;
  previewHistory.back();
  navigatePreviewToLocalPath(target, { navKind: "back" });
});

btnPreviewForward?.addEventListener("click", () => {
  const target = previewHistory.peekForward();
  if (!target) return;
  if (!normalizePreviewRouteInput(target).ok) return;
  previewHistory.forward();
  navigatePreviewToLocalPath(target, { navKind: "forward" });
});

previewUrlForm?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (!previewUrlInput) return;
  const ok = navigatePreviewToLocalPath(previewUrlInput.value, { navKind: "goto" });
  if (ok) {
    previewUrlInput.blur();
  }
});

previewUrlInput?.addEventListener("focus", () => {
  clearPreviewUrlInvalid();
  try {
    previewUrlInput.select();
  } catch {}
});

previewUrlInput?.addEventListener("input", () => {
  clearPreviewUrlInvalid();
});

previewUrlInput?.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") {
    ev.preventDefault();
    clearPreviewUrlInvalid();
    syncPreviewAddressBarUi({ forceInput: true });
    previewUrlInput.blur();
  }
});

previewUrlInput?.addEventListener("blur", () => {
  clearPreviewUrlInvalid();
  syncPreviewAddressBarUi({ forceInput: true });
});

btnPreviewCopyUrl?.addEventListener("click", async () => {
  const fullUrl = formatPreviewLocalUrl(previewHistory.current());
  const copied = await copyTextToClipboard(fullUrl, previewUrlInput);
  if (!copied) return;
  if (previewUrlCopyTimer) {
    clearTimeout(previewUrlCopyTimer);
    previewUrlCopyTimer = null;
  }
  btnPreviewCopyUrl.classList.add("is-copied");
  btnPreviewCopyUrl.querySelector(".preview-copy-ic")?.classList.add("hidden");
  btnPreviewCopyUrl.querySelector(".preview-check-ic")?.classList.remove("hidden");
  btnPreviewCopyUrl.title = "Copied local URL";
  previewUrlCopyTimer = setTimeout(() => {
    previewUrlCopyTimer = null;
    btnPreviewCopyUrl.classList.remove("is-copied");
    btnPreviewCopyUrl.querySelector(".preview-copy-ic")?.classList.remove("hidden");
    btnPreviewCopyUrl.querySelector(".preview-check-ic")?.classList.add("hidden");
    btnPreviewCopyUrl.title = "Copy local URL";
  }, 1600);
});

syncPreviewAddressBarUi({ forceInput: true });

btnStageFullscreen?.addEventListener("click", () => {
  toggleStageFullscreen("preview");
});

// ---- Hand-Crafted Obsidian Keyboard Shortcuts Overlay (#shortcuts-modal) ----

function isMacPlatform() {
  const p =
    (typeof navigator !== "undefined" &&
      (navigator.userAgentData?.platform || navigator.platform || navigator.userAgent)) ||
    "";
  return /mac|iphone|ipad|ipod/i.test(String(p));
}

function renderShortcutsGrid() {
  if (!shortcutsGridEl) return;
  const mac = isMacPlatform();
  const MOD = mac ? "\u2318" : "Ctrl";
  const ALT = mac ? "\u2325" : "Alt";
  const SHIFT = mac ? "\u21E7" : "Shift";
  const CTRL = mac ? "\u2303" : "Ctrl";

  const groups = [
    {
      title: "Workspace",
      items: [
        { label: "Toggle File Explorer", combos: [[MOD, "B"]] },
        { label: "Open or focus Terminal", combos: [[MOD, "J"], [CTRL, "`"]] },
        { label: "Toggle Preview fullscreen", combos: [[MOD, SHIFT, "F"]] },
        { label: "Keyboard shortcuts", combos: [["?"]] },
        { label: "Close modal or exit fullscreen", combos: [["Esc"]] },
      ],
    },
    {
      title: "Editor and Explorer",
      items: [
        { label: "Save file and hot-reload", combos: [[MOD, "S"]] },
        { label: "Find in file", combos: [[MOD, "F"]] },
        { label: "Toggle line comment", combos: [[MOD, "/"]] },
        { label: "Open file in split pane", combos: [[ALT, "Click"]] },
        { label: "Go to definition", combos: [["F12"], [MOD, "Click"]] },
        { label: "Format document", combos: [[SHIFT, ALT, "F"]] },
      ],
    },
    {
      title: "Live Preview",
      items: [
        { label: "Jump to component source", combos: [[MOD, "Click"]], context: "in Pick" },
        { label: "Jump to caller line", combos: [[ALT, "Click"]], context: "in Pick" },
        { label: "Undo sketch stroke", combos: [[MOD, "Z"]], context: "in Draw" },
        { label: "Exit Pick or Draw mode", combos: [["Esc"]] },
      ],
    },
    {
      title: "AI Agent",
      items: [
        { label: "Send prompt", combos: [[MOD, "Enter"]] },
      ],
    },
  ];

  shortcutsGridEl.replaceChildren();
  const frag = document.createDocumentFragment();
  for (const group of groups) {
    const section = document.createElement("section");
    section.className = "shortcuts-group";

    const heading = document.createElement("div");
    heading.className = "shortcuts-group-title";
    heading.textContent = group.title;
    section.append(heading);

    const list = document.createElement("div");
    list.className = "shortcuts-list";

    for (const item of group.items) {
      const row = document.createElement("div");
      row.className = "shortcuts-row";

      const labelEl = document.createElement("span");
      labelEl.className = "shortcuts-label";
      labelEl.textContent = item.label;
      row.append(labelEl);

      const keysEl = document.createElement("span");
      keysEl.className = "shortcuts-keys";

      item.combos.forEach((combo, idx) => {
        if (idx > 0) {
          const orEl = document.createElement("span");
          orEl.className = "kbd-or";
          orEl.textContent = "or";
          keysEl.append(orEl);
        }
        const comboEl = document.createElement("span");
        comboEl.className = "kbd-combo";
        for (const keyText of combo) {
          const kbd = document.createElement("kbd");
          kbd.className = "kbd-cap";
          kbd.textContent = keyText;
          comboEl.append(kbd);
        }
        keysEl.append(comboEl);
      });

      if (item.context) {
        const ctxEl = document.createElement("span");
        ctxEl.className = "kbd-ctx";
        ctxEl.textContent = item.context;
        keysEl.append(ctxEl);
      }

      row.append(keysEl);
      list.append(row);
    }

    section.append(list);
    frag.append(section);
  }
  shortcutsGridEl.append(frag);
}

function isShortcutsModalOpen() {
  return Boolean(shortcutsModal && !shortcutsModal.classList.contains("hidden"));
}

function closeShortcutsModal({ restoreFocus = true } = {}) {
  const wasOpen = isShortcutsModalOpen();
  shortcutsModal?.classList.add("hidden");
  restoreModalReturnFocus(shortcutsModal, { restore: wasOpen && restoreFocus });
}

function openShortcutsModal() {
  recordModalReturnFocus(shortcutsModal);
  closeAllDropdowns();
  closeMobileSheetsAndDrawer();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  if (shortcutsGridEl && shortcutsGridEl.childElementCount === 0) {
    renderShortcutsGrid();
  }
  shortcutsModal?.classList.remove("hidden");
  btnShortcutsClose?.focus();
}

function isAnyMobileSheetOpen() {
  return Boolean(
    mobileMenuSheetOpen ||
      mobileToolsSheetOpen ||
      mobilePanePickerOpen ||
      mobileAiOptionsSheetOpen
  );
}

function isAnyOtherModalOpen() {
  return Boolean(
    isDbConfirmModalOpen() ||
      isDbResetModalOpen() ||
      isHexPickerModalOpen() ||
      isFlyGraduateModalOpen() ||
      isClusterConsoleOpen() ||
      isClusterJoinDialogOpen() ||
      isP2pShareModalOpen() ||
      isAiSettingsModalOpen() ||
      (mountModal && !mountModal.classList.contains("hidden")) ||
      (cdpModal && !cdpModal.classList.contains("hidden")) ||
      (untrustedImportModal && !untrustedImportModal.classList.contains("hidden")) ||
      (importModal && !importModal.classList.contains("hidden"))
  );
}

btnShortcuts?.addEventListener("click", () => {
  if (isShortcutsModalOpen()) closeShortcutsModal();
  else openShortcutsModal();
});
btnShortcutsClose?.addEventListener("click", () => closeShortcutsModal());
shortcutsModal?.addEventListener("click", (ev) => {
  if (ev.target === shortcutsModal) closeShortcutsModal();
});

window.addEventListener("keydown", (ev) => {
  if (ev.key === "Tab") {
    if (isDbConfirmModalOpen() && trapModalTabKey(ev, dbConfirmModal)) return;
    if (isDbResetModalOpen() && trapModalTabKey(ev, dbResetModal)) return;
    if (isShortcutsModalOpen() && trapModalTabKey(ev, shortcutsModal)) return;
  }

  const anyModalOpen = isAnyOtherModalOpen() || isShortcutsModalOpen();
  const anyMobileSheetOpen = isAnyMobileSheetOpen();

  // Ctrl+` or Cmd+J -> Open or focus Linux Terminal (blocked while any modal or mobile sheet is open)
  if (
    !anyModalOpen &&
    !anyMobileSheetOpen &&
    ((ev.ctrlKey && !ev.metaKey && !ev.altKey && (ev.key === "`" || ev.code === "Backquote")) ||
      ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === "j"))
  ) {
    ev.preventDefault();
    void openOrFocusTerminal().catch((err) =>
      logVm(`[terminal] Failed to open terminal (${err.message})`)
    );
    return;
  }
  // Cmd+B / Ctrl+B -> Toggle File Explorer sidebar (blocked while any modal or mobile sheet is open)
  if (
    !anyModalOpen &&
    !anyMobileSheetOpen &&
    (ev.metaKey || ev.ctrlKey) &&
    !ev.shiftKey &&
    !ev.altKey &&
    ev.key.toLowerCase() === "b"
  ) {
    ev.preventDefault();
    toggleExplorerSidebar();
    return;
  }
  // ? -> Toggle Keyboard Shortcuts overlay outside editors, inputs, terminals, mobile sheets, and other modals
  if (ev.key === "?" && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
    const targetEl = ev.target instanceof Element ? ev.target : null;
    const activeEl = document.activeElement instanceof Element ? document.activeElement : null;
    const editableSel = "input, textarea, select, [contenteditable], .cm-editor, .xterm";
    if (targetEl?.closest(editableSel) || activeEl?.closest(editableSel)) {
      return;
    }
    if (isShortcutsModalOpen()) {
      ev.preventDefault();
      closeShortcutsModal();
      return;
    }
    if (isAnyOtherModalOpen() || anyMobileSheetOpen) {
      return;
    }
    ev.preventDefault();
    openShortcutsModal();
    return;
  }
  if (ev.key === "Escape") {
    if (ev.defaultPrevented) return;
    if (isDbConfirmModalOpen()) {
      ev.preventDefault();
      closeDbConfirmModal();
      return;
    }
    if (isDbResetModalOpen()) {
      ev.preventDefault();
      closeDbResetModal();
      return;
    }
    if (isShortcutsModalOpen()) {
      ev.preventDefault();
      closeShortcutsModal();
      return;
    }
    if (isHexPickerModalOpen()) {
      ev.preventDefault();
      closeHexPickerModal();
      return;
    }
    if (isClusterJoinDialogOpen()) {
      ev.preventDefault();
      clusterJoinDialogInstance?.hide();
      return;
    }
    if (isClusterConsoleOpen()) {
      ev.preventDefault();
      closeClusterConsoleModal();
      return;
    }
    if (isFlyGraduateModalOpen()) {
      ev.preventDefault();
      closeFlyGraduateModal();
      return;
    }
    if (isP2pShareModalOpen()) {
      ev.preventDefault();
      handleP2pModalEscape();
      return;
    }
    if (isAiSettingsModalOpen()) {
      ev.preventDefault();
      closeAiSettingsModal();
      return;
    }
    if (mountModal && !mountModal.classList.contains("hidden")) {
      ev.preventDefault();
      mountModal.classList.add("hidden");
      return;
    }
    if (cdpModal && !cdpModal.classList.contains("hidden")) {
      ev.preventDefault();
      cdpModal.classList.add("hidden");
      return;
    }
    if (untrustedImportModal && !untrustedImportModal.classList.contains("hidden")) {
      ev.preventDefault();
      cancelUntrustedImport();
      return;
    }
    if (importModal && !importModal.classList.contains("hidden")) {
      ev.preventDefault();
      setImportModalError("");
      importModal.classList.add("hidden");
      return;
    }
    if (
      mobileMenuSheetOpen ||
      mobileToolsSheetOpen ||
      mobilePanePickerOpen ||
      mobileAiOptionsSheetOpen ||
      mobileExplorerOpen
    ) {
      ev.preventDefault();
      closeMobileSheetsAndDrawer();
      return;
    }
    if (isMachinePopoverOpen()) {
      setMachinePopoverOpen(false);
      return;
    }
    if (liveQrHoverOpen) {
      ev.preventDefault();
      hideLiveQrHoverPopover();
      return;
    }
  }
  if (!anyModalOpen && !anyMobileSheetOpen && (ev.metaKey || ev.ctrlKey) && ev.shiftKey && ev.key.toLowerCase() === "f") {
    ev.preventDefault();
    toggleStageFullscreen();
  } else if (
    ev.key === "Escape" &&
    (document.body.classList.contains("stage-fullscreen") || (!isMobileModeActive() && dock?.getMaximized()))
  ) {
    const ae = document.activeElement;
    const inEditable = ae && (ae.tagName === "INPUT" || ae.tagName === "TEXTAREA" || ae.isContentEditable);
    if (!inEditable) setStageFullscreen(false);
  }
});

// Local Folder Mount Modal
btnMountLocal.addEventListener("click", () => {
  if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
    addAgentLog(
      "status",
      IS_DEDICATED_SANDBOX_ORIGIN
        ? "Local folder mounting is disabled in the isolated sandbox origin."
        : "Reload this tab to leave isolated sandbox mode before mounting a local folder."
    );
    return;
  }
  if (typeof window.showDirectoryPicker !== "function") return;
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  mountModal.classList.remove("hidden");
});
btnMountCancel.addEventListener("click", () => mountModal.classList.add("hidden"));
btnMountConfirm.addEventListener("click", async () => {
  if (!vm || btnMountConfirm.disabled) return;
  if (sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
    mountModal.classList.add("hidden");
    logVm("[mount] Blocked local folder mount confirmation in isolated sandbox mode.");
    addAgentLog(
      "status",
      IS_DEDICATED_SANDBOX_ORIGIN
        ? "Local folder mounting is disabled in the isolated sandbox origin."
        : "Reload this tab to leave isolated sandbox mode before mounting a local folder."
    );
    return;
  }
  const myGen = bootGen;
  const modeVal = document.querySelector('input[name="mount-mode"]:checked')?.value || "ro";
  const readOnly = modeVal !== "rw";
  btnMountConfirm.disabled = true;
  mountModal.classList.add("hidden");
  try {
    const [handle, browserFs] = await Promise.all([
      window.showDirectoryPicker({ mode: readOnly ? "read" : "readwrite" }),
      getBrowserFs(),
    ]);
    if (myGen !== bootGen || !vm || sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) return;
    if (activeMount) {
      await activeMount.unmount().catch(() => {});
      activeMount = null;
    }
    if (myGen !== bootGen || !vm || sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) return;
    logVm(`Mounting local folder "${handle.name}" at /mnt/local (${readOnly ? "RO" : "RW"})...`);
    const mounted = await vm.mount("/mnt/local", browserFs(handle, { readOnly }), { readOnly });
    if (myGen !== bootGen || !vm || sandboxStorageLocked || IS_DEDICATED_SANDBOX_ORIGIN) {
      await mounted?.unmount?.().catch(() => {});
      return;
    }
    activeMount = mounted;
    activeMountInfo = { name: handle.name, readOnly };
    updateStoragePill();
    await refreshFileTree();
    logVm(`Mounted /mnt/local (${readOnly ? "RO" : "RW"})`);
  } catch (err) {
    if (err?.name !== "AbortError") {
      logVm(`Mount failed (${err.message})`);
      addAgentLog("error", `Mount local folder failed (${err.message})`);
    }
  } finally {
    btnMountConfirm.disabled = false;
  }
});

let unmountInFlight = false;
let unmountInFlightPromise = null;

async function unmountLocalFolder({ refreshTree = true, throwOnError = false } = {}) {
  if (unmountInFlightPromise) {
    await unmountInFlightPromise.catch(() => {});
    if (!activeMount && !activeMountInfo) return;
  }
  if (!activeMount && !activeMountInfo) return;
  unmountInFlight = true;
  if (btnUnmountLocal) btnUnmountLocal.disabled = true;
  const mountToClose = activeMount;
  const mountName = activeMountInfo?.name || "";
  const op = (async () => {
    let unmountErr = null;
    try {
      if (mountToClose) {
        await mountToClose.unmount();
        logVm(`Unmounted /mnt/local (${mountName})`);
      }
    } catch (err) {
      unmountErr = err;
      logVm(`Unmount warning (${err.message})`);
    } finally {
      if (!unmountErr || !throwOnError) {
        activeMount = null;
        activeMountInfo = null;
      }
      unmountInFlight = false;
      unmountInFlightPromise = null;
      if (btnUnmountLocal) btnUnmountLocal.disabled = false;
      updateStoragePill();
    }
    if (unmountErr && throwOnError) {
      throw new Error(`Could not unmount /mnt/local before import (${unmountErr.message})`);
    }
    if (refreshTree) {
      await refreshFileTree().catch(() => {});
    }
  })();
  unmountInFlightPromise = op;
  return op;
}

btnUnmountLocal.addEventListener("click", () => {
  void unmountLocalFolder({ refreshTree: true, throwOnError: false });
});

// Send Prompt to BYOK Agent
let agentTurnInFlight = false;
let agentAbortController = null;
let agentTurnSeq = 0;

function setAgentSendButtonMode(mode) {
  const isStop = mode === "stop";
  if (btnSendAgentLabel) {
    btnSendAgentLabel.textContent = isStop ? "Stop" : "Send";
  } else if (btnSendAgent) {
    btnSendAgent.textContent = isStop ? "Stop" : "Send";
  }
  btnSendAgentIcon?.classList.toggle("hidden", isStop);
  btnStopAgentIcon?.classList.toggle("hidden", !isStop);
  if (btnSendAgent) {
    btnSendAgent.disabled = false;
    btnSendAgent.classList.toggle("is-stopping", isStop);
    btnSendAgent.title = isStop ? "Stop AI agent turn" : "Send (Cmd+Enter)";
    btnSendAgent.setAttribute("aria-label", isStop ? "Stop AI agent turn" : "Send prompt");
  }
}

function resetAgentTurnUi() {
  for (const pending of activeToolDisclosures.values()) {
    if (pending.details.classList.contains("is-running")) {
      pending.details.classList.remove("is-running");
      pending.details.classList.add("is-error");
      if (pending.resultPre.textContent === "Running...") {
        pending.resultPre.textContent = "Interrupted";
      }
    }
  }
  activeToolDisclosures.clear();
  clearAgentLiveStatus();
  agentTurnInFlight = false;
  setAgentSendButtonMode("send");
  if (btnAiClear) btnAiClear.disabled = false;
}

async function sendAgentPrompt() {
  if (agentTurnInFlight) return;
  const prompt = agentPromptEl.value.trim();
  if (!prompt) return;
  const activeProvider = currentProvider;
  const cfg = aiConfigsByProvider.get(activeProvider) || {
    apiFormat: Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, activeProvider)
      ? DEFAULT_FORMAT_BY_PROVIDER[activeProvider]
      : "openai_chat",
    baseUrl: Object.hasOwn(DEFAULT_ENDPOINTS, activeProvider)
      ? DEFAULT_ENDPOINTS[activeProvider]
      : "",
    model: "",
  };
  const activeBaseUrl = (cfg.baseUrl || "").trim();
  const urlCheck = activeBaseUrl
    ? validateEndpointUrl(activeBaseUrl)
    : { ok: false, error: "Configure an AI endpoint URL first." };
  if (!urlCheck.ok) {
    openAiSettingsModal(activeProvider, { focusField: "url", errorMsg: urlCheck.error });
    addAgentLog("error", urlCheck.error);
    return;
  }
  const activeKey = isApiKeysLocked() ? "" : (apiKeysByProvider.get(activeProvider) || "").trim();
  if (isApiKeysLocked()) {
    const lockMsg = getApiKeysLockedErrorMessage();
    openAiSettingsModal(activeProvider, { errorMsg: lockMsg });
    addAgentLog("error", lockMsg);
    return;
  }
  if (!activeKey && !urlCheck.isLoopback) {
    openAiSettingsModal(activeProvider, { focusField: "key" });
    addAgentLog(
      "error",
      "Configure your API key in AI Provider Settings first (kept strictly in browser RAM; optional for localhost)."
    );
    return;
  }
  const activeModel = (modelDropdown.getValue() || cfg.model || "").trim();
  if (!activeModel) {
    openAiSettingsModal(activeProvider, {
      focusField: "model",
      errorMsg: "Select or enter a Model ID first.",
    });
    addAgentLog("error", "Select or enter a Model ID first.");
    return;
  }

  // Guard BEFORE first await so double-click / rapid Cmd+Enter cannot launch concurrent turns
  const myGen = bootGen;
  const myTurnId = ++agentTurnSeq;
  const turnController = new AbortController();
  agentAbortController = turnController;
  agentTurnInFlight = true;
  setAgentSendButtonMode("stop");
  if (btnAiClear) btnAiClear.disabled = true;
  try {
    const [annotator, { tidewave, ldBridge, runAgentTurn }, cdpManager, exportMod] = await Promise.all([
      getAnnotator(),
      getAgentSuite(),
      getCdpManager(),
      getExportImport(),
    ]);

    if (turnController.signal.aborted || myGen !== bootGen) return;

    const payload = annotator.getPayload();
    const ldSnap = ldContexts.slice();
    const cdpSnap = attachedCdpShot;
    const extraTags = [];
    if (payload.count) extraTags.push(`${payload.count} preview element(s)`);
    if (ldSnap.length) extraTags.push(`${ldSnap.length} LiveDebugger item(s)`);
    if (cdpSnap) extraTags.push("CDP pixel PNG");
    addAgentLog("user", prompt + (extraTags.length ? `\n[${extraTags.join(", ")} attached]` : ""));
    agentPromptEl.value = "";

    const activeEffort = normalizeReasoningEffort(
      reasoningDropdown.getValue() || cfg.reasoningEffort || "default",
      {
        provider: activeProvider,
        apiFormat: cfg.apiFormat,
        model: activeModel,
        baseUrl: urlCheck.url,
      }
    );

    const assertTurnActive = () => {
      if (turnController.signal.aborted || myGen !== bootGen) {
        const abortErr = new Error("Agent turn stopped");
        abortErr.name = "AbortError";
        throw abortErr;
      }
    };
    const guardedVmFileOps = {
      listFiles: (...args) => {
        assertTurnActive();
        return vmFileOps.listFiles(...args);
      },
      readFile: (...args) => {
        assertTurnActive();
        return vmFileOps.readFile(...args);
      },
      writeFile: (...args) => {
        assertTurnActive();
        return vmFileOps.writeFile(...args);
      },
    };

    await runAgentTurn({
      provider: activeProvider,
      providerLabel: getProviderDisplayName(activeProvider),
      apiFormat: cfg.apiFormat,
      baseUrl: urlCheck.url,
      apiKey: activeKey,
      model: activeModel,
      reasoningEffort: activeEffort,
      userPrompt: prompt,
      annotationPayload: payload,
      liveDebuggerContexts: ldSnap,
      cdpScreenshotDataUrl: cdpSnap ? cdpSnap.dataUrl : null,
      tidewave,
      ldBridge,
      cdpManager,
      expertLsp: expertLspInstance,
      fetchHexDocs: exportMod.fetchHexDocsLlmsTxt,
      vmFileOps: guardedVmFileOps,
      signal: turnController.signal,
      onTurnEnd: () => {
        if (myGen !== bootGen || myTurnId !== agentTurnSeq) return;
        void clusterManagerInstance?.flushLocalCodeSync?.({ rescan: true })?.catch?.(() => {});
      },
      onEvent: (ev) => {
        if (myGen !== bootGen || myTurnId !== agentTurnSeq) return;
        if (ev.type === "status") {
          setAgentLiveStatus(ev.text);
        } else if (ev.type === "assistant") {
          addAgentLog("assistant", ev.text);
        } else if (ev.type === "tool_call") {
          startAgentToolDisclosure(ev);
          setAgentLiveStatus(`Running ${ev.name}`);
        } else if (ev.type === "tool_result") {
          finishAgentToolDisclosure(ev);
        }
      },
    });
    if (myGen === bootGen) {
      annotator.clear();
      ldContexts = [];
      attachedCdpShot = null;
      renderAnnotChips();
    }
  } catch (err) {
    if (myGen === bootGen) {
      if (turnController.signal.aborted || err?.name === "AbortError") {
        addAgentLog("status", "Stopped AI agent turn.");
      } else {
        addAgentLog("error", err?.message || String(err));
      }
    }
  } finally {
    if (agentAbortController === turnController) {
      agentAbortController = null;
    }
    if (myTurnId === agentTurnSeq) {
      resetAgentTurnUi();
    }
  }
}

btnSendAgent.addEventListener("click", () => {
  if (agentTurnInFlight) {
    agentAbortController?.abort();
    return;
  }
  void sendAgentPrompt();
});
btnAiClear?.addEventListener("click", clearAgentChat);
agentPromptEl.addEventListener("keydown", (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
    ev.preventDefault();
    void sendAgentPrompt();
  }
});

$("btn-refresh-logs").addEventListener("click", async () => {
  try {
    const r = await execInVm("tail -n 60 /tmp/phoenix.log");
    logVm("--- /tmp/phoenix.log ---\n" + r.stdout);
  } catch (err) {
    logVm(`Log read failed (${err.message})`);
  }
});

$("btn-clear-logs")?.addEventListener("click", () => {
  if (vmLogRenderRaf) {
    cancelAnimationFrame(vmLogRenderRaf);
    vmLogRenderRaf = 0;
  }
  vmLogLines.length = 0;
  pendingLogRenderLines.length = 0;
  streamLogLineBuf = "";
  vmLogsEl.replaceChildren();
});

// ---- Live Preview (:4000) <title> Passthrough with Fixed Anti-Spoofing Prefix ----
window.addEventListener("message", (event) => {
  if (event?.isTrusted !== true) return;
  if (event.origin !== window.location.origin) return;
  const msg = event.data;
  if (!msg || typeof msg !== "object" || msg.type !== "phx-title-change") return;
  if (!previewFrame?.contentWindow || event.source !== previewFrame.contentWindow) return;
  if (Number(msg.port) !== 4000) return;
  const hostClientToken = bridge.getHostToken?.() || window.__PHX_HOST_TOKEN__;
  if (
    typeof msg.hostToken !== "string" ||
    typeof hostClientToken !== "string" ||
    !hostClientToken ||
    msg.hostToken !== hostClientToken
  ) {
    return;
  }
  const clean = sanitizeGuestTitle(msg.title);
  document.title = clean ? `phx.page | ${clean}` : DEFAULT_IDE_TITLE;
});

// ---- LiveDebugger (:4007) Zero-Fork Bridge Events ----
const ALLOWED_LD_KINDS = new Set(["trace", "state", "assign_key"]);
const MAX_LD_CONTEXTS = 20;
const LD_CTRL_CHAR_RE = /[\u0000-\u001f\u007f]/;

window.addEventListener("message", async (event) => {
  if (event?.isTrusted !== true) return;
  if (event.origin !== window.location.origin) return;
  if (!debuggerFrame?.contentWindow || event.source !== debuggerFrame.contentWindow) return;
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  const activeDbgToken = bridge.getDebuggerToken?.();
  if (
    typeof msg.debuggerToken !== "string" ||
    typeof activeDbgToken !== "string" ||
    activeDbgToken.length === 0 ||
    msg.debuggerToken !== activeDbgToken
  ) {
    return;
  }

  if (msg.type === "ld-jump-to-source") {
    if (
      typeof msg.file !== "string" ||
      msg.file.length === 0 ||
      msg.file.length > 512 ||
      LD_CTRL_CHAR_RE.test(msg.file) ||
      msg.file.includes("\\") ||
      msg.file.includes("..")
    ) {
      return;
    }
    const line = msg.line === undefined || msg.line === null ? 1 : msg.line;
    if (typeof line !== "number" || !Number.isSafeInteger(line) || line < 1) {
      return;
    }
    focusEditorPanel();
    getWorkbench()
      .then((wb) => wb.revealLocation(msg.file, line))
      .catch((err) => logVm(`LD jump error (${err.message})`));
    setSaveMetric(`Jumped from LiveDebugger to ${msg.file}:${line}`, "ok");
    return;
  }

  if (msg.type === "ld-send-to-ai") {
    if (typeof msg.kind !== "string" || !ALLOWED_LD_KINDS.has(msg.kind)) return;
    if (
      msg.pid !== undefined &&
      msg.pid !== null &&
      (typeof msg.pid !== "string" || msg.pid.length > 128 || LD_CTRL_CHAR_RE.test(msg.pid))
    ) {
      return;
    }
    if (
      msg.nodeId !== undefined &&
      msg.nodeId !== null &&
      (typeof msg.nodeId !== "string" || msg.nodeId.length > 128 || LD_CTRL_CHAR_RE.test(msg.nodeId))
    ) {
      return;
    }
    if (
      msg.key !== undefined &&
      msg.key !== null &&
      (typeof msg.key !== "string" || msg.key.length > 128 || LD_CTRL_CHAR_RE.test(msg.key))
    ) {
      return;
    }
    if (msg.kind === "assign_key" && (typeof msg.key !== "string" || msg.key.length === 0)) {
      return;
    }
    if (
      msg.kind === "trace" &&
      (typeof msg.traceId !== "number" || !Number.isSafeInteger(msg.traceId))
    ) {
      return;
    }
    if (
      msg.focus !== undefined &&
      msg.focus !== null &&
      (typeof msg.focus !== "string" || msg.focus.length > 64 || LD_CTRL_CHAR_RE.test(msg.focus))
    ) {
      return;
    }

    focusAgentPanel();
    try {
      const { ldBridge } = await getAgentSuite();
      let pid = msg.pid;
      if (!pid) {
        const views = await ldBridge.listViews();
        pid = Array.isArray(views) && views[0] ? views[0].pid : null;
      }
      if (!pid) throw new Error("No active LiveView PID found in LiveDebugger");

      let data;
      let label;
      let source = null;

      if (msg.kind === "trace" && typeof msg.traceId === "number") {
        if (!agentTurnInFlight) setAgentLiveStatus(`Fetching LiveDebugger trace #${msg.traceId} (PID ${pid})...`);
        data = await ldBridge.getTraceDetail(pid, msg.traceId, false);
        source = data?.source || null;
        label = data?.callback
          ? `${(data.module || "").split(".").pop()}.${data.callback}${data.execution_time_us != null ? ` (${data.execution_time_us}us)` : ""}`
          : `trace #${msg.traceId}`;
      } else if (msg.kind === "assign_key" && msg.key) {
        if (!agentTurnInFlight) setAgentLiveStatus(`Fetching @${msg.key} from LiveDebugger (PID ${pid})...`);
        data = await ldBridge.getAssignKey(pid, msg.nodeId || null, msg.key);
        label = `@${msg.key} (${pid})`;
      } else {
        if (!agentTurnInFlight) setAgentLiveStatus(`Fetching LiveView state from LiveDebugger (PID ${pid})...`);
        data = await ldBridge.getState(pid, msg.nodeId || null);
        label = msg.focus === "tree" ? `ComponentsTree (${pid})` : `Assigns (${pid})`;
      }

      while (ldContexts.length >= MAX_LD_CONTEXTS) {
        ldContexts.shift();
      }
      ldContexts.push({ id: nextLdCtxId++, kind: msg.kind, label, source, data });
      renderAnnotChips();

      const hint = source?.file ? `${label} (${source.file})` : label;
      createToolDisclosure({
        name: "live_debugger_attached",
        hint,
        args: { pid, kind: msg.kind, ...(msg.key ? { key: msg.key } : {}), ...(typeof msg.traceId === "number" ? { trace_id: msg.traceId } : {}) },
        resultText: data,
        state: "ok",
      });
      agentPromptEl.focus();
    } catch (err) {
      addAgentLog("error", `LiveDebugger capture failed (${err.message})`);
    } finally {
      if (!agentTurnInFlight) clearAgentLiveStatus();
    }
  }
});

// ---- Expert LSP & Headless CDP Control Center Switch Handlers ----
let lspActionInFlight = false;
let cdpActionInFlight = false;

btnLspPill.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  if (lspActionInFlight) return;
  lspActionInFlight = true;
  btnLspPill.disabled = true;
  try {
    const lsp = await getExpertLsp();
    const st = lsp.getState();
    if (st === "off" || st === "error") {
      if (!vm) return;
      writePref(`phx_poc_lsp_pref_${presetDropdown.getValue()}`, "1");
      lsp.start().catch((err) => logVm(`[expert] Start error (${err.message})`));
    } else {
      writePref(`phx_poc_lsp_pref_${presetDropdown.getValue()}`, "0");
      await lsp.stop();
    }
  } catch (err) {
    logVm(`[expert] Toggle error (${err.message})`);
  } finally {
    lspActionInFlight = false;
    btnLspPill.disabled = false;
  }
});

btnLspRestart.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  if (lspActionInFlight || !vm) return;
  lspActionInFlight = true;
  btnLspRestart.disabled = true;
  writePref(`phx_poc_lsp_pref_${presetDropdown.getValue()}`, "1");
  try {
    const lsp = await getExpertLsp();
    await lsp.start({ resetBuild: true });
  } catch (err) {
    logVm(`[expert] Restart error (${err.message})`);
  } finally {
    lspActionInFlight = false;
    btnLspRestart.disabled = false;
  }
});

btnCdpPill.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  if (cdpActionInFlight) return;
  cdpActionInFlight = true;
  btnCdpPill.disabled = true;
  try {
    const cdp = await getCdpManager();
    const st = cdp.getState();
    if (st === "ready" || st === "starting") {
      await cdp.stop();
      return;
    }
    if (!vm) return;
    if (!cdpConsentGranted) {
      setMachinePopoverOpen(false);
      hideLiveQrHoverPopover();
      cdpModal.classList.remove("hidden");
    } else {
      cdp.start().catch((err) => addAgentLog("error", `CDP failed (${err.message})`));
    }
  } catch (err) {
    addAgentLog("error", `CDP toggle failed (${err.message})`);
  } finally {
    cdpActionInFlight = false;
    btnCdpPill.disabled = false;
  }
});
btnCdpCancel.addEventListener("click", () => cdpModal.classList.add("hidden"));
btnCdpConfirm.addEventListener("click", async () => {
  if (cdpActionInFlight || !vm) return;
  cdpActionInFlight = true;
  btnCdpConfirm.disabled = true;
  cdpConsentGranted = true;
  cdpModal.classList.add("hidden");
  try {
    const cdp = await getCdpManager();
    cdp.start().catch((err) => addAgentLog("error", `CDP failed (${err.message})`));
  } catch (err) {
    addAgentLog("error", `CDP failed (${err.message})`);
  } finally {
    cdpActionInFlight = false;
    btnCdpConfirm.disabled = false;
  }
});

btnCdpShot.addEventListener("click", async () => {
  try {
    btnCdpShot.disabled = true;
    addAgentLog("status", "Capturing 100% pixel-exact screenshot via in-VM Headless Chromium CDP...");
    const cdp = await getCdpManager();
    const shot = await cdp.captureScreenshot({ url: "http://127.0.0.1:4000/", width: 1280, height: 800 });
    attachedCdpShot = shot;
    renderAnnotChips();
    const card = document.createElement("div");
    card.className = "log-item tool";
    const titleDiv = document.createElement("div");
    titleDiv.textContent = `CDP Pixel-Exact Screenshot (${shot.width}x${shot.height}, ${shot.ms} ms) attached to AI prompt`;
    const img = document.createElement("img");
    img.className = "cdp-thumb";
    img.src = shot.dataUrl;
    card.append(titleDiv, img);
    appendAgentNode(card);
    focusAgentPanel();
  } catch (err) {
    addAgentLog("error", `CDP screenshot failed (${err.message})`);
  } finally {
    btnCdpShot.disabled = false;
  }
});

// ---- Zero-Lock-In Export / Graduate / Import Dropdown ----
const ZIP_ROOT_DIR = "phx-page-app";
const ZIP_FILENAME = "phx-page-app.zip";

async function exportFullZip() {
  if (!vm) throw new Error("VM is still starting, try again in a moment.");
  const [exp, files] = await Promise.all([getExportImport(), vmFileOps.listExportFiles()]);
  const fileSet = new Set(files);
  const entries = [];

  for (const rel of files) {
    const bytes = await vmFileOps.readFileBytes(rel, { allowLocalMount: false });
    entries.push({ name: `${ZIP_ROOT_DIR}/${rel}`, content: bytes });
  }

  const generatedDefaults = [
    ["config/prod.exs", exp.GRADUATE_PROD_EXS],
    ["config/runtime.exs", exp.GRADUATE_RUNTIME_EXS],
    ["lib/demo/release.ex", exp.GRADUATE_RELEASE_EX],
    ["README.md", exp.GRADUATE_README],
  ];
  for (const [rel, content] of generatedDefaults) {
    if (fileSet.has(rel)) continue;
    entries.push({ name: `${ZIP_ROOT_DIR}/${rel}`, content });
    fileSet.add(rel);
  }

  const blob = exp.createZipBlob(entries);
  exp.triggerDownload(blob, ZIP_FILENAME);
  addAgentLog(
    "status",
    `Exported ${entries.length} files to ${ZIP_FILENAME} (includes priv/static assets, prod/runtime config, Demo.Release & README.md).`
  );
  return { filename: ZIP_FILENAME, fileCount: entries.length };
}

async function exportPlaygroundExs() {
  const [src, exp] = await Promise.all([
    vmFileOps.readFile("lib/demo_web/live/home_live.ex"),
    getExportImport(),
  ]);
  const exs = exp.buildPlaygroundExs(src);
  exp.triggerDownload(new Blob([exs], { type: "text/plain;charset=utf-8" }), "repro.exs");
  addAgentLog(
    "status",
    "Downloaded lib/demo_web/live/home_live.ex only as repro.exs (use Download Full Project (.zip) for multi-file or Ecto apps)."
  );
}

async function copyReproLink() {
  if (!vm) throw new Error("VM is still starting, try again in a moment.");
  const [exp, allFiles] = await Promise.all([
    getExportImport(),
    vmFileOps.listExportFiles().catch(() => []),
  ]);
  const liveFiles = allFiles.filter(
    (rel) => rel.startsWith("lib/demo_web/live/") && (rel.endsWith(".ex") || rel.endsWith(".heex"))
  );
  if (!liveFiles.includes("lib/demo_web/live/home_live.ex")) {
    liveFiles.unshift("lib/demo_web/live/home_live.ex");
  } else {
    liveFiles.sort((a, b) =>
      a === "lib/demo_web/live/home_live.ex"
        ? -1
        : b === "lib/demo_web/live/home_live.ex"
          ? 1
          : a.localeCompare(b)
    );
  }

  const payload = {};
  const enc = new TextEncoder();
  let totalBytes = 0;
  let count = 0;
  for (const rel of liveFiles) {
    if (count >= MAX_REPRO_FILES) break;
    let content = null;
    try {
      content = await vmFileOps.readFile(rel, { allowLocalMount: false });
    } catch {
      continue;
    }
    const size = enc.encode(content).byteLength;
    if (totalBytes + size > MAX_REPRO_BYTES) continue;
    payload[rel] = content;
    totalBytes += size;
    count += 1;
  }

  if (count === 0) {
    throw new Error("No LiveView files found under lib/demo_web/live/");
  }

  const token = await exp.encodeReproHash(payload);
  const url = `${location.origin}${location.pathname}#repro=${token}`;
  await navigator.clipboard.writeText(url).catch(() => {});
  addAgentLog(
    "status",
    `Copied shareable Repro URL (${count} file${count === 1 ? "" : "s"}, ${url.length} chars, zero backend storage)\n${url}`
  );
}

const MAX_REPRO_FILES = 20;
const MAX_REPRO_BYTES = 512 * 1024;

function isPrivateOrReservedIpv4(a, b, c, d) {
  if (
    !Number.isInteger(a) ||
    !Number.isInteger(b) ||
    !Number.isInteger(c) ||
    !Number.isInteger(d) ||
    a < 0 || a > 255 ||
    b < 0 || b > 255 ||
    c < 0 || c > 255 ||
    d < 0 || d > 255
  ) {
    return false;
  }
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function parseIpv6Hextets(raw) {
  let addr = String(raw || "").trim().toLowerCase();
  if (addr.startsWith("[") && addr.endsWith("]")) {
    addr = addr.slice(1, -1);
  }
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);
  if (!addr || !addr.includes(":")) return null;

  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const m4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(tail);
    if (!m4) return null;
    const octets = [Number(m4[1]), Number(m4[2]), Number(m4[3]), Number(m4[4])];
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dbl = addr.split("::");
  if (dbl.length > 2) return null;
  const left = dbl[0] ? dbl[0].split(":") : [];
  const right = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
  const missing = dbl.length === 2 ? 8 - (left.length + right.length) : 0;
  if (dbl.length === 1 && left.length !== 8) return null;
  if (dbl.length === 2 && missing < 1) return null;

  const groups = dbl.length === 2
    ? [...left, ...Array(missing).fill("0"), ...right]
    : left;
  if (groups.length !== 8) return null;

  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

function isExternalLoopbackOrLocalHost(hostname) {
  const lower = String(hostname || "").toLowerCase();
  const norm = lower.replace(/\.+$/, "");
  if (
    norm === "localhost" ||
    norm.endsWith(".localhost") ||
    norm === "local" ||
    norm.endsWith(".local") ||
    norm === "internal" ||
    norm.endsWith(".internal") ||
    norm === "::1" ||
    lower === "[::1]"
  ) {
    return true;
  }
  const m4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(norm);
  if (m4) {
    if (isPrivateOrReservedIpv4(Number(m4[1]), Number(m4[2]), Number(m4[3]), Number(m4[4]))) {
      return true;
    }
  }
  if (lower.includes(":")) {
    const h = parseIpv6Hextets(lower);
    if (!h) return true;
    const allZero0to5 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    // :: (unspecified) and ::1 (loopback)
    if (allZero0to5 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
    // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (site-local)
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
    // 64:ff9b:1::/48 (local-use NAT64)
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;

    const checkEmbeddedIpv4 = (hi, lo) =>
      isPrivateOrReservedIpv4((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff);
    // ::ffff:0:0/96 (IPv4-mapped), ::/96 (IPv4-compatible), ::ffff:0:0:0/96 (IPv4-translated), 64:ff9b::/96 (NAT64)
    const isIpv4Mapped =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff;
    const isIpv4Translated =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0;
    const isNat64 =
      h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    if ((isIpv4Mapped || allZero0to5 || isIpv4Translated || isNat64) && checkEmbeddedIpv4(h[6], h[7])) {
      return true;
    }
    // 2002::/16 (6to4 embedding IPv4 in hextets 1 and 2)
    if (h[0] === 0x2002 && checkEmbeddedIpv4(h[1], h[2])) {
      return true;
    }
  }
  return false;
}

function validateExternalHttpsUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  const check = validateEndpointUrl(trimmed, { selfOrigin: window.location.origin });
  if (!check.ok) {
    throw new Error(check.error);
  }
  const parsed = check.parsed;
  if (parsed.protocol !== "https:") {
    throw new Error(
      `Blocked disallowed import URL scheme ${parsed.protocol} (only https:// is permitted)`
    );
  }
  if (parsed.origin === window.location.origin) {
    throw new Error("Blocked same-origin import URL");
  }
  if (check.isLoopback || isExternalLoopbackOrLocalHost(parsed.hostname)) {
    throw new Error("Blocked loopback, private, or local import URL host");
  }
  return parsed.href;
}

function validateReproFiles(files) {
  if (!files || typeof files !== "object" || Array.isArray(files)) {
    throw new Error("Invalid repro payload format");
  }
  const entries = Object.entries(files);
  if (entries.length === 0) throw new Error("Repro payload contains no files");
  if (entries.length > MAX_REPRO_FILES) {
    throw new Error(`Repro payload exceeds maximum of ${MAX_REPRO_FILES} files`);
  }
  const enc = new TextEncoder();
  const validated = [];
  let totalBytes = 0;
  for (const [rawPath, content] of entries) {
    if (typeof content !== "string") {
      throw new Error(`Invalid file content for ${rawPath}`);
    }
    const abs = safeWorkspacePath(rawPath, { allowLocalMount: false });
    if (!abs.startsWith("/workspace/app/lib/")) {
      throw new Error(`Untrusted repro imports may only target lib/ (rejected ${rawPath})`);
    }
    const rel = abs.slice("/workspace/app/".length);
    const size = enc.encode(content).byteLength;
    totalBytes += size;
    if (totalBytes > MAX_REPRO_BYTES) {
      throw new Error("Repro payload exceeds 512 KiB total decompressed limit");
    }
    validated.push({ path: rel, content, bytes: size });
  }
  return { files: validated, totalBytes };
}

function hasInMemoryApiKeys() {
  return apiKeysByProvider.size > 0 || Boolean(modalDraftKey) || Boolean(llmKeyEl?.value?.trim());
}

function clearAllInMemoryApiKeys() {
  apiKeysByProvider.clear();
  modalDraftKey = null;
  if (llmKeyEl) llmKeyEl.value = "";
  if (isAiSettingsModalOpen()) {
    const urlCheck = validateEndpointUrl(aiBaseUrlEl?.value?.trim() || "");
    syncModalKeyField(Boolean(urlCheck.ok && urlCheck.isLoopback));
    renderModalProviderTabs();
  }
  syncKeyPill();
}

function hasUnlockedClusterVault() {
  if (!clusterManagerInstance) return false;
  try {
    const st = clusterManagerInstance.getState();
    const vs = st?.vaultStatus;
    return Boolean((st?.clusters && st.clusters.length > 0) || (vs && vs.mode === "encrypted_idb" && !vs.locked));
  } catch {
    return false;
  }
}

async function lockAndClearClusterVault() {
  if (!clusterManagerInstance) return false;
  const hadVault = hasUnlockedClusterVault();
  try {
    closeClusterConsoleModal();
    clusterJoinDialogInstance?.hide();
    await clusterManagerInstance.lockEncryptedVault();
  } catch {}
  return hadVault;
}

const TRUST_STORAGE_DEFAULT_HELP =
  "Mounts your persistent /data disk (saved projects, SQLite files, and PostgreSQL 17 databases).";
const TRUST_STORAGE_LOCKED_HELP = "Reload this tab to leave isolated sandbox mode.";
const TRUST_STORAGE_SANDBOX_ORIGIN_HELP = "Disabled in the isolated sandbox origin.";
const TRUST_APIKEYS_DEFAULT_HELP = "Keep your in-memory AI provider keys active in this tab.";
const TRUST_APIKEYS_LOCKED_HELP = "Reload this tab before entering or using AI API keys.";
const TRUST_APIKEYS_SANDBOX_ORIGIN_HELP = "Disabled in the isolated sandbox origin.";
const TRUST_VAULT_DEFAULT_HELP = "Allow unlocking your encrypted browser vault in this tab.";
const TRUST_VAULT_LOCKED_HELP = "Reload this tab to unlock your vault.";
const TRUST_VAULT_NEEDS_STORAGE_HELP = "Enable workspace storage above to allow browser vault access.";
const TRUST_VAULT_SANDBOX_ORIGIN_HELP = "Disabled in the isolated sandbox origin.";

let externalImportFlowInFlight = false;
let activeExternalImportPolicy = null;

function buildDedicatedSandboxUrlFromModalInput({ isRepo, spec, safeUrl }) {
  const base = getCrossOriginSandboxBase();
  if (!base) return null;
  const target = new URL("/", base);
  if (isRepo && spec) {
    const repoArg = spec.provider === "gitlab" ? `https://gitlab.com/${spec.projectPath}` : spec.projectPath;
    target.searchParams.set("repo", repoArg);
    if (spec.ref) target.searchParams.set("ref", spec.ref);
    if (spec.subdir) target.searchParams.set("subdir", spec.subdir);
  } else if (safeUrl) {
    target.searchParams.set("url", safeUrl);
  } else {
    return null;
  }
  return target.toString();
}

function buildDedicatedSandboxUrlFromCurrentLocation(loc = window.location) {
  const base = getCrossOriginSandboxBase();
  if (!base) return null;
  const target = new URL("/", base);
  try {
    const incomingParams = new URLSearchParams(String(loc?.search || ""));
    for (const key of ["repo", "ref", "subdir", "url"]) {
      const val = incomingParams.get(key);
      if (typeof val === "string" && val.trim()) {
        target.searchParams.set(key, val);
      }
    }
  } catch {}
  const rawHash = String(loc?.hash || "");
  if (rawHash.startsWith("#repro=") && rawHash.length > "#repro=".length) {
    target.hash = rawHash;
  }
  return target.toString();
}

function openDedicatedSandboxTab(sandboxUrl, sourceLabel) {
  const sandboxHost = getOriginHostLabel(sandboxUrl, "sandbox.phx.page");
  // Open about:blank without noopener so popup blocking is detectable (window.open with
  // noopener always returns null per HTML spec), sever opener immediately, then replace URL.
  const win = window.open("", "_blank");
  if (win) {
    try {
      win.opener = null;
    } catch {}
    win.location.replace(sandboxUrl);
    addAgentLog("status", `Opened ${sourceLabel} in isolated sandbox tab (${sandboxHost}).`);
    setSaveMetric(`Opened in sandbox (${sandboxHost})`, "ok");
    return true;
  }
  addAgentLog(
    "status",
    `Popup blocked while opening isolated sandbox (${sandboxHost}). Click the fallback link in the import modal to open it.`
  );
  setSaveMetric(`Popup blocked for sandbox (${sandboxHost})`, "warn");
  return false;
}

function detectPendingExternalUrlImport(loc = window.location) {
  if (externalImportHandled) return { hasPending: false, kind: null };
  const hash = String(loc?.hash || "");
  if (hash.startsWith("#repro=") && hash.length > "#repro=".length) {
    return { hasPending: true, kind: "repro" };
  }
  let searchParams;
  try {
    searchParams = new URLSearchParams(String(loc?.search || ""));
  } catch {
    return { hasPending: false, kind: null };
  }
  if ((searchParams.get("repo") || "").trim()) {
    return { hasPending: true, kind: "repo" };
  }
  if ((searchParams.get("url") || "").trim()) {
    return { hasPending: true, kind: "url" };
  }
  return { hasPending: false, kind: null };
}

function stripExternalImportUrlParams() {
  try {
    const clean = new URL(window.location.href);
    clean.searchParams.delete("url");
    clean.searchParams.delete("repo");
    clean.searchParams.delete("ref");
    clean.searchParams.delete("subdir");
    clean.searchParams.delete("join");
    clean.searchParams.delete("role");
    clean.searchParams.delete("variant");
    clean.searchParams.delete("label");
    if (clean.hash && (clean.hash.startsWith("#repro=") || clean.hash.startsWith("#ek="))) {
      clean.hash = "";
    }
    const nextUrl = `${clean.pathname}${clean.search}${clean.hash}`;
    window.history.replaceState(null, "", nextUrl);
  } catch {}
}

function recoverFromRejectedColdExternalUrlImport() {
  const wasCold = pendingColdExternalUrlBoot;
  externalImportHandled = true;
  pendingColdExternalUrlBoot = false;
  stripExternalImportUrlParams();
  if (wasCold && !sandboxStorageLocked && !IS_DEDICATED_SANDBOX_ORIGIN && manifest) {
    void bootPreset(currentPresetKey || "4c-1g", {
      forceTemporary: false,
      skipDirtyConfirm: true,
    });
  }
}

function getTrustControlRefs(prefix) {
  const sandboxRadio = $(`${prefix}-trust-sandbox`);
  const trustRadio = $(`${prefix}-trust-project`);
  const sandboxDesc = $(`${prefix}-trust-sandbox-desc`);
  const trustDesc = $(`${prefix}-trust-project-desc`);
  const permsPanel = $(`${prefix}-trust-perms-panel`);
  const storageRow = $(`${prefix}-perm-row-storage`);
  const storageCheckbox = $(`${prefix}-perm-storage`);
  const storageHelp = $(`${prefix}-perm-storage-help`);
  const apiKeysRow = $(`${prefix}-perm-row-apikeys`);
  const apiKeysCheckbox = $(`${prefix}-perm-apikeys`);
  const apiKeysHelp = $(`${prefix}-perm-apikeys-help`);
  const vaultRow = $(`${prefix}-perm-row-vault`);
  const vaultCheckbox = $(`${prefix}-perm-vault`);
  const vaultHelp = $(`${prefix}-perm-vault-help`);
  const confirmBtn =
    prefix === "import" ? btnImportConfirm : btnUntrustedImportConfirm;
  const modalRoot = prefix === "import" ? importModal : untrustedImportModal;
  const sandboxCard = modalRoot?.querySelector('[data-trust-card="sandbox"]') || null;
  const trustCard = modalRoot?.querySelector('[data-trust-card="trust"]') || null;
  return {
    sandboxRadio,
    trustRadio,
    sandboxDesc,
    trustDesc,
    permsPanel,
    storageRow,
    storageCheckbox,
    storageHelp,
    apiKeysRow,
    apiKeysCheckbox,
    apiKeysHelp,
    vaultRow,
    vaultCheckbox,
    vaultHelp,
    confirmBtn,
    sandboxCard,
    trustCard,
  };
}

function syncTrustControlsUi(prefix) {
  const refs = getTrustControlRefs(prefix);
  const isTrust = Boolean(refs.trustRadio?.checked);
  const crossOriginSandbox = getCrossOriginSandboxBase();
  const primaryHost = getOriginHostLabel(CONFIGURED_PRIMARY_ORIGIN, "phx.page");
  const currentHostLabel = CURRENT_HOST || primaryHost;

  refs.sandboxCard?.classList.toggle("is-selected", !isTrust);
  refs.trustCard?.classList.toggle("is-selected", isTrust);
  refs.trustRadio?.setAttribute("aria-expanded", isTrust ? "true" : "false");

  if (refs.sandboxDesc) {
    if (IS_DEDICATED_SANDBOX_ORIGIN) {
      refs.sandboxDesc.textContent =
        `Runs in this isolated sandbox origin (${currentHostLabel}) with a temporary VM. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed.`;
    } else if (crossOriginSandbox) {
      const sandboxHost = getOriginHostLabel(crossOriginSandbox, "sandbox.phx.page");
      refs.sandboxDesc.textContent =
        `Opens in an isolated sandbox origin (${sandboxHost}) with a temporary VM. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed.`;
    } else {
      refs.sandboxDesc.textContent =
        "Local dev mode runs the temporary VM in this origin. Saved projects, databases, API keys, and browser vault are detached.";
    }
  }
  if (refs.trustDesc) {
    if (IS_DEDICATED_SANDBOX_ORIGIN) {
      refs.trustDesc.textContent =
        `Open ${primaryHost} to trust a project with persistent storage, API keys, or browser vault.`;
    } else if (crossOriginSandbox) {
      refs.trustDesc.textContent =
        `Runs directly on this origin (${currentHostLabel}) where your workspace and browser storage live. Only trust code you wrote or audited.`;
    } else {
      refs.trustDesc.textContent =
        "Runs directly on this origin where your workspace and browser storage live. Only trust code you wrote or audited.";
    }
  }

  if (refs.permsPanel) {
    const collapsed = !isTrust;
    refs.permsPanel.classList.toggle("is-collapsed", collapsed);
    refs.permsPanel.setAttribute("aria-hidden", collapsed ? "true" : "false");
    if ("inert" in refs.permsPanel) {
      refs.permsPanel.inert = collapsed;
    }
  }

  // Enforce non-escalation rules when tab is already sandboxed or tainted
  const storageLocked = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked);
  if (refs.storageCheckbox) {
    if (storageLocked) {
      refs.storageCheckbox.checked = false;
      refs.storageCheckbox.disabled = true;
    } else {
      refs.storageCheckbox.disabled = false;
    }
  }
  refs.storageRow?.classList.toggle("is-locked", storageLocked);
  if (refs.storageHelp) {
    refs.storageHelp.textContent = IS_DEDICATED_SANDBOX_ORIGIN
      ? TRUST_STORAGE_SANDBOX_ORIGIN_HELP
      : sandboxStorageLocked
        ? TRUST_STORAGE_LOCKED_HELP
        : TRUST_STORAGE_DEFAULT_HELP;
  }

  const storageEnabled = Boolean(!storageLocked && refs.storageCheckbox?.checked);

  const apiKeysLocked = Boolean(
    IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked || apiKeysLockedByUntrusted || !storageEnabled
  );
  if (refs.apiKeysCheckbox) {
    if (apiKeysLocked) {
      refs.apiKeysCheckbox.checked = false;
      refs.apiKeysCheckbox.disabled = true;
    } else {
      refs.apiKeysCheckbox.disabled = false;
    }
  }
  refs.apiKeysRow?.classList.toggle("is-locked", apiKeysLocked);
  if (refs.apiKeysHelp) {
    refs.apiKeysHelp.textContent = IS_DEDICATED_SANDBOX_ORIGIN
      ? TRUST_APIKEYS_SANDBOX_ORIGIN_HELP
      : apiKeysLockedByUntrusted || sandboxStorageLocked
        ? TRUST_APIKEYS_LOCKED_HELP
        : !storageEnabled
          ? "Enable workspace storage above to keep AI API keys in this tab."
          : TRUST_APIKEYS_DEFAULT_HELP;
  }

  const vaultLocked = Boolean(
    IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked || sessionTaintedByUntrustedImport || !storageEnabled
  );
  if (refs.vaultCheckbox) {
    if (vaultLocked) {
      refs.vaultCheckbox.checked = false;
      refs.vaultCheckbox.disabled = true;
    } else {
      refs.vaultCheckbox.disabled = false;
    }
  }
  refs.vaultRow?.classList.toggle("is-locked", vaultLocked);
  if (refs.vaultHelp) {
    refs.vaultHelp.textContent = IS_DEDICATED_SANDBOX_ORIGIN
      ? TRUST_VAULT_SANDBOX_ORIGIN_HELP
      : sessionTaintedByUntrustedImport
        ? TRUST_VAULT_LOCKED_HELP
        : !storageEnabled
          ? TRUST_VAULT_NEEDS_STORAGE_HELP
          : TRUST_VAULT_DEFAULT_HELP;
  }

  if (refs.confirmBtn) {
    refs.confirmBtn.textContent = isTrust ? "Trust and import" : "Run in sandbox";
  }
}

function resetTrustControls(prefix) {
  const refs = getTrustControlRefs(prefix);
  if (refs.sandboxRadio) refs.sandboxRadio.checked = true;
  if (refs.trustRadio) refs.trustRadio.checked = false;
  if (refs.storageCheckbox) refs.storageCheckbox.checked = !(IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked);
  if (refs.apiKeysCheckbox) refs.apiKeysCheckbox.checked = false;
  if (refs.vaultCheckbox) refs.vaultCheckbox.checked = false;
  syncTrustControlsUi(prefix);
}

function readTrustPolicyFromControls(prefix) {
  const refs = getTrustControlRefs(prefix);
  const isTrust = Boolean(refs.trustRadio?.checked);
  if (!isTrust) {
    return {
      mode: "sandbox",
      allowStorage: false,
      allowApiKeys: false,
      allowVault: false,
    };
  }
  const allowStorage = Boolean(!IS_DEDICATED_SANDBOX_ORIGIN && !sandboxStorageLocked && refs.storageCheckbox?.checked);
  const allowApiKeys = Boolean(
    allowStorage &&
      !apiKeysLockedByUntrusted &&
      refs.apiKeysCheckbox?.checked
  );
  const allowVault = Boolean(allowStorage && !sessionTaintedByUntrustedImport && refs.vaultCheckbox?.checked);
  return {
    mode: "trust",
    allowStorage,
    allowApiKeys,
    allowVault,
  };
}

function bindTrustControls(prefix) {
  const refs = getTrustControlRefs(prefix);
  refs.sandboxRadio?.addEventListener("change", () => syncTrustControlsUi(prefix));
  refs.trustRadio?.addEventListener("change", () => syncTrustControlsUi(prefix));
  refs.storageCheckbox?.addEventListener("change", () => syncTrustControlsUi(prefix));
  refs.apiKeysCheckbox?.addEventListener("change", () => syncTrustControlsUi(prefix));
  refs.vaultCheckbox?.addEventListener("change", () => syncTrustControlsUi(prefix));
  resetTrustControls(prefix);
}

bindTrustControls("import");
bindTrustControls("untrusted");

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
  resetTrustControls("import");
  void getExportImport().catch(() => {});
  hideLiveQrHoverPopover();
  importModal.classList.remove("hidden");
  inpImportUrl?.focus();
}

async function applyImportTrustPolicy({
  allowStorage = false,
  allowApiKeys = false,
  allowVault = false,
  sourceLabel = "external code",
  needsPersistentReboot = false,
} = {}) {
  const effectiveAllowStorage = Boolean(allowStorage && !sandboxStorageLocked && !IS_DEDICATED_SANDBOX_ORIGIN);
  const effectiveAllowApiKeys = Boolean(
    effectiveAllowStorage && allowApiKeys && !apiKeysLockedByUntrusted
  );
  const effectiveAllowVault = Boolean(effectiveAllowStorage && allowVault && !sessionTaintedByUntrustedImport);
  const effectivePolicy = {
    allowStorage: effectiveAllowStorage,
    allowApiKeys: effectiveAllowApiKeys,
    allowVault: effectiveAllowVault,
  };

  // 1. Always unmount any local File System Access folder so host files are never silently exposed
  if (activeMount || activeMountInfo || unmountInFlightPromise) {
    const mountLabel = activeMountInfo?.name || "/mnt/local";
    await unmountLocalFolder({ refreshTree: false, throwOnError: true });
    addAgentLog("status", `Unmounted local folder "${mountLabel}" before importing ${sourceLabel}.`);
  }

  // 2. Enforce Vault isolation whenever allowVault is false (or storage is detached)
  if (!effectiveAllowVault) {
    sessionTaintedByUntrustedImport = true;
    await stopP2pShare({ closeModal: true });
    clearTabShareClusterIds();
    const hadClusterVault = await lockAndClearClusterVault();
    setP2pApprovalMode("approval");
    if (hadClusterVault) {
      addAgentLog(
        "status",
        "Locked cluster vault and cleared in-memory cluster keys before applying external import."
      );
    }
  }

  // 3. Enforce monotonic AI API key isolation and detach llmProxy whenever allowApiKeys is false
  if (!effectiveAllowApiKeys) {
    apiKeysLockedByUntrusted = true;
    detachLlmProxy();
    const hadKeys = hasInMemoryApiKeys();
    clearAllInMemoryApiKeys();
    if (hadKeys) {
      addAgentLog(
        "status",
        "Cleared in-memory AI API keys before applying external import. Reload this tab before re-entering API keys."
      );
    }
  }

  // 4. Enforce hard block-device sandbox isolation whenever allowStorage is false
  if (!effectiveAllowStorage) {
    sandboxStorageLocked = true;
    detachLlmProxy();
    closeDbConfirmModal({ restoreFocus: false });
    closeDbResetModal({ restoreFocus: false });
    mountModal?.classList.add("hidden");
    opfsHeldByOtherTab = false;
    opfsUnavailableInSession = false;
    tempBannerDismissed = false;

    const needsSandboxReboot = Boolean(vmDataDiskPersistent || opfsMountedInVm || !vm);
    if (needsSandboxReboot) {
      addAgentLog(
        "status",
        `Restarting into an isolated temporary VM before importing ${sourceLabel}...`
      );
      const beforeGen = bootGen;
      await bootPreset(currentPresetKey || "4c-1g", {
        forceTemporary: true,
        skipDirtyConfirm: true,
      });
      if (!vm || lastSuccessfulBootGen !== bootGen || bootGen <= beforeGen) {
        releaseOpfsLock();
        syncStorageBadge();
        showTempStorageBanner("sandbox");
        return { ok: false, aborted: true, activeGen: bootGen, policy: effectivePolicy };
      }
    } else {
      releaseOpfsLock();
    }

    syncStorageBadge();
    showTempStorageBanner("sandbox");

    // Verify persistent OPFS is detached before writing or executing any imported file
    if (!vm || vmDataDiskPersistent || opfsMountedInVm) {
      throw new Error("Isolated sandbox verification failed because persistent storage remained attached");
    }
    return { ok: true, activeGen: bootGen, policy: effectivePolicy };
  }

  // 5. Trusted storage path, reboot cleanly into persistent OPFS when cold URL boot started sterile
  let persistentFallbackWarning = null;
  if (needsPersistentReboot && (!vm || !vmDataDiskPersistent)) {
    addAgentLog(
      "status",
      `Mounting persistent workspace before importing ${sourceLabel}...`
    );
    const beforeGen = bootGen;
    await bootPreset(currentPresetKey || "4c-1g", {
      forceTemporary: false,
      skipDirtyConfirm: true,
    });
    if (!vm || lastSuccessfulBootGen !== bootGen || bootGen <= beforeGen) {
      return { ok: false, aborted: true, activeGen: bootGen, policy: effectivePolicy };
    }
  }

  if (effectiveAllowStorage && !vmDataDiskPersistent) {
    persistentFallbackWarning = opfsHeldByOtherTab
      ? "Workspace storage is in use by another tab. Imported into temporary memory instead."
      : "Persistent browser storage is unavailable in this session. Imported into temporary memory instead.";
    addAgentLog("status", persistentFallbackWarning);
    setSaveMetric(persistentFallbackWarning, "pending");
  }

  return { ok: true, activeGen: bootGen, policy: effectivePolicy, warning: persistentFallbackWarning };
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
  pendingExternalImport = {
    onConfirm,
    myGen,
    sourceLabel,
    isColdUrlBoot: Boolean(isColdUrlBoot || pendingColdExternalUrlBoot),
  };
  untrustedImportTitle.textContent = title;
  untrustedImportDesc.textContent = desc;
  untrustedImportList.textContent = summaryLines.join("\n");
  if (untrustedImportKeyNote) {
    if (activeMountInfo) {
      untrustedImportKeyNote.textContent = `Mounted local folder "${activeMountInfo.name}" (${activeMountInfo.readOnly ? "RO" : "RW"}) at /mnt/local will be unmounted before applying this import.`;
      untrustedImportKeyNote.classList.remove("hidden");
    } else {
      untrustedImportKeyNote.textContent = "";
      untrustedImportKeyNote.classList.add("hidden");
    }
  }
  resetTrustControls("untrusted");
  hideLiveQrHoverPopover();
  untrustedImportModal.classList.remove("hidden");
  requestAnimationFrame(() => {
    const refs = getTrustControlRefs("untrusted");
    (refs.sandboxRadio || btnUntrustedImportConfirm)?.focus();
  });
}

function cancelUntrustedImport() {
  const wasColdUrlBoot = Boolean(pendingExternalImport?.isColdUrlBoot || pendingColdExternalUrlBoot);
  externalImportHandled = true;
  pendingExternalImport = null;
  pendingColdExternalUrlBoot = false;
  untrustedImportModal?.classList.add("hidden");
  if (untrustedImportKeyNote) {
    untrustedImportKeyNote.textContent = "";
    untrustedImportKeyNote.classList.add("hidden");
  }
  stripExternalImportUrlParams();
  addAgentLog("status", "Cancelled external code import.");
  if (wasColdUrlBoot && !sandboxStorageLocked && !IS_DEDICATED_SANDBOX_ORIGIN && manifest) {
    void bootPreset(currentPresetKey || "4c-1g", {
      forceTemporary: false,
      skipDirtyConfirm: true,
    });
  }
}

async function confirmUntrustedImport() {
  if (externalImportFlowInFlight) return;
  const pending = pendingExternalImport;
  const policy = readTrustPolicyFromControls("untrusted");
  const wasColdUrlBoot = Boolean(pending?.isColdUrlBoot || pendingColdExternalUrlBoot);

  if (policy.mode === "sandbox" || !policy.allowStorage) {
    const sandboxUrl = buildDedicatedSandboxUrlFromCurrentLocation(window.location);
    if (sandboxUrl) {
      externalImportHandled = true;
      pendingExternalImport = null;
      pendingColdExternalUrlBoot = false;
      untrustedImportModal?.classList.add("hidden");
      window.location.replace(sandboxUrl);
      return;
    }
  }

  externalImportHandled = true;
  pendingExternalImport = null;
  pendingColdExternalUrlBoot = false;
  untrustedImportModal?.classList.add("hidden");
  if (untrustedImportKeyNote) {
    untrustedImportKeyNote.textContent = "";
    untrustedImportKeyNote.classList.add("hidden");
  }
  if (!pending || pending.myGen !== bootGen) return;

  externalImportFlowInFlight = true;
  try {
    const policyRes = await applyImportTrustPolicy({
      ...policy,
      sourceLabel: pending.sourceLabel || "external code",
      needsPersistentReboot: Boolean(
        wasColdUrlBoot && policy.allowStorage && !vmDataDiskPersistent && !sandboxStorageLocked
      ),
    });
    if (!policyRes.ok) {
      addAgentLog("status", "External import cancelled during workspace switch.");
      return;
    }
    await pending.onConfirm(policyRes.activeGen, policyRes.policy);
  } catch (err) {
    addAgentLog("error", `External import failed (${err.message})`);
  } finally {
    externalImportFlowInFlight = false;
  }
}

btnUntrustedImportCancel?.addEventListener("click", cancelUntrustedImport);
btnUntrustedImportConfirm?.addEventListener("click", confirmUntrustedImport);

function buildRepoImportSummaryLines(spec) {
  const lines = [
    `Provider ${spec.provider === "gitlab" ? "GitLab" : "GitHub"}`,
    `Repository ${spec.projectPath}`,
    `Ref ${spec.ref || "default branch (HEAD)"}`,
  ];
  if (spec.subdir) {
    lines.push(`Subdirectory ${spec.subdir}`);
  }
  lines.push(`Project ${spec.projectSlug}`);
  lines.push(`Source ${spec.canonicalUrl}`);
  return lines;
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
      await waitForOpfsWorkspaceReady(activeGen);
      if (currentOpfsWorkspaceGen === activeGen && currentOpfsWorkspaceTask) {
        await currentOpfsWorkspaceTask.catch(() => {});
      }
      if (activeGen !== bootGen || !vm) return;
      await importGitRepository(spec, activeGen, policy);
    },
  });
}

async function importGitRepository(spec, expectedGen = bootGen, trustPolicy = null) {
  if (!vm || expectedGen !== bootGen) return;
  if (
    (sandboxStorageLocked || (trustPolicy && !trustPolicy.allowStorage)) &&
    (vmDataDiskPersistent || opfsMountedInVm)
  ) {
    addAgentLog("error", "Blocked repository import because isolated sandbox mode was not active.");
    return;
  }
  if (repoImportInFlightGen === expectedGen || templateSwitchInFlightGen === expectedGen) {
    addAgentLog("status", "Another workspace import or template switch is already in progress.");
    return;
  }
  const myGen = expectedGen;
  repoImportInFlightGen = myGen;
  setSaveMetric(`Downloading ${spec.displayLabel}...`, "pending");
  addAgentLog("status", `Downloading repository archive for ${spec.displayLabel}...`);
  try {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen || !vm) return;

    const exp = await getExportImport();
    if (myGen !== bootGen || !vm) return;

    const archiveUrl = exp.buildGitArchiveUrl(spec, GIT_MIRROR_BASE);
    const gzipBytes = await exp.fetchGitArchive(archiveUrl, {
      maxBytes: exp.MAX_GIT_ARCHIVE_BYTES,
    });
    if (myGen !== bootGen || !vm) return;

    setSaveMetric(`Extracting ${spec.displayLabel}...`, "pending");
    const extracted = await exp.extractTarGzArchive(gzipBytes, {
      subdir: spec.subdir || undefined,
    });
    if (myGen !== bootGen || !vm) return;

    if (
      (sandboxStorageLocked || (trustPolicy && !trustPolicy.allowStorage)) &&
      (vmDataDiskPersistent || opfsMountedInVm)
    ) {
      throw new Error("Refusing sandboxed repository write while persistent storage is attached");
    }

    setSaveMetric(`Writing ${extracted.files.length} files to project ${spec.projectSlug}...`, "pending");
    maybeCheckStoragePressureBeforeSync();
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen || !vm) return;

    const importRes = await wdb.importExternalProject({
      slug: spec.projectSlug,
      name: spec.displayLabel,
      template: extracted.isPhoenix ? "git-phoenix" : "git-repo",
      files: extracted.files,
      isPhoenix: extracted.isPhoenix,
    });
    if (myGen !== bootGen || !vm) return;
    await stopP2pShare({ closeModal: true });
    clearTabShareClusterIds(importRes?.project?.slug || spec.projectSlug);
    if (myGen !== bootGen || !vm) return;
    if (!sandboxStorageLocked && isPersistentOpfsActive()) {
      void onRealUserPersistAction();
    }

    workbenchInstance?.clearCache();
    clearCachedDbConfigSnippet();
    if (importRes.db) {
      renderMachineDbStatus(importRes.db);
    }
    dbViewerInstance?.resetSession();
    rebindAllTerminals();

    await refreshFileTree({ defaultOpen: extracted.suggestedOpenFile || null });
    if (myGen !== bootGen || !vm) return;

    if (extracted.suggestedOpenFile) {
      const wb = await getWorkbench();
      if (myGen === bootGen) {
        await wb.openFile(extracted.suggestedOpenFile, { focus: extracted.isPhoenix }).catch(() => {});
      }
    }
    if (myGen !== bootGen || !vm) return;

    const skipNote = extracted.skipped > 0 ? `, ${extracted.skipped} skipped` : "";
    if (extracted.isPhoenix) {
      showMixDepsBanner("Repository imported, fetch deps and restart");
      logVm(
        `[repo] Imported Phoenix repository ${spec.displayLabel} into project ${importRes.project.slug} (${extracted.files.length} files${skipNote})`
      );
      if (importRes.pgWarning) {
        logVm(`[repo] PostgreSQL setup note (${importRes.pgWarning})`);
        addAgentLog(
          "status",
          `Detected PostgreSQL in ${spec.displayLabel}. Start PostgreSQL 17 from the Workspace menu if needed.`
        );
      }
      addAgentLog(
        "status",
        `Imported Phoenix repository ${spec.displayLabel} (${extracted.files.length} files). Fetching dependencies and starting Phoenix...`
      );
      const restartRes = await restartPhoenixServer({
        fetchDeps: true,
        needCompile: true,
        skipStop: true,
        openLogs: true,
        reason: `Starting imported repository ${spec.displayLabel}`,
      });
      if (myGen !== bootGen || !vm) return;
      if (restartRes?.ok) {
        setSaveMetric(`Imported and started ${spec.displayLabel}`, "ok");
      } else {
        showMixDepsBanner(
          restartRes?.nifHint || "Repository imported, install deps and restart Phoenix",
          { isError: Boolean(restartRes?.nifHint) }
        );
        setSaveMetric(`Imported ${spec.displayLabel}, check Logs to finish setup`, "pending");
      }
    } else {
      hideMixDepsBanner();
      resetPreviewBusyOverlay();
      const nonPhxMsg = `Imported ${spec.displayLabel}. Not a Phoenix project, so Live Preview is unavailable. Opened Terminal so you can inspect or run it directly.`;
      setSaveMetric(`Imported ${spec.displayLabel} (opened Terminal)`, "ok");
      logVm(`[repo] ${nonPhxMsg}`);
      addAgentLog("status", nonPhxMsg);
      await openOrFocusTerminal().catch(() => {});
    }
  } catch (err) {
    if (myGen !== bootGen || err?.code === "WORKSPACE_DISPOSED") return;
    resetPreviewBusyOverlay();
    const msg = err?.message || String(err);
    logVm(`[repo] Repository import failed (${msg})`);
    setSaveMetric(`Import failed (${msg})`, "err");
    addAgentLog("error", `Repository import failed (${msg})`);
  } finally {
    if (repoImportInFlightGen === myGen) {
      repoImportInFlightGen = 0;
    }
  }
}

async function maybeImportFromUrlOrHash(myGen) {
  const isColdUrlBoot = Boolean(pendingColdExternalUrlBoot);
  const sterileSandboxPolicy = {
    allowStorage: false,
    allowApiKeys: false,
    allowVault: false,
  };
  const runDirectDedicatedSandboxImport = async (onRun) => {
    externalImportHandled = true;
    pendingColdExternalUrlBoot = false;
    sandboxStorageLocked = true;
    sessionTaintedByUntrustedImport = true;
    apiKeysLockedByUntrusted = true;
    detachLlmProxy();
    clearAllInMemoryApiKeys();
    if (!vm || vmDataDiskPersistent || opfsMountedInVm) {
      throw new Error("Isolated sandbox verification failed because persistent storage remained attached");
    }
    await onRun(myGen, sterileSandboxPolicy);
  };

  const hash = location.hash || "";
  if (hash.startsWith("#repro=")) {
    try {
      const exp = await getExportImport();
      const rawFiles = await exp.decodeReproHash(hash.slice("#repro=".length), MAX_REPRO_BYTES);
      const { files, totalBytes } = validateReproFiles(rawFiles);
      if (myGen !== bootGen) return;

      const applyReproFiles = async (activeGen) => {
        await waitForOpfsWorkspaceReady(activeGen);
        if (currentOpfsWorkspaceGen === activeGen && currentOpfsWorkspaceTask) {
          await currentOpfsWorkspaceTask.catch(() => {});
        }
        if (activeGen !== bootGen || !vm) return;
        await workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
        const written = [];
        for (const f of files) {
          await vmFileOps.writeFile(f.path, f.content, { allowLocalMount: false });
          written.push({ path: f.path, content: f.content });
        }
        if (written.length > 0) {
          expertLspInstance?.syncExternalWrites(written);
        }
        await refreshFileTree().catch(() => {});
        addAgentLog("status", `Imported ${files.length} file(s) from shareable Repro URL.`);
      };

      if (IS_DEDICATED_SANDBOX_ORIGIN) {
        await runDirectDedicatedSandboxImport(applyReproFiles);
        return;
      }

      const summaryLines = files.map(
        (f) => `- ${f.path} (${(f.bytes / 1024).toFixed(1)} KiB)`
      );
      showUntrustedImportConfirmation({
        title: "Confirm Shareable Repro Import (#repro=)",
        desc: `This link wants to write ${files.length} file(s) (${(totalBytes / 1024).toFixed(1)} KiB total) inside lib/`,
        summaryLines,
        sourceLabel: "shareable repro link",
        myGen,
        isColdUrlBoot,
        onConfirm: applyReproFiles,
      });
    } catch (err) {
      addAgentLog("error", `Repro URL import rejected (${err.message})`);
      recoverFromRejectedColdExternalUrlImport();
    }
    return;
  }

  const searchParams = new URLSearchParams(location.search);
  const repoParam = searchParams.get("repo");
  if (repoParam) {
    try {
      const exp = await getExportImport();
      const refParam = searchParams.get("ref") || undefined;
      const subdirParam = searchParams.get("subdir") || undefined;
      const spec = exp.parseRepoImportSpec(repoParam, { ref: refParam, subdir: subdirParam });
      if (myGen !== bootGen) return;

      if (IS_DEDICATED_SANDBOX_ORIGIN) {
        await runDirectDedicatedSandboxImport(async (activeGen, policy) => {
          await waitForOpfsWorkspaceReady(activeGen);
          if (currentOpfsWorkspaceGen === activeGen && currentOpfsWorkspaceTask) {
            await currentOpfsWorkspaceTask.catch(() => {});
          }
          if (activeGen !== bootGen || !vm) return;
          await importGitRepository(spec, activeGen, policy);
        });
        return;
      }

      requestRepoImportConfirmation(spec, {
        title: "Confirm Repository Import (?repo=)",
        desc: "This link wants to download a public repository archive into an isolated workspace project.",
        myGen,
        isColdUrlBoot,
      });
    } catch (err) {
      addAgentLog("error", `Repository import rejected (${err.message})`);
      setSaveMetric(`Repository import rejected (${err.message})`, "err");
      recoverFromRejectedColdExternalUrlImport();
    }
    return;
  }

  const urlParam = searchParams.get("url");
  if (urlParam) {
    try {
      const safeUrl = validateExternalHttpsUrl(urlParam);
      if (myGen !== bootGen) return;

      const applyUrlImport = async (activeGen, policy) => {
        await waitForOpfsWorkspaceReady(activeGen);
        if (currentOpfsWorkspaceGen === activeGen && currentOpfsWorkspaceTask) {
          await currentOpfsWorkspaceTask.catch(() => {});
        }
        if (activeGen !== bootGen || !vm) return;
        activeExternalImportPolicy = policy;
        try {
          const myGen = activeGen;
          await importExsUrl(safeUrl, myGen);
        } finally {
          activeExternalImportPolicy = null;
        }
      };

      if (IS_DEDICATED_SANDBOX_ORIGIN) {
        await runDirectDedicatedSandboxImport(applyUrlImport);
        return;
      }

      showUntrustedImportConfirmation({
        title: "Confirm External .exs URL Import (?url=)",
        desc: "This link wants to fetch remote code and overwrite lib/demo_web/live/home_live.ex",
        summaryLines: [`URL ${safeUrl}`, "Target lib/demo_web/live/home_live.ex"],
        sourceLabel: safeUrl,
        myGen,
        isColdUrlBoot,
        onConfirm: applyUrlImport,
      });
    } catch (err) {
      addAgentLog("error", `URL import rejected (${err.message})`);
      recoverFromRejectedColdExternalUrlImport();
    }
  }
}

async function importExsUrl(rawUrl, expectedGen = bootGen) {
  try {
    if (expectedGen !== bootGen) return;
    const safeUrl = validateExternalHttpsUrl(rawUrl);
    const res = await fetch(safeUrl, { credentials: "omit", redirect: "error" });
    if (expectedGen !== bootGen) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    if (res.url) validateExternalHttpsUrl(res.url);
    let buf;
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (expectedGen !== bootGen) {
            try { await reader.cancel(); } catch {}
            return;
          }
          if (done) break;
          if (value && value.byteLength > 0) {
            total += value.byteLength;
            if (total > MAX_REPRO_BYTES) {
              try { await reader.cancel(); } catch {}
              throw new Error("Imported .exs file exceeds 512 KiB limit");
            }
            chunks.push(value);
          }
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      buf = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        buf.set(c, off);
        off += c.byteLength;
      }
    } else {
      buf = new Uint8Array(await res.arrayBuffer());
      if (buf.byteLength > MAX_REPRO_BYTES) {
        throw new Error("Imported .exs file exceeds 512 KiB limit");
      }
    }
    const text = new TextDecoder().decode(buf);
    if (expectedGen !== bootGen) return;
    const policy = activeExternalImportPolicy || {
      allowStorage: false,
      allowApiKeys: false,
      allowVault: false,
    };
    if ((sandboxStorageLocked || !policy.allowStorage) && (vmDataDiskPersistent || opfsMountedInVm)) {
      throw new Error("Refusing sandboxed .exs import while persistent storage is attached");
    }
    if (!policy.allowVault) {
      sessionTaintedByUntrustedImport = true;
      await stopP2pShare({ closeModal: true });
      clearTabShareClusterIds();
      await workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
      const hadClusterVault = await lockAndClearClusterVault();
      setP2pApprovalMode("approval");
      if (hadClusterVault) {
        addAgentLog(
          "status",
          "Locked cluster vault and cleared in-memory cluster keys before applying remote .exs import."
        );
      }
    } else {
      await workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
    }
    if (!policy.allowApiKeys) {
      apiKeysLockedByUntrusted = true;
      detachLlmProxy();
      const hadKeys = hasInMemoryApiKeys();
      clearAllInMemoryApiKeys();
      if (hadKeys) {
        addAgentLog(
          "status",
          "Cleared in-memory AI API keys before applying remote .exs import. Reload this tab before re-entering API keys."
        );
      }
    }
    if (activeMount || activeMountInfo || unmountInFlightPromise) {
      await unmountLocalFolder({ refreshTree: false, throwOnError: true });
      if (expectedGen !== bootGen) return;
      addAgentLog("status", "Unmounted /mnt/local before applying remote .exs import.");
    }
    await vmFileOps.writeFile("lib/demo_web/live/home_live.ex", text, { allowLocalMount: false });
    if (expectedGen !== bootGen) return;
    expertLspInstance?.syncExternalWrites([{ path: "lib/demo_web/live/home_live.ex", content: text }]);
    const wb = await getWorkbench();
    if (expectedGen !== bootGen) return;
    await wb.openFile("lib/demo_web/live/home_live.ex");
    addAgentLog("status", `Imported ${safeUrl} into lib/demo_web/live/home_live.ex`);
  } catch (err) {
    if (expectedGen !== bootGen) return;
    addAgentLog("error", `Import failed (${err.message})`);
  }
}

// ---- Unified Live Preview (1-Node Cluster), Persistence & Guest Waiting Room ----
const P2P_ACCESS_MODE_STORAGE_KEY = "phx_poc_p2p_access_mode";
const PHX_SHARE_CLUSTER_ID_PREFIX = "phx_share_cluster_id_";
const MIN_NEW_VAULT_PASSPHRASE_LENGTH = 10;
const MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH = 4;

function loadSavedP2pAccessMode() {
  try {
    return localStorage.getItem(P2P_ACCESS_MODE_STORAGE_KEY) === "open" ? "open" : "approval";
  } catch {
    return "approval";
  }
}

function getActiveProjectSlug() {
  try {
    const slug = workspaceDbInstance?.getActiveProject?.()?.slug;
    return typeof slug === "string" && slug.trim() ? slug.trim() : "default";
  } catch {
    return "default";
  }
}

function getActiveProjectName() {
  try {
    const name = workspaceDbInstance?.getActiveProject?.()?.name;
    return typeof name === "string" && name.trim() ? name.trim() : "Live Preview";
  } catch {
    return "Live Preview";
  }
}

function readTabShareClusterId(slug = getActiveProjectSlug()) {
  try {
    const raw = sessionStorage.getItem(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`);
    return typeof raw === "string" && /^[a-z2-7]{26}$/.test(raw) ? raw : null;
  } catch {
    return null;
  }
}

function writeTabShareClusterId(clusterId, slug = getActiveProjectSlug()) {
  try {
    if (typeof clusterId === "string" && /^[a-z2-7]{26}$/.test(clusterId)) {
      sessionStorage.setItem(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`, clusterId);
    } else {
      sessionStorage.removeItem(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`);
    }
  } catch {}
}

function clearTabShareClusterIds(extraSlug = null) {
  const oldIds = new Set();
  try {
    const curKey = `${PHX_SHARE_CLUSTER_ID_PREFIX}${getActiveProjectSlug()}`;
    const curVal = sessionStorage.getItem(curKey);
    if (typeof curVal === "string" && /^[a-z2-7]{26}$/.test(curVal)) oldIds.add(curVal);
    sessionStorage.removeItem(curKey);
    if (typeof extraSlug === "string" && extraSlug.trim()) {
      const exKey = `${PHX_SHARE_CLUSTER_ID_PREFIX}${extraSlug.trim()}`;
      const exVal = sessionStorage.getItem(exKey);
      if (typeof exVal === "string" && /^[a-z2-7]{26}$/.test(exVal)) oldIds.add(exVal);
      sessionStorage.removeItem(exKey);
    }
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (typeof k === "string" && k.startsWith(PHX_SHARE_CLUSTER_ID_PREFIX)) {
        const v = sessionStorage.getItem(k);
        if (typeof v === "string" && /^[a-z2-7]{26}$/.test(v)) oldIds.add(v);
        sessionStorage.removeItem(k);
      }
    }
  } catch {}
  if (clusterManagerInstance) {
    const curSt = clusterManagerInstance.getState?.();
    if (
      curSt?.activeClusterId &&
      clusterManagerInstance.isEphemeralCluster?.(curSt.activeClusterId)
    ) {
      oldIds.add(curSt.activeClusterId);
    }
    for (const oldCid of oldIds) {
      if (clusterManagerInstance.isEphemeralCluster?.(oldCid)) {
        void clusterManagerInstance.deleteCluster(oldCid).catch(() => {});
      }
    }
  }
}

function yieldBeforeHeavyCrypto() {
  return new Promise((resolve) => {
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => setTimeout(resolve, 0));
    } else {
      setTimeout(resolve, 0);
    }
  });
}

function sanitizeVaultFilenameSlug(name, fallbackId = "") {
  const raw = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return raw || (fallbackId ? `cluster-${fallbackId.slice(0, 8)}` : "project");
}

function triggerVaultJsonDownload(filename, jsonText) {
  const blob = new Blob([jsonText], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyTextToClipboard(text, fallbackInput = null) {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {}
  if (fallbackInput && typeof fallbackInput.select === "function") {
    try {
      fallbackInput.focus();
      fallbackInput.select();
    } catch {}
  }
  return false;
}

let p2pApprovalMode = loadSavedP2pAccessMode();
let p2pActionInFlight = false;
let p2pActionGen = 0;
let p2pCopyTimer = null;
let p2pPreviewCopyTimer = null;
let p2pLastQrUrl = null;
let p2pLastPendingRenderKey = "";
let p2pLastPendingIdsKey = "";
let p2pDisplayedPendingIds = [];
let p2pLastViewersRenderKey = "";
let p2pPendingArmUntil = 0;
let p2pPendingArmTimer = null;
let p2pModalView = "main"; // "main" | "promote" | "unlock" | "backup"
let p2pBackupTab = "export"; // "export" | "import"
let p2pUnlockPromptPending = false;
let p2pUnlockUserBack = false;
let p2pLastVaultChanged = false;
let p2pShowReplaceVaultBox = false;
let p2pImportFileText = "";
let p2pPromoteBindingNote = "";
let p2pRotateConfirmPending = false;
let p2pModalTransientError = "";
const P2P_PENDING_ARM_DELAY_MS = 450;
let p2pLastState = {
  state: "off",
  shareUrl: null,
  viewerCount: 0,
  approvalMode: p2pApprovalMode,
  activePeers: [],
  pendingPeers: [],
  error: null,
};

function deriveShareProjection(rawSt) {
  const st = rawSt || p2pLastState || {};
  const isClusterShape =
    Object.prototype.hasOwnProperty.call(st, "shareState") ||
    Object.prototype.hasOwnProperty.call(st, "activeCluster") ||
    Object.prototype.hasOwnProperty.call(st, "connectionState");
  const activeCluster = isClusterShape ? st.activeCluster || null : null;
  const state = isClusterShape ? st.shareState || "off" : st.state || "off";
  const signalingOffline = Boolean(st.signalingOffline);
  const liveNodes = Array.isArray(st.nodes) ? st.nodes : [];
  const isMultiNode = liveNodes.length >= 2;
  const isController = activeCluster ? Boolean(activeCluster.isController) : true;
  const isMember = Boolean(activeCluster && !activeCluster.isController);
  const role = activeCluster?.role || "control";
  const isNonWebMember = Boolean(
    activeCluster &&
      (role === "db" || role === "worker") &&
      (st.connectionState === "connected" || st.connectionState === "connecting")
  );
  const isEphemeral = Boolean(
    isClusterShape ? (st.isEphemeral ?? activeCluster?.isEphemeral) : st.isEphemeral
  );
  const isPinnedPermanent = Boolean(st.isPinnedPermanent);
  const shareUrl = isClusterShape
    ? typeof activeCluster?.shareUrl === "string"
      ? activeCluster.shareUrl
      : ""
    : typeof st.shareUrl === "string"
      ? st.shareUrl
      : "";
  const viewerCount = Number.isFinite(st.clusterViewerCount)
    ? st.clusterViewerCount
    : Number.isFinite(st.localViewerCount)
      ? st.localViewerCount
      : Number.isFinite(st.viewerCount)
        ? st.viewerCount
        : 0;
  const activePeers = Array.isArray(st.activePeers) ? st.activePeers : [];
  const pendingPeers = Array.isArray(st.pendingPeers) ? st.pendingPeers : [];
  const approvalMode =
    st.approvalMode === "open" || st.approvalMode === "approval"
      ? st.approvalMode
      : p2pApprovalMode;
  const error = st.lastError || st.error || null;
  const vaultStatus = st.vaultStatus || {
    mode: "ram",
    locked: false,
    needsUnlock: false,
    vaultChangedInAnotherTab: false,
    hasEncryptedVault: false,
    vaultProbeState: "unknown",
  };
  return {
    state,
    signalingOffline,
    activeCluster,
    activeClusterId: st.activeClusterId || activeCluster?.clusterId || null,
    connectionState: st.connectionState || "offline",
    liveNodes,
    isMultiNode,
    isController,
    isMember,
    role,
    isNonWebMember,
    isEphemeral,
    isPinnedPermanent,
    shareUrl,
    viewerCount,
    activePeers,
    pendingPeers,
    approvalMode,
    error,
    vaultStatus,
  };
}

function getCurrentShareStateSnapshot() {
  return clusterManagerInstance ? clusterManagerInstance.getState() : p2pLastState;
}

function isP2pPendingActionArmed() {
  return Date.now() >= p2pPendingArmUntil;
}

function armP2pPendingActions() {
  p2pPendingArmUntil = Date.now() + P2P_PENDING_ARM_DELAY_MS;
  p2pKnockToast?.classList.add("is-arming");
  p2pPendingSection?.classList.add("is-arming");
  if (p2pPendingArmTimer) clearTimeout(p2pPendingArmTimer);
  p2pPendingArmTimer = setTimeout(() => {
    p2pPendingArmTimer = null;
    p2pKnockToast?.classList.remove("is-arming");
    p2pPendingSection?.classList.remove("is-arming");
  }, P2P_PENDING_ARM_DELAY_MS);
}

function isP2pShareModalOpen() {
  return Boolean(p2pShareModal && !p2pShareModal.classList.contains("hidden"));
}

function resetP2pCopyButton() {
  if (p2pCopyTimer) {
    clearTimeout(p2pCopyTimer);
    p2pCopyTimer = null;
  }
  if (btnP2pCopy) btnP2pCopy.textContent = "Copy link";
}

function resetPreviewShareCopyFeedback() {
  if (p2pPreviewCopyTimer) {
    clearTimeout(p2pPreviewCopyTimer);
    p2pPreviewCopyTimer = null;
  }
}

function flashPreviewShareCopied() {
  resetPreviewShareCopyFeedback();
  if (previewShareCopyLabel) previewShareCopyLabel.textContent = "Copied";
  p2pPreviewCopyTimer = setTimeout(() => {
    p2pPreviewCopyTimer = null;
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }, 1800);
}

function setP2pQrPlaceholder(label) {
  if (!p2pQrBox) return;
  p2pLastQrUrl = null;
  p2pQrBox.classList.add("is-empty");
  const span = document.createElement("span");
  span.className = "p2p-qr-placeholder";
  span.textContent = label;
  p2pQrBox.replaceChildren(span);
}

function setP2pBackupMessage(msg, isError = false) {
  if (!p2pBackupMsg) return;
  if (!msg) {
    p2pBackupMsg.textContent = "";
    p2pBackupMsg.classList.add("hidden");
    p2pBackupMsg.classList.remove("is-ok", "is-error");
    return;
  }
  p2pBackupMsg.textContent = msg;
  p2pBackupMsg.classList.remove("hidden", "is-ok", "is-error");
  p2pBackupMsg.classList.add(isError ? "is-error" : "is-ok");
}

function setP2pPromoteError(msg) {
  if (!p2pPromoteError) return;
  if (msg) {
    p2pPromoteError.textContent = msg;
    p2pPromoteError.classList.remove("hidden");
  } else {
    p2pPromoteError.textContent = "";
    p2pPromoteError.classList.add("hidden");
  }
}

const LIVE_QR_HOVER_CLOSE_DELAY_MS = 160;
const LIVE_QR_HOVER_MARGIN = 8;
const LIVE_QR_HOVER_GAP = 8;
let liveQrHoverPopoverEl = null;
let liveQrHoverFrameEl = null;
let liveQrHoverUrlEl = null;
let liveQrHoverCopyBtn = null;
let liveQrHoverAnchorEl = null;
let liveQrHoverCloseTimer = null;
let liveQrHoverCopyTimer = null;
let liveQrHoverRenderedUrl = null;
let liveQrHoverQrPromise = null;
let liveQrHoverOpen = false;
let liveQrHoverPointerInside = false;
let liveQrHoverOpenedByKeyboard = false;
let liveQrLastInputWasPointer = false;

function supportsDesktopLiveQrHover() {
  return Boolean(
    typeof window !== "undefined" &&
      window.matchMedia?.("(hover: hover) and (pointer: fine)")?.matches
  );
}

function getActiveP2pLiveUrl() {
  const proj = deriveShareProjection(getCurrentShareStateSnapshot());
  if (proj.state === "live" && typeof proj.shareUrl === "string" && proj.shareUrl) {
    return proj.shareUrl;
  }
  return "";
}

function ensureQrSvgRenderer() {
  if (p2pRenderQrSvg) return Promise.resolve(p2pRenderQrSvg);
  if (!liveQrHoverQrPromise) {
    liveQrHoverQrPromise = import("/qr_svg.js")
      .then((qrMod) => {
        p2pRenderQrSvg = qrMod.renderQrSvg;
        return p2pRenderQrSvg;
      })
      .catch((err) => {
        liveQrHoverQrPromise = null;
        throw err;
      });
  }
  return liveQrHoverQrPromise;
}

function clearLiveQrHoverCloseTimer() {
  if (liveQrHoverCloseTimer) {
    clearTimeout(liveQrHoverCloseTimer);
    liveQrHoverCloseTimer = null;
  }
}

function resetLiveQrHoverCopyFeedback() {
  if (liveQrHoverCopyTimer) {
    clearTimeout(liveQrHoverCopyTimer);
    liveQrHoverCopyTimer = null;
  }
  if (liveQrHoverCopyBtn) {
    liveQrHoverCopyBtn.textContent = "Copy link";
  }
}

function hideLiveQrHoverPopover({ clearContent = false } = {}) {
  clearLiveQrHoverCloseTimer();
  resetLiveQrHoverCopyFeedback();
  liveQrHoverOpen = false;
  liveQrHoverPointerInside = false;
  liveQrHoverOpenedByKeyboard = false;
  liveQrHoverAnchorEl = null;
  if (liveQrHoverPopoverEl) {
    liveQrHoverPopoverEl.classList.add("hidden");
  }
  if (clearContent) {
    liveQrHoverRenderedUrl = null;
    if (liveQrHoverUrlEl) {
      liveQrHoverUrlEl.textContent = "";
      liveQrHoverUrlEl.removeAttribute("title");
    }
    setLiveQrHoverPlaceholder("Not sharing");
  }
}

function scheduleCloseLiveQrHoverPopover() {
  clearLiveQrHoverCloseTimer();
  liveQrHoverCloseTimer = setTimeout(() => {
    liveQrHoverCloseTimer = null;
    if (liveQrHoverPointerInside) return;
    const active = document.activeElement;
    if (
      active &&
      ((liveQrHoverPopoverEl && liveQrHoverPopoverEl.contains(active)) ||
        (liveQrHoverOpenedByKeyboard && liveQrHoverAnchorEl && liveQrHoverAnchorEl.contains(active)))
    ) {
      return;
    }
    hideLiveQrHoverPopover();
  }, LIVE_QR_HOVER_CLOSE_DELAY_MS);
}

function setLiveQrHoverPlaceholder(label) {
  if (!liveQrHoverFrameEl) return;
  liveQrHoverRenderedUrl = null;
  liveQrHoverFrameEl.classList.add("is-empty");
  const span = document.createElement("span");
  span.className = "live-qr-hover-placeholder";
  span.textContent = label;
  liveQrHoverFrameEl.replaceChildren(span);
}

function renderLiveQrHoverUrl(url) {
  if (!liveQrHoverPopoverEl || !liveQrHoverFrameEl || !liveQrHoverUrlEl) return;
  liveQrHoverUrlEl.textContent = url;
  liveQrHoverUrlEl.title = url;
  if (liveQrHoverRenderedUrl === url && !liveQrHoverFrameEl.classList.contains("is-empty")) {
    return;
  }
  const renderWith = (renderFn) => {
    if (!liveQrHoverFrameEl) return;
    if (getActiveP2pLiveUrl() !== url) return;
    try {
      const svg = renderFn(url, { size: 148, fg: "#09090b", bg: "#ffffff" });
      liveQrHoverFrameEl.classList.remove("is-empty");
      liveQrHoverFrameEl.replaceChildren(svg);
      liveQrHoverRenderedUrl = url;
    } catch {
      setLiveQrHoverPlaceholder("QR unavailable");
    }
  };
  if (p2pRenderQrSvg) {
    renderWith(p2pRenderQrSvg);
  } else {
    setLiveQrHoverPlaceholder("Generating QR...");
    void ensureQrSvgRenderer()
      .then((renderFn) => {
        if (renderFn && liveQrHoverOpen) renderWith(renderFn);
      })
      .catch(() => {
        if (liveQrHoverOpen) setLiveQrHoverPlaceholder("QR unavailable");
      });
  }
}

function positionLiveQrHoverPopover(anchorEl) {
  if (!liveQrHoverPopoverEl || !anchorEl || !anchorEl.isConnected) return;
  const vw = window.innerWidth || document.documentElement?.clientWidth || 1280;
  const vh = window.innerHeight || document.documentElement?.clientHeight || 800;
  const rect = anchorEl.getBoundingClientRect();
  if (rect.width <= 0 && rect.height <= 0) {
    hideLiveQrHoverPopover();
    return;
  }
  const popRect = liveQrHoverPopoverEl.getBoundingClientRect();
  const popW = popRect.width > 0 ? popRect.width : 214;
  const popH = popRect.height > 0 ? popRect.height : 264;

  let left = rect.left + rect.width / 2 - popW / 2;
  left = Math.max(LIVE_QR_HOVER_MARGIN, Math.min(left, vw - LIVE_QR_HOVER_MARGIN - popW));

  const spaceBelow = vh - rect.bottom - LIVE_QR_HOVER_GAP - LIVE_QR_HOVER_MARGIN;
  const spaceAbove = rect.top - LIVE_QR_HOVER_GAP - LIVE_QR_HOVER_MARGIN;
  const openAbove = spaceBelow < popH && spaceAbove > spaceBelow;
  let top = openAbove
    ? rect.top - LIVE_QR_HOVER_GAP - popH
    : rect.bottom + LIVE_QR_HOVER_GAP;
  top = Math.max(LIVE_QR_HOVER_MARGIN, Math.min(top, vh - LIVE_QR_HOVER_MARGIN - popH));

  liveQrHoverPopoverEl.style.left = `${Math.round(left)}px`;
  liveQrHoverPopoverEl.style.top = `${Math.round(top)}px`;
}

function ensureLiveQrHoverPopover() {
  if (liveQrHoverPopoverEl) return liveQrHoverPopoverEl;
  const pop = document.createElement("div");
  pop.id = "live-qr-hover-popover";
  pop.className = "live-qr-hover-popover hidden";
  pop.setAttribute("role", "dialog");
  pop.setAttribute("aria-label", "Live Preview QR code");

  const frame = document.createElement("div");
  frame.className = "live-qr-hover-frame is-empty";

  const copyWrap = document.createElement("div");
  copyWrap.className = "live-qr-hover-copy";

  const titleEl = document.createElement("div");
  titleEl.className = "live-qr-hover-title";
  titleEl.textContent = "Scan to join Live Preview";

  const urlEl = document.createElement("div");
  urlEl.className = "live-qr-hover-url";

  copyWrap.append(titleEl, urlEl);

  const actions = document.createElement("div");
  actions.className = "live-qr-hover-actions";

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn sm primary live-qr-hover-copy-btn";
  copyBtn.textContent = "Copy link";
  copyBtn.addEventListener("click", async () => {
    const url = getActiveP2pLiveUrl();
    if (!url) return;
    const copied = await copyTextToClipboard(url);
    if (!copied) return;
    resetLiveQrHoverCopyFeedback();
    copyBtn.textContent = "Copied";
    liveQrHoverCopyTimer = setTimeout(() => {
      liveQrHoverCopyTimer = null;
      if (liveQrHoverCopyBtn) liveQrHoverCopyBtn.textContent = "Copy link";
    }, 1600);
  });

  const manageBtn = document.createElement("button");
  manageBtn.type = "button";
  manageBtn.className = "btn sm live-qr-hover-manage-btn";
  manageBtn.textContent = "Manage";
  manageBtn.addEventListener("click", () => {
    hideLiveQrHoverPopover();
    void openP2pShareModal({ autoStart: false });
  });

  actions.append(copyBtn, manageBtn);
  pop.append(frame, copyWrap, actions);

  pop.addEventListener("pointerenter", () => {
    liveQrHoverPointerInside = true;
    clearLiveQrHoverCloseTimer();
  });
  pop.addEventListener("pointerleave", () => {
    liveQrHoverPointerInside = false;
    scheduleCloseLiveQrHoverPopover();
  });
  pop.addEventListener("focusin", () => {
    clearLiveQrHoverCloseTimer();
  });
  pop.addEventListener("focusout", () => {
    scheduleCloseLiveQrHoverPopover();
  });

  document.body.appendChild(pop);
  liveQrHoverPopoverEl = pop;
  liveQrHoverFrameEl = frame;
  liveQrHoverUrlEl = urlEl;
  liveQrHoverCopyBtn = copyBtn;
  return pop;
}

function showLiveQrHoverPopover(anchorEl, { byKeyboard = false } = {}) {
  if (!anchorEl || !anchorEl.isConnected || anchorEl.classList.contains("hidden")) return;
  if (!supportsDesktopLiveQrHover()) return;
  if (
    isAnyOtherModalOpen() ||
    isShortcutsModalOpen() ||
    isMachinePopoverOpen() ||
    exportDropdownOpen
  ) {
    return;
  }
  const liveUrl = getActiveP2pLiveUrl();
  if (!liveUrl) return;

  clearLiveQrHoverCloseTimer();
  const pop = ensureLiveQrHoverPopover();
  liveQrHoverAnchorEl = anchorEl;
  liveQrHoverOpenedByKeyboard = Boolean(byKeyboard);
  liveQrHoverOpen = true;
  renderLiveQrHoverUrl(liveUrl);
  pop.classList.remove("hidden");
  positionLiveQrHoverPopover(anchorEl);
}

function bindLiveQrHoverTrigger(el) {
  if (!el) return;
  el.addEventListener("pointerenter", (ev) => {
    if (ev.pointerType && ev.pointerType !== "mouse" && ev.pointerType !== "pen") return;
    liveQrHoverPointerInside = true;
    showLiveQrHoverPopover(el, { byKeyboard: false });
  });
  el.addEventListener("pointerleave", () => {
    liveQrHoverPointerInside = false;
    scheduleCloseLiveQrHoverPopover();
  });
  el.addEventListener("focus", () => {
    const keyboardFocus = !liveQrLastInputWasPointer || Boolean(el.matches?.(":focus-visible"));
    if (keyboardFocus) {
      showLiveQrHoverPopover(el, { byKeyboard: true });
    }
  });
  el.addEventListener("blur", () => {
    scheduleCloseLiveQrHoverPopover();
  });
}

bindLiveQrHoverTrigger(btnPreviewShareCopy);
bindLiveQrHoverTrigger(btnP2pLivePill);

document.addEventListener(
  "pointerdown",
  (ev) => {
    liveQrLastInputWasPointer = true;
    if (!liveQrHoverOpen) return;
    const t = ev.target;
    if (
      (liveQrHoverPopoverEl && liveQrHoverPopoverEl.contains(t)) ||
      (liveQrHoverAnchorEl && liveQrHoverAnchorEl.contains(t))
    ) {
      return;
    }
    hideLiveQrHoverPopover();
  },
  true
);

document.addEventListener("keydown", (ev) => {
  liveQrLastInputWasPointer = false;
  if (ev.key === "Escape" && liveQrHoverOpen) {
    ev.stopPropagation();
    hideLiveQrHoverPopover();
  }
});

window.addEventListener(
  "scroll",
  (ev) => {
    if (!liveQrHoverOpen) return;
    const t = ev.target;
    if (liveQrHoverPopoverEl && typeof Node !== "undefined" && t instanceof Node && liveQrHoverPopoverEl.contains(t)) {
      return;
    }
    if (
      t === document ||
      t === window ||
      (liveQrHoverAnchorEl && typeof Node !== "undefined" && t instanceof Node && t.contains(liveQrHoverAnchorEl))
    ) {
      hideLiveQrHoverPopover();
    }
  },
  { capture: true, passive: true }
);

window.addEventListener(
  "resize",
  () => {
    if (liveQrHoverOpen) hideLiveQrHoverPopover();
  },
  { passive: true }
);

window.addEventListener("blur", () => {
  if (liveQrHoverOpen) hideLiveQrHoverPopover();
});

function setP2pApprovalMode(nextMode) {
  const normalized = nextMode === "open" ? "open" : "approval";
  p2pApprovalMode = normalized;
  try {
    localStorage.setItem(P2P_ACCESS_MODE_STORAGE_KEY, normalized);
  } catch {}
  if (clusterManagerInstance) {
    clusterManagerInstance.setApprovalMode(normalized);
  } else {
    renderP2pShareUi({ ...p2pLastState, approvalMode: normalized });
  }
}

function makePendingGuestRow(guest) {
  const row = document.createElement("div");
  row.className = "p2p-pending-row";

  const nameEl = document.createElement("span");
  nameEl.className = "p2p-pending-name";
  nameEl.textContent = `Guest ${guest.shortId || "GUEST"}`;

  const actions = document.createElement("div");
  actions.className = "p2p-pending-actions";

  const denyBtn = document.createElement("button");
  denyBtn.type = "button";
  denyBtn.className = "btn sm";
  denyBtn.textContent = "Deny";
  denyBtn.addEventListener("click", () => {
    if (!isP2pPendingActionArmed()) return;
    clusterManagerInstance?.denyPeer(guest.peerId, "declined");
  });

  const admitBtn = document.createElement("button");
  admitBtn.type = "button";
  admitBtn.className = "btn sm primary";
  admitBtn.textContent = "Admit";
  admitBtn.addEventListener("click", () => {
    if (!isP2pPendingActionArmed()) return;
    clusterManagerInstance?.admitPeer(guest.peerId);
  });

  actions.append(denyBtn, admitBtn);
  row.append(nameEl, actions);
  return row;
}

function makeConnectedViewerRow(peer, approvalMode, isController) {
  const shortId = peer.shortId || "GUEST";
  const row = document.createElement("div");
  row.className = "p2p-viewer-row";

  const nameEl = document.createElement("span");
  nameEl.className = "p2p-viewer-name";
  nameEl.textContent = `Guest ${shortId}`;

  const actions = document.createElement("div");
  actions.className = "p2p-viewer-actions";

  const removeBtn = document.createElement("button");
  removeBtn.type = "button";
  removeBtn.className = "btn sm";
  const isOpenMode = approvalMode === "open";
  const shouldRotate = isOpenMode && isController;
  removeBtn.textContent = shouldRotate ? "Remove & reset link" : "Remove";
  removeBtn.setAttribute(
    "aria-label",
    shouldRotate ? `Remove Guest ${shortId} and reset link` : `Remove Guest ${shortId}`
  );
  removeBtn.addEventListener("click", async () => {
    removeBtn.disabled = true;
    try {
      await clusterManagerInstance?.kickPeer(peer.peerId);
      if (shouldRotate) {
        await clusterManagerInstance?.rotateViewerKey();
      }
    } catch (err) {
      p2pModalTransientError = err?.message || "Failed to remove viewer";
      renderP2pShareUi(getCurrentShareStateSnapshot());
    } finally {
      removeBtn.disabled = false;
    }
  });

  actions.append(removeBtn);
  row.append(nameEl, actions);
  return row;
}

function renderP2pConnectedViewers(state, activePeers, approvalMode, isController) {
  if (!p2pViewersSection || !p2pViewersList) return;
  const list = state === "live" && Array.isArray(activePeers) ? activePeers : [];
  const key = `${state}|${approvalMode}|${isController ? 1 : 0}|${list.map((p) => p.peerId).join(",")}`;
  if (key === p2pLastViewersRenderKey) return;
  p2pLastViewersRenderKey = key;

  if (list.length === 0) {
    p2pViewersSection.classList.add("hidden");
    p2pViewersList.replaceChildren();
    return;
  }
  p2pViewersSection.classList.remove("hidden");
  if (p2pViewersTitle) {
    p2pViewersTitle.textContent =
      list.length === 1 ? "Connected viewers (1)" : `Connected viewers (${list.length})`;
  }
  const frag = document.createDocumentFragment();
  for (const peer of list) {
    frag.appendChild(makeConnectedViewerRow(peer, approvalMode, isController));
  }
  p2pViewersList.replaceChildren(frag);
}

function renderP2pPendingAndToast(state, pendingPeers) {
  const modalOpen = isP2pShareModalOpen();
  const list = state === "live" && Array.isArray(pendingPeers) ? pendingPeers : [];
  const count = list.length;
  const idsKey = list.map((g) => g.peerId).join(",");
  const renderKey = `${state}|${modalOpen ? 1 : 0}|${idsKey}`;
  if (renderKey === p2pLastPendingRenderKey) return;
  const listChanged = idsKey !== p2pLastPendingIdsKey;
  p2pLastPendingRenderKey = renderKey;
  p2pLastPendingIdsKey = idsKey;
  p2pDisplayedPendingIds = list.map((g) => g.peerId);

  if (count > 0 && listChanged) {
    armP2pPendingActions();
  } else if (count === 0) {
    p2pPendingArmUntil = 0;
    if (p2pPendingArmTimer) {
      clearTimeout(p2pPendingArmTimer);
      p2pPendingArmTimer = null;
    }
    p2pKnockToast?.classList.remove("is-arming");
    p2pPendingSection?.classList.remove("is-arming");
  }

  if (p2pPendingSection && p2pPendingList) {
    if (count === 0) {
      p2pPendingSection.classList.add("hidden");
      p2pPendingList.replaceChildren();
    } else {
      p2pPendingSection.classList.remove("hidden");
      if (p2pPendingTitle) {
        p2pPendingTitle.textContent = count === 1 ? "1 guest waiting to join" : `${count} guests waiting to join`;
      }
      if (btnP2pAdmitAll) {
        btnP2pAdmitAll.classList.toggle("hidden", count < 2);
      }
      const frag = document.createDocumentFragment();
      for (const guest of list) {
        frag.appendChild(makePendingGuestRow(guest));
      }
      p2pPendingList.replaceChildren(frag);
    }
  }

  if (p2pKnockToast) {
    if (count === 0 || modalOpen) {
      p2pKnockToast.classList.add("hidden");
      p2pKnockToast.replaceChildren();
      return;
    }

    p2pKnockToast.classList.remove("hidden");
    const frag = document.createDocumentFragment();

    const head = document.createElement("div");
    head.className = "p2p-knock-head";

    const titleWrap = document.createElement("div");
    titleWrap.className = "p2p-knock-title-wrap";

    const dot = document.createElement("span");
    dot.className = "p2p-knock-dot";
    dot.setAttribute("aria-hidden", "true");

    const title = document.createElement("span");
    title.className = "p2p-knock-title";
    title.textContent =
      count === 1
        ? `Guest ${list[0].shortId || "GUEST"} wants to join`
        : `${count} guests waiting to join`;

    titleWrap.append(dot, title);

    const manageBtn = document.createElement("button");
    manageBtn.type = "button";
    manageBtn.className = "mp-link-btn";
    manageBtn.textContent = "Settings";
    manageBtn.addEventListener("click", () => {
      void openP2pShareModal({ autoStart: false });
    });

    head.append(titleWrap, manageBtn);
    frag.appendChild(head);

    const sub = document.createElement("div");
    sub.className = "p2p-knock-sub";
    sub.textContent = "Live Preview on port 4000";
    frag.appendChild(sub);

    // Always render stable per-guest rows so "Admit" never shifts into "Admit all" under the cursor
    const rowsWrap = document.createElement("div");
    rowsWrap.className = "p2p-knock-rows";
    const visible = list.slice(0, 3);
    for (const guest of visible) {
      rowsWrap.appendChild(makePendingGuestRow(guest));
    }
    frag.appendChild(rowsWrap);

    if (count > 3) {
      const more = document.createElement("div");
      more.className = "p2p-knock-sub";
      more.textContent = `${count - 3} more waiting in Share settings`;
      frag.appendChild(more);
    }

    if (count >= 2) {
      const snapshotIds = list.map((g) => g.peerId);
      const footer = document.createElement("div");
      footer.className = "p2p-knock-footer";

      const admitAllBtn = document.createElement("button");
      admitAllBtn.type = "button";
      admitAllBtn.className = "btn sm";
      admitAllBtn.textContent = `Admit all (${snapshotIds.length})`;
      admitAllBtn.addEventListener("click", () => {
        if (!isP2pPendingActionArmed()) return;
        clusterManagerInstance?.admitAllPending(snapshotIds);
      });

      footer.appendChild(admitAllBtn);
      frag.appendChild(footer);
    }

    p2pKnockToast.replaceChildren(frag);
  }
}

function clearP2pSubViewInputs(scope = "all") {
  if (scope === "all" || scope === "promote") {
    if (p2pPromotePass) p2pPromotePass.value = "";
    if (p2pPromoteRecoveryCode) p2pPromoteRecoveryCode.textContent = "";
    p2pPromoteRecoveryBox?.classList.add("hidden");
  }
  if (scope === "all" || scope === "unlock") {
    p2pShowReplaceVaultBox = false;
    if (p2pReplaceVaultPass) p2pReplaceVaultPass.value = "";
    if (p2pReplaceRecoveryCode) p2pReplaceRecoveryCode.textContent = "";
    p2pReplaceRecoveryBox?.classList.add("hidden");
  }
  if (scope === "all" || scope === "backup") {
    if (p2pExportPass) p2pExportPass.value = "";
    if (p2pExportRecoveryCode) p2pExportRecoveryCode.textContent = "";
    p2pExportRecoveryBox?.classList.add("hidden");
    if (p2pImportPass) p2pImportPass.value = "";
    if (p2pImportFileInput) p2pImportFileInput.value = "";
    p2pImportFileText = "";
  }
}

function setP2pModalView(nextView, { backupTab = null, focusPrimary = true } = {}) {
  const prevView = p2pModalView;
  p2pModalView = nextView;
  if (backupTab === "export" || backupTab === "import") {
    p2pBackupTab = backupTab;
  }
  p2pModalTransientError = "";
  p2pRotateConfirmPending = false;
  setP2pPromoteError("");
  setP2pBackupMessage("");
  if (prevView !== nextView) {
    if (prevView === "promote") clearP2pSubViewInputs("promote");
    if (prevView === "unlock") clearP2pSubViewInputs("unlock");
    if (prevView === "backup") clearP2pSubViewInputs("backup");
  }
  if (nextView === "promote" && p2pPromoteName && !p2pPromoteName.value.trim()) {
    p2pPromoteName.value = getActiveProjectName();
  }
  if (p2pModalCard) {
    p2pModalCard.scrollTop = 0;
  }
  renderP2pShareUi(getCurrentShareStateSnapshot());
  if (!focusPrimary) return;
  setTimeout(() => {
    const activeView = p2pModalCard?.dataset?.view || p2pModalView;
    if (activeView === "promote") {
      p2pPromoteName?.focus();
    } else if (activeView === "unlock") {
      p2pUnlockPass?.focus();
    } else if (activeView === "backup") {
      if (p2pBackupTab === "export") {
        p2pExportPass?.focus();
      } else {
        p2pImportFileInput?.focus();
      }
    }
  }, 0);
}

function handleP2pModalEscape() {
  const activeView = p2pModalCard?.dataset?.view || p2pModalView;
  if (activeView === "promote" || activeView === "backup") {
    setP2pModalView("main", { focusPrimary: false });
    return;
  }
  closeP2pShareModal();
}

function renderP2pModalViews(proj, errMsg) {
  const vs = proj.vaultStatus || {
    mode: "ram",
    locked: false,
    needsUnlock: false,
    vaultChangedInAnotherTab: false,
    hasEncryptedVault: false,
    vaultProbeState: "unknown",
  };
  const vaultChanged = Boolean(vs.vaultChangedInAnotherTab);
  if (vaultChanged && !p2pLastVaultChanged) {
    p2pUnlockUserBack = false;
  }
  p2pLastVaultChanged = vaultChanged;

  const preferredCid = !sessionTaintedByUntrustedImport
    ? workspaceDbInstance?.getPreferredClusterId?.() || null
    : null;
  const unlockRequired = Boolean(
    !sessionTaintedByUntrustedImport &&
      !proj.isNonWebMember &&
      (p2pUnlockPromptPending ||
        vaultChanged ||
        (proj.state === "off" && preferredCid && vs.needsUnlock))
  );
  const canPromoteNow = Boolean(
    !sessionTaintedByUntrustedImport &&
      !proj.isNonWebMember &&
      proj.activeCluster &&
      proj.state !== "off" &&
      !proj.isPinnedPermanent &&
      proj.isController
  );
  const canBackupNow = Boolean(
    !proj.isNonWebMember && proj.isPinnedPermanent && proj.state !== "off"
  );

  let effectiveView = p2pModalView;
  if (unlockRequired && !(proj.state === "live" && p2pUnlockUserBack)) {
    effectiveView = "unlock";
  } else if (effectiveView === "unlock" && !unlockRequired) {
    effectiveView = "main";
  } else if (effectiveView === "promote" && !canPromoteNow) {
    effectiveView = "main";
  } else if (effectiveView === "backup" && !canBackupNow) {
    effectiveView = "main";
  }
  p2pModalView = effectiveView;

  if (p2pModalCard) {
    p2pModalCard.dataset.view = effectiveView;
  }
  if (p2pShareModal) {
    p2pShareModal.setAttribute(
      "aria-labelledby",
      effectiveView === "main" ? "p2p-share-title" : "p2p-sub-title"
    );
  }

  const isMain = effectiveView === "main";
  p2pHeaderMain?.classList.toggle("hidden", !isMain);
  p2pHeaderSub?.classList.toggle("hidden", isMain);
  p2pViewMain?.classList.toggle("hidden", effectiveView !== "main");
  p2pViewPromote?.classList.toggle("hidden", effectiveView !== "promote");
  p2pViewUnlock?.classList.toggle("hidden", effectiveView !== "unlock");
  p2pViewBackup?.classList.toggle("hidden", effectiveView !== "backup");

  if (!isMain) {
    const showBack = effectiveView !== "unlock" || proj.state === "live";
    btnP2pSubBack?.classList.toggle("hidden", !showBack);
    if (p2pSubTitle) {
      if (effectiveView === "promote") {
        p2pSubTitle.textContent = "Save as permanent link";
      } else if (effectiveView === "unlock") {
        p2pSubTitle.textContent = vaultChanged ? "Vault changed" : "Unlock saved link";
      } else if (effectiveView === "backup") {
        p2pSubTitle.textContent = "Backup and restore";
      }
    }
  }

  if (p2pShareError) {
    const showMainErr = effectiveView === "main" && Boolean(errMsg);
    p2pShareError.textContent = showMainErr ? errMsg : "";
    p2pShareError.classList.toggle("hidden", !showMainErr);
  }
  if (p2pUnlockError) {
    const showUnlockErr = effectiveView === "unlock" && Boolean(errMsg);
    p2pUnlockError.textContent = showUnlockErr ? errMsg : "";
    p2pUnlockError.classList.toggle("hidden", !showUnlockErr);
  }

  if (effectiveView === "main") {
    const isNonWeb = Boolean(proj.isNonWebMember);
    p2pNonwebPanel?.classList.toggle("hidden", !isNonWeb);
    p2pUrlSection?.classList.toggle("hidden", isNonWeb);
    p2pMainGrid?.classList.toggle("hidden", isNonWeb);
    if (isNonWeb) {
      if (p2pNonwebCopy) {
        p2pNonwebCopy.textContent =
          proj.role === "db"
            ? "This tab is connected as a Database node and does not serve web previews."
            : "This tab is connected as a Worker node and does not serve web previews.";
      }
      return;
    }

    const showPermanentStrip = Boolean(proj.isPinnedPermanent && proj.state !== "off");
    const showEphemeralStrip = Boolean(
      !showPermanentStrip && proj.activeCluster && proj.state !== "off"
    );
    p2pPermanenceSection?.classList.toggle("hidden", !showPermanentStrip && !showEphemeralStrip);

    if (p2pEphemeralStrip) {
      p2pEphemeralStrip.classList.toggle("hidden", !showEphemeralStrip);
      if (showEphemeralStrip) {
        if (sessionTaintedByUntrustedImport) {
          if (p2pEphemeralCopy) {
            p2pEphemeralCopy.textContent =
              "Temporary link only for imported code. Reload to save permanent links.";
          }
          btnP2pPromoteToggle?.classList.add("hidden");
        } else {
          if (p2pEphemeralCopy) {
            p2pEphemeralCopy.textContent = "Temporary link for this tab";
          }
          btnP2pPromoteToggle?.classList.toggle("hidden", !proj.isController);
        }
      }
    }

    if (p2pPermanentStrip) {
      p2pPermanentStrip.classList.toggle("hidden", !showPermanentStrip);
      if (showPermanentStrip && p2pPermanentCopy) {
        p2pPermanentCopy.textContent =
          p2pPromoteBindingNote || "Permanent link saved on this device";
      }
    }
    return;
  }

  if (effectiveView === "promote") {
    const isVaultUnlocked = vs.mode === "encrypted_idb" && !vs.locked;
    p2pPromoteUnlockedNote?.classList.toggle("hidden", !isVaultUnlocked);
    p2pPromotePassWrap?.classList.toggle("hidden", isVaultUnlocked);
    if (!isVaultUnlocked) {
      const hasExisting = Boolean(vs.hasEncryptedVault);
      if (p2pPromotePassLabel) {
        p2pPromotePassLabel.textContent = hasExisting
          ? "Unlock your browser vault"
          : "Vault passphrase";
      }
      if (p2pPromotePassHint) {
        p2pPromotePassHint.textContent = hasExisting
          ? "Enter your existing browser vault passphrase to save this permanent link."
          : "Protects this link's key in your browser. You can export an encrypted backup file anytime to move it to another device.";
      }
      if (p2pPromotePass) {
        p2pPromotePass.placeholder = hasExisting
          ? "Enter your vault passphrase"
          : "At least 10 characters";
        p2pPromotePass.autocomplete = hasExisting ? "current-password" : "new-password";
      }
      btnP2pPromoteGenKey?.classList.toggle("hidden", hasExisting);
    }
    return;
  }

  if (effectiveView === "unlock") {
    if (p2pUnlockCopy) {
      p2pUnlockCopy.textContent = vaultChanged
        ? "Your browser vault changed in another tab. Enter the current passphrase to unlock."
        : "This project is linked to a saved permanent address. Enter your browser vault passphrase to restore the same link.";
    }
    p2pReplaceVaultBox?.classList.toggle("hidden", !p2pShowReplaceVaultBox);
    return;
  }

  if (effectiveView === "backup") {
    const activeTab = p2pBackupTab === "import" ? "import" : "export";
    p2pBackupTabs?.querySelectorAll("[data-backup-tab]").forEach((btn) => {
      const isAct = btn.getAttribute("data-backup-tab") === activeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    });
    p2pBackupExportPane?.classList.toggle("hidden", activeTab !== "export");
    p2pBackupImportPane?.classList.toggle("hidden", activeTab !== "import");
  }
}

function renderP2pShareUi(rawSt = getCurrentShareStateSnapshot()) {
  const proj = deriveShareProjection(rawSt);
  p2pLastState = {
    state: proj.state,
    shareUrl: proj.shareUrl || null,
    viewerCount: proj.viewerCount,
    approvalMode: proj.approvalMode,
    activePeers: proj.activePeers,
    pendingPeers: proj.pendingPeers,
    error: proj.error,
  };
  const {
    state,
    signalingOffline,
    activeCluster,
    isMultiNode,
    isController,
    isMember,
    role,
    isNonWebMember,
    isEphemeral,
    isPinnedPermanent,
    viewerCount,
    activePeers,
    pendingPeers,
    approvalMode: mode,
  } = proj;
  const pendingCount = state === "live" ? pendingPeers.length : 0;
  const liveUrl = state === "live" && proj.shareUrl ? proj.shareUrl : "";
  const errMsg = p2pModalTransientError || (state === "error" && proj.error ? String(proj.error) : "");

  if (btnP2pLivePill) {
    const hidden = state === "off" || isNonWebMember;
    const pendingClass = pendingCount > 0 ? " has-pending" : "";
    const sigClass = state === "live" && signalingOffline ? " is-signaling-offline" : "";
    btnP2pLivePill.className = `p2p-live-pill state-${state}${pendingClass}${sigClass}${hidden ? " hidden" : ""}`;
    if (p2pLivePillLabel) {
      if (state === "live") {
        if (signalingOffline) {
          p2pLivePillLabel.textContent = "Signaling offline";
        } else if (pendingCount > 0) {
          p2pLivePillLabel.textContent =
            viewerCount > 0
              ? `Live (${viewerCount}, ${pendingCount} waiting)`
              : `Live (${pendingCount} waiting)`;
        } else if (isMember) {
          p2pLivePillLabel.textContent =
            viewerCount > 0 ? `Live (member, ${viewerCount})` : "Live (member)";
        } else {
          p2pLivePillLabel.textContent = viewerCount > 0 ? `Live (${viewerCount})` : "Live";
        }
      } else if (state === "starting") {
        p2pLivePillLabel.textContent = "Starting...";
      } else if (state === "error") {
        p2pLivePillLabel.textContent = "Share error";
      } else {
        p2pLivePillLabel.textContent = "Live";
      }
    }
    const livePillTitle =
      state === "live"
        ? signalingOffline
          ? "Signaling offline, connected viewers stay live, click to reconnect"
          : pendingCount > 0
            ? `${pendingCount} ${pendingCount === 1 ? "guest" : "guests"} waiting for approval, click to manage`
            : `Live Preview sharing active (${viewerCount} ${viewerCount === 1 ? "viewer" : "viewers"}), click to manage`
        : state === "error"
          ? `Live Share error (${errMsg || "disconnected"}), click to retry`
          : "Starting Live Share...";
    btnP2pLivePill.setAttribute("aria-label", livePillTitle);
    if (state === "live" && liveUrl && !signalingOffline && supportsDesktopLiveQrHover()) {
      btnP2pLivePill.removeAttribute("title");
    } else {
      btnP2pLivePill.title = livePillTitle;
    }
  }

  // Sync compact 1-click Share / Live / Pending / Stop / Role controls in Live Preview address bar
  if (btnPreviewShareStart && btnPreviewShareCopy && btnPreviewShareStop) {
    if (isNonWebMember) {
      resetPreviewShareCopyFeedback();
      btnPreviewShareStart.classList.add("hidden");
      btnPreviewShareCopy.classList.add("hidden");
      btnPreviewSharePending?.classList.add("hidden");
      btnPreviewShareStop.classList.add("hidden");
      if (btnPreviewShareNodeRole) {
        btnPreviewShareNodeRole.classList.remove("hidden");
        btnPreviewShareNodeRole.textContent = role === "db" ? "Database node" : "Worker node";
      }
    } else if (state === "live") {
      btnPreviewShareNodeRole?.classList.add("hidden");
      btnPreviewShareStart.classList.add("hidden");
      btnPreviewShareCopy.classList.remove("hidden");
      btnPreviewShareCopy.classList.toggle("is-signaling-offline", signalingOffline);
      btnPreviewShareStop.classList.remove("hidden");
      btnPreviewShareStop.textContent = isMultiNode ? "Stop serving" : "Stop";
      btnPreviewShareStop.title = isMultiNode
        ? "Stop serving from this tab (keeps cluster mesh active)"
        : "Stop Live Share immediately";
      if (!p2pPreviewCopyTimer && previewShareCopyLabel) {
        if (signalingOffline) {
          previewShareCopyLabel.textContent = "Signaling offline";
        } else if (isMember) {
          previewShareCopyLabel.textContent =
            viewerCount > 0 ? `Live (member, ${viewerCount})` : "Live (member)";
        } else {
          previewShareCopyLabel.textContent = viewerCount > 0 ? `Live (${viewerCount})` : "Live";
        }
      }
      btnPreviewShareCopy.setAttribute("aria-label", "Copy Live Share link");
      if (liveUrl && !signalingOffline && supportsDesktopLiveQrHover()) {
        btnPreviewShareCopy.removeAttribute("title");
      } else {
        btnPreviewShareCopy.title = signalingOffline
          ? "Signaling offline, click to reconnect"
          : "Copy Live Share link";
      }
      if (btnPreviewSharePending) {
        if (pendingCount > 0) {
          btnPreviewSharePending.classList.remove("hidden");
          if (previewSharePendingLabel) {
            previewSharePendingLabel.textContent = `${pendingCount} waiting`;
          }
        } else {
          btnPreviewSharePending.classList.add("hidden");
        }
      }
    } else {
      resetPreviewShareCopyFeedback();
      btnPreviewShareNodeRole?.classList.add("hidden");
      const starting = state === "starting" || p2pActionInFlight;
      btnPreviewShareStart.classList.remove("hidden");
      btnPreviewShareCopy.classList.add("hidden");
      btnPreviewShareCopy.classList.remove("is-signaling-offline");
      btnPreviewSharePending?.classList.add("hidden");
      btnPreviewShareStop.classList.toggle("hidden", !starting);
      btnPreviewShareStop.textContent = "Cancel";
      btnPreviewShareStop.title = "Cancel starting Live Share";
      btnPreviewShareStart.disabled = starting;
      const isOpenMode = mode === "open";
      previewShareIconLock?.classList.toggle("hidden", isOpenMode);
      previewShareIconOpen?.classList.toggle("hidden", !isOpenMode);
      if (previewShareStartLabel) {
        previewShareStartLabel.textContent = starting
          ? "Starting..."
          : isOpenMode
            ? "Share (Open)"
            : "Share";
      }
      btnPreviewShareStart.title =
        mode === "approval"
          ? "Start Live Preview and copy link (guests wait for approval)"
          : "Start Live Preview and copy link (open access, anyone with link can join)";
    }
  }

  if (p2pLinkKindBadge) {
    if (activeCluster && state !== "off" && !isNonWebMember) {
      p2pLinkKindBadge.classList.remove("hidden");
      if (isPinnedPermanent) {
        p2pLinkKindBadge.textContent = "Permanent";
        p2pLinkKindBadge.className = "p2p-link-kind-badge is-perm";
      } else if (isEphemeral) {
        p2pLinkKindBadge.textContent = "Temporary";
        p2pLinkKindBadge.className = "p2p-link-kind-badge is-temp";
      } else {
        p2pLinkKindBadge.textContent = "Session";
        p2pLinkKindBadge.className = "p2p-link-kind-badge is-temp";
      }
    } else {
      p2pLinkKindBadge.classList.add("hidden");
    }
  }

  if (p2pSignalingOfflineRow) {
    p2pSignalingOfflineRow.classList.toggle("hidden", !(state === "live" && signalingOffline));
  }

  if (p2pAccessSegmented) {
    p2pAccessSegmented.querySelectorAll("[data-access-mode]").forEach((btn) => {
      const isAct = btn.getAttribute("data-access-mode") === mode;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-checked", isAct ? "true" : "false");
      btn.disabled = isMember;
    });
  }
  if (p2pAccessHint) {
    p2pAccessHint.textContent = isMember
      ? "Managed by control tab"
      : mode === "approval"
        ? "You approve each guest"
        : "Anyone with link can join";
  }
  if (p2pAccessMultinodeNote) {
    p2pAccessMultinodeNote.classList.toggle(
      "hidden",
      !(isMultiNode && mode === "approval" && isController)
    );
  }

  if (p2pStatusBadge) {
    const badgeState = state === "live" && signalingOffline ? "starting" : state;
    p2pStatusBadge.className = `p2p-status-badge state-${badgeState}`;
  }
  if (p2pStatusDot) {
    const dotState = state === "live" && signalingOffline ? "starting" : state;
    p2pStatusDot.className = `p2p-status-dot state-${dotState}`;
  }
  if (p2pStatusText) {
    p2pStatusText.textContent = isNonWebMember
      ? role === "db"
        ? "Database node"
        : "Worker node"
      : state === "live"
        ? signalingOffline
          ? "Signaling offline"
          : isMember
            ? "Live (member)"
            : "Live"
        : state === "starting"
          ? "Starting..."
          : state === "error"
            ? "Error"
            : "Off";
  }
  if (p2pViewerCount) {
    p2pViewerCount.classList.toggle("hidden", isNonWebMember);
    p2pViewerCount.textContent = `${viewerCount} ${viewerCount === 1 ? "viewer" : "viewers"}`;
  }

  if (liveUrl) {
    if (p2pShareUrlEl && p2pShareUrlEl.value !== liveUrl) {
      p2pShareUrlEl.value = liveUrl;
      resetP2pCopyButton();
    }
    if (btnP2pCopy) btnP2pCopy.disabled = false;
    if (linkP2pOpen) {
      linkP2pOpen.href = liveUrl;
      linkP2pOpen.classList.remove("disabled");
      linkP2pOpen.removeAttribute("aria-disabled");
      linkP2pOpen.tabIndex = 0;
    }
    if (p2pQrBox && p2pLastQrUrl !== liveUrl) {
      const renderModalQr = (renderFn) => {
        if (!p2pQrBox || getActiveP2pLiveUrl() !== liveUrl) return;
        try {
          const svg = renderFn(liveUrl, { size: 140, fg: "#09090b", bg: "#ffffff" });
          p2pQrBox.classList.remove("is-empty");
          p2pQrBox.replaceChildren(svg);
          p2pLastQrUrl = liveUrl;
        } catch (err) {
          setP2pQrPlaceholder("QR unavailable");
          logVm(`[p2p-qr] Render error (${err?.message || err})`);
        }
      };
      if (p2pRenderQrSvg) {
        renderModalQr(p2pRenderQrSvg);
      } else {
        setP2pQrPlaceholder("Generating QR...");
        void ensureQrSvgRenderer()
          .then((renderFn) => {
            if (renderFn) renderModalQr(renderFn);
          })
          .catch(() => {
            setP2pQrPlaceholder("QR unavailable");
          });
      }
    }
  } else {
    if (p2pShareUrlEl) p2pShareUrlEl.value = "";
    resetP2pCopyButton();
    if (btnP2pCopy) btnP2pCopy.disabled = true;
    if (linkP2pOpen) {
      linkP2pOpen.href = "#";
      linkP2pOpen.classList.add("disabled");
      linkP2pOpen.setAttribute("aria-disabled", "true");
      linkP2pOpen.tabIndex = -1;
    }
    setP2pQrPlaceholder(
      state === "starting" ? "Generating QR..." : state === "error" ? "Unavailable" : "Not sharing"
    );
  }

  if (btnP2pStop) {
    btnP2pStop.classList.toggle("hidden", isNonWebMember);
    btnP2pStop.disabled = isNonWebMember || (state === "off" && !p2pActionInFlight);
    btnP2pStop.textContent =
      state === "starting"
        ? "Cancel"
        : isMultiNode && state === "live"
          ? "Stop serving from this tab"
          : "Stop";
  }
  if (btnP2pRotate) {
    const hideRotate = isMember || p2pUnlockPromptPending || isNonWebMember;
    btnP2pRotate.classList.toggle("hidden", hideRotate);
    btnP2pRotate.disabled = state === "starting" || state === "off" || p2pActionInFlight;
    btnP2pRotate.textContent =
      state === "error"
        ? "Retry"
        : p2pRotateConfirmPending && isMultiNode
          ? "Confirm reset"
          : "Reset link";
  }
  if (p2pRotateWarn) {
    p2pRotateWarn.classList.toggle("hidden", !(p2pRotateConfirmPending && isMultiNode));
  }

  renderP2pModalViews(proj, errMsg);

  if (state !== "live" || !liveUrl) {
    hideLiveQrHoverPopover({ clearContent: true });
  } else if (isP2pShareModalOpen()) {
    hideLiveQrHoverPopover();
  } else if (liveQrHoverOpen) {
    renderLiveQrHoverUrl(liveUrl);
    if (liveQrHoverAnchorEl) positionLiveQrHoverPopover(liveQrHoverAnchorEl);
  }

  renderP2pPendingAndToast(state, pendingPeers);
  renderP2pConnectedViewers(state, activePeers, mode, isController);
}

function stopP2pShare({ closeModal = false } = {}) {
  p2pCancelGen++;
  p2pActionGen++;
  p2pActionInFlight = false;
  hideLiveQrHoverPopover({ clearContent: true });
  p2pUnlockPromptPending = false;
  p2pRotateConfirmPending = false;
  p2pModalTransientError = "";
  resetP2pCopyButton();
  resetPreviewShareCopyFeedback();
  if (closeModal) {
    p2pShareModal?.classList.add("hidden");
  }
  const stopPromise = clusterManagerInstance
    ? Promise.resolve(clusterManagerInstance.stopSharing()).catch(() => {})
    : Promise.resolve();
  renderP2pShareUi(
    clusterManagerInstance
      ? clusterManagerInstance.getState()
      : {
          state: "off",
          shareUrl: null,
          viewerCount: 0,
          approvalMode: p2pApprovalMode,
          activePeers: [],
          pendingPeers: [],
          error: null,
        }
  );
  return stopPromise;
}

async function startUnifiedLiveShare({
  forceEphemeral = false,
  resolveClipboardUrl = null,
  rejectClipboardUrl = null,
  myCancelGen = p2pCancelGen,
} = {}) {
  p2pModalTransientError = "";
  p2pRotateConfirmPending = false;
  const { manager } = await getClusterSuite();
  manager.setVm(vm);
  if (myCancelGen !== p2pCancelGen) {
    rejectClipboardUrl?.(new Error("Cancelled"));
    return { cancelled: true };
  }

  const cur = manager.getState();

  // 0. Never disconnect or replace a connected or connecting DB/Worker cluster member tab
  const activeRole = cur.activeCluster?.role || "";
  if (
    (cur.connectionState === "connected" || cur.connectionState === "connecting") &&
    (activeRole === "db" || activeRole === "worker")
  ) {
    rejectClipboardUrl?.(new Error("Non-web cluster node"));
    return { nonWebMember: true, role: activeRole, clusterId: cur.activeClusterId };
  }

  // 1. Non-destructive signaling recovery while live viewers stay connected
  if (cur.signalingOffline && cur.activeClusterId) {
    const existingUrl = cur.activeCluster?.shareUrl || manager.getClusterShareUrl(cur.activeClusterId);
    if (existingUrl) resolveClipboardUrl?.(existingUrl);
    await manager.resumeSignaling(cur.activeClusterId);
    return { shareUrl: existingUrl, clusterId: cur.activeClusterId };
  }

  // 2. Already live and serving web traffic
  if (cur.shareState === "live" && cur.activeCluster?.shareUrl) {
    resolveClipboardUrl?.(cur.activeCluster.shareUrl);
    return { shareUrl: cur.activeCluster.shareUrl, clusterId: cur.activeClusterId };
  }

  // 3. Re-enable web serving in-place on a connected 2+ node tab
  if (
    cur.connectionState === "connected" &&
    !cur.serveWeb &&
    cur.activeClusterId &&
    cur.activeCluster &&
    (cur.activeCluster.role === "control" || cur.activeCluster.role === "web")
  ) {
    const url = cur.activeCluster.shareUrl || manager.getClusterShareUrl(cur.activeClusterId);
    if (url) resolveClipboardUrl?.(url);
    await manager.connectCluster(cur.activeClusterId, {
      serveWeb: true,
      approvalMode: p2pApprovalMode,
    });
    return { shareUrl: url, clusterId: cur.activeClusterId };
  }

  const slug = getActiveProjectSlug();
  const vs = manager.getVaultStatus();
  const preferredCid =
    !sessionTaintedByUntrustedImport && !forceEphemeral
      ? workspaceDbInstance?.getPreferredClusterId?.() || null
      : null;

  // 4. Pinned project with locked encrypted Vault shows calm inline Unlock strip
  if (preferredCid && (vs.needsUnlock || vs.vaultChangedInAnotherTab)) {
    p2pUnlockPromptPending = true;
    rejectClipboardUrl?.(new Error("Vault locked"));
    renderP2pShareUi(manager.getState());
    return { needsUnlock: true };
  }

  p2pUnlockPromptPending = false;
  let targetCid = null;

  // 5. Strict two-way workspace match on unlocked Vault (preferredClusterId + encrypted boundProjectSlug)
  if (preferredCid) {
    const matched = (cur.clusters || []).find(
      (c) =>
        c &&
        c.clusterId === preferredCid &&
        !c.isEphemeral &&
        c.boundProjectSlug === slug
    );
    if (matched) {
      const probe = await manager.acquireFirstAvailableNodeLock(
        matched.clusterId,
        [matched.nodeId],
        { isCancelled: () => myCancelGen !== p2pCancelGen }
      );
      if (myCancelGen !== p2pCancelGen || probe?.cancelled) {
        if (probe?.acquired) {
          manager.releaseNodeLock?.();
        }
        rejectClipboardUrl?.(new Error("Cancelled"));
        return { cancelled: true };
      }
      if (probe.acquired) {
        targetCid = matched.clusterId;
      }
      // If another tab already holds this cluster's node lock, fall through silently to an independent temporary link
    } else if (vs.vaultProbeState === "known") {
      void workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
    }
  }

  // 6. Default ephemeral RAM-only 1-node cluster (zero Vault writes, zero passphrase nags)
  if (!targetCid) {
    const tabCid = readTabShareClusterId(slug);
    const existingEphem = tabCid
      ? (cur.clusters || []).find((c) => c && c.clusterId === tabCid && c.isEphemeral)
      : null;
    if (existingEphem) {
      targetCid = existingEphem.clusterId;
    } else {
      if (tabCid && manager.isEphemeralCluster?.(tabCid)) {
        await manager.deleteCluster(tabCid).catch(() => {});
      }
      const created = await manager.createCluster({
        name: "Live Preview",
        variant: "blue",
        label: "node-1",
        ephemeral: true,
      });
      if (myCancelGen !== p2pCancelGen) {
        if (manager.isEphemeralCluster?.(created.clusterId)) {
          await manager.deleteCluster(created.clusterId).catch(() => {});
        }
        rejectClipboardUrl?.(new Error("Cancelled"));
        return { cancelled: true };
      }
      targetCid = created.clusterId;
      writeTabShareClusterId(targetCid, slug);
    }
  }

  const shareUrl = manager.getClusterShareUrl(targetCid);
  if (shareUrl) {
    // Resolve Safari/Firefox ClipboardItem immediately once deterministic URL is minted (before WS RTT)
    resolveClipboardUrl?.(shareUrl);
  } else {
    rejectClipboardUrl?.(new Error("No share URL"));
  }

  await manager.connectCluster(targetCid, {
    serveWeb: true,
    approvalMode: p2pApprovalMode,
  });
  if (myCancelGen !== p2pCancelGen) {
    await manager.stopSharing().catch(() => {});
    return { cancelled: true };
  }
  return { shareUrl, clusterId: targetCid };
}

async function quickStartP2pShareAndCopy() {
  if (p2pActionInFlight) return;
  const proj = deriveShareProjection(getCurrentShareStateSnapshot());
  if (proj.state === "live" && !proj.signalingOffline && proj.shareUrl) {
    const copied = await copyTextToClipboard(proj.shareUrl);
    if (copied) {
      flashPreviewShareCopied();
    } else {
      void openP2pShareModal({ autoStart: false });
    }
    return;
  }

  const myCancelGen = p2pCancelGen;
  const myActionGen = ++p2pActionGen;
  p2pActionInFlight = true;
  renderP2pShareUi({
    state: "starting",
    shareUrl: null,
    viewerCount: 0,
    approvalMode: p2pApprovalMode,
    activePeers: [],
    pendingPeers: [],
    error: null,
  });

  // Preserve transient user activation for Safari/Firefox by binding a ClipboardItem promise synchronously
  let resolveShareUrlForClipboard = null;
  let rejectShareUrlForClipboard = null;
  let clipboardItemWritePromise = null;
  if (
    typeof ClipboardItem === "function" &&
    navigator.clipboard &&
    typeof navigator.clipboard.write === "function"
  ) {
    const urlPromise = new Promise((resolve, reject) => {
      resolveShareUrlForClipboard = resolve;
      rejectShareUrlForClipboard = reject;
    });
    const blobPromise = urlPromise.then((u) => new Blob([u], { type: "text/plain" }));
    try {
      clipboardItemWritePromise = navigator.clipboard
        .write([new ClipboardItem({ "text/plain": blobPromise })])
        .then(() => true)
        .catch(() => false);
    } catch {
      clipboardItemWritePromise = null;
    }
  }

  let openModalFallback = false;
  try {
    const res = await startUnifiedLiveShare({
      resolveClipboardUrl: resolveShareUrlForClipboard,
      rejectClipboardUrl: rejectShareUrlForClipboard,
      myCancelGen,
    });
    if (myCancelGen !== p2pCancelGen || res?.cancelled) return;
    if (res?.needsUnlock) {
      rejectShareUrlForClipboard?.(new Error("Unlock required"));
      openModalFallback = true;
    } else if (res?.shareUrl) {
      let copied = false;
      if (clipboardItemWritePromise) {
        copied = await clipboardItemWritePromise;
      }
      if (!copied && myCancelGen === p2pCancelGen) {
        copied = await copyTextToClipboard(res.shareUrl);
      }
      if (myCancelGen !== p2pCancelGen) return;
      if (copied) {
        flashPreviewShareCopied();
      } else {
        openModalFallback = true;
      }
    }
  } catch (err) {
    rejectShareUrlForClipboard?.(err);
    if (myCancelGen !== p2pCancelGen) return;
    const msg = err?.message || String(err);
    p2pModalTransientError = msg;
    logVm(`[live-share] Start failed (${msg})`);
    openModalFallback = true;
  } finally {
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
  if (openModalFallback && myCancelGen === p2pCancelGen) {
    void openP2pShareModal({ autoStart: false });
  }
}

function closeP2pShareModal(opts = null) {
  if (opts && opts.stop === true) {
    stopP2pShare({ closeModal: true });
    return;
  }
  resetP2pCopyButton();
  p2pModalView = "main";
  p2pBackupTab = "export";
  p2pUnlockPromptPending = false;
  p2pUnlockUserBack = false;
  p2pRotateConfirmPending = false;
  p2pModalTransientError = "";
  clearP2pSubViewInputs("all");
  setP2pPromoteError("");
  setP2pBackupMessage("");
  if (p2pModalCard) p2pModalCard.scrollTop = 0;
  p2pShareModal?.classList.add("hidden");
  renderP2pShareUi(getCurrentShareStateSnapshot());
}

async function openP2pShareModal({ autoStart = true, forceEphemeral = false } = {}) {
  closeAllDropdowns();
  closeMobileSheetsAndDrawer();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  p2pModalView = "main";
  p2pUnlockUserBack = false;
  if (p2pModalCard) p2pModalCard.scrollTop = 0;
  p2pShareModal?.classList.remove("hidden");

  if (!clusterManagerInstance && autoStart) {
    renderP2pShareUi({
      state: "starting",
      shareUrl: null,
      viewerCount: 0,
      approvalMode: p2pApprovalMode,
      activePeers: [],
      pendingPeers: [],
      error: null,
    });
  } else {
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }

  if (p2pActionInFlight) return;
  const myCancelGen = p2pCancelGen;
  const myActionGen = ++p2pActionGen;
  p2pActionInFlight = true;
  renderP2pShareUi(getCurrentShareStateSnapshot());
  try {
    const { manager } = await getClusterSuite();
    manager.setVm(vm);
    if (myCancelGen !== p2pCancelGen) return;
    const cur = manager.getState();
    const curProj = deriveShareProjection(cur);
    renderP2pShareUi(cur);
    if (
      autoStart &&
      !curProj.isNonWebMember &&
      (cur.shareState === "off" || cur.shareState === "error" || cur.signalingOffline)
    ) {
      await startUnifiedLiveShare({ forceEphemeral, myCancelGen });
    }
    if (p2pModalView === "unlock") {
      setTimeout(() => p2pUnlockPass?.focus(), 0);
    }
  } catch (err) {
    if (myCancelGen !== p2pCancelGen) return;
    const msg = err?.message || String(err);
    p2pModalTransientError = msg;
    logVm(`[live-share] Start failed (${msg})`);
  } finally {
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
}

btnP2pLivePill?.addEventListener("click", () => {
  void openP2pShareModal({ autoStart: false });
});

btnPreviewShareStart?.addEventListener("click", () => {
  void quickStartP2pShareAndCopy();
});

btnPreviewShareNodeRole?.addEventListener("click", () => {
  void openClusterConsoleModal();
});

btnPreviewShareCopy?.addEventListener("click", async () => {
  const proj = deriveShareProjection(getCurrentShareStateSnapshot());
  if (proj.signalingOffline && proj.activeClusterId) {
    try {
      await clusterManagerInstance?.resumeSignaling(proj.activeClusterId);
    } catch {
      void openP2pShareModal({ autoStart: false });
    }
    return;
  }
  const url = proj.shareUrl || "";
  if (!url) return;
  const myCancelGen = p2pCancelGen;
  const copied = await copyTextToClipboard(url);
  if (myCancelGen !== p2pCancelGen) return;
  if (copied) {
    flashPreviewShareCopied();
  } else {
    void openP2pShareModal({ autoStart: false });
  }
});

btnPreviewSharePending?.addEventListener("click", () => {
  void openP2pShareModal({ autoStart: false });
});

btnPreviewShareStop?.addEventListener("click", () => {
  void stopP2pShare({ closeModal: false });
});

btnP2pResumeSignal?.addEventListener("click", async () => {
  const cur = clusterManagerInstance?.getState();
  if (!cur?.activeClusterId) return;
  if (btnP2pResumeSignal) btnP2pResumeSignal.disabled = true;
  p2pModalTransientError = "";
  try {
    await clusterManagerInstance.resumeSignaling(cur.activeClusterId);
  } catch (err) {
    p2pModalTransientError = err?.message || "Failed to reconnect signaling";
  } finally {
    if (btnP2pResumeSignal) btnP2pResumeSignal.disabled = false;
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

p2pAccessSegmented?.addEventListener("click", (ev) => {
  const btn = ev.target?.closest?.("[data-access-mode]");
  if (!btn || btn.disabled) return;
  const nextMode = btn.getAttribute("data-access-mode");
  if (nextMode === "approval" || nextMode === "open") {
    setP2pApprovalMode(nextMode);
  }
});

btnP2pAdmitAll?.addEventListener("click", () => {
  if (!isP2pPendingActionArmed()) return;
  clusterManagerInstance?.admitAllPending(p2pDisplayedPendingIds.slice());
});

btnP2pSubBack?.addEventListener("click", () => {
  const activeView = p2pModalCard?.dataset?.view || p2pModalView;
  if (activeView === "unlock") {
    p2pUnlockUserBack = true;
  }
  setP2pModalView("main", { focusPrimary: false });
});

btnP2pNonwebCluster?.addEventListener("click", () => {
  closeP2pShareModal();
  void openClusterConsoleModal();
});

btnP2pModalClose?.addEventListener("click", closeP2pShareModal);
btnP2pDone?.addEventListener("click", closeP2pShareModal);
p2pShareModal?.addEventListener("click", (ev) => {
  if (ev.target === p2pShareModal) closeP2pShareModal();
});

p2pShareUrlEl?.addEventListener("click", () => {
  if (p2pShareUrlEl.value) p2pShareUrlEl.select();
});

linkP2pOpen?.addEventListener("click", (ev) => {
  if (linkP2pOpen.classList.contains("disabled")) {
    ev.preventDefault();
  }
});

btnP2pCopy?.addEventListener("click", async () => {
  const url = p2pShareUrlEl?.value || "";
  if (!url) return;
  const copied = await copyTextToClipboard(url, p2pShareUrlEl);
  if (!copied) return;
  resetP2pCopyButton();
  if (btnP2pCopy) btnP2pCopy.textContent = "Copied";
  p2pCopyTimer = setTimeout(() => {
    p2pCopyTimer = null;
    if (btnP2pCopy) btnP2pCopy.textContent = "Copy link";
  }, 1800);
});

btnP2pStop?.addEventListener("click", () => {
  void stopP2pShare({ closeModal: true });
});

btnP2pRotate?.addEventListener("click", async () => {
  if (p2pActionInFlight) return;
  const proj = deriveShareProjection(getCurrentShareStateSnapshot());
  if (proj.state === "error") {
    await openP2pShareModal({ autoStart: true });
    return;
  }
  if (!clusterManagerInstance || !proj.activeClusterId) return;
  if (proj.isMultiNode && !p2pRotateConfirmPending) {
    p2pRotateConfirmPending = true;
    renderP2pShareUi(getCurrentShareStateSnapshot());
    return;
  }
  p2pRotateConfirmPending = false;
  p2pModalTransientError = "";
  const myActionGen = ++p2pActionGen;
  p2pActionInFlight = true;
  resetP2pCopyButton();
  resetPreviewShareCopyFeedback();
  renderP2pShareUi(getCurrentShareStateSnapshot());
  try {
    await clusterManagerInstance.rotateViewerKey();
  } catch (err) {
    p2pModalTransientError = err?.message || String(err);
    logVm(`[live-share] Reset link failed (${p2pModalTransientError})`);
  } finally {
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

// Inline Unlock Saved Link / Use temporary link / Replace saved link handlers
p2pUnlockForm?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (p2pActionInFlight) return;
  if (sessionTaintedByUntrustedImport) {
    p2pModalTransientError = "Reload this tab before unlocking saved links after importing external code";
    renderP2pShareUi(getCurrentShareStateSnapshot());
    return;
  }
  const pass = p2pUnlockPass?.value || "";
  if (pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) {
    p2pModalTransientError = "Enter your vault passphrase (min 4 chars)";
    renderP2pShareUi(getCurrentShareStateSnapshot());
    return;
  }
  p2pModalTransientError = "";
  const myActionGen = ++p2pActionGen;
  const myCancelGen = p2pCancelGen;
  p2pActionInFlight = true;
  if (btnP2pUnlockSubmit) {
    btnP2pUnlockSubmit.disabled = true;
    btnP2pUnlockSubmit.textContent = "Unlocking...";
  }
  try {
    const { manager } = await getClusterSuite();
    if (myCancelGen !== p2pCancelGen) return;
    await yieldBeforeHeavyCrypto();
    if (myCancelGen !== p2pCancelGen) return;
    await manager.unlockEncryptedVault(pass);
    if (p2pUnlockPass) p2pUnlockPass.value = "";
    p2pUnlockPromptPending = false;
    p2pUnlockUserBack = false;
    p2pShowReplaceVaultBox = false;
    p2pModalView = "main";
    if (p2pModalCard) p2pModalCard.scrollTop = 0;
    if (myCancelGen !== p2pCancelGen) return;
    void onRealUserPersistAction();
    await startUnifiedLiveShare({ myCancelGen });
  } catch (err) {
    if (myCancelGen === p2pCancelGen) {
      p2pModalTransientError = err?.message || "Failed to unlock saved vault";
    }
  } finally {
    if (btnP2pUnlockSubmit) {
      btnP2pUnlockSubmit.disabled = false;
      btnP2pUnlockSubmit.textContent = "Unlock";
    }
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

btnP2pUseTemp?.addEventListener("click", async () => {
  if (p2pActionInFlight) return;
  p2pUnlockPromptPending = false;
  p2pUnlockUserBack = false;
  p2pShowReplaceVaultBox = false;
  p2pModalView = "main";
  p2pModalTransientError = "";
  if (p2pModalCard) p2pModalCard.scrollTop = 0;
  const myActionGen = ++p2pActionGen;
  p2pActionInFlight = true;
  renderP2pShareUi(getCurrentShareStateSnapshot());
  try {
    await startUnifiedLiveShare({ forceEphemeral: true });
  } catch (err) {
    p2pModalTransientError = err?.message || "Failed to start temporary link";
  } finally {
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

btnP2pReplaceVaultToggle?.addEventListener("click", () => {
  p2pShowReplaceVaultBox = !p2pShowReplaceVaultBox;
  p2pModalTransientError = "";
  renderP2pShareUi(getCurrentShareStateSnapshot());
  if (p2pShowReplaceVaultBox) {
    setTimeout(() => p2pReplaceVaultPass?.focus(), 0);
  }
});

btnP2pReplaceCancel?.addEventListener("click", () => {
  clearP2pSubViewInputs("unlock");
  p2pModalTransientError = "";
  renderP2pShareUi(getCurrentShareStateSnapshot());
});

btnP2pReplaceGenKey?.addEventListener("click", async () => {
  const { cryptoMod } = await getClusterSuite();
  const key = cryptoMod.generateRecoveryKey();
  if (p2pReplaceVaultPass) p2pReplaceVaultPass.value = key;
  if (p2pReplaceRecoveryCode) p2pReplaceRecoveryCode.textContent = key;
  p2pReplaceRecoveryBox?.classList.remove("hidden");
});

btnP2pReplaceCopyKey?.addEventListener("click", async () => {
  const key = p2pReplaceRecoveryCode?.textContent || "";
  if (!key) return;
  const ok = await copyTextToClipboard(key);
  if (ok && btnP2pReplaceCopyKey) {
    btnP2pReplaceCopyKey.textContent = "Copied";
    setTimeout(() => {
      if (btnP2pReplaceCopyKey) btnP2pReplaceCopyKey.textContent = "Copy";
    }, 1600);
  }
});

btnP2pReplaceConfirm?.addEventListener("click", async () => {
  if (p2pActionInFlight) return;
  if (sessionTaintedByUntrustedImport) {
    p2pModalTransientError = "Reload this tab before modifying the vault after importing external code";
    renderP2pShareUi(getCurrentShareStateSnapshot());
    return;
  }
  const newPass = p2pReplaceVaultPass?.value || "";
  if (newPass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
    p2pModalTransientError = `Enter a new vault passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`;
    renderP2pShareUi(getCurrentShareStateSnapshot());
    return;
  }
  p2pModalTransientError = "";
  const myActionGen = ++p2pActionGen;
  const myCancelGen = p2pCancelGen;
  p2pActionInFlight = true;
  if (btnP2pReplaceConfirm) btnP2pReplaceConfirm.disabled = true;
  try {
    const { manager } = await getClusterSuite();
    if (myCancelGen !== p2pCancelGen) return;
    await yieldBeforeHeavyCrypto();
    if (myCancelGen !== p2pCancelGen) return;
    await manager.resetEncryptedVault(newPass);
    await workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
    clearP2pSubViewInputs("unlock");
    p2pUnlockPromptPending = false;
    p2pUnlockUserBack = false;
    p2pModalView = "main";
    if (p2pModalCard) p2pModalCard.scrollTop = 0;
    if (myCancelGen !== p2pCancelGen) return;
    void onRealUserPersistAction();
    await startUnifiedLiveShare({ forceEphemeral: true, myCancelGen });
  } catch (err) {
    if (myCancelGen === p2pCancelGen) {
      p2pModalTransientError = err?.message || "Failed to replace saved vault";
    }
  } finally {
    if (btnP2pReplaceConfirm) btnP2pReplaceConfirm.disabled = false;
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

// Make permanent link (in-place promotion keeping exact same live URL)
btnP2pPromoteToggle?.addEventListener("click", () => {
  if (sessionTaintedByUntrustedImport) return;
  setP2pModalView("promote");
});

btnP2pPromoteCancel?.addEventListener("click", () => {
  setP2pModalView("main", { focusPrimary: false });
});

btnP2pPromoteGenKey?.addEventListener("click", async () => {
  const { cryptoMod } = await getClusterSuite();
  const key = cryptoMod.generateRecoveryKey();
  if (p2pPromotePass) p2pPromotePass.value = key;
  if (p2pPromoteRecoveryCode) p2pPromoteRecoveryCode.textContent = key;
  p2pPromoteRecoveryBox?.classList.remove("hidden");
});

btnP2pPromoteCopyKey?.addEventListener("click", async () => {
  const key = p2pPromoteRecoveryCode?.textContent || "";
  if (!key) return;
  const ok = await copyTextToClipboard(key);
  if (ok && btnP2pPromoteCopyKey) {
    btnP2pPromoteCopyKey.textContent = "Copied";
    setTimeout(() => {
      if (btnP2pPromoteCopyKey) btnP2pPromoteCopyKey.textContent = "Copy";
    }, 1600);
  }
});

p2pPromoteForm?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (p2pActionInFlight) return;
  if (sessionTaintedByUntrustedImport) {
    setP2pPromoteError("Reload this tab before saving a permanent link after importing external code");
    return;
  }
  const cur = clusterManagerInstance?.getState();
  const cid = cur?.activeClusterId;
  if (!clusterManagerInstance || !cid) return;

  const vs = clusterManagerInstance.getVaultStatus();
  const isVaultUnlocked = vs.mode === "encrypted_idb" && !vs.locked;
  const hasExisting = Boolean(vs.hasEncryptedVault);
  const pass = p2pPromotePass?.value || "";
  if (!isVaultUnlocked) {
    const minLen = hasExisting
      ? MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH
      : MIN_NEW_VAULT_PASSPHRASE_LENGTH;
    if (pass.length < minLen) {
      setP2pPromoteError(`Enter a passphrase with at least ${minLen} characters`);
      return;
    }
  }

  setP2pPromoteError("");
  p2pPromoteBindingNote = "";
  const myActionGen = ++p2pActionGen;
  p2pActionInFlight = true;
  if (btnP2pPromoteSubmit) {
    btnP2pPromoteSubmit.disabled = true;
    btnP2pPromoteSubmit.textContent = "Saving...";
  }
  try {
    await yieldBeforeHeavyCrypto();
    if (!isVaultUnlocked) {
      await clusterManagerInstance.unlockEncryptedVault(pass);
    }
    const slug = getActiveProjectSlug();
    const name = (p2pPromoteName?.value || "").trim() || getActiveProjectName();
    const promoted = await clusterManagerInstance.promoteClusterToPermanent(cid, {
      name,
      boundProjectSlug: slug,
    });
    if (workspaceDbInstance && typeof workspaceDbInstance.setPreferredClusterId === "function") {
      const bindRes = await workspaceDbInstance.setPreferredClusterId(promoted.clusterId).catch(() => ({
        ok: false,
        persisted: false,
      }));
      if (bindRes && bindRes.persisted === false) {
        p2pPromoteBindingNote =
          "Saved in browser vault. Project auto-match skipped in temporary storage or remote Postgres.";
      } else if (bindRes && bindRes.persisted && typeof vm?.sync === "function") {
        await vm.sync({ timeout: 1500 }).catch(() => false);
      }
    }
    clearP2pSubViewInputs("promote");
    p2pModalView = "main";
    if (p2pModalCard) p2pModalCard.scrollTop = 0;
    void onRealUserPersistAction();
  } catch (err) {
    setP2pPromoteError(err?.message || "Failed to save permanent link");
  } finally {
    if (btnP2pPromoteSubmit) {
      btnP2pPromoteSubmit.disabled = false;
      btnP2pPromoteSubmit.textContent = "Save permanent link";
    }
    if (myActionGen === p2pActionGen) {
      p2pActionInFlight = false;
    }
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

// Route A Backup and restore sub-view inside #p2p-share-modal
btnP2pBackupOpen?.addEventListener("click", () => {
  setP2pModalView("backup", { backupTab: "export" });
});

p2pBackupTabs?.addEventListener("click", (ev) => {
  const btn = ev.target?.closest?.("[data-backup-tab]");
  if (!btn) return;
  const tab = btn.getAttribute("data-backup-tab");
  if (tab === "export" || tab === "import") {
    p2pBackupTab = tab;
    setP2pBackupMessage("");
    renderP2pShareUi(getCurrentShareStateSnapshot());
    setTimeout(() => {
      if (tab === "export") p2pExportPass?.focus();
      else p2pImportFileInput?.focus();
    }, 0);
  }
});

btnP2pOpenKeys?.addEventListener("click", async () => {
  closeP2pShareModal();
  const suite = await getClusterSuite().catch(() => null);
  if (suite?.console) {
    suite.console.open();
    suite.console.switchTab("keys");
  }
});

btnP2pScaleUp?.addEventListener("click", () => {
  closeP2pShareModal();
  void openClusterConsoleModal();
});

btnP2pExportGenKey?.addEventListener("click", async () => {
  const { cryptoMod } = await getClusterSuite();
  const key = cryptoMod.generateRecoveryKey();
  if (p2pExportPass) p2pExportPass.value = key;
  if (p2pExportRecoveryCode) p2pExportRecoveryCode.textContent = key;
  p2pExportRecoveryBox?.classList.remove("hidden");
});

btnP2pExportCopyKey?.addEventListener("click", async () => {
  const key = p2pExportRecoveryCode?.textContent || "";
  if (!key) return;
  const ok = await copyTextToClipboard(key);
  if (ok && btnP2pExportCopyKey) {
    btnP2pExportCopyKey.textContent = "Copied";
    setTimeout(() => {
      if (btnP2pExportCopyKey) btnP2pExportCopyKey.textContent = "Copy";
    }, 1600);
  }
});

btnP2pExportDownload?.addEventListener("click", async () => {
  const cur = clusterManagerInstance?.getState();
  const active = cur?.activeCluster;
  if (!clusterManagerInstance || !active) return;
  const pass = p2pExportPass?.value || "";
  if (pass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
    setP2pBackupMessage(
      `Enter a backup passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`,
      true
    );
    return;
  }
  setP2pBackupMessage("");
  if (btnP2pExportDownload) btnP2pExportDownload.disabled = true;
  try {
    await yieldBeforeHeavyCrypto();
    const blob = await clusterManagerInstance.exportClusterBackup(active.clusterId, pass);
    const fname = `${sanitizeVaultFilenameSlug(active.name || getActiveProjectSlug(), active.clusterId)}.phx-vault.json`;
    triggerVaultJsonDownload(fname, blob);
    setP2pBackupMessage(`Downloaded ${fname}`);
  } catch (err) {
    setP2pBackupMessage(err?.message || "Export failed", true);
  } finally {
    if (btnP2pExportDownload) btnP2pExportDownload.disabled = false;
  }
});

p2pImportFileInput?.addEventListener("change", async () => {
  const file = p2pImportFileInput.files?.[0];
  if (!file) {
    p2pImportFileText = "";
    return;
  }
  try {
    p2pImportFileText = await file.text();
    setP2pBackupMessage("");
  } catch {
    p2pImportFileText = "";
    setP2pBackupMessage("Failed to read backup file", true);
  }
});

btnP2pImportSubmit?.addEventListener("click", async () => {
  if (sessionTaintedByUntrustedImport) {
    setP2pBackupMessage("Reload this tab before importing saved links after importing external code", true);
    return;
  }
  if (!p2pImportFileText) {
    setP2pBackupMessage("Choose a .phx-vault.json file first", true);
    return;
  }
  const pass = p2pImportPass?.value || "";
  if (pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) {
    setP2pBackupMessage("Enter the backup passphrase", true);
    return;
  }
  setP2pBackupMessage("");
  if (btnP2pImportSubmit) btnP2pImportSubmit.disabled = true;
  try {
    const { manager } = await getClusterSuite();
    await yieldBeforeHeavyCrypto();
    const res = await manager.importClusterBackup(p2pImportFileText, pass, {
      pinTab: false,
      requireEncryptedVault: true,
      mintFreshNodeId: true,
    });
    if (p2pImportPass) p2pImportPass.value = "";
    if (p2pImportFileInput) p2pImportFileInput.value = "";
    p2pImportFileText = "";
    void onRealUserPersistAction();
    setP2pBackupMessage(
      `Imported ${res.count} permanent ${res.count === 1 ? "link" : "links"} into browser vault`
    );
  } catch (err) {
    setP2pBackupMessage(err?.message || "Import failed", true);
  } finally {
    if (btnP2pImportSubmit) btnP2pImportSubmit.disabled = false;
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
});

renderP2pShareUi(p2pLastState);

window.addEventListener("pagehide", (ev) => {
  p2pCancelGen++;
  void clusterManagerInstance?.stopSharing?.({ sync: true })?.catch?.(() => {});
  if (ev.persisted) {
    renderP2pShareUi(getCurrentShareStateSnapshot());
  }
  if (ev.persisted && (opfsLockOwned || isPersistentOpfsActive())) {
    opfsReleasedOnPagehide = true;
    codeSyncHashCache.clear();
    suppressedLocalWritePaths.clear();
    bootGen++;
    if (bootAbortController) {
      try { bootAbortController.abort(); } catch {}
      bootAbortController = null;
    }
    vmDataDiskPersistent = false;
    opfsMountedInVm = false;
    const phOp = teardownActiveVm({ skipOpfsFlush: false })
      .catch(() => {})
      .then(() => waitForVmStopBounded(15000))
      .then((stopSettled) => {
        if (stopSettled) {
          releaseOpfsLock();
        }
      })
      .finally(() => {
        if (pagehideTeardownPromise === phOp) {
          pagehideTeardownPromise = null;
        }
      });
    pagehideTeardownPromise = phOp;
  }
});

window.addEventListener("pageshow", (ev) => {
  if (!ev.persisted) return;
  if (clusterManagerInstance) {
    const curClusterSt = clusterManagerInstance.getState();
    renderP2pShareUi(curClusterSt);
    clusterConsoleInstance?.updateState(curClusterSt);
  } else {
    renderP2pShareUi(p2pLastState);
  }
  // Only recover tabs that actually released OPFS on pagehide (never tear down temporary or sandboxed tabs)
  if (!opfsReleasedOnPagehide || sandboxStorageLocked) return;
  opfsReleasedOnPagehide = false;
  void (async () => {
    if (pagehideTeardownPromise) {
      await pagehideTeardownPromise.catch(() => {});
    }
    await teardownActiveVm().catch(() => {});
    await waitForVmStopBounded(15000);
    if (!manifest) {
      window.location.reload();
      return;
    }
    const lockRes = await tryAcquireOpfsLock();
    opfsLockSupported = lockRes.supported;
    if (lockRes.acquired || !lockRes.supported) {
      opfsHeldByOtherTab = false;
      storageLostToOtherTab = false;
      opfsUnavailableInSession = false;
      tempBannerDismissed = false;
      hideTempStorageBanner();
      syncStorageBadge();
      await bootPreset(currentPresetKey || "4c-1g", { skipDirtyConfirm: true });
    } else {
      opfsHeldByOtherTab = true;
      storageLostToOtherTab = true;
      opfsUnavailableInSession = false;
      vmDataDiskPersistent = false;
      opfsMountedInVm = false;
      tempBannerDismissed = false;
      renderMachineDbStatus();
      syncStorageBadge();
      setStatus("Storage moved to another tab", "neutral", "Paused");
      if (previewBootPhase === "loading") {
        showPreviewBootError(
          "Another tab took ownership of persistent storage. Use the banner above or reload this tab.",
          { title: "Workspace paused" }
        );
      }
      showTempStorageBanner("handoff-lost");
    }
  })();
});

// ---- Deploy to Fly.io Graduation Modal ----
let flyCopyTimer = null;
let flyExportInFlight = false;

function isFlyGraduateModalOpen() {
  return Boolean(flyGraduateModal && !flyGraduateModal.classList.contains("hidden"));
}

function resetFlyCopyButton() {
  if (flyCopyTimer !== null) {
    clearTimeout(flyCopyTimer);
    flyCopyTimer = null;
  }
  if (btnFlyCopyCmd) btnFlyCopyCmd.textContent = "Copy";
}

function setFlyGraduateError(msg) {
  if (!flyGraduateError) return;
  if (msg) {
    flyGraduateError.textContent = msg;
    flyGraduateError.classList.remove("hidden");
  } else {
    flyGraduateError.textContent = "";
    flyGraduateError.classList.add("hidden");
  }
}

function closeFlyGraduateModal() {
  resetFlyCopyButton();
  setFlyGraduateError("");
  flyGraduateModal?.classList.add("hidden");
}

function openFlyGraduateModal() {
  closeAllDropdowns();
  closeMobileSheetsAndDrawer();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  resetFlyCopyButton();
  setFlyGraduateError("");
  flyDownloadBadge?.classList.add("hidden");
  flyGraduateModal?.classList.remove("hidden");
  btnFlyDownload?.focus();
}

btnFlyModalClose?.addEventListener("click", closeFlyGraduateModal);
flyGraduateModal?.addEventListener("click", (ev) => {
  if (ev.target === flyGraduateModal) closeFlyGraduateModal();
});

btnFlyDownload?.addEventListener("click", async () => {
  if (flyExportInFlight) return;
  flyExportInFlight = true;
  setFlyGraduateError("");
  if (btnFlyDownload) {
    btnFlyDownload.disabled = true;
    btnFlyDownload.textContent = "Exporting...";
  }
  try {
    const res = await exportFullZip();
    if (flyDownloadBadge) {
      flyDownloadBadge.textContent = `Downloaded ${res.filename}`;
      flyDownloadBadge.classList.remove("hidden");
    }
  } catch (err) {
    const msg = err?.message || String(err);
    setFlyGraduateError(msg);
    addAgentLog("error", msg);
  } finally {
    flyExportInFlight = false;
    if (btnFlyDownload) {
      btnFlyDownload.disabled = false;
      btnFlyDownload.textContent = "Download Fly-ready .zip";
    }
  }
});

btnFlyCopyCmd?.addEventListener("click", async () => {
  const cmd = flyLaunchCmdEl?.textContent?.trim() || "";
  if (!cmd) return;
  let copied = false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(cmd);
      copied = true;
    }
  } catch {}
  if (!copied && flyLaunchCmdEl && window.getSelection) {
    const range = document.createRange();
    range.selectNodeContents(flyLaunchCmdEl);
    const sel = window.getSelection();
    sel?.removeAllRanges();
    sel?.addRange(range);
  }
  resetFlyCopyButton();
  if (btnFlyCopyCmd) btnFlyCopyCmd.textContent = copied ? "Copied" : "Selected";
  flyCopyTimer = setTimeout(() => {
    flyCopyTimer = null;
    if (btnFlyCopyCmd) btnFlyCopyCmd.textContent = "Copy";
  }, 1800);
});

// ---- Post-Quantum Cluster Console & Node Enrollment ----
let clusterSuitePromise = null;
let clusterManagerInstance = null;
let clusterConsoleInstance = null;
let clusterJoinDialogInstance = null;

let clusterPgSyncInFlight = false;
let clusterPgSyncPending = false;
let clusterPgDesiredInfo = null;
let clusterSlotEnvInFlight = false;
let clusterSlotEnvPending = false;
let clusterSlotEnvDesired = null;
let clusterDbAutoStartInFlight = false;
let clusterDbAutoStartAttemptedKey = "";
let clusterCtrlPgAutoShareKey = "";

function handleClusterPgChange(pgInfo) {
  clusterPgDesiredInfo = pgInfo
    ? { ...pgInfo, env: pgInfo.env ? { ...pgInfo.env } : undefined }
    : null;
  clusterPgSyncPending = true;
  if (clusterPgSyncInFlight) return;
  void drainClusterPgChangeQueue();
}

async function drainClusterPgChangeQueue() {
  if (clusterPgSyncInFlight) return;
  clusterPgSyncInFlight = true;
  try {
    while (clusterPgSyncPending) {
      const myGen = bootGen;
      if (!vm || myGen <= 0) break;
      clusterPgSyncPending = false;
      const desired = clusterPgDesiredInfo;

      try {
        await waitForOpfsWorkspaceReady(myGen);
        if (myGen !== bootGen || !vm) {
          clusterPgSyncPending = true;
          break;
        }
        const wdb = await getWorkspaceDb(myGen, vm);
        if (myGen !== bootGen || !vm) {
          clusterPgSyncPending = true;
          break;
        }

        if (desired?.active) {
          logVm(
            `[cluster-pg] Attaching shared PostgreSQL 17 (${desired.dbName}) via ${desired.providerNodeId} on 127.0.0.1:${desired.port}`
          );
          const res = await wdb.attachRemoteClusterPostgres(desired, {
            onOutput: (chunk) => appendStreamingVmLog(chunk),
            onStep: (stepText) => {
              if (myGen === bootGen) {
                setSaveMetric(stepText, "pending");
              }
            },
          });
          flushStreamingVmLog();
          if (myGen !== bootGen) continue;

          const skippedDirty = syncWorkspaceChangedFilesToEditor(res?.changedFiles);
          clearCachedDbConfigSnippet();
          if (res?.db) renderMachineDbStatus(res.db);
          if (res?.switched || res?.restart) {
            afterPhoenixServerReload(res.ok !== false, res.restart?.error, res.restart?.nifHint);
          } else {
            dbViewerInstance?.resetSession();
          }
          if (dbViewerInstance) {
            dbViewerInstance.refresh().catch(() => {});
          }
          if (skippedDirty.length > 0) {
            logVm(`[cluster-pg] Kept unsaved editor edits for ${skippedDirty.join(", ")}`);
          }
          if (res?.switched) {
            setSaveMetric(`Connected to cluster PostgreSQL 17 (${desired.dbName})`, "ok");
          }
        } else if (wdb.getRemoteClusterPg?.()) {
          const disconnectedFromCluster =
            clusterManagerInstance?.getState?.()?.connectionState !== "connected";
          logVm("[cluster-pg] Shared PostgreSQL 17 disconnected; reverting to local database");
          const res = await wdb.detachRemoteClusterPostgres({
            revertToLocal: true,
            clearCustomEnv: disconnectedFromCluster,
            clearSlot: disconnectedFromCluster,
            onOutput: (chunk) => appendStreamingVmLog(chunk),
            onStep: (stepText) => {
              if (myGen === bootGen) {
                setSaveMetric(stepText, "pending");
              }
            },
          });
          flushStreamingVmLog();
          if (myGen !== bootGen) continue;

          const skippedDirty = syncWorkspaceChangedFilesToEditor(res?.changedFiles);
          clearCachedDbConfigSnippet();
          if (res?.db) renderMachineDbStatus(res.db);
          if (res?.detached || res?.restart) {
            afterPhoenixServerReload(res.ok !== false, res.restart?.error, res.restart?.nifHint);
          } else {
            dbViewerInstance?.resetSession();
          }
          if (dbViewerInstance) {
            dbViewerInstance.refresh().catch(() => {});
          }
          if (skippedDirty.length > 0) {
            logVm(`[cluster-pg] Kept unsaved editor edits for ${skippedDirty.join(", ")}`);
          }
          if (res?.detached) {
            setSaveMetric("Reverted to local database", "ok");
          }
        }
        envPanelInstance?.updateState();
      } catch (err) {
        flushStreamingVmLog();
        if (err?.code === "WORKSPACE_DISPOSED" || myGen !== bootGen) continue;
        const msg = err?.message || String(err);
        logVm(`[cluster-pg] Shared PostgreSQL sync failed (${msg})`);
        setSaveMetric(`Cluster PostgreSQL sync failed (${msg})`, "err");
      }
    }
  } finally {
    clusterPgSyncInFlight = false;
    if (clusterPgSyncPending && vm && bootGen > 0) {
      void drainClusterPgChangeQueue();
    } else if (!clusterPgSyncPending && clusterSlotEnvPending && vm && bootGen > 0) {
      void drainClusterSlotEnvQueue();
    }
  }
}

function handleClusterSlotEnvChange(slotEnv) {
  envPanelInstance?.updateState();
  if (!slotEnv || slotEnv.apply !== true) return;
  clusterSlotEnvDesired = {
    ...slotEnv,
    env: slotEnv.env ? { ...slotEnv.env } : {},
  };
  clusterSlotEnvPending = true;
  if (clusterPgSyncInFlight || clusterPgSyncPending) return;
  if (clusterSlotEnvInFlight) return;
  void drainClusterSlotEnvQueue();
}

async function drainClusterSlotEnvQueue() {
  if (clusterSlotEnvInFlight) return;
  if (clusterPgSyncInFlight || clusterPgSyncPending) return;
  clusterSlotEnvInFlight = true;
  try {
    while (clusterSlotEnvPending) {
      if (clusterPgSyncInFlight || clusterPgSyncPending) break;
      const myGen = bootGen;
      if (!vm || myGen <= 0) break;
      clusterSlotEnvPending = false;
      const desired = clusterSlotEnvDesired;

      const shouldBreak = await runWorkspaceExclusive("slot_env_drain", async () => {
        try {
          await waitForOpfsWorkspaceReady(myGen);
          if (myGen !== bootGen || !vm || clusterPgSyncInFlight || clusterPgSyncPending) {
            clusterSlotEnvPending = true;
            return true;
          }
          const wdb = await getWorkspaceDb(myGen, vm);
          if (myGen !== bootGen || !vm || clusterPgSyncInFlight || clusterPgSyncPending) {
            clusterSlotEnvPending = true;
            return true;
          }

          const res = await wdb.setClusterCustomEnv(desired?.env || {}, {
            slot: typeof desired?.slot === "string" ? desired.slot : undefined,
            restartIfChanged: true,
            onOutput: (chunk) => appendStreamingVmLog(chunk),
          });
          flushStreamingVmLog();
          if (myGen !== bootGen) {
            clusterSlotEnvPending = true;
            return true;
          }
          envPanelInstance?.updateState();
          if (res?.changed && res?.restart) {
            afterPhoenixServerReload(
              res.restart.ok !== false,
              res.restart.error,
              res.restart.nifHint
            );
          }
          return false;
        } catch (err) {
          flushStreamingVmLog();
          if (err?.code === "WORKSPACE_DISPOSED" || myGen !== bootGen) {
            if (clusterSlotEnvDesired) clusterSlotEnvPending = true;
            return true;
          }
          const msg = err?.message || String(err);
          logVm(`[cluster-env] Failed applying slot environment (${msg})`);
          return false;
        }
      });
      if (shouldBreak) break;
    }
  } finally {
    clusterSlotEnvInFlight = false;
    if (
      clusterSlotEnvPending &&
      vm &&
      bootGen > 0 &&
      !clusterPgSyncInFlight &&
      !clusterPgSyncPending
    ) {
      void drainClusterSlotEnvQueue();
    }
  }
}

async function sha256HexBrowser(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  const arr = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

function randomHexBytes(byteCount = 16) {
  const buf = new Uint8Array(byteCount);
  crypto.getRandomValues(buf);
  let out = "";
  for (let i = 0; i < buf.length; i++) {
    out += buf[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function writeVmStageBytes(absPath, bytes) {
  if (!vm) throw new Error("VM is not running");
  const payload = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  const proc = await vm.spawn(
    "sh",
    ["-c", 'mkdir -p -- "$(dirname -- "$1")" && cat > "$1"', "--", absPath],
    { pty: false, user: "root" }
  );
  const drainStream = async (stream) => {
    if (!stream) return "";
    const reader = stream.getReader();
    const dec = new TextDecoder();
    let text = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength) text += dec.decode(value, { stream: true });
      }
      text += dec.decode();
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    return text;
  };
  const feedStdin = async () => {
    const writer = proc.stdin.getWriter();
    try {
      if (payload.byteLength > 0) {
        await writer.write(payload);
      }
      await writer.close();
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  };
  try {
    const [, errText] = await Promise.all([
      drainStream(proc.stdout),
      drainStream(proc.stderr),
      feedStdin(),
    ]);
    const end = await proc.ended;
    const exitCode = end?.type === "exit" ? end.code : null;
    if (exitCode !== 0) {
      throw new Error(
        errText.trim() || `Failed writing stage file ${absPath} (exit=${exitCode ?? end?.signal ?? "unknown"})`
      );
    }
  } finally {
    try { await proc.close?.(); } catch {}
  }
}

function createCodeSyncVmAdapter() {
  const utf8Encoder = new TextEncoder();
  const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

  return {
    runExclusive(kind, fn) {
      return runWorkspaceExclusive(kind, fn);
    },

    async scanManifest({ rescan = false } = {}) {
      const myGen = bootGen;
      if (!vm || myGen <= 0) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      try {
        await waitForOpfsWorkspaceReady(myGen);
      } catch {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      if (!vm || myGen !== bootGen) {
        const err = new Error("BOOT_GEN_STALE");
        err.code = "BOOT_GEN_STALE";
        throw err;
      }
      const known = rescan ? new Map() : codeSyncHashCache;
      const cmd = buildManifestScanCommand(known, Math.floor(Date.now() / 1000));
      const r = await execInVm(cmd);
      if (!vm || myGen !== bootGen) {
        const err = new Error("BOOT_GEN_STALE");
        err.code = "BOOT_GEN_STALE";
        throw err;
      }
      if (r.code !== 0) {
        throw new Error(r.stderr?.trim() || `Manifest scan failed (exit=${r.code})`);
      }
      const parsed = parseManifestScanOutput(r.stdout, codeSyncHashCache);
      return {
        entries: parsed.entries,
        codeHash: parsed.codeHash,
        skippedOversize: parsed.skippedOversize,
      };
    },

    async readFileBytes(relPath) {
      if (!isSyncablePath(relPath)) {
        throw new Error(`Path is not syncable (${String(relPath || "")})`);
      }
      if (!vm || bootGen <= 0) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      const cleanRel = normalizeWorkspaceRel(relPath);
      const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
      const guard = buildGuestPathGuardSh("$1", abs);
      const checkSh =
        `set -- ${shellQuote(abs)}; ${guard}` +
        `[ ! -L "$1" ] && [ -f "$1" ] || exit 44; ` +
        `sz=$(stat -c '%s' -- "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null | tr -d '[:space:]'); ` +
        `[ -n "$sz" ] && [ "$sz" -le ${MAX_SYNC_FILE_BYTES} ] || exit 45`;
      const pre = await execInVm(checkSh);
      if (pre.code === 44) {
        throw new Error(`Refused symlink or non-regular file (${cleanRel})`);
      }
      if (pre.code === 45) {
        throw new Error(`File exceeds ${MAX_SYNC_FILE_BYTES} byte sync limit (${cleanRel})`);
      }
      if (pre.code !== 0) {
        throw new Error(pre.stderr?.trim() || `File precheck failed for ${cleanRel}`);
      }
      const bytes = await vmFileOps.readFileBytes(cleanRel, { allowLocalMount: false });
      if (bytes.byteLength > MAX_SYNC_FILE_BYTES) {
        throw new Error(`File exceeds ${MAX_SYNC_FILE_BYTES} byte sync limit (${cleanRel})`);
      }
      return bytes;
    },

    async applyRemoteCodeBatch({ tag, version, files = [], deleted = [] } = {}) {
      const myGen = bootGen;
      if (!vm || myGen <= 0) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      const check = validateBatch(files, deleted);
      if (!check.ok) {
        throw new Error(check.detail || check.code || "Invalid code sync batch");
      }

      const normalizedFiles = [];
      for (const f of files) {
        const bytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
        const actualSha = await sha256HexBrowser(bytes);
        if (actualSha !== String(f.sha256 || "").toLowerCase()) {
          throw new Error(`SHA-256 verification failed for ${f.path}`);
        }
        normalizedFiles.push({
          path: f.path,
          sha256: actualSha,
          bytes,
        });
      }

      const deletedRelPaths = deleted.slice();
      const writtenRelPaths = normalizedFiles.map((f) => f.path);
      const txid = randomHexBytes(16);
      const stageDir = `/workspace/.phx_sync_stage/${txid}`;

      applyingRemoteCodeSync += 1;
      try {
        try {
          await waitForOpfsWorkspaceReady(myGen);
        } catch {
          const err = new Error("VM_NOT_READY");
          err.code = "VM_NOT_READY";
          throw err;
        }
        if (!vm || myGen !== bootGen) {
          return { ok: false, aborted: true };
        }

        const mkRes = await execInVm(`mkdir -p -- ${shellQuote(`${stageDir}/files`)}`);
        if (mkRes.code !== 0) {
          throw new Error(mkRes.stderr?.trim() || "Failed creating sync staging directory");
        }

        try {
          for (const f of normalizedFiles) {
            if (myGen !== bootGen) {
              await execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
              return { ok: false, aborted: true };
            }
            await writeVmStageBytes(`${stageDir}/files/${f.path}`, f.bytes);
          }

          const shaLines = normalizedFiles.map((f) => `${f.sha256}  ${f.path}`).join("\n");
          const moveLines = writtenRelPaths.join("\n");
          const delLines = deletedRelPaths.join("\n");
          await writeVmStageBytes(
            `${stageDir}/SHA256SUMS`,
            utf8Encoder.encode(shaLines ? `${shaLines}\n` : "")
          );
          await writeVmStageBytes(
            `${stageDir}/MOVES`,
            utf8Encoder.encode(moveLines ? `${moveLines}\n` : "")
          );
          await writeVmStageBytes(
            `${stageDir}/DELETES`,
            utf8Encoder.encode(delLines ? `${delLines}\n` : "")
          );

          const pathGuards = buildCodeSyncGuestPathGuardSh([...writtenRelPaths, ...deletedRelPaths]);
          const applyScript = [
            "set -eu",
            "APP=/workspace/app",
            `ST=${shellQuote(stageDir)}`,
            pathGuards,
            'if [ -s "$ST/SHA256SUMS" ]; then (cd "$ST/files" && sha256sum -c --quiet "$ST/SHA256SUMS"); fi',
            'while IFS= read -r p; do',
            '  [ -n "$p" ] || continue',
            '  [ -d "$APP/$p" ] && exit 41',
            'done < "$ST/DELETES"',
            'while IFS= read -r p; do',
            '  [ -n "$p" ] || continue',
            '  [ -d "$APP/$p" ] && exit 41',
            '  d=$(dirname -- "$p")',
            '  while [ "$d" != "." ] && [ "$d" != "/" ]; do',
            '    if [ -e "$APP/$d" ] && [ ! -d "$APP/$d" ]; then',
            '      if ! grep -Fxq -- "$d" "$ST/DELETES" 2>/dev/null; then',
            '        exit 42',
            '      fi',
            '    fi',
            '    d=$(dirname -- "$d")',
            '  done',
            'done < "$ST/MOVES"',
            'mkdir -p -- "$ST/backup"',
            ': > "$ST/ADDED"',
            'rollback() {',
            '  set +e',
            '  if [ -f "$ST/ADDED" ]; then',
            '    while IFS= read -r ap; do',
            '      [ -n "$ap" ] || continue',
            '      rm -f -- "$APP/$ap"',
            '      ad=$(dirname -- "$ap")',
            '      while [ "$ad" != "." ] && rmdir -- "$APP/$ad" 2>/dev/null; do ad=$(dirname -- "$ad"); done',
            '    done < "$ST/ADDED"',
            '  fi',
            '  if [ -d "$ST/backup" ]; then',
            '    (cd "$ST/backup" && find . -type f -o -type l) | while IFS= read -r bp; do',
            '      bp=${bp#./}',
            '      [ -n "$bp" ] || continue',
            '      mkdir -p -- "$APP/$(dirname -- "$bp")"',
            '      mv -f -- "$ST/backup/$bp" "$APP/$bp"',
            '    done',
            '  fi',
            '  rm -rf -- "$ST"',
            '}',
            'while IFS= read -r p; do',
            '  [ -n "$p" ] || continue',
            '  if [ -f "$APP/$p" ]; then',
            '    mkdir -p -- "$ST/backup/$(dirname -- "$p")" || { rollback; exit 43; }',
            '    mv -f -- "$APP/$p" "$ST/backup/$p" || { rollback; exit 43; }',
            '    d=$(dirname -- "$p")',
            '    while [ "$d" != "." ] && rmdir -- "$APP/$d" 2>/dev/null; do d=$(dirname -- "$d"); done',
            '  fi',
            'done < "$ST/DELETES"',
            'while IFS= read -r p; do',
            '  [ -n "$p" ] || continue',
            '  if [ -x "$APP/$p" ]; then',
            '    chmod +x "$ST/files/$p" || { rollback; exit 43; }',
            '  else',
            '    case "$p" in',
            '      bin/*|rel/overlays/bin/*)',
            '        chmod +x "$ST/files/$p" || { rollback; exit 43; }',
            '        ;;',
            '    esac',
            '  fi',
            '  if [ -e "$APP/$p" ]; then',
            '    if [ ! -e "$ST/backup/$p" ]; then',
            '      mkdir -p -- "$ST/backup/$(dirname -- "$p")" || { rollback; exit 43; }',
            '      mv -f -- "$APP/$p" "$ST/backup/$p" || { rollback; exit 43; }',
            '    fi',
            '  else',
            '    printf \'%s\\n\' "$p" >> "$ST/ADDED" || { rollback; exit 43; }',
            '  fi',
            '  mkdir -p -- "$APP/$(dirname -- "$p")" || { rollback; exit 43; }',
            '  mv -f -- "$ST/files/$p" "$APP/$p" || { rollback; exit 43; }',
            'done < "$ST/MOVES"',
            'while IFS= read -r p; do',
            '  [ -n "$p" ] || continue',
            '  st_row=$(cd "$APP" && stat --printf \'%s\\t%Y\\t%n\\n\' -- "$p") || st_row=""',
            '  if [ -n "$st_row" ]; then',
            '    printf \'MTIME\\t%s\\n\' "$st_row"',
            '  fi',
            'done < "$ST/MOVES"',
            'rm -rf -- "$ST"',
            "echo PHX_SYNC_OK",
          ].join("\n");

          const swapRes = await execInVm(applyScript);
          if (swapRes.code !== 0 || !swapRes.stdout.includes("PHX_SYNC_OK")) {
            await execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
            throw new Error(
              swapRes.stderr?.trim() || `Atomic code sync swap failed (exit=${swapRes.code})`
            );
          }

          if (myGen !== bootGen) {
            return { ok: false, aborted: true };
          }

          const statByPath = new Map();
          for (const line of swapRes.stdout.split(/\r?\n/)) {
            if (!line.startsWith("MTIME\t")) continue;
            const parts = line.split("\t");
            if (parts.length >= 4) {
              const sz = Number(parts[1]);
              const mt = Number(parts[2]);
              const rel = parts.slice(3).join("\t").replace(/^\/workspace\/app\//, "");
              if (Number.isSafeInteger(sz) && Number.isSafeInteger(mt)) {
                statByPath.set(rel, { size: sz, mtime: mt });
              }
            }
          }

          for (const f of normalizedFiles) {
            const st = statByPath.get(f.path);
            if (st) {
              codeSyncHashCache.set(f.path, {
                size: st.size,
                mtime: st.mtime,
                sha256: f.sha256,
              });
            } else {
              codeSyncHashCache.delete(f.path);
            }
          }
          for (const delPath of deletedRelPaths) {
            codeSyncHashCache.delete(delPath);
          }
        } catch (err) {
          await execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
          throw err;
        }

        const decodedTexts = new Map();
        const lspWrites = [];
        for (const f of normalizedFiles) {
          if (f.bytes.byteLength <= 1024 * 1024 && !f.bytes.includes(0)) {
            try {
              const text = utf8FatalDecoder.decode(f.bytes);
              decodedTexts.set(f.path, text);
              lspWrites.push({ path: f.path, content: text });
            } catch {
              // Binary or non-UTF-8 file skipped for text sync
            }
          }
        }

        if (lspWrites.length > 0 && myGen === bootGen) {
          expertLspInstance?.syncExternalWrites?.(lspWrites);
        }

        await refreshFileTree({ defaultOpen: null });
        if (myGen !== bootGen) {
          return { ok: false, aborted: true };
        }

        const dirtySet = new Set(workbenchInstance?.getDirtyFiles?.() || []);
        const conflicts = [];
        const codeEpoch = Number.isSafeInteger(version?.codeEpoch) ? version.codeEpoch : 0;
        const fromNodeId = typeof version?.updatedByNodeId === "string" ? version.updatedByNodeId : "";

        for (const f of normalizedFiles) {
          if (!decodedTexts.has(f.path)) {
            if (dirtySet.has(f.path)) {
              conflicts.push({
                path: f.path,
                kind: "modified",
                tag: tag || "",
                remoteContent: null,
                codeEpoch,
                fromNodeId,
              });
            } else {
              workbenchInstance?.closeStaleNonTextPath?.(f.path);
            }
            continue;
          }
          const text = decodedTexts.get(f.path);
          if (dirtySet.has(f.path)) {
            conflicts.push({
              path: f.path,
              kind: "modified",
              tag: tag || "",
              remoteContent: text,
              codeEpoch,
              fromNodeId,
            });
          } else {
            const syncOutcome = workbenchInstance?.syncExternalFile?.(f.path, text);
            if (syncOutcome === "skipped_dirty") {
              conflicts.push({
                path: f.path,
                kind: "modified",
                tag: tag || "",
                remoteContent: text,
                codeEpoch,
                fromNodeId,
              });
            }
          }
        }

        for (const delPath of deletedRelPaths) {
          if (dirtySet.has(delPath)) {
            conflicts.push({
              path: delPath,
              kind: "deleted",
              tag: tag || "",
              remoteContent: null,
              codeEpoch,
              fromNodeId,
            });
          } else {
            workbenchInstance?.handleDeletedPath?.(delPath, false);
          }
        }

        if (conflicts.length > 0) {
          workbenchInstance?.showCodeSyncConflictBanner?.(conflicts);
        }

        const touchedPaths = [...writtenRelPaths, ...deletedRelPaths];
        applyOpfsGuardAfterCodeSync({
          isPersistentOpfsActive: () => isPersistentOpfsActive(),
          myGen,
          getBootGen: () => bootGen,
          touchedPaths,
          onCheckStoragePressure: () => maybeCheckStoragePressureBeforeSync(),
          scheduleSyncToOpfs: (paths) => workspaceDbInstance?.scheduleSyncToOpfs?.(paths),
        });

        const plan = classifyPostApply(touchedPaths);
        const clusterState = clusterManagerInstance?.getState?.() || null;
        const activeCluster = clusterState?.activeCluster || null;
        const remotePgActive = Boolean(
          (lastDbInfo?.remoteClusterPg && lastDbInfo.remoteClusterPg.active !== false) ||
            (clusterState?.mesh?.pg?.remote && clusterState.mesh.pg.remote.active !== false)
        );
        const providingClusterPg = Boolean(clusterState?.mesh?.pg?.providing);
        const isPgActive = Boolean(
          remotePgActive || lastDbInfo?.engine === "postgres" || lastDbInfo?.postgresRunning
        );
        const sharedDb = Boolean(remotePgActive || providingClusterPg);
        const dbEngine = !isPgActive ? "local_sqlite" : sharedDb ? "shared_pg" : "local_pg";
        const doMigrate =
          plan.migrate &&
          shouldMigrate({
            dbEngine,
            sharedDb,
            isController: Boolean(activeCluster?.isController),
            isLocalAuthor: false,
          });

        let postApply = { ok: true };
        const runWorkspaceMigrations = async () => {
          const wdb = await getWorkspaceDb(myGen, vm);
          if (myGen !== bootGen) return { ok: false, aborted: true };
          const migRes = await wdb.runMigrations({
            onOutput: (chunk) => appendStreamingVmLog(chunk),
          });
          flushStreamingVmLog();
          if (!migRes?.ok) {
            const migErr = `mix ecto.migrate failed (exit ${migRes?.exitCode ?? "unknown"})`;
            logVm(`[code-sync] ${migErr}`);
            postApply = { ok: false, reason: migErr, error: migErr };
            return { ok: false, error: migErr };
          }
          return { ok: true };
        };

        if (plan.tier === "restart") {
          const restartRes = await restartPhoenixServerUnlocked({
            fetchDeps: plan.fetchDeps,
            runMigrations: doMigrate,
            needCompile: true,
            openLogs: plan.fetchDeps,
            reason: `Synced ${tag || "tag"} rev ${codeEpoch}`,
          });
          if (!restartRes || restartRes.ok === false) {
            const errMsg = restartRes?.error || "Phoenix restart failed after code sync";
            postApply = { ok: false, reason: errMsg, error: errMsg };
          }
        } else if (plan.tier === "recompile") {
          if (doMigrate && myGen === bootGen) {
            await runWorkspaceMigrations();
          }
          if (myGen === bootGen && phoenixServerState === "ready") {
            const r = await fetch("/__vm/4000/", {
              cache: "no-store",
              redirect: "manual",
            }).catch(() => null);
            if (r && (r.status === 502 || r.status === 503)) {
              // Server is not ready yet; skip compile error reporting
            } else if (r && r.status >= 500) {
              const msg = `Compile error after syncing ${tag || "tag"} (HTTP ${r.status})`;
              logVm(`[code-sync] ${msg}`);
              setSaveMetric(msg, "err");
            } else if (myGen === bootGen) {
              reloadPreviewFramePreservingPath();
            }
          }
        } else if (plan.tier === "preview") {
          if (doMigrate && myGen === bootGen) {
            await runWorkspaceMigrations();
          }
          if (myGen === bootGen) {
            reloadPreviewFramePreservingPath();
          }
        } else if (doMigrate && myGen === bootGen) {
          await runWorkspaceMigrations();
        }

        return {
          ok: true,
          appliedToDisk: true,
          applied: writtenRelPaths.length,
          deleted: deletedRelPaths.length,
          plan,
          postApply,
        };
      } finally {
        applyingRemoteCodeSync = Math.max(0, applyingRemoteCodeSync - 1);
        if (applyingRemoteCodeSync === 0 && suppressedLocalWritePaths.size > 0 && myGen === bootGen) {
          const drained = Array.from(suppressedLocalWritePaths);
          suppressedLocalWritePaths.clear();
          clusterManagerInstance?.notifyLocalCodeChange?.(drained);
        }
      }
    },
  };
}

async function maybeAutoStartDedicatedDbNode(st) {
  const myGen = bootGen;
  if (!vm || myGen <= 0) return;
  const dbKey = `${myGen}:${st?.activeCluster?.clusterId || ""}:${st?.activeCluster?.nodeId || ""}`;
  if (clusterDbAutoStartInFlight || clusterDbAutoStartAttemptedKey === dbKey) return;
  clusterDbAutoStartInFlight = true;
  clusterDbAutoStartAttemptedKey = dbKey;
  try {
    await waitForOpfsWorkspaceReady(myGen);
    if (myGen !== bootGen || !vm) return;
    const wdb = await getWorkspaceDb(myGen, vm);
    if (myGen !== bootGen || !vm) return;
    logVm("[cluster-pg] Auto-starting local PostgreSQL 17 for dedicated DB node (demo_dev)");
    const pgRes = await wdb.startPostgres({ dbName: "demo_dev", ensureDb: true });
    if (myGen !== bootGen) return;
    if (pgRes?.db) renderMachineDbStatus(pgRes.db);
    const curState = clusterManagerInstance?.getState?.();
    if (curState?.connectionState === "connected" && curState?.activeCluster?.role === "db") {
      clusterManagerInstance.setLocalPgProvider({ active: true, dbName: "demo_dev" });
    }
  } catch (err) {
    if (err?.code !== "WORKSPACE_DISPOSED" && myGen === bootGen) {
      logVm(`[cluster-pg] Dedicated DB node PostgreSQL 17 start failed (${err?.message || err})`);
    }
  } finally {
    clusterDbAutoStartInFlight = false;
  }
}

function syncClusterPgWithCurrentState(st = clusterManagerInstance?.getState?.()) {
  if (opfsWorkspaceInitDone && vm && bootGen > 0) {
    clusterManagerInstance?.notifyCodeSyncVmReady?.();
    if (clusterPgSyncPending && !clusterPgSyncInFlight) {
      void drainClusterPgChangeQueue();
    } else if (clusterSlotEnvPending && !clusterPgSyncInFlight && !clusterSlotEnvInFlight) {
      void drainClusterSlotEnvQueue();
    }
  }
  if (!st) return;
  const clusterEnvSyncBusy =
    clusterPgSyncInFlight ||
    clusterPgSyncPending ||
    clusterSlotEnvInFlight ||
    clusterSlotEnvPending;
  if (st.connectionState !== "connected") {
    clusterDbAutoStartAttemptedKey = "";
    clusterCtrlPgAutoShareKey = "";
    if (
      !clusterEnvSyncBusy &&
      workspaceDbInstance &&
      !workspaceDbInstance.isDisposed?.() &&
      workspaceDbInstance.getClusterSlot?.()
    ) {
      void workspaceDbInstance.setClusterSlot("", { restartIfChanged: false }).catch(() => {});
    }
    return;
  }
  const activeSlot =
    st.activeCluster?.role !== "db"
      ? st.mesh?.localSlot ||
        resolveClusterNodeSlot(
          { nodeId: st.activeCluster?.nodeId, variant: st.activeCluster?.variant },
          st.routingPolicy
        )
      : "";
  if (
    !clusterEnvSyncBusy &&
    workspaceDbInstance &&
    !workspaceDbInstance.isDisposed?.() &&
    opfsWorkspaceInitDone &&
    activeSlot !== (workspaceDbInstance.getClusterSlot?.() || "")
  ) {
    void workspaceDbInstance.setClusterSlot(activeSlot, { restartIfChanged: false }).catch(() => {});
  }
  const liveNodeCount = Array.isArray(st.nodes) ? st.nodes.length : 0;
  if (
    liveNodeCount >= 2 &&
    st.activeCluster?.role === "control" &&
    lastDbInfo.engine === "postgres" &&
    lastDbInfo.postgresRunning &&
    !lastDbInfo.remoteClusterPg &&
    !st.mesh?.pg?.providing
  ) {
    const dbName = lastDbInfo.dbName || "demo_dev";
    const key = `${bootGen}:${st.activeCluster.clusterId || ""}:${st.activeCluster.nodeId || ""}:${dbName}`;
    if (clusterCtrlPgAutoShareKey !== key) {
      clusterCtrlPgAutoShareKey = key;
      try {
        clusterManagerInstance?.setLocalPgProvider?.({ active: true, dbName });
      } catch (err) {
        logVm(`[cluster-pg] Failed advertising local PostgreSQL 17 (${err?.message || err})`);
      }
    }
  } else if (
    st.activeCluster?.role === "db" &&
    !st.mesh?.pg?.providing &&
    vm
  ) {
    void maybeAutoStartDedicatedDbNode(st);
  }
}

function isClusterConsoleOpen() {
  return Boolean(clusterConsoleModal && !clusterConsoleModal.classList.contains("hidden"));
}

function isClusterJoinDialogOpen() {
  return Boolean(clusterJoinModal && !clusterJoinModal.classList.contains("hidden"));
}

function closeClusterConsoleModal() {
  clusterConsoleInstance?.close();
  clusterConsoleModal?.classList.add("hidden");
}

function getClusterSuite() {
  if (!clusterSuitePromise) {
    clusterSuitePromise = Promise.all([
      import("/cluster_manager.js"),
      import("/cluster_mesh.js"),
      import("/cluster_console.js"),
      import("/p2p_host.js"),
      import("/cluster_crypto.js"),
    ])
      .then(async ([mgrMod, meshMod, consoleMod, hostMod, cryptoMod]) => {
        const manager = mgrMod.createClusterManager({
          signalUrl: P2P_SIGNAL_URL,
          shareOrigin: P2P_SHARE_ORIGIN,
          clusterShareBaseHost: CLUSTER_SHARE_BASE_HOST,
          ideOrigin: window.location.origin,
          approvalMode: p2pApprovalMode,
          deferBeamBootstrap: true,
          createP2pHost: (opts = {}) =>
            hostMod.createP2pHost({
              ...opts,
              vm,
              getVm: () => vm,
              signalUrl: P2P_SIGNAL_URL,
              shareOrigin: P2P_SHARE_ORIGIN,
            }),
          createClusterMesh: (opts = {}) =>
            meshMod.createClusterMesh({
              ...opts,
              getVm: () => vm,
            }),
          onStateChange: (st) => {
            clusterConsoleInstance?.updateState(st);
            renderP2pShareUi(st);
            envPanelInstance?.updateState();
            syncClusterPgWithCurrentState(st);
            const permCount = Array.isArray(st?.clusters)
              ? st.clusters.filter((c) => c && !c.isEphemeral).length
              : 0;
            const isEncryptedIdb = Boolean(
              st?.vaultStatus?.mode === "encrypted_idb" && !st?.vaultStatus?.locked
            );
            if (
              knownPermanentClusterCount >= 0 &&
              isEncryptedIdb &&
              (permCount > knownPermanentClusterCount || !knownVaultWasEncryptedIdb)
            ) {
              void onRealUserPersistAction();
            }
            if (knownPermanentClusterCount >= 0) {
              knownPermanentClusterCount = permCount;
              knownVaultWasEncryptedIdb = isEncryptedIdb;
            }
          },
          onClusterPgChange: (pgInfo) => void handleClusterPgChange(pgInfo),
          onSlotEnvChange: (slotEnv) => void handleClusterSlotEnvChange(slotEnv),
          onEnrollmentApprovalRequest: () => {
            clusterConsoleInstance?.open();
          },
          onStatusLog: (line) => logVm(line),
        });
        clusterManagerInstance = manager;
        manager.setVm(vm);
        manager.setCodeSyncVmAdapter(createCodeSyncVmAdapter());
        await manager.init();
        const initState = manager.getState();
        knownPermanentClusterCount = Array.isArray(initState?.clusters)
          ? initState.clusters.filter((c) => c && !c.isEphemeral).length
          : 0;
        knownVaultWasEncryptedIdb = Boolean(
          initState?.vaultStatus?.mode === "encrypted_idb" && !initState?.vaultStatus?.locked
        );

        if (clusterConsoleModal && clusterConsoleRoot) {
          clusterConsoleInstance = consoleMod.createClusterConsole({
            modalEl: clusterConsoleModal,
            rootEl: clusterConsoleRoot,
            manager,
            topbarBtnEl: btnClusterConsole,
            topbarDotEl: clusterBtnDot,
            topbarLabelEl: clusterBtnLabel,
            getDbInfo: buildClusterDbInfo,
            isSessionTainted: () => sessionTaintedByUntrustedImport,
            onVaultPersisted: () => void onRealUserPersistAction(),
            onSwitchToPostgres: async () => {
              closeClusterConsoleModal();
              await handleSwitchDatabaseEngine("postgres");
            },
          });
          clusterConsoleInstance.updateState(initState);
        }
        renderP2pShareUi(initState);
        return { manager, console: clusterConsoleInstance, consoleMod, cryptoMod };
      })
      .catch((err) => {
        clusterSuitePromise = null;
        throw err;
      });
  }
  return clusterSuitePromise;
}

async function openClusterConsoleModal() {
  closeAllDropdowns();
  closeMobileSheetsAndDrawer();
  setMachinePopoverOpen(false);
  hideLiveQrHoverPopover();
  try {
    const suite = await getClusterSuite();
    hideLiveQrHoverPopover();
    suite.console?.open();
  } catch (err) {
    const msg = err?.message || String(err);
    logVm(`[cluster] Failed to open Cluster Console (${msg})`);
  }
}

btnClusterConsole?.addEventListener("click", () => {
  void openClusterConsoleModal();
});

async function handleStartupClusterEnrollment() {
  let hasJoin = false;
  try {
    hasJoin = new URLSearchParams(window.location.search).has("join");
  } catch {
    return;
  }
  if (!hasJoin) return;

  const enrollmentHref = window.location.href;
  // Strip #ek= and join query params immediately so secrets never remain in URL or history
  try {
    const clean = new URL(enrollmentHref);
    clean.searchParams.delete("join");
    clean.searchParams.delete("role");
    clean.searchParams.delete("variant");
    clean.searchParams.delete("label");
    clean.hash = "";
    window.history.replaceState(null, "", clean.pathname + clean.search);
  } catch {}

  if (IS_DEDICATED_SANDBOX_ORIGIN || sandboxStorageLocked || sessionTaintedByUntrustedImport) {
    return;
  }

  try {
    const { manager, consoleMod, cryptoMod } = await getClusterSuite();
    const parsed = cryptoMod.parseEnrollmentLocation(enrollmentHref);
    if (!parsed) return;

    if (!clusterJoinDialogInstance && clusterJoinModal) {
      clusterJoinDialogInstance = consoleMod.createClusterJoinDialog({
        modalEl: clusterJoinModal,
        onOpenConsole: () => void openClusterConsoleModal(),
      });
    }

    if (!parsed.ok) {
      hideLiveQrHoverPopover();
      clusterJoinDialogInstance?.show({});
      clusterJoinDialogInstance?.setError(parsed.error || "Invalid enrollment link");
      return;
    }

    hideLiveQrHoverPopover();
    clusterJoinDialogInstance?.show({
      clusterId: parsed.clusterId,
      role: parsed.role,
      variant: parsed.variant,
      label: parsed.label,
    });

    await manager.joinViaEnrollmentUrl(enrollmentHref, {
      autoConnect: true,
      onStatus: ({ detail }) => {
        if (detail) clusterJoinDialogInstance?.setStatus(detail);
      },
      onSasReady: (sasCode) => {
        clusterJoinDialogInstance?.setSasCode(sasCode);
      },
    });
    clusterJoinDialogInstance?.setSuccess("Approved and connected as a live cluster node");
  } catch (err) {
    const msg = err?.message || String(err);
    clusterJoinDialogInstance?.setError(msg);
    logVm(`[cluster] Enrollment failed (${msg})`);
  }
}

exportDropdown = createDropdown($("export-dropdown"), {
  value: "",
  staticLabel: "Share",
  actionMenu: true,
  variant: "ghost",
  align: "right",
  prefixIcon: "share",
  onOpen: () => {
    closeMobileSheetsAndDrawer();
    setMachinePopoverOpen(false);
    hideLiveQrHoverPopover();
  },
  onOpenChange: (open) => {
    exportDropdownOpen = Boolean(open);
    syncMobileBackdrop();
  },
  options: [
    { value: "p2p", label: "Live Preview", sub: "Temporary or permanent link and QR for this tab" },
    { value: "cluster", label: "Cluster Console", sub: "Multi-tab Blue/Green, A/B, and node enrollment" },
    { divider: true },
    { value: "zip", label: "Download Full Project (.zip)", sub: "Complete Mix app, DB migrations, assets & config" },
    { value: "exs", label: "Export HomeLive Only (.exs)", sub: "Only home_live.ex (use .zip for multi-file or DB apps)" },
    { value: "repro", label: "Share Bug Repro Link", sub: "LiveView files only in URL hash, zero server" },
    { value: "import", label: "Import Repo or .exs URL", sub: "GitHub, GitLab, or raw .exs Gist" },
    { divider: true },
    { value: "fly", label: "Deploy to Fly.io...", sub: "Graduate out of browser via fly launch" },
  ],
  onChange: (act) => {
    if (act === "p2p") void openP2pShareModal({ autoStart: true });
    else if (act === "cluster") void openClusterConsoleModal();
    else if (act === "repro") copyReproLink().catch((err) => addAgentLog("error", err.message));
    else if (act === "exs") exportPlaygroundExs().catch((err) => addAgentLog("error", err.message));
    else if (act === "zip") exportFullZip().catch((err) => addAgentLog("error", err.message));
    else if (act === "fly") openFlyGraduateModal();
    else if (act === "import") {
      openImportModal();
    }
  },
});

async function prepareModalExternalImport(rawInput, policy, startGen) {
  const u = rawInput.trim();
  if (!u) {
    setImportModalError("Enter a public GitHub or GitLab repository, or a raw https:// .exs URL.");
    inpImportUrl.focus();
    return { aborted: true };
  }
  setImportModalError("");
  const exp = await getExportImport();
  if (startGen !== bootGen) return { aborted: true };
  const isRepo = exp.isLikelyRepoImportInput(u);
  const spec = isRepo ? exp.parseRepoImportSpec(u) : null;
  const safeUrl = isRepo ? null : validateExternalHttpsUrl(u);
  const sourceLabel = isRepo ? spec.displayLabel : safeUrl;

  if (policy.mode === "sandbox" || !policy.allowStorage) {
    const sandboxUrl = buildDedicatedSandboxUrlFromModalInput({ isRepo, spec, safeUrl });
    if (sandboxUrl) {
      const opened = openDedicatedSandboxTab(sandboxUrl, sourceLabel);
      if (opened) {
        setImportModalError("");
        importModal.classList.add("hidden");
      } else if (importModalError) {
        importModalError.textContent = "";
        importModalError.append("Popup blocked by browser. ");
        const link = document.createElement("a");
        link.href = sandboxUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Open in isolated sandbox";
        link.addEventListener("click", () => {
          setImportModalError("");
          importModal.classList.add("hidden");
        });
        importModalError.append(link);
        importModalError.classList.remove("hidden");
      }
      return { aborted: false, handedOff: true };
    }
  }

  importModal.classList.add("hidden");
  const policyRes = await applyImportTrustPolicy({
    ...policy,
    sourceLabel,
  });
  return { aborted: false, handedOff: false, isRepo, spec, safeUrl, policyRes };
}

btnImportCancel.addEventListener("click", () => {
  setImportModalError("");
  importModal.classList.add("hidden");
});
btnImportConfirm.addEventListener("click", async () => {
  if (externalImportFlowInFlight) return;
  const policy = readTrustPolicyFromControls("import");
  let activeGen = bootGen;
  let trackBootGenForImport = false;
  externalImportFlowInFlight = true;
  try {
    const prep = await prepareModalExternalImport(inpImportUrl.value, policy, activeGen);
    if (prep.aborted || prep.handedOff || !prep.policyRes?.ok) return;
    const myGen = prep.policyRes.activeGen;
    activeGen = myGen;
    trackBootGenForImport = true;
    await waitForOpfsWorkspaceReady(myGen);
    if (currentOpfsWorkspaceGen === myGen && currentOpfsWorkspaceTask) {
      await currentOpfsWorkspaceTask.catch(() => {});
    }
    if (myGen !== bootGen || !vm) return;
    if (prep.isRepo) {
      await importGitRepository(prep.spec, myGen, prep.policyRes.policy);
    } else {
      const safeUrl = prep.safeUrl;
      activeExternalImportPolicy = prep.policyRes.policy;
      try {
        await importExsUrl(safeUrl, myGen);
      } finally {
        activeExternalImportPolicy = null;
      }
    }
  } catch (err) {
    if (trackBootGenForImport && activeGen !== bootGen) return;
    const msg = err?.message || String(err);
    if (importModal && !importModal.classList.contains("hidden")) {
      setImportModalError(msg);
    }
    addAgentLog("error", `Import rejected (${msg})`);
    setSaveMetric(`Import rejected (${msg})`, "err");
  } finally {
    externalImportFlowInFlight = false;
  }
});

inpImportUrl?.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    btnImportConfirm.click();
  }
});

// ---- Persistence Protection on Tab Hide / Unload ----
window.addEventListener("beforeunload", (ev) => {
  const hasPendingOpfsSync = isPersistentOpfsActive() && Boolean(workspaceDbInstance?.hasPendingSync?.());
  const hasDirtyEditor = getDirtyEditorFiles().length > 0;
  const hasInFlightDbOrTemplate =
    bootGen > 0 &&
    (pgActionInFlightGen === bootGen ||
      dbActionInFlightGen === bootGen ||
      templateSwitchInFlightGen === bootGen ||
      repoImportInFlightGen === bootGen);
  if (hasPendingOpfsSync || hasDirtyEditor || hasInFlightDbOrTemplate) {
    ev.preventDefault();
    ev.returnValue = "";
  }
});

document.addEventListener("visibilitychange", () => {
  clearMobileKbdFocusState();
  if (isMobileModeActive()) {
    handleMobileViewportResize();
  }
  if (document.visibilityState === "hidden" && vm && opfsWorkspaceInitDone && isPersistentOpfsActive()) {
    workspaceDbInstance?.flushSync?.().catch(() => {});
  }
});

// ---- Startup (Q3 Parallel SW bridge + preloaded manifest.json + versioned streaming Wasm compile) ----
async function init() {
  initOpfsHandoffListener();
  const pendingUrlImport = detectPendingExternalUrlImport(window.location);
  const hasPendingExternalUrlImport = pendingUrlImport.hasPending;
  pendingColdExternalUrlBoot = hasPendingExternalUrlImport && !IS_DEDICATED_SANDBOX_ORIGIN;
  if (!hasPendingExternalUrlImport && !IS_DEDICATED_SANDBOX_ORIGIN) {
    void handleStartupClusterEnrollment();
  }
  renderShortcutsGrid();
  syncStorageBadge();
  if (IS_DEDICATED_SANDBOX_ORIGIN) {
    showTempStorageBanner("sandbox");
  }
  void refreshStorageResilienceUi();
  syncKeyPill();
  renderMachineDbStatus();

  setPreviewBootState({ title: "Starting Elixir VM...", meta: "", percent: null });

  const bridgePromise = bridge.start();
  // Prevent unhandled rejection if bridge.start() fails while manifest.json is in flight.
  bridgePromise.catch(() => {});

  try {
    const res = await fetch(MANIFEST_URL, assetFetchInit(MANIFEST_URL));

    if (!res.ok) {
      setStatus("Build dist/manifest.json first", "err", "Missing manifest");
      showPreviewBootError("Workspace manifest could not be loaded. Check your connection and tap Reload.");
      logVm(`Missing ${MANIFEST_URL}`);
      return;
    }
    manifest = normalizeManifestUrls(await res.json());
    const defaultPreset =
      !window.crossOriginIsolated && manifest.presets?.["1c-1g"]
        ? "1c-1g"
        : manifest.defaultPreset || "4c-1g";
    const presetCfg = manifest.presets?.[defaultPreset];
    const likelySmp =
      Boolean(window.crossOriginIsolated) &&
      defaultPreset !== "1c-1g" &&
      (presetCfg?.cpus ?? 4) > 1 &&
      presetCfg?.shm !== false;

    // Start versioned pre-patched Wasm streaming compile immediately in parallel with bridge.start()
    void getCompiledKernelModule(likelySmp);

    await bridgePromise;
    presetDropdown.setValue(defaultPreset, true);
    const bootTemp = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || hasPendingExternalUrlImport);
    await bootPreset(defaultPreset, {
      forceTemporary: bootTemp,
      skipDirtyConfirm: bootTemp,
    });
  } catch (err) {
    const msg = err?.message || String(err) || "Failed to initialize IDE";
    setStatus(msg, "err", "Startup Error");
    showPreviewBootError(formatFriendlyBootError(err));
    logVm(`[init] ${msg}`);
  }
}

init();
