import { createRuntimeEnv, assetFetchInit } from "./__phx/ide/core/runtime_env.js";
import { createStorageStore } from "./__phx/ide/core/storage_store.js";
import { createTrustStore } from "./__phx/ide/core/trust_store.js";
import { createDbStore } from "./__phx/ide/core/db_store.js";
import { createFileBus } from "./__phx/ide/core/file_bus.js";
import {
  createIdeContext,
  applyIosNoAutozoomViewport,
} from "./__phx/ide/core/ide_context.js";
import { createModuleRegistry } from "./__phx/ide/core/module_registry.js";
import { createModalManager } from "./__phx/ide/ui/modal_manager.js";
import { normalizeWorkspaceRel } from "./__phx/ide/shared/workspace_paths.js";
import { createKernel } from "/unkernel/dist/web.mjs";
import { createMultiPortBridge } from "./bridge.js";
import { createDropdown, closeAllDropdowns } from "./ui_dropdown.js";
import { isSyncablePath } from "./cluster_code_sync.js";
import { createTerminalAndLogsController } from "./__phx/ide/ui/terminal_and_logs.js";
import { createOpfsLockController } from "./__phx/ide/vm/opfs_lock.js";
import { createSnapshotLoader } from "./__phx/ide/vm/snapshot_loader.js";
import { createVmFileOpsController } from "./__phx/ide/vm/vm_file_ops.js";
import { createStorageResilienceController } from "./__phx/ide/vm/storage_resilience_ui.js";
import { createVmTeardownController } from "./__phx/ide/vm/vm_teardown.js";
import { createPhoenixLifecycleController } from "./__phx/ide/vm/phoenix_lifecycle.js";
import { createVmBootController } from "./__phx/ide/vm/post_boot_hydrate.js";
import { createPreviewNavController } from "./__phx/ide/ui/preview_nav_controller.js";
import { createPreviewOverlaysController } from "./__phx/ide/ui/preview_overlays.js";
import { createMobileSplitBridge } from "./__phx/ide/ui/mobile_split_bridge.js";
import { createMobileLayoutController } from "./__phx/ide/ui/mobile_layout_controller.js";
import { createWorkstationDockController } from "./__phx/ide/ui/workstation_dock.js";
import { createWorkstationModalsController } from "./__phx/ide/ui/workstation_modals.js";
import { createDbModalsController } from "./__phx/ide/ui/db_modals.js";
import { createDbControlsController } from "./__phx/ide/ui/db_controls.js";
import { createWorkstationChromeController } from "./__phx/ide/ui/workstation_chrome.js";
import { createServicesAndBridgesController } from "./__phx/ide/ui/services_and_bridges.js";
import { createHexAndFlyModalsController } from "./__phx/ide/ui/hex_and_fly_modals.js";
import { createCommandPaletteController } from "./__phx/ide/ui/command_palette.js";
import { createQuickTourController } from "./__phx/ide/ui/quick_tour.js";
import { createAiDropdownsController } from "./__phx/ide/ai/ai_dropdowns.js";
import { createAiSettingsModalController } from "./__phx/ide/ai/ai_settings_modal.js";
import { createAgentChatView } from "./__phx/ide/ai/agent_chat_view.js";
import { createAgentController } from "./__phx/ide/ai/agent_controller.js";
import { createTrustPolicyController } from "./__phx/ide/import/trust_policy_controller.js";
import { createExternalImportController } from "./__phx/ide/import/external_import_flow.js";
import { createLiveShareState } from "./__phx/ide/share/live_share_state.js";
import { createLiveQrPopoverController } from "./__phx/ide/share/live_qr_popover.js";
import { createLiveShareToolbarController } from "./__phx/ide/share/live_share_toolbar.js";
import { createLiveShareModalController } from "./__phx/ide/share/live_share_modal.js";
import { bindLiveShareVaultViews } from "./__phx/ide/share/live_share_vault_views.js";
import { createClusterCodeSyncAdapter } from "./__phx/ide/share/cluster_code_sync_adapter.js";
import { createClusterConsoleBridge } from "./__phx/ide/share/cluster_console_bridge.js";
import { createMcpHostBridge } from "./__phx/ide/ai/mcp_host_bridge.js";
import { createNetworkController } from "./__phx/ide/net/network_controller.js";

const runtimeEnv = createRuntimeEnv(typeof window !== "undefined" ? window : null);
const {
  MANIFEST_URL,
  IS_DEDICATED_SANDBOX_ORIGIN,
  CONFIGURED_PRIMARY_ORIGIN,
  normalizeManifestUrls,
  writePref,
  applySavedCodeFontSize,
} = runtimeEnv;

applyIosNoAutozoomViewport();
applySavedCodeFontSize();

let ctx = null;

const fileBus = createFileBus({
  normalizeRelPath: (raw) => normalizeWorkspaceRel(raw),
  isSyncablePath,
  onLocalCodeChange: (paths) => ctx?.state.clusterManagerInstance?.notifyLocalCodeChange?.(paths),
});
const storageStore = createStorageStore({
  opfsLockSupported:
    typeof navigator !== "undefined" &&
    Boolean(navigator.locks && typeof navigator.locks.request === "function"),
});
const trustStore = createTrustStore({
  isDedicatedSandboxOrigin: IS_DEDICATED_SANDBOX_ORIGIN,
  configuredPrimaryOrigin: CONFIGURED_PRIMARY_ORIGIN,
});
const dbStore = createDbStore({ writePref });
const modalManager = createModalManager();

const bridge = createMultiPortBridge({
  getVm: () => ctx?.state.vm || null,
  getPreviewFrame: () => ctx?.$("preview-frame") || null,
  getDebuggerFrame: () => ctx?.$("debugger-frame") || null,
});

ctx = createIdeContext({
  runtimeEnv,
  storageStore,
  trustStore,
  dbStore,
  fileBus,
  modalManager,
  createKernel,
  bridge,
});

createModuleRegistry(ctx);
ctx.register({ createDropdown, closeAllDropdowns });

createTerminalAndLogsController(ctx);
createOpfsLockController(ctx);
createSnapshotLoader(ctx);
createVmFileOpsController(ctx);
createStorageResilienceController(ctx);
createVmTeardownController(ctx);
createPhoenixLifecycleController(ctx);
createPreviewNavController(ctx);
createPreviewOverlaysController(ctx);
createMobileSplitBridge(ctx);
createMobileLayoutController(ctx);
createWorkstationDockController(ctx);
createWorkstationModalsController(ctx);
createDbModalsController(ctx);
createDbControlsController(ctx);
createWorkstationChromeController(ctx, { createDropdown });
createServicesAndBridgesController(ctx);
createAiDropdownsController(ctx, { createDropdown });
createAiSettingsModalController(ctx, { closeAllDropdowns });
createAgentChatView(ctx);
createAgentController(ctx);
createHexAndFlyModalsController(ctx);
createCommandPaletteController(ctx);
createQuickTourController(ctx);
createTrustPolicyController(ctx);
createExternalImportController(ctx, { createDropdown });

const shareState = createLiveShareState(ctx);
createLiveQrPopoverController(ctx, shareState);
createLiveShareToolbarController(ctx, shareState);
const shareModal = createLiveShareModalController(ctx, shareState);
bindLiveShareVaultViews(ctx, shareState, shareModal);
createClusterCodeSyncAdapter(ctx);
createClusterConsoleBridge(ctx);
createMcpHostBridge(ctx);
createNetworkController(ctx);
createVmBootController(ctx);

async function init() {
  const { actions } = ctx;
  actions.initOpfsHandoffListener?.();
  const pendingUrlImport = actions.detectPendingExternalUrlImport?.(window.location) || {
    hasPending: false,
  };
  const hasPendingExternalUrlImport = Boolean(pendingUrlImport.hasPending);
  trustStore.setPendingColdExternalUrlBoot(
    hasPendingExternalUrlImport && !IS_DEDICATED_SANDBOX_ORIGIN
  );
  if (!hasPendingExternalUrlImport && !IS_DEDICATED_SANDBOX_ORIGIN) {
    void actions.handleStartupClusterEnrollment?.();
  }

  actions.renderShortcutsGrid?.();
  actions.syncStorageBadge?.();
  if (IS_DEDICATED_SANDBOX_ORIGIN) {
    actions.showTempStorageBanner?.("sandbox");
  }
  void actions.refreshStorageResilienceUi?.();
  actions.syncKeyPill?.();
  actions.renderMachineDbStatus?.();

  actions.setPreviewBootState?.({ title: "Starting Elixir VM...", meta: "", percent: null });

  const bridgePromise = bridge.start();
  bridgePromise.catch(() => {});

  try {
    const res = await fetch(MANIFEST_URL, assetFetchInit(MANIFEST_URL));
    if (!res.ok) {
      actions.setStatus?.("Build dist/manifest.json first", "err", "Missing manifest");
      actions.showPreviewBootError?.(
        "Workspace manifest could not be loaded. Check your connection and tap Reload."
      );
      actions.logVm?.(`Missing ${MANIFEST_URL}`);
      return;
    }

    const manifest = normalizeManifestUrls(await res.json());
    ctx.state.manifest = manifest;
    actions.syncNetworkUi?.();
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

    void actions.getCompiledKernelModule?.(likelySmp);

    await bridgePromise;
    ctx.state.presetDropdown?.setValue(defaultPreset, true);
    const bootTemp = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || hasPendingExternalUrlImport);
    await actions.bootPreset?.(defaultPreset, {
      forceTemporary: bootTemp,
      skipDirtyConfirm: bootTemp,
    });
  } catch (err) {
    const msg = err?.message || String(err) || "Failed to initialize IDE";
    actions.setStatus?.(msg, "err", "Startup Error");
    actions.showPreviewBootError?.(actions.formatFriendlyBootError?.(err) || msg);
    actions.logVm?.(`[init] ${msg}`);
  }
}

init();
