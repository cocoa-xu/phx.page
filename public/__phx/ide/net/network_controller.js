// ============================================================================
// Outbound Network Controller (Topbar Pill, Kernel NetSpec, Tailscale Events,
// Blocked-Host Toast Guidance & Lazy Network Settings Modal Bridge)
// ============================================================================

import {
  NETWORK_PREFS_STORAGE_KEY,
  buildKernelNetSpec,
  createBlockedToastDeduper,
  createDefaultNetworkConfig,
  isOfficialPhxOrigin,
  isPrivateNetworkingBlocked,
  parseBlockedNetLog,
  sanitizePersistedNetworkPrefs,
  serializePersistedNetworkPrefs,
  validateIrohOptions,
  validateTailscaleOptions,
  validateWispUrl,
} from "./network_policy.js";
import { createNetworkTelemetry, resolveNetworkUiStatus } from "./network_telemetry.js";
import { createNetworkTopbarPopover } from "./network_topbar_popover.js";

const TOAST_AUTO_DISMISS_MS = 12000;
const CONTROL_OR_SPACE_RE = /[\u0000-\u001f\u007f\s]/;

function normalizeSafeHttpsUrl(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || CONTROL_OR_SPACE_RE.test(trimmed) || trimmed.includes("\\")) {
    return "";
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return "";
    if (parsed.username || parsed.password || parsed.hash) return "";
    return parsed.toString();
  } catch {
    return "";
  }
}

export function createNetworkController(ctx) {
  const doc = ctx.doc;
  const runtimeEnv = ctx.stores?.runtimeEnv;
  const trustStore = ctx.stores?.trustStore;
  const btn = ctx.$("btn-network-settings");
  const dot = ctx.$("net-btn-dot");
  const labelEl = ctx.$("net-btn-label");
  const modal = ctx.$("network-settings-modal");
  const root = ctx.$("network-settings-root");
  const toastEl = ctx.$("net-blocked-toast");

  const deduper = createBlockedToastDeduper({ cooldownMs: 30000, maxHistory: 30 });
  const confirmedTransports = new Set();
  let toastHideTimer = null;
  let toastHovered = false;
  let openPromise = null;
  let tailscaleAuthUrl = "";
  let tailscaleStatus = null;
  let tailscaleSessionState = null;
  let irohStatus = null;
  let activeIrohTransportId = 0;
  let bootedHasPrivateNet = false;
  const telemetry = createNetworkTelemetry({
    getVmStats: () => ctx.state.vm?.stats?.() || null,
    getPkgStats: () => ctx.state.pkgProxy?.getStats?.() || null,
  });
  let topbarPopover = null;
  let irohSessionSecretHex = "";
  let irohLoaderPromise = null;
  let applyInFlight = false;
  let lastEffectiveMode = "public";
  let lastManifestHasNet = false;

  function isPrivateNetLocked() {
    const tState = trustStore?.getState?.();
    const sandboxLocked = Boolean(
      runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN ||
      trustStore?.isSandboxLocked?.() ||
      tState?.sessionTaintedByUntrustedImport
    );
    return isPrivateNetworkingBlocked({ pageOrigin: getPageOrigin(), isSandboxLocked: sandboxLocked });
  }

  function ensureIrohSessionSecretHex() {
    if (irohSessionSecretHex) return irohSessionSecretHex;
    const cryptoApi = ctx.win?.crypto || globalThis.crypto;
    if (!cryptoApi?.getRandomValues) return "";
    const bytes = new Uint8Array(32);
    cryptoApi.getRandomValues(bytes);
    irohSessionSecretHex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    return irohSessionSecretHex;
  }

  function loadInitialConfig() {
    const raw = runtimeEnv?.readPref?.(NETWORK_PREFS_STORAGE_KEY);
    if (!raw) return createDefaultNetworkConfig();
    try {
      return sanitizePersistedNetworkPrefs(JSON.parse(raw));
    } catch {
      return createDefaultNetworkConfig();
    }
  }

  // authKey & tailscaleSessionState live strictly in RAM for this tab only
  let config = loadInitialConfig();

  function getPageOrigin() {
    return String(ctx.win?.location?.origin || "");
  }

  function detectManifestHasNet() {
    const manifest = ctx.state.manifest;
    if (!manifest || typeof manifest !== "object") return lastManifestHasNet;
    const presetKey = ctx.state.activeBootedPresetKey || ctx.state.currentPresetKey || manifest.defaultPreset || "4c-1g";
    const preset = manifest.presets?.[presetKey];
    return Boolean(preset?.net ?? preset?.postgres?.net ?? manifest.net);
  }

  function resolveUiStatus() {
    return resolveNetworkUiStatus({
      config,
      pageOrigin: getPageOrigin(),
      manifestHasNet: detectManifestHasNet(),
      isSandboxLocked: isPrivateNetLocked(),
      tailscaleStatus,
      tailscaleAuthUrl,
      irohStatus,
    });
  }

  function syncNetworkUi() {
    const st = resolveUiStatus();
    lastEffectiveMode = st.effectiveMode;
    if (btn) {
      if (topbarPopover) {
        btn.removeAttribute?.("title");
      } else {
        btn.title = st.title;
      }
      btn.setAttribute("aria-label", st.title);
    }
    if (labelEl) {
      labelEl.textContent = "Network";
    }
    if (dot) {
      dot.className = st.dotClass ? `cc-topbar-dot ${st.dotClass}` : "cc-topbar-dot";
    }
    topbarPopover?.update?.();
    ctx.state.networkModalInstance?.render?.();
  }

  function hideBlockedToast() {
    if (toastHideTimer) {
      clearTimeout(toastHideTimer);
      toastHideTimer = null;
    }
    if (toastEl) {
      toastEl.classList.add("hidden");
      toastEl.replaceChildren();
    }
  }

  function scheduleToastAutoHide() {
    if (toastHideTimer) clearTimeout(toastHideTimer);
    if (toastHovered) return;
    toastHideTimer = setTimeout(() => {
      toastHideTimer = null;
      if (!toastHovered) hideBlockedToast();
    }, TOAST_AUTO_DISMISS_MS);
  }

  function showBlockedToast({ host, port }) {
    if (!toastEl || !doc) return;
    const target = `${host}:${port}`;

    const dotEl = doc.createElement("span");
    dotEl.className = "p2p-knock-dot net-toast-dot";
    dotEl.setAttribute("aria-hidden", "true");

    const titleEl = doc.createElement("div");
    titleEl.className = "p2p-knock-title";
    titleEl.textContent = `Blocked outbound connection to ${target}`;

    const titleWrap = doc.createElement("div");
    titleWrap.className = "p2p-knock-title-wrap";
    titleWrap.append(dotEl, titleEl);

    const closeBtn = doc.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "icon-btn sm";
    closeBtn.title = "Dismiss";
    closeBtn.setAttribute("aria-label", "Dismiss blocked connection notice");
    closeBtn.textContent = "\u00d7";
    closeBtn.addEventListener("click", hideBlockedToast);

    const head = doc.createElement("div");
    head.className = "p2p-knock-head";
    head.append(titleWrap, closeBtn);

    const bodyEl = doc.createElement("p");
    bodyEl.className = "net-toast-body";
    bodyEl.textContent =
      "The built-in relay only proxies public developer, AI, and managed database services. Configure Custom Wisp, a Tailscale Exit Node, or an Iroh Upstream Proxy to reach other hosts.";

    const openBtn = doc.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn sm primary";
    openBtn.textContent = "Network Settings";
    openBtn.addEventListener("click", () => {
      hideBlockedToast();
      void openModal({ focusCustomOrTailscale: true });
    });

    const dismissBtn = doc.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "btn sm";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", hideBlockedToast);

    const footer = doc.createElement("div");
    footer.className = "p2p-knock-footer";
    footer.append(openBtn, dismissBtn);

    toastEl.replaceChildren(head, bodyEl, footer);
    toastEl.classList.remove("hidden");
    scheduleToastAutoHide();
  }

  if (toastEl) {
    toastEl.addEventListener("mouseenter", () => {
      toastHovered = true;
      if (toastHideTimer) {
        clearTimeout(toastHideTimer);
        toastHideTimer = null;
      }
    });
    toastEl.addEventListener("mouseleave", () => {
      toastHovered = false;
      if (!toastEl.classList.contains("hidden")) scheduleToastAutoHide();
    });
  }

  function getKernelNetSpec({ manifestHasNet = false } = {}) {
    lastManifestHasNet = Boolean(manifestHasNet);
    const locked = isPrivateNetLocked();
    tailscaleAuthUrl = "";
    tailscaleStatus = null;
    irohStatus = null;
    const spec = buildKernelNetSpec(config, {
      pageOrigin: getPageOrigin(),
      manifestHasNet: lastManifestHasNet,
      isSandboxLocked: locked,
    });
    if (spec?.tailscale && tailscaleSessionState && !spec.tailscale.authKey) {
      spec.tailscale = { ...spec.tailscale, state: tailscaleSessionState };
    }
    if (spec?.iroh) {
      const secretKeyHex = ensureIrohSessionSecretHex();
      if (secretKeyHex) {
        spec.iroh = { ...spec.iroh, secretKeyHex };
      }
    }
    bootedHasPrivateNet = Boolean(
      spec?.tailscale || spec?.iroh || (!locked && config.mode === "custom" && spec?.backend?.kind === "wisp")
    );
    syncNetworkUi();
    return spec;
  }

  function hasActivePrivateNetworking() {
    return Boolean(bootedHasPrivateNet || tailscaleSessionState || tailscaleAuthUrl);
  }

  function detachPrivateNetworking({ clearSaved = false } = {}) {
    const hadActive = Boolean(
      bootedHasPrivateNet ||
      tailscaleSessionState ||
      tailscaleAuthUrl ||
      config.tailscale?.enabled ||
      config.iroh?.enabled ||
      config.mode === "custom"
    );
    const needsVmReboot = bootedHasPrivateNet;
    if (config.mode === "custom") config.mode = "public";
    config.tailscale = { ...config.tailscale, enabled: false, authKey: "" };
    config.iroh = { ...config.iroh, enabled: false };
    tailscaleSessionState = null;
    tailscaleAuthUrl = "";
    tailscaleStatus = null;
    irohStatus = null;
    irohSessionSecretHex = "";
    confirmedTransports.clear();
    if (clearSaved && !isPrivateNetLocked()) {
      runtimeEnv?.writePref?.(NETWORK_PREFS_STORAGE_KEY, serializePersistedNetworkPrefs(config));
    }
    syncNetworkUi();
    return { hadActive, needsVmReboot };
  }

  function getIrohLoader() {
    return async (spec, callbacks) => {
      if (isPrivateNetLocked()) {
        throw new Error("Iroh is disabled in isolated sandbox mode.");
      }
      if (!irohLoaderPromise) {
        irohLoaderPromise = import("./iroh_loader.js").catch((err) => {
          irohLoaderPromise = null;
          throw err;
        });
      }
      const mod = await irohLoaderPromise;
      return mod.loadIrohTransport(spec, callbacks);
    };
  }

  function handleKernelLog(line, myGen = ctx.state.bootGen) {
    if (typeof line !== "string" || !line) return;
    if (myGen !== ctx.state.bootGen) return;
    const blocked = parseBlockedNetLog(line);
    if (blocked) {
      const { shouldToast } = deduper.record(blocked);
      ctx.actions.logVm?.(line);
      ctx.state.networkModalInstance?.render?.();
      if (shouldToast && lastEffectiveMode === "public") {
        showBlockedToast(blocked);
      }
      return;
    }
    if (line.startsWith("[net]") || line.startsWith("[tailscale]") || line.startsWith("[iroh]")) {
      ctx.actions.logVm?.(line);
      return;
    }
    // Preserve Unkernel host diagnostics (e.g. disk/virtio/vsock) without flagging benign info lines as console.error
    console.warn(line);
  }

  function handleIrohEvent(ev, myGen = ctx.state.bootGen) {
    if (!ev || typeof ev !== "object" || myGen !== ctx.state.bootGen) return;
    if (ev.type === "status" && ev.status) {
      const tid = Number(ev.status.transportId || 0);
      if (tid > 0) {
        if (tid < activeIrohTransportId) return;
        activeIrohTransportId = tid;
      }
      irohStatus = ev.status;
      syncNetworkUi();
      return;
    }
    if (ev.type === "error" && ev.error) {
      irohStatus = {
        ...(irohStatus || { endpointId: "", relayURL: "", serviceCount: 0, hasExitProxy: false }),
        state: "error",
        error: String(ev.error),
      };
      ctx.actions.logVm?.(`[iroh] ${ev.error}`);
      syncNetworkUi();
    }
  }

  function handleTailscaleEvent(ev, myGen = ctx.state.bootGen) {
    if (!ev || typeof ev !== "object" || myGen !== ctx.state.bootGen) return;
    if (ev.type === "state" && ev.state) {
      // Session-only in RAM; never written to localStorage
      tailscaleSessionState = ev.state;
      if (config.tailscale?.authKey) {
        config.tailscale.authKey = "";
      }
      return;
    }
    if (ev.type === "authurl") {
      const safeUrl = normalizeSafeHttpsUrl(ev.url);
      if (safeUrl) {
        tailscaleAuthUrl = safeUrl;
        ctx.actions.logVm?.("[net] Tailscale login required; open Network Settings to authenticate");
        syncNetworkUi();
      }
      return;
    }
    if (ev.type === "status" && ev.status) {
      tailscaleStatus = ev.status;
      if (ev.status.authURL) {
        const safeUrl = normalizeSafeHttpsUrl(ev.status.authURL);
        if (safeUrl) tailscaleAuthUrl = safeUrl;
      } else if (ev.status.state === "running") {
        tailscaleAuthUrl = "";
      }
      syncNetworkUi();
    }
  }

  function getSnapshot() {
    const uiStatus = resolveUiStatus();
    return {
      config: {
        mode: config.mode,
        customWispUrl: config.customWispUrl,
        tailscale: { ...config.tailscale },
        iroh: {
          ...config.iroh,
          services: Array.isArray(config.iroh?.services)
            ? config.iroh.services.map((s) => ({ ...s }))
            : [],
        },
      },
      pageOrigin: getPageOrigin(),
      isOfficialOrigin: isOfficialPhxOrigin(getPageOrigin()),
      isPrivateNetLocked: isPrivateNetLocked(),
      isDedicatedSandboxOrigin: Boolean(runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN),
      confirmedTransports: Array.from(confirmedTransports),
      manifestHasNet: detectManifestHasNet(),
      uiStatus,
      tailscaleAuthUrl,
      tailscaleStatus,
      irohStatus,
      blockedHistory: deduper.getHistory(),
    };
  }

  async function applyAndRestart(nextConfig, { confirmedPrivateNet = false } = {}) {
    if (applyInFlight) return { ok: false, error: "Network restart already in progress." };
    const pageOrigin = getPageOrigin();
    const mode = nextConfig?.mode || "public";
    if (isPrivateNetLocked() && (mode === "custom" || nextConfig?.tailscale?.enabled || nextConfig?.iroh?.enabled)) {
      return { ok: false, error: "Custom Wisp, Tailscale, and Iroh are disabled in isolated sandbox mode." };
    }
    if (mode === "custom") {
      const wispCheck = validateWispUrl(nextConfig?.customWispUrl || "", pageOrigin);
      if (!wispCheck.ok) return { ok: false, error: wispCheck.error };
      nextConfig = { ...nextConfig, customWispUrl: wispCheck.url };
    }
    const tsCheck = validateTailscaleOptions(nextConfig?.tailscale);
    if (!tsCheck.ok) return { ok: false, error: tsCheck.error };
    const irohCheck = validateIrohOptions(nextConfig?.iroh);
    if (!irohCheck.ok) return { ok: false, error: irohCheck.error };

    // Confirm unsaved editor edits BEFORE mutating config, persisting prefs, or clearing session state
    if (ctx.state.vm) {
      const dirtyFiles = ctx.actions.getDirtyEditorFiles?.() || [];
      if (dirtyFiles.length > 0) {
        const confirmFn = typeof ctx.win?.confirm === "function" ? ctx.win.confirm.bind(ctx.win) : null;
        if (
          confirmFn &&
          !confirmFn("You have unsaved edits in the editor. Discard unsaved edits and restart VM to apply network settings?")
        ) {
          return { ok: false, cancelled: true };
        }
      }
    }

    applyInFlight = true;
    try {
      const prevControlUrl = config.tailscale?.controlURL || "";
      const prevAuthKey = config.tailscale?.authKey || "";
      const prevIrohRelay = config.iroh?.relayURL || "";
      const sanitized = sanitizePersistedNetworkPrefs(nextConfig);
      const sessionAuthKey =
        typeof nextConfig?.tailscale?.authKey === "string"
          ? nextConfig.tailscale.authKey.trim().slice(0, 512)
          : "";
      config = {
        ...sanitized,
        tailscale: {
          ...sanitized.tailscale,
          authKey: sessionAuthKey,
        },
      };
      const controlUrlChanged = prevControlUrl !== config.tailscale.controlURL;
      const authKeyChanged = Boolean(sessionAuthKey) && sessionAuthKey !== prevAuthKey;
      if (!config.tailscale.enabled || controlUrlChanged || authKeyChanged) {
        tailscaleSessionState = null;
        tailscaleAuthUrl = "";
        tailscaleStatus = null;
      }
      if (!config.iroh.enabled || prevIrohRelay !== config.iroh.relayURL) {
        irohStatus = null;
        if (!config.iroh.enabled) irohSessionSecretHex = "";
      }
      if (confirmedPrivateNet) {
        if (config.tailscale.enabled) confirmedTransports.add("tailscale");
        if (config.iroh.enabled) confirmedTransports.add("iroh");
      }
      // Persist non-secret preferences only (authKey, state, and Iroh secretKeyHex are never persisted)
      if (!isPrivateNetLocked()) {
        runtimeEnv?.writePref?.(NETWORK_PREFS_STORAGE_KEY, serializePersistedNetworkPrefs(config));
      }
      syncNetworkUi();
      closeModal();
      hideBlockedToast();

      const presetKey =
        ctx.state.activeBootedPresetKey ||
        ctx.state.currentPresetKey ||
        ctx.state.manifest?.defaultPreset ||
        "4c-1g";
      ctx.actions.logVm?.(
        `[net] Applying network settings (mode=${config.mode}, tailscale=${config.tailscale.enabled ? "on" : "off"}, iroh=${config.iroh.enabled ? "on" : "off"}) and restarting VM...`
      );
      await ctx.actions.bootPreset?.(presetKey, { skipDirtyConfirm: true });
      return { ok: true };
    } finally {
      applyInFlight = false;
    }
  }

  function isOpen() {
    return Boolean(modal && !modal.classList.contains("hidden"));
  }

  function closeModal() {
    if (!modal) return;
    modal.classList.add("hidden");
    ctx.state.networkModalInstance?.onClosed?.();
    ctx.stores.modalManager?.noteClosed?.("network", { restoreFocus: true });
  }

  async function openModal(opts = {}) {
    if (!modal || !root) return;
    topbarPopover?.hide?.();
    if (!openPromise) {
      openPromise = ctx.modules
        .getNetworkModal()
        .then((mod) => {
          if (!ctx.state.networkModalInstance) {
            ctx.state.networkModalInstance = mod.createNetworkModalUi({
              ctx,
              rootEl: root,
              telemetry,
              getSnapshot,
              onApplyAndRestart: applyAndRestart,
              onClearBlocked: () => {
                deduper.clear();
                topbarPopover?.update?.();
                ctx.state.networkModalInstance?.render?.();
              },
              onClose: closeModal,
            });
          }
          return ctx.state.networkModalInstance;
        })
        .finally(() => {
          openPromise = null;
        });
    }
    const ui = await openPromise;
    ui.open(opts);
    modal.classList.remove("hidden");
    ctx.stores.modalManager?.noteOpened?.("network");
  }

  if (btn && doc?.body) {
    topbarPopover = createNetworkTopbarPopover({
      doc,
      btnEl: btn,
      telemetry,
      getSnapshot,
      isModalOpen: isOpen,
      onOpenSettings: () => void openModal(),
    });
  }

  btn?.addEventListener("click", () => {
    if (isOpen()) closeModal();
    else void openModal().catch((err) => ctx.actions.logVm?.(`[net] ${err?.message || err}`));
  });

  modal?.addEventListener("click", (ev) => {
    if (ev.target === modal) closeModal();
  });

  ctx.stores.modalManager?.registerModal?.("network", {
    el: modal,
    isOpen,
    close: closeModal,
    closeOnVmTeardown: false,
  });

  trustStore?.subscribe?.(() => {
    if (isPrivateNetLocked()) detachPrivateNetworking({ clearSaved: false });
    else syncNetworkUi();
  });

  const api = {
    getKernelNetSpec,
    getIrohLoader,
    hasActivePrivateNetworking,
    detachPrivateNetworking,
    isPrivateNetworkingLocked: isPrivateNetLocked,
    handleKernelLog,
    handleTailscaleEvent,
    handleIrohEvent,
    syncNetworkUi,
    applyNetworkConfig: applyAndRestart,
    openNetworkSettingsModal: openModal,
    closeNetworkSettingsModal: closeModal,
    getNetworkSnapshot: getSnapshot,
  };
  ctx.state.networkControllerInstance = api;
  ctx.register(api);
  syncNetworkUi();
  return api;
}
