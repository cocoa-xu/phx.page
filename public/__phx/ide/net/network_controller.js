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
  parseBlockedNetLog,
  sanitizePersistedNetworkPrefs,
  serializePersistedNetworkPrefs,
  validateTailscaleOptions,
  validateWispUrl,
} from "./network_policy.js";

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

function redactWispUrlForLabel(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    return "custom relay";
  }
}

export function createNetworkController(ctx) {
  const doc = ctx.doc;
  const runtimeEnv = ctx.stores?.runtimeEnv;
  const btn = ctx.$("btn-network-settings");
  const dot = ctx.$("net-btn-dot");
  const labelEl = ctx.$("net-btn-label");
  const modal = ctx.$("network-settings-modal");
  const root = ctx.$("network-settings-root");
  const toastEl = ctx.$("net-blocked-toast");

  const deduper = createBlockedToastDeduper({ cooldownMs: 30000, maxHistory: 30 });
  let toastHideTimer = null;
  let toastHovered = false;
  let openPromise = null;
  let tailscaleAuthUrl = "";
  let tailscaleStatus = null;
  let tailscaleSessionState = null;
  let lastEffectiveMode = "public";
  let lastManifestHasNet = false;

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
    const pageOrigin = getPageOrigin();
    const manifestHasNet = detectManifestHasNet();
    const tsEnabled = Boolean(config.tailscale?.enabled);
    const tsState = String(tailscaleStatus?.state || "").toLowerCase();
    const tsRunning = tsState === "running";
    const tsNeedsLogin =
      Boolean(tailscaleAuthUrl) || tsState === "needs-login" || tsState === "needs-machine-auth";
    const tsConnecting = tsState === "starting" || tsState === "connecting";

    if (!manifestHasNet) {
      return {
        dotClass: "",
        pillText: "Offline",
        title: "Virtual NIC unavailable in current snapshot",
        effectiveMode: "offline",
      };
    }
    if (tsEnabled && tsNeedsLogin) {
      return {
        dotClass: "is-connecting",
        pillText: "Tailscale login",
        title: "Tailscale login required (click to open Network Settings)",
        effectiveMode: config.mode,
      };
    }
    if (tsEnabled && tsRunning) {
      return {
        dotClass: "is-live",
        pillText: "Tailscale",
        title: "Tailscale connected",
        effectiveMode: config.mode,
      };
    }
    if (tsEnabled && tsConnecting) {
      return {
        dotClass: "is-connecting",
        pillText: "Tailscale",
        title: "Tailscale connecting",
        effectiveMode: config.mode,
      };
    }
    if (config.mode === "offline") {
      return {
        dotClass: "",
        pillText: "Offline",
        title: "Outbound internet disabled (Offline)",
        effectiveMode: "offline",
      };
    }
    if (config.mode === "custom") {
      const check = validateWispUrl(config.customWispUrl, pageOrigin);
      if (check.ok) {
        return {
          dotClass: "is-live",
          pillText: "Custom Wisp",
          title: `Custom Wisp (${redactWispUrlForLabel(check.url)})`,
          effectiveMode: "custom",
        };
      }
      return {
        dotClass: "is-error",
        pillText: "Offline",
        title: "Custom Wisp URL invalid (running offline)",
        effectiveMode: "offline",
      };
    }
    if (!isOfficialPhxOrigin(pageOrigin)) {
      return {
        dotClass: "",
        pillText: "Offline",
        title: "Local origin defaults to Offline (configure Custom Wisp to enable outbound relay)",
        effectiveMode: "offline",
      };
    }
    return {
      dotClass: "is-live",
      pillText: "Public relay",
      title: "Public relay (wss://wisp.phx.page/)",
      effectiveMode: "public",
    };
  }

  function syncNetworkUi() {
    const st = resolveUiStatus();
    lastEffectiveMode = st.effectiveMode;
    if (btn) {
      btn.title = st.title;
      btn.setAttribute("aria-label", st.title);
    }
    if (labelEl) {
      labelEl.textContent = "Network";
    }
    if (dot) {
      dot.className = st.dotClass ? `cc-topbar-dot ${st.dotClass}` : "cc-topbar-dot";
    }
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
      "The built-in relay only proxies public developer, AI, and managed database services. Configure your own Wisp relay or connect Tailscale to reach custom hosts.";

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
    tailscaleAuthUrl = "";
    tailscaleStatus = null;
    const spec = buildKernelNetSpec(config, {
      pageOrigin: getPageOrigin(),
      manifestHasNet: lastManifestHasNet,
    });
    if (spec?.tailscale && tailscaleSessionState && !spec.tailscale.authKey) {
      spec.tailscale = { ...spec.tailscale, state: tailscaleSessionState };
    }
    syncNetworkUi();
    return spec;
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
    if (line.startsWith("[net]") || line.startsWith("[tailscale]")) {
      ctx.actions.logVm?.(line);
      return;
    }
    // Preserve Unkernel host diagnostics (e.g. disk/virtio/vsock) without flagging benign info lines as console.error
    console.warn(line);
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
      },
      pageOrigin: getPageOrigin(),
      isOfficialOrigin: isOfficialPhxOrigin(getPageOrigin()),
      manifestHasNet: detectManifestHasNet(),
      uiStatus,
      tailscaleAuthUrl,
      tailscaleStatus,
      blockedHistory: deduper.getHistory(),
    };
  }

  async function applyAndRestart(nextConfig) {
    const pageOrigin = getPageOrigin();
    const mode = nextConfig?.mode || "public";
    if (mode === "custom") {
      const wispCheck = validateWispUrl(nextConfig?.customWispUrl || "", pageOrigin);
      if (!wispCheck.ok) return { ok: false, error: wispCheck.error };
      nextConfig = { ...nextConfig, customWispUrl: wispCheck.url };
    }
    const tsCheck = validateTailscaleOptions(nextConfig?.tailscale);
    if (!tsCheck.ok) return { ok: false, error: tsCheck.error };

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

    const prevControlUrl = config.tailscale?.controlURL || "";
    const prevAuthKey = config.tailscale?.authKey || "";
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
    // Persist non-secret preferences only (authKey & state are stripped by serializePersistedNetworkPrefs)
    runtimeEnv?.writePref?.(NETWORK_PREFS_STORAGE_KEY, serializePersistedNetworkPrefs(config));
    syncNetworkUi();
    closeModal();
    hideBlockedToast();

    const presetKey =
      ctx.state.activeBootedPresetKey ||
      ctx.state.currentPresetKey ||
      ctx.state.manifest?.defaultPreset ||
      "4c-1g";
    ctx.actions.logVm?.(
      `[net] Applying network settings (mode=${config.mode}, tailscale=${config.tailscale.enabled ? "on" : "off"}) and restarting VM...`
    );
    await ctx.actions.bootPreset?.(presetKey, { skipDirtyConfirm: true });
    return { ok: true };
  }

  function isOpen() {
    return Boolean(modal && !modal.classList.contains("hidden"));
  }

  function closeModal() {
    if (!modal) return;
    modal.classList.add("hidden");
    ctx.stores.modalManager?.noteClosed?.("network", { restoreFocus: true });
  }

  async function openModal(opts = {}) {
    if (!modal || !root) return;
    if (!openPromise) {
      openPromise = ctx.modules
        .getNetworkModal()
        .then((mod) => {
          if (!ctx.state.networkModalInstance) {
            ctx.state.networkModalInstance = mod.createNetworkModalUi({
              ctx,
              rootEl: root,
              getSnapshot,
              onApplyAndRestart: applyAndRestart,
              onClearBlocked: () => {
                deduper.clear();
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

  const api = {
    getKernelNetSpec,
    handleKernelLog,
    handleTailscaleEvent,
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
