// Runtime environment config, millisecond-0 dedicated sandbox origin scrubbing,
// manifest URL containment, storage preference guards, and code font size helpers.
// Must be the first IDE import in public/app.js.

export const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";
export const CODE_FONT_SIZE_STEPS = Object.freeze([10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20]);
export const DEFAULT_CODE_FONT_SIZE = 12.5;
export const SW_CLAIM_RELOAD_KEY = "phx_sw_claim_reload_ts";

export function normalizeHttpsOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function getOriginHostLabel(origin, fallback = "phx.page") {
  try {
    return new URL(origin).hostname || fallback;
  } catch {
    return fallback;
  }
}

export function scrubDedicatedSandboxStorage(win = typeof window !== "undefined" ? window : null) {
  if (!win) return false;
  try {
    win.localStorage?.clear?.();
  } catch {}
  try {
    const swReloadGuard = win.sessionStorage?.getItem?.(SW_CLAIM_RELOAD_KEY) ?? null;
    win.sessionStorage?.clear?.();
    if (swReloadGuard !== null) {
      win.sessionStorage?.setItem?.(SW_CLAIM_RELOAD_KEY, swReloadGuard);
    }
  } catch {}
  return true;
}

export function createRuntimeEnv(win = typeof window !== "undefined" ? window : null) {
  const runtimeCfg = (win && win.__PHX_CONFIG__) || {};
  const loc = win?.location || {
    href: "https://phx.page/",
    origin: "https://phx.page",
    hostname: "phx.page",
    host: "phx.page",
    protocol: "https:",
  };

  const manifestUrl =
    typeof runtimeCfg.manifestUrl === "string" && runtimeCfg.manifestUrl.trim()
      ? runtimeCfg.manifestUrl.trim()
      : "/dist/manifest.json";
  const manifestBaseUrl = new URL(manifestUrl, loc.href || "https://phx.page/");

  const p2pSignalUrl =
    typeof runtimeCfg.signalUrl === "string" && runtimeCfg.signalUrl.trim()
      ? runtimeCfg.signalUrl.trim()
      : `${loc.protocol === "https:" ? "wss:" : "ws:"}//${loc.host}/__signal`;

  const mcpRelayUrl =
    typeof runtimeCfg.mcpRelayUrl === "string" && runtimeCfg.mcpRelayUrl.trim()
      ? normalizeHttpsOrigin(runtimeCfg.mcpRelayUrl) || ""
      : "";

  const p2pShareOrigin =
    typeof runtimeCfg.shareOrigin === "string" && runtimeCfg.shareOrigin.trim()
      ? runtimeCfg.shareOrigin.trim().replace(/\/+$/, "")
      : loc.origin;

  const clusterShareBaseHost =
    typeof runtimeCfg.clusterShareBaseHost === "string" && runtimeCfg.clusterShareBaseHost.trim()
      ? runtimeCfg.clusterShareBaseHost.trim().toLowerCase()
      : "";

  const pkgMirrorBase =
    typeof runtimeCfg.pkgMirrorBase === "string" && runtimeCfg.pkgMirrorBase.trim()
      ? runtimeCfg.pkgMirrorBase.trim().replace(/\/+$/, "")
      : "/__pkg";

  const gitMirrorBase =
    typeof runtimeCfg.gitMirrorBase === "string" && runtimeCfg.gitMirrorBase.trim()
      ? runtimeCfg.gitMirrorBase.trim().replace(/\/+$/, "")
      : /\/__pkg$/.test(pkgMirrorBase)
        ? pkgMirrorBase.replace(/\/__pkg$/, "/__git")
        : "/__git";

  const currentHost = String(loc.hostname || "").trim().toLowerCase();
  const isLocalDevHost =
    currentHost === "localhost" || currentHost === "127.0.0.1" || currentHost === "[::1]";
  const isDedicatedSandboxOrigin = Boolean(
    runtimeCfg.isSandboxOrigin === true || /^sandbox(?:-staging)?\.phx\.page$/i.test(currentHost)
  );
  const configuredSandboxOrigin = isLocalDevHost
    ? null
    : normalizeHttpsOrigin(runtimeCfg.sandboxOrigin) ||
      (currentHost === "staging.phx.page"
        ? "https://sandbox-staging.phx.page"
        : currentHost === "phx.page"
          ? "https://sandbox.phx.page"
          : null);
  const configuredPrimaryOrigin =
    normalizeHttpsOrigin(runtimeCfg.primaryOrigin) ||
    (currentHost === "sandbox-staging.phx.page" || currentHost === "staging.phx.page"
      ? "https://staging.phx.page"
      : "https://phx.page");

  if (isDedicatedSandboxOrigin) {
    scrubDedicatedSandboxStorage(win);
  }

  function getCrossOriginSandboxBase() {
    if (isDedicatedSandboxOrigin) return null;
    if (!configuredSandboxOrigin) return null;
    if (configuredSandboxOrigin === loc.origin) return null;
    return configuredSandboxOrigin;
  }

  function resolveManifestAssetUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return rawUrl;
    try {
      const resolved = new URL(rawUrl, manifestBaseUrl);
      if (resolved.protocol !== "https:" && resolved.protocol !== "http:") return null;
      if (resolved.origin !== loc.origin && resolved.origin !== manifestBaseUrl.origin) return null;
      if (resolved.origin === loc.origin) {
        return resolved.pathname + resolved.search + resolved.hash;
      }
      return resolved.href;
    } catch {
      return null;
    }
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
    if (isDedicatedSandboxOrigin || !win) return null;
    try {
      return win.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function writePref(key, val) {
    if (isDedicatedSandboxOrigin || !win) return false;
    try {
      win.localStorage.setItem(key, String(val));
      return true;
    } catch {
      return false;
    }
  }

  function removePref(key) {
    if (isDedicatedSandboxOrigin || !win) return false;
    try {
      win.localStorage.removeItem(key);
      return true;
    } catch {
      return false;
    }
  }

  function applySavedCodeFontSize(doc = typeof document !== "undefined" ? document : null) {
    const size = normalizeCodeFontSizePref(readPref(CODE_FONT_SIZE_STORAGE_KEY));
    doc?.documentElement?.style?.setProperty("--code-font-size", `${size}px`);
    return size;
  }

  return {
    RUNTIME_CFG: runtimeCfg,
    MANIFEST_URL: manifestUrl,
    MANIFEST_BASE_URL: manifestBaseUrl,
    P2P_SIGNAL_URL: p2pSignalUrl,
    MCP_RELAY_URL: mcpRelayUrl,
    P2P_SHARE_ORIGIN: p2pShareOrigin,
    CLUSTER_SHARE_BASE_HOST: clusterShareBaseHost,
    PKG_MIRROR_BASE: pkgMirrorBase,
    GIT_MIRROR_BASE: gitMirrorBase,
    CURRENT_HOST: currentHost,
    IS_LOCAL_DEV_HOST: isLocalDevHost,
    IS_DEDICATED_SANDBOX_ORIGIN: isDedicatedSandboxOrigin,
    CONFIGURED_SANDBOX_ORIGIN: configuredSandboxOrigin,
    CONFIGURED_PRIMARY_ORIGIN: configuredPrimaryOrigin,
    getCrossOriginSandboxBase,
    resolveManifestAssetUrl,
    normalizeManifestUrls,
    readPref,
    writePref,
    removePref,
    applySavedCodeFontSize,
  };
}

export function assetFetchInit(_url, extra = {}) {
  return { credentials: "same-origin", ...extra };
}

export function normalizeCodeFontSizePref(raw) {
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
