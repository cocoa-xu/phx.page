// ============================================================================
// Network Telemetry Sampler & Human-Readable Routing Model (Zero Idle Cost)
// ============================================================================
// Combines Unkernel's cached synchronous vm.stats().net counters (eth0) with
// pkg_proxy's zero-overhead streaming counters (vsock:4098 browser fetch for
// apt & hex). Polls strictly while a UI surface calls retain() (0% CPU idle).

import {
  BROWSER_FETCH_ROUTES,
  DEFAULT_WISP_URL,
  isOfficialPhxOrigin,
  validateIrohOptions,
  validateWispUrl,
} from "./network_policy.js";

const SAMPLE_INTERVAL_MS = 500;
const MAX_HISTORY_SAMPLES = 36;

export function formatBytes(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatRate(bytesPerSec) {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatShortEndpointId(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!s) return "";
  if (s.length <= 13) return s;
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

function shortHostFromUrl(rawUrl, fallback) {
  try {
    const parsed = new URL(String(rawUrl || ""));
    return parsed.host || fallback;
  } catch {
    return fallback;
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

export function resolveNetworkUiStatus({
  config,
  pageOrigin = "",
  manifestHasNet = false,
  isSandboxLocked = false,
  tailscaleStatus = null,
  tailscaleAuthUrl = "",
  irohStatus = null,
} = {}) {
  const locked = Boolean(isSandboxLocked);
  const effMode = locked && config?.mode === "custom" ? "public" : config?.mode || "public";
  const tsEnabled = !locked && Boolean(config?.tailscale?.enabled);
  const tsState = String(tailscaleStatus?.state || "").toLowerCase();
  const tsRunning = tsState === "running";
  const tsNeedsLogin =
    Boolean(tailscaleAuthUrl) || tsState === "needs-login" || tsState === "needs-machine-auth";
  const tsConnecting = tsState === "starting" || tsState === "connecting";

  const irohEnabled = !locked && Boolean(config?.iroh?.enabled);
  const irohCheck = irohEnabled ? validateIrohOptions(config?.iroh) : { ok: true };
  const irohState = String(irohStatus?.state || "").toLowerCase();
  const irohRunning = irohState === "running";
  const irohConnecting = irohState === "starting" || irohState === "connecting";
  const irohError = irohState === "error";
  const wispCheck = effMode === "custom" ? validateWispUrl(config?.customWispUrl, pageOrigin) : { ok: false };
  const wispOnline =
    (effMode === "public" && isOfficialPhxOrigin(pageOrigin)) ||
    (effMode === "custom" && wispCheck.ok);
  const wispInvalid = effMode === "custom" && !wispCheck.ok;
  const tsExitActive = tsEnabled && tsRunning && Boolean((config?.tailscale?.exitNode || "").trim());
  const irohUpstreamActive = irohEnabled && irohRunning && Boolean((config?.iroh?.exitProxyTicket || "").trim());
  const wispEffectivelyServing = wispOnline && !tsExitActive && !irohUpstreamActive;
  const baseEffectiveMode =
    effMode === "public" && !isOfficialPhxOrigin(pageOrigin)
      ? "offline"
      : wispInvalid
        ? "offline"
        : effMode;

  const activeNames = [];
  if (wispEffectivelyServing) activeNames.push(effMode === "custom" ? "Custom Wisp" : "Public Wisp");
  if (tsEnabled && tsRunning) activeNames.push("Tailscale");
  if (irohEnabled && irohRunning) activeNames.push("Iroh");
  const compactNames = activeNames.map((n) => (n === "Public Wisp" || n === "Custom Wisp" ? (activeNames.length > 1 ? "Wisp" : n) : n));

  if (!manifestHasNet) {
    return { dotClass: "", pillText: "Offline", title: "Virtual NIC unavailable in current snapshot", effectiveMode: "offline" };
  }
  if (tsEnabled && tsNeedsLogin) {
    return { dotClass: "is-connecting", pillText: "Tailscale login", title: "Tailscale login required (click to open Network Settings)", effectiveMode: baseEffectiveMode };
  }
  if (irohEnabled && !irohCheck.ok) {
    return { dotClass: "is-error", pillText: "Iroh error", title: `Iroh configuration invalid (${irohCheck.error || "check settings"})`, effectiveMode: baseEffectiveMode };
  }
  if (irohEnabled && irohError) {
    return { dotClass: "is-error", pillText: "Iroh error", title: `Iroh error (${irohStatus?.error || "relay connection failed"})`, effectiveMode: baseEffectiveMode };
  }
  if ((tsEnabled && tsConnecting) || (irohEnabled && irohConnecting)) {
    const connectingNames = [...(tsEnabled && tsConnecting ? ["Tailscale"] : []), ...(irohEnabled && irohConnecting ? ["Iroh"] : [])];
    const label = connectingNames.join(" + ");
    return { dotClass: "is-connecting", pillText: label, title: `${label} connecting`, effectiveMode: baseEffectiveMode };
  }
  if (wispInvalid && compactNames.length === 0) {
    return { dotClass: "is-error", pillText: "Offline", title: "Custom Wisp URL invalid (running offline)", effectiveMode: "offline" };
  }
  if (compactNames.length > 0) {
    const pillText = compactNames.join(" + ");
    const titleParts = [];
    if (wispEffectivelyServing) {
      titleParts.push(effMode === "custom" ? `Custom Wisp (${redactWispUrlForLabel(wispCheck.url)})` : "Public Wisp (wss://wisp.phx.page/)");
    }
    if (tsEnabled && tsRunning) titleParts.push("Tailscale connected");
    if (irohEnabled && irohRunning) {
      const shortId = formatShortEndpointId(irohStatus?.endpointId || "");
      titleParts.push(`Iroh connected${shortId ? ` (${shortId})` : ""}`);
    }
    return { dotClass: "is-live", pillText, title: titleParts.join(" | "), effectiveMode: baseEffectiveMode };
  }
  if (effMode === "public" && !isOfficialPhxOrigin(pageOrigin)) {
    return { dotClass: "", pillText: "Offline", title: "Local origin defaults to Offline (configure Custom Wisp to enable outbound relay)", effectiveMode: "offline" };
  }
  return { dotClass: "", pillText: "Offline", title: "Outbound internet disabled (Offline)", effectiveMode: "offline" };
}

export function buildRouteModel(config, {
  pageOrigin = "",
  isOfficialOrigin = true,
  manifestHasNet = true,
  isSandboxLocked = false,
  tailscaleStatus = null,
  tailscaleAuthUrl = "",
  irohStatus = null,
} = {}) {
  const locked = Boolean(isSandboxLocked);
  const rawMode = config?.mode === "custom" ? "custom" : config?.mode === "offline" ? "offline" : "public";
  const mode = locked && rawMode === "custom" ? "public" : rawMode;
  const wispCustomCheck = mode === "custom" ? validateWispUrl(config?.customWispUrl, pageOrigin) : { ok: false };
  const wispActive =
    manifestHasNet &&
    ((mode === "public" && isOfficialOrigin) || (mode === "custom" && wispCustomCheck.ok));
  const wispHost =
    mode === "custom" && wispCustomCheck.ok
      ? shortHostFromUrl(wispCustomCheck.url, "custom-wisp")
      : shortHostFromUrl(DEFAULT_WISP_URL, "wisp.phx.page");

  const tsEnabled = manifestHasNet && !locked && Boolean(config?.tailscale?.enabled);
  const tsExit = tsEnabled && Boolean((config?.tailscale?.exitNode || "").trim());
  const tsState = String(tailscaleStatus?.state || "").toLowerCase();
  const tsNeedsLogin =
    tsEnabled && (Boolean(tailscaleAuthUrl) || tsState === "needs-login" || tsState === "needs-machine-auth");
  const tsRunning = tsEnabled && tsState === "running";

  const irohEnabled = manifestHasNet && !locked && Boolean(config?.iroh?.enabled);
  const irohCheck = irohEnabled ? validateIrohOptions(config?.iroh) : { ok: false };
  const irohValid = irohEnabled && irohCheck.ok;
  const irohUpstream = irohValid && Boolean((config?.iroh?.exitProxyTicket || "").trim());
  const irohServiceCount = irohValid && Array.isArray(irohCheck.spec?.services) ? irohCheck.spec.services.length : 0;
  const irohState = String(irohStatus?.state || "").toLowerCase();
  const irohRunning = irohValid && irohState === "running";
  const irohError = irohEnabled && (!irohCheck.ok || irohState === "error");

  let hops = ["Guest", "Browser", "Offline"];
  let internetVia = "Blocked (Offline)";
  let internetShort = "Offline";
  const wispOwnsDefault = wispActive && !tsExit && !irohUpstream;
  const wispOverriddenBy = wispActive && !wispOwnsDefault ? (tsExit ? "Tailscale" : "Iroh") : "";

  if (!manifestHasNet) {
    hops = ["Guest", "No NIC"];
    internetVia = "Unavailable (no virtual NIC)";
    internetShort = "Unavailable";
  } else if (tsExit) {
    const exitName = config.tailscale.exitNode.trim();
    hops = ["Guest", "Browser", "Tailscale Exit Node", "Internet"];
    internetVia = wispActive
      ? `Tailscale Exit Node (${exitName}, Wisp standby)`
      : `Tailscale Exit Node (${exitName})`;
    internetShort = "Tailscale Exit";
  } else if (irohUpstream) {
    hops = ["Guest", "Browser", "Iroh Upstream Proxy", "Internet"];
    internetVia = wispActive ? "Iroh Upstream Proxy (Wisp standby)" : "Iroh Upstream Proxy";
    internetShort = "Iroh Upstream";
  } else if (wispActive) {
    hops = ["Guest", "Browser", wispHost, "Internet"];
    internetVia = mode === "custom" ? `Custom Wisp (${wispHost})` : "Built-in Wisp (62 dev, AI & DB sites)";
    internetShort = mode === "custom" ? wispHost : "Built-in Wisp";
  } else if (tsEnabled || irohValid) {
    hops = ["Guest", "Browser", "Private Tunnels Only"];
    internetVia = "Blocked (private tunnels only)";
    internetShort = "Private only";
  }

  // Human-readable routing table explaining exactly what goes where
  const routingRules = [
    {
      target: "Package mirrors",
      shortTarget: "Package mirrors",
      tip: "Debian apt and Hex.pm packages are fetched directly by your browser (no relay needed).",
      via: "Browser fetch (direct)",
      shortVia: "Browser fetch",
      tone: "live",
    },
    {
      target: "All other internet",
      shortTarget: "All other internet",
      tip: "HTTPS, git, GitHub, APIs, databases, and other outbound connections over eth0.",
      via: internetVia,
      shortVia: internetShort,
      tone: tsExit || irohUpstream || wispActive ? "live" : "off",
    },
  ];

  if (irohValid && irohServiceCount > 0) {
    const svcText = `${irohServiceCount} ${irohServiceCount === 1 ? "service" : "services"}`;
    routingRules.push({
      target: "*.iroh domains",
      shortTarget: "*.iroh",
      via: `Iroh P2P (${svcText})`,
      shortVia: `Iroh (${svcText})`,
      tone: irohRunning ? "live" : irohError ? "error" : "connecting",
    });
  }

  if (tsEnabled) {
    routingRules.push({
      target: "*.ts.net & tailnet",
      shortTarget: "*.ts.net",
      via: tsExit ? "Tailscale Mesh + Exit Node" : "Tailscale Mesh",
      shortVia: "Tailscale",
      tone: tsRunning ? "live" : "connecting",
    });
  }

  const cdnCount = Object.keys(BROWSER_FETCH_ROUTES || {}).length;
  if (wispOwnsDefault && cdnCount > 0) {
    routingRules.push({
      target: "Plain HTTP CDNs",
      shortTarget: "HTTP CDNs",
      via: `Browser fetch (${cdnCount} CORS hosts)`,
      shortVia: `Browser (${cdnCount} CDNs)`,
      tone: "muted",
    });
  }

  const wispFullUrl = mode === "custom" && wispCustomCheck.ok ? wispCustomCheck.url : DEFAULT_WISP_URL;
  const fullIrohId = irohStatus?.endpointId || "";
  const shortIrohId = formatShortEndpointId(fullIrohId);

  const transports = [
    {
      key: "wisp",
      name: "Wisp Relay",
      enabled: wispActive,
      state: !wispActive ? (mode === "custom" ? "error" : "off") : wispOverriddenBy ? "standby" : "live",
      detail: !wispActive
        ? mode === "custom"
          ? "Invalid URL"
          : "Off"
        : wispOverriddenBy
          ? `Standby (${wispOverriddenBy} active)`
          : wispHost,
      copyValue: wispActive && !wispOverriddenBy ? wispFullUrl : "",
      copyLabel: "Wisp relay URL",
    },
    {
      key: "tailscale",
      name: "Tailscale",
      enabled: tsEnabled,
      locked,
      state: !tsEnabled ? "off" : tsNeedsLogin ? "connecting" : tsRunning ? "live" : "connecting",
      detail: locked
        ? "Disabled (sandbox)"
        : !tsEnabled
          ? "Off"
          : tsNeedsLogin
            ? "Login required"
            : tsRunning
              ? (tailscaleStatus?.addresses?.[0] || "Connected")
              : (tsState || "Starting"),
      copyValue: tsRunning && tailscaleStatus?.addresses?.[0] ? tailscaleStatus.addresses[0] : "",
      copyLabel: "Tailscale IP",
    },
    {
      key: "iroh",
      name: "Iroh",
      enabled: irohEnabled,
      locked,
      state: !irohEnabled ? "off" : irohError ? "error" : irohRunning ? "live" : "connecting",
      detail: locked
        ? "Disabled (sandbox)"
        : !irohEnabled
          ? "Off"
          : !irohCheck.ok
            ? "Needs target"
            : irohState === "error"
              ? "Error"
              : irohRunning
                ? (shortIrohId || "Running")
                : (irohState || "Connecting"),
      copyValue: irohRunning ? fullIrohId : "",
      copyLabel: "Iroh EndpointId",
    },
  ];

  return {
    hops,
    routingRules,
    transports,
    anyOnline: wispActive || tsRunning || irohRunning,
  };
}

export function createNetworkTelemetry({ getVmStats, getPkgStats = () => null, now = () => Date.now() }) {
  let retainers = 0;
  let timer = null;
  let prevAt = 0;
  let prevTotalIn = 0;
  let prevTotalOut = 0;
  const listeners = new Set();
  const history = [];

  let latest = {
    hasStats: false,
    ifaceUp: false,
    inBps: 0,
    outBps: 0,
    totalInBytes: 0,
    totalOutBytes: 0,
    ethInBytes: 0,
    ethOutBytes: 0,
    pkgInBytes: 0,
    pkgOutBytes: 0,
    pkgRequests: 0,
    tcpOpened: 0,
    udpOpened: 0,
    dns: 0,
    history,
  };

  function sampleOnce() {
    let rawNet = null;
    let rawPkg = null;
    try {
      rawNet = getVmStats?.()?.net || null;
    } catch {}
    try {
      rawPkg = getPkgStats?.() || null;
    } catch {}

    const ts = now();
    const hasNet = Boolean(rawNet);
    const hasPkg = Boolean(rawPkg);
    if (!hasNet && !hasPkg) {
      latest = {
        hasStats: false,
        ifaceUp: false,
        inBps: 0,
        outBps: 0,
        totalInBytes: 0,
        totalOutBytes: 0,
        ethInBytes: 0,
        ethOutBytes: 0,
        pkgInBytes: 0,
        pkgOutBytes: 0,
        pkgRequests: 0,
        tcpOpened: 0,
        udpOpened: 0,
        dns: 0,
        history,
      };
      prevAt = 0;
      prevTotalIn = 0;
      prevTotalOut = 0;
      return latest;
    }

    const ethIn = Number(rawNet?.rxBytes) || 0;
    const ethOut = Number(rawNet?.txBytes) || 0;
    const pkgIn = Number(rawPkg?.bytesIn) || 0;
    const pkgOut = Number(rawPkg?.bytesOut) || 0;
    const totalIn = ethIn + pkgIn;
    const totalOut = ethOut + pkgOut;

    let inBps = 0;
    let outBps = 0;

    if (prevAt > 0 && ts > prevAt && totalIn >= prevTotalIn && totalOut >= prevTotalOut) {
      const dtSec = (ts - prevAt) / 1000;
      if (dtSec > 0.05) {
        inBps = (totalIn - prevTotalIn) / dtSec;
        outBps = (totalOut - prevTotalOut) / dtSec;
      }
    } else if (totalIn < prevTotalIn || totalOut < prevTotalOut) {
      history.length = 0;
    }

    prevAt = ts;
    prevTotalIn = totalIn;
    prevTotalOut = totalOut;

    history.push({ inBps, outBps });
    if (history.length > MAX_HISTORY_SAMPLES) history.shift();

    latest = {
      hasStats: true,
      ifaceUp: hasNet,
      inBps,
      outBps,
      totalInBytes: totalIn,
      totalOutBytes: totalOut,
      ethInBytes: ethIn,
      ethOutBytes: ethOut,
      pkgInBytes: pkgIn,
      pkgOutBytes: pkgOut,
      pkgRequests: Number(rawPkg?.requests) || 0,
      tcpOpened: Number(rawNet?.tcpOpened) || 0,
      udpOpened: Number(rawNet?.udpOpened) || 0,
      dns: Number(rawNet?.dns) || 0,
      history,
    };
    return latest;
  }

  function emit() {
    const snap = sampleOnce();
    for (const fn of listeners) {
      try {
        fn(snap);
      } catch {}
    }
  }

  function startTimer() {
    if (timer) return;
    sampleOnce();
    timer = setInterval(emit, SAMPLE_INTERVAL_MS);
    timer.unref?.();
  }

  function stopTimer() {
    if (!timer) return;
    clearInterval(timer);
    timer = null;
  }

  return {
    retain() {
      retainers += 1;
      if (retainers === 1) startTimer();
      return latest;
    },
    release() {
      retainers = Math.max(0, retainers - 1);
      if (retainers === 0) stopTimer();
    },
    subscribe(fn) {
      if (typeof fn !== "function") return () => {};
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    getSnapshot() {
      return sampleOnce();
    },
    destroy() {
      retainers = 0;
      stopTimer();
      listeners.clear();
    },
  };
}
