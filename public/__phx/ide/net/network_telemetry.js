// ============================================================================
// Network Telemetry Sampler & Route Path Model (Zero Idle Cost)
// ============================================================================
// Reads Unkernel's cached synchronous vm.stats().net snapshot (rxBytes, txBytes,
// tcpOpened, udpOpened, dns) only while at least one UI surface (hover popover
// or Network modal) calls retain(). Stops its timer immediately on release().

import {
  BROWSER_FETCH_ROUTES,
  DEFAULT_WISP_URL,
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

function shortHostFromUrl(rawUrl, fallback) {
  try {
    const parsed = new URL(String(rawUrl || ""));
    return parsed.host || fallback;
  } catch {
    return fallback;
  }
}

export function buildRouteModel(config, {
  pageOrigin = "",
  isOfficialOrigin = true,
  manifestHasNet = true,
  tailscaleStatus = null,
  tailscaleAuthUrl = "",
  irohStatus = null,
} = {}) {
  const mode = config?.mode === "custom" ? "custom" : config?.mode === "offline" ? "offline" : "public";
  const wispCustomCheck = mode === "custom" ? validateWispUrl(config?.customWispUrl, pageOrigin) : { ok: false };
  const wispActive =
    manifestHasNet &&
    ((mode === "public" && isOfficialOrigin) || (mode === "custom" && wispCustomCheck.ok));
  const wispHost =
    mode === "custom" && wispCustomCheck.ok
      ? shortHostFromUrl(wispCustomCheck.url, "custom-wisp")
      : shortHostFromUrl(DEFAULT_WISP_URL, "wisp.phx.page");

  const tsEnabled = manifestHasNet && Boolean(config?.tailscale?.enabled);
  const tsExit = tsEnabled && Boolean((config?.tailscale?.exitNode || "").trim());
  const tsState = String(tailscaleStatus?.state || "").toLowerCase();
  const tsNeedsLogin = tsEnabled && (Boolean(tailscaleAuthUrl) || tsState === "needs-login" || tsState === "needs-machine-auth");
  const tsRunning = tsEnabled && tsState === "running";

  const irohEnabled = manifestHasNet && Boolean(config?.iroh?.enabled);
  const irohCheck = irohEnabled ? validateIrohOptions(config?.iroh) : { ok: false };
  const irohValid = irohEnabled && irohCheck.ok;
  const irohUpstream = irohValid && Boolean((config?.iroh?.exitProxyTicket || "").trim());
  const irohServiceCount = irohValid && Array.isArray(irohCheck.spec?.services) ? irohCheck.spec.services.length : 0;
  const irohState = String(irohStatus?.state || "").toLowerCase();
  const irohRunning = irohValid && irohState === "running";
  const irohError = irohEnabled && (!irohCheck.ok || irohState === "error");

  // Primary default-route hop chain (Guest -> Browser -> Relay/Proxy -> Internet)
  let hops = ["Guest", "Browser", "Offline"];
  let primaryLabel = "Offline";
  if (!manifestHasNet) {
    hops = ["Guest", "No NIC"];
    primaryLabel = "No virtual NIC";
  } else if (tsExit) {
    hops = ["Guest", "Browser", "Tailscale Exit Node", "Internet"];
    primaryLabel = `Tailscale Exit (${config.tailscale.exitNode.trim()})`;
  } else if (irohUpstream) {
    hops = ["Guest", "Browser", "Iroh Upstream Proxy", "Internet"];
    primaryLabel = "Iroh Upstream Proxy";
  } else if (wispActive) {
    hops = ["Guest", "Browser", wispHost, "Internet"];
    primaryLabel = mode === "custom" ? `Custom Wisp (${wispHost})` : `Built-in Wisp (${wispHost})`;
  } else if (tsEnabled || irohValid) {
    hops = ["Guest", "Browser", "Private Tunnels Only"];
    primaryLabel = "Private tunnels only";
  }

  const secondary = [];
  if (tsEnabled) {
    secondary.push(tsExit ? "*.ts.net -> Tailscale (Exit Node)" : "*.ts.net -> Tailscale");
  }
  if (irohValid && irohServiceCount > 0) {
    secondary.push(`*.iroh -> Iroh (${irohServiceCount} ${irohServiceCount === 1 ? "service" : "services"})`);
  }

  const transports = [
    {
      key: "wisp",
      name: "Wisp Relay",
      enabled: wispActive,
      state: wispActive ? "live" : mode === "custom" ? "error" : "off",
      detail: wispActive
        ? mode === "custom"
          ? wispHost
          : `${wispHost} (62 hosts)`
        : mode === "custom"
          ? "Invalid URL"
          : "Off",
    },
    {
      key: "tailscale",
      name: "Tailscale",
      enabled: tsEnabled,
      state: !tsEnabled ? "off" : tsNeedsLogin ? "connecting" : tsRunning ? "live" : "connecting",
      detail: !tsEnabled
        ? "Off"
        : tsNeedsLogin
          ? "Login required"
          : tsRunning
            ? (tailscaleStatus?.addresses?.[0] || "Connected")
            : (tsState || "Starting"),
    },
    {
      key: "iroh",
      name: "Iroh",
      enabled: irohEnabled,
      state: !irohEnabled ? "off" : irohError ? "error" : irohRunning ? "live" : "connecting",
      detail: !irohEnabled
        ? "Off"
        : !irohCheck.ok
          ? "Needs target"
          : irohState === "error"
            ? "Error"
            : irohRunning
              ? (irohStatus?.endpointId ? `${irohStatus.endpointId.slice(0, 10)}...` : "Running")
              : (irohState || "Connecting"),
    },
  ];

  const mirrorHosts = Object.keys(BROWSER_FETCH_ROUTES || {});
  const mirrorsText =
    wispActive && mode === "public" && mirrorHosts.length > 0
      ? mirrorHosts.length > 2
        ? `${mirrorHosts[0]}, ${mirrorHosts[1]} (+${mirrorHosts.length - 2} via browser fetch)`
        : `${mirrorHosts.join(", ")} via browser fetch`
      : "None";

  return {
    hops,
    primaryLabel,
    secondary,
    transports,
    mirrorsText,
    anyOnline: wispActive || tsRunning || irohRunning,
  };
}

export function createNetworkTelemetry({ getVmStats, now = () => Date.now() }) {
  let retainers = 0;
  let timer = null;
  let prevAt = 0;
  let prevIn = 0;
  let prevOut = 0;
  const listeners = new Set();
  const history = [];

  let latest = {
    hasStats: false,
    ifaceUp: false,
    inBps: 0,
    outBps: 0,
    totalInBytes: 0,
    totalOutBytes: 0,
    tcpOpened: 0,
    udpOpened: 0,
    dns: 0,
    history,
  };

  function sampleOnce() {
    let raw = null;
    try {
      raw = getVmStats?.()?.net || null;
    } catch {
      raw = null;
    }
    const ts = now();
    if (!raw) {
      latest = {
        hasStats: false,
        ifaceUp: false,
        inBps: 0,
        outBps: 0,
        totalInBytes: 0,
        totalOutBytes: 0,
        tcpOpened: 0,
        udpOpened: 0,
        dns: 0,
        history,
      };
      prevAt = 0;
      prevIn = 0;
      prevOut = 0;
      return latest;
    }

    const totalIn = Number(raw.rxBytes) || 0;
    const totalOut = Number(raw.txBytes) || 0;
    let inBps = 0;
    let outBps = 0;

    if (prevAt > 0 && ts > prevAt && totalIn >= prevIn && totalOut >= prevOut) {
      const dtSec = (ts - prevAt) / 1000;
      if (dtSec > 0.05) {
        inBps = (totalIn - prevIn) / dtSec;
        outBps = (totalOut - prevOut) / dtSec;
      }
    } else if (totalIn < prevIn || totalOut < prevOut) {
      // VM restarted -> reset ring history cleanly
      history.length = 0;
    }

    prevAt = ts;
    prevIn = totalIn;
    prevOut = totalOut;

    history.push({ inBps, outBps });
    if (history.length > MAX_HISTORY_SAMPLES) history.shift();

    latest = {
      hasStats: true,
      ifaceUp: true,
      inBps,
      outBps,
      totalInBytes: totalIn,
      totalOutBytes: totalOut,
      tcpOpened: Number(raw.tcpOpened) || 0,
      udpOpened: Number(raw.udpOpened) || 0,
      dns: Number(raw.dns) || 0,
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
