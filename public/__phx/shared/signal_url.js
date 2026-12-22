// Single WebSocket signaling URL builder and runtime_config.js reader
// shared across p2p_protocol.js, p2p_host.js, share_viewer.js, and cluster_manager.js.

export function readRuntimeConfig(win = typeof window !== "undefined" ? window : null) {
  return (win && win.__PHX_CONFIG__) || {};
}

export function defaultSignalUrl(
  win = typeof window !== "undefined" ? window : null,
  { requireBrowser = false } = {}
) {
  const cfg = readRuntimeConfig(win);
  if (typeof cfg.signalUrl === "string" && cfg.signalUrl.trim()) {
    return cfg.signalUrl.trim();
  }
  if (!win || !win.location) {
    if (requireBrowser) {
      throw new Error("signalUrl is required outside a browser window");
    }
    return "ws://127.0.0.1:8080/__signal";
  }
  const proto = win.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${win.location.host}/__signal`;
}

export function defaultShareOrigin(win = typeof window !== "undefined" ? window : null) {
  const cfg = readRuntimeConfig(win);
  if (typeof cfg.shareOrigin === "string" && cfg.shareOrigin.trim()) {
    return cfg.shareOrigin.trim().replace(/\/+$/, "");
  }
  if (!win || !win.location) return "http://127.0.0.1:8080";
  return win.location.origin;
}

export function defaultClusterShareBaseHost(win = typeof window !== "undefined" ? window : null) {
  const cfg = readRuntimeConfig(win);
  if (typeof cfg.clusterShareBaseHost === "string" && cfg.clusterShareBaseHost.trim()) {
    return cfg.clusterShareBaseHost.trim().toLowerCase();
  }
  return null;
}

export function buildSignalWsUrl(signalUrl, params = {}) {
  const baseHref =
    typeof window !== "undefined" && window.location ? window.location.href : "http://127.0.0.1:8080/";
  const u = new URL(signalUrl, baseHref);
  if (u.protocol === "http:") u.protocol = "ws:";
  else if (u.protocol === "https:") u.protocol = "wss:";
  if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`Unsupported signaling URL protocol (${u.protocol})`);
  }
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && String(v) !== "") {
      u.searchParams.set(k, String(v));
    }
  }
  return u.toString();
}
