// ============================================================================
// Live Preview Local Route Normalization & Isolated Preview History
// Restricts preview navigation strictly to local Phoenix port 4000 routes
// while keeping full http://localhost:4000/<path> display and copy support.
// ============================================================================

export const PREVIEW_LOCAL_ORIGIN = "http://localhost:4000";

const CONTROL_OR_BACKSLASH_RE = /[\x00-\x1f\x7f\\]/;
const ALLOWED_LOCAL_PREFIX_RE = /^(?:http:\/\/)?(?:localhost|127\.0\.0\.1):4000(?=$|[/?#])/i;
const ANY_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const HOST_PORT_RE = /^[a-zA-Z0-9.-]+:\d+(?=$|[/?#])/;

// Exact parity with sw.js isStaticShellPath so no IDE shell asset can ever
// load inside #preview-frame or leak ?__host= over the network.
export const STATIC_SHELL_EXACT_PATHS = Object.freeze([
  "/ide.html",
  "/index.html",
  "/favicon.svg",
  "/og-image.png",
  "/app.js",
  "/app.css",
  "/bridge.js",
  "/browser_fs.js",
  "/annotator.js",
  "/agent.js",
  "/ui_dropdown.js",
  "/dock_layout.js",
  "/editor_workbench.js",
  "/tm_highlight.js",
  "/live_debugger_bridge.js",
  "/ld_bridge.js",
  "/expert_lsp.js",
  "/cdp_client.js",
  "/export_import.js",
  "/llm_bridge.js",
  "/opfs_snap_cache.js",
  "/zstd_worker.js",
  "/ws_shim.js",
  "/sw.js",
  "/share",
  "/share.html",
  "/terms",
  "/terms.html",
  "/privacy",
  "/abuse",
  "/robots.txt",
  "/.well-known/security.txt",
  "/share_viewer.js",
  "/p2p_protocol.js",
  "/p2p_host.js",
  "/qr_svg.js",
  "/runtime_config.js",
  "/terminal_panel.js",
  "/hex_picker.js",
  "/workspace_db.js",
  "/pkg_proxy.js",
  "/db_viewer.js",
  "/preview_nav.js",
  "/cluster_crypto.js",
  "/cluster_store.js",
  "/cluster_manager.js",
  "/cluster_mesh.js",
  "/cluster_code_sync.js",
  "/cluster_console.js",
  "/env_panel.js",
  "/vendor/pqc_core.min.mjs",
]);

const INTERNAL_IDE_EXACT_PATHS = new Set(STATIC_SHELL_EXACT_PATHS);

const INTERNAL_IDE_PREFIXES = [
  "/__vm",
  "/__signal",
  "/__pkg",
  "/__git",
  "/unkernel",
  "/vendor",
  "/dist",
  "/distros",
];

const INTERNAL_QUERY_KEYS = ["__vm", "__host", "__dbg", "_t"];

function matchesBlockedNormalizedPath(rawPath) {
  const collapsed = String(rawPath || "")
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .toLowerCase();
  const segs = collapsed
    .split("/")
    .filter(Boolean)
    .map((seg) => seg.split(";")[0]);
  const cleanPath = segs.length > 0 ? `/${segs.join("/")}` : "/";
  if (INTERNAL_IDE_EXACT_PATHS.has(cleanPath)) return true;
  for (const prefix of INTERNAL_IDE_PREFIXES) {
    if (cleanPath === prefix || cleanPath.startsWith(`${prefix}/`)) return true;
  }
  for (const seg of segs) {
    if (seg === "." || seg === ".." || seg === "tidewave") return true;
  }
  return false;
}

export function isBlockedPreviewPathname(pathname) {
  const raw = String(pathname || "").split("?")[0].split("#")[0];
  if (!raw.startsWith("/")) return true;
  if (matchesBlockedNormalizedPath(raw)) return true;
  let current = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (matchesBlockedNormalizedPath(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) return true;
    } catch {
      return true;
    }
  }
  return false;
}

export function normalizePreviewRouteInput(rawInput) {
  if (typeof rawInput !== "string") {
    return { ok: false, error: "Invalid preview route" };
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: true, path: "/", fullUrl: `${PREVIEW_LOCAL_ORIGIN}/` };
  }
  if (CONTROL_OR_BACKSLASH_RE.test(trimmed)) {
    return { ok: false, error: "Route contains invalid characters" };
  }

  let candidate = trimmed;
  const localPrefixMatch = candidate.match(ALLOWED_LOCAL_PREFIX_RE);
  if (localPrefixMatch) {
    candidate = candidate.slice(localPrefixMatch[0].length);
    if (!candidate) {
      candidate = "/";
    } else if (candidate.startsWith("?") || candidate.startsWith("#")) {
      candidate = `/${candidate}`;
    }
  } else {
    if (ANY_SCHEME_RE.test(candidate) || HOST_PORT_RE.test(candidate) || candidate.startsWith("//")) {
      return { ok: false, error: "Only local port 4000 routes are supported" };
    }
    if (!candidate.startsWith("/")) {
      candidate = `/${candidate}`;
    }
  }

  if (!candidate.startsWith("/") || candidate.startsWith("//")) {
    return { ok: false, error: "Only local port 4000 routes are supported" };
  }

  let parsed;
  try {
    parsed = new URL(candidate, PREVIEW_LOCAL_ORIGIN);
  } catch {
    return { ok: false, error: "Invalid preview route" };
  }

  // Guard AFTER URL dot-segment normalization so inputs like /.//evil.com or /a/..//evil.com can never emit //host
  if (
    parsed.origin !== PREVIEW_LOCAL_ORIGIN ||
    !parsed.pathname.startsWith("/") ||
    parsed.pathname.startsWith("//")
  ) {
    return { ok: false, error: "Only local port 4000 routes are supported" };
  }

  if (isBlockedPreviewPathname(parsed.pathname)) {
    return { ok: false, error: "Internal IDE path cannot open in preview" };
  }

  let searchStr = parsed.search || "";
  if (searchStr) {
    const params = new URLSearchParams(searchStr);
    let stripped = false;
    for (const key of INTERNAL_QUERY_KEYS) {
      if (params.has(key)) {
        params.delete(key);
        stripped = true;
      }
    }
    if (stripped) {
      const rebuilt = params.toString();
      searchStr = rebuilt ? `?${rebuilt}` : "";
    }
  }

  const path = `${parsed.pathname}${searchStr}${parsed.hash || ""}`;
  return {
    ok: true,
    path,
    fullUrl: `${PREVIEW_LOCAL_ORIGIN}${path}`,
  };
}

export function formatPreviewLocalUrl(path = "/") {
  const res = normalizePreviewRouteInput(typeof path === "string" ? path : "/");
  return res.ok ? res.fullUrl : `${PREVIEW_LOCAL_ORIGIN}/`;
}

export function extractSafePreviewPath(loc, expectedOrigin = "") {
  if (!loc || typeof loc !== "object") return null;
  try {
    if (loc.href === "about:blank") return null;
    if (expectedOrigin && loc.origin !== expectedOrigin) return null;
    const pathname = typeof loc.pathname === "string" && loc.pathname.startsWith("/") ? loc.pathname : "/";
    const search = typeof loc.search === "string" ? loc.search : "";
    const hash = typeof loc.hash === "string" ? loc.hash : "";
    const res = normalizePreviewRouteInput(`${pathname}${search}${hash}`);
    return res.ok ? res.path : null;
  } catch {
    return null;
  }
}

export function createPreviewHistory(initialPath = "/", maxEntries = 50) {
  const limit = Number.isInteger(maxEntries) && maxEntries >= 2 ? maxEntries : 50;
  const initRes = normalizePreviewRouteInput(typeof initialPath === "string" ? initialPath : "/");
  let entries = [initRes.ok ? initRes.path : "/"];
  let idx = 0;

  function current() {
    return entries[idx] || "/";
  }

  function canBack() {
    return idx > 0;
  }

  function canForward() {
    return idx < entries.length - 1;
  }

  function peekBack() {
    return canBack() ? entries[idx - 1] : null;
  }

  function peekForward() {
    return canForward() ? entries[idx + 1] : null;
  }

  function push(rawPath) {
    const res = normalizePreviewRouteInput(rawPath);
    if (!res.ok) return current();
    if (entries[idx] === res.path) return res.path;
    if (idx < entries.length - 1) {
      entries = entries.slice(0, idx + 1);
    }
    entries.push(res.path);
    idx = entries.length - 1;
    if (entries.length > limit) {
      const drop = entries.length - limit;
      entries = entries.slice(drop);
      idx = Math.max(0, idx - drop);
    }
    return res.path;
  }

  function replace(rawPath) {
    const res = normalizePreviewRouteInput(rawPath);
    if (!res.ok) return current();
    entries[idx] = res.path;
    return res.path;
  }

  function back() {
    if (!canBack()) return null;
    idx -= 1;
    return current();
  }

  function forward() {
    if (!canForward()) return null;
    idx += 1;
    return current();
  }

  function reset(rawPath = "/") {
    const res = normalizePreviewRouteInput(rawPath);
    entries = [res.ok ? res.path : "/"];
    idx = 0;
    return current();
  }

  return {
    current,
    canBack,
    canForward,
    peekBack,
    peekForward,
    push,
    replace,
    back,
    forward,
    reset,
    size: () => entries.length,
    index: () => idx,
  };
}
