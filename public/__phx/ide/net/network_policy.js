// ============================================================================
// Canonical 3-Layer Outbound Network Policy, Validators & NetSpec Builder
// ============================================================================
// Pure module (zero DOM or storage I/O). Keeps the browser-side allowlist in
// exact parity with wss://wisp.phx.page/ (62 host+port rules), provides
// Layer 2 direct fetch() routes for CORS-enabled public hosts, validates BYO
// Wisp URLs, Tailscale options, and Iroh options, and parses blocked-host logs.

import {
  createDefaultIrohConfig,
  sanitizePersistedIrohPrefs,
  validateIrohOptions,
  validateIrohRelayUrl,
  validateIrohTarget,
  MAX_IROH_SERVICES,
} from "./iroh_policy.js";

export {
  createDefaultIrohConfig,
  sanitizePersistedIrohPrefs,
  validateIrohOptions,
  validateIrohRelayUrl,
  validateIrohTarget,
  MAX_IROH_SERVICES,
};

export const NETWORK_PREFS_STORAGE_KEY = "phx_network_prefs_v1";
export const DEFAULT_WISP_URL = "wss://wisp.phx.page/";
export const NETWORK_MODES = Object.freeze(["public", "custom", "offline"]);

export const OFFICIAL_PHX_ORIGINS = Object.freeze([
  "https://phx.page",
  "https://staging.phx.page",
  "https://sandbox.phx.page",
  "https://sandbox-staging.phx.page",
]);

const OFFICIAL_ORIGIN_SET = new Set(OFFICIAL_PHX_ORIGINS);

// Exact 62 curated public developer, AI, CDN, and managed DB rules matching wss://wisp.phx.page/
export const PUBLIC_WISP_HOST_RULES = Object.freeze([
  "hex.pm:443",
  "*.hex.pm:443",
  "elixir-lang.org:443",
  "*.elixir-lang.org:443",
  "erlang.org:443",
  "*.erlang.org:443",
  "github.com:443",
  "api.github.com:443",
  "raw.githubusercontent.com:443",
  "objects.githubusercontent.com:443",
  "codeload.github.com:443",
  "release-assets.githubusercontent.com:443",
  "gist.githubusercontent.com:443",
  "gitlab.com:443",
  "codeberg.org:443",
  "deb.debian.org:80|443",
  "security.debian.org:80|443",
  "ftp.debian.org:80|443",
  "registry.npmjs.org:443",
  "cdn.jsdelivr.net:443",
  "unpkg.com:443",
  "esm.sh:443",
  "cdnjs.cloudflare.com:443",
  "fonts.googleapis.com:443",
  "fonts.gstatic.com:443",
  "jsr.io:443",
  "api.anthropic.com:443",
  "api.openai.com:443",
  "generativelanguage.googleapis.com:443",
  "api.deepseek.com:443",
  "openrouter.ai:443",
  "api.x.ai:443",
  "api.mistral.ai:443",
  "api.groq.com:443",
  "api.together.xyz:443",
  "api.fireworks.ai:443",
  "api.cohere.com:443",
  "api.perplexity.ai:443",
  "api.cerebras.ai:443",
  "*.neon.tech:443|5432|6543",
  "*.supabase.co:443|5432|6543",
  "*.supabase.com:443|5432|6543",
  "*.cockroachlabs.cloud:443|5432|26257",
  "*.psdb.cloud:443|3306|5432|6432",
  "*.turso.io:443",
  "*.oregon-postgres.render.com:5432",
  "*.ohio-postgres.render.com:5432",
  "*.frankfurt-postgres.render.com:5432",
  "*.singapore-postgres.render.com:5432",
  "*.virginia-postgres.render.com:5432",
  "*.aivencloud.com:5432",
  "db.prisma.io:443|5432",
  "accelerate.prisma-data.net:443",
  "*.tsdb.cloud.timescale.com:443|5432",
  "*.xata.sh:443|5432",
  "*.upstash.io:443|6379",
  "*.db.postgresbridge.com:443|5432",
  "*.db.thenile.dev:443|5432",
  "*.tembo.io:443|5432",
  "*.db.ondigitalocean.com:5432|25060",
  "*.postgres.database.azure.com:5432",
  "*.rds.amazonaws.com:5432",
]);

// Layer 2 plain HTTP direct browser fetch() routes for CORS-enabled public hosts
export const BROWSER_FETCH_ROUTES = Object.freeze({
  "registry.npmjs.org": "https://registry.npmjs.org",
  "cdn.jsdelivr.net": "https://cdn.jsdelivr.net",
  "unpkg.com": "https://unpkg.com",
  "esm.sh": "https://esm.sh",
  "raw.githubusercontent.com": "https://raw.githubusercontent.com",
  "api.github.com": "https://api.github.com",
});

export const PUBLIC_WISP_CATEGORIES = Object.freeze([
  "Hex, Elixir & Erlang",
  "GitHub, GitLab & Codeberg",
  "Debian APT & npm / CDNs",
  "AI APIs (Anthropic, OpenAI, Gemini, ...)",
  "Managed DBs (Neon, Supabase, RDS, Upstash, ...)",
]);

const MAX_URL_LENGTH = 512;
const CONTROL_OR_SPACE_RE = /[\u0000-\u001f\u007f\s]/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1"]);
const TAILSCALE_EXIT_NODE_RE = /^[a-zA-Z0-9._:-]{1,128}$/;
const TAILSCALE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const BLOCKED_NET_LOG_RE = /\[net\]\s+wisp blocked:\s*(\[[^\]]+\]|[^\s:]+):(\d{1,5})(?:\b|$)/;

function isValidUrlHostname(host) {
  if (typeof host !== "string" || !host || host.length > 253) return false;
  if (host.startsWith("[") && host.endsWith("]")) {
    return /^[0-9a-f:.]+$/i.test(host.slice(1, -1));
  }
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) return false;
  const labels = host.split(".");
  return labels.every((lbl) => DNS_LABEL_RE.test(lbl));
}

export function isIpLiteral(raw) {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const h = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (h.includes(":")) return true;
  return /^(?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+)){0,3}$/i.test(h);
}

export function normalizeHostname(raw) {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase().replace(/\.+$/, "");
  if (!s || s.startsWith(".") || s.includes("..") || /[\s/:@]/.test(s)) return null;
  return s;
}

export function parseHostRules(rules) {
  if (!Array.isArray(rules) || rules.length === 0) return [];
  const out = [];
  for (const raw of rules) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const colon = trimmed.indexOf(":");
    const hostPart = (colon >= 0 ? trimmed.slice(0, colon) : trimmed).trim().toLowerCase();
    const portPart = colon >= 0 ? trimmed.slice(colon + 1).trim() : "";
    let wildcard = false;
    let base = hostPart;
    if (base.startsWith("*.")) {
      wildcard = true;
      base = base.slice(2);
    } else if (base.includes("*")) {
      continue;
    }
    const norm = normalizeHostname(base);
    if (!norm || norm.includes("*") || isIpLiteral(norm)) continue;
    let ports = null;
    if (colon >= 0) {
      if (!portPart) continue;
      ports = new Set();
      let ok = true;
      for (const tok of portPart.split("|")) {
        if (!/^\d+$/.test(tok)) {
          ok = false;
          break;
        }
        const p = Number(tok);
        if (!Number.isInteger(p) || p < 1 || p > 65535) {
          ok = false;
          break;
        }
        ports.add(p);
      }
      if (!ok || ports.size === 0) continue;
    }
    out.push({ wildcard, host: norm, ports });
  }
  return out;
}

const PARSED_PUBLIC_RULES = Object.freeze(parseHostRules(PUBLIC_WISP_HOST_RULES));

export function isHostRuleMatch(parsedRules, host, port) {
  if (!Array.isArray(parsedRules) || parsedRules.length === 0) return false;
  const portNum = Number(port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
  const norm = normalizeHostname(host);
  if (!norm || isIpLiteral(norm)) return false;
  for (const r of parsedRules) {
    if (r.ports && !r.ports.has(portNum)) continue;
    if (r.wildcard) {
      if (norm.length > r.host.length + 1 && norm.endsWith(`.${r.host}`)) return true;
    } else if (norm === r.host) {
      return true;
    }
  }
  return false;
}

export function isPublicWispTargetAllowed(host, port) {
  return isHostRuleMatch(PARSED_PUBLIC_RULES, host, port);
}

export function isOfficialPhxOrigin(pageOrigin) {
  if (typeof pageOrigin !== "string" || !pageOrigin.trim()) return false;
  try {
    return OFFICIAL_ORIGIN_SET.has(new URL(pageOrigin.trim()).origin);
  } catch {
    return false;
  }
}

export function isSandboxHostOrigin(pageOrigin) {
  if (typeof pageOrigin !== "string" || !pageOrigin.trim()) return false;
  try {
    return /^sandbox(?:-staging)?\.phx\.page$/i.test(new URL(pageOrigin.trim()).hostname);
  } catch {
    return false;
  }
}

export function isPrivateNetworkingBlocked({ pageOrigin = "", isSandboxLocked = false } = {}) {
  return Boolean(isSandboxLocked || isSandboxHostOrigin(pageOrigin));
}

export function validateWispUrl(raw, pageOrigin = "https://phx.page") {
  if (typeof raw !== "string") {
    return { ok: false, error: "Enter a Wisp relay URL (for example wss://wisp.example.com/)." };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: "Enter a Wisp relay URL (for example wss://wisp.example.com/)." };
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    return { ok: false, error: `Wisp URL must be at most ${MAX_URL_LENGTH} characters.` };
  }
  if (CONTROL_OR_SPACE_RE.test(trimmed) || trimmed.includes("\\")) {
    return { ok: false, error: "Wisp URL must not contain spaces, backslashes, or control characters." };
  }
  if (trimmed.includes("#")) {
    return { ok: false, error: "Wisp URL must not include a #fragment." };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid URL. Expected wss://host/path/." };
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
    return { ok: false, error: "Wisp URL must use wss:// (or ws:// for localhost/127.0.0.1 only)." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Wisp URL must not embed credentials." };
  }
  if (parsed.hash) {
    return { ok: false, error: "Wisp URL must not include a #fragment." };
  }
  const host = parsed.hostname.toLowerCase();
  if (!isValidUrlHostname(host)) {
    return { ok: false, error: "Wisp URL has an invalid hostname." };
  }
  let pageIsHttps = true;
  if (typeof pageOrigin === "string" && pageOrigin.trim()) {
    try {
      pageIsHttps = new URL(pageOrigin.trim()).protocol === "https:";
    } catch {
      pageIsHttps = true;
    }
  }
  if (parsed.protocol === "ws:") {
    if (!LOOPBACK_HOSTS.has(host)) {
      return {
        ok: false,
        error: pageIsHttps
          ? "HTTPS pages require wss:// (ws:// is only allowed for localhost or 127.0.0.1)."
          : "Plain ws:// is only allowed for localhost or 127.0.0.1; use wss:// for remote relays.",
      };
    }
  }
  if (!parsed.pathname.endsWith("/")) {
    parsed.pathname = `${parsed.pathname}/`;
  }
  const normalized = parsed.toString();
  if (normalized.length > MAX_URL_LENGTH) {
    return { ok: false, error: `Wisp URL must be at most ${MAX_URL_LENGTH} characters.` };
  }
  return { ok: true, url: normalized };
}

export function validateTailscaleOptions(raw) {
  if (!raw || typeof raw !== "object" || !raw.enabled) {
    return { ok: true, spec: null };
  }
  const spec = {
    ephemeral: raw.ephemeral !== false,
  };
  if (typeof raw.hostname === "string" && raw.hostname.trim()) {
    const hn = raw.hostname.trim().toLowerCase();
    if (!TAILSCALE_HOSTNAME_RE.test(hn)) {
      return {
        ok: false,
        error: "Tailscale hostname must be 1 to 63 lowercase letters, digits, or hyphens.",
      };
    }
    spec.hostname = hn;
  } else {
    spec.hostname = "phx-page";
  }

  if (typeof raw.controlURL === "string" && raw.controlURL.trim()) {
    const cu = raw.controlURL.trim();
    if (cu.length > MAX_URL_LENGTH) {
      return { ok: false, error: `Control URL must be at most ${MAX_URL_LENGTH} characters.` };
    }
    if (CONTROL_OR_SPACE_RE.test(cu) || cu.includes("#") || cu.includes("\\")) {
      return { ok: false, error: "Control URL must be a valid https:// URL without spaces, backslashes, or fragments." };
    }
    let parsed;
    try {
      parsed = new URL(cu);
    } catch {
      return { ok: false, error: "Invalid Tailscale Control URL." };
    }
    if (parsed.protocol !== "https:") {
      return { ok: false, error: "Tailscale Control URL must use https://." };
    }
    if (parsed.username || parsed.password || parsed.hash) {
      return { ok: false, error: "Tailscale Control URL must not include credentials or fragments." };
    }
    if (!isValidUrlHostname(parsed.hostname.toLowerCase())) {
      return { ok: false, error: "Tailscale Control URL has an invalid hostname." };
    }
    const normalizedControl = parsed.toString().replace(/\/+$/, "");
    if (normalizedControl.length > MAX_URL_LENGTH) {
      return { ok: false, error: `Control URL must be at most ${MAX_URL_LENGTH} characters.` };
    }
    spec.controlURL = normalizedControl;
  }

  if (typeof raw.authKey === "string" && raw.authKey.trim()) {
    const key = raw.authKey.trim();
    if (CONTROL_OR_SPACE_RE.test(key) || key.length > 512) {
      return { ok: false, error: "Tailscale pre-auth key contains invalid characters or is too long." };
    }
    spec.authKey = key;
  }

  if (typeof raw.exitNode === "string" && raw.exitNode.trim()) {
    const en = raw.exitNode.trim();
    if (!TAILSCALE_EXIT_NODE_RE.test(en)) {
      return { ok: false, error: "Exit node must be a Tailscale peer name or 100.x IPv4 address." };
    }
    spec.exitNode = en;
  }

  if (raw.acceptRoutes === true) {
    spec.acceptRoutes = true;
  }

  return { ok: true, spec };
}

export function createDefaultNetworkConfig() {
  return {
    mode: "public",
    customWispUrl: "",
    tailscale: {
      enabled: false,
      controlURL: "",
      authKey: "",
      exitNode: "",
    },
    iroh: createDefaultIrohConfig(),
  };
}

export function sanitizePersistedNetworkPrefs(raw) {
  const base = createDefaultNetworkConfig();
  if (!raw || typeof raw !== "object") return base;
  const mode = NETWORK_MODES.includes(raw.mode) ? raw.mode : "public";
  const customWispUrl =
    typeof raw.customWispUrl === "string" ? raw.customWispUrl.trim().slice(0, 512) : "";
  const tsRaw = raw.tailscale && typeof raw.tailscale === "object" ? raw.tailscale : {};
  const controlURL =
    typeof tsRaw.controlURL === "string" ? tsRaw.controlURL.trim().slice(0, 512) : "";
  const exitNode =
    typeof tsRaw.exitNode === "string" ? tsRaw.exitNode.trim().slice(0, 128) : "";
  return {
    mode,
    customWispUrl,
    tailscale: {
      enabled: Boolean(tsRaw.enabled),
      controlURL,
      // authKey is strictly session-only in RAM and NEVER read from or written to localStorage
      authKey: "",
      exitNode,
    },
    iroh: sanitizePersistedIrohPrefs(raw.iroh),
  };
}

export function serializePersistedNetworkPrefs(config) {
  const clean = sanitizePersistedNetworkPrefs(config);
  return JSON.stringify({
    mode: clean.mode,
    customWispUrl: clean.customWispUrl,
    tailscale: {
      enabled: clean.tailscale.enabled,
      controlURL: clean.tailscale.controlURL,
      exitNode: clean.tailscale.exitNode,
    },
    iroh: clean.iroh,
  });
}

export function buildKernelNetSpec(
  config,
  { pageOrigin = "", manifestHasNet = false, isSandboxLocked = false } = {}
) {
  if (!manifestHasNet) return undefined;

  const privateBlocked = isPrivateNetworkingBlocked({ pageOrigin, isSandboxLocked });
  const rawMode = NETWORK_MODES.includes(config?.mode) ? config.mode : "public";
  const mode = privateBlocked && rawMode === "custom" ? "public" : rawMode;
  const tsRes = privateBlocked ? { ok: true, spec: null } : validateTailscaleOptions(config?.tailscale);
  const tailscale = tsRes.ok && tsRes.spec ? tsRes.spec : undefined;
  const irohRes = privateBlocked ? { ok: true, spec: null } : validateIrohOptions(config?.iroh);
  const iroh = irohRes.ok && irohRes.spec ? irohRes.spec : undefined;
  const overlays = {
    ...(tailscale ? { tailscale } : {}),
    ...(iroh ? { iroh } : {}),
  };

  if (mode === "offline") {
    return {
      kind: "net",
      backend: { kind: "offline" },
      ...overlays,
    };
  }

  if (mode === "custom") {
    const wispRes = validateWispUrl(config?.customWispUrl || "", pageOrigin);
    if (!wispRes.ok) {
      return {
        kind: "net",
        backend: { kind: "offline" },
        ...overlays,
      };
    }
    return {
      kind: "net",
      backend: {
        kind: "wisp",
        servers: [wispRes.url],
        routes: { ...BROWSER_FETCH_ROUTES },
      },
      ...overlays,
    };
  }

  // Built-in "public" mode attaches wss://wisp.phx.page/ only on official HTTPS phx.page origins
  if (!isOfficialPhxOrigin(pageOrigin)) {
    return {
      kind: "net",
      backend: { kind: "offline" },
      ...overlays,
    };
  }

  return {
    kind: "net",
    backend: {
      kind: "wisp",
      servers: [DEFAULT_WISP_URL],
      hostRules: [...PUBLIC_WISP_HOST_RULES],
      routes: { ...BROWSER_FETCH_ROUTES },
    },
    ...overlays,
  };
}

export function parseBlockedNetLog(line) {
  if (typeof line !== "string" || !line) return null;
  const m = BLOCKED_NET_LOG_RE.exec(line);
  if (!m) return null;
  const host = String(m[1] || "").trim();
  const port = Number(m[2]);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

export function createBlockedToastDeduper({
  cooldownMs = 30000,
  maxHistory = 30,
  now = () => Date.now(),
} = {}) {
  const lastToastedAt = new Map();
  const entries = new Map();

  function record({ host, port }) {
    const key = `${host}:${port}`;
    const ts = now();
    const prev = entries.get(key);
    const entry = {
      key,
      host,
      port,
      count: (prev?.count || 0) + 1,
      lastSeen: ts,
    };
    if (entries.has(key)) entries.delete(key);
    entries.set(key, entry);
    while (entries.size > maxHistory) {
      const oldest = entries.keys().next().value;
      if (oldest === undefined) break;
      entries.delete(oldest);
    }
    const prevToast = lastToastedAt.get(key);
    const shouldToast = prevToast === undefined || ts - prevToast >= cooldownMs;
    if (shouldToast) lastToastedAt.set(key, ts);
    return { shouldToast, entry };
  }

  function getHistory() {
    return Array.from(entries.values()).reverse();
  }

  function clear() {
    entries.clear();
    lastToastedAt.clear();
  }

  return { record, getHistory, clear };
}

export function summarizeNetworkRouting(
  draft,
  isOfficialOrigin = true,
  { isSandboxLocked = false } = {}
) {
  if (!draft || typeof draft !== "object") {
    return {
      offline: true,
      text: "All transports off. VM runs offline (local preview, OPFS, and P2P Cluster stay active).",
    };
  }
  const tsOn = !isSandboxLocked && Boolean(draft.tailscale?.enabled);
  const tsExit = tsOn && Boolean((draft.tailscale?.exitNode || "").trim());
  const irohOn = !isSandboxLocked && Boolean(draft.iroh?.enabled);
  const irohExit = irohOn && Boolean((draft.iroh?.exitProxyTicket || "").trim());
  const irohServices =
    irohOn && Array.isArray(draft.iroh?.services)
      ? draft.iroh.services.filter((s) => (s?.alias || "").trim() || (s?.ticket || "").trim()).length
      : 0;
  const rawMode = draft.mode === "custom" ? "custom" : draft.mode === "offline" ? "offline" : "public";
  const wispMode = isSandboxLocked && rawMode === "custom" ? "public" : rawMode;
  const wispOn = wispMode !== "offline";

  const parts = [];
  if (tsExit) {
    parts.push("Internet -> Tailscale Exit Node");
  } else if (irohExit) {
    parts.push("Internet -> Iroh Upstream Proxy");
  } else if (wispMode === "custom") {
    parts.push("Internet -> Custom Wisp");
  } else if (wispMode === "public") {
    parts.push(isOfficialOrigin ? "Internet -> Built-in Wisp (62 hosts)" : "Internet -> Off (unofficial origin)");
  }

  if (tsOn) {
    parts.push("*.ts.net -> Tailscale");
  }
  if (irohOn && irohServices > 0) {
    parts.push("*.iroh -> Iroh");
  } else if (irohOn && !irohExit) {
    parts.push("Iroh (needs Upstream Proxy or *.iroh service)");
  }

  if (!wispOn && !tsOn && !irohOn) {
    return {
      offline: true,
      text: "All transports off. VM runs offline (local preview, OPFS, and P2P Cluster stay active).",
    };
  }
  return {
    offline: false,
    text: parts.join(" | "),
  };
}
