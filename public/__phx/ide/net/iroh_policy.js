// ============================================================================
// Pure Iroh Network Policy, Target Validators & Persistence Sanitizers
// ============================================================================
// Zero DOM or storage I/O. Validates Iroh EndpointTicket / EndpointId targets,
// optional custom HTTPS iroh-relay URLs, named <alias>.iroh dumbpipe/raw ALPN
// service forwards, and optional iroh-http-proxy/1 exit proxy tickets.

export const MAX_IROH_SERVICES = 32;
export const MAX_IROH_TICKET_LENGTH = 2048;
export const MAX_IROH_URL_LENGTH = 512;
export const IROH_PROTOCOLS = Object.freeze(["dumbpipe", "raw"]);
// Production public relays operated independently by n0 computer (no staging test relays)
export const IROH_PUBLIC_RELAY_PRESETS = Object.freeze([
  Object.freeze({ key: "auto", label: "Auto (n0 global)", url: "" }),
  Object.freeze({ key: "aps1", label: "Asia Pacific", url: "https://aps1-1.relay.n0.iroh.link" }),
  Object.freeze({ key: "use1", label: "US East", url: "https://use1-1.relay.n0.iroh.link" }),
  Object.freeze({ key: "usw1", label: "US West", url: "https://usw1-1.relay.n0.iroh.link" }),
  Object.freeze({ key: "euc1", label: "Europe", url: "https://euc1-1.relay.n0.iroh.link" }),
]);

export function matchIrohRelayPreset(rawUrl) {
  const norm = typeof rawUrl === "string" ? rawUrl.trim().replace(/\/+$/, "").toLowerCase() : "";
  for (const preset of IROH_PUBLIC_RELAY_PRESETS) {
    if (preset.url === norm) return preset.key;
  }
  return "custom";
}

const CONTROL_OR_SPACE_RE = /[\u0000-\u001f\u007f\s]/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const IROH_ALIAS_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Matches iroh-tickets 1.0 EndpointTicket ("endpoint" + base32) or EndpointId (64 hex or 52 base32 chars)
const IROH_TARGET_RE = /^(?:endpoint[a-z2-7]{52,2040}|[0-9a-f]{64}|[a-z2-7]{52})$/i;
const IROH_ALPN_RE = /^[\x21-\x7e]{1,64}$/;

function isValidUrlHostname(host) {
  if (typeof host !== "string" || !host || host.length > 253) return false;
  if (host.startsWith("[") && host.endsWith("]")) {
    return /^[0-9a-f:.]+$/i.test(host.slice(1, -1));
  }
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) return false;
  return host.split(".").every((lbl) => DNS_LABEL_RE.test(lbl));
}

export function createDefaultIrohConfig() {
  return {
    enabled: false,
    relayURL: "",
    exitProxyTicket: "",
    services: [],
  };
}

export function normalizeIrohAlias(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().toLowerCase().replace(/\.+$/, "").replace(/\.iroh$/, "");
}

export function validateIrohTarget(raw, label = "Iroh ticket") {
  if (typeof raw !== "string") {
    return { ok: false, error: `Enter a valid ${label} (EndpointTicket or EndpointId).` };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: `Enter a valid ${label} (EndpointTicket or EndpointId).` };
  }
  if (trimmed.length > MAX_IROH_TICKET_LENGTH) {
    return { ok: false, error: `${label} must be at most ${MAX_IROH_TICKET_LENGTH} characters.` };
  }
  if (CONTROL_OR_SPACE_RE.test(trimmed) || !IROH_TARGET_RE.test(trimmed)) {
    return {
      ok: false,
      error: `${label} must be an Iroh EndpointTicket (endpoint...) or EndpointId without spaces.`,
    };
  }
  return { ok: true, value: trimmed };
}

export function validateIrohRelayUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    return { ok: true, url: "" };
  }
  const cu = raw.trim();
  if (cu.length > MAX_IROH_URL_LENGTH) {
    return { ok: false, error: `Iroh Relay URL must be at most ${MAX_IROH_URL_LENGTH} characters.` };
  }
  if (CONTROL_OR_SPACE_RE.test(cu) || cu.includes("#") || cu.includes("\\")) {
    return {
      ok: false,
      error: "Iroh Relay URL must be a valid https:// URL without spaces, backslashes, or fragments.",
    };
  }
  let parsed;
  try {
    parsed = new URL(cu);
  } catch {
    return { ok: false, error: "Invalid Iroh Relay URL." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "Iroh Relay URL must use https://." };
  }
  if (parsed.username || parsed.password || parsed.hash) {
    return { ok: false, error: "Iroh Relay URL must not include credentials or fragments." };
  }
  if (!isValidUrlHostname(parsed.hostname.toLowerCase())) {
    return { ok: false, error: "Iroh Relay URL has an invalid hostname." };
  }
  const normalized = parsed.toString().replace(/\/+$/, "");
  if (normalized.length > MAX_IROH_URL_LENGTH) {
    return { ok: false, error: `Iroh Relay URL must be at most ${MAX_IROH_URL_LENGTH} characters.` };
  }
  return { ok: true, url: normalized };
}

export function validateIrohOptions(raw) {
  if (!raw || typeof raw !== "object" || !raw.enabled) {
    return { ok: true, spec: null };
  }
  const spec = { services: [] };

  const relayRes = validateIrohRelayUrl(raw.relayURL);
  if (!relayRes.ok) return { ok: false, error: relayRes.error };
  if (relayRes.url) spec.relayURL = relayRes.url;

  if (typeof raw.exitProxyTicket === "string" && raw.exitProxyTicket.trim()) {
    const exitRes = validateIrohTarget(raw.exitProxyTicket, "Iroh Upstream Proxy endpoint");
    if (!exitRes.ok) return { ok: false, error: exitRes.error };
    spec.exitProxyTicket = exitRes.value;
  }

  const rawServices = Array.isArray(raw.services) ? raw.services : [];
  if (rawServices.length > MAX_IROH_SERVICES) {
    return { ok: false, error: `At most ${MAX_IROH_SERVICES} Iroh service tunnels are supported.` };
  }
  const seenAliases = new Set();
  for (let i = 0; i < rawServices.length; i++) {
    const item = rawServices[i];
    if (!item || typeof item !== "object") continue;
    const rawAlias = typeof item.alias === "string" ? item.alias.trim() : "";
    const rawTicket = typeof item.ticket === "string" ? item.ticket.trim() : "";
    const rawAlpn = typeof item.alpn === "string" ? item.alpn.trim() : "";
    // Ignore completely blank draft rows only when alias, ticket, and custom ALPN are all empty
    if (!rawAlias && !rawTicket && !rawAlpn) continue;

    const alias = normalizeIrohAlias(rawAlias);
    if (!alias || !IROH_ALIAS_RE.test(alias)) {
      return {
        ok: false,
        error: `Service #${i + 1} alias must be 1 to 63 lowercase letters, digits, or hyphens (mapped to <alias>.iroh).`,
      };
    }
    if (seenAliases.has(alias)) {
      return { ok: false, error: `Duplicate Iroh service alias "${alias}.iroh".` };
    }
    const targetRes = validateIrohTarget(rawTicket, `Service "${alias}.iroh" ticket`);
    if (!targetRes.ok) return { ok: false, error: targetRes.error };

    const protocol = item.protocol === "raw" ? "raw" : "dumbpipe";
    const entry = { alias, ticket: targetRes.value, protocol };
    if (protocol === "raw") {
      const alpn = typeof item.alpn === "string" ? item.alpn.trim() : "";
      if (!alpn || !IROH_ALPN_RE.test(alpn)) {
        return {
          ok: false,
          error: `Service "${alias}.iroh" custom ALPN must be 1 to 64 printable ASCII characters without spaces.`,
        };
      }
      entry.alpn = alpn;
    }
    seenAliases.add(alias);
    spec.services.push(entry);
  }

  if (!spec.exitProxyTicket && spec.services.length === 0) {
    return {
      ok: false,
      error:
        "Add an Upstream Proxy Endpoint (for general internet access) or at least one Service Tunnel (*.iroh). P2P relays only connect Iroh peers and do not proxy public websites.",
    };
  }

  return { ok: true, spec };
}

export function sanitizePersistedIrohPrefs(raw) {
  const base = createDefaultIrohConfig();
  if (!raw || typeof raw !== "object") return base;
  const relayURL =
    typeof raw.relayURL === "string" ? raw.relayURL.trim().slice(0, MAX_IROH_URL_LENGTH) : "";
  const exitProxyTicket =
    typeof raw.exitProxyTicket === "string"
      ? raw.exitProxyTicket.trim().slice(0, MAX_IROH_TICKET_LENGTH)
      : "";
  const services = [];
  if (Array.isArray(raw.services)) {
    const seen = new Set();
    for (const item of raw.services) {
      if (services.length >= MAX_IROH_SERVICES) break;
      if (!item || typeof item !== "object") continue;
      const alias = normalizeIrohAlias(typeof item.alias === "string" ? item.alias : "").slice(0, 63);
      const ticket =
        typeof item.ticket === "string" ? item.ticket.trim().slice(0, MAX_IROH_TICKET_LENGTH) : "";
      if (!alias && !ticket) continue;
      if (alias && seen.has(alias)) continue;
      if (alias) seen.add(alias);
      const protocol = item.protocol === "raw" ? "raw" : "dumbpipe";
      const alpn =
        protocol === "raw" && typeof item.alpn === "string" ? item.alpn.trim().slice(0, 64) : "";
      services.push({ alias, ticket, protocol, ...(protocol === "raw" ? { alpn } : {}) });
    }
  }
  return {
    enabled: Boolean(raw.enabled),
    relayURL,
    exitProxyTicket,
    services,
  };
}
