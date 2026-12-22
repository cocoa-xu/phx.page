// ============================================================================
// Canonical SSRF, IPv4/IPv6, Hostname & Path Traversal Validators
// ============================================================================
// Extracted from llm_bridge.js and shared across provider_catalog.js,
// llm_vsock_proxy.js, and external HTTPS import URL guards.

import { decodePathConvergent } from "../../shared/path_decode.js";

export const BLOCKED_METADATA_HOSTS = Object.freeze([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "metadata.azure.internal",
]);

export const BLOCKED_SECRET_QUERY_PARAMS = new Set([
  "key",
  "api_key",
  "apikey",
  "x-goog-api-key",
  "token",
  "access_token",
]);

export function hasPathTraversal(rawPath) {
  if (!rawPath || !rawPath.startsWith("/")) return true;
  const hasBad = (s) =>
    s.includes("\\") ||
    s.includes("\0") ||
    s.includes("..") ||
    s.split("/").some((seg) => seg === "." || seg === "..");
  return Boolean(
    decodePathConvergent(rawPath, hasBad, {
      onMalformed: true,
      onUnconverged: true,
      extraConvergenceProbe: false,
    })
  );
}

export function isLoopbackHost(hostname) {
  if (typeof hostname !== "string") return false;
  const h = hostname.toLowerCase();
  if (h.endsWith(".")) return false;
  return h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1";
}

export function extractRawHostname(rawUrl) {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(String(rawUrl || ""));
  if (!m) return "";
  let authority = m[1];
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    return closeIdx !== -1 ? authority.slice(0, closeIdx + 1) : authority;
  }
  const colonIdx = authority.indexOf(":");
  return colonIdx !== -1 ? authority.slice(0, colonIdx) : authority;
}

export function normalizeHostname(hostname) {
  return String(hostname || "").toLowerCase().replace(/\.+$/, "");
}

export function effectivePort(parsedUrl) {
  if (parsedUrl.port) return parsedUrl.port;
  if (parsedUrl.protocol === "https:") return "443";
  if (parsedUrl.protocol === "http:") return "80";
  return "";
}

export function parseIpv4Octets(hostname) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

export function parseIpv6Groups(hostname, { allowZone = false } = {}) {
  let raw = String(hostname || "").trim().toLowerCase();
  if (raw.startsWith("[") && raw.endsWith("]")) raw = raw.slice(1, -1);
  if (!raw || !raw.includes(":")) return null;
  if (raw.includes("%")) {
    if (!allowZone) return null;
    raw = raw.slice(0, raw.indexOf("%"));
    if (!raw || !raw.includes(":")) return null;
  }

  let tailGroups = [];
  const lastColon = raw.lastIndexOf(":");
  const tail = raw.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    tailGroups = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    raw = raw.slice(0, lastColon);
    if (raw.endsWith(":")) raw += ":";
  }

  const targetCount = 8 - tailGroups.length;
  const halves = raw.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part) => {
    if (!part) return [];
    const out = [];
    for (const seg of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };

  let groups;
  if (halves.length === 2) {
    const left = parsePart(halves[0]);
    const right = parsePart(halves[1]);
    if (!left || !right) return null;
    const missing = targetCount - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right, ...tailGroups];
  } else {
    const all = parsePart(halves[0]);
    if (!all || all.length !== targetCount) return null;
    groups = [...all, ...tailGroups];
  }
  return groups.length === 8 ? groups : null;
}

function isIpv6Loopback(ipv6) {
  return (
    ipv6[0] === 0 && ipv6[1] === 0 && ipv6[2] === 0 && ipv6[3] === 0 &&
    ipv6[4] === 0 && ipv6[5] === 0 && ipv6[6] === 0 && ipv6[7] === 1
  );
}

export function extractEmbeddedIpv4(ipv6) {
  const zero0to3 = ipv6[0] === 0 && ipv6[1] === 0 && ipv6[2] === 0 && ipv6[3] === 0;
  const isIpv4Mapped = zero0to3 && ipv6[4] === 0 && ipv6[5] === 0xffff;
  const isIpv4Compatible = !isIpv6Loopback(ipv6) && zero0to3 && ipv6[4] === 0 && ipv6[5] === 0;
  const isIpv4Translated = zero0to3 && ipv6[4] === 0xffff && ipv6[5] === 0;
  const isNat64WellKnown =
    ipv6[0] === 0x0064 && ipv6[1] === 0xff9b &&
    ipv6[2] === 0 && ipv6[3] === 0 && ipv6[4] === 0 && ipv6[5] === 0;

  if (isIpv4Mapped || isIpv4Compatible || isIpv4Translated || isNat64WellKnown) {
    return [(ipv6[6] >> 8) & 0xff, ipv6[6] & 0xff, (ipv6[7] >> 8) & 0xff, ipv6[7] & 0xff];
  }
  return null;
}

export function checkBlockedHost(hostname) {
  const lower = String(hostname || "").toLowerCase();
  const normalized = normalizeHostname(lower);

  for (const blocked of BLOCKED_METADATA_HOSTS) {
    if (normalized === blocked || normalized.endsWith(`.${blocked}`)) {
      return `Endpoint URL must not target cloud metadata host (${blocked}).`;
    }
  }

  const ipv4 = parseIpv4Octets(normalized);
  if (ipv4) {
    const [a, b] = ipv4;
    if (a === 0) return "Endpoint URL must not target an unspecified address (0.0.0.0/8).";
    if (a === 169 && b === 254) {
      return "Endpoint URL must not target a link-local or cloud metadata address (169.254.0.0/16).";
    }
    return null;
  }

  const ipv6 = parseIpv6Groups(lower);
  if (ipv6) {
    if (ipv6.every((g) => g === 0)) {
      return "Endpoint URL must not target the unspecified IPv6 address ([::]).";
    }
    if ((ipv6[0] & 0xffc0) === 0xfe80) {
      return "Endpoint URL must not target a link-local IPv6 address ([fe80::]/10).";
    }
    if (
      ipv6[0] === 0xfd00 && ipv6[1] === 0x0ec2 &&
      ipv6[2] === 0 && ipv6[3] === 0 && ipv6[4] === 0 && ipv6[5] === 0 &&
      ipv6[6] === 0 && ipv6[7] === 0x0254
    ) {
      return "Endpoint URL must not target the AWS EC2 IPv6 metadata address ([fd00:ec2::254]).";
    }
    if (ipv6[0] === 0x0064 && ipv6[1] === 0xff9b && ipv6[2] === 0x0001) {
      return "Endpoint URL must not target a local-use NAT64 address ([64:ff9b:1::]/48).";
    }
    const embedded = extractEmbeddedIpv4(ipv6);
    if (embedded) {
      const [a, b] = embedded;
      if (a === 0) return "Endpoint URL must not target an IPv6-embedded unspecified address.";
      if (a === 127) return "Endpoint URL must not target an IPv6-embedded loopback address.";
      if (a === 169 && b === 254) {
        return "Endpoint URL must not target an IPv6-embedded link-local or metadata address.";
      }
    }
  }
  return null;
}

export function isLoopbackAlias(hostname) {
  if (typeof hostname !== "string") return false;
  const lower = hostname.toLowerCase();
  const normalized = normalizeHostname(lower);
  if (normalized === "localhost" || normalized.endsWith(".localhost")) return true;
  const ipv4 = parseIpv4Octets(normalized);
  if (ipv4 && ipv4[0] === 127) return true;
  const ipv6 = parseIpv6Groups(lower);
  if (ipv6) {
    if (isIpv6Loopback(ipv6)) return true;
    const embedded = extractEmbeddedIpv4(ipv6);
    if (embedded && embedded[0] === 127) return true;
  }
  return false;
}

export function isPrivateOrReservedIpv4(a, b, c, d) {
  if (
    !Number.isInteger(a) || !Number.isInteger(b) ||
    !Number.isInteger(c) || !Number.isInteger(d) ||
    a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255
  ) {
    return false;
  }
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function isExternalLoopbackOrLocalHost(hostname) {
  const lower = String(hostname || "").toLowerCase();
  const norm = normalizeHostname(lower);
  if (
    norm === "localhost" || norm.endsWith(".localhost") ||
    norm === "local" || norm.endsWith(".local") ||
    norm === "internal" || norm.endsWith(".internal") ||
    norm === "::1" || lower === "[::1]"
  ) {
    return true;
  }
  const ipv4 = parseIpv4Octets(norm);
  if (ipv4 && isPrivateOrReservedIpv4(ipv4[0], ipv4[1], ipv4[2], ipv4[3])) return true;
  if (lower.includes(":")) {
    const h = parseIpv6Groups(lower, { allowZone: true });
    if (!h) return true;
    const allZero0to5 =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    if (allZero0to5 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
    const embedded = extractEmbeddedIpv4(h);
    if (embedded && isPrivateOrReservedIpv4(embedded[0], embedded[1], embedded[2], embedded[3])) {
      return true;
    }
    if (
      h[0] === 0x2002 &&
      isPrivateOrReservedIpv4((h[1] >> 8) & 0xff, h[1] & 0xff, (h[2] >> 8) & 0xff, h[2] & 0xff)
    ) {
      return true;
    }
  }
  return false;
}
