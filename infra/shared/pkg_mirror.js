// Strictly-allowlisted /__pkg/{hex,debian,debian-security}/* SSRF validators
// and target builders shared by infra/images-worker and scripts/dev_server.mjs.

export const PKG_MAX_PATH_LEN = 512;
export const PKG_MAX_RESPONSE_BYTES = 64 * 1024 * 1024; // 64 MiB
export const PKG_MAX_REDIRECTS = 3;
export const PKG_REL_PATH_RE = /^[A-Za-z0-9._~/+%-]+$/;
export const PKG_EXPOSE_HEADERS =
  "Content-Range, Content-Length, Accept-Ranges, ETag, Last-Modified, X-Hex-Freshness, Content-Encoding";

export const PKG_MIRROR_ROUTES = Object.freeze([
  Object.freeze({
    id: "hex",
    prefix: "/__pkg/hex/",
    origin: "https://repo.hex.pm",
    upstreamBase: "https://repo.hex.pm/",
    upstreamPathPrefix: "/",
    allowedRedirectHosts: new Set(["repo.hex.pm"]),
  }),
  Object.freeze({
    id: "debian",
    prefix: "/__pkg/debian/",
    origin: "https://deb.debian.org",
    upstreamBase: "https://deb.debian.org/debian/",
    upstreamPathPrefix: "/debian/",
    allowedRedirectHosts: new Set([
      "deb.debian.org",
      "cdn-fastly.deb.debian.org",
      "debian.map.fastlydns.net",
    ]),
  }),
  Object.freeze({
    id: "debian-security",
    prefix: "/__pkg/debian-security/",
    origin: "https://security.debian.org",
    upstreamBase: "https://security.debian.org/debian-security/",
    upstreamPathPrefix: "/debian-security/",
    allowedRedirectHosts: new Set([
      "security.debian.org",
      "deb.debian.org",
      "cdn-fastly.deb.debian.org",
      "debian.map.fastlydns.net",
    ]),
  }),
]);

export const PKG_SAFE_REQUEST_HEADERS = Object.freeze([
  "If-None-Match",
  "If-Modified-Since",
  "Range",
]);

export const PKG_SAFE_RESPONSE_HEADERS = Object.freeze([
  ["content-type", "Content-Type"],
  ["etag", "ETag"],
  ["last-modified", "Last-Modified"],
  ["content-range", "Content-Range"],
  ["accept-ranges", "Accept-Ranges"],
  ["x-hex-freshness", "X-Hex-Freshness"],
]);

function hasUnsafeDecodedPkgPath(decoded) {
  if (
    /[\u0000-\u001f\u007f]/.test(decoded) ||
    /\s/.test(decoded) ||
    decoded.includes("\\") ||
    decoded.includes("..") ||
    decoded.includes("//") ||
    decoded.includes("?") ||
    decoded.includes("#") ||
    decoded.includes("@")
  ) {
    return true;
  }
  const segs = decoded.split("/");
  return segs.some((s) => s === "" || s === "." || s === "..");
}

export function validatePkgRelPath(relPath) {
  if (typeof relPath !== "string" || !relPath || relPath.startsWith("/") || relPath.endsWith("/")) {
    return { ok: false, error: "Invalid package path" };
  }
  if (relPath.length > PKG_MAX_PATH_LEN) {
    return { ok: false, error: "Path exceeds maximum length" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(relPath) ||
    /\s/.test(relPath) ||
    relPath.includes("?") ||
    relPath.includes("#") ||
    relPath.includes("\\") ||
    relPath.includes("//") ||
    relPath.includes("..") ||
    relPath.includes("@") ||
    relPath.includes(":")
  ) {
    return { ok: false, error: "Invalid package mirror path" };
  }
  if (!PKG_REL_PATH_RE.test(relPath)) {
    return { ok: false, error: "Disallowed characters in package path" };
  }
  if (/%(?![0-9A-Fa-f]{2})/.test(relPath)) {
    return { ok: false, error: "Malformed percent-encoding" };
  }
  if (relPath.split("/").some((s) => s === "" || s === "." || s === "..")) {
    return { ok: false, error: "Forbidden path segment" };
  }

  let cur = relPath;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(cur);
    } catch {
      return { ok: false, error: "Malformed percent-encoding" };
    }
    if (hasUnsafeDecodedPkgPath(next)) {
      return { ok: false, error: "Forbidden encoded path sequence" };
    }
    if (next === cur) {
      converged = true;
      break;
    }
    cur = next;
  }
  if (!converged) {
    return { ok: false, error: "Non-converging percent-encoding" };
  }
  return { ok: true, relPath };
}

export function resolvePkgMirrorTarget(rawTarget) {
  if (typeof rawTarget !== "string" || !rawTarget.startsWith("/__pkg/")) {
    return { ok: false, status: 404, error: "Not Found" };
  }
  if (rawTarget.length > PKG_MAX_PATH_LEN) {
    return { ok: false, status: 400, error: "Path exceeds maximum length" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(rawTarget) ||
    /\s/.test(rawTarget) ||
    rawTarget.includes("?") ||
    rawTarget.includes("#") ||
    rawTarget.includes("\\") ||
    rawTarget.includes("//") ||
    rawTarget.includes("..") ||
    rawTarget.includes("@")
  ) {
    return { ok: false, status: 400, error: "Invalid package mirror path" };
  }

  let route = null;
  for (const cand of PKG_MIRROR_ROUTES) {
    if (rawTarget.startsWith(cand.prefix)) {
      route = cand;
      break;
    }
  }
  if (!route) {
    return { ok: false, status: 404, error: "Unknown package mirror prefix" };
  }

  const relPath = rawTarget.slice(route.prefix.length);
  const relCheck = validatePkgRelPath(relPath);
  if (!relCheck.ok) {
    return { ok: false, status: 400, error: relCheck.error };
  }

  let targetUrl;
  try {
    targetUrl = new URL(route.upstreamBase + relPath);
  } catch {
    return { ok: false, status: 400, error: "Invalid upstream URL" };
  }

  if (
    targetUrl.protocol !== "https:" ||
    targetUrl.origin !== route.origin ||
    !targetUrl.pathname.startsWith(route.upstreamPathPrefix) ||
    targetUrl.search !== "" ||
    targetUrl.hash !== "" ||
    targetUrl.username !== "" ||
    targetUrl.password !== ""
  ) {
    return { ok: false, status: 403, error: "Upstream origin containment check failed" };
  }

  return { ok: true, route, relPath, targetUrl };
}

export function isImmutablePkgPath(routeId, relPath) {
  if (routeId === "hex") {
    return relPath.startsWith("tarballs/") && relPath.endsWith(".tar");
  }
  return (
    (relPath.startsWith("pool/") && relPath.endsWith(".deb")) ||
    relPath.includes("/by-hash/")
  );
}

export function isAllowedPkgRedirect(location, currentUrl, route) {
  if (!location || /[\u0000-\u001f\u007f]/.test(location) || location.includes("\\")) return null;
  let nextUrl;
  try {
    nextUrl = new URL(location, currentUrl);
  } catch {
    return null;
  }
  if (
    nextUrl.protocol !== "https:" ||
    nextUrl.port !== "" ||
    !route.allowedRedirectHosts.has(nextUrl.hostname.toLowerCase()) ||
    nextUrl.username !== "" ||
    nextUrl.password !== "" ||
    nextUrl.search !== "" ||
    nextUrl.hash !== "" ||
    !nextUrl.pathname.startsWith(route.upstreamPathPrefix)
  ) {
    return null;
  }
  const rel = nextUrl.pathname.slice(route.upstreamPathPrefix.length);
  if (!validatePkgRelPath(rel).ok) return null;
  return nextUrl;
}
