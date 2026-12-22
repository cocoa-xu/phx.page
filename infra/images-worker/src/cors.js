// ============================================================================
// CORS, CORP, security headers, and raw target extraction for images-worker
// ============================================================================

const DEFAULT_ALLOWED_ORIGINS = [
  "https://staging.phx.page",
  "https://sandbox-staging.phx.page",
  "https://live-staging.phx.page",
];

const LOCAL_DEV_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;

export function parseAllowedOrigins(env) {
  const raw = typeof env?.ALLOWED_ORIGINS === "string" ? env.ALLOWED_ORIGINS : "";
  const list = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length ? list : DEFAULT_ALLOWED_ORIGINS;
}

export function baseHeaders(request, env, extraVary = null) {
  const allowedList = parseAllowedOrigins(env);
  const allowedLower = new Set(allowedList.map((o) => o.toLowerCase()));
  const origin = (request.headers.get("Origin") || "").trim();
  const originLower = origin.toLowerCase();

  const allowOrigin =
    origin && (allowedLower.has(originLower) || LOCAL_DEV_ORIGIN_RE.test(origin))
      ? origin
      : allowedList[0];

  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Range, Cache-Control, Pragma, If-None-Match, If-Modified-Since",
    "Access-Control-Expose-Headers": "Content-Range, Content-Length, Accept-Ranges, ETag",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
    Vary: extraVary ? `Origin, ${extraVary}` : "Origin",
  };
}

export function extractRawRequestTarget(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const schemeIdx = rawUrl.indexOf("://");
  if (schemeIdx === -1) return "";
  const pathStart = rawUrl.indexOf("/", schemeIdx + 3);
  if (pathStart === -1) return "/";
  return rawUrl.slice(pathStart);
}
