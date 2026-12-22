// Single HTTP security headers, HTTPS redirect, policy path, and VM guard helpers
// shared by infra/site/site-worker.js and infra/site/share-worker.js.

export const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";

export const COMMON_SECURITY_HEADERS = Object.freeze({
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
});

export const COOP_COEP_HEADERS = Object.freeze({
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
});

export const SITE_BASE_SECURITY_HEADERS = Object.freeze({
  ...COMMON_SECURITY_HEADERS,
  ...COOP_COEP_HEADERS,
});

export const SHARE_BASE_SECURITY_HEADERS = Object.freeze({
  "X-Robots-Tag": "noindex, nofollow",
  ...COMMON_SECURITY_HEADERS,
});

export function maybeHttpsRedirect(url) {
  if (
    url.protocol === "http:" &&
    url.hostname !== "localhost" &&
    url.hostname !== "127.0.0.1" &&
    url.hostname !== "[::1]"
  ) {
    const httpsUrl = new URL(url.toString());
    httpsUrl.protocol = "https:";
    return new Response(null, {
      status: 301,
      headers: {
        Location: httpsUrl.toString(),
        "Cache-Control": "public, max-age=3600",
        "Strict-Transport-Security": HSTS_HEADER,
      },
    });
  }
  return null;
}

export function isTermsPath(pathname) {
  return pathname === "/terms" || pathname === "/terms/" || pathname === "/terms.html";
}

export function isPrivacyPath(pathname) {
  return pathname === "/privacy" || pathname === "/privacy/";
}

export function isAbusePath(pathname) {
  return pathname === "/abuse" || pathname === "/abuse/";
}

export function isPolicyHtmlPath(pathname) {
  return isTermsPath(pathname) || isPrivacyPath(pathname) || isAbusePath(pathname);
}

export function hasVmGuardTarget(url) {
  return (
    url.searchParams.has("__vm") ||
    url.searchParams.has("__dbg") ||
    url.pathname.startsWith("/__vm/")
  );
}

export function notFoundResponse(secHeaders) {
  return new Response("Not Found", {
    status: 404,
    headers: {
      ...secHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function methodNotAllowedResponse(secHeaders) {
  return new Response("Method Not Allowed", {
    status: 405,
    headers: {
      ...secHeaders,
      Allow: "GET, HEAD",
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function vmGuard503Response(request, secHeaders, message) {
  return new Response(request.method === "HEAD" ? null : message, {
    status: 503,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
      ...secHeaders,
    },
  });
}
