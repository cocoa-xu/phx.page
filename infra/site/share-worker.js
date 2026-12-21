// ============================================================================
// phx.page Live Share & Cluster Subdomain Viewer Worker
//
// Serves clean share URLs like
//   https://live.phx.page/s/<roomId>#k=<secret>
//   https://<clusterId>.phx.direct/#k=<viewerKey>
//   https://live-staging.phx.page/c/<clusterId>#k=<viewerKey> (staging only)
// with HTTP 200 OK directly from env.ASSETS so URL paths & #k= hashes remain intact.
// ============================================================================

export const CLEAN_SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;
export const CLEAN_CLUSTER_PATH_RE = /^\/c\/([a-z2-7]{26})\/?$/;
const CLUSTER_SUBDOMAIN_LABEL_RE = /^[a-z2-7]{26}$/;
const CLUSTER_BASE_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function parseClusterSubdomainBaseHost(val) {
  if (typeof val !== "string") return null;
  const trimmed = val.trim().toLowerCase();
  if (!trimmed || trimmed.length > 220 || !CLUSTER_BASE_HOST_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function isClusterSubdomainHost(hostname, baseHost = null) {
  const host = String(hostname || "").trim().toLowerCase();
  if (!host || host.endsWith(".")) return false;
  if (baseHost !== null && baseHost !== undefined && String(baseHost).trim() !== "") {
    const normalizedBase = parseClusterSubdomainBaseHost(baseHost);
    if (!normalizedBase) return false;
    if (!host.endsWith(`.${normalizedBase}`)) return false;
    const subLabel = host.slice(0, -(normalizedBase.length + 1));
    return CLUSTER_SUBDOMAIN_LABEL_RE.test(subLabel);
  }
  const labels = host.split(".");
  return labels.length === 3 && CLUSTER_SUBDOMAIN_LABEL_RE.test(labels[0]);
}

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";
const APEX_SITE_ORIGIN = "https://phx.page";

const BASE_SECURITY_HEADERS = {
  "X-Robots-Tag": "noindex, nofollow",
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

function maybeHttpsRedirect(url) {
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

function notFoundResponse() {
  return new Response("Not Found", {
    status: 404,
    headers: {
      ...BASE_SECURITY_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function methodNotAllowedResponse() {
  return new Response("Method Not Allowed", {
    status: 405,
    headers: {
      ...BASE_SECURITY_HEADERS,
      Allow: "GET, HEAD",
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function isTermsPath(pathname) {
  return pathname === "/terms" || pathname === "/terms/" || pathname === "/terms.html";
}

function isSharePrefixPath(pathname) {
  return pathname === "/s" || pathname.startsWith("/s/");
}

function isClusterPrefixPath(pathname) {
  return pathname === "/c" || pathname.startsWith("/c/");
}

function applySecurityHeaders(headers, { noCache = false } = {}) {
  for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  if (noCache) {
    headers.set("Cache-Control", "no-cache");
  }
}

async function serveHtmlAsset(request, env, origin, assetPath, unavailableMessage) {
  const assetReq = new Request(new URL(assetPath, origin), {
    method: request.method,
    headers: request.headers,
  });
  const assetRes = await env.ASSETS.fetch(assetReq);
  if (!assetRes.ok && assetRes.status !== 304) {
    return new Response(unavailableMessage, {
      status: assetRes.status,
      headers: {
        ...BASE_SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const headers = new Headers(assetRes.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  applySecurityHeaders(headers, { noCache: true });

  return new Response(
    request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body,
    {
      status: assetRes.status,
      headers,
    }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const host = url.hostname.toLowerCase();
    const { pathname } = url;
    const baseHost = parseClusterSubdomainBaseHost(env?.CLUSTER_SUBDOMAIN_BASE_HOST);
    const hasBaseHostConfig =
      typeof env?.CLUSTER_SUBDOMAIN_BASE_HOST === "string" &&
      env.CLUSTER_SUBDOMAIN_BASE_HOST.trim().length > 0;

    if (hasBaseHostConfig && !baseHost) {
      return notFoundResponse();
    }

    if (!host || host.endsWith(".")) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowedResponse();
      }
      return notFoundResponse();
    }

    // 1. Apex base host (phx.direct or www.phx.direct) redirects 301 to phx.page
    if (baseHost && (host === baseHost || host === `www.${baseHost}`)) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowedResponse();
      }
      const target = isTermsPath(pathname) ? `${APEX_SITE_ORIGIN}/terms` : `${APEX_SITE_ORIGIN}/`;
      return new Response(null, {
        status: 301,
        headers: {
          ...BASE_SECURITY_HEADERS,
          Location: target,
          "Cache-Control": "public, max-age=3600",
        },
      });
    }

    // 2. Wildcard subdomains under baseHost (*.phx.direct) must be strict 1-level 26-char base32
    let isClusterSubdomain = false;
    if (baseHost && host.endsWith(`.${baseHost}`)) {
      const subLabel = host.slice(0, -(baseHost.length + 1));
      if (!CLUSTER_SUBDOMAIN_LABEL_RE.test(subLabel)) {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return methodNotAllowedResponse();
        }
        return notFoundResponse();
      }
      isClusterSubdomain = true;
    }

    const redirect = maybeHttpsRedirect(url);
    if (redirect) {
      return redirect;
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowedResponse();
    }

    // Never serve share.html into an unbridged /?__vm=4000 iframe if SW has not claimed yet.
    if (url.searchParams.has("__vm") || url.searchParams.has("__dbg") || pathname.startsWith("/__vm/")) {
      return new Response("Service worker not active yet; waiting for Live Share bridge.", {
        status: 503,
        headers: {
          ...BASE_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    // When CLUSTER_SUBDOMAIN_BASE_HOST is unset (staging), support legacy subdomain detection too.
    if (!baseHost) {
      isClusterSubdomain = isClusterSubdomainHost(host);
    }

    // Subdomain hosts strictly reject /s/* and /c/* paths to avoid cross-cluster confusion.
    if (isClusterSubdomain && (isSharePrefixPath(pathname) || isClusterPrefixPath(pathname))) {
      return notFoundResponse();
    }

    // Retire /c/* on path-based prod hosts (live.phx.page) when subdomain hosting is active.
    if (baseHost && !isClusterSubdomain && isClusterPrefixPath(pathname)) {
      return notFoundResponse();
    }

    if (isTermsPath(pathname)) {
      return serveHtmlAsset(request, env, url.origin, "/terms.html", "Terms page unavailable");
    }

    if (
      pathname === "/" ||
      pathname === "/share" ||
      pathname === "/share.html" ||
      (isClusterSubdomain && pathname === "/index.html") ||
      (!isClusterSubdomain && CLEAN_SHARE_PATH_RE.test(pathname)) ||
      (!baseHost && !isClusterSubdomain && CLEAN_CLUSTER_PATH_RE.test(pathname))
    ) {
      return serveHtmlAsset(request, env, url.origin, "/share.html", "Share viewer unavailable");
    }

    const assetRes = await env.ASSETS.fetch(request);
    if (assetRes.status === 404) {
      return notFoundResponse();
    }

    const headers = new Headers(assetRes.headers);
    const noCacheAsset = pathname === "/sw.js" || pathname === "/runtime_config.js";
    applySecurityHeaders(headers, { noCache: noCacheAsset });
    if (pathname === "/og-image.png") {
      headers.set("Cross-Origin-Resource-Policy", "cross-origin");
      headers.set("Cache-Control", "public, max-age=86400");
    }
    return new Response(
      request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body,
      {
        status: assetRes.status,
        headers,
      }
    );
  },
};
