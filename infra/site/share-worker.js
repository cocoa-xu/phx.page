// ============================================================================
// phx.page Staging Live Share Viewer Worker (live-staging.phx.page)
//
// Serves clean share URLs like
//   https://live-staging.phx.page/s/<roomId>#k=<secret>
//   https://live-staging.phx.page/c/<clusterId>#k=<viewerKey>
//   https://<clusterId>.phx.live/#k=<viewerKey>
//   https://live-staging.phx.page/share.html?room=<roomId>#k=<secret>
//   https://live-staging.phx.page/
// with HTTP 200 OK directly from env.ASSETS so URL paths & #k= hashes remain intact.
// ============================================================================

export const CLEAN_SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;
export const CLEAN_CLUSTER_PATH_RE = /^\/c\/([a-z2-7]{26})\/?$/;
const CLUSTER_SUBDOMAIN_LABEL_RE = /^[a-z2-7]{26}$/;

export function isClusterSubdomainHost(hostname) {
  const labels = String(hostname || "").trim().toLowerCase().split(".");
  return labels.length >= 3 && CLUSTER_SUBDOMAIN_LABEL_RE.test(labels[0]);
}

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";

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
    const redirect = maybeHttpsRedirect(url);
    if (redirect) {
      return redirect;
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: {
          ...BASE_SECURITY_HEADERS,
          Allow: "GET, HEAD",
          "Content-Type": "text/plain; charset=utf-8",
        },
      });
    }

    const { pathname } = url;

    // Never serve share.html into an unbridged /?__vm=4000 iframe if SW hasn't claimed yet.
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

    if (pathname === "/terms" || pathname === "/terms/" || pathname === "/terms.html") {
      return serveHtmlAsset(request, env, url.origin, "/terms.html", "Terms page unavailable");
    }

    const isClusterSubdomain = isClusterSubdomainHost(url.hostname);

    if (
      pathname === "/" ||
      pathname === "/share" ||
      pathname === "/share.html" ||
      (isClusterSubdomain && pathname === "/index.html") ||
      CLEAN_SHARE_PATH_RE.test(pathname) ||
      CLEAN_CLUSTER_PATH_RE.test(pathname)
    ) {
      return serveHtmlAsset(request, env, url.origin, "/share.html", "Share viewer unavailable");
    }

    const assetRes = await env.ASSETS.fetch(request);
    if (assetRes.status === 404) {
      return new Response("Not Found", {
        status: 404,
        headers: {
          ...BASE_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    const headers = new Headers(assetRes.headers);
    applySecurityHeaders(headers);
    return new Response(
      request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body,
      {
        status: assetRes.status,
        headers,
      }
    );
  },
};
