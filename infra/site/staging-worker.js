// ============================================================================
// phx.page Site IDE Worker (phx.page and staging.phx.page)
//
// Guards unbridged VM preview/proxy URLs (/?__vm=... and /__vm/*) before the
// browser Service Worker claims the client, returning 503 no-store instead of
// recursively serving ide.html inside the preview iframe. Also serves policy
// pages (/terms, /privacy, /abuse), per-site /robots.txt, and RFC 9116
// /.well-known/security.txt directly with full security headers.
// ============================================================================

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";

const SECURITY_TXT_BODY = [
  "Contact: mailto:security@phx.page",
  "Contact: mailto:security@phx.direct",
  "Contact: https://github.com/cocoa-xu/phx.page/security/advisories/new",
  "Expires: 2027-12-22T00:00:00Z",
  "Preferred-Languages: en, zh",
  "Canonical: https://phx.page/.well-known/security.txt",
  "Policy: https://phx.page/terms",
  "",
].join("\n");

const PROD_ROBOTS_TXT_BODY = "User-agent: *\nAllow: /\nDisallow: /__vm/\n";
const STAGING_ROBOTS_TXT_BODY = "User-agent: *\nDisallow: /\n";

const GUARD_HEADERS = {
  "Content-Type": "text/plain; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Robots-Tag": "noindex, nofollow",
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
};

const BASE_SECURITY_HEADERS = {
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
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

function getSiteSecurityHeaders(env) {
  if (env?.ALLOW_INDEXING === "1") {
    return BASE_SECURITY_HEADERS;
  }
  return {
    "X-Robots-Tag": "noindex, nofollow",
    ...BASE_SECURITY_HEADERS,
  };
}

function isPolicyHtmlPath(pathname) {
  return (
    pathname === "/terms" ||
    pathname === "/terms/" ||
    pathname === "/terms.html" ||
    pathname === "/privacy" ||
    pathname === "/privacy/" ||
    pathname === "/abuse" ||
    pathname === "/abuse/"
  );
}

function serveStaticPlainText(request, env, body) {
  const secHeaders = getSiteSecurityHeaders(env);
  if (request.method !== "GET" && request.method !== "HEAD") {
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
  return new Response(request.method === "HEAD" ? null : body, {
    status: 200,
    headers: {
      ...secHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}

async function serveTermsHtml(request, env, origin) {
  const secHeaders = getSiteSecurityHeaders(env);
  if (request.method !== "GET" && request.method !== "HEAD") {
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

  // With Cloudflare Assets default html_handling ("auto-trailing-slash"), fetching "/terms"
  // directly returns 200 OK for terms.html (whereas "/terms.html" would 307 redirect to "/terms").
  // Fall back to "/terms.html" when ASSETS does not perform extensionless HTML resolution.
  let assetRes = await env.ASSETS.fetch(
    new Request(new URL("/terms", origin), {
      method: request.method,
      headers: request.headers,
    })
  );
  if (assetRes.status === 404 || (assetRes.status >= 300 && assetRes.status < 400 && assetRes.status !== 304)) {
    assetRes = await env.ASSETS.fetch(
      new Request(new URL("/terms.html", origin), {
        method: request.method,
        headers: request.headers,
      })
    );
  }

  if (!assetRes.ok && assetRes.status !== 304) {
    return new Response("Terms page unavailable", {
      status: assetRes.status,
      headers: {
        ...secHeaders,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const headers = new Headers(assetRes.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  for (const [k, v] of Object.entries(secHeaders)) {
    headers.set(k, v);
  }
  if (env?.ALLOW_INDEXING === "1") {
    headers.delete("X-Robots-Tag");
  }
  headers.set("Cache-Control", "no-cache");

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
    if (url.searchParams.has("__vm") || url.searchParams.has("__dbg") || url.pathname.startsWith("/__vm/")) {
      return new Response(
        request.method === "HEAD"
          ? null
          : "Service worker not active yet; waiting for Phoenix VM bridge.",
        {
          status: 503,
          headers: GUARD_HEADERS,
        }
      );
    }
    if (url.pathname === "/.well-known/security.txt") {
      return serveStaticPlainText(request, env, SECURITY_TXT_BODY);
    }
    if (url.pathname === "/robots.txt") {
      const robotsBody = env?.ALLOW_INDEXING === "1" ? PROD_ROBOTS_TXT_BODY : STAGING_ROBOTS_TXT_BODY;
      return serveStaticPlainText(request, env, robotsBody);
    }
    if (isPolicyHtmlPath(url.pathname)) {
      return serveTermsHtml(request, env, url.origin);
    }
    const allowIndexing = env?.ALLOW_INDEXING === "1";
    const res = await env.ASSETS.fetch(request);
    if (
      (allowIndexing || res.headers.has("X-Robots-Tag")) &&
      res.headers.has("Strict-Transport-Security") &&
      res.headers.has("X-Content-Type-Options") &&
      res.headers.has("X-Frame-Options") &&
      res.headers.has("Content-Security-Policy")
    ) {
      return res;
    }
    const headers = new Headers(res.headers);
    if (!allowIndexing && !headers.has("X-Robots-Tag")) {
      headers.set("X-Robots-Tag", "noindex, nofollow");
    }
    if (!headers.has("Strict-Transport-Security")) {
      headers.set("Strict-Transport-Security", HSTS_HEADER);
    }
    if (!headers.has("X-Content-Type-Options")) {
      headers.set("X-Content-Type-Options", "nosniff");
    }
    if (!headers.has("X-Frame-Options")) {
      headers.set("X-Frame-Options", "SAMEORIGIN");
    }
    if (!headers.has("Content-Security-Policy")) {
      headers.set(
        "Content-Security-Policy",
        "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"
      );
    }
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  },
};
