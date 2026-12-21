// ============================================================================
// phx.page Live Share & Cluster Subdomain Viewer Worker
//
// Serves clean share URLs like
//   https://live.phx.page/s/<roomId>#k=<secret>
//   https://<clusterId>.phx.direct/#k=<viewerKey>
//   https://live-staging.phx.page/c/<clusterId>#k=<viewerKey> (staging only)
// with HTTP 200 OK directly from env.ASSETS so URL paths & #k= hashes remain
// intact, and enforces abuse blocklists (HTTP 451), per-site robots.txt, and
// RFC 9116 /.well-known/security.txt redirects.
// ============================================================================

export const CLEAN_SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;
export const CLEAN_CLUSTER_PATH_RE = /^\/c\/([a-z2-7]{26})\/?$/;
const CLUSTER_SUBDOMAIN_LABEL_RE = /^[a-z2-7]{26}$/;
const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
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

function parseBlockedCsv(raw, { lowercase = false } = {}) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const set = new Set();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    set.add(lowercase ? trimmed.toLowerCase() : trimmed);
  }
  return set.size > 0 ? set : null;
}

export async function isAbuseBlocked(env, kind, id) {
  if (typeof id !== "string" || !id) {
    return { blocked: false };
  }
  if (kind === "cluster") {
    if (!CLUSTER_SUBDOMAIN_LABEL_RE.test(id)) return { blocked: false };
    const envBlocked = parseBlockedCsv(env?.BLOCKED_CLUSTER_IDS, { lowercase: true });
    if (envBlocked && envBlocked.has(id)) {
      return { blocked: true, source: "env", key: `cluster:${id}` };
    }
  } else if (kind === "room") {
    if (!ROOM_ID_RE.test(id)) return { blocked: false };
    const envBlocked = parseBlockedCsv(env?.BLOCKED_ROOM_IDS, { lowercase: false });
    if (envBlocked && envBlocked.has(id)) {
      return { blocked: true, source: "env", key: `room:${id}` };
    }
  } else {
    return { blocked: false };
  }

  const kv = env?.ABUSE_BLOCKLIST;
  if (!kv || typeof kv.get !== "function") {
    return { blocked: false };
  }

  const key = `${kind}:${id}`;
  try {
    const val = await kv.get(key, { cacheTtl: 60 });
    if (val !== null && val !== undefined) {
      return { blocked: true, source: "kv", key };
    }
  } catch {
    console.error("[share-worker] abuse blocklist KV lookup failed");
    return { blocked: false, error: true };
  }
  return { blocked: false };
}

const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";
const APEX_SITE_ORIGIN = "https://phx.page";
const SECURITY_TXT_LOCATION = `${APEX_SITE_ORIGIN}/.well-known/security.txt`;
const SHARE_ROBOTS_TXT_BODY = "User-agent: *\nDisallow: /\n";

const BASE_SECURITY_HEADERS = {
  "X-Robots-Tag": "noindex, nofollow",
  "Strict-Transport-Security": HSTS_HEADER,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

const SUSPENDED_451_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>phx.page | Preview Suspended</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #060608;
      --card: #0d0d12;
      --border: rgba(255, 255, 255, 0.08);
      --text: #ededf0;
      --text-dim: #a1a1ad;
      --text-muted: #6c6c78;
      --accent: #52a8ff;
      --danger: #ff6b6b;
      --sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Geist", "Inter", "Segoe UI", Roboto, sans-serif;
      --mono: ui-monospace, "SF Mono", "Geist Mono", Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      min-height: 100%;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.6;
      -webkit-font-smoothing: antialiased;
    }
    .wrap {
      min-height: 100vh;
      min-height: 100dvh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 28px 16px;
    }
    .card {
      width: 100%;
      max-width: 520px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 26px 28px;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05), 0 24px 60px rgba(0, 0, 0, 0.55);
    }
    .badge {
      display: inline-block;
      font-family: var(--mono);
      font-size: 11px;
      color: var(--danger);
      border: 1px solid rgba(255, 107, 107, 0.3);
      background: rgba(255, 107, 107, 0.08);
      border-radius: 999px;
      padding: 2px 9px;
      margin-bottom: 12px;
    }
    h1 {
      margin: 0 0 8px;
      font-size: 19px;
      font-weight: 600;
      letter-spacing: -0.02em;
    }
    p {
      margin: 0 0 14px;
      font-size: 13.5px;
      color: var(--text-dim);
    }
    p:last-of-type {
      margin-bottom: 0;
    }
    a {
      color: var(--accent);
      text-decoration: none;
    }
    a:hover {
      text-decoration: underline;
      text-underline-offset: 2px;
    }
    .footer {
      margin-top: 20px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 10px;
      font-size: 12px;
      color: var(--text-muted);
    }
  </style>
</head>
<body>
  <main class="wrap">
    <article class="card">
      <span class="badge">HTTP 451</span>
      <h1>Preview Suspended</h1>
      <p>This shared preview has been suspended for an Acceptable Use Policy violation.</p>
      <p>Review our <a href="https://phx.page/terms#abuse">Acceptable Use and Takedown Policy</a> or contact <a href="mailto:abuse@phx.page">abuse@phx.page</a> or <a href="mailto:abuse@phx.direct">abuse@phx.direct</a> regarding this suspension.</p>
      <footer class="footer">
        <span>phx.page</span>
        <a href="https://phx.page/terms#abuse">Policy and Appeals</a>
      </footer>
    </article>
  </main>
</body>
</html>
`;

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

function suspended451Response(request) {
  return new Response(request.method === "HEAD" ? null : SUSPENDED_451_HTML, {
    status: 451,
    statusText: "Unavailable For Legal Reasons",
    headers: {
      ...BASE_SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function serveShareRobotsTxt(request) {
  return new Response(request.method === "HEAD" ? null : SHARE_ROBOTS_TXT_BODY, {
    status: 200,
    headers: {
      ...BASE_SECURITY_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}

function isTermsPath(pathname) {
  return pathname === "/terms" || pathname === "/terms/" || pathname === "/terms.html";
}

function isPrivacyPath(pathname) {
  return pathname === "/privacy" || pathname === "/privacy/";
}

function isAbusePath(pathname) {
  return pathname === "/abuse" || pathname === "/abuse/";
}

function isPolicyHtmlPath(pathname) {
  return isTermsPath(pathname) || isPrivacyPath(pathname) || isAbusePath(pathname);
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

    // 1. Apex base host (phx.direct or www.phx.direct) serves robots.txt or redirects 301 to phx.page
    if (baseHost && (host === baseHost || host === `www.${baseHost}`)) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowedResponse();
      }
      if (pathname === "/robots.txt") {
        const apexHttpsRedirect = maybeHttpsRedirect(url);
        if (apexHttpsRedirect) {
          return apexHttpsRedirect;
        }
        return serveShareRobotsTxt(request);
      }
      let target = `${APEX_SITE_ORIGIN}/`;
      if (pathname === "/.well-known/security.txt") {
        target = SECURITY_TXT_LOCATION;
      } else if (isTermsPath(pathname)) {
        target = `${APEX_SITE_ORIGIN}/terms`;
      } else if (isPrivacyPath(pathname)) {
        target = `${APEX_SITE_ORIGIN}/privacy`;
      } else if (isAbusePath(pathname)) {
        target = `${APEX_SITE_ORIGIN}/abuse`;
      }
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
    let subdomainClusterId = null;
    if (baseHost && host.endsWith(`.${baseHost}`)) {
      const subLabel = host.slice(0, -(baseHost.length + 1));
      if (!CLUSTER_SUBDOMAIN_LABEL_RE.test(subLabel)) {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return methodNotAllowedResponse();
        }
        return notFoundResponse();
      }
      isClusterSubdomain = true;
      subdomainClusterId = subLabel;
    }

    const redirect = maybeHttpsRedirect(url);
    if (redirect) {
      return redirect;
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowedResponse();
    }

    // When CLUSTER_SUBDOMAIN_BASE_HOST is unset (staging), support legacy subdomain detection too.
    if (!baseHost && isClusterSubdomainHost(host)) {
      isClusterSubdomain = true;
      subdomainClusterId = host.split(".")[0];
    }

    const hasVmGuardParam = url.searchParams.has("__vm") || url.searchParams.has("__dbg");

    // Keep /.well-known/security.txt, /robots.txt, /terms, /privacy, and /abuse accessible
    // on valid and suspended hosts after the strict 1-level subdomain gate.
    if (pathname === "/.well-known/security.txt") {
      return new Response(null, {
        status: 301,
        headers: {
          ...BASE_SECURITY_HEADERS,
          Location: SECURITY_TXT_LOCATION,
          "Cache-Control": "public, max-age=3600",
        },
      });
    }

    if (!hasVmGuardParam) {
      if (pathname === "/robots.txt") {
        return serveShareRobotsTxt(request);
      }
      if (isPolicyHtmlPath(pathname)) {
        return serveHtmlAsset(request, env, url.origin, "/terms.html", "Terms page unavailable");
      }
    }

    // Enforce edge abuse suspension (HTTP 451) on blocked clusters and rooms.
    const abuseTargets = [];
    if (isClusterSubdomain && subdomainClusterId) {
      abuseTargets.push({ kind: "cluster", id: subdomainClusterId });
    } else if (!isClusterSubdomain) {
      const shareMatch = CLEAN_SHARE_PATH_RE.exec(pathname);
      if (shareMatch) {
        abuseTargets.push({ kind: "room", id: shareMatch[1] });
      } else if (!baseHost) {
        const clusterMatch = CLEAN_CLUSTER_PATH_RE.exec(pathname);
        if (clusterMatch) {
          abuseTargets.push({ kind: "cluster", id: clusterMatch[1] });
        }
      }
      if (
        abuseTargets.length === 0 &&
        (pathname === "/" || pathname === "/share" || pathname === "/share.html")
      ) {
        const roomQuery = (url.searchParams.get("room") || "").trim();
        if (ROOM_ID_RE.test(roomQuery)) {
          abuseTargets.push({ kind: "room", id: roomQuery });
        }
        if (!baseHost) {
          const clusterQuery = (url.searchParams.get("cluster") || "").trim();
          if (CLUSTER_SUBDOMAIN_LABEL_RE.test(clusterQuery)) {
            abuseTargets.push({ kind: "cluster", id: clusterQuery });
          }
        }
      }
    }
    for (const target of abuseTargets) {
      const blockStatus = await isAbuseBlocked(env, target.kind, target.id);
      if (blockStatus.blocked) {
        return suspended451Response(request);
      }
    }

    // Never serve share.html into an unbridged /?__vm=4000 iframe if SW has not claimed yet.
    if (hasVmGuardParam || pathname.startsWith("/__vm/")) {
      return new Response("Service worker not active yet; waiting for Live Share bridge.", {
        status: 503,
        headers: {
          ...BASE_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    // Subdomain hosts strictly reject /s/* and /c/* paths to avoid cross-cluster confusion.
    if (isClusterSubdomain && (isSharePrefixPath(pathname) || isClusterPrefixPath(pathname))) {
      return notFoundResponse();
    }

    // Retire /c/* on path-based prod hosts (live.phx.page) when subdomain hosting is active.
    if (baseHost && !isClusterSubdomain && isClusterPrefixPath(pathname)) {
      return notFoundResponse();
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
