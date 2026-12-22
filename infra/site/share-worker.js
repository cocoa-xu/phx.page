// phx.page Live Share and Cluster Subdomain Viewer Worker.
// Serves /s/<roomId>, <clusterId>.phx.direct, and /c/<clusterId> (staging)
// with HTTP 200 OK directly from env.ASSETS while enforcing abuse blocklists
// (HTTP 451), per-site robots.txt, and RFC 9116 security.txt redirects.
import {
  CLUSTER_ID_RE,
  ROOM_ID_RE,
  parseClusterSubdomainBaseHost,
  isClusterSubdomainHost,
} from "../../public/__phx/cluster/core/jcs_and_ids.js";
import { isAbuseBlocked as _isAbuseBlocked } from "../shared/abuse.js";
import {
  SHARE_BASE_SECURITY_HEADERS as BASE_SECURITY_HEADERS,
  maybeHttpsRedirect,
  isTermsPath,
  isPrivacyPath,
  isAbusePath,
  isPolicyHtmlPath,
  hasVmGuardTarget,
  notFoundResponse as _notFoundResponse,
  methodNotAllowedResponse as _methodNotAllowedResponse,
  vmGuard503Response,
} from "../shared/site_http.js";
import { SUSPENDED_451_HTML } from "./templates/suspended_451.js";

export { parseClusterSubdomainBaseHost, isClusterSubdomainHost };
export const CLEAN_SHARE_PATH_RE = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/;
export const CLEAN_CLUSTER_PATH_RE = /^\/c\/([a-z2-7]{26})\/?$/;

const APEX_SITE_ORIGIN = "https://phx.page";
const SECURITY_TXT_LOCATION = `${APEX_SITE_ORIGIN}/.well-known/security.txt`;
const SHARE_ROBOTS_TXT_BODY = "User-agent: *\nDisallow: /\n";

export function isAbuseBlocked(env, kind, id) {
  return _isAbuseBlocked(env, kind, id, {
    allowedKinds: ["cluster", "room"],
    logPrefix: "[share-worker]",
  });
}

const notFoundResponse = () => _notFoundResponse(BASE_SECURITY_HEADERS);
const methodNotAllowedResponse = () => _methodNotAllowedResponse(BASE_SECURITY_HEADERS);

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

const isSharePrefixPath = (p) => p === "/s" || p.startsWith("/s/");
const isClusterPrefixPath = (p) => p === "/c" || p.startsWith("/c/");

function applySecurityHeaders(headers, { noCache = false } = {}) {
  for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  if (noCache) headers.set("Cache-Control", "no-cache");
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

  return new Response(request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body, {
    status: assetRes.status,
    headers,
  });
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

    if (hasBaseHostConfig && !baseHost) return notFoundResponse();

    if (!host || host.endsWith(".")) {
      return request.method !== "GET" && request.method !== "HEAD"
        ? methodNotAllowedResponse()
        : notFoundResponse();
    }

    // 1. Apex base host (phx.direct or www.phx.direct) serves robots.txt or 301 redirects to phx.page
    if (baseHost && (host === baseHost || host === `www.${baseHost}`)) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowedResponse();
      }
      if (pathname === "/robots.txt") {
        const apexHttpsRedirect = maybeHttpsRedirect(url);
        if (apexHttpsRedirect) return apexHttpsRedirect;
        return serveShareRobotsTxt(request);
      }
      let target = `${APEX_SITE_ORIGIN}/`;
      if (pathname === "/.well-known/security.txt") target = SECURITY_TXT_LOCATION;
      else if (isTermsPath(pathname)) target = `${APEX_SITE_ORIGIN}/terms`;
      else if (isPrivacyPath(pathname)) target = `${APEX_SITE_ORIGIN}/privacy`;
      else if (isAbusePath(pathname)) target = `${APEX_SITE_ORIGIN}/abuse`;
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
      if (!CLUSTER_ID_RE.test(subLabel)) {
        return request.method !== "GET" && request.method !== "HEAD"
          ? methodNotAllowedResponse()
          : notFoundResponse();
      }
      isClusterSubdomain = true;
      subdomainClusterId = subLabel;
    }

    const redirect = maybeHttpsRedirect(url);
    if (redirect) return redirect;
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowedResponse();
    }

    if (!baseHost && isClusterSubdomainHost(host)) {
      isClusterSubdomain = true;
      subdomainClusterId = host.split(".")[0];
    }

    const hasVmParam = url.searchParams.has("__vm") || url.searchParams.has("__dbg");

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

    if (!hasVmParam) {
      if (pathname === "/robots.txt") return serveShareRobotsTxt(request);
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
        if (clusterMatch) abuseTargets.push({ kind: "cluster", id: clusterMatch[1] });
      }
      if (
        abuseTargets.length === 0 &&
        (pathname === "/" || pathname === "/share" || pathname === "/share.html")
      ) {
        const roomQuery = (url.searchParams.get("room") || "").trim();
        if (ROOM_ID_RE.test(roomQuery)) abuseTargets.push({ kind: "room", id: roomQuery });
        if (!baseHost) {
          const clusterQuery = (url.searchParams.get("cluster") || "").trim();
          if (CLUSTER_ID_RE.test(clusterQuery)) {
            abuseTargets.push({ kind: "cluster", id: clusterQuery });
          }
        }
      }
    }
    for (const target of abuseTargets) {
      const blockStatus = await isAbuseBlocked(env, target.kind, target.id);
      if (blockStatus.blocked) return suspended451Response(request);
    }

    if (hasVmGuardTarget(url)) {
      return vmGuard503Response(
        request,
        BASE_SECURITY_HEADERS,
        "Service worker not active yet; waiting for Live Share bridge."
      );
    }

    if (isClusterSubdomain && (isSharePrefixPath(pathname) || isClusterPrefixPath(pathname))) {
      return notFoundResponse();
    }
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
    if (assetRes.status === 404) return notFoundResponse();

    const headers = new Headers(assetRes.headers);
    applySecurityHeaders(headers, {
      noCache: pathname === "/sw.js" || pathname === "/runtime_config.js",
    });
    if (pathname === "/og-image.png") {
      headers.set("Cross-Origin-Resource-Policy", "cross-origin");
      headers.set("Cache-Control", "public, max-age=86400");
    }
    return new Response(
      request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body,
      { status: assetRes.status, headers }
    );
  },
};
