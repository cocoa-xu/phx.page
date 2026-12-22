// ============================================================================
// Cloudflare R2 Range + Content-Negotiation + CORS + CORP Worker Entry
// Serves prefix-scoped R2 assets plus allowlisted /__pkg/ and /__git/ proxies
// ============================================================================

import {
  PKG_MAX_RESPONSE_BYTES, PKG_MAX_REDIRECTS, PKG_EXPOSE_HEADERS,
  PKG_SAFE_REQUEST_HEADERS, PKG_SAFE_RESPONSE_HEADERS,
  validatePkgRelPath, resolvePkgMirrorTarget, isImmutablePkgPath, isAllowedPkgRedirect,
} from "../../shared/pkg_mirror.js";
import {
  GIT_MAX_RESPONSE_BYTES, GIT_MAX_REDIRECTS, GIT_EXPOSE_HEADERS,
  GIT_SAFE_REQUEST_HEADERS, GIT_SAFE_RESPONSE_HEADERS,
  resolveGitMirrorTarget, isAllowedGitRedirect,
} from "../../shared/git_mirror.js";
import { proxySanitizedUpstream } from "../../shared/upstream_proxy.js";
import { baseHeaders, extractRawRequestTarget } from "./cors.js";
import { handleR2AssetRequest, parseAcceptEncoding, parseRange } from "./r2_assets.js";

export {
  validatePkgRelPath,
  resolvePkgMirrorTarget,
  resolveGitMirrorTarget,
  parseAcceptEncoding,
  parseRange,
};

function mirrorErrorResponse(error, status, corsHeaders) {
  return new Response(error, {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

async function handlePkgMirror(request, rawTarget, cors) {
  const pkgCors = {
    ...cors,
    "Access-Control-Expose-Headers": PKG_EXPOSE_HEADERS,
    "X-Content-Type-Options": "nosniff",
  };
  const resolved = resolvePkgMirrorTarget(rawTarget);
  if (!resolved.ok) return mirrorErrorResponse(resolved.error, resolved.status, pkgCors);
  const { route, relPath } = resolved;
  const immutable = isImmutablePkgPath(route.id, relPath);
  const ttl200 = immutable ? 86400 : route.id === "hex" ? 3600 : 300;
  return proxySanitizedUpstream({
    method: request.method,
    requestHeaders: request.headers,
    targetUrl: resolved.targetUrl,
    userAgent: "phx-page-pkg-mirror/1.0",
    safeRequestHeaders: PKG_SAFE_REQUEST_HEADERS,
    safeResponseHeaders: PKG_SAFE_RESPONSE_HEADERS,
    baseResponseHeaders: pkgCors,
    maxRedirects: PKG_MAX_REDIRECTS,
    maxBytes: PKG_MAX_RESPONSE_BYTES,
    ttl200,
    immutable,
    cfCache: true,
    isAllowedRedirect: (loc, curUrl) => isAllowedPkgRedirect(loc, curUrl, route),
  });
}

async function handleGitMirror(request, rawTarget, cors) {
  const gitCors = {
    ...cors,
    "Access-Control-Expose-Headers": GIT_EXPOSE_HEADERS,
    "X-Content-Type-Options": "nosniff",
  };
  const resolved = resolveGitMirrorTarget(rawTarget);
  if (!resolved.ok) return mirrorErrorResponse(resolved.error, resolved.status, gitCors);
  const ttl200 = resolved.isCommitSha ? 86400 : 120;
  return proxySanitizedUpstream({
    method: request.method,
    requestHeaders: request.headers,
    targetUrl: resolved.targetUrl,
    userAgent: "phx-page-git-mirror/1.0",
    extraUpstreamHeaders: { Accept: "*/*", "Accept-Language": "en" },
    safeRequestHeaders: GIT_SAFE_REQUEST_HEADERS,
    safeResponseHeaders: GIT_SAFE_RESPONSE_HEADERS,
    extraResponseHeaders: { "X-Phx-Git-Host": resolved.gitHost },
    baseResponseHeaders: gitCors,
    maxRedirects: GIT_MAX_REDIRECTS,
    maxBytes: GIT_MAX_RESPONSE_BYTES,
    ttl200,
    immutable: resolved.isCommitSha,
    cfCache: true,
    tooLargeMsg: "Bad Gateway (upstream archive exceeds 32 MiB limit)",
    isAllowedRedirect: (loc, curUrl) => isAllowedGitRedirect(loc, curUrl, resolved),
  });
}

export default {
  async fetch(request, env) {
    const cors = baseHeaders(request, env);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...cors, "Access-Control-Max-Age": "86400" } });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: { ...cors, Allow: "GET, HEAD, OPTIONS" } });
    }

    const rawTarget = extractRawRequestTarget(request.url);
    const url = new URL(request.url);

    // Strictly-allowlisted read-only package mirror routes /__pkg/{hex,debian,debian-security}/*
    if (
      rawTarget === "/__pkg" ||
      rawTarget.startsWith("/__pkg/") ||
      url.pathname === "/__pkg" ||
      url.pathname.startsWith("/__pkg/")
    ) {
      return handlePkgMirror(request, rawTarget, cors);
    }

    // Strictly-allowlisted read-only git archive mirror routes /__git/{github,gitlab}/*
    if (
      rawTarget === "/__git" ||
      rawTarget.startsWith("/__git/") ||
      rawTarget.startsWith("/__git?") ||
      url.pathname === "/__git" ||
      url.pathname.startsWith("/__git/")
    ) {
      return handleGitMirror(request, rawTarget, cors);
    }

    return handleR2AssetRequest(request, env, url, cors);
  },
};
