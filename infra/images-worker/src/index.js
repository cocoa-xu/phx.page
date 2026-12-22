// ============================================================================
// Cloudflare R2 Range + Content-Negotiation + CORS + CORP Worker
// Domain: https://images-staging.phx.page
// Bucket: phx-page-images (strictly scoped to staging/ prefix ONLY)
//
// Supported staging/ routes:
//   - /staging/manifest.json          (max-age=60, must-revalidate)
//   - /staging/<name>.erofs           (raw ONLY, no Content-Encoding, Range 206/416, immutable 1y)
//   - /staging/<name>.wasm            (virtual content negotiation: .wasm.br -> .wasm.gz -> .wasm)
//   - /staging/<name>.kwsnap          (virtual content negotiation: .kwsnap.zst -> .kwsnap.br -> 404)
//   - /staging/<name>.kwsnap.zst      (direct raw octet-stream fallback, Range 206/416, immutable 1y)
//   - /staging/<name>.kwsnap.br       (direct raw octet-stream fallback, Range 206/416, immutable 1y)
//
// Supported strictly-allowlisted read-only /__pkg/ mirror routes (GET/HEAD/OPTIONS only):
//   - /__pkg/hex/<path>               -> https://repo.hex.pm/<path>
//   - /__pkg/debian/<path>            -> https://deb.debian.org/debian/<path>
//   - /__pkg/debian-security/<path>   -> https://security.debian.org/debian-security/<path>
//
// Supported strictly-allowlisted read-only /__git/ archive proxy routes (GET/HEAD/OPTIONS only):
//   - /__git/github/<owner>/<repo>/tar.gz[/<ref>] -> https://codeload.github.com/<owner>/<repo>/tar.gz/<ref|HEAD>
//   - /__git/gitlab/<projectPath>/archive.tar.gz[?sha=<ref>|/<ref>] -> https://gitlab.com/api/v4/projects/<encoded>/repository/archive.tar.gz
// ============================================================================

import {
  PKG_MAX_RESPONSE_BYTES,
  PKG_MAX_REDIRECTS,
  PKG_EXPOSE_HEADERS,
  PKG_SAFE_REQUEST_HEADERS,
  PKG_SAFE_RESPONSE_HEADERS,
  validatePkgRelPath,
  resolvePkgMirrorTarget,
  isImmutablePkgPath,
  isAllowedPkgRedirect,
} from "../../shared/pkg_mirror.js";
import {
  GIT_MAX_RESPONSE_BYTES,
  GIT_MAX_REDIRECTS,
  GIT_EXPOSE_HEADERS,
  GIT_SAFE_REQUEST_HEADERS,
  GIT_SAFE_RESPONSE_HEADERS,
  resolveGitMirrorTarget,
  isAllowedGitRedirect,
} from "../../shared/git_mirror.js";
import { proxySanitizedUpstream } from "../../shared/upstream_proxy.js";

export { validatePkgRelPath, resolvePkgMirrorTarget, resolveGitMirrorTarget };

const DEFAULT_ALLOWED_ORIGINS = [
  "https://staging.phx.page",
  "https://sandbox-staging.phx.page",
  "https://live-staging.phx.page",
];

const LOCAL_DEV_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;

const MANIFEST_CACHE = "public, max-age=60, must-revalidate";
const IMMUTABLE_CACHE = "public, max-age=31536000, immutable, no-transform";

const ALLOWED_ASSET_PREFIXES = new Set(["staging", "v1"]);

function getAssetPrefix(env) {
  const raw = typeof env?.ASSET_PREFIX === "string" ? env.ASSET_PREFIX.trim() : "";
  if (!raw) return "staging";
  return ALLOWED_ASSET_PREFIXES.has(raw) ? raw : null;
}

// Strict single-segment filename rules (paired with prefix check in normalizeAssetKey)
const EROFS_FILE_RE = /^[a-z0-9][a-z0-9._-]{0,80}\.erofs$/;
const WASM_FILE_RE = /^([a-z0-9][a-z0-9._-]{0,80})\.wasm$/i;
const KWSNAP_VIRTUAL_FILE_RE = /^([a-z0-9][a-z0-9._-]{0,80})\.kwsnap$/i;
const KWSNAP_RAW_FILE_RE = /^([a-z0-9][a-z0-9._-]{0,80})\.kwsnap\.(zst|br)$/i;

function parseAllowedOrigins(env) {
  const raw = typeof env?.ALLOWED_ORIGINS === "string" ? env.ALLOWED_ORIGINS : "";
  const list = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length ? list : DEFAULT_ALLOWED_ORIGINS;
}

function baseHeaders(request, env, extraVary = null) {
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

export function parseAcceptEncoding(headerVal) {
  const weights = new Map();
  if (!headerVal) return weights;
  for (const part of String(headerVal).split(",")) {
    const segs = part
      .trim()
      .split(";")
      .map((s) => s.trim());
    const enc = segs[0]?.toLowerCase();
    if (!enc) continue;
    let q = 1;
    for (let i = 1; i < segs.length; i++) {
      const m = /^q=([0-9.]+)$/i.exec(segs[i]);
      if (m) {
        const parsed = Number(m[1]);
        if (Number.isFinite(parsed)) q = parsed;
      }
    }
    weights.set(enc, q);
  }
  return weights;
}

function acceptsEncoding(weights, enc) {
  return (weights.get(enc) || 0) > 0;
}

function getClientAcceptEncoding(request) {
  return request.cf?.clientAcceptEncoding || request.headers.get("Accept-Encoding") || "";
}

export function parseRange(rangeHeader, size) {
  if (!rangeHeader) return null;
  if (!Number.isFinite(size) || size <= 0) return "invalid";
  const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
  if (!m) return "invalid";
  let start = m[1] ? Number(m[1]) : null;
  let end = m[2] ? Number(m[2]) : null;
  if (start === null && end === null) return "invalid";
  if (start === null) {
    if (!Number.isFinite(end) || end <= 0) return "invalid";
    start = Math.max(0, size - end);
    end = size - 1;
  } else if (end === null || end >= size) {
    end = size - 1;
  }
  if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start > end || start >= size) {
    return "invalid";
  }
  return { offset: start, length: end - start + 1, start, end };
}

function etagMatches(ifNoneMatch, etag) {
  if (!ifNoneMatch || !etag) return false;
  const clean = (s) => s.trim().replace(/^W\//, "");
  const target = clean(etag);
  return String(ifNoneMatch)
    .split(",")
    .some((tag) => tag.trim() === "*" || clean(tag) === target);
}

function extractRawRequestTarget(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const schemeIdx = rawUrl.indexOf("://");
  if (schemeIdx === -1) return "";
  const pathStart = rawUrl.indexOf("/", schemeIdx + 3);
  if (pathStart === -1) return "/";
  return rawUrl.slice(pathStart);
}

async function handlePkgMirror(request, env, rawTarget, cors) {
  const pkgCors = {
    ...cors,
    "Access-Control-Expose-Headers": PKG_EXPOSE_HEADERS,
    "X-Content-Type-Options": "nosniff",
  };
  const resolved = resolvePkgMirrorTarget(rawTarget);
  if (!resolved.ok) {
    return new Response(resolved.error, {
      status: resolved.status,
      headers: {
        ...pkgCors,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }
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

async function handleGitMirror(request, env, rawTarget, cors) {
  const gitCors = {
    ...cors,
    "Access-Control-Expose-Headers": GIT_EXPOSE_HEADERS,
    "X-Content-Type-Options": "nosniff",
  };
  const resolved = resolveGitMirrorTarget(rawTarget);
  if (!resolved.ok) {
    return new Response(resolved.error, {
      status: resolved.status,
      headers: {
        ...gitCors,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }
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

function normalizeAssetKey(pathname, prefix) {
  if (typeof pathname !== "string" || !prefix) return null;
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0") || decoded.includes("\\") || decoded.includes("..")) {
    return null;
  }
  const key = decoded.replace(/^\/+/, "");
  if (!key.startsWith(`${prefix}/`)) return null;
  // Must be exactly two path segments: <prefix>/<filename>
  const parts = key.split("/");
  if (parts.length !== 2 || parts[0] !== prefix || !parts[1] || parts[1].startsWith(".")) return null;
  return { key, filename: parts[1] };
}

async function serveRawObject(request, env, key, { contentType, cacheControl, allowRange, headersBase }) {
  const isHead = request.method === "HEAD";
  const ifNoneMatch = request.headers.get("If-None-Match");

  if (isHead) {
    const head = await env.IMAGES_BUCKET.head(key);
    if (!head) return new Response("Not Found", { status: 404, headers: headersBase });
    const headers = {
      ...headersBase,
      "Content-Type": contentType,
      "Content-Length": String(head.size),
      ...(allowRange ? { "Accept-Ranges": "bytes" } : {}),
      ETag: head.httpEtag,
      "Cache-Control": cacheControl,
    };
    if (etagMatches(ifNoneMatch, head.httpEtag)) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(null, { status: 200, headers });
  }

  const rangeHeader = allowRange ? request.headers.get("Range") : null;
  if (rangeHeader) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const head = await env.IMAGES_BUCKET.head(key);
      if (!head) return new Response("Not Found", { status: 404, headers: headersBase });

      // RFC 9110: evaluate If-None-Match BEFORE Range so conditional GETs return 304 instead of 206.
      if (etagMatches(ifNoneMatch, head.httpEtag)) {
        return new Response(null, {
          status: 304,
          headers: {
            ...headersBase,
            "Content-Type": contentType,
            "Content-Length": String(head.size),
            "Accept-Ranges": "bytes",
            ETag: head.httpEtag,
            "Cache-Control": cacheControl,
          },
        });
      }

      const parsed = parseRange(rangeHeader, head.size);
      if (parsed === "invalid") {
        return new Response("Range Not Satisfiable", {
          status: 416,
          headers: {
            ...headersBase,
            "Content-Range": `bytes */${head.size}`,
            "Accept-Ranges": "bytes",
          },
        });
      }

      const expectedEtag = head.etag || head.httpEtag;
      const obj = await env.IMAGES_BUCKET.get(key, {
        range: { offset: parsed.offset, length: parsed.length },
        ...(expectedEtag ? { onlyIf: { etagMatches: expectedEtag } } : {}),
      });
      if (!obj) return new Response("Not Found", { status: 404, headers: headersBase });

      const etagChanged =
        obj.body == null ||
        (head.etag && obj.etag && obj.etag !== head.etag) ||
        (head.httpEtag && obj.httpEtag && obj.httpEtag !== head.httpEtag) ||
        (typeof obj.size === "number" && obj.size !== head.size);
      if (etagChanged) {
        try {
          await obj.body?.cancel?.();
        } catch {}
        if (attempt === 0) continue;
        return new Response("Precondition Failed", {
          status: 412,
          headers: headersBase,
        });
      }

      return new Response(obj.body, {
        status: 206,
        headers: {
          ...headersBase,
          "Content-Type": contentType,
          "Content-Length": String(parsed.length),
          "Content-Range": `bytes ${parsed.start}-${parsed.end}/${head.size}`,
          "Accept-Ranges": "bytes",
          ETag: obj.httpEtag || head.httpEtag,
          "Cache-Control": cacheControl,
        },
      });
    }
  }

  const obj = await env.IMAGES_BUCKET.get(key);
  if (!obj) return new Response("Not Found", { status: 404, headers: headersBase });
  const headers = {
    ...headersBase,
    "Content-Type": contentType,
    "Content-Length": String(obj.size),
    ...(allowRange ? { "Accept-Ranges": "bytes" } : {}),
    ETag: obj.httpEtag,
    "Cache-Control": cacheControl,
  };
  if (etagMatches(ifNoneMatch, obj.httpEtag)) {
    try {
      await obj.body?.cancel?.();
    } catch {}
    return new Response(null, { status: 304, headers });
  }
  return new Response(obj.body, { status: 200, headers });
}

async function servePrecompressedCandidate(request, env, r2Key, { contentType, contentEncoding, cacheControl, headersBase }) {
  const isHead = request.method === "HEAD";
  const ifNoneMatch = request.headers.get("If-None-Match");

  if (isHead) {
    const head = await env.IMAGES_BUCKET.head(r2Key);
    if (!head) return null;
    const headers = {
      ...headersBase,
      "Content-Type": contentType,
      "Content-Encoding": contentEncoding,
      "Content-Length": String(head.size),
      ETag: head.httpEtag,
      "Cache-Control": cacheControl,
    };
    if (etagMatches(ifNoneMatch, head.httpEtag)) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(null, { status: 200, headers });
  }

  const obj = await env.IMAGES_BUCKET.get(r2Key);
  if (!obj) return null;
  const headers = {
    ...headersBase,
    "Content-Type": contentType,
    "Content-Encoding": contentEncoding,
    "Content-Length": String(obj.size),
    ETag: obj.httpEtag,
    "Cache-Control": cacheControl,
  };
  if (etagMatches(ifNoneMatch, obj.httpEtag)) {
    try {
      await obj.body?.cancel?.();
    } catch {}
    return new Response(null, { status: 304, headers });
  }
  return new Response(obj.body, {
    status: 200,
    headers,
    encodeBody: "manual",
  });
}

export default {
  async fetch(request, env) {
    const cors = baseHeaders(request, env);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { ...cors, "Access-Control-Max-Age": "86400" },
      });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...cors, Allow: "GET, HEAD, OPTIONS" },
      });
    }

    const rawTarget = extractRawRequestTarget(request.url);
    const url = new URL(request.url);

    // Strictly-allowlisted read-only package mirror routes (/__pkg/{hex,debian,debian-security}/*)
    if (
      rawTarget === "/__pkg" ||
      rawTarget.startsWith("/__pkg/") ||
      url.pathname === "/__pkg" ||
      url.pathname.startsWith("/__pkg/")
    ) {
      return handlePkgMirror(request, env, rawTarget, cors);
    }

    // Strictly-allowlisted read-only git archive mirror routes (/__git/{github,gitlab}/*)
    if (
      rawTarget === "/__git" ||
      rawTarget.startsWith("/__git/") ||
      rawTarget.startsWith("/__git?") ||
      url.pathname === "/__git" ||
      url.pathname.startsWith("/__git/")
    ) {
      return handleGitMirror(request, env, rawTarget, cors);
    }

    const assetPrefix = getAssetPrefix(env);
    const parsedKey = normalizeAssetKey(url.pathname, assetPrefix);
    if (!parsedKey) {
      return new Response("Not Found", { status: 404, headers: cors });
    }
    const { key, filename } = parsedKey;

    // 1. <prefix>/manifest.json
    if (filename === "manifest.json") {
      return serveRawObject(request, env, key, {
        contentType: "application/json; charset=utf-8",
        cacheControl: MANIFEST_CACHE,
        allowRange: false,
        headersBase: cors,
      });
    }

    // 2. <prefix>/<name>.erofs — raw bytes ONLY, NO Content-Encoding, full Range 206/416
    if (EROFS_FILE_RE.test(filename)) {
      return serveRawObject(request, env, key, {
        contentType: "application/octet-stream",
        cacheControl: IMMUTABLE_CACHE,
        allowRange: true,
        headersBase: cors,
      });
    }

    // 3. <prefix>/<name>.wasm — virtual content negotiation (.wasm.br -> .wasm.gz -> raw .wasm)
    if (WASM_FILE_RE.test(filename)) {
      const negHeaders = baseHeaders(request, env, "Accept-Encoding");
      const hasRange = Boolean(request.headers.get("Range"));
      if (!hasRange) {
        const acceptEnc = parseAcceptEncoding(getClientAcceptEncoding(request));
        const brQ = acceptEnc.get("br") || 0;
        const gzQ = acceptEnc.get("gzip") || 0;
        const candidates = [];
        if (brQ > 0 && brQ >= gzQ) {
          candidates.push({ r2Key: `${key}.br`, encoding: "br" });
          if (gzQ > 0) candidates.push({ r2Key: `${key}.gz`, encoding: "gzip" });
        } else {
          if (gzQ > 0) candidates.push({ r2Key: `${key}.gz`, encoding: "gzip" });
          if (brQ > 0) candidates.push({ r2Key: `${key}.br`, encoding: "br" });
        }

        for (const cand of candidates) {
          const resp = await servePrecompressedCandidate(request, env, cand.r2Key, {
            contentType: "application/wasm",
            contentEncoding: cand.encoding,
            cacheControl: IMMUTABLE_CACHE,
            headersBase: negHeaders,
          });
          if (resp) return resp;
        }
      }

      return serveRawObject(request, env, key, {
        contentType: "application/wasm",
        cacheControl: IMMUTABLE_CACHE,
        allowRange: true,
        headersBase: negHeaders,
      });
    }

    // 4. <prefix>/<name>.kwsnap — virtual content negotiation (.kwsnap.zst -> .kwsnap.br -> 404)
    if (KWSNAP_VIRTUAL_FILE_RE.test(filename)) {
      const negHeaders = baseHeaders(request, env, "Accept-Encoding");
      const acceptEnc = parseAcceptEncoding(getClientAcceptEncoding(request));

      if (acceptsEncoding(acceptEnc, "zstd")) {
        const resp = await servePrecompressedCandidate(request, env, `${key}.zst`, {
          contentType: "application/octet-stream",
          contentEncoding: "zstd",
          cacheControl: IMMUTABLE_CACHE,
          headersBase: negHeaders,
        });
        if (resp) return resp;
      }

      if (acceptsEncoding(acceptEnc, "br")) {
        const resp = await servePrecompressedCandidate(request, env, `${key}.br`, {
          contentType: "application/octet-stream",
          contentEncoding: "br",
          cacheControl: IMMUTABLE_CACHE,
          headersBase: negHeaders,
        });
        if (resp) return resp;
      }

      // Neither zstd nor br accepted (or missing in R2): return 404 so client cleanly falls back to Tier 3 .kwsnap.zst
      return new Response("Not Found", { status: 404, headers: negHeaders });
    }

    // 5. <prefix>/<name>.kwsnap.zst and <prefix>/<name>.kwsnap.br — raw octet-stream Tier 3 fallback
    if (KWSNAP_RAW_FILE_RE.test(filename)) {
      return serveRawObject(request, env, key, {
        contentType: "application/octet-stream",
        cacheControl: IMMUTABLE_CACHE,
        allowRange: true,
        headersBase: cors,
      });
    }

    return new Response("Not Found", { status: 404, headers: cors });
  },
};
