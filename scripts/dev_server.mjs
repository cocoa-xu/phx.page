import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import {
  CLUSTER_ID_RE,
  ENROLL_ID_RE,
  handleRoomAlarm,
  handleRoomClose,
  handleRoomFetch,
  handleRoomMessage,
} from "../infra/signal-worker/src/protocol.js";

const brotliCompressAsync = promisify(zlib.brotliCompress);
const gzipAsync = promisify(zlib.gzip);

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pubDir = path.join(rootDir, "public");
const pocDistDir = path.join(rootDir, "dist");
const sharedDistrosDir = process.env.DISTRO_DIR || path.join(rootDir, "distros");
const unkernelDir =
  process.env.UNKERNEL_DIR ||
  (fs.existsSync(path.join(rootDir, "node_modules/unkernel"))
    ? path.join(rootDir, "node_modules/unkernel")
    : path.resolve(rootDir, "../unkernel"));
const unkernelDistDir = path.join(unkernelDir, "dist");
const port = Number(process.env.PORT || 8080);
const host = process.env.HOST || "127.0.0.1";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".wasm": "application/wasm",
  ".erofs": "application/octet-stream",
  ".kwsnap": "application/octet-stream",
  ".kwsnap3": "application/octet-stream",
  ".zst": "application/zstd",
};

const COMPRESSIBLE_EXTS = new Set([".js", ".mjs", ".css", ".html", ".json", ".wasm", ".svg"]);
const MIN_COMPRESS_BYTES = 512;
const MAX_COMPRESS_BYTES = 20 * 1024 * 1024;
const COMPRESS_CACHE_MAX_ENTRIES = 64;
const COMPRESS_CACHE_MAX_BYTES = 64 * 1024 * 1024;

// Strictly-allowlisted read-only package mirror routes (matches infra/images-worker/src/index.js)
const PKG_MAX_PATH_LEN = 512;
const PKG_MAX_RESPONSE_BYTES = 64 * 1024 * 1024; // 64 MiB
const PKG_TIMEOUT_MS = 45000;
const PKG_MAX_REDIRECTS = 3;
const PKG_REL_PATH_RE = /^[A-Za-z0-9._~/+%-]+$/;
const PKG_LOCAL_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;
const PKG_EXPOSE_HEADERS =
  "Content-Range, Content-Length, Accept-Ranges, ETag, Last-Modified, X-Hex-Freshness, Content-Encoding";

const PKG_MIRROR_ROUTES = Object.freeze([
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

const PKG_SAFE_REQUEST_HEADERS = Object.freeze([
  ["if-none-match", "If-None-Match"],
  ["if-modified-since", "If-Modified-Since"],
  ["range", "Range"],
]);

const PKG_SAFE_RESPONSE_HEADERS = Object.freeze([
  ["content-type", "Content-Type"],
  ["etag", "ETag"],
  ["last-modified", "Last-Modified"],
  ["content-range", "Content-Range"],
  ["accept-ranges", "Accept-Ranges"],
  ["x-hex-freshness", "X-Hex-Freshness"],
]);

// In-memory LRU cache: `${filePath}|${encoding}|${mtimeMs}|${size}` -> Buffer
const compressCache = new Map();
const compressInFlight = new Map();
let compressCacheBytes = 0;

function makeCompressKey(filePath, stat, encoding) {
  return `${filePath}|${encoding}|${Math.trunc(stat.mtimeMs)}|${stat.size}`;
}

async function getCompressedCached(filePath, stat, encoding) {
  const key = makeCompressKey(filePath, stat, encoding);
  const hit = compressCache.get(key);
  if (hit) {
    compressCache.delete(key);
    compressCache.set(key, hit);
    return hit;
  }

  const inflight = compressInFlight.get(key);
  if (inflight) return inflight;

  const job = (async () => {
    const raw = await fs.promises.readFile(filePath);
    const compressed =
      encoding === "br"
        ? await brotliCompressAsync(raw, {
            params: {
              [zlib.constants.BROTLI_PARAM_QUALITY]: 4,
              [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.byteLength,
            },
          })
        : await gzipAsync(raw, { level: 6 });

    if (!compressCache.has(key)) {
      compressCache.set(key, compressed);
      compressCacheBytes += compressed.byteLength;
      while (
        compressCache.size > COMPRESS_CACHE_MAX_ENTRIES ||
        compressCacheBytes > COMPRESS_CACHE_MAX_BYTES
      ) {
        const oldestKey = compressCache.keys().next().value;
        if (!oldestKey) break;
        const oldestBuf = compressCache.get(oldestKey);
        compressCache.delete(oldestKey);
        compressCacheBytes -= oldestBuf.byteLength;
      }
    }
    return compressed;
  })();

  compressInFlight.set(key, job);
  try {
    return await job;
  } finally {
    compressInFlight.delete(key);
  }
}

function getRealBase(baseDir) {
  try {
    return fs.realpathSync(baseDir);
  } catch {
    return path.resolve(baseDir);
  }
}

function isWithinBase(target, baseReal) {
  return target === baseReal || target.startsWith(baseReal + path.sep);
}

function hasDotSegment(p) {
  const normalized = String(p || "").replace(/\\/g, "/");
  for (const seg of normalized.split("/")) {
    if (seg.startsWith(".")) return true;
  }
  return false;
}

function resolveSafe(baseDir, rel) {
  const relStr = String(rel || "");
  if (relStr.includes("\0")) return null;
  if (hasDotSegment(relStr)) return null;

  const baseReal = getRealBase(baseDir);
  const resolved = path.resolve(baseReal, relStr.replace(/^\/+/, ""));
  if (!isWithinBase(resolved, baseReal)) {
    return null;
  }
  if (hasDotSegment(path.relative(baseReal, resolved))) {
    return null;
  }

  // Verify symlink containment via realpathSync (or deepest existing ancestor for virtual routes)
  try {
    if (fs.existsSync(resolved)) {
      const real = fs.realpathSync(resolved);
      if (!isWithinBase(real, baseReal) || hasDotSegment(path.relative(baseReal, real))) {
        return null;
      }
      return real;
    }
    let anc = path.dirname(resolved);
    while (anc && anc !== path.dirname(anc)) {
      if (fs.existsSync(anc)) {
        const realAnc = fs.realpathSync(anc);
        if (!isWithinBase(realAnc, baseReal) || hasDotSegment(path.relative(baseReal, realAnc))) {
          return null;
        }
        return resolved;
      }
      anc = path.dirname(anc);
    }
  } catch {
    return null;
  }
  return null;
}

function statFileIfExists(p, baseDir = null) {
  try {
    if (!p || String(p).includes("\0")) return null;
    if (!fs.existsSync(p)) return null;
    if (baseDir) {
      const baseReal = getRealBase(baseDir);
      const real = fs.realpathSync(p);
      if (!isWithinBase(real, baseReal) || hasDotSegment(path.relative(baseReal, real))) {
        return null;
      }
    }
    const st = fs.statSync(p);
    return st.isFile() ? st : null;
  } catch {
    return null;
  }
}

function parseAcceptEncoding(headerVal) {
  const weights = new Map();
  if (!headerVal) return weights;
  for (const part of String(headerVal).split(",")) {
    const segs = part.trim().split(";").map((s) => s.trim());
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
  if (weights.has(enc)) return weights.get(enc) > 0;
  return false;
}

function pickTextEncoding(weights) {
  const brQ = weights.get("br") || 0;
  const gzQ = weights.get("gzip") || 0;
  if (brQ > 0 && brQ >= gzQ) return "br";
  if (gzQ > 0) return "gzip";
  if (brQ > 0) return "br";
  return null;
}

function makeEtag(stat, suffix = "") {
  const base = `${stat.size.toString(16)}-${Math.trunc(stat.mtimeMs).toString(16)}`;
  return suffix ? `W/"${base}-${suffix}"` : `W/"${base}"`;
}

function etagMatches(ifNoneMatch, etag) {
  if (!ifNoneMatch) return false;
  const clean = (s) => s.trim().replace(/^W\//, "");
  const target = clean(etag);
  return String(ifNoneMatch)
    .split(",")
    .some((tag) => tag.trim() === "*" || clean(tag) === target);
}

function securityHeaders() {
  return {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "SAMEORIGIN",
    "Content-Security-Policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
  };
}

function pkgMirrorBaseHeaders(req) {
  const origin = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
  const corsHeaders =
    origin && PKG_LOCAL_ORIGIN_RE.test(origin)
      ? {
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": "Range, Cache-Control, Pragma, If-None-Match, If-Modified-Since",
          "Access-Control-Expose-Headers": PKG_EXPOSE_HEADERS,
          Vary: "Origin",
        }
      : {
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": "Range, Cache-Control, Pragma, If-None-Match, If-Modified-Since",
          "Access-Control-Expose-Headers": PKG_EXPOSE_HEADERS,
        };
  return {
    ...securityHeaders(),
    ...corsHeaders,
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Robots-Tag": "noindex, nofollow",
  };
}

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

function validatePkgRelPath(relPath) {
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

function resolvePkgMirrorTarget(rawTarget) {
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

function isAllowedPkgRedirect(location, currentUrl, route) {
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

function isImmutablePkgPath(routeId, relPath) {
  if (routeId === "hex") {
    return relPath.startsWith("tarballs/") && relPath.endsWith(".tar");
  }
  return (
    (relPath.startsWith("pool/") && relPath.endsWith(".deb")) ||
    relPath.includes("/by-hash/")
  );
}

async function handlePkgMirrorProxy(req, res, rawTarget) {
  const baseHdrs = pkgMirrorBaseHeaders(req);

  if (req.method === "OPTIONS") {
    res.writeHead(204, { ...baseHdrs, "Access-Control-Max-Age": "86400" });
    res.end();
    return;
  }

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, {
      ...baseHdrs,
      Allow: "GET, HEAD, OPTIONS",
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end("Method Not Allowed");
    return;
  }

  const resolved = resolvePkgMirrorTarget(rawTarget);
  if (!resolved.ok) {
    res.writeHead(resolved.status, {
      ...baseHdrs,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(req.method === "HEAD" ? undefined : resolved.error);
    return;
  }

  const { route, relPath } = resolved;
  const immutable = isImmutablePkgPath(route.id, relPath);
  const ttl200 = immutable ? 86400 : route.id === "hex" ? 3600 : 300;

  // Strictly sanitized upstream headers (NEVER forward Cookie, Authorization, Origin, Referer, X-Forwarded-*)
  const upstreamHeaders = new Headers();
  upstreamHeaders.set("Accept-Encoding", "identity");
  upstreamHeaders.set("User-Agent", "phx-page-pkg-mirror/1.0");
  for (const [srcLower, dstName] of PKG_SAFE_REQUEST_HEADERS) {
    const rawVal = req.headers[srcLower];
    const val = Array.isArray(rawVal) ? rawVal.join(", ") : rawVal;
    if (typeof val === "string" && val.length > 0 && !/[\r\n\0]/.test(val)) {
      upstreamHeaders.set(dstName, val);
    }
  }

  const ac = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ac.abort();
  }, PKG_TIMEOUT_MS);
  const onAbort = () => {
    if (!res.writableEnded) ac.abort();
  };
  req.on("aborted", onAbort);
  res.on("close", onAbort);

  let upstream = null;
  let reader = null;
  try {
    let currentUrl = resolved.targetUrl;
    for (let hop = 0; hop <= PKG_MAX_REDIRECTS; hop++) {
      upstream = await fetch(currentUrl.href, {
        method: req.method,
        headers: upstreamHeaders,
        redirect: "manual",
        signal: ac.signal,
      });

      if (
        upstream.status === 301 ||
        upstream.status === 302 ||
        upstream.status === 303 ||
        upstream.status === 307 ||
        upstream.status === 308
      ) {
        const loc = upstream.headers.get("location");
        try {
          await upstream.body?.cancel?.();
        } catch {}
        if (hop >= PKG_MAX_REDIRECTS) {
          if (res.destroyed) return;
          res.writeHead(502, {
            ...baseHdrs,
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(req.method === "HEAD" ? undefined : "Bad Gateway: Too many upstream redirects");
          return;
        }
        const nextUrl = isAllowedPkgRedirect(loc, currentUrl, route);
        if (!nextUrl) {
          if (res.destroyed) return;
          res.writeHead(502, {
            ...baseHdrs,
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(req.method === "HEAD" ? undefined : "Bad Gateway: Disallowed upstream redirect");
          return;
        }
        currentUrl = nextUrl;
        continue;
      }

      break;
    }

    const upstreamEncoding = upstream.headers.get("content-encoding");
    const rawCl = upstream.headers.get("content-length");
    let knownLen = null;
    if (!upstreamEncoding && rawCl !== null && /^\d+$/.test(rawCl.trim())) {
      const parsedLen = Number(rawCl.trim());
      if (Number.isSafeInteger(parsedLen) && parsedLen >= 0) {
        knownLen = parsedLen;
      }
    }

    if (knownLen !== null && knownLen > PKG_MAX_RESPONSE_BYTES) {
      try {
        await upstream.body?.cancel?.();
      } catch {}
      if (res.destroyed) return;
      res.writeHead(502, {
        ...baseHdrs,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? undefined : "Bad Gateway: Upstream response exceeds size limit");
      return;
    }

    const outHeaders = { ...baseHdrs };
    for (const [srcName, dstName] of PKG_SAFE_RESPONSE_HEADERS) {
      const val = upstream.headers.get(srcName);
      if (val !== null) {
        outHeaders[dstName] = val.replace(/[\r\n\0]+/g, " ");
      }
    }
    if (knownLen !== null) {
      outHeaders["Content-Length"] = String(knownLen);
    }

    if (upstream.status >= 200 && upstream.status < 300) {
      outHeaders["Cache-Control"] = immutable
        ? "public, max-age=86400, immutable, no-transform"
        : `public, max-age=${ttl200}, no-transform`;
    } else if (upstream.status === 304) {
      outHeaders["Cache-Control"] = `public, max-age=${ttl200}, no-transform`;
    } else if (upstream.status === 404) {
      outHeaders["Cache-Control"] = "public, max-age=60, no-transform";
    } else {
      outHeaders["Cache-Control"] = "no-store";
    }

    const noBody =
      req.method === "HEAD" ||
      upstream.status === 204 ||
      upstream.status === 205 ||
      upstream.status === 304 ||
      (upstream.status >= 100 && upstream.status < 200);

    if (res.destroyed) {
      try {
        await upstream.body?.cancel?.();
      } catch {}
      return;
    }
    res.writeHead(upstream.status, outHeaders);
    if (noBody || !upstream.body) {
      try {
        await upstream.body?.cancel?.();
      } catch {}
      res.end();
      return;
    }

    reader = upstream.body.getReader();
    let totalBytes = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || !value.byteLength) continue;
      totalBytes += value.byteLength;
      if (totalBytes > PKG_MAX_RESPONSE_BYTES) {
        ac.abort();
        res.destroy();
        return;
      }
      if (!res.write(value)) {
        await new Promise((resolve) => {
          const doneWait = () => {
            res.off("drain", doneWait);
            res.off("close", doneWait);
            res.off("error", doneWait);
            resolve();
          };
          res.once("drain", doneWait);
          res.once("close", doneWait);
          res.once("error", doneWait);
        });
        if (res.destroyed || ac.signal.aborted) return;
      }
    }
    if (!res.writableEnded) res.end();
  } catch {
    if (res.destroyed) {
      // Client already disconnected; do not write to destroyed response
    } else if (!res.headersSent) {
      const status = timedOut ? 504 : 502;
      res.writeHead(status, {
        ...baseHdrs,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? undefined : timedOut ? "Gateway Timeout" : "Bad Gateway");
    } else if (!res.writableEnded) {
      res.destroy();
    }
  } finally {
    clearTimeout(timer);
    req.off("aborted", onAbort);
    res.off("close", onAbort);
    try {
      await reader?.cancel?.();
    } catch {}
    try {
      reader?.releaseLock?.();
    } catch {}
  }
}

// ============================================================================
// Strictly-allowlisted read-only /__git/ archive proxy (matches infra/images-worker/src/index.js)
// ============================================================================
const GIT_MAX_PATH_LEN = 512;
const GIT_MAX_RESPONSE_BYTES = 32 * 1024 * 1024; // 32 MiB
const GIT_TIMEOUT_MS = 45000;
const GIT_MAX_REDIRECTS = 2;
const GIT_COMMIT_SHA_RE = /^[0-9a-f]{40}$/i;
const GIT_OWNER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const GIT_REPO_SEG_RE = /^[A-Za-z0-9._-]{1,100}$/;
const GIT_REF_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;
const GIT_EXPOSE_HEADERS = "Content-Length, Content-Type, ETag, X-Phx-Git-Host";

const GIT_SAFE_REQUEST_HEADERS = Object.freeze([
  ["if-none-match", "If-None-Match"],
  ["if-modified-since", "If-Modified-Since"],
]);

const GIT_SAFE_RESPONSE_HEADERS = Object.freeze([
  ["content-type", "Content-Type"],
  ["etag", "ETag"],
  ["last-modified", "Last-Modified"],
]);

function gitMirrorBaseHeaders(req) {
  const origin = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
  const corsHeaders =
    origin && PKG_LOCAL_ORIGIN_RE.test(origin)
      ? {
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": "Cache-Control, Pragma, If-None-Match, If-Modified-Since",
          "Access-Control-Expose-Headers": GIT_EXPOSE_HEADERS,
          Vary: "Origin",
        }
      : {
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": "Cache-Control, Pragma, If-None-Match, If-Modified-Since",
          "Access-Control-Expose-Headers": GIT_EXPOSE_HEADERS,
        };
  return {
    ...securityHeaders(),
    ...corsHeaders,
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Robots-Tag": "noindex, nofollow",
  };
}

function validateGitRef(ref) {
  if (typeof ref !== "string" || !ref || ref.length > 200) {
    return { ok: false, error: "Invalid git ref" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(ref) ||
    /\s/.test(ref) ||
    ref.startsWith("/") ||
    ref.endsWith("/") ||
    ref.startsWith("-") ||
    ref.includes("//") ||
    ref.includes("..") ||
    ref.includes("\\") ||
    ref.includes("?") ||
    ref.includes("#") ||
    ref.includes("@") ||
    ref.includes("%") ||
    ref.includes(":")
  ) {
    return { ok: false, error: "Invalid git ref" };
  }
  const segs = ref.split("/");
  if (segs.length === 0 || segs.length > 10) {
    return { ok: false, error: "Invalid git ref" };
  }
  for (const seg of segs) {
    if (!seg || seg === "." || seg === ".." || !GIT_REF_SEG_RE.test(seg) || seg.includes("..")) {
      return { ok: false, error: "Invalid git ref segment" };
    }
  }
  return { ok: true, ref, segments: segs };
}

function decodeGitQuerySha(rawQuery) {
  const m = /^sha=([A-Za-z0-9._/%-]{1,256})$/.exec(rawQuery);
  if (!m) {
    return { ok: false, error: "Invalid git query parameter" };
  }
  const rawVal = m[1];
  if (/%(?![0-9A-Fa-f]{2})/.test(rawVal)) {
    return { ok: false, error: "Malformed percent-encoding in sha parameter" };
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawVal);
  } catch {
    return { ok: false, error: "Malformed percent-encoding in sha parameter" };
  }
  if (decoded.includes("%")) {
    return { ok: false, error: "Double-encoded sha parameter is not allowed" };
  }
  return validateGitRef(decoded);
}

function resolveGitMirrorTarget(rawTarget) {
  if (typeof rawTarget !== "string" || !rawTarget.startsWith("/__git/")) {
    return { ok: false, status: 404, error: "Not Found" };
  }
  if (rawTarget.length > GIT_MAX_PATH_LEN) {
    return { ok: false, status: 400, error: "Path exceeds maximum length" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(rawTarget) ||
    /\s/.test(rawTarget) ||
    rawTarget.includes("\\") ||
    rawTarget.includes("#") ||
    rawTarget.includes("@") ||
    rawTarget.includes("..") ||
    rawTarget.includes("//")
  ) {
    return { ok: false, status: 400, error: "Invalid git archive path" };
  }

  const qIdx = rawTarget.indexOf("?");
  const rawPath = qIdx === -1 ? rawTarget : rawTarget.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? "" : rawTarget.slice(qIdx + 1);
  if (rawQuery.includes("?")) {
    return { ok: false, status: 400, error: "Invalid git query string" };
  }
  if (rawPath.includes("%") || rawPath.includes(":")) {
    return { ok: false, status: 400, error: "Disallowed characters in git archive path" };
  }

  if (rawPath.startsWith("/__git/github/")) {
    if (rawQuery !== "") {
      return { ok: false, status: 400, error: "Query parameters are not allowed on GitHub routes" };
    }
    const rest = rawPath.slice("/__git/github/".length);
    if (!rest || rest.startsWith("/") || rest.endsWith("/")) {
      return { ok: false, status: 400, error: "Invalid GitHub archive path" };
    }
    const parts = rest.split("/");
    if (parts.length < 3 || parts[2] !== "tar.gz") {
      return { ok: false, status: 404, error: "Unknown GitHub archive route" };
    }
    const owner = parts[0];
    const repo = parts[1];
    if (!GIT_OWNER_RE.test(owner)) {
      return { ok: false, status: 400, error: "Invalid GitHub owner" };
    }
    if (
      !GIT_REPO_SEG_RE.test(repo) ||
      repo === "." ||
      repo === ".." ||
      repo.includes("..") ||
      repo.startsWith("-")
    ) {
      return { ok: false, status: 400, error: "Invalid GitHub repository name" };
    }
    let ref = null;
    if (parts.length > 3) {
      const refCheck = validateGitRef(parts.slice(3).join("/"));
      if (!refCheck.ok) {
        return { ok: false, status: 400, error: refCheck.error };
      }
      ref = refCheck.ref;
    }
    const upstreamRef = ref || "HEAD";
    let targetUrl;
    try {
      targetUrl = new URL(`https://codeload.github.com/${owner}/${repo}/tar.gz/${upstreamRef}`);
    } catch {
      return { ok: false, status: 400, error: "Invalid GitHub upstream URL" };
    }
    if (
      targetUrl.protocol !== "https:" ||
      targetUrl.origin !== "https://codeload.github.com" ||
      targetUrl.pathname !== `/${owner}/${repo}/tar.gz/${upstreamRef}` ||
      targetUrl.search !== "" ||
      targetUrl.hash !== "" ||
      targetUrl.username !== "" ||
      targetUrl.password !== ""
    ) {
      return { ok: false, status: 403, error: "Upstream origin containment check failed" };
    }
    return {
      ok: true,
      provider: "github",
      gitHost: "codeload.github.com",
      owner,
      repo,
      projectPath: `${owner}/${repo}`,
      ref,
      isCommitSha: Boolean(ref && GIT_COMMIT_SHA_RE.test(ref)),
      targetUrl,
      allowedRedirectHosts: new Set(["codeload.github.com"]),
    };
  }

  if (rawPath.startsWith("/__git/gitlab/")) {
    const rest = rawPath.slice("/__git/gitlab/".length);
    if (!rest || rest.startsWith("/") || rest.endsWith("/")) {
      return { ok: false, status: 400, error: "Invalid GitLab archive path" };
    }
    const parts = rest.split("/");
    const archIdx = parts.indexOf("archive.tar.gz");
    if (archIdx < 2) {
      return { ok: false, status: 404, error: "Unknown GitLab archive route" };
    }
    const projectSegments = parts.slice(0, archIdx);
    if (projectSegments.length < 2 || projectSegments.length > 10) {
      return { ok: false, status: 400, error: "Invalid GitLab project path" };
    }
    for (const seg of projectSegments) {
      if (
        !GIT_REPO_SEG_RE.test(seg) ||
        seg === "." ||
        seg === ".." ||
        seg.includes("..") ||
        seg.startsWith(".") ||
        seg.startsWith("-")
      ) {
        return { ok: false, status: 400, error: "Invalid GitLab project path segment" };
      }
    }
    const pathRefRaw = archIdx < parts.length - 1 ? parts.slice(archIdx + 1).join("/") : null;
    let queryRef = null;
    if (rawQuery !== "") {
      const shaCheck = decodeGitQuerySha(rawQuery);
      if (!shaCheck.ok) {
        return { ok: false, status: 400, error: shaCheck.error };
      }
      queryRef = shaCheck.ref;
    }
    if (pathRefRaw && queryRef) {
      return { ok: false, status: 400, error: "Ambiguous GitLab ref specification" };
    }
    let ref = null;
    if (pathRefRaw !== null) {
      const refCheck = validateGitRef(pathRefRaw);
      if (!refCheck.ok) {
        return { ok: false, status: 400, error: refCheck.error };
      }
      ref = refCheck.ref;
    } else if (queryRef !== null) {
      ref = queryRef;
    }

    const encodedProject = projectSegments.map((s) => encodeURIComponent(s)).join("%2F");
    const expectedPath = `/api/v4/projects/${encodedProject}/repository/archive.tar.gz`;
    const expectedSearch = ref ? `?sha=${encodeURIComponent(ref)}` : "";
    let targetUrl;
    try {
      targetUrl = new URL(`https://gitlab.com${expectedPath}${expectedSearch}`);
    } catch {
      return { ok: false, status: 400, error: "Invalid GitLab upstream URL" };
    }
    if (
      targetUrl.protocol !== "https:" ||
      targetUrl.origin !== "https://gitlab.com" ||
      targetUrl.pathname !== expectedPath ||
      targetUrl.search !== expectedSearch ||
      targetUrl.hash !== "" ||
      targetUrl.username !== "" ||
      targetUrl.password !== ""
    ) {
      return { ok: false, status: 403, error: "Upstream origin containment check failed" };
    }
    return {
      ok: true,
      provider: "gitlab",
      gitHost: "gitlab.com",
      owner: projectSegments[0],
      repo: projectSegments[projectSegments.length - 1],
      projectPath: projectSegments.join("/"),
      ref,
      isCommitSha: Boolean(ref && GIT_COMMIT_SHA_RE.test(ref)),
      targetUrl,
      allowedRedirectHosts: new Set(["gitlab.com"]),
    };
  }

  return { ok: false, status: 404, error: "Unknown git archive mirror prefix" };
}

function isAllowedGitRedirect(location, currentUrl, resolved) {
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
    !resolved.allowedRedirectHosts.has(nextUrl.hostname.toLowerCase()) ||
    nextUrl.username !== "" ||
    nextUrl.password !== "" ||
    nextUrl.hash !== ""
  ) {
    return null;
  }
  const p = nextUrl.pathname;
  if (
    /[\u0000-\u001f\u007f]/.test(p) ||
    /\s/.test(p) ||
    p.includes("..") ||
    p.includes("//") ||
    p.includes("\\") ||
    p.includes("@")
  ) {
    return null;
  }
  if (resolved.provider === "github") {
    if (nextUrl.search !== "" || p.includes("%")) return null;
    if (!/^\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}\/[A-Za-z0-9._-]{1,100}\/tar\.gz\/[A-Za-z0-9._/-]+$/.test(p)) {
      return null;
    }
    const segs = p.slice(1).split("/");
    if (segs.length < 4 || !validateGitRef(segs.slice(3).join("/")).ok) return null;
    return nextUrl;
  }
  if (resolved.provider === "gitlab") {
    const m = /^\/api\/v4\/projects\/([A-Za-z0-9._%-]+)\/repository\/archive\.tar\.gz$/.exec(p);
    if (!m) return null;
    if (/%(?![0-9A-Fa-f]{2})/.test(m[1])) return null;
    let decodedProj;
    try {
      decodedProj = decodeURIComponent(m[1]);
    } catch {
      return null;
    }
    if (decodedProj.includes("%") || decodedProj.includes("..") || decodedProj.includes("\\")) {
      return null;
    }
    const segs = decodedProj.split("/");
    if (segs.length < 2 || segs.length > 10) return null;
    for (const seg of segs) {
      if (!GIT_REPO_SEG_RE.test(seg) || seg === "." || seg === ".." || seg.startsWith(".") || seg.startsWith("-")) {
        return null;
      }
    }
    if (nextUrl.search !== "") {
      if (!decodeGitQuerySha(nextUrl.search.slice(1)).ok) return null;
    }
    return nextUrl;
  }
  return null;
}

async function handleGitMirrorProxy(req, res, rawTarget) {
  const baseHdrs = gitMirrorBaseHeaders(req);

  if (req.method === "OPTIONS") {
    res.writeHead(204, { ...baseHdrs, "Access-Control-Max-Age": "86400" });
    res.end();
    return;
  }

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, {
      ...baseHdrs,
      Allow: "GET, HEAD, OPTIONS",
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end("Method Not Allowed");
    return;
  }

  const resolved = resolveGitMirrorTarget(rawTarget);
  if (!resolved.ok) {
    res.writeHead(resolved.status, {
      ...baseHdrs,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(req.method === "HEAD" ? undefined : resolved.error);
    return;
  }

  const ttl200 = resolved.isCommitSha ? 86400 : 120;

  const upstreamHeaders = new Headers();
  upstreamHeaders.set("Accept", "*/*");
  upstreamHeaders.set("Accept-Language", "en");
  upstreamHeaders.set("Accept-Encoding", "identity");
  upstreamHeaders.set("User-Agent", "phx-page-git-mirror/1.0");
  for (const [srcLower, dstName] of GIT_SAFE_REQUEST_HEADERS) {
    const rawVal = req.headers[srcLower];
    const val = Array.isArray(rawVal) ? rawVal.join(", ") : rawVal;
    if (typeof val === "string" && val.length > 0 && !/[\r\n\0]/.test(val)) {
      upstreamHeaders.set(dstName, val);
    }
  }

  const ac = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ac.abort();
  }, GIT_TIMEOUT_MS);
  const onAbort = () => {
    if (!res.writableEnded) ac.abort();
  };
  req.on("aborted", onAbort);
  res.on("close", onAbort);

  let upstream = null;
  let reader = null;
  try {
    let currentUrl = resolved.targetUrl;
    for (let hop = 0; hop <= GIT_MAX_REDIRECTS; hop++) {
      upstream = await fetch(currentUrl.href, {
        method: req.method,
        headers: upstreamHeaders,
        redirect: "manual",
        signal: ac.signal,
      });

      if (
        upstream.status === 301 ||
        upstream.status === 302 ||
        upstream.status === 303 ||
        upstream.status === 307 ||
        upstream.status === 308
      ) {
        const loc = upstream.headers.get("location");
        try {
          await upstream.body?.cancel?.();
        } catch {}
        if (hop >= GIT_MAX_REDIRECTS) {
          if (res.destroyed) return;
          res.writeHead(502, {
            ...baseHdrs,
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(req.method === "HEAD" ? undefined : "Bad Gateway (too many upstream redirects)");
          return;
        }
        const nextUrl = isAllowedGitRedirect(loc, currentUrl, resolved);
        if (!nextUrl) {
          if (res.destroyed) return;
          res.writeHead(502, {
            ...baseHdrs,
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(req.method === "HEAD" ? undefined : "Bad Gateway (disallowed upstream redirect)");
          return;
        }
        currentUrl = nextUrl;
        continue;
      }

      break;
    }

    const upstreamEncoding = upstream.headers.get("content-encoding");
    const rawCl = upstream.headers.get("content-length");
    let knownLen = null;
    if (!upstreamEncoding && rawCl !== null && /^\d+$/.test(rawCl.trim())) {
      const parsedLen = Number(rawCl.trim());
      if (Number.isSafeInteger(parsedLen) && parsedLen >= 0) {
        knownLen = parsedLen;
      }
    }

    if (knownLen !== null && knownLen > GIT_MAX_RESPONSE_BYTES) {
      try {
        await upstream.body?.cancel?.();
      } catch {}
      if (res.destroyed) return;
      res.writeHead(502, {
        ...baseHdrs,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? undefined : "Bad Gateway (upstream archive exceeds 32 MiB limit)");
      return;
    }

    const outHeaders = { ...baseHdrs, "X-Phx-Git-Host": resolved.gitHost };
    for (const [srcName, dstName] of GIT_SAFE_RESPONSE_HEADERS) {
      const val = upstream.headers.get(srcName);
      if (val !== null) {
        outHeaders[dstName] = val.replace(/[\r\n\0]+/g, " ");
      }
    }
    if (knownLen !== null) {
      outHeaders["Content-Length"] = String(knownLen);
    }

    if (upstream.status >= 200 && upstream.status < 300) {
      outHeaders["Cache-Control"] = resolved.isCommitSha
        ? "public, max-age=86400, immutable, no-transform"
        : "public, max-age=120, no-transform";
    } else if (upstream.status === 304) {
      outHeaders["Cache-Control"] = `public, max-age=${ttl200}, no-transform`;
    } else if (upstream.status === 404) {
      outHeaders["Cache-Control"] = "public, max-age=60, no-transform";
    } else {
      outHeaders["Cache-Control"] = "no-store";
    }

    const noBody =
      req.method === "HEAD" ||
      upstream.status === 204 ||
      upstream.status === 205 ||
      upstream.status === 304 ||
      (upstream.status >= 100 && upstream.status < 200);

    if (res.destroyed) {
      try {
        await upstream.body?.cancel?.();
      } catch {}
      return;
    }
    res.writeHead(upstream.status, outHeaders);
    if (noBody || !upstream.body) {
      try {
        await upstream.body?.cancel?.();
      } catch {}
      res.end();
      return;
    }

    reader = upstream.body.getReader();
    let totalBytes = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || !value.byteLength) continue;
      totalBytes += value.byteLength;
      if (totalBytes > GIT_MAX_RESPONSE_BYTES) {
        ac.abort();
        res.destroy();
        return;
      }
      if (!res.write(value)) {
        await new Promise((resolve) => {
          const doneWait = () => {
            res.off("drain", doneWait);
            res.off("close", doneWait);
            res.off("error", doneWait);
            resolve();
          };
          res.once("drain", doneWait);
          res.once("close", doneWait);
          res.once("error", doneWait);
        });
        if (res.destroyed || ac.signal.aborted) return;
      }
    }
    if (!res.writableEnded) res.end();
  } catch {
    if (res.destroyed) {
      // Client already disconnected
    } else if (!res.headersSent) {
      const status = timedOut ? 504 : 502;
      res.writeHead(status, {
        ...baseHdrs,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? undefined : timedOut ? "Gateway Timeout" : "Bad Gateway");
    } else if (!res.writableEnded) {
      res.destroy();
    }
  } finally {
    clearTimeout(timer);
    req.off("aborted", onAbort);
    res.off("close", onAbort);
    try {
      await reader?.cancel?.();
    } catch {}
    try {
      reader?.releaseLock?.();
    } catch {}
  }
}

function cacheControlFor(pathname, ext, hasVersion = false) {
  if (pathname === "/dist/manifest.json") return "no-cache";
  if (ext === ".erofs") return "public, max-age=3600";
  if (pathname.startsWith("/dist/")) {
    return hasVersion ? "public, max-age=3600" : "no-cache";
  }
  if (
    ext === ".wasm" ||
    pathname.startsWith("/vendor/") ||
    pathname.startsWith("/unkernel/dist/")
  ) {
    return "public, max-age=3600";
  }
  return "no-cache";
}

function streamFile(req, res, filePath, opts = undefined) {
  const stream = opts ? fs.createReadStream(filePath, opts) : fs.createReadStream(filePath);
  const cleanup = () => {
    if (!stream.destroyed) stream.destroy();
  };
  res.on("close", cleanup);
  req.on("aborted", cleanup);
  stream.on("error", () => {
    if (!res.headersSent) {
      res.writeHead(500, {
        ...securityHeaders(),
        "Content-Type": "text/plain; charset=utf-8",
      });
      res.end("Internal Server Error");
    } else if (!res.writableEnded) {
      res.destroy();
    }
  });
  stream.pipe(res);
}

function serveFileWithRanges(req, res, filePath, stat, headers) {
  const range = req.headers.range;
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!m || (!m[1] && !m[2]) || stat.size === 0) {
      res.writeHead(416, { ...securityHeaders(), "Content-Range": `bytes */${stat.size}` });
      res.end();
      return;
    }
    let start = m[1] ? Number(m[1]) : 0;
    let end = m[2] ? Number(m[2]) : stat.size - 1;
    if (!m[1] && m[2]) {
      const suffix = Number(m[2]);
      if (!Number.isFinite(suffix) || suffix <= 0) {
        res.writeHead(416, { ...securityHeaders(), "Content-Range": `bytes */${stat.size}` });
        res.end();
        return;
      }
      start = Math.max(0, stat.size - suffix);
      end = stat.size - 1;
    }
    end = Math.min(end, stat.size - 1);
    if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= stat.size) {
      res.writeHead(416, { ...securityHeaders(), "Content-Range": `bytes */${stat.size}` });
      res.end();
      return;
    }
    res.writeHead(206, {
      ...headers,
      "Content-Range": `bytes ${start}-${end}/${stat.size}`,
      "Content-Length": end - start + 1,
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    streamFile(req, res, filePath, { start, end });
    return;
  }

  if (headers.ETag && etagMatches(req.headers["if-none-match"], headers.ETag)) {
    res.writeHead(304, headers);
    res.end();
    return;
  }

  res.writeHead(200, { ...headers, "Content-Length": stat.size });
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  streamFile(req, res, filePath);
}

const server = http.createServer(async (req, res) => {
  try {
    const rawTarget = typeof req.url === "string" ? req.url : "/";

    // Strictly-allowlisted read-only package mirror routes (checked BEFORE URL normalization/decoding!)
    if (rawTarget === "/__pkg" || rawTarget.startsWith("/__pkg/") || rawTarget.startsWith("/__pkg?")) {
      await handlePkgMirrorProxy(req, res, rawTarget);
      return;
    }

    // Strictly-allowlisted read-only git archive mirror routes (checked BEFORE URL normalization/decoding!)
    if (rawTarget === "/__git" || rawTarget.startsWith("/__git/") || rawTarget.startsWith("/__git?")) {
      await handleGitMirrorProxy(req, res, rawTarget);
      return;
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, {
        ...securityHeaders(),
        "Allow": "GET, HEAD",
        "Content-Type": "text/plain; charset=utf-8",
      });
      res.end("Method Not Allowed");
      return;
    }

    let url;
    try {
      url = new URL(rawTarget, `http://${req.headers.host || "localhost"}`);
    } catch {
      res.writeHead(400, {
        ...securityHeaders(),
        "Content-Type": "text/plain; charset=utf-8",
      });
      res.end("Bad Request");
      return;
    }

    if (url.pathname === "/__pkg" || url.pathname.startsWith("/__pkg/")) {
      await handlePkgMirrorProxy(req, res, rawTarget);
      return;
    }

    if (url.pathname === "/__git" || url.pathname.startsWith("/__git/")) {
      await handleGitMirrorProxy(req, res, rawTarget);
      return;
    }

    let pathname;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      res.writeHead(400, {
        ...securityHeaders(),
        "Content-Type": "text/plain; charset=utf-8",
      });
      res.end("Bad Request");
      return;
    }

    if (pathname.includes("\0")) {
      res.writeHead(400, {
        ...securityHeaders(),
        "Content-Type": "text/plain; charset=utf-8",
      });
      res.end("Bad Request");
      return;
    }

    const hasVersion = url.searchParams.has("v");
    const acceptEnc = parseAcceptEncoding(req.headers["accept-encoding"]);

    // Block unbridged ?__vm / ?__dbg queries on ALL paths (matching staging-worker.js)
    if (url.searchParams.has("__vm") || url.searchParams.has("__dbg")) {
      res.writeHead(503, {
        ...securityHeaders(),
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end("Service worker not active yet; waiting for VM bridge.");
      return;
    }

    // Direct "/" serve of ide.html (saves 1 redirect RTT)
    if (pathname === "/") {
      pathname = "/ide.html";
    } else if (
      pathname === "/terms" ||
      pathname === "/terms/" ||
      pathname === "/privacy" ||
      pathname === "/privacy/" ||
      pathname === "/abuse" ||
      pathname === "/abuse/"
    ) {
      pathname = "/terms.html";
    } else if (
      /^\/s\/[A-Za-z0-9_-]{12,64}\/?$/.test(pathname) ||
      /^\/c\/[a-z2-7]{26}\/?$/.test(pathname)
    ) {
      pathname = "/share.html";
    }

    // Virtual route: /dist/<name>.kwsnap or .kwsnap3 -> native HTTP Content-Encoding: zstd / br, or raw .zst fallback
    if (pathname.startsWith("/dist/") && (pathname.endsWith(".kwsnap") || pathname.endsWith(".kwsnap3"))) {
      const basePath = resolveSafe(pocDistDir, pathname.slice("/dist/".length));
      if (!basePath) {
        res.writeHead(404, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
        return;
      }

      const candidateBases = pathname.endsWith(".kwsnap") ? [basePath, `${basePath}3`] : [basePath];
      let zstPath = null;
      let brPath = null;
      let rawPath = null;
      let zstStat = null;
      let brStat = null;
      let rawStat = null;

      for (const cand of candidateBases) {
        const zp = `${cand}.zst`;
        const bp = `${cand}.br`;
        const zs = statFileIfExists(zp, pocDistDir);
        const bs = statFileIfExists(bp, pocDistDir);
        const rs = statFileIfExists(cand, pocDistDir);
        if (zs || bs || rs) {
          zstPath = zp;
          brPath = bp;
          rawPath = cand;
          zstStat = zs;
          brStat = bs;
          rawStat = rs;
          break;
        }
      }

      let chosenPath = null;
      let chosenStat = null;
      let contentEncoding = null;
      let contentType = "application/octet-stream";

      if (zstStat && acceptsEncoding(acceptEnc, "zstd")) {
        chosenPath = zstPath;
        chosenStat = zstStat;
        contentEncoding = "zstd";
      } else if (brStat && (!zstStat || brStat.mtimeMs >= zstStat.mtimeMs) && acceptsEncoding(acceptEnc, "br")) {
        chosenPath = brPath;
        chosenStat = brStat;
        contentEncoding = "br";
      } else if (rawStat) {
        chosenPath = rawPath;
        chosenStat = rawStat;
      } else if (zstStat) {
        // Client lacks zstd/br support: return raw .zst bytes (no Content-Encoding)
        // so app.js detects zstd magic and decompresses in zstd_worker.js
        chosenPath = zstPath;
        chosenStat = zstStat;
        contentType = "application/zstd";
      }

      if (!chosenPath || !chosenStat) {
        res.writeHead(404, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
        return;
      }

      const headers = {
        ...securityHeaders(),
        "Content-Type": contentType,
        "Vary": "Accept-Encoding",
        "ETag": makeEtag(chosenStat, contentEncoding || "raw"),
        "Cache-Control": hasVersion ? "public, max-age=3600" : "no-cache",
        ...(contentEncoding ? { "Content-Encoding": contentEncoding } : { "Accept-Ranges": "bytes" }),
      };

      if (contentEncoding) {
        if (etagMatches(req.headers["if-none-match"], headers.ETag)) {
          res.writeHead(304, headers);
          res.end();
          return;
        }
        res.writeHead(200, { ...headers, "Content-Length": chosenStat.size });
        if (req.method === "HEAD") {
          res.end();
          return;
        }
        streamFile(req, res, chosenPath);
        return;
      }

      serveFileWithRanges(req, res, chosenPath, chosenStat, headers);
      return;
    }

    // Resolve normal static files
    let filePath = null;
    let fileBaseDir = pubDir;
    if (pathname.startsWith("/dist/")) {
      fileBaseDir = pocDistDir;
      filePath = resolveSafe(pocDistDir, pathname.slice("/dist/".length));
    } else if (pathname.startsWith("/distros/")) {
      const rel = pathname.slice("/distros/".length);
      const fromPoc = resolveSafe(pocDistDir, rel);
      const fromShared = resolveSafe(sharedDistrosDir, rel);
      if (fromPoc && statFileIfExists(fromPoc, pocDistDir)) {
        fileBaseDir = pocDistDir;
        filePath = fromPoc;
      } else {
        fileBaseDir = sharedDistrosDir;
        filePath = fromShared;
      }
    } else if (pathname.startsWith("/unkernel/dist/")) {
      fileBaseDir = unkernelDistDir;
      filePath = resolveSafe(unkernelDistDir, pathname.slice("/unkernel/dist/".length));
    } else if (pathname === "/unkernel" || pathname.startsWith("/unkernel/")) {
      filePath = null;
    } else {
      fileBaseDir = pubDir;
      filePath = resolveSafe(pubDir, pathname);
    }

    const stat = statFileIfExists(filePath, fileBaseDir);
    if (!filePath || !stat) {
      res.writeHead(404, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const mime = MIME[ext] || "application/octet-stream";
    const cacheControl = cacheControlFor(pathname, ext, hasVersion);
    const canCompress =
      !req.headers.range &&
      COMPRESSIBLE_EXTS.has(ext) &&
      stat.size >= MIN_COMPRESS_BYTES &&
      stat.size <= MAX_COMPRESS_BYTES;

    if (canCompress) {
      const enc = pickTextEncoding(acceptEnc);
      if (enc) {
        // 1. Prefer precompressed sibling file (.br / .gz) if fresh (e.g. dist/unkernel-*.wasm.br)
        const prePath = `${filePath}.${enc === "br" ? "br" : "gz"}`;
        const preStat = statFileIfExists(prePath, fileBaseDir);
        if (preStat && preStat.mtimeMs >= stat.mtimeMs) {
          const etag = makeEtag(preStat, enc);
          const headers = {
            ...securityHeaders(),
            "Content-Type": mime,
            "Content-Encoding": enc,
            "Vary": "Accept-Encoding",
            "ETag": etag,
            "Cache-Control": cacheControl,
          };
          if (etagMatches(req.headers["if-none-match"], etag)) {
            res.writeHead(304, headers);
            res.end();
            return;
          }
          res.writeHead(200, { ...headers, "Content-Length": preStat.size });
          if (req.method === "HEAD") {
            res.end();
            return;
          }
          streamFile(req, res, prePath);
          return;
        }

        // 2. On-the-fly async cached br/gzip compression (skip compressing uncached body on HEAD)
        const cacheKey = makeCompressKey(filePath, stat, enc);
        const cachedHit = compressCache.get(cacheKey);
        if (cachedHit) {
          compressCache.delete(cacheKey);
          compressCache.set(cacheKey, cachedHit);
        }
        if (req.method !== "HEAD" || cachedHit) {
          const etag = makeEtag(stat, enc);
          const headers = {
            ...securityHeaders(),
            "Content-Type": mime,
            "Content-Encoding": enc,
            "Vary": "Accept-Encoding",
            "ETag": etag,
            "Cache-Control": cacheControl,
          };
          if (etagMatches(req.headers["if-none-match"], etag)) {
            res.writeHead(304, headers);
            res.end();
            return;
          }
          const compressed = cachedHit || (await getCompressedCached(filePath, stat, enc));
          res.writeHead(200, { ...headers, "Content-Length": compressed.byteLength });
          if (req.method === "HEAD") {
            res.end();
            return;
          }
          res.end(compressed);
          return;
        }
      }
    }

    const baseHeaders = {
      ...securityHeaders(),
      "Content-Type": mime,
      "Accept-Ranges": "bytes",
      "ETag": makeEtag(stat),
      "Cache-Control": cacheControl,
      ...(COMPRESSIBLE_EXTS.has(ext) ? { "Vary": "Accept-Encoding" } : {}),
    };

    serveFileWithRanges(req, res, filePath, stat, baseHeaders);
  } catch (err) {
    if (!res.headersSent) {
      res.writeHead(500, {
        ...securityHeaders(),
        "Content-Type": "text/plain; charset=utf-8",
      });
      res.end("Internal Server Error");
    } else if (!res.writableEnded) {
      res.destroy();
    }
  }
});

// ============================================================================
// Zero-Dependency RFC 6455 WebSocket Signaling Server (/__signal)
// ============================================================================
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SIGNAL_MAX_PAYLOAD = 64 * 1024; // 64 KiB strict cap per signaling message
const SIGNAL_MAX_FRAG_CHUNKS = 64;
const SIGNAL_MAX_SOCKETS = 256;
const SIGNAL_MAX_ROOMS = 64;
const SIGNAL_MAX_VIEWERS_PER_ROOM = 10;
const SIGNAL_RATE_WINDOW_MS = 10_000;
const SIGNAL_RATE_MAX_FRAMES = 60;
const SIGNAL_MAX_WRITE_QUEUE_BYTES = 256 * 1024;
const SIGNAL_ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
const SIGNAL_SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const SIGNAL_HEARTBEAT_MS = 25000;
const ALLOWED_SIGNAL_PAYLOAD_TYPES = new Set(["offer", "answer", "candidate"]);
const HOST_ONLY_SIGNAL_PAYLOAD_TYPES = new Set(["approval-pending", "approval-denied"]);

function sanitizeDevSignalPayload(role, payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const type = payload.type;
  if (role === "host" && HOST_ONLY_SIGNAL_PAYLOAD_TYPES.has(type)) {
    return { kind: "approval", payload: { type } };
  }
  if (type === "offer") {
    if (role !== "host") return null;
    if (typeof payload.sdp !== "string" || payload.sdp.length === 0 || payload.sdp.length > 60 * 1024) {
      return null;
    }
    return { kind: "standard", payload: { type: "offer", sdp: payload.sdp } };
  }
  if (type === "answer") {
    if (role !== "viewer") return null;
    if (typeof payload.sdp !== "string" || payload.sdp.length === 0 || payload.sdp.length > 60 * 1024) {
      return null;
    }
    return { kind: "standard", payload: { type: "answer", sdp: payload.sdp } };
  }
  if (type === "candidate") {
    const c = payload.candidate;
    if (!c || typeof c !== "object" || Array.isArray(c)) return null;
    if (typeof c.candidate !== "string" || c.candidate.length > 4096) return null;
    const clean = { candidate: c.candidate };
    if (c.sdpMid !== undefined && c.sdpMid !== null) {
      if (typeof c.sdpMid !== "string" || c.sdpMid.length > 128) return null;
      clean.sdpMid = c.sdpMid;
    }
    if (c.sdpMLineIndex !== undefined && c.sdpMLineIndex !== null) {
      if (!Number.isInteger(c.sdpMLineIndex) || c.sdpMLineIndex < 0 || c.sdpMLineIndex > 1024) {
        return null;
      }
      clean.sdpMLineIndex = c.sdpMLineIndex;
    }
    if (c.usernameFragment !== undefined && c.usernameFragment !== null) {
      if (typeof c.usernameFragment !== "string" || c.usernameFragment.length > 256) return null;
      clean.usernameFragment = c.usernameFragment;
    }
    return { kind: "standard", payload: { type: "candidate", candidate: clean } };
  }
  return null;
}

function isAllowedSignalOrigin(originHeader, _reqHostHeader, serverHost, serverPort) {
  if (typeof originHeader !== "string" || !originHeader.trim()) return false;
  let originUrl;
  try {
    originUrl = new URL(originHeader.trim());
  } catch {
    return false;
  }
  if (originUrl.protocol !== "http:" && originUrl.protocol !== "https:") {
    return false;
  }
  const origHostname = originUrl.hostname.toLowerCase();
  const effectivePort = originUrl.port ? Number(originUrl.port) : originUrl.protocol === "https:" ? 443 : 80;
  if (effectivePort !== Number(serverPort)) {
    return false;
  }
  if (
    origHostname === "localhost" ||
    origHostname === "127.0.0.1" ||
    origHostname === "::1" ||
    origHostname === "[::1]"
  ) {
    return true;
  }
  const configuredHost = String(serverHost || "").trim().toLowerCase();
  if (configuredHost && configuredHost !== "0.0.0.0" && configuredHost !== "::") {
    const normalizedServerHost =
      configuredHost.includes(":") && !configuredHost.startsWith("[")
        ? `[${configuredHost}]`
        : configuredHost;
    if (origHostname === normalizedServerHost || origHostname === configuredHost) {
      return true;
    }
  }
  return false;
}

function encodeServerWsFrame(opcode, payloadBuf = Buffer.alloc(0)) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return len > 0 ? Buffer.concat([header, payload]) : header;
}

function isValidWebSocketKey(key) {
  if (typeof key !== "string") return false;
  const trimmed = key.trim();
  if (!/^[A-Za-z0-9+/]{22}==$/.test(trimmed)) return false;
  try {
    return Buffer.from(trimmed, "base64").length === 16;
  } catch {
    return false;
  }
}

function rejectUpgrade(socket, statusCode, statusText, body = statusText) {
  try {
    const bodyBuf = Buffer.from(body, "utf8");
    socket.end(
      `HTTP/1.1 ${statusCode} ${statusText}\r\n` +
        `Content-Type: text/plain; charset=utf-8\r\n` +
        `Content-Length: ${bodyBuf.length}\r\n` +
        `Connection: close\r\n\r\n` +
        body
    );
  } catch {}
  setTimeout(() => {
    try {
      socket.destroy();
    } catch {}
  }, 100).unref();
}

function attachSignalServer(httpServer) {
  const rooms = new Map(); // roomId -> { roomId, hostWs, viewers: Map<peerId, ws>, createdAt }
  const localDoContexts = new Map(); // "cluster:<id>" | "enroll:<id>" -> mock DO ctx
  const sockets = new Set();

  function getOrCreateLocalDoCtx(doName) {
    let ctx = localDoContexts.get(doName);
    if (ctx) return ctx;
    const store = new Map();
    let alarmAt = null;
    let alarmTimer = null;
    const socketMap = new Map();

    const clearAlarmTimer = () => {
      if (alarmTimer) {
        clearTimeout(alarmTimer);
        alarmTimer = null;
      }
    };

    ctx = {
      storage: {
        async get(key) {
          return store.has(key) ? structuredClone(store.get(key)) : undefined;
        },
        async put(key, val) {
          store.set(key, structuredClone(val));
        },
        async delete(key) {
          store.delete(key);
        },
        async getAlarm() {
          return alarmAt;
        },
        async setAlarm(ts) {
          alarmAt = ts;
          clearAlarmTimer();
          const delay = Math.max(0, ts - Date.now());
          alarmTimer = setTimeout(() => {
            alarmTimer = null;
            alarmAt = null;
            void handleRoomAlarm(ctx);
          }, delay);
          alarmTimer.unref?.();
        },
      },
      acceptWebSocket(doWs, tags = []) {
        socketMap.set(doWs, [...tags]);
      },
      getWebSockets(tag) {
        const out = [];
        for (const [s, tags] of socketMap.entries()) {
          if (!tag || tags.includes(tag)) out.push(s);
        }
        return out;
      },
      removeWebSocket(doWs) {
        socketMap.delete(doWs);
      },
      destroy() {
        clearAlarmTimer();
        socketMap.clear();
      },
    };
    localDoContexts.set(doName, ctx);
    return ctx;
  }

  function teardownRoom(roomId, reason = "Host offline") {
    const room = rooms.get(roomId);
    if (!room) return;
    rooms.delete(roomId);
    for (const viewerWs of room.viewers.values()) {
      viewerWs.meta.roomId = null;
      viewerWs.meta.peerId = null;
      viewerWs.sendJson({ type: "host-offline" });
      viewerWs.close(1000, reason);
    }
    room.viewers.clear();
  }

  function handleDisconnect(ws) {
    sockets.delete(ws);
    if (ws.doBridge) {
      const { ctx, doWs } = ws.doBridge;
      ws.doBridge = null;
      void Promise.resolve(handleRoomClose(ctx, doWs)).finally(() => {
        ctx.removeWebSocket(doWs);
      });
      return;
    }
    const { role, roomId, peerId } = ws.meta;
    ws.meta.role = null;
    ws.meta.roomId = null;
    ws.meta.peerId = null;
    if (!roomId) return;
    const room = rooms.get(roomId);
    if (!room) return;

    if (role === "host" && room.hostWs === ws) {
      teardownRoom(roomId, "Host offline");
    } else if (role === "viewer" && peerId && room.viewers.get(peerId) === ws) {
      room.viewers.delete(peerId);
      room.hostWs.sendJson({ type: "peer-left", peerId });
    }
  }

  function handleSignalMessage(ws, rawText) {
    let msg;
    try {
      msg = JSON.parse(rawText);
    } catch {
      ws.sendJson({ type: "error", code: "invalid_json", message: "Invalid JSON message" });
      ws.close(1003, "Invalid JSON");
      return;
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
      ws.sendJson({ type: "error", code: "invalid_message", message: "Expected JSON object" });
      ws.close(1008, "Invalid message");
      return;
    }

    const now = Date.now();
    const checkRate = (limit) => {
      if (!ws.meta.signalWindowStart || now - ws.meta.signalWindowStart >= SIGNAL_RATE_WINDOW_MS) {
        ws.meta.signalWindowStart = now;
        ws.meta.signalCount = 1;
      } else {
        ws.meta.signalCount += 1;
      }
      if (ws.meta.signalCount > limit) {
        ws.sendJson({ type: "error", code: "rate_limited", message: "Signal rate limit exceeded" });
        ws.close(1008, "Signal rate limit exceeded");
        return false;
      }
      return true;
    };

    const { type } = msg;
    if (type === "ping") {
      if (!checkRate(SIGNAL_RATE_MAX_FRAMES)) return;
      ws.sendJson({ type: "pong" });
      return;
    }
    if (type === "host-open") {
      if (ws.meta.role !== null) {
        ws.sendJson({ type: "error", code: "already_registered", message: "Socket already bound" });
        ws.close(1008, "Already registered");
        return;
      }
      const roomId = msg.roomId;
      if (typeof roomId !== "string" || !SIGNAL_ROOM_ID_RE.test(roomId)) {
        ws.sendJson({ type: "error", code: "invalid_room_id", message: "Invalid roomId format" });
        ws.close(1008, "Invalid roomId");
        return;
      }
      let knockHash = null;
      if (msg.knockHash !== undefined && msg.knockHash !== null) {
        if (typeof msg.knockHash !== "string" || !SIGNAL_SHA256_HEX_RE.test(msg.knockHash)) {
          ws.sendJson({ type: "error", code: "invalid_knock_hash", message: "Invalid room knock hash" });
          ws.close(1008, "Invalid knock hash");
          return;
        }
        knockHash = msg.knockHash.toLowerCase();
      }
      if (rooms.has(roomId)) {
        ws.sendJson({ type: "error", code: "room_exists", message: "Room ID already in use" });
        ws.close(1008, "Room exists");
        return;
      }
      if (rooms.size >= SIGNAL_MAX_ROOMS) {
        ws.sendJson({ type: "error", code: "server_full", message: "Maximum active rooms reached" });
        ws.close(1013, "Server full");
        return;
      }
      rooms.set(roomId, {
        roomId,
        hostWs: ws,
        knockHash,
        viewers: new Map(),
        createdAt: Date.now(),
      });
      ws.meta.role = "host";
      ws.meta.roomId = roomId;
      ws.sendJson({ type: "room-ready", roomId });
      return;
    }

    if (type === "host-close") {
      if (ws.meta.role !== "host" || !ws.meta.roomId) {
        ws.sendJson({ type: "error", code: "unauthorized", message: "Not a room host" });
        return;
      }
      const roomId = ws.meta.roomId;
      ws.meta.role = null;
      ws.meta.roomId = null;
      teardownRoom(roomId, "Host closed share");
      ws.close(1000, "Room closed");
      return;
    }

    if (type === "viewer-join") {
      if (ws.meta.role !== null) {
        ws.sendJson({ type: "error", code: "already_registered", message: "Socket already bound" });
        ws.close(1008, "Already registered");
        return;
      }
      const roomId = msg.roomId;
      if (typeof roomId !== "string" || !SIGNAL_ROOM_ID_RE.test(roomId) || !rooms.has(roomId)) {
        ws.sendJson({
          type: "error",
          code: "room_not_found",
          message: "Share link expired or host offline",
        });
        ws.close(1008, "Room not found");
        return;
      }
      const room = rooms.get(roomId);
      if (room.knockHash) {
        const rawToken = typeof msg.knockToken === "string" ? msg.knockToken.trim().toLowerCase() : "";
        if (!SIGNAL_SHA256_HEX_RE.test(rawToken)) {
          ws.sendJson({ type: "error", code: "unauthorized", message: "Missing or invalid share link proof" });
          ws.close(1008, "Invalid knock proof");
          return;
        }
        const computed = crypto.createHash("sha256").update(rawToken, "utf8").digest();
        const expected = Buffer.from(room.knockHash, "hex");
        if (computed.length !== expected.length || !crypto.timingSafeEqual(computed, expected)) {
          ws.sendJson({ type: "error", code: "unauthorized", message: "Invalid share link proof" });
          ws.close(1008, "Invalid knock proof");
          return;
        }
      }
      if (room.viewers.size >= SIGNAL_MAX_VIEWERS_PER_ROOM) {
        ws.sendJson({
          type: "error",
          code: "room_full",
          message: "Share room has reached its maximum viewer limit",
        });
        ws.close(1008, "Room full");
        return;
      }
      let peerId = `p_${crypto.randomBytes(12).toString("base64url")}`;
      while (room.viewers.has(peerId)) {
        peerId = `p_${crypto.randomBytes(12).toString("base64url")}`;
      }
      room.viewers.set(peerId, ws);
      ws.meta.role = "viewer";
      ws.meta.roomId = roomId;
      ws.meta.peerId = peerId;
      ws.meta.admitted = false;
      ws.sendJson({ type: "joined", peerId, roomId });
      room.hostWs.sendJson({ type: "peer-joined", peerId });
      return;
    }

    if (type === "signal") {
      const rateLimit =
        ws.meta.role === "host"
          ? SIGNAL_RATE_MAX_FRAMES * SIGNAL_MAX_VIEWERS_PER_ROOM
          : SIGNAL_RATE_MAX_FRAMES;
      if (!checkRate(rateLimit)) return;
      if (!ws.meta.role || !ws.meta.roomId) {
        ws.sendJson({ type: "error", code: "not_in_room", message: "Join or host a room first" });
        return;
      }
      const room = rooms.get(ws.meta.roomId);
      if (!room) {
        ws.sendJson({
          type: "error",
          code: "room_not_found",
          message: "Share link expired or host offline",
        });
        ws.close(1008, "Room gone");
        return;
      }
      const sanitized = sanitizeDevSignalPayload(ws.meta.role, msg.payload);
      if (!sanitized) {
        ws.sendJson({
          type: "error",
          code: "invalid_signal_payload",
          message: "Signal payload must be a valid offer, answer, or candidate",
        });
        return;
      }

      if (ws.meta.role === "host") {
        const to = msg.to;
        if (typeof to !== "string" || !room.viewers.has(to)) {
          ws.sendJson({ type: "error", code: "peer_not_found", message: "Target viewer not found" });
          return;
        }
        const targetViewer = room.viewers.get(to);
        if (sanitized.kind === "standard" && sanitized.payload.type === "offer") {
          targetViewer.meta.admitted = true;
        }
        targetViewer.sendJson({
          type: "signal",
          from: "host",
          payload: sanitized.payload,
        });
        if (sanitized.kind === "approval" && sanitized.payload.type === "approval-denied") {
          room.viewers.delete(to);
          targetViewer.meta.role = null;
          targetViewer.meta.roomId = null;
          targetViewer.meta.peerId = null;
          targetViewer.close(1000, "Join request declined");
        }
        return;
      }

      if (ws.meta.role === "viewer") {
        // Strict star topology: viewers can ONLY message the host, never another viewer
        if (msg.to !== "host") {
          ws.sendJson({
            type: "error",
            code: "forbidden_target",
            message: "Viewers can only signal the host",
          });
          return;
        }
        if (ws.meta.admitted !== true) {
          ws.sendJson({
            type: "error",
            code: "awaiting_approval",
            message: "Waiting for host approval",
          });
          return;
        }
        room.hostWs.sendJson({
          type: "signal",
          from: ws.meta.peerId,
          payload: sanitized.payload,
        });
        return;
      }
      return;
    }

    if (!checkRate(SIGNAL_RATE_MAX_FRAMES)) return;
    ws.sendJson({ type: "error", code: "unknown_type", message: "Unsupported signaling message type" });
  }

  function createWsConnection(socket, initialHead, doRoute = null) {
    let closed = false;
    let closeSent = false;
    let buf = Buffer.alloc(0);
    let fragChunks = null;
    let fragTotal = 0;

    const ws = {
      isAlive: true,
      doBridge: null,
      meta: { role: null, roomId: null, peerId: null, admitted: false, signalWindowStart: 0, signalCount: 0 },
      sendRaw(opcode, payloadBuf) {
        if (closed || socket.destroyed || !socket.writable) return false;
        if (socket.writableLength > SIGNAL_MAX_WRITE_QUEUE_BYTES) {
          ws.terminate();
          return false;
        }
        try {
          socket.write(encodeServerWsFrame(opcode, payloadBuf));
          return true;
        } catch {
          return false;
        }
      },
      sendText(str) {
        return ws.sendRaw(0x1, Buffer.from(str, "utf8"));
      },
      sendJson(obj) {
        return ws.sendText(JSON.stringify(obj));
      },
      close(code = 1000, reason = "") {
        if (closed) return;
        if (!closeSent) {
          closeSent = true;
          const reasonBuf = Buffer.from(String(reason || ""), "utf8").subarray(0, 123);
          const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
          payload.writeUInt16BE(code & 0xffff, 0);
          reasonBuf.copy(payload, 2);
          ws.sendRaw(0x8, payload);
        }
        closed = true;
        handleDisconnect(ws);
        try {
          socket.end();
        } catch {}
        setTimeout(() => {
          try {
            if (!socket.destroyed) socket.destroy();
          } catch {}
        }, 500).unref();
      },
      terminate() {
        if (closed) return;
        closed = true;
        handleDisconnect(ws);
        try {
          socket.destroy();
        } catch {}
      },
    };

    sockets.add(ws);

    let doQueue = Promise.resolve();
    if (doRoute) {
      const ctx = getOrCreateLocalDoCtx(doRoute.doName);
      let attachment = null;
      const doWs = {
        send(data) {
          ws.sendText(typeof data === "string" ? data : String(data));
        },
        close(code = 1000, reason = "") {
          ws.close(code, reason);
        },
        serializeAttachment(obj) {
          attachment = JSON.parse(JSON.stringify(obj));
        },
        deserializeAttachment() {
          return attachment ? JSON.parse(JSON.stringify(attachment)) : null;
        },
      };
      const localEnv = {
        ALLOWED_ORIGINS: doRoute.origin,
        HOST_ALLOWED_ORIGINS: doRoute.origin,
      };
      ws.doBridge = { ctx, doWs, env: localEnv };
      class LocalPair {
        constructor() {
          this[0] = null;
          this[1] = doWs;
        }
      }
      const upgradeReq = new Request(doRoute.url.toString(), {
        method: "GET",
        headers: {
          Upgrade: "websocket",
          Origin: doRoute.origin,
        },
      });
      doQueue = handleRoomFetch(ctx, localEnv, upgradeReq, {
        WebSocketPair: LocalPair,
        createUpgradeResponse: () => ({ status: 101 }),
      }).then((res) => {
        if (res.status !== 101) {
          ws.close(1008, "Signaling rejected");
        }
      }).catch(() => {
        ws.close(1011, "Signaling error");
      });
    }

    function dispatchTextMessage(rawText) {
      if (ws.doBridge) {
        const { ctx, doWs, env } = ws.doBridge;
        doQueue = doQueue
          .then(() => {
            if (!closed && ws.doBridge) {
              return handleRoomMessage(ctx, env, doWs, rawText);
            }
          })
          .catch(() => {});
        return;
      }
      handleSignalMessage(ws, rawText);
    }

    function processBuffer() {
      while (!closed) {
        if (buf.length < 2) return;
        const b0 = buf[0];
        const b1 = buf[1];
        const fin = Boolean(b0 & 0x80);
        const rsv = b0 & 0x70;
        const opcode = b0 & 0x0f;
        const masked = Boolean(b1 & 0x80);
        let payloadLen = b1 & 0x7f;

        if (rsv !== 0 || !masked) {
          ws.close(1002, "Protocol error");
          return;
        }

        let offset = 2;
        if (payloadLen === 126) {
          if (buf.length < 4) return;
          payloadLen = buf.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (buf.length < 10) return;
          const bigLen = buf.readBigUInt64BE(2);
          if (bigLen > BigInt(SIGNAL_MAX_PAYLOAD)) {
            ws.close(1009, "Message too big");
            return;
          }
          payloadLen = Number(bigLen);
          offset = 10;
        }

        const isControl = opcode >= 0x8;
        if (isControl) {
          if (!fin || payloadLen > 125) {
            ws.close(1002, "Invalid control frame");
            return;
          }
        } else {
          if (payloadLen > SIGNAL_MAX_PAYLOAD) {
            ws.close(1009, "Message too big");
            return;
          }
          if (opcode === 0x2) {
            ws.close(1003, "Binary signaling frames unsupported");
            return;
          }
          if (opcode !== 0x0 && opcode !== 0x1) {
            ws.close(1002, "Unsupported opcode");
            return;
          }
          if (opcode === 0x0 && fragChunks === null) {
            ws.close(1002, "Unexpected continuation frame");
            return;
          }
          if (opcode === 0x1 && fragChunks !== null) {
            ws.close(1002, "Interleaved data frame");
            return;
          }
          if (opcode === 0x0 && !fin && payloadLen === 0) {
            ws.close(1009, "Empty non-FIN continuation frame");
            return;
          }
          if (opcode === 0x0 && fragChunks.length >= SIGNAL_MAX_FRAG_CHUNKS) {
            ws.close(1009, "Too many message fragments");
            return;
          }
          if (fragTotal + payloadLen > SIGNAL_MAX_PAYLOAD) {
            ws.close(1009, "Message too big");
            return;
          }
        }

        const frameTotal = offset + 4 + payloadLen;
        if (buf.length < frameTotal) return;

        const maskKey = buf.subarray(offset, offset + 4);
        const payload = Buffer.allocUnsafe(payloadLen);
        for (let i = 0; i < payloadLen; i++) {
          payload[i] = buf[offset + 4 + i] ^ maskKey[i & 3];
        }
        buf = buf.subarray(frameTotal);

        ws.isAlive = true;

        if (opcode === 0x9) {
          // Ping -> Pong echoing payload
          ws.sendRaw(0xA, payload);
          continue;
        }
        if (opcode === 0xA) {
          // Pong
          continue;
        }
        if (opcode === 0x8) {
          // Close
          let code = 1000;
          if (payload.length >= 2) code = payload.readUInt16BE(0);
          ws.close(code, "");
          return;
        }

        if (opcode === 0x1) {
          if (fin) {
            dispatchTextMessage(payload.toString("utf8"));
          } else {
            fragChunks = [payload];
            fragTotal = payload.length;
          }
        } else if (opcode === 0x0) {
          fragChunks.push(payload);
          fragTotal += payload.length;
          if (fin) {
            const assembled = Buffer.concat(fragChunks, fragTotal);
            fragChunks = null;
            fragTotal = 0;
            dispatchTextMessage(assembled.toString("utf8"));
          }
        }
      }
    }

    socket.on("data", (chunk) => {
      if (closed) return;
      if (buf.length + chunk.length > SIGNAL_MAX_PAYLOAD + 256) {
        ws.close(1009, "Message too big");
        return;
      }
      buf = buf.length > 0 ? Buffer.concat([buf, chunk]) : chunk;
      processBuffer();
      if (!closed && buf.length > SIGNAL_MAX_PAYLOAD + 128) {
        ws.close(1009, "Message too big");
      }
    });

    socket.on("end", () => {
      ws.terminate();
    });

    socket.on("close", () => {
      if (!closed) {
        closed = true;
        handleDisconnect(ws);
      }
    });

    socket.on("error", () => {
      if (!closed) {
        closed = true;
        handleDisconnect(ws);
      }
    });

    if (initialHead && initialHead.length > 0) {
      buf = Buffer.from(initialHead);
      processBuffer();
    }
  }

  httpServer.on("upgrade", (req, socket, head) => {
    let url;
    try {
      url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      rejectUpgrade(socket, 400, "Bad Request");
      return;
    }

    if (url.pathname !== "/__signal") {
      rejectUpgrade(socket, 404, "Not Found");
      return;
    }

    if (!isAllowedSignalOrigin(req.headers.origin, req.headers.host, host, port)) {
      rejectUpgrade(socket, 403, "Forbidden", "Forbidden origin");
      return;
    }

    const upgradeHdr = String(req.headers.upgrade || "").trim().toLowerCase();
    const connTokens = String(req.headers.connection || "")
      .toLowerCase()
      .split(",")
      .map((s) => s.trim());
    const wsVersion = String(req.headers["sec-websocket-version"] || "").trim();
    const wsKey = req.headers["sec-websocket-key"];

    if (
      req.method !== "GET" ||
      upgradeHdr !== "websocket" ||
      !connTokens.includes("upgrade") ||
      wsVersion !== "13" ||
      !isValidWebSocketKey(wsKey)
    ) {
      rejectUpgrade(socket, 400, "Bad Request");
      return;
    }

    if (sockets.size >= SIGNAL_MAX_SOCKETS) {
      rejectUpgrade(socket, 503, "Service Unavailable", "Too many signaling connections");
      return;
    }

    let doRoute = null;
    if (url.searchParams.has("cluster") || url.searchParams.has("enroll")) {
      const originStr = String(req.headers.origin || "").trim().toLowerCase();
      if (url.searchParams.has("cluster")) {
        const clusterId = (url.searchParams.get("cluster") || "").trim();
        const role = (url.searchParams.get("role") || "").trim().toLowerCase();
        if (!CLUSTER_ID_RE.test(clusterId) || (role !== "node" && role !== "viewer")) {
          rejectUpgrade(socket, 400, "Bad Request", "Invalid cluster signaling parameters");
          return;
        }
        doRoute = { doName: `cluster:${clusterId}`, url, origin: originStr };
      } else {
        const enrollId = (url.searchParams.get("enroll") || "").trim();
        const role = (url.searchParams.get("role") || "").trim().toLowerCase();
        const clusterIdParams = url.searchParams.getAll("clusterId");
        const clusterId = clusterIdParams.length === 1 ? clusterIdParams[0].trim() : "";
        if (
          !ENROLL_ID_RE.test(enrollId) ||
          (role !== "controller" && role !== "joiner") ||
          clusterIdParams.length !== 1 ||
          !CLUSTER_ID_RE.test(clusterId)
        ) {
          rejectUpgrade(socket, 400, "Bad Request", "Invalid enrollment signaling parameters");
          return;
        }
        doRoute = { doName: `enroll:${enrollId}`, url, origin: originStr };
      }
    }

    const accept = crypto
      .createHash("sha1")
      .update(wsKey.trim() + WS_GUID)
      .digest("base64");

    socket.setNoDelay(true);
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    createWsConnection(socket, head, doRoute);
  });

  const heartbeat = setInterval(() => {
    for (const ws of Array.from(sockets)) {
      if (!ws.isAlive) {
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.sendRaw(0x9, Buffer.alloc(0));
    }
  }, SIGNAL_HEARTBEAT_MS);
  heartbeat.unref();

  httpServer.on("close", () => {
    clearInterval(heartbeat);
    for (const roomId of Array.from(rooms.keys())) {
      teardownRoom(roomId, "Server shutting down");
    }
    for (const ctx of localDoContexts.values()) {
      ctx.destroy();
    }
    localDoContexts.clear();
    for (const ws of Array.from(sockets)) {
      ws.terminate();
    }
  });
}

attachSignalServer(server);

server.listen(port, host, () => {
  console.log(`[phx.page] http://${host}:${port}`);
  console.log(`  signal:   ws://${host}:${port}/__signal`);
  console.log(`  public:   ${pubDir}`);
  console.log(`  poc dist: ${pocDistDir}`);
  console.log(`  distros:  ${sharedDistrosDir}`);
  console.log(`  unkernel: ${unkernelDistDir}`);
});
