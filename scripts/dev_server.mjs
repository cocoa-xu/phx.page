import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import {
  PKG_MAX_RESPONSE_BYTES,
  PKG_MAX_REDIRECTS,
  PKG_EXPOSE_HEADERS,
  PKG_SAFE_REQUEST_HEADERS,
  PKG_SAFE_RESPONSE_HEADERS,
  resolvePkgMirrorTarget,
  isImmutablePkgPath,
  isAllowedPkgRedirect,
} from "../infra/shared/pkg_mirror.js";
import {
  GIT_MAX_RESPONSE_BYTES,
  GIT_MAX_REDIRECTS,
  GIT_EXPOSE_HEADERS,
  GIT_SAFE_REQUEST_HEADERS,
  GIT_SAFE_RESPONSE_HEADERS,
  resolveGitMirrorTarget,
  isAllowedGitRedirect,
} from "../infra/shared/git_mirror.js";
import { proxySanitizedUpstream } from "../infra/shared/upstream_proxy.js";
import { attachDevSignalServer } from "./lib/dev_signal_ws.mjs";

const brotliCompressAsync = promisify(zlib.brotliCompress);
const gzipAsync = promisify(zlib.gzip);

const __filename = fileURLToPath(import.meta.url);
const defaultRootDir = path.resolve(path.dirname(__filename), "..");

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
const DEFAULT_PROXY_TIMEOUT_MS = 45000;
const LOCAL_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;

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
  if (relStr.includes("\0") || hasDotSegment(relStr)) return null;

  const baseReal = getRealBase(baseDir);
  const resolved = path.resolve(baseReal, relStr.replace(/^\/+/, ""));
  if (!isWithinBase(resolved, baseReal)) return null;
  if (hasDotSegment(path.relative(baseReal, resolved))) return null;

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
  return weights.has(enc) && weights.get(enc) > 0;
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

function mirrorBaseHeaders(req, { allowHeaders, exposeHeaders }) {
  const origin = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
  const corsHeaders =
    origin && LOCAL_ORIGIN_RE.test(origin)
      ? {
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": allowHeaders,
          "Access-Control-Expose-Headers": exposeHeaders,
          Vary: "Origin",
        }
      : {
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": allowHeaders,
          "Access-Control-Expose-Headers": exposeHeaders,
        };
  return {
    ...securityHeaders(),
    ...corsHeaders,
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Robots-Tag": "noindex, nofollow",
  };
}

async function streamUpstreamToNodeRes(req, res, { proxyOptions, baseHdrs, maxBytes, timeoutMs }) {
  const ac = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ac.abort();
  }, timeoutMs);
  const onAbort = () => {
    if (!res.writableEnded) ac.abort();
  };
  req.on("aborted", onAbort);
  res.on("close", onAbort);

  let reader = null;
  try {
    const upstreamRes = await proxySanitizedUpstream({
      ...proxyOptions,
      method: req.method,
      requestHeaders: req.headers,
      baseResponseHeaders: baseHdrs,
      maxBytes,
      cfCache: false,
      signal: ac.signal,
      capStream: false,
    });

    if (res.destroyed) {
      try {
        await upstreamRes.body?.cancel?.();
      } catch {}
      return;
    }

    const outHeaders = {};
    upstreamRes.headers.forEach((value, key) => {
      outHeaders[key] = value;
    });
    res.writeHead(upstreamRes.status, outHeaders);

    if (req.method === "HEAD" || !upstreamRes.body) {
      try {
        await upstreamRes.body?.cancel?.();
      } catch {}
      res.end();
      return;
    }

    reader = upstreamRes.body.getReader();
    let totalBytes = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || !value.byteLength) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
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

function handleMirrorPreflightOrMethod(req, res, baseHdrs) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, { ...baseHdrs, "Access-Control-Max-Age": "86400" });
    res.end();
    return true;
  }
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, {
      ...baseHdrs,
      Allow: "GET, HEAD, OPTIONS",
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end("Method Not Allowed");
    return true;
  }
  return false;
}

function cacheControlFor(pathname, ext, hasVersion = false) {
  if (pathname === "/dist/manifest.json") return "no-cache";
  if (ext === ".erofs") return "public, max-age=3600";
  if (pathname.startsWith("/dist/")) return hasVersion ? "public, max-age=3600" : "no-cache";
  if (ext === ".wasm" || pathname.startsWith("/vendor/") || pathname.startsWith("/unkernel/dist/")) {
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
      res.writeHead(500, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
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

export function createDevServer(options = {}) {
  const rootDir = options.rootDir || defaultRootDir;
  const pubDir = options.pubDir || path.join(rootDir, "public");
  const pocDistDir = options.pocDistDir || path.join(rootDir, "dist");
  const sharedDistrosDir =
    options.sharedDistrosDir || process.env.DISTRO_DIR || path.join(rootDir, "distros");
  const unkernelDir =
    options.unkernelDir ||
    process.env.UNKERNEL_DIR ||
    (fs.existsSync(path.join(rootDir, "node_modules/unkernel"))
      ? path.join(rootDir, "node_modules/unkernel")
      : path.resolve(rootDir, "../unkernel"));
  const unkernelDistDir = options.unkernelDistDir || path.join(unkernelDir, "dist");
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.PORT || 8080);
  const host = options.host || process.env.HOST || "127.0.0.1";
  const proxyTimeoutMs = options.proxyTimeoutMs ?? DEFAULT_PROXY_TIMEOUT_MS;
  const maxPkgBytes = options.maxPkgBytes ?? PKG_MAX_RESPONSE_BYTES;
  const maxGitBytes = options.maxGitBytes ?? GIT_MAX_RESPONSE_BYTES;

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

  async function handlePkgMirrorProxy(req, res, rawTarget) {
    const baseHdrs = mirrorBaseHeaders(req, {
      allowHeaders: "Range, Cache-Control, Pragma, If-None-Match, If-Modified-Since",
      exposeHeaders: PKG_EXPOSE_HEADERS,
    });
    if (handleMirrorPreflightOrMethod(req, res, baseHdrs)) return;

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
    await streamUpstreamToNodeRes(req, res, {
      baseHdrs,
      maxBytes: maxPkgBytes,
      timeoutMs: proxyTimeoutMs,
      proxyOptions: {
        targetUrl: resolved.targetUrl,
        userAgent: "phx-page-pkg-mirror/1.0",
        safeRequestHeaders: PKG_SAFE_REQUEST_HEADERS,
        safeResponseHeaders: PKG_SAFE_RESPONSE_HEADERS,
        maxRedirects: PKG_MAX_REDIRECTS,
        ttl200,
        immutable,
        isAllowedRedirect: (loc, curUrl) => isAllowedPkgRedirect(loc, curUrl, route),
      },
    });
  }

  async function handleGitMirrorProxy(req, res, rawTarget) {
    const baseHdrs = mirrorBaseHeaders(req, {
      allowHeaders: "Cache-Control, Pragma, If-None-Match, If-Modified-Since",
      exposeHeaders: GIT_EXPOSE_HEADERS,
    });
    if (handleMirrorPreflightOrMethod(req, res, baseHdrs)) return;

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
    await streamUpstreamToNodeRes(req, res, {
      baseHdrs,
      maxBytes: maxGitBytes,
      timeoutMs: proxyTimeoutMs,
      proxyOptions: {
        targetUrl: resolved.targetUrl,
        userAgent: "phx-page-git-mirror/1.0",
        extraUpstreamHeaders: { Accept: "*/*", "Accept-Language": "en" },
        safeRequestHeaders: GIT_SAFE_REQUEST_HEADERS,
        safeResponseHeaders: GIT_SAFE_RESPONSE_HEADERS,
        extraResponseHeaders: { "X-Phx-Git-Host": resolved.gitHost },
        maxRedirects: GIT_MAX_REDIRECTS,
        ttl200,
        immutable: resolved.isCommitSha,
        tooLargeMsg: "Bad Gateway (upstream archive exceeds 32 MiB limit)",
        isAllowedRedirect: (loc, curUrl) => isAllowedGitRedirect(loc, curUrl, resolved),
      },
    });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const rawTarget = typeof req.url === "string" ? req.url : "/";

      // Strictly-allowlisted read-only package mirror routes checked before URL decoding
      if (rawTarget === "/__pkg" || rawTarget.startsWith("/__pkg/") || rawTarget.startsWith("/__pkg?")) {
        await handlePkgMirrorProxy(req, res, rawTarget);
        return;
      }

      // Strictly-allowlisted read-only git archive mirror routes checked before URL decoding
      if (rawTarget === "/__git" || rawTarget.startsWith("/__git/") || rawTarget.startsWith("/__git?")) {
        await handleGitMirrorProxy(req, res, rawTarget);
        return;
      }

      if (req.method !== "GET" && req.method !== "HEAD") {
        res.writeHead(405, {
          ...securityHeaders(),
          Allow: "GET, HEAD",
          "Content-Type": "text/plain; charset=utf-8",
        });
        res.end("Method Not Allowed");
        return;
      }

      let url;
      try {
        url = new URL(rawTarget, `http://${req.headers.host || "localhost"}`);
      } catch {
        res.writeHead(400, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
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
        res.writeHead(400, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
        res.end("Bad Request");
        return;
      }

      if (pathname.includes("\0")) {
        res.writeHead(400, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
        res.end("Bad Request");
        return;
      }

      const hasVersion = url.searchParams.has("v");
      const acceptEnc = parseAcceptEncoding(req.headers["accept-encoding"]);

      // Block unbridged ?__vm / ?__dbg queries on ALL paths (matching site-worker.js)
      if (url.searchParams.has("__vm") || url.searchParams.has("__dbg")) {
        res.writeHead(503, {
          ...securityHeaders(),
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end("Service worker not active yet; waiting for VM bridge.");
        return;
      }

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

      // Virtual route /dist/<name>.kwsnap or .kwsnap3 with zstd/br content negotiation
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
          Vary: "Accept-Encoding",
          ETag: makeEtag(chosenStat, contentEncoding || "raw"),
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
          const prePath = `${filePath}.${enc === "br" ? "br" : "gz"}`;
          const preStat = statFileIfExists(prePath, fileBaseDir);
          if (preStat && preStat.mtimeMs >= stat.mtimeMs) {
            const etag = makeEtag(preStat, enc);
            const headers = {
              ...securityHeaders(),
              "Content-Type": mime,
              "Content-Encoding": enc,
              Vary: "Accept-Encoding",
              ETag: etag,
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
              Vary: "Accept-Encoding",
              ETag: etag,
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
        ETag: makeEtag(stat),
        "Cache-Control": cacheControl,
        ...(COMPRESSIBLE_EXTS.has(ext) ? { Vary: "Accept-Encoding" } : {}),
      };

      serveFileWithRanges(req, res, filePath, stat, baseHeaders);
    } catch {
      if (!res.headersSent) {
        res.writeHead(500, { ...securityHeaders(), "Content-Type": "text/plain; charset=utf-8" });
        res.end("Internal Server Error");
      } else if (!res.writableEnded) {
        res.destroy();
      }
    }
  });

  attachDevSignalServer(server, { host, port });

  return {
    server,
    host,
    port,
    paths: { pubDir, pocDistDir, sharedDistrosDir, unkernelDistDir },
  };
}

const isDirectEntry =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectEntry) {
  const { server, host, port, paths } = createDevServer();
  server.listen(port, host, () => {
    console.log(`[phx.page] http://${host}:${port}`);
    console.log(`  signal   ws://${host}:${port}/__signal`);
    console.log(`  public   ${paths.pubDir}`);
    console.log(`  poc dist ${paths.pocDistDir}`);
    console.log(`  distros  ${paths.sharedDistrosDir}`);
    console.log(`  unkernel ${paths.unkernelDistDir}`);
  });
}
