// ============================================================================
// R2 static asset serving with Range 206/416 and content negotiation
// ============================================================================

import { baseHeaders } from "./cors.js";

const MANIFEST_CACHE = "public, max-age=60, must-revalidate";
const IMMUTABLE_CACHE = "public, max-age=31536000, immutable, no-transform";

const ALLOWED_ASSET_PREFIXES = new Set(["staging", "v1"]);

// Strict single-segment filename rules paired with prefix check in normalizeAssetKey
const EROFS_FILE_RE = /^[a-z0-9][a-z0-9._-]{0,80}\.erofs$/;
const WASM_FILE_RE = /^([a-z0-9][a-z0-9._-]{0,80})\.wasm$/i;
const KWSNAP_VIRTUAL_FILE_RE = /^([a-z0-9][a-z0-9._-]{0,80})\.kwsnap$/i;
const KWSNAP_RAW_FILE_RE = /^([a-z0-9][a-z0-9._-]{0,80})\.kwsnap\.(zst|br)$/i;

function getAssetPrefix(env) {
  const raw = typeof env?.ASSET_PREFIX === "string" ? env.ASSET_PREFIX.trim() : "";
  if (!raw) return "staging";
  return ALLOWED_ASSET_PREFIXES.has(raw) ? raw : null;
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
  // Must be exactly two path segments <prefix>/<filename>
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

      // RFC 9110 requires evaluating If-None-Match before Range so conditional GETs return 304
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

export async function handleR2AssetRequest(request, env, url, cors) {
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

  // 2. <prefix>/<name>.erofs raw bytes only, no Content-Encoding, full Range 206/416
  if (EROFS_FILE_RE.test(filename)) {
    return serveRawObject(request, env, key, {
      contentType: "application/octet-stream",
      cacheControl: IMMUTABLE_CACHE,
      allowRange: true,
      headersBase: cors,
    });
  }

  // 3. <prefix>/<name>.wasm virtual content negotiation (.wasm.br -> .wasm.gz -> raw .wasm)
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

  // 4. <prefix>/<name>.kwsnap virtual content negotiation (.kwsnap.zst -> .kwsnap.br -> 404)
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

    // Neither zstd nor br accepted or missing in R2 so client falls back to Tier 3 .kwsnap.zst
    return new Response("Not Found", { status: 404, headers: negHeaders });
  }

  // 5. <prefix>/<name>.kwsnap.zst and <prefix>/<name>.kwsnap.br raw octet-stream Tier 3 fallback
  if (KWSNAP_RAW_FILE_RE.test(filename)) {
    return serveRawObject(request, env, key, {
      contentType: "application/octet-stream",
      cacheControl: IMMUTABLE_CACHE,
      allowRange: true,
      headersBase: cors,
    });
  }

  return new Response("Not Found", { status: 404, headers: cors });
}
