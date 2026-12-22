// Shared Web-standard SSRF-hardened upstream proxy core used by BOTH
// infra/images-worker (Cloudflare Workers) and scripts/dev_server.mjs (Node).
// Resolves globalThis.fetch at call time so test stubs intercept cleanly.

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export function createCappedByteStream(sourceStream, maxBytes) {
  let total = 0;
  const limiter = new TransformStream({
    transform(chunk, controller) {
      total += chunk?.byteLength || 0;
      if (total > maxBytes) {
        controller.error(new Error("Upstream response exceeds maximum size limit"));
        return;
      }
      controller.enqueue(chunk);
    },
  });
  sourceStream.pipeTo(limiter.writable).catch(() => {});
  return limiter.readable;
}

function readHeader(headersLike, name) {
  if (!headersLike) return null;
  if (typeof headersLike.get === "function") return headersLike.get(name);
  const raw = headersLike[name.toLowerCase()];
  if (raw === undefined || raw === null) return null;
  return Array.isArray(raw) ? raw.join(", ") : String(raw);
}

function plainError(status, message, baseHeaders) {
  return new Response(message, {
    status,
    headers: {
      ...baseHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export async function proxySanitizedUpstream({
  method,
  requestHeaders,
  targetUrl,
  userAgent,
  extraUpstreamHeaders = null,
  safeRequestHeaders = [],
  safeResponseHeaders = [],
  extraResponseHeaders = null,
  baseResponseHeaders = {},
  maxRedirects = 2,
  maxBytes = 32 * 1024 * 1024,
  ttl200 = 300,
  immutable = false,
  isAllowedRedirect,
  cfCache = false,
  signal = undefined,
  capStream = true,
  tooManyRedirectsMsg = "Bad Gateway (too many upstream redirects)",
  disallowedRedirectMsg = "Bad Gateway (disallowed upstream redirect)",
  tooLargeMsg = "Bad Gateway (upstream response exceeds size limit)",
}) {
  // Strictly sanitized upstream headers (NEVER forward Cookie, Authorization, Origin, Referer, X-Forwarded-*)
  const upstreamHeaders = new Headers();
  upstreamHeaders.set("Accept-Encoding", "identity");
  upstreamHeaders.set("User-Agent", userAgent);
  if (extraUpstreamHeaders) {
    for (const [k, v] of Object.entries(extraUpstreamHeaders)) {
      upstreamHeaders.set(k, v);
    }
  }
  for (const name of safeRequestHeaders) {
    const val = readHeader(requestHeaders, name);
    if (val && !/[\r\n\0]/.test(val)) {
      upstreamHeaders.set(name, val);
    }
  }

  let currentUrl = targetUrl;
  let upstream = null;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const fetchInit = {
      method,
      headers: upstreamHeaders,
      redirect: "manual",
    };
    if (signal) fetchInit.signal = signal;
    if (cfCache) {
      fetchInit.cf = {
        cacheEverything: true,
        cacheTtlByStatus: {
          "200-299": ttl200,
          "404": 60,
        },
      };
    }

    try {
      upstream = await globalThis.fetch(currentUrl.href, fetchInit);
    } catch (err) {
      if (signal?.aborted) throw err;
      return plainError(502, "Bad Gateway", baseResponseHeaders);
    }

    if (REDIRECT_STATUSES.has(upstream.status)) {
      const loc = upstream.headers.get("Location");
      try {
        await upstream.body?.cancel?.();
      } catch {}
      if (hop >= maxRedirects) {
        return plainError(502, tooManyRedirectsMsg, baseResponseHeaders);
      }
      const nextUrl = isAllowedRedirect(loc, currentUrl);
      if (!nextUrl) {
        return plainError(502, disallowedRedirectMsg, baseResponseHeaders);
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
  if (knownLen !== null && knownLen > maxBytes) {
    try {
      await upstream.body?.cancel?.();
    } catch {}
    return plainError(502, tooLargeMsg, baseResponseHeaders);
  }

  const outHeaders = new Headers(baseResponseHeaders);
  if (extraResponseHeaders) {
    for (const [k, v] of Object.entries(extraResponseHeaders)) {
      outHeaders.set(k, v);
    }
  }
  for (const [srcName, dstName] of safeResponseHeaders) {
    const val = upstream.headers.get(srcName);
    if (val !== null) {
      outHeaders.set(dstName, val.replace(/[\r\n\0]+/g, " "));
    }
  }
  if (knownLen !== null) {
    outHeaders.set("Content-Length", String(knownLen));
  }

  if (upstream.status >= 200 && upstream.status < 300) {
    outHeaders.set(
      "Cache-Control",
      immutable
        ? `public, max-age=${ttl200}, immutable, no-transform`
        : `public, max-age=${ttl200}, no-transform`
    );
  } else if (upstream.status === 304) {
    outHeaders.set("Cache-Control", `public, max-age=${ttl200}, no-transform`);
  } else if (upstream.status === 404) {
    outHeaders.set("Cache-Control", "public, max-age=60, no-transform");
  } else {
    outHeaders.set("Cache-Control", "no-store");
  }

  const noBody =
    method === "HEAD" ||
    upstream.status === 204 ||
    upstream.status === 205 ||
    upstream.status === 304 ||
    (upstream.status >= 100 && upstream.status < 200);

  if (noBody) {
    try {
      await upstream.body?.cancel?.();
    } catch {}
    return new Response(null, { status: upstream.status, headers: outHeaders });
  }

  const body =
    upstream.body && capStream ? createCappedByteStream(upstream.body, maxBytes) : upstream.body;
  return new Response(body, { status: upstream.status, headers: outHeaders });
}
