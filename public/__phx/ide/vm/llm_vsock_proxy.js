// ============================================================================
// Zero-Leakage Host-Side BYOK LLM Proxy over unkernel vsock (port 4099)
// ============================================================================
// Runs strictly on the browser main thread so API keys never enter Wasm,
// Linux, Elixir, or Web Worker memory. Enforces strict RFC 9110 / RFC 9112
// HTTP/1.1 request head parsing, path traversal checks, upstream error
// redaction, keep-alive pooling, chunked streaming, and immediate abort on
// guest disconnect.

import {
  CRLF2,
  ZERO_CHUNK,
  latin1Enc,
  latin1Dec,
  encodeChunk,
  sanitizeHeaderValue,
  StreamBuffer,
} from "../../shared/http1_wire.js";
import { decodePathConvergent } from "../../shared/path_decode.js";
import { validateEndpointUrl } from "../ai/provider_catalog.js";
import {
  LLM_BRIDGE_PORT,
  LLM_PROVIDERS,
  MAX_HEADER_BYTES,
  MAX_BODY_BYTES,
  CONTINUE_100,
  STATUS_TEXT,
  ROUTES,
  STRIP_REQUEST_HEADERS,
  STRIP_RESPONSE_HEADERS,
  injectAuthHeadersForFormat,
  writeJsonResponse,
  readChunkedBody,
  matchRoute,
  resolveUpstreamTarget,
} from "./llm_proxy_http.js";

export { LLM_BRIDGE_PORT, LLM_PROVIDERS };

const defaultFetch =
  typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;

export const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function hasPathTraversal(rawPath) {
  if (!rawPath || !rawPath.startsWith("/")) return true;
  const hasBad = (s) =>
    s.includes("\\") ||
    s.includes("\0") ||
    s.includes("..") ||
    s.split("/").some((seg) => seg === "." || seg === "..");
  return Boolean(
    decodePathConvergent(rawPath, hasBad, {
      onMalformed: true,
      onUnconverged: true,
      extraConvergenceProbe: false,
    })
  );
}

export function sanitizeUpstreamErrorMessage(err, secretKey = null) {
  const raw =
    typeof err?.message === "string" && err.message ? err.message : String(err || "Network error");
  if (secretKey) {
    const encodedKey = encodeURIComponent(secretKey);
    if (raw.includes(secretKey) || (encodedKey && raw.includes(encodedKey))) {
      return "Upstream request failed";
    }
  }
  let msg = raw
    .replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;'"`]+/gi, "$1[REDACTED]")
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]")
    .replace(/((?:x-api-key|x-goog-api-key|api[_-]?key)\s*[:=]\s*)[^\s&;,'"`]+/gi, "$1[REDACTED]")
    .replace(/([?&]key=)[^&#\s]+/gi, "$1[REDACTED]")
    .replace(
      /\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{12,}|gsk_[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9_-]{8,})\b/g,
      "[REDACTED]"
    )
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim();
  if (!msg) return "Upstream request failed";
  if (msg.length > 240) msg = msg.slice(0, 240);
  return msg;
}

export function parseRequestHead(rawHead) {
  const headText = latin1Dec(rawHead);
  const withoutCrlf = headText.replace(/\r\n/g, "");
  if (withoutCrlf.includes("\r") || withoutCrlf.includes("\n")) {
    return { error: "Bare CR or LF in HTTP request head" };
  }
  const lines = headText.split("\r\n");
  if (!lines.length || !lines[0]) return { error: "Empty request line" };

  const m = /^([A-Z]+) ([^\s\r\n]+) HTTP\/(1)\.([01])$/.exec(lines[0]);
  if (!m) return { error: "Malformed HTTP request line" };

  const method = m[1];
  const rawTarget = m[2];
  const httpMajor = Number(m[3]);
  const httpMinor = Number(m[4]);

  const headerPairs = [];
  const headerMap = new Map();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) return { error: "Empty line inside HTTP headers" };
    const colon = line.indexOf(":");
    if (colon <= 0) return { error: "Malformed HTTP header line" };
    const name = line.slice(0, colon);
    if (!HTTP_HEADER_NAME_RE.test(name)) {
      return { error: "Invalid HTTP header name" };
    }
    const val = line.slice(colon + 1).trim();
    const lk = name.toLowerCase();
    headerPairs.push([name, val, lk]);
    const list = headerMap.get(lk);
    if (list) list.push(val);
    else headerMap.set(lk, [val]);
  }

  const isHttp11 = httpMajor > 1 || (httpMajor === 1 && httpMinor >= 1);
  if (isHttp11) {
    const hostValues = headerMap.get("host") || [];
    if (hostValues.length !== 1) {
      return { error: "HTTP/1.1 requires exactly one Host header" };
    }
    const hostVal = hostValues[0];
    if (!hostVal || /[\u0000-\u0020\u007f/?#@\\]/.test(hostVal)) {
      return { error: "Invalid Host header" };
    }
  }

  const connValues = headerMap.get("connection") || [];
  const connTokens = new Set();
  for (const v of connValues) {
    for (const tok of v.split(",")) {
      const t = tok.trim().toLowerCase();
      if (t) connTokens.add(t);
    }
  }

  let keepAlive;
  if (httpMajor > 1 || (httpMajor === 1 && httpMinor >= 1)) {
    keepAlive = !connTokens.has("close");
  } else {
    keepAlive = connTokens.has("keep-alive");
  }

  // Transfer-Encoding / Content-Length (RFC 9112 request smuggling defense)
  const teValues = headerMap.get("transfer-encoding") || [];
  const clValues = headerMap.get("content-length") || [];

  if (teValues.length > 0 && clValues.length > 0) {
    return { error: "Both Transfer-Encoding and Content-Length headers are forbidden" };
  }

  let isChunked = false;
  if (teValues.length > 0) {
    const teTokens = [];
    for (const v of teValues) {
      for (const tok of v.split(",")) {
        const t = tok.trim().toLowerCase();
        if (t) teTokens.push(t);
      }
    }
    if (teTokens.length !== 1 || teTokens[0] !== "chunked") {
      return { error: "Unsupported Transfer-Encoding (only 'chunked' is allowed)" };
    }
    isChunked = true;
  }

  let contentLength = null;
  if (!isChunked && clValues.length > 0) {
    for (const rawCl of clValues) {
      const trimmed = rawCl.trim();
      if (!/^\d+$/.test(trimmed)) return { error: "Invalid Content-Length" };
      const parsed = Number(trimmed);
      if (!Number.isSafeInteger(parsed)) return { error: "Content-Length overflow" };
      if (contentLength !== null && contentLength !== parsed) {
        return { error: "Conflicting Content-Length headers" };
      }
      contentLength = parsed;
    }
  }

  const expectValues = headerMap.get("expect") || [];
  const expectsContinue = expectValues.some((v) => v.toLowerCase().includes("100-continue"));

  return {
    method,
    rawTarget,
    httpMajor,
    httpMinor,
    headerPairs,
    connTokens,
    keepAlive,
    isChunked,
    contentLength,
    expectsContinue,
  };
}

export function attachLlmProxy(vm, getConfigOrKey, port = LLM_BRIDGE_PORT, options = {}) {
  if (!vm?.vsock?.listen) {
    throw new Error("attachLlmProxy: vm.vsock.listen is not available");
  }

  const doFetch =
    typeof options?.fetchImpl === "function"
      ? options.fetchImpl
      : defaultFetch || (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null);

  const activeConns = new Set();
  const activeControllers = new Set();
  let closed = false;

  async function resolveProviderConfig(provider) {
    if (typeof getConfigOrKey !== "function") return null;
    try {
      const val = await getConfigOrKey(provider);
      if (typeof val === "string") {
        const trimmed = val.trim();
        return {
          apiKey: trimmed.length > 0 ? trimmed : null,
          baseUrl: null,
          apiFormat: null,
        };
      }
      if (val && typeof val === "object") {
        const apiKey = typeof val.apiKey === "string" ? val.apiKey.trim() || null : null;
        const baseUrl = typeof val.baseUrl === "string" ? val.baseUrl.trim() || null : null;
        const apiFormat = typeof val.apiFormat === "string" ? val.apiFormat.trim() || null : null;
        return { apiKey, baseUrl, apiFormat };
      }
      return null;
    } catch {
      return null;
    }
  }

  async function isProviderConfigured(provider) {
    const route = ROUTES.find((r) => r.provider === provider);
    if (!route) return false;
    const cfg = await resolveProviderConfig(provider);
    if (!cfg) return false;
    if (cfg.baseUrl) {
      const check = validateEndpointUrl(cfg.baseUrl);
      if (!check.ok) return false;
      return Boolean(cfg.apiKey) || check.isLoopback;
    }
    if (!route.baseUrl) return false;
    return Boolean(cfg.apiKey);
  }

  async function handleConn(conn) {
    activeConns.add(conn);
    const reader = conn.readable.getReader();
    const writer = conn.writable.getWriter();
    const sb = new StreamBuffer(reader);

    let connClosed = false;
    let currentAc = null;
    conn.closed
      ?.then(() => {
        connClosed = true;
        if (currentAc) currentAc.abort();
      })
      .catch(() => {});

    try {
      for (;;) {
        if (closed || connClosed) break;

        let rawHead;
        try {
          rawHead = await sb.readUntil(CRLF2, MAX_HEADER_BYTES, 0, { eofErrorOnPartial: true });
        } catch (err) {
          if (err?.code === "HEADER_TOO_LARGE") {
            await writeJsonResponse(writer, 431, { error: "Request header fields too large" }).catch(() => {});
          }
          break;
        }
        if (rawHead === null) break;

        const parsed = parseRequestHead(rawHead);
        if (parsed.error) {
          await writeJsonResponse(writer, 400, { error: parsed.error }).catch(() => {});
          break;
        }

        const {
          method,
          rawTarget,
          headerPairs,
          connTokens,
          keepAlive,
          isChunked,
          contentLength,
          expectsContinue,
        } = parsed;

        const hasBody = isChunked || (contentLength !== null && contentLength > 0);
        const headOnly = method === "HEAD";

        if (contentLength !== null && contentLength > MAX_BODY_BYTES) {
          await writeJsonResponse(writer, 413, { error: "Request body too large" }).catch(() => {});
          break;
        }

        if (!rawTarget.startsWith("/")) {
          await writeJsonResponse(writer, 403, { error: "Forbidden: origin-form path required" }).catch(() => {});
          break;
        }
        const qIdx = rawTarget.indexOf("?");
        const rawPath = qIdx === -1 ? rawTarget : rawTarget.slice(0, qIdx);
        const rawQuery = qIdx === -1 ? "" : rawTarget.slice(qIdx + 1);

        if (hasPathTraversal(rawPath)) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: "Forbidden: path traversal rejected" },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        // Built-in health / ping endpoint (no API key required)
        if (rawPath === "/health" || rawPath === "/ping") {
          if (hasBody) {
            if (expectsContinue) await writer.write(CONTINUE_100);
            if (isChunked) {
              try {
                await readChunkedBody(sb);
              } catch (err) {
                const status = err?.code === "PAYLOAD_TOO_LARGE" ? 413 : 400;
                if (err?.code !== "UNEXPECTED_EOF") {
                  await writeJsonResponse(writer, status, { error: err.message }, { keepAlive: false }).catch(() => {});
                }
                break;
              }
            } else {
              await sb.readExact(contentLength);
            }
          }
          const configured = [];
          for (const p of LLM_PROVIDERS) {
            if (await isProviderConfigured(p)) configured.push(p);
          }
          await writeJsonResponse(
            writer,
            200,
            { ok: true, providers: LLM_PROVIDERS, configured },
            { keepAlive, headOnly }
          );
          if (!keepAlive) break;
          continue;
        }

        // Strict allowlist prefix routing
        const route = matchRoute(rawPath);
        if (!route) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            403,
            { error: `Forbidden: route not allowlisted (${rawPath})` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        // Host-only provider config / key lookup (keys NEVER enter guest/Wasm/Worker memory)
        const cfg = await resolveProviderConfig(route.provider);
        const target = resolveUpstreamTarget(route, cfg, rawPath, rawQuery);
        if (!target.ok) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            target.status,
            { error: target.error },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        const { upstreamUrl, effectiveApiFormat, isLoopback } = target;
        const apiKey = cfg?.apiKey || null;
        if (!apiKey && !isLoopback) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            401,
            { error: `Unauthorized: missing API key for ${route.provider}` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }
        if (apiKey && /[\u0000-\u001f\u007f]/.test(apiKey)) {
          const canKeepAlive = keepAlive && !hasBody && !expectsContinue;
          await writeJsonResponse(
            writer,
            401,
            { error: `Unauthorized: invalid API key characters for ${route.provider}` },
            { keepAlive: canKeepAlive, headOnly }
          );
          if (!canKeepAlive) break;
          continue;
        }

        // Route & key validated, acknowledge Expect: 100-continue before reading body
        if (expectsContinue) {
          await writer.write(CONTINUE_100);
        }

        let reqBody = null;
        if (isChunked) {
          try {
            reqBody = await readChunkedBody(sb);
          } catch (err) {
            const status = err?.code === "PAYLOAD_TOO_LARGE" ? 413 : 400;
            if (err?.code !== "UNEXPECTED_EOF") {
              await writeJsonResponse(writer, status, { error: err.message }).catch(() => {});
            }
            break;
          }
        } else if (contentLength !== null && contentLength > 0) {
          reqBody = await sb.readExact(contentLength);
        }

        const outHeaders = new Headers();
        for (const [name, val, lk] of headerPairs) {
          if (STRIP_REQUEST_HEADERS.has(lk) || connTokens.has(lk)) continue;
          try {
            outHeaders.append(name, val);
          } catch {
            // Skip any header name/value disallowed by Fetch API
          }
        }
        try {
          injectAuthHeadersForFormat(outHeaders, effectiveApiFormat, apiKey);
        } catch {
          await writeJsonResponse(
            writer,
            401,
            { error: `Unauthorized: invalid API key characters for ${route.provider}` },
            { keepAlive, headOnly }
          ).catch(() => {});
          if (!keepAlive) break;
          continue;
        }

        const fetchInit = {
          method,
          headers: outHeaders,
          credentials: "omit",
          redirect: "error",
        };
        if (method !== "GET" && method !== "HEAD" && reqBody !== null) {
          fetchInit.body = reqBody;
        }

        const ac = new AbortController();
        currentAc = ac;
        activeControllers.add(ac);
        fetchInit.signal = ac.signal;
        if (closed || connClosed) {
          ac.abort();
          break;
        }

        let res;
        try {
          if (!doFetch) throw new Error("fetch is unavailable");
          res = await doFetch(upstreamUrl.href, fetchInit);
        } catch (err) {
          activeControllers.delete(ac);
          currentAc = null;
          if (closed || connClosed || ac.signal.aborted) break;
          await writeJsonResponse(
            writer,
            502,
            { error: `Upstream fetch failed (${sanitizeUpstreamErrorMessage(err, apiKey)})` },
            { keepAlive: false, headOnly }
          ).catch(() => {});
          break;
        }

        const noBody =
          headOnly ||
          res.status === 204 ||
          res.status === 205 ||
          res.status === 304 ||
          (res.status >= 100 && res.status < 200);
        const reason = res.statusText || STATUS_TEXT[res.status] || "OK";
        let respHead = `HTTP/1.1 ${res.status} ${sanitizeHeaderValue(reason)}\r\n`;

        for (const [name, val] of res.headers.entries()) {
          const lk = name.toLowerCase();
          if (STRIP_RESPONSE_HEADERS.has(lk)) continue;
          respHead += `${name}: ${sanitizeHeaderValue(val)}\r\n`;
        }

        if (!noBody) {
          respHead += "Transfer-Encoding: chunked\r\n";
        }
        respHead += `Connection: ${keepAlive ? "keep-alive" : "close"}\r\n\r\n`;

        let streamOk = true;
        let bodyReader = null;
        try {
          await writer.write(latin1Enc(respHead));

          if (noBody) {
            try { await res.body?.cancel(); } catch {}
          } else if (res.body) {
            bodyReader = res.body.getReader();
            while (true) {
              const { value, done } = await bodyReader.read();
              if (done) break;
              if (value && value.byteLength > 0) {
                await writer.write(encodeChunk(value));
              }
            }
            await writer.write(ZERO_CHUNK);
          } else {
            await writer.write(ZERO_CHUNK);
          }
        } catch {
          streamOk = false;
          ac.abort();
          try { await bodyReader?.cancel(); } catch {}
        } finally {
          try { bodyReader?.releaseLock(); } catch {}
          activeControllers.delete(ac);
          currentAc = null;
        }

        if (!streamOk) {
          try { conn.reset(); } catch {}
          break;
        }
        if (!keepAlive) break;
      }
    } catch {
      // Connection reset / EOF cleaned up in finally
    } finally {
      if (currentAc) {
        currentAc.abort();
        activeControllers.delete(currentAc);
        currentAc = null;
      }
      try { reader.releaseLock(); } catch {}
      try { writer.releaseLock(); } catch {}
      try { conn.close(); } catch {}
      activeConns.delete(conn);
    }
  }

  const listener = vm.vsock.listen(port, (conn) => {
    if (closed) {
      try { conn.reset(); } catch {}
      return;
    }
    handleConn(conn).catch(() => {});
  });

  return {
    port,
    listener,
    close() {
      if (closed) return;
      closed = true;
      try { listener.close(); } catch {}
      for (const ac of activeControllers) {
        try { ac.abort(); } catch {}
      }
      activeControllers.clear();
      for (const conn of activeConns) {
        try { conn.close(); } catch {}
      }
      activeConns.clear();
    },
  };
}
