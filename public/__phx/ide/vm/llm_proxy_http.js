// ============================================================================
// LLM Vsock Proxy HTTP/1.1 Framing, Route Allowlist & Upstream Target Helpers
// ============================================================================
// Pure HTTP/1.1 constants, chunked body reader, auth header injection,
// provider route matching, and origin-contained upstream URL resolution for
// ./llm_vsock_proxy.js.

import { concatBytes, concatUint8Arrays as concatList } from "../../shared/bytes.js";
import { CRLF, latin1Enc, latin1Dec } from "../../shared/http1_wire.js";
import { BLOCKED_SECRET_QUERY_PARAMS } from "../shared/url_ssrf.js";
import { API_FORMATS, validateEndpointUrl } from "../ai/provider_catalog.js";

export const LLM_BRIDGE_PORT = 4099;

export const MAX_HEADER_BYTES = 64 * 1024;
export const MAX_BODY_BYTES = 128 * 1024 * 1024;
export const MAX_TRAILER_LINES = 64;
export const MAX_TRAILER_BYTES = 16384;

const utf8Enc = new TextEncoder();
export const CONTINUE_100 = latin1Enc("HTTP/1.1 100 Continue\r\n\r\n");

export const STATUS_TEXT = Object.freeze({
  100: "Continue",
  200: "OK",
  201: "Created",
  202: "Accepted",
  204: "No Content",
  205: "Reset Content",
  206: "Partial Content",
  301: "Moved Permanently",
  302: "Found",
  304: "Not Modified",
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  408: "Request Timeout",
  413: "Payload Too Large",
  422: "Unprocessable Entity",
  429: "Too Many Requests",
  431: "Request Header Fields Too Large",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
});

export const ROUTES = Object.freeze([
  Object.freeze({
    provider: "anthropic",
    prefix: "/anthropic/",
    baseUrl: "https://api.anthropic.com/",
    origin: "https://api.anthropic.com",
    basePathname: "/",
    defaultApiFormat: "anthropic_messages",
    stripKeyQuery: false,
  }),
  Object.freeze({
    provider: "openai",
    prefix: "/openai/",
    baseUrl: "https://api.openai.com/",
    origin: "https://api.openai.com",
    basePathname: "/",
    defaultApiFormat: "openai_chat",
    stripKeyQuery: false,
  }),
  Object.freeze({
    provider: "gemini",
    prefix: "/gemini/",
    baseUrl: "https://generativelanguage.googleapis.com/",
    origin: "https://generativelanguage.googleapis.com",
    basePathname: "/",
    defaultApiFormat: "gemini",
    stripKeyQuery: true,
  }),
  Object.freeze({
    provider: "openrouter",
    prefix: "/openrouter/",
    baseUrl: "https://openrouter.ai/api/",
    origin: "https://openrouter.ai",
    basePathname: "/api/",
    defaultApiFormat: "openai_chat",
    stripKeyQuery: false,
  }),
  Object.freeze({
    provider: "custom",
    prefix: "/custom/",
    baseUrl: null,
    origin: null,
    basePathname: null,
    defaultApiFormat: "openai_chat",
    stripKeyQuery: false,
  }),
]);

export const LLM_PROVIDERS = ROUTES.map((r) => r.provider);

export const STRIP_REQUEST_HEADERS = new Set([
  // Guest auth headers are NEVER forwarded to upstream
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-goog-api-key",
  // Force uncompressed / browser-managed encoding
  "accept-encoding",
  // Hop-by-hop, framing, host, and browser-managed headers
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "content-length",
  "te",
  "trailer",
  "upgrade",
  "expect",
  "cookie",
  "origin",
  "referer",
]);

export const STRIP_RESPONSE_HEADERS = new Set([
  "content-encoding",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
]);

export function injectAuthHeadersForFormat(headers, apiFormat, apiKey) {
  if (apiFormat === "anthropic_messages") {
    if (apiKey) headers.set("x-api-key", apiKey);
    if (!headers.has("anthropic-version")) {
      headers.set("anthropic-version", "2023-06-01");
    }
    headers.set("anthropic-dangerous-direct-browser-access", "true");
  } else if (apiFormat === "gemini") {
    if (apiKey) headers.set("x-goog-api-key", apiKey);
  } else {
    if (apiKey) headers.set("authorization", `Bearer ${apiKey}`);
  }
}

export function stripKeyQueryParam(rawQuery) {
  if (!rawQuery) return "";
  const params = new URLSearchParams(rawQuery);
  for (const k of Array.from(params.keys())) {
    const lk = k.toLowerCase();
    if (BLOCKED_SECRET_QUERY_PARAMS.has(lk)) {
      params.delete(k);
    }
  }
  return params.toString();
}

export async function writeJsonResponse(
  writer,
  status,
  payload,
  { keepAlive = false, headOnly = false } = {}
) {
  const body = utf8Enc.encode(JSON.stringify(payload));
  const reason = STATUS_TEXT[status] || "Error";
  const head =
    `HTTP/1.1 ${status} ${reason}\r\n` +
    `Content-Type: application/json; charset=utf-8\r\n` +
    `Content-Length: ${body.byteLength}\r\n` +
    `Cache-Control: no-store\r\n` +
    `Connection: ${keepAlive ? "keep-alive" : "close"}\r\n\r\n`;
  const headBytes = latin1Enc(head);
  if (headOnly) {
    await writer.write(headBytes);
  } else {
    await writer.write(concatBytes(headBytes, body));
  }
}

export async function readChunkedBody(sb) {
  const chunks = [];
  let total = 0;

  while (true) {
    const sizeLineBytes = await sb.readUntil(CRLF, 4096);
    if (sizeLineBytes === null) {
      const err = new Error("Unexpected EOF in chunked body");
      err.code = "UNEXPECTED_EOF";
      throw err;
    }
    const sizeText = latin1Dec(sizeLineBytes).split(";")[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeText)) {
      const err = new Error(`Malformed chunk size: ${sizeText}`);
      err.code = "BAD_REQUEST";
      throw err;
    }
    const size = parseInt(sizeText, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      const err = new Error("Invalid chunk size");
      err.code = "BAD_REQUEST";
      throw err;
    }
    if (size === 0) {
      let trailerLines = 0;
      let trailerBytes = 0;
      while (true) {
        const trailerLine = await sb.readUntil(CRLF, 4096);
        if (trailerLine === null) {
          const err = new Error("Unexpected EOF in chunked trailers");
          err.code = "UNEXPECTED_EOF";
          throw err;
        }
        if (trailerLine.length === 0) break;
        trailerLines += 1;
        trailerBytes += trailerLine.byteLength + 2;
        if (trailerLines > MAX_TRAILER_LINES || trailerBytes > MAX_TRAILER_BYTES) {
          const err = new Error("Chunked trailer headers exceed limit");
          err.code = "BAD_REQUEST";
          throw err;
        }
      }
      break;
    }
    total += size;
    if (total > MAX_BODY_BYTES) {
      const err = new Error("Request body too large");
      err.code = "PAYLOAD_TOO_LARGE";
      throw err;
    }
    const data = await sb.readExact(size);
    const term = await sb.readExact(2);
    if (term[0] !== 13 || term[1] !== 10) {
      const err = new Error("Malformed chunk terminator");
      err.code = "BAD_REQUEST";
      throw err;
    }
    chunks.push(data);
  }

  return concatList(chunks);
}

export function joinBridgeUpstreamPath(basePathnameNoTrail, restPath) {
  const baseSegs = basePathnameNoTrail
    ? basePathnameNoTrail.slice(1).split("/").filter(Boolean)
    : [];
  const hasTrailingSlash = restPath.length > 0 && restPath.endsWith("/");
  const restSegs = restPath ? restPath.split("/").filter(Boolean) : [];

  // Deduplicate longest suffix of baseSegs matching prefix of restSegs so custom
  // baseUrls like https://relay.example.com/v1 + guest /openai/v1/chat/completions
  // never produce /v1/v1/chat/completions.
  let overlap = 0;
  const maxOverlap = Math.min(baseSegs.length, restSegs.length);
  for (let k = maxOverlap; k >= 1; k--) {
    let match = true;
    for (let i = 0; i < k; i++) {
      if (baseSegs[baseSegs.length - k + i] !== restSegs[i]) {
        match = false;
        break;
      }
    }
    if (match) {
      overlap = k;
      break;
    }
  }

  const combined = [...baseSegs, ...restSegs.slice(overlap)];
  if (combined.length === 0) return "/";
  return "/" + combined.join("/") + (hasTrailingSlash && restSegs.length > overlap ? "/" : "");
}

export function mergeQueryStrings(baseSearch, requestQuery) {
  if (!baseSearch) return requestQuery ? `?${requestQuery}` : "";
  const merged = new URLSearchParams(baseSearch.startsWith("?") ? baseSearch.slice(1) : baseSearch);
  if (requestQuery) {
    const reqParams = new URLSearchParams(requestQuery);
    for (const [k, v] of reqParams.entries()) {
      if (!merged.has(k)) merged.append(k, v);
    }
  }
  const s = merged.toString();
  return s ? `?${s}` : "";
}

export function matchRoute(rawPath) {
  for (const route of ROUTES) {
    if (rawPath.startsWith(route.prefix)) return route;
  }
  return null;
}

export function resolveUpstreamTarget(route, cfg, rawPath, rawQuery) {
  let targetOrigin;
  let targetProtocol;
  let targetBasePath;
  let baseSearch = "";
  let isLoopback = false;

  if (cfg?.baseUrl) {
    const check = validateEndpointUrl(cfg.baseUrl);
    if (!check.ok) {
      return {
        ok: false,
        status: 403,
        error: `Forbidden: invalid baseUrl for ${route.provider}: ${check.error}`,
      };
    }
    targetOrigin = check.origin;
    targetProtocol = check.parsed.protocol;
    targetBasePath = check.pathname;
    baseSearch = check.search;
    isLoopback = check.isLoopback;
  } else if (route.baseUrl) {
    targetOrigin = route.origin;
    targetProtocol = "https:";
    targetBasePath = route.basePathname === "/" ? "" : route.basePathname.replace(/\/+$/, "");
    isLoopback = false;
  } else {
    return {
      ok: false,
      status: 403,
      error: `Forbidden: no endpoint baseUrl configured for ${route.provider}`,
    };
  }

  const effectiveApiFormat =
    cfg?.apiFormat && Object.hasOwn(API_FORMATS, cfg.apiFormat)
      ? cfg.apiFormat
      : route.defaultApiFormat;
  const shouldStripKeyQuery = route.stripKeyQuery || effectiveApiFormat === "gemini";

  const restPath = rawPath.slice(route.prefix.length).replace(/^\/+/, "");
  const finalQuery = shouldStripKeyQuery ? stripKeyQueryParam(rawQuery) : rawQuery;
  const joinedPath = joinBridgeUpstreamPath(targetBasePath, restPath);
  const mergedSearch = mergeQueryStrings(baseSearch, finalQuery);

  let upstreamUrl;
  try {
    upstreamUrl = new URL(`${joinedPath}${mergedSearch}`, targetOrigin);
  } catch {
    return { ok: false, status: 403, error: "Forbidden: invalid upstream URL" };
  }

  const requiredBasePrefix = targetBasePath === "" ? "/" : `${targetBasePath}/`;
  const pathContained =
    targetBasePath === ""
      ? upstreamUrl.pathname.startsWith("/")
      : upstreamUrl.pathname === targetBasePath ||
        upstreamUrl.pathname.startsWith(requiredBasePrefix);
  const protocolAllowed =
    upstreamUrl.protocol === targetProtocol &&
    (upstreamUrl.protocol === "https:" || (upstreamUrl.protocol === "http:" && isLoopback));

  if (!protocolAllowed || upstreamUrl.origin !== targetOrigin || !pathContained) {
    return { ok: false, status: 403, error: "Forbidden: upstream origin escape rejected" };
  }

  return { ok: true, upstreamUrl, effectiveApiFormat, isLoopback };
}
