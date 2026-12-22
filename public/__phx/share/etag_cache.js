// Share Viewer ETag / Conditional GET Cache, HTTP Response Finalizer, and Asset Helpers

import { MAX_HTTP_RES_BODY_BYTES, gunzipBytes } from "../../p2p_protocol.js";

export const ETAG_CACHE_MAX_ENTRIES = 64;
export const ETAG_CACHE_MAX_BYTES = 16 * 1024 * 1024;
export const ETAG_CACHE_MAX_ENTRY_BYTES = 4 * 1024 * 1024;

export function pruneShareSecretStorage(currentRoomId = null, storage = null) {
  const store =
    storage || (typeof globalThis.sessionStorage !== "undefined" ? globalThis.sessionStorage : null);
  if (!store) return;
  const keepKey = currentRoomId ? `phx_share_k_${currentRoomId}` : null;
  try {
    const toRemove = [];
    for (let i = 0; i < store.length; i++) {
      const k = store.key(i);
      if (typeof k === "string" && k.startsWith("phx_share_k_") && k !== keepKey) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) {
      store.removeItem(k);
    }
  } catch {}
}

export function clearRoomSecretStorage(roomId, storage = null) {
  const store =
    storage || (typeof globalThis.sessionStorage !== "undefined" ? globalThis.sessionStorage : null);
  if (!store || !roomId) return;
  try {
    store.removeItem(`phx_share_k_${roomId}`);
  } catch {}
}

export function getHeader(headers, targetLower) {
  if (!Array.isArray(headers)) return null;
  for (const pair of headers) {
    if (Array.isArray(pair) && typeof pair[0] === "string" && pair[0].toLowerCase() === targetLower) {
      return String(pair[1] ?? "");
    }
  }
  return null;
}

export function rejectWsClientPort(clientPort, reason, code = 1008) {
  try {
    clientPort.postMessage({ type: "error", message: reason });
    clientPort.postMessage({ type: "close", code, reason, wasClean: false });
    clientPort.close();
  } catch {}
}

export class EtagCache {
  constructor() {
    this.entries = new Map(); // path -> { etag, status, statusText, headers, body: Uint8Array }
    this.totalBytes = 0;
  }

  get(path) {
    const entry = this.entries.get(path);
    if (!entry) return null;
    this.entries.delete(path);
    this.entries.set(path, entry);
    return entry;
  }

  set(path, entry) {
    if (!entry || !entry.etag || !entry.body) return;
    const size = entry.body.byteLength;
    if (size > ETAG_CACHE_MAX_ENTRY_BYTES) return;
    if (this.entries.has(path)) {
      this.totalBytes -= this.entries.get(path).body.byteLength;
      this.entries.delete(path);
    }
    this.entries.set(path, entry);
    this.totalBytes += size;
    while (this.entries.size > ETAG_CACHE_MAX_ENTRIES || this.totalBytes > ETAG_CACHE_MAX_BYTES) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      this.totalBytes -= oldest.body.byteLength;
    }
  }

  clear() {
    this.entries.clear();
    this.totalBytes = 0;
  }
}

export function prepareConditionalRequestHeaders(etagCache, upperMethod, path, headers) {
  const outHeaders = Array.isArray(headers) ? headers.map(([k, v]) => [k, v]) : [];
  let cacheHit = null;
  if (upperMethod === "GET" && !getHeader(outHeaders, "if-none-match")) {
    const hit = etagCache.get(path);
    if (hit) {
      cacheHit = hit;
      outHeaders.push(["If-None-Match", hit.etag]);
    }
  }
  return { outHeaders, cacheHit };
}

export async function finalizeCachedHttpResponse(entry, fullBody, etagCache) {
  let finalBody = fullBody;
  if (entry.head.compressed === "gzip" && fullBody.byteLength > 0) {
    finalBody = await gunzipBytes(fullBody, MAX_HTTP_RES_BODY_BYTES);
  }

  const status = Number(entry.head.status) || 200;
  const statusText = String(entry.head.statusText || "");
  const rawHeaders = Array.isArray(entry.head.headers) ? entry.head.headers : [];
  const headers = rawHeaders.filter(
    (pair) => !(Array.isArray(pair) && String(pair[0] || "").trim().toLowerCase() === "set-cookie")
  );

  // Transparent ETag 304 hit from viewer cache
  if (status === 304 && entry.cacheHit) {
    const cachedCopy = new Uint8Array(entry.cacheHit.body.byteLength);
    cachedCopy.set(entry.cacheHit.body);
    return {
      status: entry.cacheHit.status,
      statusText: entry.cacheHit.statusText,
      headers: entry.cacheHit.headers,
      body: cachedCopy,
    };
  }

  // Populate ETag cache for cacheable GET 200 responses
  if (entry.method === "GET" && status === 200) {
    const etag = getHeader(headers, "etag");
    const cacheCtrl = (getHeader(headers, "cache-control") || "").toLowerCase();
    if (etag && !cacheCtrl.includes("no-store")) {
      const cachedCopy = new Uint8Array(finalBody.byteLength);
      cachedCopy.set(finalBody);
      etagCache.set(entry.path, {
        etag,
        status,
        statusText,
        headers,
        body: cachedCopy,
      });
    }
  }

  return { status, statusText, headers, body: finalBody };
}
