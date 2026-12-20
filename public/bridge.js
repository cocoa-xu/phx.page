// ============================================================================
// Multi-port Host HTTP/1.1 + WebSocket Bridge for Phoenix (:4000) & LiveDebugger (:4007)
// ============================================================================

const latin1Enc = (s) => {
  if (typeof s !== "string") {
    throw new TypeError("latin1Enc expects a string");
  }
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) {
      throw new Error(
        `Invalid non-Latin1 code unit U+${c.toString(16).toUpperCase().padStart(4, "0")} in HTTP wire data`
      );
    }
    b[i] = c;
  }
  return b;
};

const latin1Dec = (b) => {
  let out = "";
  for (let i = 0; i < b.length; i += 8192) {
    out += String.fromCharCode(...b.subarray(i, i + 8192));
  }
  return out;
};

function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function indexOfBytes(haystack, needle, startOffset = 0, haystackLen = haystack.length) {
  const start = Math.max(0, startOffset);
  const limit = haystackLen - needle.length;
  outer: for (let i = start; i <= limit; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

const CRLF2 = new Uint8Array([13, 10, 13, 10]);
const CRLF = new Uint8Array([13, 10]);
const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const WS_PROTO_RE = HTTP_TOKEN_RE;
const MAX_GUEST_HTTP_BODY = 64 * 1024 * 1024;
const MAX_GUEST_WS_FRAME = 16 * 1024 * 1024;
const MAX_GUEST_WS_MSG = 32 * 1024 * 1024;
const SW_CLAIM_TIMEOUT_MS = 1500;
const SW_CLAIM_RELOAD_KEY = "phx_sw_claim_reload_ts";
const SW_CLAIM_RELOAD_WINDOW_MS = 10000;

function isValidWsPath(p) {
  return typeof p === "string" && /^\/[\x21-\x7e]*$/.test(p);
}

function isValidHttpHeaderValue(v) {
  if (typeof v !== "string") return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09) || c === 0x7f || c > 0xff) return false;
  }
  return true;
}

function validateWsProtocols(protocols) {
  if (protocols == null) return [];
  if (!Array.isArray(protocols)) return null;
  const out = [];
  for (const p of protocols) {
    if (typeof p !== "string" || !WS_PROTO_RE.test(p)) return null;
    out.push(p);
  }
  return out;
}

function isTidewavePath(guestPath) {
  const rawPath = String(guestPath || "").split("?")[0].split("#")[0];
  const hasSeg = (s) =>
    s
      .replace(/\\/g, "/")
      .replace(/\/+/g, "/")
      .toLowerCase()
      .split("/")
      .filter(Boolean)
      .some((seg) => seg.split(";")[0] === "tidewave");

  let current = rawPath;
  if (hasSeg(current)) return true;

  let converged = false;
  for (let pass = 1; pass <= 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (hasSeg(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }

  if (!converged) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (next !== current) return true;
  }

  return false;
}

function rejectWsClientPort(clientPort, reason, code = 1008) {
  try {
    clientPort.postMessage({ type: "error", message: reason });
    clientPort.postMessage({ type: "close", code, reason, wasClean: false });
    clientPort.close();
  } catch {}
}

class StreamBuffer {
  constructor(reader) {
    this.reader = reader;
    this.chunks = [];
    this.headIdx = 0;
    this.headOffset = 0;
    this.totalLen = 0;
    this.eof = false;
  }

  _push(chunk) {
    if (!chunk || !chunk.byteLength) return;
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    this.chunks.push(bytes);
    this.totalLen += bytes.byteLength;
  }

  _unshift(chunk) {
    if (!chunk || !chunk.byteLength) return;
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    if (this.headIdx > 0) {
      this.headIdx--;
      this.chunks[this.headIdx] = bytes;
    } else {
      this.chunks.unshift(bytes);
    }
    this.headOffset = 0;
    this.totalLen += bytes.byteLength;
  }

  _compactQueue() {
    if (this.headIdx >= this.chunks.length) {
      this.chunks.length = 0;
      this.headIdx = 0;
      this.headOffset = 0;
    } else if (this.headIdx > 64 && this.headIdx * 2 >= this.chunks.length) {
      this.chunks = this.chunks.slice(this.headIdx);
      this.headIdx = 0;
    }
  }

  async _pullNextChunk() {
    if (this.headIdx < this.chunks.length) {
      const first = this.chunks[this.headIdx];
      const slice = this.headOffset === 0 ? first : first.subarray(this.headOffset);
      this.headIdx++;
      this.headOffset = 0;
      this.totalLen -= slice.byteLength;
      this._compactQueue();
      return slice;
    }
    if (this.eof) return null;
    while (true) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        return null;
      }
      if (value && value.byteLength) {
        return value instanceof Uint8Array ? value : new Uint8Array(value);
      }
    }
  }

  _take(n) {
    if (n === 0) return new Uint8Array(0);
    const first = this.chunks[this.headIdx];
    const firstAvail = first.byteLength - this.headOffset;
    if (n <= firstAvail) {
      const out =
        this.headOffset === 0 && n === first.byteLength
          ? first
          : first.slice(this.headOffset, this.headOffset + n);
      this.headOffset += n;
      this.totalLen -= n;
      if (this.headOffset >= first.byteLength) {
        this.headIdx++;
        this.headOffset = 0;
        this._compactQueue();
      }
      return out;
    }

    const out = new Uint8Array(n);
    let off = 0;
    let remaining = n;
    while (remaining > 0) {
      const chunk = this.chunks[this.headIdx];
      const avail = chunk.byteLength - this.headOffset;
      if (avail <= remaining) {
        out.set(this.headOffset === 0 ? chunk : chunk.subarray(this.headOffset), off);
        off += avail;
        remaining -= avail;
        this.totalLen -= avail;
        this.headIdx++;
        this.headOffset = 0;
      } else {
        out.set(chunk.subarray(this.headOffset, this.headOffset + remaining), off);
        this.headOffset += remaining;
        this.totalLen -= remaining;
        remaining = 0;
      }
    }
    this._compactQueue();
    return out;
  }

  async ensure(n) {
    while (this.totalLen < n && !this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength) this._push(value);
    }
    return this.totalLen >= n;
  }

  async readUntil(markerBytes, maxBytes = 65536) {
    // Fast path: check head chunk in place without copying any trailing body
    if (this.headIdx < this.chunks.length) {
      const first = this.chunks[this.headIdx];
      const avail = first.byteLength - this.headOffset;
      const searchEnd = this.headOffset + Math.min(avail, maxBytes + markerBytes.length);
      const idx = indexOfBytes(first, markerBytes, this.headOffset, searchEnd);
      if (idx !== -1) {
        const matchLen = idx - this.headOffset;
        if (matchLen > maxBytes) throw new Error("HTTP header too large");
        const chunk = first.slice(this.headOffset, idx);
        this.headOffset = idx + markerBytes.length;
        this.totalLen -= matchLen + markerBytes.length;
        if (this.headOffset >= first.byteLength) {
          this.headIdx++;
          this.headOffset = 0;
          this._compactQueue();
        }
        return chunk;
      }
      if (avail > maxBytes) throw new Error("HTTP header too large");
    }

    // Power-of-two growable accumulation + incremental scanOffset -> strictly O(N)
    const capLimit = maxBytes + markerBytes.length;
    let cap = 256;
    let arr = new Uint8Array(cap);
    let len = 0;
    let scanOffset = 0;

    while (true) {
      const chunk = await this._pullNextChunk();
      if (!chunk) return null;

      const toCopy = Math.min(chunk.byteLength, capLimit - len);
      const tail = toCopy < chunk.byteLength ? chunk.subarray(toCopy) : null;
      const needed = len + toCopy;
      if (needed > cap) {
        while (cap < needed) cap *= 2;
        const next = new Uint8Array(cap);
        if (len > 0) next.set(arr.subarray(0, len), 0);
        arr = next;
      }
      arr.set(toCopy === chunk.byteLength ? chunk : chunk.subarray(0, toCopy), len);
      len = needed;

      const idx = indexOfBytes(arr, markerBytes, scanOffset, len);
      if (idx !== -1) {
        if (idx > maxBytes) throw new Error("HTTP header too large");
        const out = arr.slice(0, idx);
        if (tail && tail.byteLength) this._unshift(tail);
        const remStart = idx + markerBytes.length;
        if (remStart < len) this._unshift(arr.slice(remStart, len));
        return out;
      }

      if (len > maxBytes || tail !== null) {
        throw new Error("HTTP header too large");
      }
      scanOffset = Math.max(0, len - (markerBytes.length - 1));
    }
  }

  async readExact(n) {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new Error(`Invalid byte length: ${n}`);
    }
    if (n === 0) return new Uint8Array(0);
    const ok = await this.ensure(n);
    if (!ok) throw new Error("Unexpected EOF");
    return this._take(n);
  }

  async readRest(maxBytes = MAX_GUEST_HTTP_BODY) {
    if (this.totalLen > maxBytes) {
      throw new Error(`Guest HTTP response body exceeds maximum size (${maxBytes} bytes)`);
    }
    while (!this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength) {
        if (this.totalLen + value.byteLength > maxBytes) {
          throw new Error(`Guest HTTP response body exceeds maximum size (${maxBytes} bytes)`);
        }
        this._push(value);
      }
    }
    return this._take(this.totalLen);
  }
}

const MAX_COOKIES = 128;
const MAX_COOKIE_LENGTH = 4096;

export class CookieJar {
  constructor() {
    this.cookies = new Map();
  }

  ingestSetCookie(headerValue) {
    if (!headerValue || typeof headerValue !== "string") return;
    if (!isValidHttpHeaderValue(headerValue)) return;
    const parts = headerValue.split(";");
    const pair = parts[0].trim();
    const eq = pair.indexOf("=");
    if (eq <= 0) return;
    const name = pair.slice(0, eq).trim();
    const val = pair.slice(eq + 1).trim();
    if (!HTTP_TOKEN_RE.test(name) || !isValidHttpHeaderValue(val)) return;

    let expired = false;
    let hasMaxAge = false;
    for (let i = 1; i < parts.length; i++) {
      const rawAttr = parts[i].trim();
      if (!rawAttr) continue;
      const attrEq = rawAttr.indexOf("=");
      if (attrEq <= 0) continue;
      const attrName = rawAttr.slice(0, attrEq).trim().toLowerCase();
      const attrVal = rawAttr.slice(attrEq + 1).trim();
      if (attrName === "max-age") {
        if (/^-?\d+$/.test(attrVal)) {
          hasMaxAge = true;
          expired = Number(attrVal) <= 0;
        }
      } else if (attrName === "expires" && !hasMaxAge) {
        const expiresMs = Date.parse(attrVal);
        if (Number.isFinite(expiresMs) && expiresMs <= Date.now()) {
          expired = true;
        }
      }
    }

    if (expired) {
      this.cookies.delete(name);
      return;
    }

    if (name.length + val.length > MAX_COOKIE_LENGTH) {
      return;
    }

    if (this.cookies.has(name)) {
      this.cookies.delete(name);
    }
    this.cookies.set(name, val);
    while (this.cookies.size > MAX_COOKIES) {
      const oldestKey = this.cookies.keys().next().value;
      if (oldestKey === undefined) break;
      this.cookies.delete(oldestKey);
    }
  }

  headerValue() {
    if (!this.cookies.size) return "";
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
  }
}

const MAX_CONCURRENT_GUEST_HTTP = 8;
const GUEST_HTTP_TIMEOUT_MS = 35000;
let activeGuestHttp = 0;
const guestHttpQueue = [];

function withGuestHttpSlot(fn) {
  return new Promise((resolve, reject) => {
    const run = async () => {
      activeGuestHttp++;
      try {
        resolve(await fn());
      } catch (err) {
        reject(err);
      } finally {
        activeGuestHttp--;
        const next = guestHttpQueue.shift();
        if (next) next();
      }
    };
    if (activeGuestHttp < MAX_CONCURRENT_GUEST_HTTP) run();
    else guestHttpQueue.push(run);
  });
}

async function guestHttpRequestOnce(vm, port, req, cookieJar, state = null) {
  const method = String(req.method || "GET").toUpperCase();
  if (!HTTP_TOKEN_RE.test(method)) {
    throw new Error("Invalid HTTP request method");
  }
  const path = req.path || "/";
  if (!isValidWsPath(path)) {
    throw new Error("Invalid HTTP request path");
  }
  const bodyBytes = req.body ? new Uint8Array(req.body) : null;
  const hostHeader = `127.0.0.1:${port}`;

  const skip = new Set(["host", "connection", "content-length", "transfer-encoding", "cookie", "origin"]);
  // Tidewave MCP explicitly rejects requests carrying an Origin header (CSRF defense).
  const includeOrigin = !isTidewavePath(path);
  let head = `${method} ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\n${includeOrigin ? `Origin: http://${hostHeader}\r\n` : ""}`;
  let hasAcceptEncoding = false;
  for (const [k, v] of req.headers || []) {
    if (typeof k !== "string" || !HTTP_TOKEN_RE.test(k)) {
      throw new Error("Invalid HTTP header name");
    }
    const valStr = String(v);
    if (!isValidHttpHeaderValue(valStr)) {
      throw new Error(`Invalid HTTP header value for ${k}`);
    }
    const lk = k.toLowerCase();
    if (skip.has(lk)) continue;
    if (lk === "accept-encoding") hasAcceptEncoding = true;
    head += `${k}: ${valStr}\r\n`;
  }
  if (!hasAcceptEncoding) head += "Accept-Encoding: identity\r\n";

  const cookieStr = cookieJar ? cookieJar.headerValue() : "";
  if (cookieStr) {
    if (!isValidHttpHeaderValue(cookieStr)) {
      throw new Error("Invalid Cookie header value");
    }
    head += `Cookie: ${cookieStr}\r\n`;
  }

  if (bodyBytes && bodyBytes.byteLength > 0) {
    head += `Content-Length: ${bodyBytes.byteLength}\r\n`;
  } else if (method === "POST" || method === "PUT" || method === "PATCH") {
    head += "Content-Length: 0\r\n";
  }
  head += "Connection: close\r\n\r\n";

  const headBytes = latin1Enc(head);

  const timeoutMs =
    Number.isFinite(Number(req?.timeoutMs)) && Number(req.timeoutMs) > 0
      ? Number(req.timeoutMs)
      : GUEST_HTTP_TIMEOUT_MS;
  const ac = typeof AbortController === "function" ? new AbortController() : null;
  let sock = null;
  let writer = null;
  let reader = null;
  let timer = null;
  let timedOut = false;

  const abortSocketResources = () => {
    try { writer?.abort(new Error("Guest HTTP request timed out")).catch(() => {}); } catch {}
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel(new Error("Guest HTTP request timed out")).catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    try { sock?.close(); } catch {}
  };

  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      try { ac?.abort(new Error("Guest HTTP request timed out")); } catch {}
      abortSocketResources();
      reject(new Error(`Guest HTTP request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  const exchangePromise = (async () => {
    try {
      sock = await vm.connect(port);
    } catch (err) {
      if (state) state.connectFailed = true;
      throw err;
    }

    if (timedOut || ac?.signal?.aborted) {
      try { sock?.close(); } catch {}
      throw new Error(`Guest HTTP request timed out after ${timeoutMs}ms`);
    }

    writer = sock.writable.getWriter();
    reader = sock.readable.getReader();
    const sb = new StreamBuffer(reader);

    try {
      if (state) state.wrote = true;
      if (bodyBytes && bodyBytes.byteLength > 0) {
        await writer.write(concatBytes(headBytes, bodyBytes));
      } else {
        await writer.write(headBytes);
      }
      await writer.close().catch(() => {});

      const rawHead = await sb.readUntil(CRLF2);
      if (!rawHead) throw new Error("Guest closed connection before HTTP response headers");

      const lines = latin1Dec(rawHead).split("\r\n");
      const statusLine = lines[0] || "";
      const m = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
      if (!m) throw new Error(`Malformed HTTP status line: ${statusLine}`);
      const status = Number(m[1]);
      const statusText = m[2] || "";

      const headers = [];
      let contentLength = null;
      let isChunked = false;
      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(":");
        if (idx <= 0) continue;
        const name = lines[i].slice(0, idx).trim();
        const val = lines[i].slice(idx + 1).trim();
        const lk = name.toLowerCase();
        if (lk === "set-cookie" && cookieJar) cookieJar.ingestSetCookie(val);
        if (lk === "content-length") {
          const clStr = val.trim();
          if (!/^\d+$/.test(clStr)) {
            throw new Error(`Malformed Content-Length header: ${val}`);
          }
          const parsedCl = Number(clStr);
          if (!Number.isSafeInteger(parsedCl) || parsedCl < 0) {
            throw new Error(`Invalid Content-Length header: ${val}`);
          }
          if (contentLength !== null && contentLength !== parsedCl) {
            throw new Error("Conflicting Content-Length headers");
          }
          contentLength = parsedCl;
        }
        if (lk === "transfer-encoding" && val.toLowerCase().includes("chunked")) isChunked = true;
        headers.push([name, val]);
      }

      let body = new Uint8Array(0);
      if (
        method !== "HEAD" &&
        status !== 204 &&
        status !== 205 &&
        status !== 304 &&
        !(status >= 100 && status < 200)
      ) {
        if (isChunked) {
          const chunks = [];
          let total = 0;
          while (true) {
            const lineBytes = await sb.readUntil(CRLF, 4096);
            if (!lineBytes) throw new Error("Unexpected EOF in chunked response");
            const sizeHex = latin1Dec(lineBytes).split(";")[0].trim();
            if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
              throw new Error(`Malformed HTTP chunk size: ${sizeHex}`);
            }
            const size = parseInt(sizeHex, 16);
            if (!Number.isSafeInteger(size) || size < 0) {
              throw new Error(`Invalid HTTP chunk size: ${sizeHex}`);
            }
            if (size === 0) {
              while (true) {
                const trailer = await sb.readUntil(CRLF, 4096).catch(() => null);
                if (!trailer || trailer.length === 0) break;
              }
              break;
            }
            if (size > MAX_GUEST_HTTP_BODY || total + size > MAX_GUEST_HTTP_BODY) {
              throw new Error(
                `Guest HTTP chunked response body exceeds maximum size (${MAX_GUEST_HTTP_BODY} bytes)`
              );
            }
            chunks.push(await sb.readExact(size));
            const term = await sb.readExact(2);
            if (term[0] !== 13 || term[1] !== 10) {
              throw new Error("Malformed HTTP chunk terminator");
            }
            total += size;
          }
          body = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            body.set(c, off);
            off += c.length;
          }
        } else if (contentLength !== null) {
          if (contentLength > MAX_GUEST_HTTP_BODY) {
            throw new Error(
              `Guest HTTP response body exceeds maximum size (${MAX_GUEST_HTTP_BODY} bytes)`
            );
          }
          body = contentLength > 0 ? await sb.readExact(contentLength) : new Uint8Array(0);
        } else {
          body = await sb.readRest(MAX_GUEST_HTTP_BODY);
        }
      }

      return { status, statusText, headers, body };
    } finally {
      try { writer?.releaseLock(); } catch {}
      try { reader?.releaseLock(); } catch {}
      try { sock?.close(); } catch {}
    }
  })();
  exchangePromise.catch(() => {});

  try {
    return await Promise.race([exchangePromise, timeoutPromise]);
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    if (timedOut) {
      abortSocketResources();
    }
  }
}

export async function guestHttpRequest(vm, port, req, cookieJar) {
  const method = String(req.method || "GET").toUpperCase();
  const idempotent = method === "GET" || method === "HEAD";
  const maxAttempts = idempotent ? 3 : 2;
  let lastErr;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const state = { connectFailed: false, wrote: false };
    try {
      return await withGuestHttpSlot(() => guestHttpRequestOnce(vm, port, req, cookieJar, state));
    } catch (err) {
      lastErr = err;
      const msg = String(err?.message || err);
      const retryable = idempotent
        ? msg.includes("ECONNREFUSED") ||
          msg.includes("Connection refused") ||
          msg.includes("before HTTP response headers") ||
          msg.includes("Unexpected EOF")
        : !state.wrote &&
          state.connectFailed &&
          (msg.includes("ECONNREFUSED") || msg.includes("Connection refused"));
      if (!retryable || attempt + 1 >= maxAttempts) throw err;
      await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
    }
  }
  throw lastErr;
}

function encodeClientWsFrame(opcode, payloadBytes) {
  const len = payloadBytes.length;
  const mask = new Uint8Array(4);
  crypto.getRandomValues(mask);

  let headerLen = 2 + 4;
  if (len >= 126 && len <= 65535) headerLen += 2;
  else if (len > 65535) headerLen += 8;

  const frame = new Uint8Array(headerLen + len);
  frame[0] = 0x80 | (opcode & 0x0f);
  let off = 2;
  if (len < 126) {
    frame[1] = 0x80 | len;
  } else if (len <= 65535) {
    frame[1] = 0x80 | 126;
    frame[2] = (len >>> 8) & 0xff;
    frame[3] = len & 0xff;
    off = 4;
  } else {
    frame[1] = 0x80 | 127;
    const big = BigInt(len);
    for (let i = 0; i < 8; i++) {
      frame[2 + i] = Number((big >> BigInt(56 - i * 8)) & 0xffn);
    }
    off = 10;
  }

  frame.set(mask, off);
  off += 4;
  for (let i = 0; i < len; i++) {
    frame[off + i] = payloadBytes[i] ^ mask[i & 3];
  }
  return frame;
}

async function readServerWsFrame(sb) {
  const ok = await sb.ensure(2);
  if (!ok) return null;
  const h = await sb.readExact(2);
  const fin = Boolean(h[0] & 0x80);
  const opcode = h[0] & 0x0f;
  const masked = Boolean(h[1] & 0x80);
  let len = h[1] & 0x7f;

  if (len === 126) {
    const ext = await sb.readExact(2);
    len = (ext[0] << 8) | ext[1];
  } else if (len === 127) {
    const ext = await sb.readExact(8);
    let big = 0n;
    for (let i = 0; i < 8; i++) big = (big << 8n) | BigInt(ext[i]);
    if (big > BigInt(MAX_GUEST_WS_FRAME)) {
      const err = new Error(`WebSocket frame exceeds maximum size (${MAX_GUEST_WS_FRAME} bytes)`);
      err.wsCode = 1009;
      throw err;
    }
    len = Number(big);
  }

  if (!Number.isSafeInteger(len) || len < 0 || len > MAX_GUEST_WS_FRAME) {
    const err = new Error(`WebSocket frame exceeds maximum size (${MAX_GUEST_WS_FRAME} bytes)`);
    err.wsCode = 1009;
    throw err;
  }

  const maskKey = masked ? await sb.readExact(4) : null;
  const payload = len > 0 ? await sb.readExact(len) : new Uint8Array(0);
  if (maskKey) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
  }
  return { fin, opcode, payload };
}

export async function openGuestWebSocket(
  vm,
  port,
  path,
  protocols,
  cookieJar,
  clientPort,
  activeConnections = null
) {
  if (!isValidWsPath(path)) {
    rejectWsClientPort(clientPort, "Invalid WebSocket path", 1008);
    return;
  }
  const validProtos = validateWsProtocols(protocols);
  if (validProtos === null) {
    rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
    return;
  }

  let closed = false;
  let sock = null;
  let writer = null;
  let reader = null;

  const cleanup = (code = 1006, reason = "", wasClean = false) => {
    if (closed) return;
    closed = true;
    if (activeConnections) activeConnections.delete(cleanup);
    try {
      clientPort.postMessage({ type: "close", code, reason, wasClean });
      clientPort.close();
    } catch {}
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel().catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    try { sock?.close(); } catch {}
  };

  if (activeConnections) activeConnections.add(cleanup);

  try {
    sock = await vm.connect(port);
  } catch (err) {
    if (activeConnections) activeConnections.delete(cleanup);
    if (closed) return;
    closed = true;
    const msg = String(err?.message || err);
    rejectWsClientPort(clientPort, msg, 1006);
    return;
  }

  if (closed) {
    try { sock.close(); } catch {}
    return;
  }

  writer = sock.writable.getWriter();
  reader = sock.readable.getReader();
  const sb = new StreamBuffer(reader);
  const utf8Dec = new TextDecoder();
  const utf8Enc = new TextEncoder();

  try {
    const keyBytes = new Uint8Array(16);
    crypto.getRandomValues(keyBytes);
    const wsKey = btoa(String.fromCharCode(...keyBytes));
    const hostHeader = `127.0.0.1:${port}`;

    let req =
      `GET ${path} HTTP/1.1\r\n` +
      `Host: ${hostHeader}\r\n` +
      `Origin: http://${hostHeader}\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${wsKey}\r\n` +
      `Sec-WebSocket-Version: 13\r\n`;
    if (validProtos.length) req += `Sec-WebSocket-Protocol: ${validProtos.join(", ")}\r\n`;
    const cookieStr = cookieJar ? cookieJar.headerValue() : "";
    if (cookieStr) {
      if (!isValidHttpHeaderValue(cookieStr)) {
        throw new Error("Invalid Cookie header value");
      }
      req += `Cookie: ${cookieStr}\r\n`;
    }
    req += "\r\n";

    await writer.write(latin1Enc(req));

    const rawHead = await sb.readUntil(CRLF2);
    if (!rawHead) throw new Error("EOF during WebSocket handshake");
    const lines = latin1Dec(rawHead).split("\r\n");
    if (!lines[0].includes(" 101 ")) {
      throw new Error(`WebSocket upgrade rejected: ${lines[0]}`);
    }

    let selectedProtocol = "";
    for (let i = 1; i < lines.length; i++) {
      const idx = lines[i].indexOf(":");
      if (idx <= 0) continue;
      const k = lines[i].slice(0, idx).trim().toLowerCase();
      const v = lines[i].slice(idx + 1).trim();
      if (k === "sec-websocket-protocol") selectedProtocol = v;
      if (k === "set-cookie" && cookieJar) cookieJar.ingestSetCookie(v);
    }

    clientPort.onmessage = async (ev) => {
      const m = ev.data;
      if (!m || closed) return;
      try {
        if (m.type === "send") {
          const opcode = m.binary ? 0x2 : 0x1;
          const bytes = m.binary ? new Uint8Array(m.data) : utf8Enc.encode(m.data);
          await writer.write(encodeClientWsFrame(opcode, bytes));
        } else if (m.type === "close") {
          const code = m.code ?? 1000;
          const rBytes = utf8Enc.encode(m.reason || "");
          const payload = new Uint8Array(2 + rBytes.length);
          payload[0] = (code >>> 8) & 0xff;
          payload[1] = code & 0xff;
          payload.set(rBytes, 2);
          await writer.write(encodeClientWsFrame(0x8, payload));
          cleanup(code, m.reason || "", true);
        }
      } catch {
        cleanup(1006, "write error", false);
      }
    };
    clientPort.start();
    clientPort.postMessage({ type: "open", protocol: selectedProtocol });

    let fragOpcode = null;
    let fragChunks = [];
    let fragBytes = 0;

    while (!closed) {
      const frame = await readServerWsFrame(sb);
      if (!frame) {
        cleanup(1006, "EOF", false);
        break;
      }
      if (frame.opcode === 0x9) {
        await writer.write(encodeClientWsFrame(0xA, frame.payload)).catch(() => {});
        continue;
      }
      if (frame.opcode === 0xA) continue;
      if (frame.opcode === 0x8) {
        let code = 1000;
        let reason = "";
        if (frame.payload.length >= 2) {
          code = (frame.payload[0] << 8) | frame.payload[1];
          reason = utf8Dec.decode(frame.payload.subarray(2));
        }
        await writer.write(encodeClientWsFrame(0x8, frame.payload.subarray(0, 2))).catch(() => {});
        cleanup(code, reason, true);
        break;
      }
      if (frame.opcode === 0x1 || frame.opcode === 0x2) {
        if (frame.fin) {
          if (frame.opcode === 0x1) {
            clientPort.postMessage({ type: "message", binary: false, data: utf8Dec.decode(frame.payload) });
          } else {
            const buf =
              frame.payload.byteOffset === 0 && frame.payload.byteLength === frame.payload.buffer.byteLength
                ? frame.payload.buffer
                : frame.payload.buffer.slice(
                    frame.payload.byteOffset,
                    frame.payload.byteOffset + frame.payload.byteLength
                  );
            clientPort.postMessage({ type: "message", binary: true, data: buf }, [buf]);
          }
        } else {
          fragOpcode = frame.opcode;
          fragChunks = [frame.payload];
          fragBytes = frame.payload.byteLength;
          if (fragBytes > MAX_GUEST_WS_MSG) {
            fragOpcode = null;
            fragChunks = [];
            fragBytes = 0;
            const err = new Error(`WebSocket message exceeds maximum size (${MAX_GUEST_WS_MSG} bytes)`);
            err.wsCode = 1009;
            throw err;
          }
        }
      } else if (frame.opcode === 0x0 && fragOpcode !== null) {
        fragBytes += frame.payload.byteLength;
        if (fragBytes > MAX_GUEST_WS_MSG) {
          fragOpcode = null;
          fragChunks = [];
          fragBytes = 0;
          const err = new Error(`WebSocket message exceeds maximum size (${MAX_GUEST_WS_MSG} bytes)`);
          err.wsCode = 1009;
          throw err;
        }
        fragChunks.push(frame.payload);
        if (frame.fin) {
          const full = new Uint8Array(fragBytes);
          let off = 0;
          for (const c of fragChunks) {
            full.set(c, off);
            off += c.length;
          }
          if (fragOpcode === 0x1) {
            clientPort.postMessage({ type: "message", binary: false, data: utf8Dec.decode(full) });
          } else {
            clientPort.postMessage({ type: "message", binary: true, data: full.buffer }, [full.buffer]);
          }
          fragOpcode = null;
          fragChunks = [];
          fragBytes = 0;
        }
      }
    }
  } catch (err) {
    const closeCode = typeof err?.wsCode === "number" ? err.wsCode : 1006;
    const reason = String(err?.message || err);
    if (!closed && closeCode === 1009 && writer) {
      const closePayload = new Uint8Array(2);
      closePayload[0] = (1009 >>> 8) & 0xff;
      closePayload[1] = 1009 & 0xff;
      await writer.write(encodeClientWsFrame(0x8, closePayload)).catch(() => {});
    }
    if (!closed) {
      try {
        clientPort.postMessage({ type: "error", message: reason });
      } catch {}
    }
    cleanup(closeCode, reason, false);
  }
}

export async function ensureServiceWorkerReady(swUrl = "/sw.js") {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
    const isSecure =
      typeof window !== "undefined" &&
      (window.isSecureContext === true ||
        window.location?.protocol === "https:" ||
        window.location?.hostname === "localhost" ||
        window.location?.hostname === "127.0.0.1");
    throw new Error(
      isSecure
        ? "This in-app browser disables Service Workers. Open phx.page in Safari, Chrome, or Firefox."
        : "HTTPS or localhost is required for Service Worker support."
    );
  }
  const reg = await navigator.serviceWorker.register(swUrl, { scope: "/" });
  reg.update().catch(() => {});
  const readyReg = (await navigator.serviceWorker.ready) || reg;
  if (!navigator.serviceWorker.controller) {
    const activeWorker = readyReg?.active || reg?.active || null;
    const controlled = await new Promise((resolve) => {
      if (navigator.serviceWorker.controller) {
        resolve(true);
        return;
      }
      let settled = false;
      const finish = (ok) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
        resolve(ok);
      };
      const onControllerChange = () => {
        if (navigator.serviceWorker.controller) finish(true);
      };
      navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);
      const timer = setTimeout(
        () => finish(Boolean(navigator.serviceWorker.controller)),
        SW_CLAIM_TIMEOUT_MS
      );
      if (activeWorker && typeof activeWorker.postMessage === "function") {
        try {
          activeWorker.postMessage({ type: "phx-claim" });
        } catch {}
      }
    });

    if (!controlled && !navigator.serviceWorker.controller) {
      const now = Date.now();
      let recentlyReloaded = false;
      try {
        const prev = Number(sessionStorage.getItem(SW_CLAIM_RELOAD_KEY) || "0");
        if (Number.isFinite(prev) && prev > 0 && now - prev < SW_CLAIM_RELOAD_WINDOW_MS) {
          recentlyReloaded = true;
        }
      } catch {}

      if (!recentlyReloaded) {
        let recorded = false;
        try {
          sessionStorage.setItem(SW_CLAIM_RELOAD_KEY, String(now));
          recorded = true;
        } catch {}
        if (recorded && typeof window !== "undefined" && typeof window.location?.reload === "function") {
          window.location.reload();
          return new Promise(() => {});
        }
      }

      throw new Error(
        "Service Worker control could not be acquired (e.g., hard reload / Shift+Reload or private browsing restrictions). Please reload the page normally."
      );
    }
  }
  return reg;
}

export function createMultiPortBridge({
  getVm,
  getPreviewFrame = null,
  getDebuggerFrame = null,
}) {
  const jars = new Map();
  const jarFor = (port) => {
    if (!jars.has(port)) jars.set(port, new CookieJar());
    return jars.get(port);
  };

  const activeWsCleanups = new Set();
  const closeAllGuestWebSockets = (reason = "Bridge closed") => {
    for (const closeFn of Array.from(activeWsCleanups)) {
      try {
        closeFn(1001, reason, true);
      } catch {}
    }
    activeWsCleanups.clear();
  };

  const mintBridgeToken = () => {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      return crypto.randomUUID();
    }
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    }
    return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  };
  const hostToken = mintBridgeToken();
  // Private per-tab capability token for port 4007 (LiveDebugger): NEVER expose on window
  const debuggerToken = mintBridgeToken();

  let swPingTimer = null;

  const onSwMessage = async (event) => {
    if (event?.isTrusted !== true) return;
    if (typeof ServiceWorker !== "undefined" && !(event.source instanceof ServiceWorker)) return;
    if (event.origin && event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "phx-bridge-probe" || msg.type === "phx-probe-port") {
      const replyPort = event.ports[0];
      if (replyPort) {
        try {
          replyPort.postMessage({ role: "host", hostToken, debuggerToken });
          replyPort.close();
        } catch {}
      }
      return;
    }

    if (msg.type === "phx-http-request") {
      const replyPort = event.ports[0];
      if (!replyPort) return;
      try {
        const vm = getVm();
        if (!vm) {
          replyPort.postMessage({ error: "VM is not running yet" });
          return;
        }
        const targetPort = Number(msg.port);
        if (targetPort !== 4000 && targetPort !== 4007 && targetPort !== 9222) {
          replyPort.postMessage({ error: `VM port ${targetPort} not allowed` });
          return;
        }
        const res = await guestHttpRequest(vm, targetPort, msg, jarFor(targetPort));
        const bodyBuf =
          res.body.byteOffset === 0 && res.body.byteLength === res.body.buffer.byteLength
            ? res.body.buffer
            : res.body.buffer.slice(res.body.byteOffset, res.body.byteOffset + res.body.byteLength);
        replyPort.postMessage(
          { status: res.status, statusText: res.statusText, headers: res.headers, body: bodyBuf },
          [bodyBuf]
        );
      } catch (err) {
        try {
          replyPort.postMessage({ error: String(err?.message || err) });
        } catch {}
      } finally {
        try {
          replyPort.close();
        } catch {}
      }
      return;
    }

    if (msg.type === "phx-ws-open") {
      const clientPort = event.ports[0];
      if (!clientPort) return;
      const targetPort = Number(msg.port);
      if (targetPort !== 4000 && targetPort !== 4007 && targetPort !== 9222) {
        rejectWsClientPort(clientPort, `VM port ${targetPort} not allowed`, 1008);
        return;
      }
      if (!isValidWsPath(msg.path)) {
        rejectWsClientPort(clientPort, "Invalid WebSocket path", 1008);
        return;
      }
      const validProtos = validateWsProtocols(msg.protocols);
      if (validProtos === null) {
        rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
        return;
      }
      const vm = getVm();
      if (!vm) {
        rejectWsClientPort(clientPort, "VM is not running yet", 1006);
        return;
      }
      openGuestWebSocket(vm, targetPort, msg.path, validProtos, jarFor(targetPort), clientPort, activeWsCleanups);
    }
  };

  const onWindowMessage = (event) => {
    if (event?.isTrusted !== true) return;
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || msg.type !== "phx-ws-open") return;
    const clientPort = event.ports[0];
    if (!clientPort) return;
    if (typeof msg.hostToken !== "string" || !hostToken || msg.hostToken !== hostToken) {
      rejectWsClientPort(clientPort, "Missing or mismatched hostToken", 1008);
      return;
    }

    const targetPort = Number(msg.port);
    if (targetPort !== 4000 && targetPort !== 4007) {
      rejectWsClientPort(clientPort, `VM port ${targetPort} not allowed`, 1008);
      return;
    }

    const hasMsgDbgToken =
      msg.debuggerToken !== undefined && msg.debuggerToken !== null && msg.debuggerToken !== "";
    if (targetPort === 4007) {
      if (
        typeof msg.debuggerToken !== "string" ||
        !debuggerToken ||
        msg.debuggerToken !== debuggerToken
      ) {
        rejectWsClientPort(clientPort, "Missing or mismatched debuggerToken", 1008);
        return;
      }
    } else if (
      hasMsgDbgToken &&
      (typeof msg.debuggerToken !== "string" || msg.debuggerToken !== debuggerToken)
    ) {
      rejectWsClientPort(clientPort, "Mismatched debuggerToken", 1008);
      return;
    }

    const hasPreviewGetter = typeof getPreviewFrame === "function";
    const hasDebuggerGetter = typeof getDebuggerFrame === "function";
    const previewWin = hasPreviewGetter ? getPreviewFrame()?.contentWindow || null : null;
    const debuggerWin = hasDebuggerGetter ? getDebuggerFrame()?.contentWindow || null : null;

    let isOwnedChild = false;
    try {
      isOwnedChild = Boolean(event.source && event.source !== window && event.source.parent === window);
    } catch {}

    let boundPort = null;
    let matchedExplicitFrame = false;
    if (previewWin && event.source === previewWin) {
      boundPort = 4000;
      matchedExplicitFrame = true;
    } else if (debuggerWin && event.source === debuggerWin) {
      boundPort = 4007;
      matchedExplicitFrame = true;
    } else if (hasPreviewGetter && hasDebuggerGetter) {
      rejectWsClientPort(clientPort, "Unauthorized WebSocket frame", 1008);
      return;
    } else if (typeof document !== "undefined" && event.source) {
      const frames = document.querySelectorAll("iframe");
      for (const frame of frames) {
        let fw = null;
        try {
          fw = frame.contentWindow;
        } catch {}
        if (fw && fw === event.source) {
          matchedExplicitFrame = true;
          const rawSrc = frame.getAttribute("src") || frame.src || "";
          if (rawSrc) {
            try {
              const parsedSrc = new URL(rawSrc, window.location.href);
              const vmParam = Number(parsedSrc.searchParams.get("__vm"));
              if (vmParam === 4000 || vmParam === 4007) {
                boundPort = vmParam;
              }
            } catch {}
          }
          if (boundPort === null) {
            if (frame.id === "preview-frame") boundPort = 4000;
            else if (frame.id === "debugger-frame") boundPort = 4007;
          }
          break;
        }
      }
    }

    if (!matchedExplicitFrame && !isOwnedChild) {
      rejectWsClientPort(clientPort, "Unauthorized WebSocket source", 1008);
      return;
    }
    if (boundPort !== null && boundPort !== targetPort) {
      rejectWsClientPort(clientPort, "WebSocket port not allowed for source frame", 1008);
      return;
    }
    if (targetPort === 4007 && boundPort !== 4007) {
      rejectWsClientPort(clientPort, "Port 4007 WebSocket requires debugger frame", 1008);
      return;
    }

    if (!isValidWsPath(msg.path)) {
      rejectWsClientPort(clientPort, "Invalid WebSocket path", 1008);
      return;
    }
    if (isTidewavePath(msg.path)) {
      rejectWsClientPort(clientPort, "Host-only WebSocket endpoint", 1008);
      return;
    }
    const validProtos = validateWsProtocols(msg.protocols);
    if (validProtos === null) {
      rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
      return;
    }
    const vm = getVm();
    if (!vm) {
      rejectWsClientPort(clientPort, "VM is not running yet", 1006);
      return;
    }
    openGuestWebSocket(vm, targetPort, msg.path, validProtos, jarFor(targetPort), clientPort, activeWsCleanups);
  };

  async function start() {
    window.__PHX_HOST_TOKEN__ = hostToken;
    await ensureServiceWorkerReady("/sw.js");
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    navigator.serviceWorker.startMessages?.();
    window.addEventListener("message", onWindowMessage);
    const register = () => {
      try {
        navigator.serviceWorker.controller?.postMessage({
          type: "phx-bridge-register",
          hostToken,
          debuggerToken,
        });
      } catch {}
    };
    register();
    if (!swPingTimer) swPingTimer = setInterval(register, 15000);
  }

  function resetCookies() {
    closeAllGuestWebSockets("Session reset");
    jars.clear();
  }

  function destroy() {
    closeAllGuestWebSockets("Bridge destroyed");
    if (swPingTimer) {
      clearInterval(swPingTimer);
      swPingTimer = null;
    }
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
    }
    window.removeEventListener("message", onWindowMessage);
    if (window.__PHX_HOST_TOKEN__ === hostToken) {
      delete window.__PHX_HOST_TOKEN__;
    }
  }

  return {
    start,
    resetCookies,
    destroy,
    jarFor,
    getHostToken: () => hostToken,
    getDebuggerToken: () => debuggerToken,
  };
}
