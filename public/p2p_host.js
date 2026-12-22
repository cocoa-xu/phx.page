// ============================================================================
// Host-Side WebRTC Live Share Gateway (Port 4000 ONLY, Per-Peer Isolated)
// ============================================================================

import {
  SHARE_TARGET_PORT,
  FLAG_FIN,
  MSG,
  WS_OP,
  MAX_VIEWERS_PER_ROOM,
  MAX_HTTP_PER_PEER,
  MAX_WS_PER_PEER,
  MAX_HTTP_HEAD_BYTES,
  MAX_HTTP_REQ_BODY_BYTES,
  MAX_HTTP_RES_BODY_BYTES,
  MAX_WS_FRAME_BYTES,
  MAX_WS_MSG_BYTES,
  MAX_COOKIES_PER_PEER,
  AUTH_TIMEOUT_MS,
  DEFAULT_ICE_SERVERS,
  HTTP_TOKEN_RE,
  ROOM_ID_RE,
  NONCE_HEX_RE,
  generateRoomCredentials,
  randomHex,
  extractDtlsFingerprintFromSdp,
  buildSignalWsUrl,
  mergeIceServers,
  computeAuthProof,
  verifyAuthProof,
  computeKnockToken,
  hashKnockToken,
  decodeFrame,
  encodeChunkedFrames,
  encodeJsonFrames,
  decodeJsonPayload,
  ChunkReassembler,
  encodeWsChunks,
  encodeWsCloseChunk,
  decodeWsClosePayload,
  createWsFrameReassembler,
  sendWithBackpressure,
  sendFramesWithBackpressure,
  shouldGzipResponse,
  gzipBytes,
  isValidHttpHeaderValue,
  validateWsProtocols,
  validateSharePath,
  PeerCookieJar,
  concatUint8Arrays,
  toUint8Array,
} from "./p2p_protocol.js";

const CRLF = new Uint8Array([13, 10]);
const CRLF2 = new Uint8Array([13, 10, 13, 10]);
const PEER_CONNECT_TIMEOUT_MS = 20000;
const APPROVAL_WAIT_TIMEOUT_MS = 5 * 60 * 1000;
const WS_OPEN_HANDSHAKE_TIMEOUT_MS = 5000;
const SIGNAL_CONNECT_TIMEOUT_MS = 10000;
const SIGNAL_PING_INTERVAL_MS = 25000;
const SIGNAL_RECONNECT_DELAYS_MS = Object.freeze([2000, 5000, 10000, 10000, 10000]);
const HTTP_STREAM_TIMEOUT_MS = 20000;
const GUEST_HTTP_TIMEOUT_MS = 30000;
const MAX_WS_OPEN_JSON_BYTES = 16 * 1024;
const MAX_WS_PENDING_WRITE_BYTES = 8 * 1024 * 1024;
const WS_CHANNEL_LABEL_RE = /^ws:[A-Za-z0-9_-]{1,32}$/;

const STRIP_REQ_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "expect",
  "content-length",
  "cookie",
  "origin",
  "referer",
  "accept-encoding",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
]);

const STRIP_RES_HEADERS = new Set([
  "set-cookie",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-length",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "upgrade",
]);

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function latin1Enc(s) {
  if (typeof s !== "string") throw new TypeError("latin1Enc expects a string");
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) {
      throw new Error(`Invalid non-Latin1 character U+${c.toString(16).toUpperCase()} in HTTP wire data`);
    }
    out[i] = c;
  }
  return out;
}

function latin1Dec(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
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
    const bytes = toUint8Array(chunk);
    this.chunks.push(bytes);
    this.totalLen += bytes.byteLength;
  }

  _unshift(chunk) {
    if (!chunk || !chunk.byteLength) return;
    const bytes = toUint8Array(chunk);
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
      if (value && value.byteLength) return toUint8Array(value);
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
    if (!Number.isSafeInteger(n) || n < 0) throw new Error(`Invalid byte length: ${n}`);
    if (n === 0) return new Uint8Array(0);
    const ok = await this.ensure(n);
    if (!ok) throw new Error("Unexpected EOF");
    return this._take(n);
  }

  async readRest(maxBytes = MAX_HTTP_RES_BODY_BYTES) {
    if (this.totalLen > maxBytes) {
      throw new Error(`Guest HTTP response exceeds maximum size (${maxBytes} bytes)`);
    }
    while (!this.eof) {
      const { value, done } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength) {
        if (this.totalLen + value.byteLength > maxBytes) {
          throw new Error(`Guest HTTP response exceeds maximum size (${maxBytes} bytes)`);
        }
        this._push(value);
      }
    }
    return this._take(this.totalLen);
  }
}

function encodeClientWsFrame(opcode, payloadBytes) {
  const payload = payloadBytes ? toUint8Array(payloadBytes) : new Uint8Array(0);
  const len = payload.byteLength;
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
    frame[off + i] = payload[i] ^ mask[i & 3];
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
    if (big > BigInt(MAX_WS_FRAME_BYTES)) {
      const err = new Error(`WebSocket frame exceeds maximum size (${MAX_WS_FRAME_BYTES} bytes)`);
      err.wsCode = 1009;
      throw err;
    }
    len = Number(big);
  }

  if (!Number.isSafeInteger(len) || len < 0 || len > MAX_WS_FRAME_BYTES) {
    const err = new Error(`WebSocket frame exceeds maximum size (${MAX_WS_FRAME_BYTES} bytes)`);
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

async function executeGuestHttp4000(
  vm,
  req,
  cookieJar,
  activeCleanups,
  abortSignal,
  timeoutMs = GUEST_HTTP_TIMEOUT_MS
) {
  const method = String(req.method || "GET").toUpperCase();
  if (!HTTP_TOKEN_RE.test(method)) {
    const err = new Error("Invalid HTTP method");
    err.httpStatus = 400;
    throw err;
  }

  const pathCheck = validateSharePath(req.path);
  if (!pathCheck.ok) {
    const err = new Error(`Forbidden: ${pathCheck.reason}`);
    err.httpStatus = 403;
    throw err;
  }

  const bodyBytes = req.body && req.body.byteLength ? toUint8Array(req.body) : null;
  if (bodyBytes && bodyBytes.byteLength > MAX_HTTP_REQ_BODY_BYTES) {
    const err = new Error(`Request body exceeds ${MAX_HTTP_REQ_BODY_BYTES} bytes`);
    err.httpStatus = 413;
    throw err;
  }

  const hostHeader = `127.0.0.1:${SHARE_TARGET_PORT}`;
  // Rewrite Host to guest loopback and omit viewer's Origin so Phoenix check_origin passes cleanly.
  let head = `${method} ${pathCheck.path} HTTP/1.1\r\nHost: ${hostHeader}\r\n`;

  const rawHeaders = Array.isArray(req.headers) ? req.headers : [];
  if (rawHeaders.length > 128) {
    const err = new Error("Too many HTTP request headers");
    err.httpStatus = 431;
    throw err;
  }

  for (const entry of rawHeaders) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const k = entry[0];
    const v = String(entry[1]);
    if (typeof k !== "string" || !HTTP_TOKEN_RE.test(k)) {
      const err = new Error("Invalid HTTP request header name");
      err.httpStatus = 400;
      throw err;
    }
    if (!isValidHttpHeaderValue(v)) {
      const err = new Error(`Invalid HTTP request header value for ${k}`);
      err.httpStatus = 400;
      throw err;
    }
    const lk = k.toLowerCase();
    if (STRIP_REQ_HEADERS.has(lk)) continue;
    head += `${k}: ${v}\r\n`;
  }

  head += "Accept-Encoding: identity\r\n";

  const cookieStr = cookieJar ? cookieJar.headerValue() : "";
  if (cookieStr && isValidHttpHeaderValue(cookieStr)) {
    head += `Cookie: ${cookieStr}\r\n`;
  }

  if (bodyBytes && bodyBytes.byteLength > 0) {
    head += `Content-Length: ${bodyBytes.byteLength}\r\n`;
  } else if (method === "POST" || method === "PUT" || method === "PATCH") {
    head += "Content-Length: 0\r\n";
  }
  head += "Connection: close\r\n\r\n";

  const headBytes = latin1Enc(head);

  if (abortSignal?.aborted) throw new Error("Request aborted");

  let timedOut = false;
  let sock = null;
  let sockClosed = false;
  let writer = null;
  let reader = null;
  let cleaned = false;
  let timeoutTimer = null;
  let rejectCancel = null;

  const closeRawSock = (s) => {
    if (!s || sockClosed) return;
    sockClosed = true;
    try { s.close(); } catch {}
  };

  const makeTimeoutError = () => {
    const err = new Error(`Guest HTTP request timed out after ${timeoutMs}ms`);
    err.httpStatus = 504;
    return err;
  };

  const closeSock = () => {
    if (cleaned) {
      closeRawSock(sock);
      return;
    }
    cleaned = true;
    if (timeoutTimer) {
      clearTimeout(timeoutTimer);
      timeoutTimer = null;
    }
    activeCleanups.delete(closeSock);
    abortSignal?.removeEventListener?.("abort", onAbort);
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel().catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    closeRawSock(sock);
  };

  const onAbort = () => {
    closeSock();
    rejectCancel?.(new Error("Request aborted"));
  };

  const cancelPromise = new Promise((_, reject) => {
    rejectCancel = reject;
  });
  cancelPromise.catch(() => {});

  activeCleanups.add(closeSock);
  abortSignal?.addEventListener?.("abort", onAbort, { once: true });

  if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timeoutTimer = setTimeout(() => {
      timeoutTimer = null;
      timedOut = true;
      closeSock();
      rejectCancel?.(makeTimeoutError());
    }, timeoutMs);
  }

  try {
    // Hardcoded port 4000 ONLY
    const connectPromise = Promise.resolve().then(() => vm.connect(SHARE_TARGET_PORT));
    connectPromise.then(
      (lateSock) => {
        if (cleaned || timedOut || abortSignal?.aborted) {
          closeRawSock(lateSock);
        }
      },
      () => {}
    );

    sock = await Promise.race([connectPromise, cancelPromise]);
    if (abortSignal?.aborted) {
      closeRawSock(sock);
      throw new Error("Request aborted");
    }
    if (timedOut) {
      closeRawSock(sock);
      throw makeTimeoutError();
    }

    writer = sock.writable.getWriter();
    reader = sock.readable.getReader();
    const sb = new StreamBuffer(reader);

    const ioPromise = (async () => {
      if (bodyBytes && bodyBytes.byteLength > 0) {
        await writer.write(concatUint8Arrays([headBytes, bodyBytes], headBytes.byteLength + bodyBytes.byteLength));
      } else {
        await writer.write(headBytes);
      }
      await writer.close().catch(() => {});

      const rawHead = await sb.readUntil(CRLF2, MAX_HTTP_HEAD_BYTES);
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
      let contentType = "";
      let contentEncoding = "";

      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(":");
        if (idx <= 0) continue;
        const name = lines[i].slice(0, idx).trim();
        const val = lines[i].slice(idx + 1).trim();
        const lk = name.toLowerCase();
        if (lk === "set-cookie" && cookieJar) {
          cookieJar.ingestSetCookie(val);
          continue;
        }
        if (lk === "content-length") {
          if (!/^\d+$/.test(val)) throw new Error(`Malformed Content-Length: ${val}`);
          const parsedCl = Number(val);
          if (!Number.isSafeInteger(parsedCl) || parsedCl < 0) {
            throw new Error(`Invalid Content-Length: ${val}`);
          }
          if (contentLength !== null && contentLength !== parsedCl) {
            throw new Error("Conflicting Content-Length headers");
          }
          contentLength = parsedCl;
        }
        if (lk === "transfer-encoding" && val.toLowerCase().includes("chunked")) {
          isChunked = true;
        }
        if (lk === "content-type") contentType = val;
        if (lk === "content-encoding") contentEncoding = val;
        if (STRIP_RES_HEADERS.has(lk)) continue;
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
            if (size > MAX_HTTP_RES_BODY_BYTES || total + size > MAX_HTTP_RES_BODY_BYTES) {
              throw new Error(`Guest HTTP response exceeds maximum size (${MAX_HTTP_RES_BODY_BYTES} bytes)`);
            }
            chunks.push(await sb.readExact(size));
            const term = await sb.readExact(2);
            if (term[0] !== 13 || term[1] !== 10) {
              throw new Error("Malformed HTTP chunk terminator");
            }
            total += size;
          }
          body = concatUint8Arrays(chunks, total);
        } else if (contentLength !== null) {
          if (contentLength > MAX_HTTP_RES_BODY_BYTES) {
            throw new Error(`Guest HTTP response exceeds maximum size (${MAX_HTTP_RES_BODY_BYTES} bytes)`);
          }
          body = contentLength > 0 ? await sb.readExact(contentLength) : new Uint8Array(0);
        } else {
          body = await sb.readRest(MAX_HTTP_RES_BODY_BYTES);
        }
      }

      return { status, statusText, headers, body, contentType, contentEncoding };
    })();
    ioPromise.catch(() => {});

    return await Promise.race([ioPromise, cancelPromise]);
  } finally {
    closeSock();
  }
}

const BYE_DRAIN_CAP_MS = 250;

function formatPeerShortId(peerId) {
  return (
    String(peerId || "")
      .replace(/^(?:p|v)_?/i, "")
      .replace(/[^A-Za-z0-9]/g, "")
      .slice(0, 6)
      .toUpperCase() || "GUEST"
  );
}

function normalizeDenyReason(reason) {
  if (reason === "timeout" || reason === "capacity" || reason === "reroute") return reason;
  return "declined";
}

function normalizeByeReason(reason) {
  if (reason === "kicked" || reason === "reroute") return reason;
  return "host-stopped";
}

async function waitDataChannelDrain(dc, maxWaitMs = BYE_DRAIN_CAP_MS) {
  if (!dc || dc.readyState !== "open") return;
  if (typeof dc.bufferedAmount !== "number" || dc.bufferedAmount <= 0) return;
  await new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(poll);
      dc.removeEventListener?.("bufferedamountlow", onLow);
      dc.removeEventListener?.("close", finish);
      dc.removeEventListener?.("error", finish);
      resolve();
    };
    const onLow = () => {
      if (typeof dc.bufferedAmount !== "number" || dc.bufferedAmount <= 0) {
        finish();
      }
    };
    try {
      dc.bufferedAmountLowThreshold = 0;
    } catch {}
    dc.addEventListener?.("bufferedamountlow", onLow);
    dc.addEventListener?.("close", finish);
    dc.addEventListener?.("error", finish);
    const poll = setInterval(() => {
      if (
        dc.readyState !== "open" ||
        typeof dc.bufferedAmount !== "number" ||
        dc.bufferedAmount <= 0
      ) {
        finish();
      }
    }, 10);
    poll.unref?.();
    const timer = setTimeout(finish, maxWaitMs);
  });
}

function defaultSignalUrl() {
  const cfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  if (typeof cfg.signalUrl === "string" && cfg.signalUrl.trim()) {
    return cfg.signalUrl.trim();
  }
  if (typeof window === "undefined" || !window.location) {
    throw new Error("signalUrl is required outside a browser window");
  }
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/__signal`;
}

function defaultShareOrigin() {
  const cfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  if (typeof cfg.shareOrigin === "string" && cfg.shareOrigin.trim()) {
    return cfg.shareOrigin.trim();
  }
  if (typeof window === "undefined" || !window.location) {
    return "http://localhost:8080";
  }
  return window.location.origin;
}

export function createP2pHost({
  vm = null,
  getVm = null,
  signalUrl = null,
  iceServers = null,
  shareOrigin = null,
  approvalMode = "approval",
  onStateChange = null,
  onLog = null,
  WebSocketImpl = null,
  RTCPeerConnectionImpl = null,
  signalPingIntervalMs = SIGNAL_PING_INTERVAL_MS,
  signalReconnectDelaysMs = SIGNAL_RECONNECT_DELAYS_MS,
  signalConnectTimeoutMs = SIGNAL_CONNECT_TIMEOUT_MS,
  approvalWaitTimeoutMs = APPROVAL_WAIT_TIMEOUT_MS,
  httpStreamTimeoutMs = HTTP_STREAM_TIMEOUT_MS,
  guestHttpTimeoutMs = GUEST_HTTP_TIMEOUT_MS,
} = {}) {
  let currentVm = vm;
  const resolveVm = () => (typeof getVm === "function" ? getVm() : currentVm);
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
  const baseIceServers = mergeIceServers(iceServers, DEFAULT_ICE_SERVERS);
  let activeIceServers = baseIceServers;

  let currentApprovalMode = approvalMode === "open" ? "open" : "approval";
  let state = "off"; // "off" | "starting" | "live" | "error"
  let roomId = null;
  let secret = null;
  let roomKnockHash = null;
  let roomHostToken = null;
  let shareUrl = null;
  let error = null;
  let signalWs = null;
  let externalTransport = null; // null | { sendSignal: (peerId, payload) => boolean | void }
  let signalPingTimer = null;
  let signalConnectTimer = null;
  let signalReconnectTimer = null;
  let signalReconnectAttempt = 0;
  let signalMissedPongs = 0;
  let signalReadySince = 0;
  let stopping = false;
  let startPromise = null;
  let startRejectFn = null;
  let sessionGen = 0;

  const peers = new Map(); // peerId -> PeerSession
  const pendingPeers = new Map(); // peerId -> { peerId, shortId, iceServers, requestedAt, waitTimer }

  function clearSignalPingTimer() {
    if (signalPingTimer) {
      clearInterval(signalPingTimer);
      signalPingTimer = null;
    }
  }

  function clearSignalConnectTimer() {
    if (signalConnectTimer) {
      clearTimeout(signalConnectTimer);
      signalConnectTimer = null;
    }
  }

  function clearSignalReconnectTimer() {
    if (signalReconnectTimer) {
      clearTimeout(signalReconnectTimer);
      signalReconnectTimer = null;
    }
  }

  function clearSignalTimers() {
    clearSignalPingTimer();
    clearSignalConnectTimer();
    clearSignalReconnectTimer();
  }

  function startSignalPing(ws, myGen, onDead = null) {
    clearSignalPingTimer();
    if (!Number.isFinite(signalPingIntervalMs) || signalPingIntervalMs <= 0) return;
    signalMissedPongs = 0;
    signalPingTimer = setInterval(() => {
      if (myGen !== sessionGen || stopping || signalWs !== ws || ws.readyState !== 1) {
        clearSignalPingTimer();
        return;
      }
      if (signalMissedPongs >= 2) {
        clearSignalPingTimer();
        log("[p2p-host] signaling socket missed 2 pongs, reconnecting");
        try { ws.close(4000, "Ping timeout"); } catch {}
        onDead?.();
        return;
      }
      signalMissedPongs += 1;
      sendSignal({ type: "ping" });
    }, signalPingIntervalMs);
    signalPingTimer.unref?.();
  }

  function clearStreamUploadTimer(st) {
    if (st && st.uploadTimer) {
      clearTimeout(st.uploadTimer);
      st.uploadTimer = null;
    }
  }

  function log(msg) {
    try {
      onLog?.(msg);
    } catch {}
  }

  function authenticatedViewerCount() {
    let count = 0;
    for (const peer of peers.values()) {
      if (peer.authenticated && !peer.closed) count++;
    }
    return count;
  }

  function clearAllPendingPeers() {
    for (const entry of pendingPeers.values()) {
      if (entry.waitTimer) {
        clearTimeout(entry.waitTimer);
        entry.waitTimer = null;
      }
    }
    pendingPeers.clear();
  }

  function listPendingPeers() {
    const out = [];
    for (const entry of pendingPeers.values()) {
      out.push({
        peerId: entry.peerId,
        shortId: entry.shortId,
        requestedAt: entry.requestedAt,
      });
    }
    return out;
  }

  function listActivePeers() {
    const out = [];
    for (const peer of peers.values()) {
      if (peer.authenticated && !peer.closed) {
        out.push({
          peerId: peer.peerId,
          shortId: peer.shortId,
          connectedAt: peer.connectedAt || 0,
        });
      }
    }
    return out;
  }

  function getState() {
    return {
      state,
      shareUrl,
      roomId,
      viewerCount: authenticatedViewerCount(),
      approvalMode: currentApprovalMode,
      pendingPeers: listPendingPeers(),
      activePeers: listActivePeers(),
      error,
    };
  }

  function emitState() {
    try {
      onStateChange?.(getState());
    } catch {}
  }

  function sendSignal(obj) {
    if (externalTransport) {
      if (!obj || obj.type !== "signal" || typeof obj.to !== "string") return false;
      try {
        const res = externalTransport.sendSignal(obj.to, obj.payload);
        return res !== false;
      } catch {
        return false;
      }
    }
    if (!signalWs || signalWs.readyState !== 1) return false;
    try {
      signalWs.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function createPeerSession(peerId, peerIceServers = activeIceServers) {
    const peer = {
      peerId,
      shortId: formatPeerShortId(peerId),
      connectedAt: null,
      closed: false,
      closingBye: false,
      authenticated: false,
      authAttempted: false,
      answerReceived: false,
      authNonceHex: randomHex(32),
      hostDtlsFp: null,
      viewerDtlsFp: null,
      cookieJar: new PeerCookieJar(MAX_COOKIES_PER_PEER),
      pc: null,
      ctrlDc: null,
      httpDc: null,
      connectTimer: null,
      authTimer: null,
      remoteDescSet: false,
      pendingCandidates: [],
      ctrlReassemblers: new Map(), // streamId -> ChunkReassembler
      httpStreams: new Map(), // streamId -> { stage, headReassembler, bodyReassembler, head, abortController, uploadTimer }
      activeHttpCount: 0,
      activeWsChannels: new Set(),
      activeGuestCleanups: new Set(),
      close(reason = "Peer closed") {
        if (peer.closed) return;
        const wasAuthenticated = peer.authenticated;
        peer.closed = true;
        peer.authenticated = false;
        peers.delete(peerId);

        if (peer.connectTimer) {
          clearTimeout(peer.connectTimer);
          peer.connectTimer = null;
        }
        if (peer.authTimer) {
          clearTimeout(peer.authTimer);
          peer.authTimer = null;
        }

        for (const st of peer.httpStreams.values()) {
          clearStreamUploadTimer(st);
          try {
            st.abortController?.abort();
          } catch {}
        }
        peer.httpStreams.clear();

        for (const closeFn of Array.from(peer.activeGuestCleanups)) {
          try {
            closeFn();
          } catch {}
        }
        peer.activeGuestCleanups.clear();

        for (const wsDc of Array.from(peer.activeWsChannels)) {
          try {
            wsDc.close();
          } catch {}
        }
        peer.activeWsChannels.clear();

        try { peer.ctrlDc?.close(); } catch {}
        try { peer.httpDc?.close(); } catch {}
        try { peer.pc?.close(); } catch {}
        peer.cookieJar.clear();

        log(`[p2p-host] peer ${peerId} closed (${reason})`);
        if (wasAuthenticated && state === "live") {
          emitState();
        }
      },
    };

    const pc = new PcCtor({ iceServers: peerIceServers });
    peer.pc = pc;

    peer.connectTimer = setTimeout(() => {
      if (!peer.closed && !peer.authenticated) {
        peer.close("Timed out waiting for control DataChannel");
      }
    }, PEER_CONNECT_TIMEOUT_MS);

    pc.onicecandidate = (ev) => {
      if (peer.closed || !ev || !ev.candidate) return;
      const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
      sendSignal({
        type: "signal",
        to: peerId,
        payload: { type: "candidate", candidate: cand },
      });
    };

    pc.oniceconnectionstatechange = () => {
      const st = pc.iceConnectionState;
      if (st === "failed" || st === "closed") {
        peer.close(`ICE ${st}`);
      }
    };

    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === "failed" || st === "closed") {
        peer.close(`PC ${st}`);
      }
    };

    // Host initiates "ctrl" and "http" ordered DataChannels before creating the Offer
    const ctrlDc = pc.createDataChannel("ctrl", { ordered: true });
    ctrlDc.binaryType = "arraybuffer";
    peer.ctrlDc = ctrlDc;

    const httpDc = pc.createDataChannel("http", { ordered: true });
    httpDc.binaryType = "arraybuffer";
    peer.httpDc = httpDc;

    // --- Control / Auth DataChannel ---
    const onCtrlOpen = () => {
      if (peer.closed) return;
      if (peer.connectTimer) {
        clearTimeout(peer.connectTimer);
        peer.connectTimer = null;
      }

      const hostDtlsFp = extractDtlsFingerprintFromSdp(pc.localDescription?.sdp);
      const viewerDtlsFp = extractDtlsFingerprintFromSdp(pc.remoteDescription?.sdp);
      if (!hostDtlsFp || !viewerDtlsFp) {
        peer.close("dtls_fingerprint_missing");
        return;
      }
      peer.hostDtlsFp = hostDtlsFp;
      peer.viewerDtlsFp = viewerDtlsFp;

      peer.authTimer = setTimeout(() => {
        if (!peer.closed && !peer.authenticated) {
          sendCtrlFail(peer, "Authentication timeout").finally(() => {
            peer.close("Authentication timeout");
          });
        }
      }, AUTH_TIMEOUT_MS);

      const challengeFrames = encodeJsonFrames(MSG.AUTH_CHALLENGE, 0, {
        type: "auth-challenge",
        hostNonce: peer.authNonceHex,
        version: 2,
      });
      sendFramesWithBackpressure(ctrlDc, challengeFrames).catch(() => {
        peer.close("Failed to send auth challenge");
      });
    };
    if (ctrlDc.readyState === "open") onCtrlOpen();
    else ctrlDc.onopen = onCtrlOpen;

    ctrlDc.onmessage = (ev) => {
      handleCtrlMessage(peer, ev.data).catch((err) => {
        log(`[p2p-host] ctrl error (${peerId}, ${err?.message || err})`);
        peer.close("Control channel error");
      });
    };

    ctrlDc.onclose = () => peer.close("Control DataChannel closed");
    ctrlDc.onerror = () => peer.close("Control DataChannel error");

    // --- HTTP Multiplex DataChannel ---
    httpDc.onmessage = (ev) => {
      // STRICT FAIL-CLOSED: Reject any HTTP traffic before HMAC auth completes!
      if (!peer.authenticated) {
        log(`[p2p-host] unauthenticated HTTP traffic from ${peerId}, dropping peer`);
        peer.close("Unauthenticated HTTP traffic");
        return;
      }
      handleHttpFrame(peer, ev.data).catch((err) => {
        log(`[p2p-host] http framing error (${peerId}, ${err?.message || err})`);
        peer.close("Invalid HTTP framing");
      });
    };

    httpDc.onclose = () => {
      if (!peer.closed) peer.close("HTTP DataChannel closed");
    };

    // --- Dedicated Per-WebSocket DataChannels opened dynamically by Viewer ---
    pc.ondatachannel = (ev) => {
      const dc = ev?.channel;
      if (!dc) return;
      // STRICT FAIL-CLOSED: Reject any DataChannel opened before auth completes!
      if (peer.closed || !peer.authenticated) {
        try { dc.close(); } catch {}
        if (!peer.closed) peer.close("Unauthenticated DataChannel opened");
        return;
      }
      const label = String(dc.label || "");
      if (!WS_CHANNEL_LABEL_RE.test(label)) {
        try { dc.close(); } catch {}
        return;
      }
      handleViewerWsChannel(peer, dc);
    };

    peers.set(peerId, peer);

    // Create and send WebRTC Offer
    (async () => {
      try {
        const offer = await pc.createOffer();
        if (peer.closed) return;
        await pc.setLocalDescription(offer);
        if (peer.closed) return;
        sendSignal({
          type: "signal",
          to: peerId,
          payload: { type: "offer", sdp: pc.localDescription?.sdp || offer.sdp },
        });
      } catch (err) {
        log(`[p2p-host] offer failed (${peerId}, ${err?.message || err})`);
        peer.close("WebRTC offer failed");
      }
    })();

    return peer;
  }

  async function sendCtrlFail(peer, reason) {
    if (!peer.ctrlDc || peer.ctrlDc.readyState !== "open") return;
    try {
      const frames = encodeJsonFrames(MSG.AUTH_FAIL, 0, { reason });
      await sendFramesWithBackpressure(peer.ctrlDc, frames);
    } catch {}
  }

  async function handleCtrlMessage(peer, raw) {
    if (peer.closed) return;
    const frame = decodeFrame(raw);
    if (frame.streamId !== 0) {
      throw new Error("Control messages must use streamId=0");
    }

    // Reject duplicate AUTH_RESPONSE synchronously before reassembly or any await
    if (frame.type === MSG.AUTH_RESPONSE && (peer.authAttempted || peer.authenticated)) {
      peer.close("Duplicate auth response");
      return;
    }

    // Strictly validate frame.type BEFORE touching peer.ctrlReassemblers
    if (!peer.authenticated) {
      if (frame.type !== MSG.AUTH_RESPONSE) {
        throw new Error(`Unexpected pre-auth ctrl message type: ${frame.type}`);
      }
    } else if (frame.type !== MSG.PING) {
      throw new Error(`Unexpected post-auth ctrl message type: ${frame.type}`);
    }

    let reasm = peer.ctrlReassemblers.get(frame.type);
    if (!reasm) {
      reasm = new ChunkReassembler(16 * 1024);
      peer.ctrlReassemblers.set(frame.type, reasm);
    }
    const full = reasm.push(frame.payload, frame.fin);
    if (!full) return;
    peer.ctrlReassemblers.delete(frame.type);

    const payload = decodeJsonPayload(full);

    if (frame.type === MSG.AUTH_RESPONSE) {
      if (peer.authAttempted || peer.authenticated) {
        peer.close("Duplicate auth response");
        return;
      }
      peer.authAttempted = true;
      if (payload?.type !== undefined && payload.type !== "auth-response") {
        await sendCtrlFail(peer, "Invalid auth response message");
        peer.close("Invalid auth response message");
        return;
      }
      const viewerNonce =
        payload && typeof payload.viewerNonce === "string" ? payload.viewerNonce : "";
      if (!NONCE_HEX_RE.test(viewerNonce)) {
        await sendCtrlFail(peer, "Invalid viewer nonce");
        peer.close("Invalid viewer nonce");
        return;
      }
      const proof = payload && typeof payload.proof === "string" ? payload.proof : "";
      const currentHostFp = extractDtlsFingerprintFromSdp(peer.pc?.localDescription?.sdp);
      const currentViewerFp = extractDtlsFingerprintFromSdp(peer.pc?.remoteDescription?.sdp);
      if (
        !peer.hostDtlsFp ||
        !peer.viewerDtlsFp ||
        !currentHostFp ||
        !currentViewerFp ||
        currentHostFp !== peer.hostDtlsFp ||
        currentViewerFp !== peer.viewerDtlsFp
      ) {
        await sendCtrlFail(peer, "DTLS fingerprint mismatch");
        peer.close("dtls_fingerprint_mismatch");
        return;
      }

      const authParamsBase = {
        roomId,
        hostNonce: peer.authNonceHex,
        viewerNonce,
        hostDtlsFp: peer.hostDtlsFp,
        viewerDtlsFp: peer.viewerDtlsFp,
      };

      const valid = await verifyAuthProof(
        secret,
        { ...authParamsBase, role: "viewer" },
        proof
      );
      if (peer.closed) return;
      if (!valid) {
        await sendCtrlFail(peer, "Invalid share secret or DTLS binding");
        peer.close("Authentication failed");
        return;
      }
      if (peer.authTimer) {
        clearTimeout(peer.authTimer);
        peer.authTimer = null;
      }
      peer.authenticated = true;
      peer.connectedAt = Date.now();
      const hostProof = await computeAuthProof(secret, { ...authParamsBase, role: "host" });
      if (peer.closed) return;
      const okFrames = encodeJsonFrames(MSG.AUTH_OK, 0, {
        type: "auth-ok",
        hostProof,
        version: 2,
      });
      await sendFramesWithBackpressure(peer.ctrlDc, okFrames);
      log(`[p2p-host] peer ${peer.peerId} authenticated (DTLS channel-bound)`);
      emitState();
      return;
    }

    if (frame.type === MSG.PING) {
      if (!peer.authenticated) {
        peer.close("Unauthenticated ping");
        return;
      }
      const pongFrames = encodeJsonFrames(MSG.PONG, 0, {
        ts: typeof payload?.ts === "number" ? payload.ts : Date.now(),
      });
      await sendFramesWithBackpressure(peer.ctrlDc, pongFrames);
      return;
    }

    throw new Error(`Unexpected ctrl message type: ${frame.type}`);
  }

  async function sendHttpError(peer, streamId, status, message) {
    if (peer.closed || !peer.httpDc || peer.httpDc.readyState !== "open") return;
    try {
      const frames = encodeJsonFrames(MSG.HTTP_ERR, streamId, { status, message });
      await sendFramesWithBackpressure(peer.httpDc, frames);
    } catch {}
  }

  async function handleHttpFrame(peer, raw) {
    const frame = decodeFrame(raw);
    const { type, fin, streamId, payload } = frame;
    if (streamId < 1) {
      throw new Error("HTTP streamId must be >= 1");
    }

    if (type === MSG.HTTP_ABORT) {
      const existing = peer.httpStreams.get(streamId);
      if (existing) {
        existing.aborted = true;
        clearStreamUploadTimer(existing);
        try { existing.abortController?.abort(); } catch {}
        peer.httpStreams.delete(streamId);
      }
      return;
    }

    if (type === MSG.HTTP_REQ_HEAD) {
      let st = peer.httpStreams.get(streamId);
      if (!st) {
        if (peer.httpStreams.size >= MAX_HTTP_PER_PEER * 2) {
          await sendHttpError(peer, streamId, 429, "Too many concurrent requests");
          return;
        }
        st = {
          stage: "head",
          headReassembler: new ChunkReassembler(MAX_HTTP_HEAD_BYTES),
          bodyReassembler: null,
          head: null,
          aborted: false,
          abortController: typeof AbortController === "function" ? new AbortController() : null,
          uploadTimer: null,
        };
        if (Number.isFinite(httpStreamTimeoutMs) && httpStreamTimeoutMs > 0) {
          st.uploadTimer = setTimeout(() => {
            st.uploadTimer = null;
            if (peer.closed) return;
            if (peer.httpStreams.get(streamId) !== st) return;
            if (st.stage === "head" || st.stage === "body" || st.stage === "draining") {
              const wasDraining = st.stage === "draining";
              st.aborted = true;
              st.headReassembler = null;
              st.bodyReassembler = null;
              peer.httpStreams.delete(streamId);
              if (!wasDraining) {
                void sendHttpError(peer, streamId, 408, "HTTP request upload timed out");
              }
            }
          }, httpStreamTimeoutMs);
          st.uploadTimer.unref?.();
        }
        peer.httpStreams.set(streamId, st);
      }
      if (st.stage !== "head") {
        st.aborted = true;
        try { st.abortController?.abort(); } catch {}
        clearStreamUploadTimer(st);
        await sendHttpError(peer, streamId, 400, "Duplicate HTTP_REQ_HEAD");
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        return;
      }

      let fullHead;
      try {
        fullHead = st.headReassembler.push(payload, fin);
      } catch (err) {
        clearStreamUploadTimer(st);
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        await sendHttpError(peer, streamId, 431, err.message);
        return;
      }
      if (!fullHead) return;

      let parsedHead;
      try {
        parsedHead = decodeJsonPayload(fullHead);
      } catch {
        clearStreamUploadTimer(st);
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        await sendHttpError(peer, streamId, 400, "Invalid HTTP_REQ_HEAD JSON");
        return;
      }
      if (!parsedHead || typeof parsedHead !== "object") {
        clearStreamUploadTimer(st);
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        await sendHttpError(peer, streamId, 400, "Malformed HTTP_REQ_HEAD");
        return;
      }

      st.head = parsedHead;
      st.headReassembler = null;

      if (parsedHead.hasBody) {
        st.stage = "body";
        st.bodyReassembler = new ChunkReassembler(MAX_HTTP_REQ_BODY_BYTES);
        return;
      }

      clearStreamUploadTimer(st);
      st.stage = "running";
      void dispatchHttpRequest(peer, streamId, st, new Uint8Array(0));
      return;
    }

    if (type === MSG.HTTP_REQ_BODY) {
      const st = peer.httpStreams.get(streamId);
      if (st && st.stage === "draining") {
        if (fin) {
          clearStreamUploadTimer(st);
          if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        }
        return;
      }
      if (!st || st.stage !== "body" || !st.bodyReassembler) {
        await sendHttpError(peer, streamId, 400, "Unexpected HTTP_REQ_BODY");
        return;
      }
      let fullBody;
      try {
        fullBody = st.bodyReassembler.push(payload, fin);
      } catch (err) {
        st.bodyReassembler = null;
        if (fin) {
          clearStreamUploadTimer(st);
          if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        } else {
          st.stage = "draining";
        }
        await sendHttpError(peer, streamId, 413, err.message);
        return;
      }
      if (!fullBody) return;

      clearStreamUploadTimer(st);
      st.bodyReassembler = null;
      st.stage = "running";
      void dispatchHttpRequest(peer, streamId, st, fullBody);
      return;
    }

    throw new Error(`Unexpected HTTP DataChannel message type: ${type}`);
  }

  async function dispatchHttpRequest(peer, streamId, st, bodyBytes) {
    if (peer.closed || st.aborted) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      return;
    }

    const head = st.head;
    const pathCheck = validateSharePath(head.path);
    if (!pathCheck.ok) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      await sendHttpError(peer, streamId, 403, `Forbidden: ${pathCheck.reason}`);
      return;
    }

    if (peer.activeHttpCount >= MAX_HTTP_PER_PEER) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      await sendHttpError(peer, streamId, 429, "Too many concurrent HTTP requests");
      return;
    }

    const activeVm = resolveVm();
    if (!activeVm) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      await sendHttpError(peer, streamId, 503, "Host Phoenix VM is not running");
      return;
    }

    peer.activeHttpCount++;
    try {
      const method = String(head.method || "GET").toUpperCase();
      const idempotent = method === "GET" || method === "HEAD";
      const maxAttempts = idempotent ? 2 : 1;
      let res = null;
      let lastErr = null;

      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        try {
          res = await executeGuestHttp4000(
            activeVm,
            {
              method,
              path: pathCheck.path,
              headers: head.headers,
              body: bodyBytes,
            },
            peer.cookieJar,
            peer.activeGuestCleanups,
            st.abortController?.signal || null,
            guestHttpTimeoutMs
          );
          break;
        } catch (err) {
          lastErr = err;
          if (err?.httpStatus || peer.closed || st.aborted || attempt + 1 >= maxAttempts) {
            throw err;
          }
          const msg = String(err?.message || err);
          const retryable =
            msg.includes("ECONNREFUSED") ||
            msg.includes("Connection refused") ||
            msg.includes("before HTTP response headers") ||
            msg.includes("Unexpected EOF");
          if (!retryable) throw err;
          await new Promise((r) => setTimeout(r, 150));
        }
      }

      if (!res) throw lastErr || new Error("Guest request failed");
      if (peer.closed || st.aborted) return;

      let outBody = res.body;
      let compressed = null;
      if (shouldGzipResponse(res.contentType, outBody.byteLength, res.contentEncoding)) {
        const gz = await gzipBytes(outBody);
        if (gz && gz.byteLength < outBody.byteLength) {
          outBody = gz;
          compressed = "gzip";
        }
      }

      if (peer.closed || st.aborted) return;

      const headFrames = encodeJsonFrames(MSG.HTTP_RES_HEAD, streamId, {
        status: res.status,
        statusText: res.statusText,
        headers: res.headers,
        compressed,
      });
      await sendFramesWithBackpressure(peer.httpDc, headFrames, st.abortController?.signal || null);

      const bodyFrames = encodeChunkedFrames(MSG.HTTP_RES_BODY, streamId, outBody);
      await sendFramesWithBackpressure(peer.httpDc, bodyFrames, st.abortController?.signal || null);
    } catch (err) {
      if (!peer.closed && !st.aborted) {
        const status = typeof err?.httpStatus === "number" ? err.httpStatus : 502;
        await sendHttpError(peer, streamId, status, String(err?.message || err));
      }
    } finally {
      peer.activeHttpCount--;
      if (peer.httpStreams.get(streamId) === st) {
        peer.httpStreams.delete(streamId);
      }
    }
  }

  function handleViewerWsChannel(peer, dc) {
    dc.binaryType = "arraybuffer";

    if (peer.activeWsChannels.size >= MAX_WS_PER_PEER) {
      const rejectWhenOpen = () => {
        try {
          dc.send(
            JSON.stringify({
              type: "ws-close",
              code: 1013,
              reason: "Too many concurrent WebSockets",
            })
          );
        } catch {}
        try { dc.close(); } catch {}
      };
      if (dc.readyState === "open") rejectWhenOpen();
      else dc.onopen = rejectWhenOpen;
      return;
    }

    peer.activeWsChannels.add(dc);

    let closed = false;
    let opened = false;
    let wsOpenedSent = false;
    let sock = null;
    let writer = null;
    let reader = null;
    let writeChain = Promise.resolve();
    let pendingWriteBytes = 0;
    const reassembler = createWsFrameReassembler({ maxMessageBytes: MAX_WS_FRAME_BYTES });

    let handshakeTimer = setTimeout(() => {
      if (!opened && !closed) {
        sendWsCloseJson(1008, "WebSocket open handshake timeout");
        teardown();
      }
    }, WS_OPEN_HANDSHAKE_TIMEOUT_MS);

    function sendWsCloseJson(code, reason) {
      if (dc.readyState !== "open") return;
      try {
        dc.send(JSON.stringify({ type: "ws-close", code, reason }));
      } catch {}
    }

    function teardown() {
      if (closed) return;
      closed = true;
      pendingWriteBytes = 0;
      if (handshakeTimer) {
        clearTimeout(handshakeTimer);
        handshakeTimer = null;
      }
      peer.activeWsChannels.delete(dc);
      peer.activeGuestCleanups.delete(teardown);
      reassembler.reset();
      try { writer?.releaseLock(); } catch {}
      try { reader?.cancel().catch(() => {}); } catch {}
      try { reader?.releaseLock(); } catch {}
      try { sock?.close(); } catch {}
      try { dc.close(); } catch {}
    }

    function enqueueViewerGuestWrite(wireFrame, closeAfter = false) {
      if (closed || !writer) return;
      const frameBytes = wireFrame.byteLength;
      if (pendingWriteBytes + frameBytes > MAX_WS_PENDING_WRITE_BYTES) {
        if (dc.readyState === "open") {
          try {
            dc.send(encodeWsCloseChunk(1009, "WebSocket write queue exceeded 8 MiB limit"));
          } catch {}
        }
        teardown();
        return;
      }
      pendingWriteBytes += frameBytes;
      writeChain = writeChain
        .then(() => {
          if (!closed && writer) return writer.write(wireFrame);
        })
        .catch(() => {
          if (!closeAfter) teardown();
        })
        .finally(() => {
          pendingWriteBytes = Math.max(0, pendingWriteBytes - frameBytes);
          if (closeAfter) teardown();
        });
    }

    peer.activeGuestCleanups.add(teardown);

    dc.onclose = () => teardown();
    dc.onerror = () => teardown();

    dc.onmessage = (ev) => {
      if (closed || peer.closed) return;

      // 1. First message must be JSON { type: "ws-open", path, protocols }
      if (!opened) {
        if (typeof ev.data !== "string") {
          sendWsCloseJson(1008, "Expected ws-open handshake JSON");
          teardown();
          return;
        }
        if (
          ev.data.length > MAX_WS_OPEN_JSON_BYTES ||
          utf8Enc.encode(ev.data).byteLength > MAX_WS_OPEN_JSON_BYTES
        ) {
          sendWsCloseJson(1009, "ws-open handshake exceeds 16 KiB limit");
          teardown();
          return;
        }
        let openMsg;
        try {
          openMsg = JSON.parse(ev.data);
        } catch {
          sendWsCloseJson(1008, "Invalid ws-open JSON");
          teardown();
          return;
        }
        if (!openMsg || openMsg.type !== "ws-open") {
          sendWsCloseJson(1008, "Expected ws-open message");
          teardown();
          return;
        }
        const pathCheck = validateSharePath(openMsg.path);
        if (!pathCheck.ok) {
          sendWsCloseJson(1008, `Forbidden: ${pathCheck.reason}`);
          teardown();
          return;
        }
        const validProtos = validateWsProtocols(openMsg.protocols);
        if (validProtos === null) {
          sendWsCloseJson(1008, "Invalid WebSocket protocol");
          teardown();
          return;
        }
        const activeVm = resolveVm();
        if (!activeVm) {
          sendWsCloseJson(1006, "Host Phoenix VM is not running");
          teardown();
          return;
        }

        opened = true;
        if (handshakeTimer) {
          clearTimeout(handshakeTimer);
          handshakeTimer = null;
        }

        void openGuestWs4000(activeVm, pathCheck.path, validProtos);
        return;
      }

      // 2. Subsequent messages are binary WS chunks [opcode|FIN:u8, ...payload]
      if (typeof ev.data === "string") {
        teardown();
        return;
      }

      let assembled;
      try {
        assembled = reassembler.push(ev.data);
      } catch (err) {
        const code = typeof err?.wsCode === "number" ? err.wsCode : 1002;
        if (dc.readyState === "open") {
          try { dc.send(encodeWsCloseChunk(code, String(err?.message || err))); } catch {}
        }
        teardown();
        return;
      }
      if (!assembled) return;

      if (assembled.payload.byteLength > MAX_WS_FRAME_BYTES && assembled.opcode !== WS_OP.CLOSE) {
        if (dc.readyState === "open") {
          try { dc.send(encodeWsCloseChunk(1009, "WebSocket frame exceeds 16 MiB limit")); } catch {}
        }
        teardown();
        return;
      }

      if (!writer) return;
      if (assembled.opcode === WS_OP.TEXT || assembled.opcode === WS_OP.BINARY) {
        const wireFrame = encodeClientWsFrame(assembled.opcode, assembled.payload);
        enqueueViewerGuestWrite(wireFrame, false);
      } else if (assembled.opcode === WS_OP.CLOSE) {
        const { code, reason } = decodeWsClosePayload(assembled.payload);
        const rBytes = utf8Enc.encode(reason).subarray(0, 123);
        const closePayload = new Uint8Array(2 + rBytes.length);
        closePayload[0] = (code >>> 8) & 0xff;
        closePayload[1] = code & 0xff;
        closePayload.set(rBytes, 2);
        enqueueViewerGuestWrite(encodeClientWsFrame(0x8, closePayload), true);
      }
    };

    async function openGuestWs4000(activeVm, path, validProtos) {
      try {
        // Hardcoded port 4000 ONLY
        sock = await activeVm.connect(SHARE_TARGET_PORT);
        if (closed || peer.closed) {
          teardown();
          return;
        }
        writer = sock.writable.getWriter();
        reader = sock.readable.getReader();
        const sb = new StreamBuffer(reader);

        const keyBytes = new Uint8Array(16);
        crypto.getRandomValues(keyBytes);
        const wsKey = btoa(String.fromCharCode(...keyBytes));
        const hostHeader = `127.0.0.1:${SHARE_TARGET_PORT}`;

        let req =
          `GET ${path} HTTP/1.1\r\n` +
          `Host: ${hostHeader}\r\n` +
          `Origin: http://${hostHeader}\r\n` +
          `Upgrade: websocket\r\n` +
          `Connection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${wsKey}\r\n` +
          `Sec-WebSocket-Version: 13\r\n`;
        if (validProtos.length) {
          req += `Sec-WebSocket-Protocol: ${validProtos.join(", ")}\r\n`;
        }
        const cookieStr = peer.cookieJar.headerValue();
        if (cookieStr && isValidHttpHeaderValue(cookieStr)) {
          req += `Cookie: ${cookieStr}\r\n`;
        }
        req += "\r\n";

        await writer.write(latin1Enc(req));

        const rawHead = await sb.readUntil(CRLF2, MAX_HTTP_HEAD_BYTES);
        if (!rawHead) throw new Error("EOF during guest WebSocket handshake");
        const lines = latin1Dec(rawHead).split("\r\n");
        if (!lines[0] || !lines[0].includes(" 101 ")) {
          throw new Error(`Guest WebSocket upgrade rejected: ${lines[0] || "invalid"}`);
        }

        let selectedProtocol = "";
        for (let i = 1; i < lines.length; i++) {
          const idx = lines[i].indexOf(":");
          if (idx <= 0) continue;
          const k = lines[i].slice(0, idx).trim().toLowerCase();
          const v = lines[i].slice(idx + 1).trim();
          if (k === "sec-websocket-protocol") selectedProtocol = v;
          if (k === "set-cookie") peer.cookieJar.ingestSetCookie(v);
        }

        if (closed || dc.readyState !== "open") {
          teardown();
          return;
        }
        dc.send(JSON.stringify({ type: "ws-opened", protocol: selectedProtocol }));
        wsOpenedSent = true;

        let fragOpcode = null;
        let fragChunks = [];
        let fragBytes = 0;

        while (!closed) {
          const frame = await readServerWsFrame(sb);
          if (!frame) {
            if (dc.readyState === "open") {
              await sendWithBackpressure(dc, encodeWsCloseChunk(1006, "Guest EOF")).catch(() => {});
            }
            teardown();
            break;
          }
          if (frame.opcode === 0x9) {
            // Ping -> Pong
            const pong = encodeClientWsFrame(0xA, frame.payload);
            writeChain = writeChain.then(() => {
              if (!closed && writer) return writer.write(pong);
            }).catch(() => {});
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
            const echoClose = encodeClientWsFrame(0x8, frame.payload.subarray(0, 2));
            writeChain = writeChain.then(() => {
              if (!closed && writer) return writer.write(echoClose);
            }).catch(() => {});
            if (dc.readyState === "open") {
              await sendWithBackpressure(dc, encodeWsCloseChunk(code, reason)).catch(() => {});
            }
            teardown();
            break;
          }

          if (frame.opcode === 0x1 || frame.opcode === 0x2) {
            if (frame.fin) {
              const chunks = encodeWsChunks(frame.opcode, frame.payload);
              await sendFramesWithBackpressure(dc, chunks);
            } else {
              fragOpcode = frame.opcode;
              fragChunks = [frame.payload];
              fragBytes = frame.payload.byteLength;
              if (fragBytes > MAX_WS_MSG_BYTES) {
                const err = new Error(`WebSocket message exceeds ${MAX_WS_MSG_BYTES} bytes`);
                err.wsCode = 1009;
                throw err;
              }
            }
          } else if (frame.opcode === 0x0 && fragOpcode !== null) {
            fragBytes += frame.payload.byteLength;
            if (fragBytes > MAX_WS_MSG_BYTES) {
              const err = new Error(`WebSocket message exceeds ${MAX_WS_MSG_BYTES} bytes`);
              err.wsCode = 1009;
              throw err;
            }
            fragChunks.push(frame.payload);
            if (frame.fin) {
              const full = concatUint8Arrays(fragChunks, fragBytes);
              const op = fragOpcode;
              fragOpcode = null;
              fragChunks = [];
              fragBytes = 0;
              const chunks = encodeWsChunks(op, full);
              await sendFramesWithBackpressure(dc, chunks);
            }
          }
        }
      } catch (err) {
        const closeCode = typeof err?.wsCode === "number" ? err.wsCode : 1006;
        const reason = String(err?.message || err);
        if (!closed && closeCode === 1009 && writer) {
          const cp = new Uint8Array([(1009 >>> 8) & 0xff, 1009 & 0xff]);
          await writer.write(encodeClientWsFrame(0x8, cp)).catch(() => {});
        }
        if (!closed && dc.readyState === "open") {
          try {
            if (!wsOpenedSent) sendWsCloseJson(closeCode, reason);
            else dc.send(encodeWsCloseChunk(closeCode, reason));
          } catch {}
        }
        teardown();
      }
    }
  }

  async function handleIncomingSignal(peerId, payload) {
    const peer = peers.get(peerId);
    if (!peer || peer.closed || !payload || typeof payload !== "object") return;
    try {
      if (payload.type === "answer") {
        if (peer.authenticated) {
          log(`[p2p-host] ignoring stray answer for authenticated peer (${peerId})`);
          return;
        }
        if (peer.answerReceived || peer.remoteDescSet) {
          log(`[p2p-host] rejecting unexpected renegotiation answer (${peerId})`);
          peer.close("Unexpected renegotiation answer");
          return;
        }
        if (typeof payload.sdp !== "string" || !extractDtlsFingerprintFromSdp(payload.sdp)) {
          log(`[p2p-host] rejecting answer without valid SHA-256 DTLS fingerprint (${peerId})`);
          peer.close("Invalid or non-SHA-256 DTLS fingerprint in answer");
          return;
        }
        peer.answerReceived = true;
        await peer.pc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
        if (peer.closed) return;
        peer.remoteDescSet = true;
        const queued = peer.pendingCandidates.splice(0);
        for (const cand of queued) {
          if (peer.closed) return;
          await peer.pc.addIceCandidate(cand).catch(() => {});
        }
      } else if (payload.type === "candidate" && payload.candidate) {
        if (!peer.remoteDescSet) {
          if (peer.pendingCandidates.length < 128) {
            peer.pendingCandidates.push(payload.candidate);
          }
        } else {
          await peer.pc.addIceCandidate(payload.candidate).catch(() => {});
        }
      }
    } catch (err) {
      if (peer.closed) return;
      log(`[p2p-host] signal handling error (${peerId}, ${err?.message || err})`);
      peer.close("WebRTC signaling error");
    }
  }

  function closeAllPeers(reason) {
    for (const peer of Array.from(peers.values())) {
      peer.close(reason);
    }
    peers.clear();
  }

  function scheduleSignalReconnect(myGen, targetSignalUrl) {
    if (myGen !== sessionGen || stopping || state !== "live" || !roomId) return;
    clearSignalReconnectTimer();
    const delays = Array.isArray(signalReconnectDelaysMs)
      ? signalReconnectDelaysMs
      : SIGNAL_RECONNECT_DELAYS_MS;
    if (signalReconnectAttempt >= delays.length) {
      log(
        `[p2p-host] signaling reconnect retries exhausted; keeping ${authenticatedViewerCount()} authenticated viewer(s) active`
      );
      return;
    }
    const delayMs = delays[signalReconnectAttempt++];
    log(
      `[p2p-host] scheduling signaling reconnect attempt ${signalReconnectAttempt}/${delays.length} in ${delayMs}ms`
    );
    signalReconnectTimer = setTimeout(() => {
      signalReconnectTimer = null;
      if (myGen !== sessionGen || stopping || state !== "live" || !roomId) return;
      attachSignalSocket(myGen, targetSignalUrl, { isReconnect: true });
    }, delayMs);
    signalReconnectTimer.unref?.();
  }

  function attachSignalSocket(myGen, targetSignalUrl, { isReconnect = false, onReady = null, onFail = null } = {}) {
    clearSignalPingTimer();
    clearSignalConnectTimer();
    let ready = false;
    let closeHandled = false;
    const ws = new WsCtor(targetSignalUrl);
    signalWs = ws;

    const connectTimer = setTimeout(() => {
      if (signalConnectTimer === connectTimer) signalConnectTimer = null;
      if (myGen !== sessionGen || ready || closeHandled) return;
      try { ws.close(); } catch {}
      if (!isReconnect) {
        onFail?.("Timed out connecting to signaling server");
      } else {
        handleClosed();
      }
    }, signalConnectTimeoutMs);
    if (isReconnect) connectTimer.unref?.();
    signalConnectTimer = connectTimer;

    const handleClosed = () => {
      if (closeHandled) return;
      closeHandled = true;
      clearTimeout(connectTimer);
      if (signalConnectTimer === connectTimer) signalConnectTimer = null;
      if (signalWs === ws) {
        clearSignalPingTimer();
        signalWs = null;
      }
      if (myGen !== sessionGen) return;
      if (signalReadySince > 0 && Date.now() - signalReadySince >= 10000) {
        signalReconnectAttempt = 0;
      }
      signalReadySince = 0;
      if (!isReconnect && !ready) {
        onFail?.("Signaling server closed before room became ready");
        return;
      }
      // Once sharing is live, signaling disconnect NEVER kills authenticated P2P viewers!
      // Clean up unauthenticated pending/handshaking entries so they do not occupy room capacity.
      if (!stopping && state === "live") {
        let changed = false;
        if (pendingPeers.size > 0) {
          clearAllPendingPeers();
          changed = true;
        }
        for (const peer of Array.from(peers.values())) {
          if (!peer.authenticated) {
            peer.close("Signaling disconnected");
            changed = true;
          }
        }
        if (changed) emitState();
        log(
          `[p2p-host] signaling disconnected while live; keeping ${authenticatedViewerCount()} authenticated viewer(s) active`
        );
        scheduleSignalReconnect(myGen, targetSignalUrl);
      }
    };

    ws.onopen = () => {
      if (myGen !== sessionGen || stopping || signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      startSignalPing(ws, myGen, handleClosed);
      sendSignal({
        type: "host-open",
        roomId,
        ...(roomKnockHash ? { knockHash: roomKnockHash } : {}),
        ...(roomHostToken ? { hostToken: roomHostToken } : {}),
      });
    };

    ws.onmessage = (ev) => {
      if (myGen !== sessionGen || stopping || signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "pong") {
        signalMissedPongs = 0;
        return;
      }

      if (msg.type === "room-ready" && msg.roomId === roomId) {
        clearTimeout(connectTimer);
        if (signalConnectTimer === connectTimer) signalConnectTimer = null;
        ready = true;
        signalReadySince = Date.now();
        signalMissedPongs = 0;
        if (msg.iceServers) {
          activeIceServers = mergeIceServers(msg.iceServers, baseIceServers);
        }
        if (!isReconnect) {
          signalReconnectAttempt = 0;
          onReady?.();
        } else {
          log(`[p2p-host] signaling reconnected for live share room (${roomId})`);
        }
        return;
      }

      if (msg.type === "peer-joined" && typeof msg.peerId === "string") {
        if (!ready) return;
        if (peers.has(msg.peerId) || pendingPeers.has(msg.peerId)) return;
        if (peers.size + pendingPeers.size >= MAX_VIEWERS_PER_ROOM) {
          log(`[p2p-host] rejecting peer ${msg.peerId} (room at capacity)`);
          sendSignal({
            type: "signal",
            to: msg.peerId,
            payload: { type: "approval-denied", reason: "capacity" },
          });
          return;
        }
        const peerIce = msg.iceServers
          ? mergeIceServers(msg.iceServers, baseIceServers)
          : activeIceServers;
        if (currentApprovalMode === "open") {
          createPeerSession(msg.peerId, peerIce);
        } else {
          const cleanShort = formatPeerShortId(msg.peerId);
          const entry = {
            peerId: msg.peerId,
            shortId: cleanShort,
            iceServers: peerIce,
            requestedAt: Date.now(),
            waitTimer: null,
          };
          if (Number.isFinite(approvalWaitTimeoutMs) && approvalWaitTimeoutMs > 0) {
            entry.waitTimer = setTimeout(() => {
              entry.waitTimer = null;
              if (pendingPeers.get(msg.peerId) === entry) {
                denyPeer(msg.peerId, "timeout");
              }
            }, approvalWaitTimeoutMs);
            entry.waitTimer.unref?.();
          }
          pendingPeers.set(msg.peerId, entry);
          sendSignal({
            type: "signal",
            to: msg.peerId,
            payload: { type: "approval-pending" },
          });
          log(`[p2p-host] guest ${cleanShort} waiting for host approval`);
          emitState();
        }
        return;
      }

      if (msg.type === "peer-left" && typeof msg.peerId === "string") {
        const pendingEntry = pendingPeers.get(msg.peerId);
        if (pendingEntry) {
          if (pendingEntry.waitTimer) {
            clearTimeout(pendingEntry.waitTimer);
            pendingEntry.waitTimer = null;
          }
          pendingPeers.delete(msg.peerId);
          emitState();
        }
        const peer = peers.get(msg.peerId);
        // Decouple live authenticated peers from signaling lifetime
        if (peer && !peer.authenticated) {
          peer.close("Viewer disconnected from signaling");
        }
        return;
      }

      if (msg.type === "signal" && typeof msg.from === "string") {
        if (!ready) return;
        void handleIncomingSignal(msg.from, msg.payload);
        return;
      }

      if (msg.type === "error") {
        const errMsg = msg.message || msg.code || "Signaling error";
        log(`[p2p-host] signaling error (${errMsg})`);
        if (!isReconnect && !ready) {
          onFail?.(errMsg);
        }
      }
    };

    ws.onerror = () => {
      if (myGen !== sessionGen) return;
      if (!isReconnect && !ready) {
        onFail?.("Failed to connect to signaling server");
      }
    };

    ws.onclose = () => {
      handleClosed();
    };

    return { ws, connectTimer };
  }

  async function start() {
    if (!stopping && state === "live") {
      return { roomId, secret, shareUrl, viewerCount: authenticatedViewerCount() };
    }
    if (!stopping && state === "starting" && startPromise) {
      return startPromise;
    }
    if (stopping && (state === "live" || state === "starting")) {
      stop();
    }

    const myGen = ++sessionGen;
    stopping = false;
    stopWithByePromise = null;
    externalTransport = null;
    clearSignalTimers();
    signalReconnectAttempt = 0;
    error = null;
    state = "starting";
    activeIceServers = baseIceServers;
    const creds = generateRoomCredentials();
    roomId = creds.roomId;
    secret = creds.secret;
    roomKnockHash = null;
    roomHostToken = randomHex(32);
    const currentOrigin =
      typeof window !== "undefined" && window.location?.origin
        ? window.location.origin.replace(/\/+$/, "")
        : "http://localhost:8080";
    const origin = (shareOrigin || defaultShareOrigin()).replace(/\/+$/, "");
    const useShortPath = origin !== currentOrigin;
    shareUrl = useShortPath
      ? `${origin}/s/${encodeURIComponent(roomId)}#k=${encodeURIComponent(secret)}`
      : `${origin}/share.html?room=${encodeURIComponent(roomId)}#k=${encodeURIComponent(secret)}`;
    emitState();

    const targetSignalUrl = buildSignalWsUrl(signalUrl || defaultSignalUrl(), {
      roomId,
      role: "host",
    });

    startPromise = new Promise((resolve, reject) => {
      let settled = false;
      let attached = null;

      startRejectFn = (err) => {
        if (attached?.connectTimer) clearTimeout(attached.connectTimer);
        if (settled) return;
        settled = true;
        startRejectFn = null;
        reject(err);
      };

      const failStart = (errMsg) => {
        if (attached?.connectTimer) clearTimeout(attached.connectTimer);
        if (myGen !== sessionGen || settled) return;
        settled = true;
        startRejectFn = null;
        clearSignalTimers();
        const wsToClose = attached?.ws || signalWs;
        if (wsToClose && signalWs === wsToClose) {
          signalWs = null;
        }
        try { wsToClose?.close(); } catch {}
        clearAllPendingPeers();
        closeAllPeers("Start failed");
        state = "error";
        error = errMsg;
        roomId = null;
        secret = null;
        roomKnockHash = null;
        roomHostToken = null;
        shareUrl = null;
        emitState();
        reject(new Error(errMsg));
      };

      void (async () => {
        try {
          const knockToken = await computeKnockToken(secret, roomId);
          const knockHash = await hashKnockToken(knockToken);
          if (myGen !== sessionGen || settled || stopping) return;
          roomKnockHash = knockHash;
          attached = attachSignalSocket(myGen, targetSignalUrl, {
            isReconnect: false,
            onReady: () => {
              if (myGen !== sessionGen || settled) return;
              settled = true;
              startRejectFn = null;
              state = "live";
              error = null;
              emitState();
              log(`[p2p-host] live share room ready (${roomId})`);
              resolve({ roomId, secret, shareUrl, viewerCount: 0 });
            },
            onFail: failStart,
          });
        } catch (err) {
          failStart(err?.message || "Failed to initialize room signaling");
        }
      })();
    }).finally(() => {
      if (myGen === sessionGen) {
        startPromise = null;
        startRejectFn = null;
      }
    });

    return startPromise;
  }

  let stopWithByePromise = null;

  function stop() {
    sessionGen++;
    stopping = true;
    stopWithByePromise = null;
    clearSignalTimers();
    signalReconnectAttempt = 0;
    const rej = startRejectFn;
    startRejectFn = null;
    startPromise = null;
    const ws = signalWs;
    signalWs = null;
    externalTransport = null;
    if (ws) {
      try {
        if (ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "host-close" }));
        }
      } catch {}
      try {
        ws.close(1000, "Host stopped sharing");
      } catch {}
    }
    clearAllPendingPeers();
    closeAllPeers("Host stopped sharing");
    activeIceServers = baseIceServers;
    state = "off";
    roomId = null;
    secret = null;
    roomKnockHash = null;
    roomHostToken = null;
    shareUrl = null;
    error = null;
    emitState();
    if (rej) {
      rej(new Error("Live share stopped"));
    }
  }

  async function sendByeAndClosePeer(peer, byeReason, closeReason, drainCapMs = BYE_DRAIN_CAP_MS) {
    if (!peer || peer.closed) return false;
    if (peer.byePromise) {
      return await peer.byePromise;
    }
    const normalized = normalizeByeReason(byeReason);
    const op = (async () => {
      if (peer.authenticated && peer.ctrlDc && peer.ctrlDc.readyState === "open") {
        peer.closingBye = true;
        try {
          const frames = encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: normalized });
          await sendFramesWithBackpressure(peer.ctrlDc, frames);
          await waitDataChannelDrain(peer.ctrlDc, drainCapMs);
        } catch {}
      }
      peer.close(closeReason);
      return true;
    })().finally(() => {
      peer.byePromise = null;
    });
    peer.byePromise = op;
    return await op;
  }

  function sendByeSyncAndClosePeer(peer, byeReason, closeReason) {
    if (!peer || peer.closed) return false;
    const normalized = normalizeByeReason(byeReason);
    if (peer.authenticated && !peer.closingBye && peer.ctrlDc && peer.ctrlDc.readyState === "open") {
      peer.closingBye = true;
      try {
        const frames = encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: normalized });
        for (const frame of frames) {
          peer.ctrlDc.send(frame);
        }
      } catch {}
    }
    peer.close(closeReason);
    return true;
  }

  async function kickPeer(peerId) {
    if (typeof peerId !== "string") return false;
    const peer = peers.get(peerId);
    if (!peer || peer.closed) return false;
    log(`[p2p-host] removing guest ${peer.shortId}`);
    return await sendByeAndClosePeer(peer, "kicked", "Removed by host");
  }

  function resolveStopPendingReason(byeReason, denyPendingReason) {
    if (
      denyPendingReason === "declined" ||
      denyPendingReason === "timeout" ||
      denyPendingReason === "capacity" ||
      denyPendingReason === "reroute"
    ) {
      return denyPendingReason;
    }
    return byeReason === "reroute" ? "reroute" : null;
  }

  function flushPendingAndUnauthPeersOnStop(pendingReason) {
    if (pendingReason) {
      for (const entry of Array.from(pendingPeers.values())) {
        if (entry.waitTimer) {
          clearTimeout(entry.waitTimer);
          entry.waitTimer = null;
        }
        pendingPeers.delete(entry.peerId);
        sendSignal({
          type: "signal",
          to: entry.peerId,
          payload: { type: "approval-denied", reason: pendingReason },
        });
      }
      if (pendingReason === "reroute" || pendingReason === "capacity") {
        for (const peer of Array.from(peers.values())) {
          if (!peer.closed && !peer.authenticated) {
            sendSignal({
              type: "signal",
              to: peer.peerId,
              payload: { type: "approval-denied", reason: pendingReason },
            });
          }
        }
      }
    } else {
      // Cancel pending wait timers immediately so timeouts never fire during BYE drain
      clearAllPendingPeers();
    }
  }

  function stopWithByeSync(reason = "host-stopped", { denyPendingReason = null } = {}) {
    const byeReason = normalizeByeReason(reason);
    if (stopping && state === "off") return;
    stopping = true;
    const pendingReason = resolveStopPendingReason(byeReason, denyPendingReason);
    flushPendingAndUnauthPeersOnStop(pendingReason);
    const closeReason = byeReason === "reroute" ? "Rerouting viewer" : "Host stopped sharing";
    for (const peer of Array.from(peers.values())) {
      sendByeSyncAndClosePeer(peer, byeReason, closeReason);
    }
    stop();
  }

  function stopWithBye(reason = "host-stopped", { denyPendingReason = null } = {}) {
    if (stopWithByePromise) return stopWithByePromise;
    const byeReason = normalizeByeReason(reason);
    if (stopping && state === "off") return Promise.resolve();
    const myGen = sessionGen;
    stopping = true;
    const pendingReason = resolveStopPendingReason(byeReason, denyPendingReason);
    flushPendingAndUnauthPeersOnStop(pendingReason);
    const closeReason = byeReason === "reroute" ? "Rerouting viewer" : "Host stopped sharing";
    const activeList = Array.from(peers.values());
    const op = (async () => {
      if (activeList.length > 0) {
        await Promise.all(
          activeList.map((peer) => sendByeAndClosePeer(peer, byeReason, closeReason))
        );
      }
      if (myGen === sessionGen) {
        stop();
      }
    })().finally(() => {
      if (stopWithByePromise === op) {
        stopWithByePromise = null;
      }
    });
    stopWithByePromise = op;
    return op;
  }

  async function rotate() {
    stop();
    return await start();
  }

  function admitPeer(peerId) {
    if (stopping || state !== "live" || typeof peerId !== "string") return false;
    if (!externalTransport && (!signalWs || signalWs.readyState !== 1)) return false;
    const entry = pendingPeers.get(peerId);
    if (!entry) return false;
    if (entry.waitTimer) {
      clearTimeout(entry.waitTimer);
      entry.waitTimer = null;
    }
    pendingPeers.delete(peerId);
    if (peers.size >= MAX_VIEWERS_PER_ROOM) {
      sendSignal({
        type: "signal",
        to: peerId,
        payload: { type: "approval-denied", reason: "capacity" },
      });
      emitState();
      return false;
    }
    log(`[p2p-host] admitted guest ${entry.shortId}`);
    createPeerSession(peerId, entry.iceServers);
    emitState();
    return true;
  }

  function denyPeer(peerId, reason = "declined") {
    if (typeof peerId !== "string") return false;
    const entry = pendingPeers.get(peerId);
    if (!entry) return false;
    if (entry.waitTimer) {
      clearTimeout(entry.waitTimer);
      entry.waitTimer = null;
    }
    pendingPeers.delete(peerId);
    const denyReason = normalizeDenyReason(reason);
    sendSignal({
      type: "signal",
      to: peerId,
      payload: { type: "approval-denied", reason: denyReason },
    });
    log(`[p2p-host] declined guest ${entry.shortId} (${denyReason})`);
    emitState();
    return true;
  }

  function admitAllPending(expectedPeerIds = null) {
    const ids = Array.isArray(expectedPeerIds)
      ? expectedPeerIds.filter((id) => typeof id === "string")
      : Array.from(pendingPeers.keys());
    let count = 0;
    for (const id of ids) {
      if (admitPeer(id)) count += 1;
    }
    return count;
  }

  function setApprovalMode(nextMode) {
    const normalized = nextMode === "open" ? "open" : "approval";
    if (normalized === currentApprovalMode) return currentApprovalMode;
    currentApprovalMode = normalized;
    if (normalized === "open" && state === "live" && pendingPeers.size > 0) {
      admitAllPending();
    } else {
      emitState();
    }
    return currentApprovalMode;
  }

  function startClusterNodeMode({
    clusterId,
    secret: nextSecret,
    iceServers: nextIceServers = null,
    shareUrl: nextShareUrl = null,
    approvalMode: nextApprovalMode = undefined,
    sendSignal: sendSignalFn = null,
  } = {}) {
    if (typeof clusterId !== "string" || !ROOM_ID_RE.test(clusterId)) {
      throw new Error("Invalid clusterId for P2pHost cluster node mode");
    }
    if (typeof nextSecret !== "string" || nextSecret.length < 16) {
      throw new Error("Invalid cluster viewer secret for P2pHost cluster node mode");
    }
    if (typeof sendSignalFn !== "function") {
      throw new TypeError("P2pHost cluster node mode requires a sendSignal callback");
    }
    // Non-destructive re-bind when already live for the same clusterId so queued/connecting
    // or authenticated viewers are never dropped during signaling reconnects.
    if (!stopping && state === "live" && externalTransport && roomId === clusterId) {
      externalTransport = { sendSignal: sendSignalFn };
      secret = nextSecret;
      shareUrl = typeof nextShareUrl === "string" && nextShareUrl ? nextShareUrl : shareUrl;
      error = null;
      if (nextApprovalMode !== undefined) {
        currentApprovalMode = nextApprovalMode === "approval" ? "approval" : "open";
      }
      if (nextIceServers) {
        activeIceServers = mergeIceServers(nextIceServers, baseIceServers);
      }
      emitState();
      return getState();
    }
    stop();
    sessionGen++;
    stopping = false;
    externalTransport = { sendSignal: sendSignalFn };
    roomId = clusterId;
    secret = nextSecret;
    shareUrl = typeof nextShareUrl === "string" && nextShareUrl ? nextShareUrl : null;
    error = null;
    currentApprovalMode = nextApprovalMode === "approval" ? "approval" : "open";
    activeIceServers = nextIceServers
      ? mergeIceServers(nextIceServers, baseIceServers)
      : baseIceServers;
    state = "live";
    emitState();
    log(`[p2p-host] cluster node mode active (${clusterId})`);
    return getState();
  }

  function handleClusterPeerJoined(peerId, { iceServers: peerIce = null } = {}) {
    if (stopping || state !== "live" || !externalTransport || typeof peerId !== "string") {
      return false;
    }
    if (peers.has(peerId) || pendingPeers.has(peerId)) return false;
    if (peers.size + pendingPeers.size >= MAX_VIEWERS_PER_ROOM) {
      log(`[p2p-host] rejecting cluster viewer ${peerId} (node at capacity)`);
      sendSignal({
        type: "signal",
        to: peerId,
        payload: { type: "approval-denied", reason: "capacity" },
      });
      return false;
    }
    const resolvedIce = peerIce
      ? mergeIceServers(peerIce, baseIceServers)
      : activeIceServers;
    if (currentApprovalMode === "open") {
      createPeerSession(peerId, resolvedIce);
      emitState();
      return true;
    }
    const cleanShort = formatPeerShortId(peerId);
    const entry = {
      peerId,
      shortId: cleanShort,
      iceServers: resolvedIce,
      requestedAt: Date.now(),
      waitTimer: null,
    };
    if (Number.isFinite(approvalWaitTimeoutMs) && approvalWaitTimeoutMs > 0) {
      entry.waitTimer = setTimeout(() => {
        entry.waitTimer = null;
        if (pendingPeers.get(peerId) === entry) {
          denyPeer(peerId, "timeout");
        }
      }, approvalWaitTimeoutMs);
      entry.waitTimer.unref?.();
    }
    pendingPeers.set(peerId, entry);
    sendSignal({
      type: "signal",
      to: peerId,
      payload: { type: "approval-pending" },
    });
    emitState();
    return true;
  }

  function handleClusterPeerLeft(peerId) {
    if (typeof peerId !== "string") return;
    const pendingEntry = pendingPeers.get(peerId);
    if (pendingEntry) {
      if (pendingEntry.waitTimer) {
        clearTimeout(pendingEntry.waitTimer);
        pendingEntry.waitTimer = null;
      }
      pendingPeers.delete(peerId);
      emitState();
    }
    const peer = peers.get(peerId);
    if (peer && !peer.authenticated) {
      peer.close("Viewer disconnected from signaling");
    }
  }

  function handleClusterSignal(peerId, payload) {
    if (stopping || state !== "live" || !externalTransport || typeof peerId !== "string") return;
    void handleIncomingSignal(peerId, payload);
  }

  function updateIceServers(nextIceServers) {
    activeIceServers = mergeIceServers(nextIceServers, baseIceServers);
  }

  function updateClusterSecret(nextSecret, { shareUrl: nextShareUrl = undefined, closeExisting = false } = {}) {
    if (typeof nextSecret !== "string" || nextSecret.length < 16) {
      throw new Error("Invalid cluster viewer secret");
    }
    secret = nextSecret;
    if (nextShareUrl !== undefined) {
      shareUrl = typeof nextShareUrl === "string" && nextShareUrl ? nextShareUrl : null;
    }
    if (closeExisting) {
      clearAllPendingPeers();
      closeAllPeers("Cluster viewer key rotated");
    }
    emitState();
  }

  function disconnectAllPeers(reason = "Cluster peer disconnect") {
    clearAllPendingPeers();
    closeAllPeers(reason);
    emitState();
  }

  function setVm(nextVm) {
    currentVm = nextVm;
  }

  return {
    start,
    stop,
    stopWithBye,
    stopWithByeSync,
    rotate,
    setVm,
    setApprovalMode,
    admitPeer,
    denyPeer,
    admitAllPending,
    kickPeer,
    startClusterNodeMode,
    handleClusterPeerJoined,
    handleClusterPeerLeft,
    handleClusterSignal,
    updateIceServers,
    updateClusterSecret,
    disconnectAllPeers,
    getState,
  };
}
