// ============================================================================
// Shared P2P Live Share Protocol, Crypto, Framing, Compression & Security
// ============================================================================
// Pure ES module compatible with modern browsers and Node.js (>= 18).
// Hardcodes port 4000 (port is intentionally NOT part of the wire protocol).

export const SHARE_TARGET_PORT = 4000;

// Universal SCTP safe message ceiling across Chrome, Firefox, and Safari.
export const MAX_SCTP_MESSAGE_BYTES = 16 * 1024; // 16 KiB
export const FRAME_HEADER_BYTES = 10; // [type:u8, flags:u8, streamId:u32be, payloadLen:u32be]
export const MAX_FRAME_PAYLOAD_BYTES = MAX_SCTP_MESSAGE_BYTES - FRAME_HEADER_BYTES; // 16374 bytes

export const FLAG_FIN = 0x01;

// Dedicated per-WebSocket DataChannel binary frame format:
// Byte 0: (fin ? 0x80 : 0x00) | (opcode & 0x0f), Bytes 1..N: payload slice (<= 16383 bytes)
export const WS_DC_FLAG_FIN = 0x80;
export const WS_DC_MAX_PAYLOAD_BYTES = MAX_SCTP_MESSAGE_BYTES - 1; // 16383 bytes
export const WS_OP = Object.freeze({
  TEXT: 0x01,
  BINARY: 0x02,
  CLOSE: 0x08,
});

export const MSG = Object.freeze({
  // Control / Auth (streamId = 0, JSON UTF-8 on "ctrl" DataChannel)
  AUTH_CHALLENGE: 0x01,
  AUTH_RESPONSE: 0x02,
  AUTH_OK: 0x03,
  AUTH_FAIL: 0x04,
  PING: 0x05,
  PONG: 0x06,
  // In-band terminal or reroute notice flushed before closing peer connection
  BYE: 0x07,

  // HTTP Multiplexing (streamId >= 1 on "http" DataChannel)
  HTTP_REQ_HEAD: 0x10,
  HTTP_REQ_BODY: 0x11,
  HTTP_RES_HEAD: 0x12,
  HTTP_RES_BODY: 0x13,
  HTTP_ERR: 0x14,
  HTTP_ABORT: 0x15,
});

// Backpressure watermarks for WebRTC DataChannels
export const DC_HIGH_WATER_MARK = 256 * 1024;
export const DC_LOW_WATER_MARK = 128 * 1024;

// Hard resource limits
export const MAX_VIEWERS_PER_ROOM = 10;
export const MAX_HTTP_PER_PEER = 8;
export const MAX_WS_PER_PEER = 4;
export const MAX_HTTP_HEAD_BYTES = 64 * 1024;
export const MAX_HTTP_REQ_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_HTTP_RES_BODY_BYTES = 64 * 1024 * 1024; // 64 MiB
export const MAX_WS_FRAME_BYTES = 16 * 1024 * 1024; // 16 MiB
export const MAX_WS_MSG_BYTES = 32 * 1024 * 1024; // 32 MiB
export const MAX_COOKIES_PER_PEER = 64;
export const AUTH_TIMEOUT_MS = 5000;

export const DEFAULT_ICE_SERVERS = Object.freeze([
  Object.freeze({
    urls: Object.freeze([
      "stun:stun.l.google.com:19302",
      "stun:stun1.l.google.com:19302",
    ]),
  }),
]);

export const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
export const WS_PROTO_RE = HTTP_TOKEN_RE;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const NONCE_HEX_RE = /^[0-9a-fA-F]{64}$/;
export const DTLS_FP_SHA256_RE = /^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31}$/;
const SDP_FP_SHA256_LINE_RE =
  /^a=fingerprint:sha-256[ \t]+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31})[ \t]*$/i;
const ICE_URL_SCHEME_RE = /^(?:stuns?|turns?):/i;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

// ----------------------------------------------------------------------------
// Encoding & Byte Utilities
// ----------------------------------------------------------------------------

export function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

export function concatUint8Arrays(chunks, totalLength = null) {
  if (!chunks.length) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0];
  let len = totalLength;
  if (len == null) {
    len = 0;
    for (const c of chunks) len += c.byteLength;
  }
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  const arr = toUint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 8192) {
    bin += String.fromCharCode(...arr.subarray(i, i + 8192));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  let b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) b64 += "=";
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes) {
  const arr = toUint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function randomHex(byteLen = 32) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

// ----------------------------------------------------------------------------
// Room Credentials & Constant-Time HMAC-SHA256 Challenge-Response Auth
// ----------------------------------------------------------------------------

export function generateRoomCredentials() {
  const roomBytes = new Uint8Array(16); // 128-bit roomId
  const secretBytes = new Uint8Array(32); // 256-bit secret (stays in URL #k= fragment)
  crypto.getRandomValues(roomBytes);
  crypto.getRandomValues(secretBytes);
  return {
    roomId: bytesToBase64Url(roomBytes),
    secret: bytesToBase64Url(secretBytes),
  };
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  let diff = a.length ^ b.length;
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i++) {
    const av = i < a.length ? a[i] : 0;
    const bv = i < b.length ? b[i] : 0;
    diff |= av ^ bv;
  }
  return diff === 0;
}

export function normalizeDtlsFingerprint(fp) {
  if (typeof fp !== "string") return null;
  const trimmed = fp.trim();
  if (!DTLS_FP_SHA256_RE.test(trimmed)) return null;
  return trimmed.toUpperCase();
}

export function extractDtlsFingerprintFromSdp(sdp) {
  if (typeof sdp !== "string" || !sdp) return null;
  const lines = sdp.split(/\r\n|\r|\n/);
  let found = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    // Inspect EVERY a=fingerprint: line; fail closed on non-sha-256, malformed, or conflicting fingerprints
    if (/^[ \t]*a=fingerprint:/i.test(line)) {
      const m = SDP_FP_SHA256_LINE_RE.exec(line);
      if (!m) return null;
      const normalized = m[1].toUpperCase();
      if (found !== null && found !== normalized) {
        return null;
      }
      found = normalized;
    }
  }
  return found;
}

export function buildSignalWsUrl(baseUrl, { roomId, role } = {}) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) {
    throw new Error("Invalid signaling URL");
  }
  const baseHref =
    typeof globalThis.location !== "undefined" && typeof globalThis.location?.href === "string"
      ? globalThis.location.href
      : undefined;
  const u = new URL(baseUrl.trim(), baseHref);
  if (u.protocol === "http:") u.protocol = "ws:";
  else if (u.protocol === "https:") u.protocol = "wss:";
  else if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`Unsupported signaling URL protocol: ${u.protocol}`);
  }
  if (typeof roomId === "string" && roomId) {
    u.searchParams.set("room", roomId);
  }
  if (typeof role === "string" && role) {
    u.searchParams.set("role", role);
  }
  return u.toString();
}

function sanitizeIceServerEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const rawUrls = typeof entry.urls === "string" ? [entry.urls] : Array.isArray(entry.urls) ? entry.urls : null;
  if (!rawUrls || rawUrls.length === 0) return null;
  const urls = [];
  for (const raw of rawUrls) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (trimmed && ICE_URL_SCHEME_RE.test(trimmed)) {
      urls.push(trimmed);
    }
  }
  if (urls.length === 0) return null;
  const out = { urls: urls.length === 1 ? urls[0] : urls };
  if (typeof entry.username === "string" && entry.username.length > 0) {
    out.username = entry.username;
  }
  if (typeof entry.credential === "string" && entry.credential.length > 0) {
    out.credential = entry.credential;
  }
  if (typeof entry.credentialType === "string" && entry.credentialType.length > 0) {
    out.credentialType = entry.credentialType;
  }
  return out;
}

export function mergeIceServers(dynamicIceServers, fallbackIceServers = DEFAULT_ICE_SERVERS) {
  const dynList = Array.isArray(dynamicIceServers)
    ? dynamicIceServers
    : Array.isArray(dynamicIceServers?.iceServers)
      ? dynamicIceServers.iceServers
      : [];
  const fbList = Array.isArray(fallbackIceServers) ? fallbackIceServers : [];

  const merged = [];
  const seen = new Set();

  const pushAll = (list) => {
    for (const item of list) {
      const clean = sanitizeIceServerEntry(item);
      if (!clean) continue;
      const key = JSON.stringify(clean);
      if (seen.has(key)) continue;
      seen.add(key);
      merged.push(clean);
    }
  };

  // Prefer dynamic signaling-provided ICE/TURN servers first, then fallback STUN
  pushAll(dynList);
  pushAll(fbList);
  return merged.length > 0 ? merged : DEFAULT_ICE_SERVERS;
}

export async function computeAuthProof(
  secret,
  {
    roomId,
    hostNonce,
    viewerNonce,
    hostDtlsFp = "",
    viewerDtlsFp = "",
    role,
    requireDtlsBinding = true,
  } = {}
) {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("Invalid auth secret");
  }
  if (role !== "viewer" && role !== "host") {
    throw new Error("Invalid auth role");
  }
  if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId)) {
    throw new Error("Invalid auth roomId");
  }
  if (typeof hostNonce !== "string" || !NONCE_HEX_RE.test(hostNonce)) {
    throw new Error("Invalid auth hostNonce");
  }
  if (typeof viewerNonce !== "string" || !NONCE_HEX_RE.test(viewerNonce)) {
    throw new Error("Invalid auth viewerNonce");
  }

  let normHostFp = "";
  let normViewerFp = "";
  if (requireDtlsBinding !== false) {
    normHostFp = normalizeDtlsFingerprint(hostDtlsFp);
    normViewerFp = normalizeDtlsFingerprint(viewerDtlsFp);
    if (!normHostFp || !normViewerFp) {
      throw new Error("Missing or invalid DTLS SHA-256 fingerprint for channel binding");
    }
  } else {
    if (hostDtlsFp !== "" && hostDtlsFp != null) {
      normHostFp = normalizeDtlsFingerprint(hostDtlsFp);
      if (!normHostFp) throw new Error("Invalid host DTLS SHA-256 fingerprint");
    }
    if (viewerDtlsFp !== "" && viewerDtlsFp != null) {
      normViewerFp = normalizeDtlsFingerprint(viewerDtlsFp);
      if (!normViewerFp) throw new Error("Invalid viewer DTLS SHA-256 fingerprint");
    }
  }

  const key = await crypto.subtle.importKey(
    "raw",
    utf8Enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const canonical = `${role}|${roomId}|${hostNonce.toLowerCase()}|${viewerNonce.toLowerCase()}|${normHostFp}|${normViewerFp}`;
  const sig = await crypto.subtle.sign("HMAC", key, utf8Enc.encode(canonical));
  return bytesToHex(new Uint8Array(sig));
}

export async function verifyAuthProof(secret, params, proofHex) {
  try {
    const candidateProof = proofHex !== undefined ? proofHex : params?.proof;
    if (typeof candidateProof !== "string" || !/^[0-9a-fA-F]{64}$/.test(candidateProof)) {
      return false;
    }
    const actualBytes = hexToBytes(candidateProof);
    if (!actualBytes || actualBytes.length !== 32) return false;
    const expectedHex = await computeAuthProof(secret, params);
    const expectedBytes = hexToBytes(expectedHex);
    if (!expectedBytes || expectedBytes.length !== 32) return false;
    return constantTimeEqual(expectedBytes, actualBytes);
  } catch {
    return false;
  }
}

// Zero-knowledge signaling knock proof:
// Viewer computes knockToken = HMAC-SHA256(secret, "phx-knock|" + roomId) from #k=<secret>.
// Host sends only knockHash = SHA-256(knockToken) on host-open so the signaling relay
// can reject callers who only know the public roomId without ever learning #k=<secret>.
export async function computeKnockToken(secret, roomId) {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("Invalid knock secret");
  }
  if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId)) {
    throw new Error("Invalid knock roomId");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    utf8Enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, utf8Enc.encode(`phx-knock|${roomId}`));
  return bytesToHex(new Uint8Array(sig));
}

export async function hashKnockToken(knockTokenHex) {
  if (typeof knockTokenHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(knockTokenHex)) {
    throw new Error("Invalid knock token");
  }
  const digest = await crypto.subtle.digest("SHA-256", utf8Enc.encode(knockTokenHex.toLowerCase()));
  return bytesToHex(new Uint8Array(digest));
}

// ----------------------------------------------------------------------------
// Binary SCTP Chunk Framing ([type:u8, flags:u8, streamId:u32be, payloadLen:u32be])
// ----------------------------------------------------------------------------

export function encodeFrame(type, streamId, payloadBytes = null, flags = 0) {
  const payload = payloadBytes ? toUint8Array(payloadBytes) : new Uint8Array(0);
  if (payload.byteLength > MAX_FRAME_PAYLOAD_BYTES) {
    throw new RangeError(
      `Frame payload ${payload.byteLength} exceeds max ${MAX_FRAME_PAYLOAD_BYTES} bytes`
    );
  }
  const out = new Uint8Array(FRAME_HEADER_BYTES + payload.byteLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint8(0, type & 0xff);
  view.setUint8(1, flags & 0xff);
  view.setUint32(2, streamId >>> 0, false);
  view.setUint32(6, payload.byteLength >>> 0, false);
  if (payload.byteLength > 0) {
    out.set(payload, FRAME_HEADER_BYTES);
  }
  return out;
}

export function decodeFrame(raw) {
  const bytes = toUint8Array(raw);
  if (bytes.byteLength < FRAME_HEADER_BYTES || bytes.byteLength > MAX_SCTP_MESSAGE_BYTES) {
    throw new Error(`Invalid P2P frame length: ${bytes.byteLength}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = view.getUint8(0);
  const flags = view.getUint8(1);
  const streamId = view.getUint32(2, false);
  const payloadLen = view.getUint32(6, false);
  if (payloadLen !== bytes.byteLength - FRAME_HEADER_BYTES) {
    throw new Error(
      `Corrupt P2P frame: declared payloadLen=${payloadLen}, actual=${bytes.byteLength - FRAME_HEADER_BYTES}`
    );
  }
  return {
    type,
    flags,
    fin: Boolean(flags & FLAG_FIN),
    streamId,
    payload: bytes.subarray(FRAME_HEADER_BYTES),
  };
}

export function encodeChunkedFrames(type, streamId, payloadBytes, extraFlags = 0) {
  const bytes = payloadBytes ? toUint8Array(payloadBytes) : new Uint8Array(0);
  if (bytes.byteLength === 0) {
    return [encodeFrame(type, streamId, bytes, (extraFlags & ~FLAG_FIN) | FLAG_FIN)];
  }
  const frames = [];
  for (let off = 0; off < bytes.byteLength; off += MAX_FRAME_PAYLOAD_BYTES) {
    const end = Math.min(off + MAX_FRAME_PAYLOAD_BYTES, bytes.byteLength);
    const isLast = end >= bytes.byteLength;
    const flags = (extraFlags & ~FLAG_FIN) | (isLast ? FLAG_FIN : 0);
    frames.push(encodeFrame(type, streamId, bytes.subarray(off, end), flags));
  }
  return frames;
}

export function encodeJsonFrames(type, streamId, obj, extraFlags = 0) {
  const jsonBytes = utf8Enc.encode(JSON.stringify(obj));
  return encodeChunkedFrames(type, streamId, jsonBytes, extraFlags);
}

export function decodeJsonPayload(bytes) {
  return JSON.parse(utf8Dec.decode(toUint8Array(bytes)));
}

export class ChunkReassembler {
  constructor(maxBytes) {
    this.maxBytes = maxBytes;
    this.maxChunks = Math.ceil(maxBytes / 1024) + 64;
    this.chunks = [];
    this.totalBytes = 0;
  }

  push(payloadBytes, fin) {
    const chunk = toUint8Array(payloadBytes);
    if (!fin && chunk.byteLength === 0) {
      this.reset();
      throw new RangeError("Empty non-FIN chunk disallowed");
    }
    if (this.totalBytes + chunk.byteLength > this.maxBytes) {
      this.reset();
      throw new RangeError(`Chunked stream exceeded max size (${this.maxBytes} bytes)`);
    }
    if (this.chunks.length >= this.maxChunks) {
      this.reset();
      throw new RangeError(`Chunked stream exceeded max chunk count (${this.maxChunks})`);
    }
    if (chunk.byteLength > 0) {
      // Copy slice to avoid retaining oversized underlying buffers
      const copy = new Uint8Array(chunk.byteLength);
      copy.set(chunk);
      this.chunks.push(copy);
      this.totalBytes += copy.byteLength;
    }
    if (!fin) return null;
    const out = concatUint8Arrays(this.chunks, this.totalBytes);
    this.reset();
    return out;
  }

  reset() {
    this.chunks = [];
    this.totalBytes = 0;
  }
}

// ----------------------------------------------------------------------------
// Dedicated Per-WebSocket DataChannel Framing ([opcode|FIN:u8, ...payload])
// ----------------------------------------------------------------------------

export function encodeWsChunks(opcode, payloadBytes) {
  const op = opcode & 0x0f;
  const bytes = payloadBytes ? toUint8Array(payloadBytes) : new Uint8Array(0);
  if (bytes.byteLength === 0) {
    const out = new Uint8Array(1);
    out[0] = WS_DC_FLAG_FIN | op;
    return [out];
  }
  const frames = [];
  for (let off = 0; off < bytes.byteLength; off += WS_DC_MAX_PAYLOAD_BYTES) {
    const end = Math.min(off + WS_DC_MAX_PAYLOAD_BYTES, bytes.byteLength);
    const isLast = end >= bytes.byteLength;
    const sliceLen = end - off;
    const frame = new Uint8Array(1 + sliceLen);
    frame[0] = (isLast ? WS_DC_FLAG_FIN : 0) | op;
    frame.set(bytes.subarray(off, end), 1);
    frames.push(frame);
  }
  return frames;
}

export function encodeWsCloseChunk(code = 1000, reason = "") {
  const rBytes = utf8Enc.encode(String(reason || "")).subarray(0, 123);
  const payload = new Uint8Array(2 + rBytes.length);
  payload[0] = (code >>> 8) & 0xff;
  payload[1] = code & 0xff;
  payload.set(rBytes, 2);
  return encodeWsChunks(WS_OP.CLOSE, payload)[0];
}

export function decodeWsClosePayload(payloadBytes) {
  const bytes = toUint8Array(payloadBytes);
  if (bytes.byteLength < 2) return { code: 1000, reason: "" };
  const code = (bytes[0] << 8) | bytes[1];
  const reason = bytes.byteLength > 2 ? utf8Dec.decode(bytes.subarray(2)) : "";
  return { code, reason };
}

export function createWsFrameReassembler({ maxMessageBytes = MAX_WS_MSG_BYTES } = {}) {
  const maxChunks = Math.ceil(maxMessageBytes / 1024) + 64;
  let activeOpcode = null;
  let chunks = [];
  let totalBytes = 0;

  return {
    push(raw) {
      const bytes = toUint8Array(raw);
      if (bytes.byteLength < 1 || bytes.byteLength > MAX_SCTP_MESSAGE_BYTES) {
        throw new Error(`Invalid WS DataChannel chunk size: ${bytes.byteLength}`);
      }
      const fin = Boolean(bytes[0] & WS_DC_FLAG_FIN);
      const opcode = bytes[0] & 0x0f;
      if (opcode !== WS_OP.TEXT && opcode !== WS_OP.BINARY && opcode !== WS_OP.CLOSE) {
        throw new Error(`Unsupported WS DataChannel opcode: ${opcode}`);
      }
      if (activeOpcode !== null && activeOpcode !== opcode) {
        activeOpcode = null;
        chunks = [];
        totalBytes = 0;
        throw new Error("Interleaved WS DataChannel frame opcodes");
      }
      const slice = bytes.subarray(1);
      if (!fin && slice.byteLength === 0) {
        activeOpcode = null;
        chunks = [];
        totalBytes = 0;
        const err = new Error("Empty non-FIN WebSocket chunk disallowed");
        err.wsCode = 1002;
        throw err;
      }
      if (totalBytes + slice.byteLength > maxMessageBytes) {
        activeOpcode = null;
        chunks = [];
        totalBytes = 0;
        const err = new Error(`WebSocket message exceeds maximum size (${maxMessageBytes} bytes)`);
        err.wsCode = 1009;
        throw err;
      }
      if (chunks.length >= maxChunks) {
        activeOpcode = null;
        chunks = [];
        totalBytes = 0;
        const err = new Error(`WebSocket message exceeds maximum chunk count (${maxChunks})`);
        err.wsCode = 1009;
        throw err;
      }
      activeOpcode = opcode;
      if (slice.byteLength > 0) {
        const copy = new Uint8Array(slice.byteLength);
        copy.set(slice);
        chunks.push(copy);
        totalBytes += copy.byteLength;
      }
      if (!fin) return null;
      const out = {
        opcode: activeOpcode,
        payload: concatUint8Arrays(chunks, totalBytes),
      };
      activeOpcode = null;
      chunks = [];
      totalBytes = 0;
      return out;
    },
    reset() {
      activeOpcode = null;
      chunks = [];
      totalBytes = 0;
    },
  };
}

// ----------------------------------------------------------------------------
// DataChannel Backpressure Helpers
// ----------------------------------------------------------------------------

export async function sendWithBackpressure(dc, bytes, signal = null) {
  if (!dc || dc.readyState !== "open") {
    throw new Error("DataChannel is not open");
  }
  if (signal?.aborted) {
    throw new Error("Send aborted");
  }
  if (typeof dc.bufferedAmount === "number" && dc.bufferedAmount > DC_HIGH_WATER_MARK) {
    try {
      dc.bufferedAmountLowThreshold = DC_LOW_WATER_MARK;
    } catch {}
    await new Promise((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        dc.removeEventListener?.("bufferedamountlow", onLow);
        dc.removeEventListener?.("close", onClose);
        dc.removeEventListener?.("error", onClose);
        signal?.removeEventListener?.("abort", onAbort);
      };
      const finish = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve();
      };
      const onLow = () => finish(null);
      const onClose = () => finish(new Error("DataChannel closed during backpressure"));
      const onAbort = () => finish(new Error("Send aborted"));

      dc.addEventListener?.("bufferedamountlow", onLow);
      dc.addEventListener?.("close", onClose);
      dc.addEventListener?.("error", onClose);
      signal?.addEventListener?.("abort", onAbort);

      if (dc.readyState !== "open") onClose();
      else if (dc.bufferedAmount <= DC_LOW_WATER_MARK) onLow();
    });
  }
  if (dc.readyState !== "open") {
    throw new Error("DataChannel is not open");
  }
  if (signal?.aborted) {
    throw new Error("Send aborted");
  }
  dc.send(bytes);
}

export async function sendFramesWithBackpressure(dc, frames, signal = null) {
  for (const frame of frames) {
    await sendWithBackpressure(dc, frame, signal);
  }
}

// ----------------------------------------------------------------------------
// Native Browser / Node Gzip Helpers
// ----------------------------------------------------------------------------

const INCOMPRESSIBLE_MIME_PREFIXES = [
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/webp",
  "image/gif",
  "image/avif",
  "audio/",
  "video/",
  "font/woff",
  "application/zip",
  "application/gzip",
  "application/x-gzip",
  "application/zstd",
  "application/br",
  "application/pdf",
  "application/octet-stream",
];

export function isGzipSupported() {
  return typeof CompressionStream === "function" && typeof DecompressionStream === "function";
}

export function shouldGzipResponse(contentType, byteLength, existingContentEncoding = "") {
  if (!isGzipSupported()) return false;
  if (!Number.isFinite(byteLength) || byteLength <= 1024) return false;
  const enc = String(existingContentEncoding || "").trim().toLowerCase();
  if (enc && enc !== "identity") return false;
  const mime = String(contentType || "").split(";")[0].trim().toLowerCase();
  if (!mime) return false;
  for (const prefix of INCOMPRESSIBLE_MIME_PREFIXES) {
    if (mime.startsWith(prefix)) return false;
  }
  return (
    mime.startsWith("text/") ||
    mime === "application/javascript" ||
    mime === "application/json" ||
    mime === "application/xml" ||
    mime === "application/xhtml+xml" ||
    mime === "image/svg+xml" ||
    mime.endsWith("+json") ||
    mime.endsWith("+xml")
  );
}

export async function gzipBytes(inputBytes) {
  if (typeof CompressionStream !== "function") return null;
  const bytes = toUint8Array(inputBytes);
  try {
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    const writeDone = writer
      .write(bytes)
      .then(() => writer.close())
      .catch(() => {});
    const reader = cs.readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        const chunk = toUint8Array(value);
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writeDone;
    return concatUint8Arrays(chunks, total);
  } catch {
    return null;
  }
}

export async function gunzipBytes(inputBytes, maxOutputBytes = MAX_HTTP_RES_BODY_BYTES) {
  if (typeof DecompressionStream !== "function") {
    throw new Error("DecompressionStream('gzip') is not supported in this browser");
  }
  const bytes = toUint8Array(inputBytes);
  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  let writeErr = null;
  const writeDone = writer
    .write(bytes)
    .then(() => writer.close())
    .catch((err) => {
      writeErr = err;
    });
  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        const chunk = toUint8Array(value);
        if (total + chunk.byteLength > maxOutputBytes) {
          await reader.cancel().catch(() => {});
          await writer.abort().catch(() => {});
          throw new RangeError(`Decompressed response exceeds max size (${maxOutputBytes} bytes)`);
        }
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writeDone;
    if (writeErr) throw writeErr;
    return concatUint8Arrays(chunks, total);
  } finally {
    try {
      reader.releaseLock();
    } catch {}
    try {
      writer.releaseLock();
    } catch {}
  }
}

// ----------------------------------------------------------------------------
// Hard Security Validators (Port 4000-only, Anti-/tidewave, Anti-/dev, Anti-CRLF)
// ----------------------------------------------------------------------------

export function isValidHttpHeaderValue(v) {
  if (typeof v !== "string") return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09) || c === 0x7f || c > 0xff) return false;
  }
  return true;
}

export function validateWsProtocols(protocols) {
  if (protocols == null) return [];
  if (!Array.isArray(protocols)) return null;
  if (protocols.length > 16) return null;
  const out = [];
  for (const p of protocols) {
    if (typeof p !== "string" || !WS_PROTO_RE.test(p)) return null;
    out.push(p);
  }
  return out;
}

function checkDecodedPathPass(pathname) {
  // Reject control characters, NUL, CR, LF, DEL, or backslash
  for (let i = 0; i < pathname.length; i++) {
    const c = pathname.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      return { ok: false, reason: "Path contains control characters" };
    }
  }
  if (pathname.includes("\\")) {
    return { ok: false, reason: "Path contains disallowed backslash" };
  }

  const normalized = pathname.replace(/\/+/g, "/").toLowerCase();
  const segments = normalized.split("/").filter(Boolean);

  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      return { ok: false, reason: "Path traversal segment disallowed" };
    }
  }

  if (segments.length > 0) {
    const cleanSegs = segments.map((s) => s.split(";")[0]);
    // Hard block /tidewave (any segment) and /dev (root prefix) and internal proxy routes
    if (cleanSegs[0] === "tidewave" || cleanSegs.includes("tidewave")) {
      return { ok: false, reason: "/tidewave endpoints are blocked in Live Share" };
    }
    if (cleanSegs[0] === "dev") {
      return { ok: false, reason: "/dev endpoints are blocked in Live Share" };
    }
    if (cleanSegs[0] === "__vm" || cleanSegs[0] === "__signal") {
      return { ok: false, reason: "Internal control routes are blocked in Live Share" };
    }
  }

  return { ok: true };
}

export function validateSharePath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0 || rawPath.length > 4096) {
    return { ok: false, reason: "Invalid path length" };
  }
  // Strictly printable ASCII with leading slash (blocks CRLF, spaces, NUL, non-Latin1 > 0xff, etc.)
  if (!/^\/[\x21-\x7e]*$/.test(rawPath)) {
    return { ok: false, reason: "Path contains invalid or non-ASCII characters" };
  }
  if (rawPath.includes("#")) {
    return { ok: false, reason: "Path must not contain URL fragment" };
  }

  const qIdx = rawPath.indexOf("?");
  const rawPathname = qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);

  // Pass 0 (raw) + up to 4 URL-decoding passes (fail closed on malformed or excessive percent-encoding)
  let current = rawPathname;
  const pass0 = checkDecodedPathPass(current);
  if (!pass0.ok) return pass0;

  let converged = false;
  for (let pass = 1; pass <= 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { ok: false, reason: "Malformed URL encoding in path" };
    }
    const res = checkDecodedPathPass(next);
    if (!res.ok) return res;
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
      return { ok: false, reason: "Malformed URL encoding in path" };
    }
    if (next !== current) {
      return { ok: false, reason: "Excessive URL encoding", error: "Excessive URL encoding" };
    }
  }

  return { ok: true, path: rawPath };
}

export function isValidSharePath(rawPath) {
  return validateSharePath(rawPath).ok;
}

// ----------------------------------------------------------------------------
// Isolated Per-Peer Cookie Jar (Never shared across peers or with IDE host!)
// ----------------------------------------------------------------------------

export const MAX_COOKIE_CHARS = 4096;
export const MAX_COOKIE_JAR_CHARS = 32 * 1024;

export class PeerCookieJar {
  constructor(
    maxCookies = MAX_COOKIES_PER_PEER,
    { maxCookieChars = MAX_COOKIE_CHARS, maxTotalChars = MAX_COOKIE_JAR_CHARS } = {}
  ) {
    this.maxCookies = maxCookies;
    this.maxCookieChars = maxCookieChars;
    this.maxTotalChars = maxTotalChars;
    this.cookies = new Map();
    this.totalPairChars = 0;
  }

  _deleteKey(name) {
    if (!this.cookies.has(name)) return;
    const oldVal = this.cookies.get(name);
    this.totalPairChars -= name.length + 1 + oldVal.length;
    this.cookies.delete(name);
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

    let hasMaxAge = false;
    let maxAgeExpired = false;
    let expiresTs = null;
    for (let i = 1; i < parts.length; i++) {
      const rawAttr = parts[i].trim();
      if (!rawAttr) continue;
      const aEq = rawAttr.indexOf("=");
      if (aEq <= 0) continue;
      const attrName = rawAttr.slice(0, aEq).trim().toLowerCase();
      const attrVal = rawAttr.slice(aEq + 1).trim();
      if (attrName === "max-age") {
        if (/^-?\d+$/.test(attrVal)) {
          hasMaxAge = true;
          const secs = Number(attrVal);
          maxAgeExpired = !Number.isFinite(secs) || secs <= 0;
        }
      } else if (attrName === "expires") {
        const parsed = Date.parse(attrVal);
        if (Number.isFinite(parsed)) {
          expiresTs = parsed;
        }
      }
    }

    if (hasMaxAge ? maxAgeExpired : expiresTs !== null && expiresTs <= Date.now()) {
      this._deleteKey(name);
      return;
    }

    const entrySize = name.length + 1 + val.length;
    if (this.maxCookies <= 0 || entrySize > this.maxCookieChars || entrySize > this.maxTotalChars) {
      return;
    }

    if (this.cookies.has(name)) {
      this._deleteKey(name);
    }
    while (
      this.cookies.size > 0 &&
      (this.cookies.size >= this.maxCookies ||
        this.totalPairChars + entrySize + this.cookies.size * 2 > this.maxTotalChars)
    ) {
      const oldest = this.cookies.keys().next().value;
      if (oldest === undefined) break;
      this._deleteKey(oldest);
    }
    this.cookies.set(name, val);
    this.totalPairChars += entrySize;
  }

  headerValue() {
    if (!this.cookies.size) return "";
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
  }

  clear() {
    this.cookies.clear();
    this.totalPairChars = 0;
  }
}
