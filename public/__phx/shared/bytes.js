// Canonical byte, encoding, and constant-time comparison helpers shared across
// browser workstation, Live Share viewer, and Cloudflare Workers (via Wrangler).

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const HEX_STRICT_RE = /^[0-9a-fA-F]*$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

export function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

export function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

export function concatBytes(a, b) {
  if (!a.byteLength) return b;
  if (!b.byteLength) return a;
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

export function concatUint8Arrays(chunks, totalLength = null) {
  if (!chunks.length) return new Uint8Array(0);
  if (chunks.length === 1) return toUint8Array(chunks[0]);
  let len = totalLength;
  if (len == null) {
    len = 0;
    for (const c of chunks) len += c.byteLength;
  }
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    const arr = toUint8Array(c);
    out.set(arr, off);
    off += arr.byteLength;
  }
  return out;
}

export function indexOfBytes(haystack, needle, startOffset = 0, haystackLen = haystack.length) {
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

export function bytesToHex(bytes) {
  const arr = toUint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytesOrNull(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !HEX_STRICT_RE.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function hexToBytes(hex) {
  const out = hexToBytesOrNull(hex);
  if (out === null) {
    throw new Error("Invalid hex string");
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

export function base64UrlToBytes(str, { strictCanonical = true, allowEmpty = true } = {}) {
  if (typeof str !== "string" || !B64URL_RE.test(str)) {
    throw new Error("Invalid base64url string");
  }
  if (!allowEmpty && str.length === 0) {
    throw new Error("Invalid base64url string");
  }
  if (str.length === 0) return new Uint8Array(0);
  if (str.length % 4 === 1) {
    throw new Error("Invalid base64url length");
  }
  let b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) b64 += "=";
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  if (strictCanonical && bytesToBase64Url(out) !== str) {
    throw new Error("Non-canonical base64url encoding");
  }
  return out;
}

// RFC 4648 lowercase base32 without padding.
export function base32LowerEncode(bytes) {
  const arr = toUint8Array(bytes);
  let out = "";
  let bits = 0;
  let value = 0;
  for (let i = 0; i < arr.length; i++) {
    value = (value << 8) | arr[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function constantTimeEqualBytes(a, b) {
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

export function constantTimeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let diff = a.length ^ b.length;
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i++) {
    const ac = i < a.length ? a.charCodeAt(i) : 0;
    const bc = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ac ^ bc;
  }
  return diff === 0;
}
