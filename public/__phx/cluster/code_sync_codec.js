// Binary framing and deflate-raw compression codec for tag code frames (0x0A..0x10).
// Enforces flag, length, JSON header, rawLen, and streaming decompression bomb caps.

import { isPlainObject, concatUint8Arrays } from "../shared/bytes.js";
import {
  TC_VERSION, TC_HDR_BYTES, TC_JSON_MAX, TC_BODY_MAX,
  TC_FLAG_DEFLATE_RAW, TC_FLAG_FINAL, TC_FLAG_ERROR,
} from "./code_sync_constants.js";
import { utf8Enc, utf8Dec, toBytesOrEmpty } from "./code_sync_paths.js";

async function defaultCompressDeflateRaw(bytes) {
  if (typeof globalThis.CompressionStream !== "function") return null;
  const cs = new globalThis.CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  const writePromise = writer.write(bytes).then(() => writer.close());
  const reader = cs.readable.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const chunk = toBytesOrEmpty(value);
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writePromise;
    return concatUint8Arrays(chunks, total);
  } catch {
    try { await reader.cancel(); } catch {}
    return null;
  }
}

async function defaultDecompressDeflateRaw(bytes, maxBytes) {
  if (typeof globalThis.DecompressionStream !== "function") {
    throw new Error("BAD_FRAME deflate-raw decompression unavailable");
  }
  const ds = new globalThis.DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();
  let aborted = false;
  const writePromise = (async () => {
    try {
      for (let off = 0; off < bytes.byteLength; off += 4096) {
        if (aborted) return;
        await writer.write(bytes.subarray(off, Math.min(bytes.byteLength, off + 4096)));
      }
      if (!aborted) await writer.close();
    } catch (err) {
      if (!aborted) throw err;
    }
  })();

  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const chunk = toBytesOrEmpty(value);
        total += chunk.byteLength;
        if (total > maxBytes) {
          aborted = true;
          await writer.abort(new Error("BAD_FRAME decompression limit exceeded")).catch(() => {});
          await reader.cancel().catch(() => {});
          throw new Error("BAD_FRAME decompression limit exceeded");
        }
        chunks.push(chunk);
      }
    }
    await writePromise;
    return concatUint8Arrays(chunks, total);
  } catch (err) {
    aborted = true;
    await writer.abort(err).catch(() => {});
    await reader.cancel().catch(() => {});
    await writePromise.catch(() => {});
    if (String(err?.message || "").includes("BAD_FRAME")) throw err;
    throw new Error("BAD_FRAME deflate-raw decode failed");
  }
}

export async function encodeTagCodeFrame({
  flags = 0, header = {}, rawJson = null, body = null,
  compress = null, peerSupportsDeflate = false,
} = {}) {
  if ((flags & ~0x07) !== 0) throw new RangeError("Reserved tag code frame flag bits must be zero");
  const bodyBytes = toBytesOrEmpty(body);
  if (bodyBytes.byteLength > TC_BODY_MAX) {
    throw new RangeError(`Tag code body length ${bodyBytes.byteLength} exceeds ${TC_BODY_MAX}`);
  }
  let outFlags = (flags & 0x07) & ~TC_FLAG_DEFLATE_RAW;
  let wireBody = bodyBytes;

  if (peerSupportsDeflate && (outFlags & TC_FLAG_ERROR) === 0 && bodyBytes.byteLength >= 1024) {
    const compFn = typeof compress === "function" ? compress : defaultCompressDeflateRaw;
    try {
      const compressed = await compFn(bodyBytes);
      if (
        compressed instanceof Uint8Array &&
        compressed.byteLength < bodyBytes.byteLength * 0.9 &&
        compressed.byteLength <= TC_BODY_MAX
      ) {
        wireBody = compressed;
        outFlags |= TC_FLAG_DEFLATE_RAW;
      }
    } catch {
      wireBody = bodyBytes;
      outFlags &= ~TC_FLAG_DEFLATE_RAW;
    }
  }

  let jsonStr;
  if (typeof rawJson === "string") {
    jsonStr = rawJson;
  } else {
    const hdrObj = isPlainObject(header) ? { ...header } : {};
    if (bodyBytes.byteLength > 0 && (outFlags & TC_FLAG_DEFLATE_RAW) !== 0 && hdrObj.rawLen === undefined) {
      hdrObj.rawLen = bodyBytes.byteLength;
    }
    jsonStr = JSON.stringify(hdrObj);
  }
  const jsonBytes = utf8Enc.encode(jsonStr);
  if (jsonBytes.byteLength > TC_JSON_MAX) {
    throw new RangeError(`Tag code JSON header length ${jsonBytes.byteLength} exceeds ${TC_JSON_MAX}`);
  }

  const out = new Uint8Array(TC_HDR_BYTES + jsonBytes.byteLength + wireBody.byteLength);
  const view = new DataView(out.buffer);
  out[0] = TC_VERSION;
  out[1] = outFlags;
  view.setUint16(2, jsonBytes.byteLength, false);
  view.setUint32(4, wireBody.byteLength, false);
  out.set(jsonBytes, TC_HDR_BYTES);
  if (wireBody.byteLength > 0) out.set(wireBody, TC_HDR_BYTES + jsonBytes.byteLength);
  return out;
}

export async function decodeTagCodeFrame(rawBytes, { decompress = null } = {}) {
  let bytes;
  try { bytes = toBytesOrEmpty(rawBytes); } catch { throw new Error("BAD_FRAME invalid buffer"); }
  if (bytes.byteLength < TC_HDR_BYTES) throw new Error("BAD_FRAME truncated header");
  const version = bytes[0];
  if (version !== TC_VERSION) throw new Error("BAD_FRAME unsupported version");
  const flags = bytes[1];
  if ((flags & ~0x07) !== 0) throw new Error("BAD_FRAME nonzero reserved flags");

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const jsonLen = view.getUint16(2, false);
  const bodyLen = view.getUint32(4, false);
  if (jsonLen > TC_JSON_MAX || bodyLen > TC_BODY_MAX) {
    throw new Error("BAD_FRAME length exceeds protocol cap");
  }
  if (TC_HDR_BYTES + jsonLen + bodyLen !== bytes.byteLength) {
    throw new Error("BAD_FRAME length mismatch");
  }

  let rawJson, header;
  try {
    rawJson = utf8Dec.decode(bytes.subarray(TC_HDR_BYTES, TC_HDR_BYTES + jsonLen));
    header = JSON.parse(rawJson);
  } catch {
    throw new Error("BAD_FRAME malformed JSON header");
  }
  if (!isPlainObject(header)) throw new Error("BAD_FRAME JSON header must be an object");

  const wireBody = bytes.subarray(TC_HDR_BYTES + jsonLen);
  const compressed = Boolean(flags & TC_FLAG_DEFLATE_RAW);
  let body;
  if (compressed) {
    if (!Number.isSafeInteger(header.rawLen) || header.rawLen < 0 || header.rawLen > TC_BODY_MAX) {
      throw new Error("BAD_FRAME invalid rawLen for compressed body");
    }
    const decompFn = typeof decompress === "function" ? decompress : defaultDecompressDeflateRaw;
    const outBytes = toBytesOrEmpty(await decompFn(wireBody, header.rawLen));
    if (outBytes.byteLength !== header.rawLen || outBytes.byteLength > TC_BODY_MAX) {
      throw new Error("BAD_FRAME decompressed size mismatch");
    }
    body = outBytes;
  } else {
    if (header.rawLen !== undefined) {
      if (!Number.isSafeInteger(header.rawLen) || header.rawLen !== wireBody.byteLength || header.rawLen > TC_BODY_MAX) {
        throw new Error("BAD_FRAME uncompressed rawLen mismatch");
      }
    }
    body = wireBody.slice();
  }

  return {
    version, flags, compressed,
    final: Boolean(flags & TC_FLAG_FINAL),
    error: Boolean(flags & TC_FLAG_ERROR),
    header, rawJson, body,
  };
}
