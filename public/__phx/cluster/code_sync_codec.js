// ============================================================================
// Binary Framing, Deflate-Raw Compression, Manifest Codec & Range Reassembly
// ============================================================================
// Pure ES module encoding/decoding tag code frames (0x0A..0x10), binary
// manifests, deflate-raw streams with bomb guards, and chunk byte ranges.

import {
  isPlainObject,
  bytesToHex,
  hexToBytes,
  concatUint8Arrays,
} from "../shared/bytes.js";
import {
  MAX_SYNC_FILES,
  MAX_SYNC_FILE_BYTES,
  MAX_SYNC_TOTAL_BYTES,
  MAX_SYNC_PATH_LEN,
  TC_VERSION,
  TC_HDR_BYTES,
  TC_JSON_MAX,
  TC_BODY_MAX,
  TC_FLAG_DEFLATE_RAW,
  TC_FLAG_FINAL,
  TC_FLAG_ERROR,
  HEX64_RE,
} from "./code_sync_constants.js";
import {
  utf8Enc,
  utf8Dec,
  toBytesOrEmpty,
  isSyncablePath,
  findPathPrefixCollision,
  validateBatch,
  compareUtf8Bytes,
} from "./code_sync_paths.js";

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
    try {
      await reader.cancel();
    } catch {}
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
  const SLICE_BYTES = 4096;
  let aborted = false;

  const writePromise = (async () => {
    try {
      for (let off = 0; off < bytes.byteLength; off += SLICE_BYTES) {
        if (aborted) return;
        const end = Math.min(bytes.byteLength, off + SLICE_BYTES);
        await writer.write(bytes.subarray(off, end));
      }
      if (!aborted) {
        await writer.close();
      }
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
  flags = 0,
  header = {},
  rawJson = null,
  body = null,
  compress = null,
  peerSupportsDeflate = false,
} = {}) {
  const cleanFlags = flags & 0x07;
  if ((flags & ~0x07) !== 0) {
    throw new RangeError("Reserved tag code frame flag bits must be zero");
  }
  const bodyBytes = toBytesOrEmpty(body);
  if (bodyBytes.byteLength > TC_BODY_MAX) {
    throw new RangeError(`Tag code body length ${bodyBytes.byteLength} exceeds ${TC_BODY_MAX}`);
  }

  let outFlags = cleanFlags & ~TC_FLAG_DEFLATE_RAW;
  let wireBody = bodyBytes;

  if (
    peerSupportsDeflate &&
    (outFlags & TC_FLAG_ERROR) === 0 &&
    bodyBytes.byteLength >= 1024
  ) {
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
  if (wireBody.byteLength > 0) {
    out.set(wireBody, TC_HDR_BYTES + jsonBytes.byteLength);
  }
  return out;
}

export async function decodeTagCodeFrame(rawBytes, { decompress = null } = {}) {
  let bytes;
  try {
    bytes = toBytesOrEmpty(rawBytes);
  } catch {
    throw new Error("BAD_FRAME invalid buffer");
  }
  if (bytes.byteLength < TC_HDR_BYTES) {
    throw new Error("BAD_FRAME truncated header");
  }
  const version = bytes[0];
  if (version !== TC_VERSION) {
    throw new Error("BAD_FRAME unsupported version");
  }
  const flags = bytes[1];
  if ((flags & ~0x07) !== 0) {
    throw new Error("BAD_FRAME nonzero reserved flags");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const jsonLen = view.getUint16(2, false);
  const bodyLen = view.getUint32(4, false);
  if (jsonLen > TC_JSON_MAX || bodyLen > TC_BODY_MAX) {
    throw new Error("BAD_FRAME length exceeds protocol cap");
  }
  if (TC_HDR_BYTES + jsonLen + bodyLen !== bytes.byteLength) {
    throw new Error("BAD_FRAME length mismatch");
  }

  let rawJson;
  let header;
  try {
    rawJson = utf8Dec.decode(bytes.subarray(TC_HDR_BYTES, TC_HDR_BYTES + jsonLen));
    header = JSON.parse(rawJson);
  } catch {
    throw new Error("BAD_FRAME malformed JSON header");
  }
  if (!isPlainObject(header)) {
    throw new Error("BAD_FRAME JSON header must be an object");
  }

  const wireBody = bytes.subarray(TC_HDR_BYTES + jsonLen);
  const compressed = Boolean(flags & TC_FLAG_DEFLATE_RAW);
  let body;
  if (compressed) {
    if (!Number.isSafeInteger(header.rawLen) || header.rawLen < 0 || header.rawLen > TC_BODY_MAX) {
      throw new Error("BAD_FRAME invalid rawLen for compressed body");
    }
    const decompFn = typeof decompress === "function" ? decompress : defaultDecompressDeflateRaw;
    const raw = await decompFn(wireBody, header.rawLen);
    const outBytes = toBytesOrEmpty(raw);
    if (outBytes.byteLength !== header.rawLen || outBytes.byteLength > TC_BODY_MAX) {
      throw new Error("BAD_FRAME decompressed size mismatch");
    }
    body = outBytes;
  } else {
    if (header.rawLen !== undefined) {
      if (
        !Number.isSafeInteger(header.rawLen) ||
        header.rawLen !== wireBody.byteLength ||
        header.rawLen > TC_BODY_MAX
      ) {
        throw new Error("BAD_FRAME uncompressed rawLen mismatch");
      }
    }
    body = wireBody.slice();
  }

  return {
    version,
    flags,
    compressed,
    final: Boolean(flags & TC_FLAG_FINAL),
    error: Boolean(flags & TC_FLAG_ERROR),
    header,
    rawJson,
    body,
  };
}

export function encodeManifestBinary(entries = []) {
  if (!Array.isArray(entries)) {
    throw new TypeError("Manifest entries must be an array");
  }
  const check = validateBatch(entries, []);
  if (!check.ok) {
    throw new Error(`Invalid manifest (${check.code})`);
  }
  const sorted = [...entries].sort((a, b) => compareUtf8Bytes(a.path, b.path));
  const encodedParts = [];
  let totalLen = 0;
  for (const e of sorted) {
    const pathBytes = utf8Enc.encode(e.path);
    const hashStr = String(e.sha256 || "").toLowerCase();
    if (!HEX64_RE.test(hashStr)) {
      throw new Error(`Invalid sha256 in manifest entry (${e.path})`);
    }
    const hashBytes = hexToBytes(hashStr);
    const rec = new Uint8Array(2 + pathBytes.byteLength + 32 + 4);
    const dv = new DataView(rec.buffer);
    dv.setUint16(0, pathBytes.byteLength, false);
    rec.set(pathBytes, 2);
    rec.set(hashBytes, 2 + pathBytes.byteLength);
    dv.setUint32(2 + pathBytes.byteLength + 32, e.size >>> 0, false);
    encodedParts.push(rec);
    totalLen += rec.byteLength;
  }
  return concatUint8Arrays(encodedParts, totalLen);
}

export function decodeManifestBinary(rawBytes) {
  const bytes = toBytesOrEmpty(rawBytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = [];
  let off = 0;
  let totalBytes = 0;
  let prevPath = null;

  while (off < bytes.byteLength) {
    if (off + 2 > bytes.byteLength) {
      throw new Error("BAD_FRAME truncated binary manifest pathLen");
    }
    const pathLen = view.getUint16(off, false);
    off += 2;
    if (pathLen === 0 || pathLen > MAX_SYNC_PATH_LEN || off + pathLen + 36 > bytes.byteLength) {
      throw new Error("BAD_FRAME invalid binary manifest record");
    }
    let pathStr;
    try {
      pathStr = utf8Dec.decode(bytes.subarray(off, off + pathLen));
    } catch {
      throw new Error("BAD_FRAME invalid UTF-8 manifest path");
    }
    off += pathLen;
    if (!isSyncablePath(pathStr)) {
      throw new Error("BAD_FRAME non-syncable manifest path");
    }
    if (prevPath !== null && compareUtf8Bytes(prevPath, pathStr) >= 0) {
      throw new Error("BAD_FRAME unsorted or duplicate manifest path");
    }
    prevPath = pathStr;

    const sha256 = bytesToHex(bytes.subarray(off, off + 32));
    off += 32;
    const size = view.getUint32(off, false);
    off += 4;
    if (size > MAX_SYNC_FILE_BYTES) {
      throw new Error("BAD_FRAME manifest file size exceeds cap");
    }
    totalBytes += size;
    if (totalBytes > MAX_SYNC_TOTAL_BYTES) {
      throw new Error("BAD_FRAME manifest total bytes exceeds cap");
    }
    entries.push({ path: pathStr, size, sha256 });
    if (entries.length > MAX_SYNC_FILES) {
      throw new Error("BAD_FRAME manifest file count exceeds cap");
    }
  }
  const pathSet = new Set(entries.map((e) => e.path));
  if (findPathPrefixCollision(pathSet)) {
    throw new Error("BAD_FRAME manifest path prefix collision");
  }
  return entries;
}

export function hasRangeOverlap(ranges, start, end) {
  if (end <= start) return false;
  for (const [rs, re] of ranges) {
    if (start < re && end > rs) return true;
  }
  return false;
}

export function mergeByteRange(ranges, start, end) {
  if (end <= start) return ranges;
  ranges.push([start, end]);
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [ranges[0]];
  for (let i = 1; i < ranges.length; i++) {
    const prev = merged[merged.length - 1];
    const cur = ranges[i];
    if (cur[0] <= prev[1]) {
      if (cur[1] > prev[1]) prev[1] = cur[1];
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

export function isRangeComplete(ranges, fileSize) {
  if (fileSize === 0) return true;
  return ranges.length === 1 && ranges[0][0] === 0 && ranges[0][1] === fileSize;
}
