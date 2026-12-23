// ============================================================================
// UTF-8 Byte-Safe WebSocket Chunk Framing Under Cloudflare's 1 MiB Cap
// ============================================================================
import { randomBase64Url } from "./relay_auth.js";

export const WS_CHUNK_MAX_BYTES = 240_000;
export const MAX_REASSEMBLED_BYTES = 16 * 1024 * 1024;
export const MAX_INCOMPLETE_FRAMES = 2;
export const MAX_CHUNKS_PER_FRAME = 128;
export const INCOMPLETE_FRAME_TTL_MS = 15_000;

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

export function utf8ToBase64(str) {
  const bytes = textEnc.encode(str);
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

export function base64ToUtf8(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return textDec.decode(bytes);
}

export function sendChunkedWsJson(ws, payloadObj, maxChunkBytes = WS_CHUNK_MAX_BYTES) {
  const raw = JSON.stringify(payloadObj);
  const rawBytes = textEnc.encode(raw).byteLength;
  if (rawBytes > MAX_REASSEMBLED_BYTES) {
    throw new Error("Outbound MCP payload exceeds 16 MiB frame ceiling");
  }
  if (rawBytes <= maxChunkBytes) {
    ws.send(raw);
    return 1;
  }
  const b64 = utf8ToBase64(raw);
  const sliceLen = Math.max(4096, Math.floor(maxChunkBytes / 4) * 4);
  const total = Math.ceil(b64.length / sliceLen);
  if (total > MAX_CHUNKS_PER_FRAME) {
    throw new Error("Outbound MCP payload exceeds chunk count ceiling");
  }
  const frameId = randomBase64Url(10);
  for (let idx = 0; idx < total; idx += 1) {
    ws.send(
      JSON.stringify({
        type: "chunk",
        frameId,
        idx,
        total,
        data: b64.slice(idx * sliceLen, (idx + 1) * sliceLen),
      })
    );
  }
  return total;
}

export function createChunkReassembler({
  maxBytes = MAX_REASSEMBLED_BYTES,
  maxFrames = MAX_INCOMPLETE_FRAMES,
  ttlMs = INCOMPLETE_FRAME_TTL_MS,
} = {}) {
  const frames = new Map();
  let totalBufferedBytes = 0;

  function dropFrame(id) {
    const prev = frames.get(id);
    if (!prev) return;
    totalBufferedBytes = Math.max(0, totalBufferedBytes - prev.bytes);
    frames.delete(id);
  }

  function prune(now = Date.now()) {
    for (const [id, f] of frames.entries()) {
      if (now - f.createdAt > ttlMs) dropFrame(id);
    }
  }

  function push(msg, now = Date.now()) {
    prune(now);
    const frameId = typeof msg?.frameId === "string" ? msg.frameId : "";
    const idx = msg?.idx;
    const total = msg?.total;
    const data = typeof msg?.data === "string" ? msg.data : null;
    if (
      !frameId ||
      frameId.length > 48 ||
      !Number.isInteger(idx) ||
      !Number.isInteger(total) ||
      total < 1 ||
      total > MAX_CHUNKS_PER_FRAME ||
      idx < 0 ||
      idx >= total ||
      data === null ||
      data.length > WS_CHUNK_MAX_BYTES + 4096
    ) {
      return { ok: false, error: "Malformed chunk frame" };
    }
    let entry = frames.get(frameId);
    if (!entry) {
      if (frames.size >= maxFrames) return { ok: false, error: "Too many incomplete chunk frames" };
      entry = { total, parts: new Map(), bytes: 0, createdAt: now };
      frames.set(frameId, entry);
    }
    if (entry.total !== total || entry.parts.has(idx)) {
      dropFrame(frameId);
      return { ok: false, error: "Conflicting or duplicate chunk index" };
    }
    const pad = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
    const approxBytes = Math.max(0, Math.floor((data.length * 3) / 4) - pad);
    if (entry.bytes + approxBytes > maxBytes || totalBufferedBytes + approxBytes > maxBytes) {
      dropFrame(frameId);
      return { ok: false, error: "Reassembled frame exceeds global byte limit" };
    }
    entry.parts.set(idx, data);
    entry.bytes += approxBytes;
    totalBufferedBytes += approxBytes;
    if (entry.parts.size < entry.total) return { ok: true, complete: false };

    dropFrame(frameId);
    let fullB64 = "";
    for (let i = 0; i < entry.total; i += 1) fullB64 += entry.parts.get(i);
    try {
      const parsed = JSON.parse(base64ToUtf8(fullB64));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { ok: false, error: "Chunked payload must be a JSON object" };
      }
      return { ok: true, complete: true, message: parsed };
    } catch {
      return { ok: false, error: "Corrupted chunked JSON payload" };
    }
  }

  function clear() {
    frames.clear();
    totalBufferedBytes = 0;
  }

  return { push, prune, clear };
}
