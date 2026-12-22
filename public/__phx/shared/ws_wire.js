// Single RFC 6455 WebSocket client frame encoder and server frame reader
// shared across bridge.js and p2p_host.js.

import { toUint8Array } from "./bytes.js";

export function encodeClientWsFrame(opcode, payloadBytes) {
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

export async function readServerWsFrame(sb, maxFrameBytes = 16 * 1024 * 1024) {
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
    if (big > BigInt(maxFrameBytes)) {
      const err = new Error(`WebSocket frame exceeds maximum size (${maxFrameBytes} bytes)`);
      err.wsCode = 1009;
      throw err;
    }
    len = Number(big);
  }

  if (!Number.isSafeInteger(len) || len < 0 || len > maxFrameBytes) {
    const err = new Error(`WebSocket frame exceeds maximum size (${maxFrameBytes} bytes)`);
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
