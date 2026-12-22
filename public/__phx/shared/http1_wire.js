// Single O(N) raw HTTP/1.1 framing and StreamBuffer shared across
// bridge.js, p2p_host.js, pkg_proxy.js, and llm_bridge.js.

import { toUint8Array, indexOfBytes } from "./bytes.js";

export const CRLF = new Uint8Array([13, 10]);
export const CRLF2 = new Uint8Array([13, 10, 13, 10]);

export function latin1Enc(s) {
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
}

export function latin1Dec(b) {
  let out = "";
  for (let i = 0; i < b.length; i += 8192) {
    out += String.fromCharCode(...b.subarray(i, i + 8192));
  }
  return out;
}

export const ZERO_CHUNK = latin1Enc("0\r\n\r\n");

export function sanitizeHeaderValue(v) {
  return String(v).replace(/[\r\n\0]+/g, " ");
}

export function encodeChunk(bytes) {
  const arr = toUint8Array(bytes);
  const head = latin1Enc(`${arr.byteLength.toString(16)}\r\n`);
  const frame = new Uint8Array(head.byteLength + arr.byteLength + 2);
  frame.set(head, 0);
  frame.set(arr, head.byteLength);
  frame[head.byteLength + arr.byteLength] = 13;
  frame[head.byteLength + arr.byteLength + 1] = 10;
  return frame;
}

function makeCodedError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

export class StreamBuffer {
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

  async _readWithDeadline(deadline) {
    if (!deadline) return this.reader.read();
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw makeCodedError("Keep-alive idle header timeout", "IDLE_TIMEOUT");
    }
    const readPromise = this.reader.read();
    let timerId = null;
    const timeoutPromise = new Promise((_, reject) => {
      timerId = setTimeout(() => {
        reject(makeCodedError("Keep-alive idle header timeout", "IDLE_TIMEOUT"));
      }, remaining);
      timerId.unref?.();
    });
    try {
      return await Promise.race([readPromise, timeoutPromise]);
    } catch (err) {
      readPromise.catch(() => {});
      throw err;
    } finally {
      if (timerId !== null) clearTimeout(timerId);
    }
  }

  async _pullNextChunk(deadline = 0) {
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
      const { value, done } = await this._readWithDeadline(deadline);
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

  async readUntil(markerBytes, maxBytes = 65536, timeoutMs = 0, { eofErrorOnPartial = false } = {}) {
    if (this.headIdx < this.chunks.length) {
      const first = this.chunks[this.headIdx];
      const avail = first.byteLength - this.headOffset;
      const searchEnd = this.headOffset + Math.min(avail, maxBytes + markerBytes.length);
      const idx = indexOfBytes(first, markerBytes, this.headOffset, searchEnd);
      if (idx !== -1) {
        const matchLen = idx - this.headOffset;
        if (matchLen > maxBytes) {
          throw makeCodedError("HTTP header too large", "HEADER_TOO_LARGE");
        }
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
      if (avail > maxBytes) {
        throw makeCodedError("HTTP header too large", "HEADER_TOO_LARGE");
      }
    }

    const capLimit = maxBytes + markerBytes.length;
    let cap = 256;
    let arr = new Uint8Array(cap);
    let len = 0;
    let scanOffset = 0;
    const deadline = timeoutMs > 0 ? Date.now() + timeoutMs : 0;

    while (true) {
      const chunk = await this._pullNextChunk(deadline);
      if (!chunk) {
        if (eofErrorOnPartial && len > 0) {
          throw makeCodedError("Unexpected EOF while reading HTTP header", "UNEXPECTED_EOF");
        }
        return null;
      }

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
        if (idx > maxBytes) {
          throw makeCodedError("HTTP header too large", "HEADER_TOO_LARGE");
        }
        const out = arr.slice(0, idx);
        if (tail && tail.byteLength) this._unshift(tail);
        const remStart = idx + markerBytes.length;
        if (remStart < len) this._unshift(arr.slice(remStart, len));
        return out;
      }

      if (len > maxBytes || tail !== null) {
        throw makeCodedError("HTTP header too large", "HEADER_TOO_LARGE");
      }
      scanOffset = Math.max(0, len - (markerBytes.length - 1));
    }
  }

  async readExact(n) {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error(`Invalid byte length (${n})`);
    if (n === 0) return new Uint8Array(0);
    const ok = await this.ensure(n);
    if (!ok) {
      throw makeCodedError("Unexpected EOF", "UNEXPECTED_EOF");
    }
    return this._take(n);
  }

  async readRest(maxBytes = 64 * 1024 * 1024) {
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
