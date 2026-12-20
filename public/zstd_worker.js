// ============================================================================
// Off-Main-Thread Zstd Decompression Worker (Fallback for hosts/browsers
// without native HTTP Content-Encoding: zstd / br)
// ============================================================================

import { decompress } from "/vendor/fzstd.mjs";

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || !msg.buffer) {
    self.postMessage({ id: msg?.id, ok: false, error: "missing input buffer" });
    return;
  }
  const { id, buffer, byteOffset = 0, byteLength } = msg;
  const len = byteLength ?? buffer.byteLength - byteOffset;
  let input = null;
  try {
    input = new Uint8Array(buffer, byteOffset, len);
    const out = decompress(input);
    let sha256 = null;
    if (typeof crypto !== "undefined" && crypto?.subtle && typeof crypto.subtle.digest === "function") {
      try {
        const digestBuf = await crypto.subtle.digest("SHA-256", out);
        const digestBytes = new Uint8Array(digestBuf);
        let hex = "";
        for (let i = 0; i < digestBytes.length; i++) {
          hex += digestBytes[i].toString(16).padStart(2, "0");
        }
        sha256 = hex;
      } catch {
        sha256 = null;
      }
    }
    const outBuf =
      out.byteOffset === 0 && out.byteLength === out.buffer.byteLength
        ? out.buffer
        : out.slice().buffer;
    self.postMessage({ ok: true, id, buffer: outBuf, sha256 }, [outBuf]);
  } catch (err) {
    const returnBuf = input ? input.buffer : buffer;
    const transfer =
      returnBuf instanceof ArrayBuffer && returnBuf.byteLength > 0 ? [returnBuf] : [];
    try {
      self.postMessage(
        {
          id,
          ok: false,
          error: err?.message || String(err),
          buffer: transfer.length ? returnBuf : null,
          byteOffset,
          byteLength: len,
        },
        transfer
      );
    } catch {
      self.postMessage({ id, ok: false, error: err?.message || String(err) });
    }
  }
});

// Signal main thread that /vendor/fzstd.mjs imported cleanly and worker is ready
self.postMessage({ type: "ready" });
