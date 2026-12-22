// Off-main-thread Zstd snapshot decompression worker bridge, JS fallback,
// and incremental SHA-256 snapshot digest verification.

import { createSha256 } from "./snap_cache_io.js";

let zstdWorkerReqId = 1;

export function createSnapshotAbortError(message = "Snapshot operation aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

export function hasZstdMagic(bytes) {
  return (
    bytes instanceof Uint8Array &&
    bytes.byteLength >= 4 &&
    bytes[0] === 0x28 &&
    bytes[1] === 0xb5 &&
    bytes[2] === 0x2f &&
    bytes[3] === 0xfd
  );
}

export async function verifySnapshotSha256(
  bytes,
  expectedRawSha256,
  computedSha = null,
  signal = null
) {
  const expected =
    typeof expectedRawSha256 === "string" ? expectedRawSha256.trim().toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(expected)) {
    throw new Error("Snapshot manifest is missing a valid 64-hex rawSha256 digest");
  }
  let actual =
    typeof computedSha === "string" && computedSha ? computedSha.trim().toLowerCase() : null;
  if (!actual) {
    const hasher = createSha256();
    const CHUNK = 4 * 1024 * 1024;
    for (let off = 0; off < bytes.byteLength; off += CHUNK) {
      if (signal?.aborted) throw createSnapshotAbortError("Snapshot SHA-256 verification aborted");
      const end = Math.min(off + CHUNK, bytes.byteLength);
      hasher.update(bytes.subarray(off, end));
      if (end < bytes.byteLength) await new Promise((r) => setTimeout(r, 0));
    }
    actual = hasher.digestHex();
  }
  if (signal?.aborted) throw createSnapshotAbortError("Snapshot SHA-256 verification aborted");
  if (actual !== expected) {
    throw new Error(
      `Snapshot SHA-256 mismatch (got ${actual.slice(0, 12)}..., expected ${expected.slice(0, 12)}...)`
    );
  }
}

export async function decompressZstdOffMainThread(zstBytes, { signal = null, onLog = null } = {}) {
  if (signal?.aborted) throw createSnapshotAbortError("Snapshot decompression aborted");
  if (!(zstBytes instanceof Uint8Array) || zstBytes.byteLength === 0) {
    throw new Error("Empty zstd snapshot buffer");
  }
  let fallbackBytes = zstBytes;

  if (typeof Worker === "function") {
    let worker = null;
    let activeTimer = null;
    let activeReject = null;
    const onAbort = () => {
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      if (worker) {
        try { worker.terminate(); } catch {}
        worker = null;
      }
      const rej = activeReject;
      activeReject = null;
      if (rej) rej(createSnapshotAbortError("Snapshot decompression aborted"));
    };
    try {
      if (signal?.aborted) throw createSnapshotAbortError("Snapshot decompression aborted");
      worker = new Worker("/zstd_worker.js", { type: "module" });
      if (signal) {
        if (signal.aborted) {
          onAbort();
          throw createSnapshotAbortError("Snapshot decompression aborted");
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      // Wait for worker ready signal before transferring buffer so load failure never detaches input
      await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(createSnapshotAbortError("Snapshot decompression aborted"));
          return;
        }
        activeReject = reject;
        const finish = (fn, val) => {
          if (activeTimer !== null) {
            clearTimeout(activeTimer);
            activeTimer = null;
          }
          activeReject = null;
          fn(val);
        };
        activeTimer = setTimeout(() => {
          finish(reject, new Error("Zstd worker ready handshake timed out"));
        }, 5000);
        worker.onmessage = (ev) => {
          if (ev.data?.type === "ready") finish(resolve);
        };
        worker.onerror = (ev) => {
          finish(reject, new Error(ev?.message || "Zstd worker failed to load"));
        };
        worker.onmessageerror = () => {
          finish(reject, new Error("Zstd worker message deserialization error"));
        };
      });

      if (signal?.aborted) throw createSnapshotAbortError("Snapshot decompression aborted");

      // Transfer owned buffer for off-main-thread decompression and SHA-256 verification
      const id = zstdWorkerReqId++;
      const owned =
        fallbackBytes.byteOffset === 0 &&
        fallbackBytes.byteLength === fallbackBytes.buffer.byteLength
          ? fallbackBytes
          : fallbackBytes.slice();
      const transferBuf = owned.buffer;
      const ownedLen = owned.byteLength;

      return await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(createSnapshotAbortError("Snapshot decompression aborted"));
          return;
        }
        activeReject = reject;
        const finish = (fn, val) => {
          if (activeTimer !== null) {
            clearTimeout(activeTimer);
            activeTimer = null;
          }
          activeReject = null;
          fn(val);
        };
        activeTimer = setTimeout(() => {
          finish(reject, new Error("Zstd worker decompression timed out (30s)"));
        }, 30000);
        worker.onmessage = (ev) => {
          const m = ev.data;
          if (!m || m.id !== id) return;
          if (m.ok && m.buffer) {
            finish(resolve, {
              bytes: new Uint8Array(m.buffer),
              sha256: typeof m.sha256 === "string" ? m.sha256 : null,
            });
          } else {
            // Recover transferred buffer so JS fallback never reads a detached ArrayBuffer
            if (m.buffer instanceof ArrayBuffer && m.buffer.byteLength > 0) {
              fallbackBytes = new Uint8Array(
                m.buffer,
                m.byteOffset || 0,
                m.byteLength ?? m.buffer.byteLength
              );
            }
            finish(reject, new Error(m.error || "Zstd worker decompression failed"));
          }
        };
        worker.onerror = (ev) => {
          finish(reject, new Error(ev?.message || "Zstd worker runtime error"));
        };
        worker.onmessageerror = () => {
          finish(reject, new Error("Zstd worker response deserialization error"));
        };
        worker.postMessage(
          { id, buffer: transferBuf, byteOffset: 0, byteLength: ownedLen },
          [transferBuf]
        );
      });
    } catch (workerErr) {
      if (workerErr?.name === "AbortError" || signal?.aborted) {
        throw workerErr?.name === "AbortError"
          ? workerErr
          : createSnapshotAbortError("Snapshot decompression aborted");
      }
      if (!fallbackBytes || fallbackBytes.byteLength === 0) throw workerErr;
      onLog?.(
        `[zstd] Worker fallback (${workerErr?.message || workerErr}); using JS decompressor`
      );
    } finally {
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      activeReject = null;
      signal?.removeEventListener("abort", onAbort);
      if (worker) {
        try { worker.terminate(); } catch {}
        worker = null;
      }
    }
  }

  if (signal?.aborted) throw createSnapshotAbortError("Snapshot decompression aborted");
  if (!fallbackBytes || fallbackBytes.byteLength === 0) {
    throw new Error("Zstd snapshot buffer is empty or detached");
  }
  const { decompress } = await import("../../../vendor/fzstd.mjs");
  if (signal?.aborted) throw createSnapshotAbortError("Snapshot decompression aborted");
  return { bytes: decompress(fallbackBytes), sha256: null };
}
