// Hash-addressed chunked blob transfer over PQC AEAD mesh frames with read
// boundary path validation, in-flight deduplication, and SHA-256 verification.

import { isPlainObject, bytesToHex } from "../shared/bytes.js";
import {
  isValidTag, CODE_SYNC_ROLES, MAX_SYNC_FILE_BYTES, SYNC_CHUNK_BYTES,
  TC_FLAG_FINAL, TC_FLAG_ERROR, MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK, HEX64_RE, MAX_FILES_REQ_WANT,
} from "./code_sync_constants.js";
import { toBytesOrEmpty, isSyncablePath as defaultIsSyncablePath } from "./code_sync_paths.js";

export const MAX_BLOB_FRAME_BYTES = 128 * 1024;
export const DEFAULT_BLOB_TIMEOUT_MS = 15_000;

const isNonNegInt = (n) => Number.isSafeInteger(n) && n >= 0;
const isAllowed = (res) => res === true || (isPlainObject(res) && res.ok === true);

async function digestSha256Hex(bytes) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toBytesOrEmpty(bytes));
  return bytesToHex(new Uint8Array(digest));
}

export function createBlobFetch({
  readLocalFileByHash,
  isSyncablePath = defaultIsSyncablePath,
  sendFrame,
  verifyPeerAllowed,
  maxFileBytes = MAX_SYNC_FILE_BYTES,
  chunkBytes = SYNC_CHUNK_BYTES,
  timeoutMs = DEFAULT_BLOB_TIMEOUT_MS,
  now = () => Date.now(),
  setTimeoutFn = (fn, ms) => { const t = setTimeout(fn, ms); t?.unref?.(); return t; },
  clearTimeoutFn = (t) => clearTimeout(t),
} = {}) {
  if (!isNonNegInt(maxFileBytes) || maxFileBytes > MAX_SYNC_FILE_BYTES) {
    throw new RangeError("maxFileBytes out of allowed range");
  }
  if (!Number.isSafeInteger(chunkBytes) || chunkBytes < 1 || chunkBytes > MAX_BLOB_FRAME_BYTES) {
    throw new RangeError("chunkBytes must be between 1 and 128 KiB");
  }

  let reqSeq = 1;
  let destroyed = false;
  const inFlightByHash = new Map();
  const activeReqs = new Map();
  const chunkQueues = new Map();

  async function checkPeer(info) {
    if (typeof verifyPeerAllowed !== "function") return false;
    try { return isAllowed(await verifyPeerAllowed(info)); } catch { return false; }
  }

  async function validatePeerFrame(peerId, peerRole, peerVariant, frame, direction) {
    if (destroyed) return { ok: false, reason: "destroyed" };
    if (!CODE_SYNC_ROLES.has(peerRole)) return { ok: false, reason: "role_denied" };
    const header = frame?.header;
    if (!isPlainObject(header)) return { ok: false, reason: "bad_frame" };
    const { reqId, tag, rebaseEpoch } = header;
    if ((typeof reqId !== "string" || !reqId.length || reqId.length > 128) && (!Number.isSafeInteger(reqId) || reqId < 1)) {
      return { ok: false, reason: "bad_req_id" };
    }
    if (!isValidTag(tag) || !isNonNegInt(rebaseEpoch)) return { ok: false, reason: "bad_scope" };
    if (!(await checkPeer({ peerId, peerRole, peerVariant, tag, rebaseEpoch, direction }))) {
      return { ok: false, reason: "peer_denied" };
    }
    return { ok: true, header, reqId, tag, rebaseEpoch };
  }

  async function sendErrorChunk(peerId, { reqId, tag, rebaseEpoch, sha256, code }) {
    if (destroyed || typeof sendFrame !== "function") return;
    await sendFrame(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, {
      flags: TC_FLAG_ERROR | TC_FLAG_FINAL,
      header: { reqId, tag, rebaseEpoch, sha256, offset: 0, totalBytes: 0, final: true, error: code },
      body: new Uint8Array(0),
    });
  }

  async function handleBlobReq(peerId, peerRole, peerVariant, frame) {
    const v = await validatePeerFrame(peerId, peerRole, peerVariant, frame, "serve");
    if (!v.ok) return v;
    const { reqId, tag, rebaseEpoch } = v;
    const wants = v.header.wants;
    if (!Array.isArray(wants) || !wants.length || wants.length > MAX_FILES_REQ_WANT) return { ok: false, reason: "bad_wants" };
    const sendErr = (sha256, code) => sendErrorChunk(peerId, { reqId, tag, rebaseEpoch, sha256, code });

    let servedCount = 0;
    const seenHashes = new Set();
    for (const want of wants) {
      if (destroyed) return { ok: false, reason: "destroyed" };
      if (!isPlainObject(want) || typeof want.sha256 !== "string" || !HEX64_RE.test(want.sha256)) {
        return { ok: false, reason: "bad_want_entry" };
      }
      if (seenHashes.has(want.sha256)) continue;
      seenHashes.add(want.sha256);

      // Re-validate path at read boundary BEFORE touching local storage
      if (typeof want.path !== "string" || !isSyncablePath(want.path)) { await sendErr(want.sha256, "PATH_DENIED"); continue; }
      if (typeof readLocalFileByHash !== "function") { await sendErr(want.sha256, "UNAVAILABLE"); continue; }
      let raw;
      try { raw = await readLocalFileByHash(want.sha256, want.path); } catch { await sendErr(want.sha256, "READ_FAILED"); continue; }
      if (raw == null) { await sendErr(want.sha256, "NOT_FOUND"); continue; }

      let bytes;
      if (isPlainObject(raw) && raw.bytes !== undefined) {
        if (raw.path !== undefined && (typeof raw.path !== "string" || !isSyncablePath(raw.path))) {
          await sendErr(want.sha256, "PATH_DENIED");
          continue;
        }
        bytes = toBytesOrEmpty(raw.bytes);
      } else {
        bytes = toBytesOrEmpty(raw);
      }
      if (bytes.byteLength > maxFileBytes) { await sendErr(want.sha256, "TOO_LARGE"); continue; }
      if ((await digestSha256Hex(bytes)) !== want.sha256) { await sendErr(want.sha256, "HASH_MISMATCH"); continue; }

      const totalBytes = bytes.byteLength;
      if (totalBytes === 0) {
        await sendFrame(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, {
          flags: TC_FLAG_FINAL,
          header: { reqId, tag, rebaseEpoch, sha256: want.sha256, offset: 0, totalBytes: 0, final: true },
          body: new Uint8Array(0),
        });
        servedCount += 1;
        continue;
      }
      for (let offset = 0; offset < totalBytes; offset += chunkBytes) {
        if (destroyed) return { ok: false, reason: "destroyed" };
        const end = Math.min(totalBytes, offset + chunkBytes);
        const final = end === totalBytes;
        await sendFrame(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, {
          flags: final ? TC_FLAG_FINAL : 0,
          header: { reqId, tag, rebaseEpoch, sha256: want.sha256, offset, totalBytes, final },
          body: bytes.subarray(offset, end),
        });
      }
      servedCount += 1;
    }
    return { ok: true, servedCount };
  }

  function settleEntry(entry, err, bytes) {
    if (entry.settled) return;
    entry.settled = true;
    if (entry.timer) { clearTimeoutFn(entry.timer); entry.timer = null; }
    if (inFlightByHash.get(entry.sha256) === entry) inFlightByHash.delete(entry.sha256);
    const reqMap = activeReqs.get(entry.reqId);
    if (reqMap) {
      reqMap.delete(entry.sha256);
      if (reqMap.size === 0) { activeReqs.delete(entry.reqId); chunkQueues.delete(entry.reqId); }
    }
    if (err) entry.reject(err);
    else entry.resolve(bytes);
  }

  function armEntryTimer(entry) {
    if (entry.timer) clearTimeoutFn(entry.timer);
    entry.timer = setTimeoutFn(() => settleEntry(entry, new Error("BLOB_TIMEOUT")), timeoutMs);
  }

  async function processBlobChunk(peerId, peerRole, peerVariant, frame) {
    const v = await validatePeerFrame(peerId, peerRole, peerVariant, frame, "fetch");
    if (!v.ok) return v;
    const { reqId, tag, rebaseEpoch, header } = v;
    const { sha256, offset, totalBytes } = header;
    if (typeof sha256 !== "string" || !HEX64_RE.test(sha256)) return { ok: false, reason: "bad_hash" };
    const entry = activeReqs.get(reqId)?.get(sha256);
    if (!entry || entry.settled) return { ok: false, reason: "unknown_req" };
    if (entry.peerId !== peerId || entry.tag !== tag || entry.rebaseEpoch !== rebaseEpoch) {
      return { ok: false, reason: "peer_scope_mismatch" };
    }
    const failEntry = (code, reason) => { settleEntry(entry, new Error(code)); return { ok: false, reason }; };
    if (frame.error || header.error) return failEntry(String(header.error || header.code || "BLOB_ERROR"), "remote_error");
    if (!isNonNegInt(totalBytes) || totalBytes > maxFileBytes || !isNonNegInt(offset)) {
      return failEntry("BLOB_LIMIT_EXCEEDED", "limit_exceeded");
    }
    if (entry.expectedSize !== null && totalBytes !== entry.expectedSize) return failEntry("BLOB_SIZE_MISMATCH", "size_mismatch");
    if (entry.totalBytes === null) { entry.totalBytes = totalBytes; entry.buffer = new Uint8Array(totalBytes); }
    else if (entry.totalBytes !== totalBytes) return failEntry("BLOB_TOTAL_CHANGED", "total_changed");

    const body = toBytesOrEmpty(frame.body);
    if (body.byteLength > MAX_BLOB_FRAME_BYTES) return failEntry("BLOB_FRAME_TOO_LARGE", "frame_too_large");
    if (offset !== entry.receivedBytes || offset + body.byteLength > totalBytes) return failEntry("BLOB_OFFSET_INVALID", "offset_invalid");
    if (body.byteLength > 0) { entry.buffer.set(body, offset); entry.receivedBytes += body.byteLength; }

    if (Boolean(header.final || frame.final)) {
      if (entry.receivedBytes !== totalBytes) return failEntry("BLOB_TRUNCATED", "truncated");
      if ((await digestSha256Hex(entry.buffer)) !== entry.sha256) return failEntry("BLOB_HASH_MISMATCH", "hash_mismatch");
      settleEntry(entry, null, entry.buffer);
      return { ok: true, completed: true };
    }
    if (entry.receivedBytes >= totalBytes) return failEntry("BLOB_MISSING_FINAL", "missing_final");
    armEntryTimer(entry);
    return { ok: true, completed: false };
  }

  function handleBlobChunk(peerId, peerRole, peerVariant, frame) {
    const reqId = frame?.header?.reqId;
    if (reqId === undefined) return processBlobChunk(peerId, peerRole, peerVariant, frame);
    const prev = chunkQueues.get(reqId) || Promise.resolve();
    const next = prev.then(() => processBlobChunk(peerId, peerRole, peerVariant, frame));
    chunkQueues.set(reqId, next.catch(() => {}));
    return next;
  }

  async function fetchBlobs({ peerId, tag, rebaseEpoch, wants = [], signal = null } = {}) {
    if (destroyed) throw new Error("BLOB_FETCH_DESTROYED");
    if (signal?.aborted) throw new Error("BLOB_FETCH_ABORTED");
    if (!isValidTag(tag) || !isNonNegInt(rebaseEpoch)) throw new Error("BLOB_INVALID_SCOPE");
    if (!Array.isArray(wants) || wants.length > MAX_FILES_REQ_WANT) throw new Error("BLOB_INVALID_WANTS");
    if (wants.length === 0) return new Map();
    if (!(await checkPeer({ peerId, tag, rebaseEpoch, direction: "fetch" }))) throw new Error("BLOB_PEER_DENIED");
    if (destroyed) throw new Error("BLOB_FETCH_DESTROYED");
    if (signal?.aborted) throw new Error("BLOB_FETCH_ABORTED");

    const uniqueWants = [];
    const requestedHashes = [];
    const seen = new Set();
    for (const w of wants) {
      if (!isPlainObject(w) || typeof w.path !== "string" || !isSyncablePath(w.path)) throw new Error("BLOB_PATH_DENIED");
      if (typeof w.sha256 !== "string" || !HEX64_RE.test(w.sha256)) throw new Error("BLOB_INVALID_HASH");
      if (w.size !== undefined && (!isNonNegInt(w.size) || w.size > maxFileBytes)) throw new Error("BLOB_LIMIT_EXCEEDED");
      if (seen.has(w.sha256)) continue;
      seen.add(w.sha256);
      requestedHashes.push(w.sha256);
      uniqueWants.push({ path: w.path, sha256: w.sha256, size: w.size });
    }

    const toFetch = [];
    const promiseByHash = new Map();
    const joinedEntries = [];
    const createdEntries = [];
    const reqId = `bf-${now()}-${reqSeq++}`;
    let reqMap = null;

    for (const w of uniqueWants) {
      const existing = inFlightByHash.get(w.sha256);
      if (existing && !existing.settled) {
        existing.waiters += 1;
        promiseByHash.set(w.sha256, existing.promise);
        joinedEntries.push(existing);
        continue;
      }
      if (!reqMap) { reqMap = new Map(); activeReqs.set(reqId, reqMap); }
      let resolveFn;
      let rejectFn;
      const promise = new Promise((res, rej) => { resolveFn = res; rejectFn = rej; });
      promise.catch(() => {});
      const entry = {
        reqId, peerId, tag, rebaseEpoch, sha256: w.sha256,
        expectedSize: w.size !== undefined ? w.size : null,
        totalBytes: null, receivedBytes: 0, buffer: null,
        settled: false, timer: null, waiters: 1, promise, resolve: resolveFn, reject: rejectFn,
      };
      armEntryTimer(entry);
      inFlightByHash.set(w.sha256, entry);
      reqMap.set(w.sha256, entry);
      promiseByHash.set(w.sha256, promise);
      joinedEntries.push(entry);
      createdEntries.push(entry);
      toFetch.push(w);
    }

    if (toFetch.length > 0) {
      if (typeof sendFrame !== "function") {
        for (const e of createdEntries) settleEntry(e, new Error("BLOB_SEND_UNAVAILABLE"));
      } else {
        try {
          await sendFrame(peerId, MESH_MSG_TAG_CODE_FILES_REQ, {
            flags: TC_FLAG_FINAL,
            header: { reqId, tag, rebaseEpoch, wants: toFetch },
            body: new Uint8Array(0),
          });
        } catch (err) {
          const sendErr = err instanceof Error ? err : new Error(String(err || "BLOB_SEND_FAILED"));
          for (const e of createdEntries) settleEntry(e, sendErr);
        }
      }
    }

    let onAbort = null;
    const waitAll = Promise.all(requestedHashes.map(async (h) => [h, (await promiseByHash.get(h)).slice()]));
    const raced = signal
      ? new Promise((resolve, reject) => {
          onAbort = () => {
            for (const e of joinedEntries) {
              e.waiters = Math.max(0, e.waiters - 1);
              if (e.waiters === 0) settleEntry(e, new Error("BLOB_FETCH_ABORTED"));
            }
            reject(new Error("BLOB_FETCH_ABORTED"));
          };
          waitAll.then(resolve, reject);
          if (signal.aborted) onAbort();
          else signal.addEventListener("abort", onAbort, { once: true });
        })
      : waitAll;
    try { return new Map(await raced); } finally {
      if (signal && onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    const err = new Error("BLOB_FETCH_DESTROYED");
    for (const entry of Array.from(inFlightByHash.values())) settleEntry(entry, err);
    inFlightByHash.clear(); activeReqs.clear(); chunkQueues.clear();
  }

  return { handleBlobReq, handleBlobChunk, fetchBlobs, getInFlightCount: () => inFlightByHash.size, destroy };
}
