// ============================================================================
// Inbound Pull Stream Fetchers (MANIFEST_RES & FILES_CHUNK Reassembly)
// ============================================================================
// Manages per-stream inbound state, idle/first-frame timers, binary manifest
// reassembly, and out-of-order chunked file reassembly with SHA-256 checks.

import { concatUint8Arrays } from "../shared/bytes.js";
import {
  EMPTY_CODE_HASH,
  MAX_SYNC_FILE_BYTES,
  TC_FLAG_FINAL,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
} from "./code_sync_constants.js";
import {
  MAX_FILES_STREAM_BYTES,
  MAX_MANIFEST_SEQS,
  MAX_MANIFEST_BYTES,
  MAX_FILES_SEQS,
  MAX_CHUNK_PARTS,
} from "./code_sync_paths.js";
import {
  decodeManifestBinary,
  hasRangeOverlap,
  mergeByteRange,
  isRangeComplete,
} from "./code_sync_codec.js";

export function createCodeSyncPullStreams(ctx) {
  const { st, cfg } = ctx;
  const inboundStreams = new Map();
  let streamSeq = 1;

  function nextStreamId() {
    let candidate = (Math.floor(cfg.random() * 0x7fffffff) ^ (streamSeq++ * 2654435761)) >>> 0;
    if (candidate === 0) candidate = 1;
    while (inboundStreams.has(candidate)) {
      candidate = ((candidate + 1) >>> 0) || 1;
    }
    return candidate;
  }

  function fetchManifestFromPeer(job, source) {
    return new Promise((resolve, reject) => {
      if (job.cancelled || st.destroyed) {
        reject(new Error("CANCELLED"));
        return;
      }
      const sid = nextStreamId();
      const chunks = new Map();
      let finalSeq = null;
      let receivedBytes = 0;
      let settled = false;

      const streamEntry = {
        kind: "manifest",
        peerId: source.peerId,
        timer: null,
        reject: null,
        onFrame: null,
      };

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        if (streamEntry.timer) {
          cfg.clearTimeoutFn(streamEntry.timer);
          streamEntry.timer = null;
        }
        job.openStreams.delete(sid);
        inboundStreams.delete(sid);
        if (err) reject(err);
        else resolve(val);
      };

      const armTimer = (ms) => {
        if (streamEntry.timer) cfg.clearTimeoutFn(streamEntry.timer);
        streamEntry.timer = cfg.setTimeoutFn(() => finish(new Error("TIMEOUT")), ms);
      };

      streamEntry.reject = (err) => finish(err);
      streamEntry.onFrame = (msgType, frame) => {
        if (settled || job.cancelled) return;
        if (msgType !== MESH_MSG_TAG_CODE_MANIFEST_RES) return;
        if (frame.error) {
          const err = new Error(frame.header?.code || "MANIFEST_ERROR");
          err.code = frame.header?.code || "MANIFEST_ERROR";
          err.retryAfterMs = frame.header?.retryAfterMs;
          finish(err);
          return;
        }
        const seq = frame.header?.seq;
        if (!Number.isSafeInteger(seq) || seq < 0 || seq > MAX_MANIFEST_SEQS || chunks.has(seq)) {
          finish(new Error("BAD_FRAME"));
          return;
        }
        if (frame.final && finalSeq !== null) {
          finish(new Error("BAD_FRAME"));
          return;
        }
        receivedBytes += frame.body.byteLength;
        if (receivedBytes > MAX_MANIFEST_BYTES) {
          finish(new Error("BAD_FRAME"));
          return;
        }
        chunks.set(seq, frame.body);
        if (frame.final) finalSeq = seq;

        if (finalSeq !== null) {
          let complete = true;
          const ordered = [];
          let totalLen = 0;
          for (let i = 0; i <= finalSeq; i++) {
            const c = chunks.get(i);
            if (!c) {
              complete = false;
              break;
            }
            ordered.push(c);
            totalLen += c.byteLength;
          }
          if (complete) {
            try {
              const manifest = decodeManifestBinary(concatUint8Arrays(ordered, totalLen));
              finish(null, manifest);
            } catch (err) {
              finish(err);
            }
            return;
          }
        }
        armTimer(cfg.manifestIdleTimeoutMs);
      };

      job.openStreams.set(sid, streamEntry);
      inboundStreams.set(sid, streamEntry);
      armTimer(cfg.manifestFirstTimeoutMs);

      void ctx.serve
        .sendFrameToPeer(
          source.peerId,
          MESH_MSG_TAG_CODE_MANIFEST_REQ,
          sid,
          {
            flags: TC_FLAG_FINAL,
            header: {
              tag: source.tag,
              codeHash: job.target.codeHash,
              haveCodeHash: st.localCodeHash || EMPTY_CODE_HASH,
            },
          },
          { bulk: false }
        )
        .then((ok) => {
          if (!ok) finish(new Error("SEND_FAILED"));
        })
        .catch((err) => {
          finish(err instanceof Error ? err : new Error(String(err || "SEND_FAILED")));
        });
    });
  }

  function fetchFilesBatchFromPeer(
    job,
    source,
    wantHashes,
    sizeByHash,
    { onStreamOpen = null, onStreamClose = null } = {}
  ) {
    return new Promise((resolve, reject) => {
      if (job.cancelled || st.destroyed) {
        reject(new Error("CANCELLED"));
        return;
      }
      const sid = nextStreamId();
      const wantSet = new Set(wantHashes);
      const assembled = new Map();
      const verified = new Map();
      const receivedSeqs = new Set();
      let finalSeq = null;
      let receivedPayloadBytes = 0;
      let settled = false;

      const streamEntry = {
        kind: "files",
        peerId: source.peerId,
        timer: null,
        reject: null,
        onFrame: null,
      };

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        if (streamEntry.timer) {
          cfg.clearTimeoutFn(streamEntry.timer);
          streamEntry.timer = null;
        }
        job.openStreams.delete(sid);
        inboundStreams.delete(sid);
        try {
          onStreamClose?.(sid);
        } catch {}
        if (err) reject(err);
        else resolve(val);
      };

      const armTimer = () => {
        if (streamEntry.timer) cfg.clearTimeoutFn(streamEntry.timer);
        streamEntry.timer = cfg.setTimeoutFn(() => finish(new Error("TIMEOUT")), cfg.filesIdleTimeoutMs);
      };

      streamEntry.reject = (err) => finish(err);
      let frameChain = Promise.resolve();
      streamEntry.onFrame = (msgType, frame) => {
        frameChain = frameChain.then(async () => {
          if (settled || job.cancelled) return;
          if (msgType !== MESH_MSG_TAG_CODE_FILES_CHUNK) return;
          if (frame.error) {
            const err = new Error(frame.header?.code || "FILES_ERROR");
            err.code = frame.header?.code || "FILES_ERROR";
            err.retryAfterMs = frame.header?.retryAfterMs;
            finish(err);
            return;
          }
          const seq = frame.header?.seq;
          if (!Number.isSafeInteger(seq) || seq < 0 || seq > MAX_FILES_SEQS || receivedSeqs.has(seq)) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          if (frame.final && finalSeq !== null) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          const parts = frame.header?.parts;
          if (!Array.isArray(parts) || parts.length === 0 || parts.length > MAX_CHUNK_PARTS) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          receivedPayloadBytes += frame.body.byteLength;
          if (receivedPayloadBytes > MAX_FILES_STREAM_BYTES) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          let bodyOff = 0;
          let madeProgress = false;
          for (const part of parts) {
            const h = part?.sha256;
            const off = part?.off;
            const len = part?.len;
            const fileSize = part?.fileSize;
            if (
              typeof h !== "string" ||
              !wantSet.has(h) ||
              verified.has(h) ||
              !Number.isSafeInteger(off) ||
              !Number.isSafeInteger(len) ||
              !Number.isSafeInteger(fileSize) ||
              off < 0 ||
              len < 0 ||
              fileSize < 0 ||
              fileSize > MAX_SYNC_FILE_BYTES ||
              off + len > fileSize ||
              bodyOff + len > frame.body.byteLength
            ) {
              finish(new Error("BAD_FRAME"));
              return;
            }
            const expectedSize = sizeByHash.get(h);
            if (expectedSize !== undefined && expectedSize !== fileSize) {
              finish(new Error("BAD_FRAME"));
              return;
            }
            let fileState = assembled.get(h);
            if (!fileState) {
              fileState = { buf: new Uint8Array(fileSize), ranges: [], fileSize, receivedEmpty: false };
              assembled.set(h, fileState);
            } else if (fileState.fileSize !== fileSize) {
              finish(new Error("BAD_FRAME"));
              return;
            }
            if (fileSize === 0) {
              if (len !== 0 || fileState.receivedEmpty) {
                finish(new Error("BAD_FRAME"));
                return;
              }
              fileState.receivedEmpty = true;
              madeProgress = true;
            } else {
              if (len === 0 || hasRangeOverlap(fileState.ranges, off, off + len)) {
                finish(new Error("BAD_FRAME"));
                return;
              }
              fileState.buf.set(frame.body.subarray(bodyOff, bodyOff + len), off);
              fileState.ranges = mergeByteRange(fileState.ranges, off, off + len);
              madeProgress = true;
            }
            bodyOff += len;

            if (!verified.has(h) && isRangeComplete(fileState.ranges, fileState.fileSize)) {
              const digest = await cfg.hashBytes(fileState.buf);
              if (settled || job.cancelled) return;
              if (digest !== h) {
                finish(new Error("INTEGRITY_MISMATCH"));
                return;
              }
              verified.set(h, fileState.buf);
              st.cacheVerifiedBlob(h, fileState.buf);
              job.doneHashes.add(h);
              if (job.totalNeeded > 0) {
                const pct = Math.min(99, Math.round((job.doneHashes.size / job.totalNeeded) * 100));
                st.localSyncProgress = { targetCodeHash: job.target.codeHash, pct };
                st.emitState({ progressTick: true });
              }
            }
          }
          if (bodyOff !== frame.body.byteLength || !madeProgress) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          receivedSeqs.add(seq);
          if (frame.final) finalSeq = seq;
          if (verified.size === wantSet.size) {
            finish(null, verified);
            return;
          }
          if (finalSeq !== null) {
            let allSeqsArrived = finalSeq >= 0;
            for (let i = 0; i <= finalSeq; i++) {
              if (!receivedSeqs.has(i)) {
                allSeqsArrived = false;
                break;
              }
            }
            if (allSeqsArrived) {
              finish(new Error("INCOMPLETE_FILES_STREAM"));
              return;
            }
          }
          armTimer();
        });
      };

      job.openStreams.set(sid, streamEntry);
      inboundStreams.set(sid, streamEntry);
      try {
        onStreamOpen?.(sid);
      } catch {}
      armTimer();

      void ctx.serve
        .sendFrameToPeer(
          source.peerId,
          MESH_MSG_TAG_CODE_FILES_REQ,
          sid,
          {
            flags: TC_FLAG_FINAL,
            header: {
              tag: source.tag,
              codeHash: job.target.codeHash,
              want: wantHashes,
            },
          },
          { bulk: false }
        )
        .then((ok) => {
          if (!ok) finish(new Error("SEND_FAILED"));
        })
        .catch((err) => {
          finish(err instanceof Error ? err : new Error(String(err || "SEND_FAILED")));
        });
    });
  }

  function dispatchInboundStreamFrame(peerId, msgType, streamId, frame) {
    const stream = inboundStreams.get(streamId);
    if (stream && stream.peerId === peerId) {
      stream.onFrame(msgType, frame);
    }
  }

  function deleteInboundStream(sid) {
    inboundStreams.delete(sid);
  }

  function clearInboundStreams() {
    inboundStreams.clear();
  }

  return {
    fetchManifestFromPeer,
    fetchFilesBatchFromPeer,
    dispatchInboundStreamFrame,
    deleteInboundStream,
    clearInboundStreams,
  };
}
