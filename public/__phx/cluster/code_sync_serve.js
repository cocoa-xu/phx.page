// ============================================================================
// Outbound Wire Framing & Request Responders (MANIFEST_REQ / FILES_REQ)
// ============================================================================
// Sends control and bulk frames (tagging bulk frames for mesh fairness lane
// backpressure when bufferedAmount > 256 KiB) and serves inbound manifest and
// chunked file requests with concurrency caps and stream cancellation.

import { concatUint8Arrays } from "../shared/bytes.js";
import {
  SYNC_CHUNK_BYTES,
  TC_FLAG_FINAL,
  TC_FLAG_ERROR,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  HEX64_RE,
  MAX_FILES_REQ_WANT,
} from "./code_sync_constants.js";
import {
  toBytesOrEmpty,
  MAX_FILES_REQ_BYTES,
  MAX_CHUNK_PARTS,
  MAX_OUTBOUND_TOTAL,
  MAX_OUTBOUND_PER_PEER,
} from "./code_sync_paths.js";
import { encodeTagCodeFrame, encodeManifestBinary } from "./code_sync_codec.js";

export function createCodeSyncServe(ctx) {
  const { st, cfg } = ctx;

  let outboundTotal = 0;
  const outboundByPeer = new Map();
  const activeOutboundStreams = new Map();

  async function sendFrameToPeer(peerId, msgType, streamId, frameOpts, sendOpts = {}) {
    if (
      st.destroyed ||
      !st.isSyncEnabledRole() ||
      !cfg.transport ||
      typeof cfg.transport.sendFrame !== "function"
    ) {
      return false;
    }
    const bytes = await encodeTagCodeFrame({
      ...frameOpts,
      compress: cfg.compress,
      peerSupportsDeflate: Boolean(sendOpts.allowCompress && st.peerSupportsDeflate(peerId)),
    });
    if (st.destroyed) return false;
    return await cfg.transport.sendFrame(peerId, msgType, streamId, bytes, {
      bulk: Boolean(sendOpts.bulk),
    });
  }

  function buildAnnounceHeader() {
    const curState = st.tagCodeState.get(st.localTag);
    if (!curState) return null;
    const totalBytes = st.localManifest.reduce((acc, e) => acc + (e.size || 0), 0);
    const applied = Boolean(
      st.localCodeHash && st.localCodeHash === curState.codeHash && st.localSyncState !== "syncing"
    );
    return {
      tag: st.localTag,
      v: {
        rebaseEpoch: curState.rebaseEpoch,
        codeEpoch: curState.codeEpoch,
        updatedByNodeId: curState.updatedByNodeId,
        codeHash: curState.codeHash,
      },
      baseCodeHash: curState.baseCodeHash ?? null,
      updatedAtMs: curState.updatedAtMs || cfg.now(),
      lastRebaseFromTag: curState.lastRebaseFromTag ?? null,
      applied,
      fileCount: st.localManifest.length,
      totalBytes,
      caps: ["deflate-raw", "delta1", "proto1"],
      syncing:
        st.localSyncState === "syncing"
          ? st.localSyncProgress || { targetCodeHash: curState.codeHash, pct: 0 }
          : null,
      error: st.lastError ? { code: st.lastError.code, atMs: st.lastError.atMs } : null,
    };
  }

  async function sendAnnounceToPeer(peerId) {
    if (st.destroyed || !st.isSyncEnabledRole()) return;
    const hdr = buildAnnounceHeader();
    if (!hdr) return;
    await sendFrameToPeer(
      peerId,
      MESH_MSG_TAG_CODE_ANNOUNCE,
      0,
      { flags: TC_FLAG_FINAL, header: hdr },
      { bulk: false }
    );
  }

  async function broadcastAnnounce({ filter = null } = {}) {
    if (st.destroyed || !st.isSyncEnabledRole()) return;
    const hdr = buildAnnounceHeader();
    if (!hdr) return;
    const bytes = await encodeTagCodeFrame({ flags: TC_FLAG_FINAL, header: hdr });
    if (st.destroyed) return;
    if (cfg.transport && typeof cfg.transport.broadcastFrame === "function") {
      await cfg.transport.broadcastFrame(MESH_MSG_TAG_CODE_ANNOUNCE, bytes, { filter, bulk: false });
    } else {
      for (const p of st.getConnectedCodeSyncPeers()) {
        if (filter && !filter(p.nodeId, p)) continue;
        await cfg.transport?.sendFrame?.(p.nodeId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, bytes, {
          bulk: false,
        });
      }
    }
  }

  async function sendErrorReply(peerId, msgType, streamId, code, retryAfterMs = undefined) {
    const header = retryAfterMs !== undefined ? { code, retryAfterMs } : { code };
    await sendFrameToPeer(
      peerId,
      msgType,
      streamId,
      { flags: TC_FLAG_ERROR | TC_FLAG_FINAL, header },
      { bulk: false }
    );
  }

  async function handleManifestReq(peerId, streamId, frame) {
    const reqHash = frame.header?.codeHash;
    if (typeof reqHash !== "string" || !HEX64_RE.test(reqHash)) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "BAD_REQ");
      return;
    }
    if (!st.localCodeHash || st.localCodeHash !== reqHash) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "NOT_HELD");
      return;
    }
    const peerCount = outboundByPeer.get(peerId) || 0;
    if (outboundTotal >= MAX_OUTBOUND_TOTAL || peerCount >= MAX_OUTBOUND_PER_PEER) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "BUSY", 1000);
      return;
    }

    outboundTotal += 1;
    outboundByPeer.set(peerId, peerCount + 1);
    try {
      const manifestBin = encodeManifestBinary(st.localManifest);
      const totalBytes = st.localManifest.reduce((acc, e) => acc + (e.size || 0), 0);
      const totalChunks = Math.max(1, Math.ceil(manifestBin.byteLength / SYNC_CHUNK_BYTES));
      for (let seq = 0; seq < totalChunks; seq++) {
        if (st.destroyed) return;
        const start = seq * SYNC_CHUNK_BYTES;
        const end = Math.min(manifestBin.byteLength, start + SYNC_CHUNK_BYTES);
        const slice = manifestBin.subarray(start, end);
        const isFinal = seq === totalChunks - 1;
        await sendFrameToPeer(
          peerId,
          MESH_MSG_TAG_CODE_MANIFEST_RES,
          streamId,
          {
            flags: isFinal ? TC_FLAG_FINAL : 0,
            header: {
              tag: st.localTag,
              codeHash: st.localCodeHash,
              seq,
              fileCount: st.localManifest.length,
              totalBytes,
              rawLen: slice.byteLength,
            },
            body: slice,
          },
          { bulk: true, allowCompress: true }
        );
      }
    } finally {
      outboundTotal = Math.max(0, outboundTotal - 1);
      const cur = (outboundByPeer.get(peerId) || 1) - 1;
      if (cur <= 0) outboundByPeer.delete(peerId);
      else outboundByPeer.set(peerId, cur);
    }
  }

  async function handleFilesReq(peerId, streamId, frame) {
    const streamKey = `${peerId}:${streamId}`;
    if (frame.header?.cancel === true) {
      const outEntry = activeOutboundStreams.get(streamKey);
      if (outEntry) outEntry.cancelled = true;
      return;
    }

    if (activeOutboundStreams.has(streamKey)) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_REQ");
      return;
    }

    const reqHash = frame.header?.codeHash;
    const want = frame.header?.want;
    if (
      typeof reqHash !== "string" ||
      !HEX64_RE.test(reqHash) ||
      !Array.isArray(want) ||
      want.length === 0 ||
      want.length > MAX_FILES_REQ_WANT
    ) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_REQ");
      return;
    }
    if (!st.localCodeHash || st.localCodeHash !== reqHash || !st.vm || typeof st.vm.readFileBytes !== "function") {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
      return;
    }

    const entryByHash = new Map();
    for (const e of st.localManifest) {
      if (!entryByHash.has(e.sha256)) entryByHash.set(e.sha256, e);
    }

    const uniqueWant = [];
    const seenWant = new Set();
    let totalRawRequested = 0;
    for (const h of want) {
      if (typeof h !== "string" || !HEX64_RE.test(h)) {
        await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_REQ");
        return;
      }
      if (seenWant.has(h)) continue;
      seenWant.add(h);
      const meta = entryByHash.get(h);
      if (!meta) {
        await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
        return;
      }
      totalRawRequested += meta.size;
      if (totalRawRequested > MAX_FILES_REQ_BYTES) {
        await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "TOO_LARGE");
        return;
      }
      uniqueWant.push(meta);
    }

    const peerCount = outboundByPeer.get(peerId) || 0;
    if (outboundTotal >= MAX_OUTBOUND_TOTAL || peerCount >= MAX_OUTBOUND_PER_PEER) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BUSY", 1000);
      return;
    }

    const outState = { cancelled: false };
    activeOutboundStreams.set(streamKey, outState);
    outboundTotal += 1;
    outboundByPeer.set(peerId, peerCount + 1);

    try {
      const framesToSend = [];
      let curParts = [];
      let curChunks = [];
      let curBodyBytes = 0;

      const flushPendingFrame = () => {
        if (curParts.length === 0) return;
        framesToSend.push({
          parts: curParts,
          body: concatUint8Arrays(curChunks, curBodyBytes),
        });
        curParts = [];
        curChunks = [];
        curBodyBytes = 0;
      };

      for (const meta of uniqueWant) {
        if (outState.cancelled || st.destroyed) return;
        let fileBytes;
        try {
          fileBytes = toBytesOrEmpty(await st.vm.readFileBytes(meta.path));
        } catch (err) {
          st.log(`[code-sync] Failed reading ${meta.path} for ${peerId} (${err?.message || err})`);
          await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
          return;
        }
        const actualHash = await cfg.hashBytes(fileBytes);
        if (actualHash !== meta.sha256) {
          await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
          return;
        }
        if (fileBytes.byteLength === 0) {
          if (curParts.length >= MAX_CHUNK_PARTS) flushPendingFrame();
          curParts.push({ sha256: meta.sha256, off: 0, len: 0, fileSize: 0 });
          continue;
        }
        let off = 0;
        while (off < fileBytes.byteLength) {
          if (curParts.length >= MAX_CHUNK_PARTS || curBodyBytes >= SYNC_CHUNK_BYTES) {
            flushPendingFrame();
          }
          const space = SYNC_CHUNK_BYTES - curBodyBytes;
          const take = Math.min(space, fileBytes.byteLength - off);
          curParts.push({ sha256: meta.sha256, off, len: take, fileSize: fileBytes.byteLength });
          curChunks.push(fileBytes.subarray(off, off + take));
          curBodyBytes += take;
          off += take;
        }
      }
      flushPendingFrame();

      for (let seq = 0; seq < framesToSend.length; seq++) {
        if (outState.cancelled || st.destroyed) return;
        const f = framesToSend[seq];
        const isFinal = seq === framesToSend.length - 1;
        await sendFrameToPeer(
          peerId,
          MESH_MSG_TAG_CODE_FILES_CHUNK,
          streamId,
          {
            flags: isFinal ? TC_FLAG_FINAL : 0,
            header: {
              seq,
              rawLen: f.body.byteLength,
              parts: f.parts,
            },
            body: f.body,
          },
          { bulk: true, allowCompress: true }
        );
      }
    } finally {
      activeOutboundStreams.delete(streamKey);
      outboundTotal = Math.max(0, outboundTotal - 1);
      const cur = (outboundByPeer.get(peerId) || 1) - 1;
      if (cur <= 0) outboundByPeer.delete(peerId);
      else outboundByPeer.set(peerId, cur);
    }
  }

  function cancelOutboundStream(peerId, streamId) {
    const outEntry = activeOutboundStreams.get(`${peerId}:${streamId}`);
    if (outEntry) outEntry.cancelled = true;
  }

  function cancelPeerOutboundStreams(peerId) {
    for (const [k, outState] of activeOutboundStreams.entries()) {
      if (k.startsWith(`${peerId}:`)) {
        outState.cancelled = true;
      }
    }
  }

  function cancelAllOutboundStreams() {
    for (const outState of activeOutboundStreams.values()) {
      outState.cancelled = true;
    }
    activeOutboundStreams.clear();
  }

  return {
    sendFrameToPeer,
    buildAnnounceHeader,
    sendAnnounceToPeer,
    broadcastAnnounce,
    sendErrorReply,
    handleManifestReq,
    handleFilesReq,
    cancelOutboundStream,
    cancelPeerOutboundStreams,
    cancelAllOutboundStreams,
  };
}
