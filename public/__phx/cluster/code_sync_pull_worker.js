// ============================================================================
// Chunked Pull Worker (Source Selection, Retries, Concurrency & Cancellation)
// ============================================================================
// Orchestrates manifest-diff pulls across up to 3 peer sources, partitions
// needed hashes into <= 4 MiB / <= 96-hash batches with bounded concurrency,
// resolves renames/copies locally, and handles mid-transfer cancellation.

import {
  isValidTag,
  TC_FLAG_FINAL,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MAX_FILES_REQ_WANT,
} from "./code_sync_constants.js";
import {
  cmpAscii,
  toBytesOrEmpty,
  validateBatch,
  compareCodeVersion,
  computeCodeHash,
  diffManifests,
  isVmNotReadyError,
  MAX_FILES_REQ_BYTES,
  MAX_CONCURRENT_FILE_REQS,
} from "./code_sync_paths.js";
import { createCodeSyncPullStreams } from "./code_sync_pull_streams.js";

export function createCodeSyncPullWorker(ctx) {
  const { st, cfg } = ctx;
  const streams = createCodeSyncPullStreams(ctx);

  let activePull = null;

  function hasActivePull() {
    return Boolean(activePull);
  }

  function cancelActivePull({ sendCancelFrames = true } = {}) {
    if (!activePull) return;
    const job = activePull;
    activePull = null;
    job.cancelled = true;
    if (job.totalTimer) {
      cfg.clearTimeoutFn(job.totalTimer);
      job.totalTimer = null;
    }
    if (job.retryTimer) {
      cfg.clearTimeoutFn(job.retryTimer);
      job.retryTimer = null;
    }
    for (const [sid, stream] of Array.from(job.openStreams.entries())) {
      if (stream.timer) cfg.clearTimeoutFn(stream.timer);
      streams.deleteInboundStream(sid);
      if (sendCancelFrames && stream.kind === "files") {
        void ctx.serve.sendFrameToPeer(
          stream.peerId,
          MESH_MSG_TAG_CODE_FILES_REQ,
          sid,
          { flags: TC_FLAG_FINAL, header: { cancel: true } },
          { bulk: false }
        );
      }
      stream.reject?.(new Error("CANCELLED"));
    }
    job.openStreams.clear();
  }

  function selectSourcesForHash(targetCodeHash, { preferredPeerId = null, sourceTagHint = null } = {}) {
    const allowedTags = new Set([st.localTag]);
    if (sourceTagHint && isValidTag(sourceTagHint)) {
      allowedTags.add(sourceTagHint);
    }
    const peers = st.getConnectedCodeSyncPeers();
    const candidates = [];
    for (const p of peers) {
      if (!allowedTags.has(p.effectiveTag)) continue;
      const ann = st.peerAnnounces.get(p.nodeId);
      if (!ann || !ann.applied || ann.tag !== p.effectiveTag || ann.v?.codeHash !== targetCodeHash) {
        continue;
      }
      let rank = 3;
      if (preferredPeerId && p.nodeId === preferredPeerId) rank = 0;
      else if (p.effectiveTag === st.localTag) rank = 1;
      else if (sourceTagHint && p.effectiveTag === sourceTagHint) rank = 2;
      candidates.push({ peerId: p.nodeId, tag: ann.tag, rank });
    }
    candidates.sort((a, b) => a.rank - b.rank || cmpAscii(a.peerId, b.peerId));
    return candidates.slice(0, 3);
  }

  function failPullJob(job, code, detail) {
    if (job.cancelled) return;
    cancelActivePull({ sendCancelFrames: true });
    st.localSyncState = "error";
    st.localSyncProgress = null;
    st.lastError = { code, detail, atMs: cfg.now() };
    st.emitState();
    void ctx.serve.broadcastAnnounce();
  }

  function schedulePullRetry(job, myGen, err) {
    if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;
    job.attempt += 1;
    if (job.attempt >= cfg.maxRetryAttempts) {
      failPullJob(job, err?.code || String(err?.message || "SYNC_FAILED"), String(err?.message || ""));
      return;
    }
    const expDelay = Math.min(cfg.retryCapMs, cfg.retryBaseMs * Math.pow(2, job.attempt - 1));
    const delay = Math.max(expDelay, Number(err?.retryAfterMs) || 0);
    job.retryTimer = cfg.setTimeoutFn(() => {
      job.retryTimer = null;
      if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;
      void runPullAttempt(job, myGen);
    }, delay);
  }

  async function runPullAttempt(job, myGen) {
    if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;
    if (st.localCodeHash === null && st.vm && typeof st.vm.scanManifest === "function") {
      try {
        const scan = await ctx.scanLocalManifest({ rescan: true });
        if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;
        st.localManifest = scan.entries;
        st.localCodeHash = scan.codeHash;
        st.vmReadyDeferred = false;
        if (st.localCodeHash === job.target.codeHash) {
          cancelActivePull({ sendCancelFrames: true });
          st.tagCodeState.set(st.localTag, { ...job.target });
          st.persistedLocalTagStates.set(st.localTag, { ...job.target });
          st.lastAppliedCodeHash.set(st.localTag, job.target.codeHash);
          st.persistSyncMetadata();
          st.localSyncState = "idle";
          st.localSyncProgress = null;
          st.lastError = null;
          st.emitState();
          void ctx.serve.broadcastAnnounce();
          return;
        }
      } catch (err) {
        if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;
        if (isVmNotReadyError(err)) {
          st.vmReadyDeferred = true;
          cancelActivePull({ sendCancelFrames: false });
          st.localSyncState = "idle";
          st.localSyncProgress = null;
          st.lastError = null;
          st.emitState();
          return;
        }
      }
    }

    const sources = selectSourcesForHash(job.target.codeHash, {
      preferredPeerId: job.preferredPeerId,
      sourceTagHint: job.sourceTagHint,
    });
    if (sources.length === 0) {
      schedulePullRetry(job, myGen, { code: "NO_SOURCE", message: "No online peer holds target codeHash" });
      return;
    }

    const primary = sources[job.attempt % sources.length];
    let remoteManifest;
    try {
      remoteManifest = await streams.fetchManifestFromPeer(job, primary);
    } catch (err) {
      if (job.cancelled) return;
      schedulePullRetry(job, myGen, err);
      return;
    }
    if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;

    const batchCheck = validateBatch(remoteManifest, []);
    if (!batchCheck.ok) {
      failPullJob(job, batchCheck.code, batchCheck.detail);
      return;
    }
    const manifestHash = await computeCodeHash(remoteManifest, cfg.sha256 ? cfg.hashBytes : null);
    if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;
    if (manifestHash !== job.target.codeHash) {
      schedulePullRetry(job, myGen, { code: "HASH_MISMATCH", message: "Remote manifest hash mismatch" });
      return;
    }

    const baseCodeHash = st.localCodeHash;
    const diff = diffManifests(st.localManifest, remoteManifest);
    const sizeByHash = new Map();
    for (const e of remoteManifest) {
      if (!sizeByHash.has(e.sha256)) sizeByHash.set(e.sha256, e.size);
    }

    const blobsByHash = new Map();
    const stillNeeded = [];
    for (const h of diff.need) {
      const cached = st.transferBlobCache.get(h);
      if (cached && cached.byteLength === sizeByHash.get(h)) {
        // Refresh LRU order on cache hit
        st.transferBlobCache.delete(h);
        st.transferBlobCache.set(h, cached);
        blobsByHash.set(h, cached);
        job.doneHashes.add(h);
      } else {
        stillNeeded.push(h);
      }
    }
    job.totalNeeded = diff.need.length;

    // Partition stillNeeded into batches respecting <= MAX_FILES_REQ_WANT hashes and <= 4 MiB total raw bytes
    const batches = [];
    let curBatch = [];
    let curBytes = 0;
    for (const h of stillNeeded) {
      const sz = sizeByHash.get(h) || 0;
      if (
        curBatch.length > 0 &&
        (curBatch.length >= MAX_FILES_REQ_WANT || curBytes + sz > MAX_FILES_REQ_BYTES)
      ) {
        batches.push(curBatch);
        curBatch = [];
        curBytes = 0;
      }
      curBatch.push(h);
      curBytes += sz;
    }
    if (curBatch.length > 0) batches.push(curBatch);

    if (batches.length > 0) {
      let nextIdx = 0;
      let attemptAborted = false;
      const attemptSids = new Set();
      const abortAttempt = () => {
        if (attemptAborted) return;
        attemptAborted = true;
        for (const sid of Array.from(attemptSids)) {
          const stream = job.openStreams.get(sid);
          if (!stream) continue;
          if (stream.timer) cfg.clearTimeoutFn(stream.timer);
          job.openStreams.delete(sid);
          streams.deleteInboundStream(sid);
          void ctx.serve
            .sendFrameToPeer(
              stream.peerId,
              MESH_MSG_TAG_CODE_FILES_REQ,
              sid,
              { flags: TC_FLAG_FINAL, header: { cancel: true } },
              { bulk: false }
            )
            .catch(() => {});
          stream.reject?.(new Error("ATTEMPT_ABORTED"));
        }
        attemptSids.clear();
      };
      const workerCount = Math.min(MAX_CONCURRENT_FILE_REQS, batches.length);
      const runWorker = async (workerSlot) => {
        while (!job.cancelled && !attemptAborted && nextIdx < batches.length) {
          const bIdx = nextIdx++;
          const want = batches[bIdx];
          const src = sources[(job.attempt + workerSlot + bIdx) % sources.length];
          try {
            const got = await streams.fetchFilesBatchFromPeer(job, src, want, sizeByHash, {
              onStreamOpen: (sid) => attemptSids.add(sid),
              onStreamClose: (sid) => attemptSids.delete(sid),
            });
            for (const [h, bytes] of got.entries()) {
              blobsByHash.set(h, bytes);
            }
          } catch (err) {
            abortAttempt();
            throw err;
          }
        }
      };
      try {
        await Promise.all(Array.from({ length: workerCount }, (_, i) => runWorker(i)));
      } catch (err) {
        abortAttempt();
        if (job.cancelled) return;
        schedulePullRetry(job, myGen, err);
        return;
      }
    }

    if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;

    // Resolve local copy / rename ops locally without wire transfer
    for (const op of diff.localCopyOps) {
      if (!blobsByHash.has(op.sha256)) {
        try {
          const bytes = toBytesOrEmpty(await st.vm.readFileBytes(op.fromPath));
          const digest = await cfg.hashBytes(bytes);
          if (digest !== op.sha256) {
            schedulePullRetry(job, myGen, { code: "LOCAL_READ_STALE", message: "Local file changed mid-sync" });
            return;
          }
          blobsByHash.set(op.sha256, bytes);
        } catch (err) {
          schedulePullRetry(job, myGen, err);
          return;
        }
      }
    }

    if (job.cancelled || st.destroyed || myGen !== st.engineGen || activePull !== job) return;

    const files = [];
    for (const p of diff.put) {
      const bytes = blobsByHash.get(p.sha256);
      if (!bytes) {
        schedulePullRetry(job, myGen, { code: "MISSING_BLOB", message: `Missing blob for ${p.path}` });
        return;
      }
      files.push({ path: p.path, sha256: p.sha256, size: bytes.byteLength, bytes });
    }

    // Clear activePull before enqueuing apply
    if (job.totalTimer) {
      cfg.clearTimeoutFn(job.totalTimer);
      job.totalTimer = null;
    }
    activePull = null;
    ctx.pullQueue.enqueueApply({
      tag: st.localTag,
      version: job.target,
      baseCodeHash,
      files,
      deleted: diff.deleted,
      postManifest: remoteManifest,
    });
  }

  function startPull(targetVersion, { preferredPeerId = null, sourceTagHint = null } = {}) {
    if (st.destroyed || !st.isSyncEnabledRole() || targetVersion.tag !== st.localTag) return;
    ctx.pullQueue.clearDeltaGraceTimer();
    if (st.localCodeHash && st.localCodeHash === targetVersion.codeHash) {
      cancelActivePull({ sendCancelFrames: true });
      st.tagCodeState.set(st.localTag, { ...targetVersion });
      st.lastAppliedCodeHash.set(st.localTag, targetVersion.codeHash);
      st.localSyncState = "idle";
      st.localSyncProgress = null;
      st.lastError = null;
      st.emitState();
      void ctx.serve.broadcastAnnounce();
      return;
    }
    if (activePull) {
      const cmp = compareCodeVersion(targetVersion, activePull.target);
      if (cmp <= 0) {
        return;
      }
      cancelActivePull({ sendCancelFrames: true });
    }

    const job = {
      target: { ...targetVersion },
      preferredPeerId,
      sourceTagHint,
      attempt: 0,
      cancelled: false,
      openStreams: new Map(),
      totalTimer: null,
      retryTimer: null,
      doneHashes: new Set(),
      totalNeeded: 0,
    };
    activePull = job;
    st.localSyncState = "syncing";
    st.localSyncProgress = { targetCodeHash: targetVersion.codeHash, pct: 0 };
    st.lastError = null;
    st.emitState();
    void ctx.serve.broadcastAnnounce();

    const myGen = st.engineGen;
    job.totalTimer = cfg.setTimeoutFn(() => {
      if (job.cancelled || myGen !== st.engineGen) return;
      failPullJob(job, "TRANSFER_TIMEOUT", "Transfer exceeded total time cap");
    }, cfg.transferTotalTimeoutMs);

    void runPullAttempt(job, myGen);
  }

  function handlePeerDisconnected(peerId) {
    if (!activePull) return;
    for (const [, stream] of Array.from(activePull.openStreams.entries())) {
      if (stream.peerId === peerId) {
        stream.reject?.(new Error("PEER_DISCONNECTED"));
      }
    }
  }

  return {
    hasActivePull,
    cancelActivePull,
    startPull,
    dispatchInboundStreamFrame: streams.dispatchInboundStreamFrame,
    handlePeerDisconnected,
    clearInboundStreams: streams.clearInboundStreams,
  };
}
