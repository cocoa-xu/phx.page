// ============================================================================
// Remote Batch Apply Execution, Incoming ANNOUNCE & 1-RTT DELTA Handlers
// ============================================================================
// Applies validated file batches inside the workspace mutex with loop
// suppression, processes incoming TAG_CODE_ANNOUNCE state advertisements,
// and executes the 1-RTT TAG_CODE_DELTA fast path with fallback to pull.

import { isPlainObject } from "../shared/bytes.js";
import {
  MAX_SYNC_FILE_BYTES,
  HEX64_RE,
  MAX_DELTA_OPS,
} from "./code_sync_constants.js";
import {
  toBytesOrEmpty,
  isSyncablePath,
  validateBatch,
  compareUtf8Bytes,
  compareCodeVersion,
  computeCodeHash,
  diffManifests,
  liveTagsOf,
  resolveEffectiveTag,
  parseVersionHeader,
  isVmNotReadyError,
} from "./code_sync_paths.js";

const PROTOCOL_MISMATCH_MESSAGE =
  "Cluster peer is running a newer sync version, reload this tab";

export function createCodeSyncApply(ctx) {
  const { st, cfg } = ctx;

  async function executeApplyBatch(batch) {
    if (st.destroyed || !st.vm || batch.tag !== st.localTag) return;

    // Pre-apply local flush so pending local saves receive their own codeEpoch first
    if (ctx.pullQueue.hasPendingLocalChanges()) {
      try {
        await ctx.pullQueue.flushLocal({ rescan: true });
      } catch (err) {
        st.log(`[code-sync] Pre-apply flush error (${err?.message || err})`);
      }
      if (st.destroyed || batch.tag !== st.localTag) return;
      const afterFlush = st.tagCodeState.get(st.localTag);
      if (afterFlush && compareCodeVersion(batch.version, afterFlush) < 0) {
        return;
      }
    }

    let shouldBroadcastAnnounce = false;
    let needsFreshPullVersion = null;
    let needsReevaluateAfterTagSwitch = false;

    await ctx.pullQueue.runExclusive("code_sync_apply", async () => {
      if (st.destroyed || batch.tag !== st.localTag) return;
      const curState = st.tagCodeState.get(st.localTag);
      if (curState && compareCodeVersion(batch.version, curState) < 0) {
        return;
      }

      if (st.localCodeHash && st.localCodeHash === batch.version.codeHash) {
        const latest = st.tagCodeState.get(batch.tag);
        if (!latest || compareCodeVersion(batch.version, latest) >= 0) {
          st.tagCodeState.set(batch.tag, { ...batch.version });
          st.persistedLocalTagStates.set(batch.tag, { ...batch.version });
        }
        st.lamport.set(batch.tag, Math.max(st.lamport.get(batch.tag) || 0, batch.version.codeEpoch));
        st.lastAppliedCodeHash.set(batch.tag, batch.version.codeHash);
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.persistSyncMetadata();
        st.emitState();
        shouldBroadcastAnnounce = true;
        return;
      }

      let applyFiles = batch.files;
      let applyDeleted = batch.deleted;

      // Verify diff base inside mutex so concurrent applies never leave stale files or wrong deletes
      if (batch.baseCodeHash !== undefined && batch.baseCodeHash !== st.localCodeHash) {
        const freshDiff = diffManifests(st.localManifest, batch.postManifest);
        const availableBlobs = new Map();
        for (const f of batch.files || []) {
          if (f && typeof f.sha256 === "string" && f.bytes instanceof Uint8Array) {
            availableBlobs.set(f.sha256, f.bytes);
          }
        }
        let allAvailable = true;
        for (const op of freshDiff.localCopyOps) {
          if (availableBlobs.has(op.sha256)) continue;
          const cached = st.transferBlobCache.get(op.sha256);
          if (cached && cached.byteLength === op.size) {
            availableBlobs.set(op.sha256, cached);
            continue;
          }
          if (typeof st.vm.readFileBytes === "function") {
            try {
              const bytes = toBytesOrEmpty(await st.vm.readFileBytes(op.fromPath));
              const digest = await cfg.hashBytes(bytes);
              if (digest === op.sha256 && bytes.byteLength === op.size) {
                availableBlobs.set(op.sha256, bytes);
                continue;
              }
            } catch {}
          }
          allAvailable = false;
          break;
        }
        if (allAvailable) {
          const recomputedFiles = [];
          for (const p of freshDiff.put) {
            let bytes = availableBlobs.get(p.sha256);
            if (!bytes) {
              const cached = st.transferBlobCache.get(p.sha256);
              if (cached && cached.byteLength === p.size) {
                bytes = cached;
                availableBlobs.set(p.sha256, cached);
              }
            }
            if (!bytes) {
              allAvailable = false;
              break;
            }
            recomputedFiles.push({ path: p.path, sha256: p.sha256, size: bytes.byteLength, bytes });
          }
          if (allAvailable) {
            applyFiles = recomputedFiles;
            applyDeleted = freshDiff.deleted;
          }
        }
        if (!allAvailable) {
          needsFreshPullVersion = batch.version;
          return;
        }
      }

      const check = validateBatch(applyFiles, applyDeleted);
      if (!check.ok) {
        st.localSyncState = "error";
        st.lastError = { code: check.code, detail: check.detail, atMs: cfg.now() };
        st.emitState();
        shouldBroadcastAnnounce = true;
        return;
      }

      for (const f of applyFiles) {
        const digest = await cfg.hashBytes(f.bytes);
        if (digest !== f.sha256) {
          st.localSyncState = "error";
          st.lastError = { code: "integrity", detail: `SHA-256 mismatch for ${f.path}`, atMs: cfg.now() };
          st.emitState();
          shouldBroadcastAnnounce = true;
          return;
        }
      }

      let applyRes = null;
      st.applyingRemoteCodeSync += 1;
      try {
        applyRes = await st.vm.applyRemoteCodeBatch({
          tag: batch.tag,
          version: { ...batch.version },
          files: applyFiles,
          deleted: applyDeleted,
        });
      } catch (err) {
        if (isVmNotReadyError(err)) {
          st.vmReadyDeferred = true;
          st.localSyncState = "idle";
          st.localSyncProgress = null;
          st.lastError = null;
          st.emitState();
          return;
        }
        st.localSyncState = "error";
        st.lastError = { code: "apply_failed", detail: String(err?.message || err), atMs: cfg.now() };
        st.emitState();
        shouldBroadcastAnnounce = true;
        return;
      } finally {
        st.applyingRemoteCodeSync = Math.max(0, st.applyingRemoteCodeSync - 1);
      }

      if (st.destroyed) return;

      // Never adopt state or announce applied:true when VM apply failed or aborted
      if (applyRes && (applyRes.ok === false || applyRes.aborted)) {
        if (applyRes.aborted) {
          st.localSyncState = "idle";
          st.localSyncProgress = null;
          st.emitState();
          return;
        }
        st.localSyncState = "error";
        st.lastError = {
          code: applyRes.code || "apply_failed",
          detail: String(applyRes.error || applyRes.detail || "Remote apply failed"),
          atMs: cfg.now(),
        };
        st.emitState();
        shouldBroadcastAnnounce = true;
        return;
      }

      // Disk now holds batch.postManifest even if localTag changed mid-apply
      st.localManifest = batch.postManifest.map((e) => ({ ...e }));
      st.localCodeHash = batch.version.codeHash;

      if (batch.tag !== st.localTag) {
        needsReevaluateAfterTagSwitch = true;
        st.emitState();
        return;
      }

      const latestTagState = st.tagCodeState.get(batch.tag);
      if (!latestTagState || compareCodeVersion(batch.version, latestTagState) >= 0) {
        st.tagCodeState.set(batch.tag, { ...batch.version });
        st.persistedLocalTagStates.set(batch.tag, { ...batch.version });
      }
      st.lamport.set(batch.tag, Math.max(st.lamport.get(batch.tag) || 0, batch.version.codeEpoch));
      st.lastAppliedCodeHash.set(batch.tag, batch.version.codeHash);
      st.localSyncProgress = null;
      if (applyRes && applyRes.postApply && applyRes.postApply.ok === false) {
        st.localSyncState = "error";
        st.lastError = {
          code: "post_apply_failed",
          detail: String(applyRes.postApply.error || applyRes.postApply.reason || "Post-apply step failed"),
          atMs: cfg.now(),
        };
      } else {
        st.localSyncState = "idle";
        st.lastError = null;
      }
      st.persistSyncMetadata();
      st.emitState();
      // Verbatim adoption emits ANNOUNCE only (zero TAG_CODE_DELTA)
      shouldBroadcastAnnounce = true;
    });

    if (st.destroyed) return;
    if (needsFreshPullVersion) {
      ctx.pullWorker.startPull(needsFreshPullVersion, {
        sourceTagHint: needsFreshPullVersion.lastRebaseFromTag || st.localTag,
      });
      return;
    }
    if (needsReevaluateAfterTagSwitch) {
      ctx.rebase.evaluateJoinDecision();
      return;
    }
    if (shouldBroadcastAnnounce) {
      await ctx.serve.broadcastAnnounce();
    }
    if (st.suppressedLocalChangeDuringApply && st.applyingRemoteCodeSync === 0 && !st.destroyed) {
      st.suppressedLocalChangeDuringApply = false;
      void ctx.pullQueue.flushLocal({ rescan: false }).catch((err) => {
        st.log(`[code-sync] Post-apply local flush failed (${err?.message || err})`);
      });
    }
  }

  async function handleAnnounce(peerId, peerRole, peerVariant, frame) {
    const rawCaps = frame?.header?.caps;
    const caps = Array.isArray(rawCaps)
      ? rawCaps.filter((c) => typeof c === "string")
      : [];
    if (caps.includes("crdt2") && !caps.includes("proto1")) {
      const info = {
        peerId,
        peerCaps: [...caps],
        message: PROTOCOL_MISMATCH_MESSAGE,
      };
      if (!st.protocolMismatchPeers) {
        st.protocolMismatchPeers = new Set();
      }
      const firstForPeer = !st.protocolMismatchPeers.has(peerId);
      st.protocolMismatchPeers.add(peerId);
      st.protocolMismatch = info;
      if (firstForPeer) {
        st.log(`[code-sync] Protocol mismatch from ${peerId} (caps ${caps.join(",")})`);
        try {
          cfg.onProtocolMismatch?.({
            peerId: info.peerId,
            peerCaps: [...info.peerCaps],
            message: info.message,
          });
        } catch {}
        st.emitState();
      }
      return;
    }

    const ver = parseVersionHeader(frame.header);
    if (!ver) return;

    // Enforce strict cross-tag isolation and reject unknown-tag floods
    const senderEffectiveTag = resolveEffectiveTag(
      { nodeId: peerId, variant: peerVariant },
      st.routingPolicy
    );
    if (ver.tag !== senderEffectiveTag) {
      st.log(
        `[code-sync] Dropped cross-tag ANNOUNCE from ${peerId} (claimed ${ver.tag}, effective ${senderEffectiveTag})`
      );
      return;
    }
    if (!st.getKnownValidTags().has(ver.tag)) {
      return;
    }

    // Reject unsigned rebaseEpoch above highest ML-DSA-87 verified rebaseEpoch for this tag
    const verifiedRebase = st.verifiedRebaseEpochByTag.get(ver.tag) || 0;
    if (ver.rebaseEpoch > verifiedRebase) {
      st.log(
        `[code-sync] Dropped unverified rebaseEpoch ${ver.rebaseEpoch} ANNOUNCE from ${peerId} on ${ver.tag} (verified ${verifiedRebase})`
      );
      return;
    }

    const prevAnn = st.peerAnnounces.get(peerId);
    const applied = Boolean(frame.header.applied);
    st.peerCaps.set(peerId, caps);
    st.peerAnnounces.set(peerId, {
      tag: ver.tag,
      v: {
        rebaseEpoch: ver.rebaseEpoch,
        codeEpoch: ver.codeEpoch,
        updatedByNodeId: ver.updatedByNodeId,
        codeHash: ver.codeHash,
      },
      baseCodeHash: ver.baseCodeHash,
      updatedAtMs: ver.updatedAtMs,
      lastRebaseFromTag: ver.lastRebaseFromTag,
      applied,
      lastAppliedHash: applied
        ? ver.codeHash
        : prevAnn && prevAnn.tag === ver.tag
          ? prevAnn.lastAppliedHash
          : null,
      fileCount: Number.isSafeInteger(frame.header.fileCount) ? frame.header.fileCount : 0,
      totalBytes: Number.isSafeInteger(frame.header.totalBytes) ? frame.header.totalBytes : 0,
      caps,
      syncing: isPlainObject(frame.header.syncing) ? frame.header.syncing : null,
      error: isPlainObject(frame.header.error) ? frame.header.error : null,
      receivedAtMs: cfg.now(),
    });

    st.lamport.set(ver.tag, Math.max(st.lamport.get(ver.tag) || 0, ver.codeEpoch));

    // If peer is behind a verified rebase on its tag, re-send cached signed rebase command
    if (ver.rebaseEpoch < verifiedRebase) {
      void ctx.rebase.sendCachedRebaseCmdToPeer(peerId, ver.tag).catch(() => {});
    }

    // Check join settle completion
    if (!st.joinSettled && st.joinSettleExpectedPeers.has(peerId)) {
      st.joinSettleReceivedPeers.add(peerId);
      if (st.joinSettleReceivedPeers.size >= st.joinSettleExpectedPeers.size) {
        ctx.rebase.completeJoinSettle();
      }
    }

    const cur = st.tagCodeState.get(ver.tag) || null;
    const cmp = compareCodeVersion(ver, cur);

    if (ver.tag !== st.localTag) {
      if (cmp > 0) {
        st.tagCodeState.set(ver.tag, ver);
      }
      if (st.waitingLiveUnknown && applied && ver.tag === liveTagsOf(st.routingPolicy).refLiveTag) {
        st.waitingLiveUnknown = false;
        ctx.rebase.evaluateJoinDecision();
      }
      st.emitState();
      return;
    }

    // Same tag as localTag
    if (!st.joinSettled) {
      // Wait for join settle to choose the highest applied version cleanly
      if (applied && cmp > 0) {
        st.tagCodeState.set(ver.tag, ver);
      }
      st.emitState();
      return;
    }

    if (cmp < 0) {
      if (cur && st.localCodeHash === cur.codeHash) {
        void ctx.serve.sendAnnounceToPeer(peerId);
      }
      st.emitState();
      return;
    }

    if (cmp > 0) {
      if (cur && cur.updatedByNodeId === cfg.selfNodeId && cur.codeHash !== ver.codeHash) {
        st.recordOrphan(st.localTag, cur, st.localManifest, "lww_superseded");
      }
      st.tagCodeState.set(st.localTag, ver);
      if (st.localCodeHash && st.localCodeHash === ver.codeHash) {
        ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
        st.lastAppliedCodeHash.set(st.localTag, ver.codeHash);
        st.persistedLocalTagStates.set(st.localTag, { ...ver });
        st.persistSyncMetadata();
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.emitState();
        void ctx.serve.broadcastAnnounce();
        return;
      }
      if (applied) {
        if (caps.includes("delta1") && cfg.deltaGraceMs > 0 && !ctx.pullWorker.hasActivePull()) {
          ctx.pullQueue.armDeltaGraceTimer(peerId);
        } else {
          ctx.pullWorker.startPull(ver, { preferredPeerId: peerId, sourceTagHint: st.localTag });
        }
      }
      st.emitState();
      return;
    }

    // cmp === 0
    if (
      cur &&
      st.localCodeHash !== cur.codeHash &&
      applied &&
      !ctx.pullWorker.hasActivePull() &&
      !ctx.pullQueue.isApplyPendingOrInFlightFor(cur.codeHash)
    ) {
      ctx.pullWorker.startPull(cur, { preferredPeerId: peerId, sourceTagHint: st.localTag });
    }
    st.emitState();
  }

  async function handleDelta(peerId, peerRole, peerVariant, frame) {
    const ver = parseVersionHeader(frame.header);
    if (!ver || ver.tag !== st.localTag) return;

    const senderEffectiveTag = resolveEffectiveTag(
      { nodeId: peerId, variant: peerVariant },
      st.routingPolicy
    );
    if (senderEffectiveTag !== ver.tag || ver.updatedByNodeId !== peerId) {
      return;
    }
    const verifiedRebase = st.verifiedRebaseEpochByTag.get(ver.tag) || 0;
    if (ver.rebaseEpoch > verifiedRebase) {
      return;
    }

    st.lamport.set(ver.tag, Math.max(st.lamport.get(ver.tag) || 0, ver.codeEpoch));
    const cur = st.tagCodeState.get(st.localTag) || null;
    const cmp = compareCodeVersion(ver, cur);
    if (cmp < 0) return;
    if (cmp === 0 && st.localCodeHash === ver.codeHash) return;

    ctx.pullQueue.clearDeltaGraceTimer();

    const fallbackToPull = () => {
      if (cmp > 0) {
        if (cur && cur.updatedByNodeId === cfg.selfNodeId && cur.codeHash !== ver.codeHash) {
          st.recordOrphan(st.localTag, cur, st.localManifest, "lww_superseded");
        }
        st.tagCodeState.set(st.localTag, ver);
      }
      // Make sure sender is known as a holder for fallback pull
      const prevAnn = st.peerAnnounces.get(peerId);
      if (!prevAnn || prevAnn.v?.codeHash !== ver.codeHash || !prevAnn.applied) {
        st.peerAnnounces.set(peerId, {
          tag: ver.tag,
          v: {
            rebaseEpoch: ver.rebaseEpoch,
            codeEpoch: ver.codeEpoch,
            updatedByNodeId: ver.updatedByNodeId,
            codeHash: ver.codeHash,
          },
          baseCodeHash: ver.baseCodeHash,
          updatedAtMs: ver.updatedAtMs,
          lastRebaseFromTag: ver.lastRebaseFromTag,
          applied: true,
          lastAppliedHash: ver.codeHash,
          fileCount: prevAnn?.fileCount || 0,
          totalBytes: prevAnn?.totalBytes || 0,
          caps: prevAnn?.caps || [],
          syncing: null,
          error: null,
          receivedAtMs: cfg.now(),
        });
      }
      ctx.pullWorker.startPull(ver, { preferredPeerId: peerId, sourceTagHint: st.localTag });
    };

    const prevCodeHash = frame.header.prevCodeHash;
    const ops = frame.header.ops;
    if (
      typeof prevCodeHash !== "string" ||
      !HEX64_RE.test(prevCodeHash) ||
      !st.localCodeHash ||
      st.localCodeHash !== prevCodeHash ||
      !Array.isArray(ops) ||
      ops.length === 0 ||
      ops.length > MAX_DELTA_OPS
    ) {
      fallbackToPull();
      return;
    }

    const nextManifestMap = new Map(st.localManifest.map((e) => [e.path, { ...e }]));
    const putFiles = [];
    const deleted = [];
    const touchedPaths = new Set();

    for (const op of ops) {
      if (!isPlainObject(op) || !isSyncablePath(op.path) || touchedPaths.has(op.path)) {
        fallbackToPull();
        return;
      }
      touchedPaths.add(op.path);
      if (op.op === "put") {
        if (
          typeof op.sha256 !== "string" ||
          !HEX64_RE.test(op.sha256) ||
          !Number.isSafeInteger(op.size) ||
          op.size < 0 ||
          op.size > MAX_SYNC_FILE_BYTES ||
          !Number.isSafeInteger(op.off) ||
          op.off < 0 ||
          op.off + op.size > frame.body.byteLength
        ) {
          fallbackToPull();
          return;
        }
        const bytes = frame.body.subarray(op.off, op.off + op.size).slice();
        const digest = await cfg.hashBytes(bytes);
        if (digest !== op.sha256) {
          fallbackToPull();
          return;
        }
        putFiles.push({ path: op.path, sha256: op.sha256, size: bytes.byteLength, bytes });
        nextManifestMap.set(op.path, { path: op.path, size: bytes.byteLength, sha256: op.sha256 });
      } else if (op.op === "del") {
        deleted.push(op.path);
        nextManifestMap.delete(op.path);
      } else {
        fallbackToPull();
        return;
      }
    }

    const postManifest = Array.from(nextManifestMap.values()).sort((a, b) =>
      compareUtf8Bytes(a.path, b.path)
    );
    const postCheck = validateBatch(postManifest, []);
    if (!postCheck.ok) {
      st.localSyncState = "error";
      st.lastError = { code: postCheck.code, detail: postCheck.detail, atMs: cfg.now() };
      st.emitState();
      void ctx.serve.broadcastAnnounce();
      return;
    }
    const postHash = await computeCodeHash(postManifest, cfg.sha256 ? cfg.hashBytes : null);
    if (postHash !== ver.codeHash) {
      fallbackToPull();
      return;
    }

    if (cmp > 0 && cur && cur.updatedByNodeId === cfg.selfNodeId && cur.codeHash !== ver.codeHash) {
      st.recordOrphan(st.localTag, cur, st.localManifest, "lww_superseded");
    }
    ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
    st.tagCodeState.set(st.localTag, ver);
    ctx.pullQueue.enqueueApply({
      tag: st.localTag,
      version: ver,
      baseCodeHash: prevCodeHash,
      files: putFiles,
      deleted,
      postManifest,
    });
  }

  return {
    executeApplyBatch,
    handleAnnounce,
    handleDelta,
  };
}
