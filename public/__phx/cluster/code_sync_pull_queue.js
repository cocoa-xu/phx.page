// ============================================================================
// Pull Queue, Apply Coalescing, Workspace Mutex, Debounce & Loop Suppression
// ============================================================================
// Coordinates serialized workspace exclusive execution, local change debounce
// and max-wait flushing, 1-RTT fast-path delta emission, delta grace timers,
// and latest-wins coalescing apply queue scheduling.

import { concatUint8Arrays } from "../shared/bytes.js";
import {
  EMPTY_CODE_HASH,
  TC_JSON_MAX,
  TC_BODY_MAX,
  TC_FLAG_FINAL,
  MESH_MSG_TAG_CODE_DELTA,
  MAX_CODE_EPOCH,
  MAX_DELTA_OPS,
} from "./code_sync_constants.js";
import {
  utf8Enc,
  toBytesOrEmpty,
  validateBatch,
  compareCodeVersion,
  diffManifests,
  isVmNotReadyError,
} from "./code_sync_paths.js";

export function createCodeSyncPullQueue(ctx) {
  const { st, cfg } = ctx;

  // Serialized workspace mutex fallback when vm.runExclusive is not injected
  let fallbackMutexChain = Promise.resolve();
  function runExclusive(kind, fn) {
    if (st.vm && typeof st.vm.runExclusive === "function") {
      return st.vm.runExclusive(kind, fn);
    }
    const run = fallbackMutexChain.then(
      () => fn(),
      () => fn()
    );
    fallbackMutexChain = run.catch(() => {});
    return run;
  }

  // Coalescing apply queue
  let pendingApply = null;
  let applyingVersion = null;
  let applyInFlight = false;

  // Local debounce timers
  const pendingLocalPaths = new Set();
  let localDebounceTimer = null;
  let localMaxWaitTimer = null;

  // Delta grace timer (avoids racing MANIFEST_REQ against imminent 1-RTT DELTA)
  let deltaGraceTimer = null;

  function isApplyPendingOrInFlightFor(codeHash) {
    if (!codeHash) return false;
    if (applyingVersion && applyingVersion.codeHash === codeHash) return true;
    if (pendingApply && pendingApply.version?.codeHash === codeHash) return true;
    return false;
  }

  function clearPendingApply() {
    pendingApply = null;
  }

  function clearLocalDebounceTimers() {
    if (localDebounceTimer) {
      cfg.clearTimeoutFn(localDebounceTimer);
      localDebounceTimer = null;
    }
    if (localMaxWaitTimer) {
      cfg.clearTimeoutFn(localMaxWaitTimer);
      localMaxWaitTimer = null;
    }
  }

  function clearPendingLocalPaths() {
    pendingLocalPaths.clear();
  }

  function hasPendingLocalChanges() {
    return (
      pendingLocalPaths.size > 0 ||
      Boolean(localDebounceTimer) ||
      Boolean(localMaxWaitTimer)
    );
  }

  function clearDeltaGraceTimer() {
    if (deltaGraceTimer) {
      cfg.clearTimeoutFn(deltaGraceTimer);
      deltaGraceTimer = null;
    }
  }

  function armDeltaGraceTimer(peerId) {
    clearDeltaGraceTimer();
    const myGen = st.engineGen;
    deltaGraceTimer = cfg.setTimeoutFn(() => {
      deltaGraceTimer = null;
      if (st.destroyed || myGen !== st.engineGen) return;
      const latest = st.tagCodeState.get(st.localTag);
      if (
        latest &&
        st.localCodeHash !== latest.codeHash &&
        !isApplyPendingOrInFlightFor(latest.codeHash)
      ) {
        ctx.pullWorker.startPull(latest, { preferredPeerId: peerId, sourceTagHint: st.localTag });
      }
    }, cfg.deltaGraceMs);
  }

  async function maybeSendFastPathDelta(prevManifest, nextManifest, prevCodeHash, nextState) {
    if (!st.vm || typeof st.vm.readFileBytes !== "function") return false;
    const sameTagPeers = st
      .getConnectedCodeSyncPeers()
      .filter((p) => p.effectiveTag === nextState.tag);
    if (sameTagPeers.length === 0) return false;

    const diff = diffManifests(prevManifest, nextManifest);
    const totalOps = diff.put.length + diff.deleted.length;
    if (totalOps === 0 || totalOps > MAX_DELTA_OPS) return false;

    let totalPutBytes = 0;
    for (const p of diff.put) {
      totalPutBytes += p.size || 0;
      if (totalPutBytes > TC_BODY_MAX) return false;
    }

    const ops = [];
    const bodyChunks = [];
    let offset = 0;
    for (const p of diff.put) {
      let bytes;
      try {
        bytes = toBytesOrEmpty(await st.vm.readFileBytes(p.path));
      } catch {
        return false;
      }
      if (bytes.byteLength !== p.size || offset + bytes.byteLength > TC_BODY_MAX) {
        return false;
      }
      const actualHash = await cfg.hashBytes(bytes);
      if (actualHash !== p.sha256) return false;
      ops.push({ op: "put", path: p.path, sha256: p.sha256, size: bytes.byteLength, off: offset });
      bodyChunks.push(bytes);
      offset += bytes.byteLength;
    }
    for (const delPath of diff.deleted) {
      ops.push({ op: "del", path: delPath });
    }

    const body = concatUint8Arrays(bodyChunks, offset);
    const header = {
      tag: nextState.tag,
      v: {
        rebaseEpoch: nextState.rebaseEpoch,
        codeEpoch: nextState.codeEpoch,
        updatedByNodeId: nextState.updatedByNodeId,
        codeHash: nextState.codeHash,
      },
      baseCodeHash: nextState.baseCodeHash ?? null,
      prevCodeHash,
      rawLen: body.byteLength,
      ops,
    };

    try {
      const jsonByteLen = utf8Enc.encode(JSON.stringify(header)).byteLength;
      if (jsonByteLen > TC_JSON_MAX) {
        return false;
      }
      await Promise.allSettled(
        sameTagPeers.map((peer) =>
          ctx.serve.sendFrameToPeer(
            peer.nodeId,
            MESH_MSG_TAG_CODE_DELTA,
            0,
            { flags: TC_FLAG_FINAL, header, body },
            { bulk: true, allowCompress: true }
          )
        )
      );
      return true;
    } catch {
      return false;
    }
  }

  function noteLocalChange(relPaths = []) {
    if (st.destroyed || !st.isSyncEnabledRole()) return;
    if (Array.isArray(relPaths)) {
      for (const p of relPaths) {
        if (typeof p === "string" && p) pendingLocalPaths.add(p);
      }
    }
    if (st.applyingRemoteCodeSync > 0) {
      st.suppressedLocalChangeDuringApply = true;
      return;
    }
    if (localDebounceTimer) {
      cfg.clearTimeoutFn(localDebounceTimer);
      localDebounceTimer = null;
    }
    if (!localMaxWaitTimer) {
      localMaxWaitTimer = cfg.setTimeoutFn(() => {
        localMaxWaitTimer = null;
        void flushLocal({ rescan: true }).catch((err) => {
          st.log(`[code-sync] Deferred local flush failed (${err?.message || err})`);
        });
      }, cfg.localMaxWaitMs);
    }
    localDebounceTimer = cfg.setTimeoutFn(() => {
      localDebounceTimer = null;
      void flushLocal({ rescan: false }).catch((err) => {
        st.log(`[code-sync] Debounced local flush failed (${err?.message || err})`);
      });
    }, cfg.localDebounceMs);
  }

  async function flushLocalInternal({ rescan = true } = {}) {
    if (st.destroyed || !st.isSyncEnabledRole() || !st.vm) return null;
    if (st.applyingRemoteCodeSync > 0) {
      st.suppressedLocalChangeDuringApply = true;
      return null;
    }
    if (st.waitingLiveUnknown) {
      return null;
    }
    if (st.vmReadyDeferred && st.tagCodeState.has(st.localTag)) {
      void ctx.notifyVmReady();
      return null;
    }
    if (st.started && !st.joinSettled && st.getConnectedCodeSyncPeers().length > 0) {
      st.pendingLocalFlushAfterSettle = true;
      return null;
    }

    const startTag = st.localTag;
    const prevManifest = st.localManifest;
    const prevLocalCodeHash = st.localCodeHash;
    let scan;
    try {
      scan = await ctx.scanLocalManifest({ rescan });
    } catch (err) {
      if (isVmNotReadyError(err)) {
        return null;
      }
      throw err;
    }
    if (st.destroyed || st.applyingRemoteCodeSync > 0 || st.localTag !== startTag) return null;

    if (st.started && !st.joinSettled) {
      if (st.getConnectedCodeSyncPeers().length > 0) {
        st.pendingLocalFlushAfterSettle = true;
        return null;
      }
      st.localManifest = scan.entries;
      st.localCodeHash = scan.codeHash;
      const persistedLone = st.persistedLocalTagStates.get(st.localTag) || null;
      if (
        persistedLone &&
        scan.codeHash !== EMPTY_CODE_HASH &&
        persistedLone.codeHash === scan.codeHash
      ) {
        st.joinSettled = true;
        st.tagCodeState.set(st.localTag, { ...persistedLone });
        st.lamport.set(st.localTag, Math.max(st.lamport.get(st.localTag) || 0, persistedLone.codeEpoch));
        if (persistedLone.rebaseEpoch > 0) {
          st.verifiedRebaseEpochByTag.set(
            st.localTag,
            Math.max(st.verifiedRebaseEpochByTag.get(st.localTag) || 0, persistedLone.rebaseEpoch)
          );
        }
        st.lastAppliedCodeHash.set(st.localTag, persistedLone.codeHash);
        st.emitState();
        return null;
      }
      if (cfg.isController) {
        st.joinSettled = true;
      } else {
        return null;
      }
    }

    const batchCheck = validateBatch(scan.entries, []);
    if (!batchCheck.ok) {
      st.localSyncState = "error";
      st.lastError = { code: batchCheck.code, detail: batchCheck.detail, atMs: cfg.now() };
      st.emitState();
      return { kind: "error" };
    }

    st.localManifest = scan.entries;
    st.localCodeHash = scan.codeHash;
    st.vmReadyDeferred = false;

    const cur = st.tagCodeState.get(st.localTag) || null;
    if (cur && prevLocalCodeHash !== cur.codeHash) {
      // Unconverged node (cold boot or pending pull) must never overwrite tag state with stale template disk
      if (scan.codeHash === cur.codeHash) {
        ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
        st.lastAppliedCodeHash.set(st.localTag, cur.codeHash);
        st.persistedLocalTagStates.set(st.localTag, { ...cur });
        st.persistSyncMetadata();
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.emitState();
        void ctx.serve.broadcastAnnounce();
      } else if (!ctx.pullWorker.hasActivePull() && !isApplyPendingOrInFlightFor(cur.codeHash)) {
        ctx.pullWorker.startPull(cur, { sourceTagHint: cur.lastRebaseFromTag || st.localTag });
      }
      return null;
    }
    if (
      cur &&
      (scan.codeHash === cur.codeHash || scan.codeHash === st.lastAppliedCodeHash.get(st.localTag))
    ) {
      return null;
    }

    const nextEpoch = Math.max(cur?.codeEpoch || 0, st.lamport.get(st.localTag) || 0) + 1;
    if (nextEpoch > MAX_CODE_EPOCH) {
      st.localSyncState = "error";
      st.lastError = { code: "limit:epoch", detail: "Code epoch limit exceeded", atMs: cfg.now() };
      st.emitState();
      return { kind: "error" };
    }
    st.lamport.set(st.localTag, nextEpoch);
    const prevHash = cur?.codeHash ?? EMPTY_CODE_HASH;
    const nextState = {
      tag: st.localTag,
      rebaseEpoch: cur?.rebaseEpoch ?? 0,
      codeEpoch: nextEpoch,
      codeHash: scan.codeHash,
      baseCodeHash: cur ? cur.baseCodeHash : null,
      updatedByNodeId: cfg.selfNodeId,
      updatedAtMs: cfg.now(),
      lastRebaseFromTag: cur?.lastRebaseFromTag ?? null,
    };

    st.tagCodeState.set(st.localTag, nextState);
    st.persistedLocalTagStates.set(st.localTag, { ...nextState });
    // Clear remote-apply echo guard on local commit so undo/revert commits cleanly
    st.lastAppliedCodeHash.delete(st.localTag);
    st.localSyncState = "idle";
    st.localSyncProgress = null;
    st.lastError = null;
    st.persistSyncMetadata();
    st.emitState();

    return {
      kind: "commit",
      prevManifest,
      nextManifest: scan.entries,
      prevHash,
      nextState,
    };
  }

  async function flushLocal({ rescan = true } = {}) {
    clearLocalDebounceTimers();
    pendingLocalPaths.clear();
    if (st.destroyed || !st.isSyncEnabledRole() || !st.vm) return null;
    const result = await runExclusive("code_sync_commit", () => flushLocalInternal({ rescan }));
    if (!result || st.destroyed) return null;
    if (result.kind === "error") {
      await ctx.serve.broadcastAnnounce();
      return null;
    }
    // Network sends run outside workspace mutex; DELTA precedes ANNOUNCE on ordered DC
    await maybeSendFastPathDelta(
      result.prevManifest,
      result.nextManifest,
      result.prevHash,
      result.nextState
    );
    await ctx.serve.broadcastAnnounce();
    return result.nextState;
  }

  function enqueueApply(batch) {
    if (st.destroyed || batch.tag !== st.localTag) return;
    if (pendingApply && compareCodeVersion(batch.version, pendingApply.version) <= 0) {
      return;
    }
    pendingApply = batch;
    if (applyInFlight) return;
    applyInFlight = true;
    void (async () => {
      try {
        while (pendingApply && !st.destroyed) {
          const next = pendingApply;
          pendingApply = null;
          applyingVersion = next.version;
          try {
            await ctx.apply.executeApplyBatch(next);
          } catch (err) {
            st.log(`[code-sync] Apply batch error (${err?.message || err})`);
            st.localSyncState = "error";
            st.lastError = {
              code: "apply_failed",
              detail: String(err?.message || err),
              atMs: cfg.now(),
            };
            st.emitState();
          } finally {
            applyingVersion = null;
          }
        }
      } finally {
        applyInFlight = false;
      }
    })();
  }

  function resetTimersAndQueue() {
    clearLocalDebounceTimers();
    clearPendingLocalPaths();
    clearDeltaGraceTimer();
    clearPendingApply();
  }

  return {
    runExclusive,
    isApplyPendingOrInFlightFor,
    clearPendingApply,
    clearLocalDebounceTimers,
    clearPendingLocalPaths,
    hasPendingLocalChanges,
    clearDeltaGraceTimer,
    armDeltaGraceTimer,
    noteLocalChange,
    flushLocal,
    enqueueApply,
    resetTimersAndQueue,
  };
}
