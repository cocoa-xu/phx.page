// ============================================================================
// Tag-Scoped Code Sync Engine Orchestrator
// ============================================================================
// Wires state, outbound serving, pull queue/mutex, chunked pull worker,
// apply/announce/delta handlers, and signed rebase/join-settle lifecycle.

import {
  CODE_SYNC_ROLES,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  LOCAL_DEBOUNCE_MS,
  LOCAL_MAX_WAIT_MS,
} from "./code_sync_constants.js";
import {
  toBytesOrEmpty,
  defaultSha256HexAsync,
  isVmNotReadyError,
} from "./code_sync_paths.js";
import { decodeTagCodeFrame } from "./code_sync_codec.js";
import { scanLocalManifestFromVm } from "./code_sync_scan.js";
import { createCodeSyncState } from "./code_sync_state.js";
import { createCodeSyncServe } from "./code_sync_serve.js";
import { createCodeSyncPullQueue } from "./code_sync_pull_queue.js";
import { createCodeSyncPullWorker } from "./code_sync_pull_worker.js";
import { createCodeSyncApply } from "./code_sync_apply.js";
import { createCodeSyncRebase } from "./code_sync_rebase.js";

export function createCodeSyncEngine({
  clusterId = "",
  selfNodeId = "",
  selfRole = "web",
  selfVariant = "blue",
  isController = selfRole === "control",
  localTag: initialLocalTag = null,
  routingPolicy: initialRoutingPolicy = null,
  expectedRootPubHash = "",
  transport = null,
  vm: initialVm = null,
  signRebaseCmd = null,
  verifyRebaseCmd = null,
  sha256 = null,
  compress = null,
  decompress = null,
  now = () => Date.now(),
  setTimeoutFn = (fn, ms) => {
    const t = setTimeout(fn, ms);
    t?.unref?.();
    return t;
  },
  clearTimeoutFn = (t) => clearTimeout(t),
  random = () => Math.random(),
  onStateChange = null,
  onLog = null,
  onProtocolMismatch = null,
  onRebaseEpochAdvance = null,
  onPersistTagCodeState = null,
  initialRebaseEpoch = 0,
  initialTagCodeState = null,
  initialVerifiedRebaseCmds = null,
  joinSettleMs = 3000,
  localDebounceMs = LOCAL_DEBOUNCE_MS,
  localMaxWaitMs = LOCAL_MAX_WAIT_MS,
  deltaGraceMs = 20,
  manifestFirstTimeoutMs = 5000,
  manifestIdleTimeoutMs = 2000,
  filesIdleTimeoutMs = 10_000,
  transferTotalTimeoutMs = 120_000,
  retryBaseMs = 500,
  retryCapMs = 8000,
  maxRetryAttempts = 5,
  heartbeatMs = 30_000,
} = {}) {
  const hashBytes = async (bytes) => {
    const arr = toBytesOrEmpty(bytes);
    if (typeof sha256 === "function") {
      return String(await sha256(arr)).toLowerCase();
    }
    return defaultSha256HexAsync(arr);
  };

  let st = null;

  function getProtocolMismatch() {
    const pm = st?.protocolMismatch;
    return pm
      ? {
          peerId: pm.peerId,
          peerCaps: [...pm.peerCaps],
          message: pm.message,
        }
      : null;
  }

  function getSnapshot() {
    return {
      ...st.getSnapshot(),
      protocolMismatch: getProtocolMismatch(),
    };
  }

  const cfg = {
    clusterId,
    selfNodeId,
    selfRole,
    selfVariant,
    isController,
    expectedRootPubHash,
    transport,
    signRebaseCmd,
    verifyRebaseCmd,
    sha256,
    hashBytes,
    compress,
    decompress,
    now,
    setTimeoutFn,
    clearTimeoutFn,
    random,
    onStateChange:
      typeof onStateChange === "function"
        ? (snap) => onStateChange({ ...snap, protocolMismatch: getProtocolMismatch() })
        : null,
    onLog,
    onProtocolMismatch,
    onRebaseEpochAdvance,
    onPersistTagCodeState,
    joinSettleMs,
    localDebounceMs,
    localMaxWaitMs,
    deltaGraceMs,
    manifestFirstTimeoutMs,
    manifestIdleTimeoutMs,
    filesIdleTimeoutMs,
    transferTotalTimeoutMs,
    retryBaseMs,
    retryCapMs,
    maxRetryAttempts,
    heartbeatMs,
  };

  st = createCodeSyncState(cfg, {
    initialLocalTag,
    initialRoutingPolicy,
    initialVm,
    initialRebaseEpoch,
    initialTagCodeState,
    initialVerifiedRebaseCmds,
  });
  st.protocolMismatch = null;
  st.protocolMismatchPeers = new Set();

  async function scanLocalManifest({ rescan = true } = {}) {
    const scan = await scanLocalManifestFromVm(st.vm, {
      rescan,
      fallbackManifest: st.localManifest,
      fallbackCodeHash: st.localCodeHash,
      fallbackSkippedOversize: st.skippedOversize,
      sha256,
      hashBytes,
    });
    st.skippedOversize = scan.skippedOversize;
    return scan;
  }

  let heartbeatTimer = null;

  const ctx = {
    st,
    cfg,
    scanLocalManifest,
    notifyVmReady: null,
    serve: null,
    pullQueue: null,
    pullWorker: null,
    apply: null,
    rebase: null,
  };

  ctx.serve = createCodeSyncServe(ctx);
  ctx.pullQueue = createCodeSyncPullQueue(ctx);
  ctx.pullWorker = createCodeSyncPullWorker(ctx);
  ctx.apply = createCodeSyncApply(ctx);
  ctx.rebase = createCodeSyncRebase(ctx);

  function scheduleHeartbeat() {
    if (heartbeatTimer) {
      clearTimeoutFn(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (
      st.destroyed ||
      !st.started ||
      !st.isSyncEnabledRole() ||
      !Number.isFinite(heartbeatMs) ||
      heartbeatMs <= 0
    ) {
      return;
    }
    const jitter = 0.8 + 0.4 * random();
    const delay = Math.max(50, Math.round(heartbeatMs * jitter));
    const myGen = st.engineGen;
    heartbeatTimer = setTimeoutFn(() => {
      heartbeatTimer = null;
      if (st.destroyed || myGen !== st.engineGen) return;
      void ctx.serve.broadcastAnnounce();
      scheduleHeartbeat();
    }, delay);
  }

  async function processIncomingFrame({
    peerId,
    peerRole,
    peerVariant = "blue",
    msgType,
    streamId,
    payload,
  } = {}) {
    if (st.destroyed || !st.isSyncEnabledRole()) return;
    if (!CODE_SYNC_ROLES.has(peerRole)) return;
    if (typeof peerId !== "string" || !peerId || peerId === selfNodeId) return;

    let frame;
    try {
      frame = await decodeTagCodeFrame(payload, { decompress });
    } catch (err) {
      st.log(`[code-sync] Dropped malformed frame from ${peerId} (${err?.message || err})`);
      if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ && streamId) {
        void ctx.serve.sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "BAD_FRAME");
      } else if (msgType === MESH_MSG_TAG_CODE_FILES_REQ && streamId) {
        void ctx.serve.sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_FRAME");
      }
      return;
    }

    if (st.destroyed) return;

    if (msgType === MESH_MSG_TAG_CODE_ANNOUNCE) {
      await ctx.apply.handleAnnounce(peerId, peerRole, peerVariant, frame);
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_DELTA) {
      await ctx.apply.handleDelta(peerId, peerRole, peerVariant, frame);
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ) {
      void ctx.serve.handleManifestReq(peerId, streamId, frame).catch((err) => {
        st.log(`[code-sync] Outbound manifest error for ${peerId} (${err?.message || err})`);
      });
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_FILES_REQ) {
      if (frame.header?.cancel === true) {
        ctx.serve.cancelOutboundStream(peerId, streamId);
        return;
      }
      void ctx.serve.handleFilesReq(peerId, streamId, frame).catch((err) => {
        st.log(`[code-sync] Outbound files error for ${peerId} (${err?.message || err})`);
      });
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_RES || msgType === MESH_MSG_TAG_CODE_FILES_CHUNK) {
      ctx.pullWorker.dispatchInboundStreamFrame(peerId, msgType, streamId, frame);
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_REBASE_CMD) {
      await ctx.rebase.handleRebaseCmd(peerId, frame);
    }
  }

  function handleIncomingFrame(ev = {}) {
    if (st.destroyed || !st.isSyncEnabledRole()) return Promise.resolve();
    const peerId = ev?.peerId;
    if (!CODE_SYNC_ROLES.has(ev?.peerRole)) return Promise.resolve();
    if (typeof peerId !== "string" || !peerId || peerId === selfNodeId) return Promise.resolve();

    const prev = st.peerFrameChains.get(peerId) || Promise.resolve();
    const next = prev
      .then(() => processIncomingFrame(ev))
      .catch((err) => {
        st.log(`[code-sync] Incoming frame handler error from ${peerId} (${err?.message || err})`);
      });
    st.peerFrameChains.set(peerId, next);
    next.finally(() => {
      if (st.peerFrameChains.get(peerId) === next) {
        st.peerFrameChains.delete(peerId);
      }
    });
    return next;
  }

  async function start() {
    if (st.destroyed || !st.isSyncEnabledRole()) return getSnapshot();
    st.started = true;
    st.engineGen += 1;

    if (st.vm) {
      try {
        const scan = await scanLocalManifest({ rescan: true });
        st.localManifest = scan.entries;
        st.localCodeHash = scan.codeHash;
        st.vmReadyDeferred = false;
      } catch (err) {
        if (isVmNotReadyError(err)) {
          st.vmReadyDeferred = true;
        } else {
          st.log(`[code-sync] Initial manifest scan deferred (${err?.message || err})`);
        }
      }
    }

    ctx.rebase.beginJoinSettle();
    if (st.joinSettled) {
      void ctx.serve.broadcastAnnounce();
    }
    scheduleHeartbeat();
    st.emitState();
    return getSnapshot();
  }

  async function notifyVmReady() {
    if (st.destroyed || !st.started || !st.isSyncEnabledRole() || !st.vm) return getSnapshot();
    if (st.vmReadyInFlight) return getSnapshot();
    if (st.localCodeHash !== null && !st.vmReadyDeferred) return getSnapshot();
    const myGen = st.engineGen;
    st.vmReadyInFlight = true;
    try {
      const scan = await scanLocalManifest({ rescan: true });
      if (st.destroyed || myGen !== st.engineGen) return getSnapshot();
      st.localManifest = scan.entries;
      st.localCodeHash = scan.codeHash;
      st.vmReadyDeferred = false;
    } catch (err) {
      if (isVmNotReadyError(err)) {
        st.vmReadyDeferred = true;
      } else {
        st.log(`[code-sync] VM-ready manifest scan deferred (${err?.message || err})`);
      }
      return getSnapshot();
    } finally {
      st.vmReadyInFlight = false;
    }
    if (st.destroyed || myGen !== st.engineGen) return getSnapshot();

    if (!st.joinSettled) {
      ctx.rebase.beginJoinSettle();
      if (st.joinSettled) {
        void ctx.serve.broadcastAnnounce();
      }
      st.emitState();
      return getSnapshot();
    }
    if (st.waitingLiveUnknown) {
      ctx.rebase.evaluateJoinDecision();
      return getSnapshot();
    }
    const target = st.tagCodeState.get(st.localTag);
    if (target) {
      if (st.localCodeHash === target.codeHash) {
        ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
        st.lastAppliedCodeHash.set(st.localTag, target.codeHash);
        st.persistedLocalTagStates.set(st.localTag, { ...target });
        st.persistSyncMetadata();
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.emitState();
        void ctx.serve.broadcastAnnounce();
      } else if (
        !ctx.pullWorker.hasActivePull() &&
        !ctx.pullQueue.isApplyPendingOrInFlightFor(target.codeHash)
      ) {
        ctx.pullWorker.startPull(target, { sourceTagHint: target.lastRebaseFromTag || st.localTag });
      }
      return getSnapshot();
    }
    ctx.rebase.evaluateJoinDecision();
    return getSnapshot();
  }

  ctx.notifyVmReady = notifyVmReady;

  function setVmAdapter(nextVm) {
    st.vm = nextVm || null;
    if (st.vm && st.started && !st.destroyed && (st.localCodeHash === null || st.vmReadyDeferred)) {
      void notifyVmReady();
    }
  }

  function handlePeerConnected(peerInfo) {
    if (st.destroyed || !st.isSyncEnabledRole()) return;
    if (!peerInfo || !CODE_SYNC_ROLES.has(peerInfo.role) || peerInfo.nodeId === selfNodeId) return;
    const peerId = peerInfo.nodeId;
    const cachedTags = Array.from(st.verifiedRebaseCmdByTag.keys());
    const replayAndAnnounce = async () => {
      for (const tTag of cachedTags) {
        await ctx.rebase.sendCachedRebaseCmdToPeer(peerId, tTag);
      }
      if (!st.destroyed && st.joinSettled && st.tagCodeState.has(st.localTag)) {
        await ctx.serve.sendAnnounceToPeer(peerId);
      }
    };
    if (cachedTags.length > 0 || (st.joinSettled && st.tagCodeState.has(st.localTag))) {
      void replayAndAnnounce().catch(() => {});
    }
    if (st.started && !st.joinSettled) {
      st.joinSettleExpectedPeers.add(peerId);
      ctx.rebase.armJoinSettleTimerIfMissing();
    }
    st.emitState();
  }

  function handlePeerDisconnected(peerId) {
    if (st.destroyed || !peerId) return;
    st.peerAnnounces.delete(peerId);
    st.peerCaps.delete(peerId);
    st.peerFrameChains.delete(peerId);
    ctx.serve.cancelPeerOutboundStreams(peerId);
    ctx.pullWorker.handlePeerDisconnected(peerId);
    if (!st.joinSettled && st.joinSettleExpectedPeers.has(peerId)) {
      st.joinSettleExpectedPeers.delete(peerId);
      st.joinSettleReceivedPeers.delete(peerId);
      if (st.joinSettleExpectedPeers.size === 0 && st.started) {
        ctx.rebase.completeJoinSettle();
      } else if (
        st.joinSettleExpectedPeers.size > 0 &&
        st.joinSettleReceivedPeers.size >= st.joinSettleExpectedPeers.size
      ) {
        ctx.rebase.completeJoinSettle();
      }
    }
    st.pruneUnknownTags();
    // Drop ephemeral ghost state for non-local tags that now have zero online members
    // so a future fresh joiner lazily forks the latest live tag cleanly without stale-epoch stall
    const activeNonLocalTags = new Set(st.getConnectedCodeSyncPeers().map((p) => p.effectiveTag));
    for (const tag of Array.from(st.tagCodeState.keys())) {
      if (tag !== st.localTag && !activeNonLocalTags.has(tag)) {
        st.tagCodeState.delete(tag);
      }
    }
    st.emitState();
  }

  async function rescanLocalManifestSilently() {
    if (st.destroyed || !st.started || !st.isSyncEnabledRole() || !st.vm) return false;
    const myGen = st.engineGen;
    try {
      const scan = await scanLocalManifest({ rescan: true });
      if (st.destroyed || myGen !== st.engineGen) return false;
      st.localManifest = scan.entries;
      st.localCodeHash = scan.codeHash;
      st.vmReadyDeferred = false;
      const target = st.tagCodeState.get(st.localTag);
      if (target && st.localCodeHash === target.codeHash) {
        ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
        st.lastAppliedCodeHash.set(st.localTag, target.codeHash);
        st.persistedLocalTagStates.set(st.localTag, { ...target });
        st.persistSyncMetadata();
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.emitState();
        void ctx.serve.broadcastAnnounce();
      }
      return true;
    } catch {
      return false;
    }
  }

  function retrySync() {
    if (st.destroyed || !st.isSyncEnabledRole()) return;
    st.lastError = null;
    st.localSyncState = "idle";
    st.localSyncProgress = null;
    const target = st.tagCodeState.get(st.localTag);
    if (target && st.localCodeHash !== target.codeHash) {
      ctx.pullWorker.startPull(target, { sourceTagHint: target.lastRebaseFromTag || st.localTag });
    } else if (!st.joinSettled || st.waitingLiveUnknown) {
      ctx.rebase.evaluateJoinDecision();
    } else {
      st.emitState();
      void ctx.serve.broadcastAnnounce();
    }
  }

  function destroy() {
    if (st.destroyed) return;
    st.destroyed = true;
    st.engineGen += 1;
    st.tagSwitchFlushInFlight = false;
    st.pendingTagSwitchTarget = null;
    ctx.pullQueue.resetTimersAndQueue();
    ctx.rebase.clearJoinSettleTimer();
    if (heartbeatTimer) {
      clearTimeoutFn(heartbeatTimer);
      heartbeatTimer = null;
    }
    st.clearProgressEmitTimer();
    ctx.pullWorker.cancelActivePull({ sendCancelFrames: false });
    ctx.serve.cancelAllOutboundStreams();
    ctx.pullWorker.clearInboundStreams();
    st.peerFrameChains.clear();
    st.protocolMismatchPeers.clear();
    st.clearBlobCache();
  }

  return {
    start,
    destroy,
    isStarted: () => st.started && !st.destroyed,
    setVmAdapter,
    notifyVmReady,
    rescanLocalManifestSilently,
    setLocalTag: ctx.rebase.setLocalTag,
    handleRoutingPolicyUpdate: ctx.rebase.handleRoutingPolicyUpdate,
    handlePeerConnected,
    handlePeerDisconnected,
    handleIncomingFrame,
    noteLocalChange: ctx.pullQueue.noteLocalChange,
    flushLocal: ctx.pullQueue.flushLocal,
    syncTagFrom: ctx.rebase.syncTagFrom,
    retrySync,
    getLocalTag: () => st.localTag,
    getLocalCodeHash: () => st.localCodeHash,
    getLocalManifest: () => st.localManifest.map((e) => ({ ...e })),
    getTagCodeState: st.buildTagCodeStateObj,
    getTagReleaseStatus: st.getTagReleaseStatus,
    getMemberViews: st.buildMemberViews,
    getSnapshot,
    getProtocolMismatch,
    isApplyingRemoteCodeSync: () => st.applyingRemoteCodeSync > 0,
  };
}
