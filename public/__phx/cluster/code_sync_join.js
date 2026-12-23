// ============================================================================
// Join Settle, Fork/Clone Baseline & Local Tag Reassignment
// ============================================================================
// Implements cold-boot join settle, lazy fork/clone from the active live tag,
// lone standby staged-work preservation, and pending-edit-safe tag switching.

import {
  isValidTag,
  EMPTY_CODE_HASH,
} from "./code_sync_constants.js";
import {
  compareCodeVersion,
  liveTagsOf,
  resolveEffectiveTag,
} from "./code_sync_paths.js";

export function createCodeSyncJoin(ctx) {
  const { st, cfg } = ctx;

  let joinSettleTimer = null;

  function clearJoinSettleTimer() {
    if (joinSettleTimer) {
      cfg.clearTimeoutFn(joinSettleTimer);
      joinSettleTimer = null;
    }
  }

  function armJoinSettleTimerIfMissing() {
    if (joinSettleTimer) return;
    const myGen = st.engineGen;
    joinSettleTimer = cfg.setTimeoutFn(() => {
      joinSettleTimer = null;
      if (st.destroyed || myGen !== st.engineGen) return;
      completeJoinSettle();
    }, cfg.joinSettleMs);
  }

  function evaluateJoinDecision() {
    if (st.destroyed || !st.isSyncEnabledRole()) return;

    const peers = st.getConnectedCodeSyncPeers();
    // Find online peers holding localTag
    let bestSameTag = null;
    let bestSameTagPeerId = null;
    for (const p of peers) {
      if (p.effectiveTag !== st.localTag) continue;
      const ann = st.peerAnnounces.get(p.nodeId);
      if (!ann || ann.tag !== st.localTag || !ann.applied) continue;
      const ver = {
        tag: st.localTag,
        rebaseEpoch: ann.v.rebaseEpoch,
        codeEpoch: ann.v.codeEpoch,
        updatedByNodeId: ann.v.updatedByNodeId,
        codeHash: ann.v.codeHash,
        baseCodeHash: ann.baseCodeHash ?? null,
        updatedAtMs: ann.updatedAtMs || 0,
        lastRebaseFromTag: ann.lastRebaseFromTag ?? null,
      };
      if (!bestSameTag || compareCodeVersion(ver, bestSameTag) > 0) {
        bestSameTag = ver;
        bestSameTagPeerId = p.nodeId;
      }
    }

    if (bestSameTag) {
      st.waitingLiveUnknown = false;
      const cur = st.tagCodeState.get(st.localTag);
      const chosen = !cur || compareCodeVersion(bestSameTag, cur) >= 0 ? bestSameTag : cur;
      st.tagCodeState.set(st.localTag, chosen);
      st.lamport.set(st.localTag, Math.max(st.lamport.get(st.localTag) || 0, chosen.codeEpoch));
      if (st.localCodeHash && st.localCodeHash === chosen.codeHash) {
        st.lastAppliedCodeHash.set(st.localTag, chosen.codeHash);
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.emitState();
        void ctx.serve.broadcastAnnounce();
      } else {
        ctx.pullWorker.startPull(chosen, {
          preferredPeerId: bestSameTagPeerId,
          sourceTagHint: st.localTag,
        });
      }
      return;
    }

    // Empty tag (no online holder in localTag)
    const { refLiveTag } = liveTagsOf(st.routingPolicy);
    if (st.localTag === refLiveTag) {
      st.waitingLiveUnknown = false;
      const existing = st.tagCodeState.get(st.localTag);
      if (!existing && st.localCodeHash) {
        const ep = Math.max(1, (st.lamport.get(st.localTag) || 0) + 1);
        st.lamport.set(st.localTag, ep);
        const initState = {
          tag: st.localTag,
          rebaseEpoch: 0,
          codeEpoch: ep,
          codeHash: st.localCodeHash,
          baseCodeHash: null,
          updatedByNodeId: cfg.selfNodeId,
          updatedAtMs: cfg.now(),
          lastRebaseFromTag: null,
        };
        st.tagCodeState.set(st.localTag, initState);
        st.persistedLocalTagStates.set(st.localTag, { ...initState });
        st.persistSyncMetadata();
      }
      st.localSyncState = "idle";
      st.localSyncProgress = null;
      st.emitState();
      void ctx.serve.broadcastAnnounce();
      return;
    }

    // Standby tag with no other online peer
    let bestLive = null;
    let bestLivePeerId = null;
    for (const p of peers) {
      if (p.effectiveTag !== refLiveTag) continue;
      const ann = st.peerAnnounces.get(p.nodeId);
      if (!ann || ann.tag !== refLiveTag || !ann.applied) continue;
      const ver = {
        tag: refLiveTag,
        rebaseEpoch: ann.v.rebaseEpoch,
        codeEpoch: ann.v.codeEpoch,
        updatedByNodeId: ann.v.updatedByNodeId,
        codeHash: ann.v.codeHash,
        baseCodeHash: ann.baseCodeHash ?? null,
        updatedAtMs: ann.updatedAtMs || 0,
        lastRebaseFromTag: ann.lastRebaseFromTag ?? null,
      };
      if (!bestLive || compareCodeVersion(ver, bestLive) > 0) {
        bestLive = ver;
        bestLivePeerId = p.nodeId;
      }
    }

    // Preserve lone standby node's staged work on reload/reconnect when persisted state matches local disk
    const persistedStandby =
      st.persistedLocalTagStates.get(st.localTag) || st.tagCodeState.get(st.localTag) || null;
    if (
      persistedStandby &&
      st.localCodeHash &&
      st.localCodeHash !== EMPTY_CODE_HASH &&
      persistedStandby.codeHash === st.localCodeHash
    ) {
      st.waitingLiveUnknown = false;
      if (bestLive) {
        st.tagCodeState.set(refLiveTag, bestLive);
      }
      st.tagCodeState.set(st.localTag, { ...persistedStandby });
      st.lamport.set(st.localTag, Math.max(st.lamport.get(st.localTag) || 0, persistedStandby.codeEpoch));
      if (persistedStandby.rebaseEpoch > 0) {
        st.verifiedRebaseEpochByTag.set(
          st.localTag,
          Math.max(st.verifiedRebaseEpochByTag.get(st.localTag) || 0, persistedStandby.rebaseEpoch)
        );
      }
      st.lastAppliedCodeHash.set(st.localTag, persistedStandby.codeHash);
      st.localSyncState = "idle";
      st.localSyncProgress = null;
      st.lastError = null;
      st.emitState();
      void ctx.serve.broadcastAnnounce();
      return;
    }

    if (!bestLive) {
      // Never fork from EMPTY_CODE_HASH when refLiveTag state is unknown
      st.waitingLiveUnknown = true;
      st.emitState();
      return;
    }

    st.waitingLiveUnknown = false;
    st.tagCodeState.set(refLiveTag, bestLive);
    const prevLocalTagState = st.tagCodeState.get(st.localTag);
    const nextEpoch = Math.max(prevLocalTagState?.codeEpoch || 0, st.lamport.get(st.localTag) || 0) + 1;
    st.lamport.set(st.localTag, nextEpoch);
    const forkState = {
      tag: st.localTag,
      rebaseEpoch: prevLocalTagState?.rebaseEpoch ?? 0,
      codeEpoch: nextEpoch,
      codeHash: bestLive.codeHash,
      baseCodeHash: bestLive.codeHash,
      updatedByNodeId: cfg.selfNodeId,
      updatedAtMs: cfg.now(),
      lastRebaseFromTag: refLiveTag,
    };
    st.tagCodeState.set(st.localTag, forkState);

    if (st.localCodeHash && st.localCodeHash === forkState.codeHash) {
      st.lastAppliedCodeHash.set(st.localTag, forkState.codeHash);
      st.persistedLocalTagStates.set(st.localTag, { ...forkState });
      st.persistSyncMetadata();
      st.localSyncState = "idle";
      st.localSyncProgress = null;
      st.lastError = null;
      st.emitState();
      void ctx.serve.broadcastAnnounce();
    } else {
      ctx.pullWorker.startPull(forkState, {
        preferredPeerId: bestLivePeerId,
        sourceTagHint: refLiveTag,
      });
    }
  }

  function completeJoinSettle() {
    if (st.joinSettled || st.destroyed) return;
    st.joinSettled = true;
    clearJoinSettleTimer();
    st.joinSettleExpectedPeers.clear();
    st.joinSettleReceivedPeers.clear();
    evaluateJoinDecision();
    if (
      st.pendingLocalFlushAfterSettle &&
      !st.waitingLiveUnknown &&
      !st.vmReadyDeferred &&
      !ctx.pullWorker.hasActivePull() &&
      st.localSyncState === "idle" &&
      !st.destroyed
    ) {
      st.pendingLocalFlushAfterSettle = false;
      void ctx.pullQueue.flushLocal({ rescan: true }).catch((err) => {
        st.log(`[code-sync] Post-settle local flush failed (${err?.message || err})`);
      });
    }
  }

  function beginJoinSettle() {
    clearJoinSettleTimer();
    st.joinSettled = false;
    st.joinSettleExpectedPeers.clear();
    st.joinSettleReceivedPeers.clear();

    const peers = st.getConnectedCodeSyncPeers();
    if (peers.length === 0) {
      const topoPeerCount =
        typeof cfg.transport?.getTopologyPeerCount === "function"
          ? Number(cfg.transport.getTopologyPeerCount()) || 0
          : 0;
      if (topoPeerCount > 0) {
        armJoinSettleTimerIfMissing();
        return;
      }
      const persistedLone = st.persistedLocalTagStates.get(st.localTag) || null;
      if (
        persistedLone &&
        st.localCodeHash &&
        st.localCodeHash !== EMPTY_CODE_HASH &&
        persistedLone.codeHash === st.localCodeHash
      ) {
        st.joinSettled = true;
        st.tagCodeState.set(st.localTag, { ...persistedLone });
        st.lamport.set(st.localTag, Math.max(st.lamport.get(st.localTag) || 0, persistedLone.codeEpoch));
        st.lastAppliedCodeHash.set(st.localTag, persistedLone.codeHash);
        st.emitState();
        return;
      }
      if (cfg.isController && st.localCodeHash) {
        st.joinSettled = true;
        if (!st.tagCodeState.has(st.localTag)) {
          const ep = Math.max(1, (st.lamport.get(st.localTag) || 0) + 1);
          st.lamport.set(st.localTag, ep);
          const initState = {
            tag: st.localTag,
            rebaseEpoch: 0,
            codeEpoch: ep,
            codeHash: st.localCodeHash,
            baseCodeHash: null,
            updatedByNodeId: cfg.selfNodeId,
            updatedAtMs: cfg.now(),
            lastRebaseFromTag: null,
          };
          st.tagCodeState.set(st.localTag, initState);
          st.persistedLocalTagStates.set(st.localTag, { ...initState });
          st.persistSyncMetadata();
        }
        st.emitState();
      }
      return;
    }

    for (const p of peers) {
      st.joinSettleExpectedPeers.add(p.nodeId);
      if (st.peerAnnounces.has(p.nodeId)) {
        st.joinSettleReceivedPeers.add(p.nodeId);
      }
    }
    if (st.joinSettleReceivedPeers.size >= st.joinSettleExpectedPeers.size) {
      completeJoinSettle();
      return;
    }
    armJoinSettleTimerIfMissing();
  }

  function finishLocalTagSwitch(nextTag) {
    if (st.destroyed || !isValidTag(nextTag) || nextTag === st.localTag) return;
    ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
    ctx.pullQueue.resetTimersAndQueue();
    st.waitingLiveUnknown = false;
    st.localTag = nextTag;
    st.localSyncState = "idle";
    st.localSyncProgress = null;
    st.lastError = null;
    st.pruneUnknownTags();
    if (st.started) {
      beginJoinSettle();
    }
    st.emitState();
  }

  function setLocalTag(nextTag) {
    if (st.destroyed || !isValidTag(nextTag)) return false;
    if (st.tagSwitchFlushInFlight) {
      if (nextTag === st.pendingTagSwitchTarget) return false;
      st.pendingTagSwitchTarget = nextTag;
      return true;
    }
    if (nextTag === st.localTag) return false;
    if (ctx.pullQueue.hasPendingLocalChanges() && st.vm) {
      const oldTag = st.localTag;
      const prevState = st.tagCodeState.get(oldTag);
      if (prevState) {
        st.recordOrphan(oldTag, prevState, st.localManifest, "tag_switch_pending");
      }
      st.tagSwitchFlushInFlight = true;
      st.pendingTagSwitchTarget = nextTag;
      void ctx.pullQueue
        .flushLocal({ rescan: true })
        .catch(() => {})
        .finally(() => {
          const targetTag = st.pendingTagSwitchTarget;
          st.tagSwitchFlushInFlight = false;
          st.pendingTagSwitchTarget = null;
          if (!st.destroyed && isValidTag(targetTag) && targetTag !== st.localTag && st.localTag === oldTag) {
            finishLocalTagSwitch(targetTag);
          }
        });
      return true;
    }
    finishLocalTagSwitch(nextTag);
    return true;
  }

  function handleRoutingPolicyUpdate(nextPolicy) {
    st.routingPolicy = nextPolicy;
    st.pruneUnknownTags();
    const nextTag = resolveEffectiveTag(
      { nodeId: cfg.selfNodeId, variant: cfg.selfVariant },
      st.routingPolicy
    );
    const effectiveCurrentTag =
      st.tagSwitchFlushInFlight && st.pendingTagSwitchTarget ? st.pendingTagSwitchTarget : st.localTag;
    if (isValidTag(nextTag) && nextTag !== effectiveCurrentTag) {
      setLocalTag(nextTag);
      return;
    }
    if (st.waitingLiveUnknown) {
      evaluateJoinDecision();
    }
    st.emitState();
  }

  return {
    clearJoinSettleTimer,
    armJoinSettleTimerIfMissing,
    evaluateJoinDecision,
    completeJoinSettle,
    beginJoinSettle,
    setLocalTag,
    handleRoutingPolicyUpdate,
  };
}
