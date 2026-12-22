// ============================================================================
// Signed TAG_CODE_REBASE_CMD Validation, Epoch Proof, Execution & Reassignment
// ============================================================================
// Handles controller-only ML-DSA-87 signed cross-tag rebase commands, epoch
// proof caching/replay, and composes join/fork/tag-reassignment lifecycle.

import { jcsStringify } from "./core/jcs_and_ids.js";
import {
  isValidTag,
  TC_FLAG_FINAL,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  HEX64_RE,
  MAX_CODE_EPOCH,
  MAX_REBASE_EPOCH,
} from "./code_sync_constants.js";
import {
  toBytesOrEmpty,
  compareCodeVersion,
  liveTagsOf,
} from "./code_sync_paths.js";
import { encodeTagCodeFrame } from "./code_sync_codec.js";
import { createCodeSyncJoin } from "./code_sync_join.js";

export function createCodeSyncRebase(ctx) {
  const { st, cfg } = ctx;
  const join = createCodeSyncJoin(ctx);

  async function sendCachedRebaseCmdToPeer(peerId, targetTag) {
    if (st.destroyed || !st.isSyncEnabledRole() || !isValidTag(targetTag)) return false;
    const cached = st.verifiedRebaseCmdByTag.get(targetTag);
    if (!cached || !cached.payload || !(cached.sigBytes instanceof Uint8Array)) return false;
    const activeEpochForTag = Math.max(
      st.tagCodeState.get(targetTag)?.rebaseEpoch || 0,
      st.persistedLocalTagStates.get(targetTag)?.rebaseEpoch || 0
    );
    if (
      liveTagsOf(st.routingPolicy).liveSet.has(targetTag) &&
      activeEpochForTag < cached.payload.rebaseEpoch
    ) {
      return false;
    }
    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL,
      rawJson: jcsStringify(cached.payload),
      body: cached.sigBytes,
      peerSupportsDeflate: false,
    });
    if (st.destroyed) return false;
    return Boolean(
      await cfg.transport?.sendFrame?.(peerId, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wireFrame, {
        bulk: false,
      })
    );
  }

  function applyVerifiedRebaseCmd(payload) {
    if (!payload || !isValidTag(payload.targetTag)) return false;
    if (liveTagsOf(st.routingPolicy).liveSet.has(payload.targetTag)) {
      return false;
    }
    if (
      !Number.isSafeInteger(payload.rebaseEpoch) ||
      payload.rebaseEpoch < 1 ||
      payload.rebaseEpoch > MAX_REBASE_EPOCH ||
      !Number.isSafeInteger(payload.targetCodeEpoch) ||
      payload.targetCodeEpoch < 1 ||
      payload.targetCodeEpoch > MAX_CODE_EPOCH
    ) {
      return false;
    }

    const nextState = {
      tag: payload.targetTag,
      rebaseEpoch: payload.rebaseEpoch,
      codeEpoch: payload.targetCodeEpoch,
      codeHash: payload.sourceCodeHash,
      baseCodeHash: payload.sourceCodeHash,
      updatedByNodeId: payload.controllerNodeId,
      updatedAtMs: payload.issuedAtMs,
      lastRebaseFromTag: payload.sourceTag,
    };

    st.verifiedRebaseEpochByTag.set(
      payload.targetTag,
      Math.max(st.verifiedRebaseEpochByTag.get(payload.targetTag) || 0, payload.rebaseEpoch)
    );
    st.controllerRebaseEpoch = Math.max(st.controllerRebaseEpoch, payload.rebaseEpoch);

    const cur = st.tagCodeState.get(payload.targetTag) || null;
    if (cur && compareCodeVersion(nextState, cur) <= 0) {
      return false;
    }

    st.lamport.set(
      payload.targetTag,
      Math.max(st.lamport.get(payload.targetTag) || 0, payload.targetCodeEpoch)
    );
    st.tagCodeState.set(payload.targetTag, nextState);

    if (payload.targetTag === st.localTag) {
      if (cur && cur.updatedByNodeId === cfg.selfNodeId && cur.codeHash !== nextState.codeHash) {
        st.recordOrphan(st.localTag, cur, st.localManifest, "rebased");
      }
      if (st.localCodeHash && st.localCodeHash === nextState.codeHash) {
        ctx.pullWorker.cancelActivePull({ sendCancelFrames: true });
        st.lastAppliedCodeHash.set(st.localTag, nextState.codeHash);
        st.persistedLocalTagStates.set(st.localTag, { ...nextState });
        st.persistSyncMetadata();
        st.localSyncState = "idle";
        st.localSyncProgress = null;
        st.lastError = null;
        st.emitState();
        void ctx.serve.broadcastAnnounce();
      } else {
        ctx.pullWorker.startPull(nextState, { sourceTagHint: payload.sourceTag });
      }
    } else {
      st.emitState();
    }
    return true;
  }

  async function handleRebaseCmd(peerId, frame) {
    if (typeof cfg.verifyRebaseCmd !== "function") return;
    const payload = frame.header;
    const sigBytes = frame.body;
    const targetTag = payload?.targetTag;
    if (!isValidTag(targetTag)) return;

    const currentVerified = st.verifiedRebaseEpochByTag.get(targetTag) || 0;
    const incomingEpoch = payload?.rebaseEpoch;
    if (
      !Number.isSafeInteger(incomingEpoch) ||
      incomingEpoch < 1 ||
      incomingEpoch > MAX_REBASE_EPOCH ||
      !Number.isSafeInteger(payload?.targetCodeEpoch) ||
      payload.targetCodeEpoch < 1 ||
      payload.targetCodeEpoch > MAX_CODE_EPOCH
    ) {
      return;
    }
    if (incomingEpoch < currentVerified) {
      return;
    }
    if (incomingEpoch === currentVerified && st.verifiedRebaseCmdByTag.has(targetTag)) {
      return;
    }

    const nowMs = cfg.now();
    const minRebaseEpoch =
      incomingEpoch === currentVerified ? Math.max(0, currentVerified - 1) : currentVerified;
    const check = cfg.verifyRebaseCmd(payload, sigBytes, {
      expectedClusterId: cfg.clusterId,
      expectedRootPubHash: cfg.expectedRootPubHash,
      minRebaseEpoch,
      nowMs,
      allowExpired: true,
    });
    if (!check || !check.ok) {
      st.log(`[code-sync] Rejected TAG_CODE_REBASE_CMD from ${peerId} (${check?.error || "invalid"})`);
      return;
    }

    const raisedVerified = payload.rebaseEpoch > currentVerified;
    const existingCached = st.verifiedRebaseCmdByTag.get(targetTag);
    st.verifiedRebaseEpochByTag.set(
      payload.targetTag,
      Math.max(st.verifiedRebaseEpochByTag.get(payload.targetTag) || 0, payload.rebaseEpoch)
    );
    if (payload.rebaseEpoch >= (existingCached?.payload?.rebaseEpoch || 0)) {
      st.verifiedRebaseCmdByTag.set(payload.targetTag, {
        payload: { ...payload },
        sigBytes: toBytesOrEmpty(sigBytes).slice(),
      });
    }
    st.pruneUnknownTags();
    st.persistSyncMetadata();

    const isLiveTarget = liveTagsOf(st.routingPolicy).liveSet.has(targetTag);
    const isExpired =
      Boolean(check.expired) ||
      nowMs > payload.expiresAtMs + 120_000 ||
      payload.issuedAtMs > nowMs + 120_000;
    const dedupKey = `${payload.targetTag}:${payload.rebaseEpoch}`;
    const curTagRebaseEpoch = st.tagCodeState.get(targetTag)?.rebaseEpoch || 0;
    if (
      !raisedVerified ||
      isLiveTarget ||
      isExpired ||
      st.seenRebaseCmds.has(dedupKey) ||
      payload.rebaseEpoch <= curTagRebaseEpoch
    ) {
      if (isLiveTarget) {
        st.log(`[code-sync] Cached ML-DSA-87 epoch proof for live tag ${targetTag} without executing rebase`);
      }
      return;
    }

    st.seenRebaseCmds.add(dedupKey);
    if (st.seenRebaseCmds.size > 512) {
      const oldest = st.seenRebaseCmds.values().next().value;
      st.seenRebaseCmds.delete(oldest);
    }

    // Re-flood once to other connected code-sync peers
    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL,
      rawJson: jcsStringify(payload),
      body: sigBytes,
      peerSupportsDeflate: false,
    });
    if (!st.destroyed) {
      const filter = (pid) => pid !== peerId;
      if (cfg.transport && typeof cfg.transport.broadcastFrame === "function") {
        void cfg.transport.broadcastFrame(MESH_MSG_TAG_CODE_REBASE_CMD, wireFrame, {
          filter,
          bulk: false,
        });
      } else {
        for (const p of st.getConnectedCodeSyncPeers()) {
          if (filter(p.nodeId)) {
            void cfg.transport?.sendFrame?.(p.nodeId, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wireFrame, {
              bulk: false,
            });
          }
        }
      }
    }

    applyVerifiedRebaseCmd(payload);
  }

  async function syncTagFrom(targetTag, sourceTag) {
    if (st.destroyed || !cfg.isController || typeof cfg.signRebaseCmd !== "function") {
      throw new Error("Only the cluster controller can rebase a tag");
    }
    if (!isValidTag(targetTag) || !isValidTag(sourceTag) || targetTag === sourceTag) {
      throw new Error("Invalid targetTag or sourceTag");
    }
    const { liveSet } = liveTagsOf(st.routingPolicy);
    if (liveSet.has(targetTag)) {
      throw new Error("Cannot rebase a live tag");
    }

    if (st.localTag === sourceTag && st.vm) {
      await ctx.pullQueue.flushLocal({ rescan: true });
    }

    const srcState = st.tagCodeState.get(sourceTag);
    if (!srcState || !HEX64_RE.test(srcState.codeHash)) {
      throw new Error("Source tag state is unavailable");
    }

    const memberViews = st.buildMemberViews();
    const srcViews = memberViews[sourceTag] || [];
    const hasHolder =
      (st.localTag === sourceTag && st.localCodeHash === srcState.codeHash) ||
      srcViews.some((v) => v.appliedCodeHash === srcState.codeHash);
    if (!hasHolder) {
      throw new Error("Source tag has no reachable holder");
    }
    const srcConverged = srcViews.every(
      (v) => !v.error && !v.syncing && v.appliedCodeHash === srcState.codeHash
    );
    if (!srcConverged) {
      throw new Error("Source tag is not yet converged");
    }

    // Compute controllerRebaseEpoch strictly from trusted persisted/verified epochs
    let maxObsRebase = st.controllerRebaseEpoch;
    for (const ep of st.verifiedRebaseEpochByTag.values()) {
      if (ep > maxObsRebase) maxObsRebase = ep;
    }
    if (maxObsRebase >= MAX_REBASE_EPOCH) {
      throw new Error("Rebase epoch limit reached");
    }
    st.controllerRebaseEpoch = maxObsRebase + 1;
    try {
      cfg.onRebaseEpochAdvance?.(st.controllerRebaseEpoch);
    } catch {}

    const nowMs = cfg.now();
    const targetCodeEpoch = Math.max(st.lamport.get(targetTag) || 0, srcState.codeEpoch) + 1;
    if (targetCodeEpoch > MAX_CODE_EPOCH) {
      throw new Error("Target code epoch limit reached");
    }
    const signed = cfg.signRebaseCmd({
      clusterId: cfg.clusterId,
      targetTag,
      sourceTag,
      sourceCodeHash: srcState.codeHash,
      sourceCodeEpoch: srcState.codeEpoch,
      rebaseEpoch: st.controllerRebaseEpoch,
      targetCodeEpoch,
      controllerNodeId: cfg.selfNodeId,
      issuedAtMs: nowMs,
      expiresAtMs: nowMs + 600_000,
    });

    const dedupKey = `${targetTag}:${signed.payload.rebaseEpoch}`;
    st.seenRebaseCmds.add(dedupKey);
    st.verifiedRebaseEpochByTag.set(
      targetTag,
      Math.max(st.verifiedRebaseEpochByTag.get(targetTag) || 0, signed.payload.rebaseEpoch)
    );
    st.verifiedRebaseCmdByTag.set(targetTag, {
      payload: { ...signed.payload },
      sigBytes: toBytesOrEmpty(signed.sigBytes).slice(),
    });
    st.pruneUnknownTags();
    st.persistSyncMetadata();

    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL,
      rawJson: signed.canonicalJson || jcsStringify(signed.payload),
      body: signed.sigBytes,
      peerSupportsDeflate: false,
    });
    if (cfg.transport && typeof cfg.transport.broadcastFrame === "function") {
      await cfg.transport.broadcastFrame(MESH_MSG_TAG_CODE_REBASE_CMD, wireFrame, { bulk: false });
    } else {
      for (const p of st.getConnectedCodeSyncPeers()) {
        await cfg.transport?.sendFrame?.(p.nodeId, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wireFrame, {
          bulk: false,
        });
      }
    }

    applyVerifiedRebaseCmd(signed.payload);
    return { payload: signed.payload, sigBytes: signed.sigBytes };
  }

  return {
    sendCachedRebaseCmdToPeer,
    applyVerifiedRebaseCmd,
    handleRebaseCmd,
    syncTagFrom,
    ...join,
  };
}
