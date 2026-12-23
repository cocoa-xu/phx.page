// Signed TAG_CODE_REBASE_CMD validation, epoch proof caching, replay, and
// controller-only cross-tag rebase execution for Stage B code sync.

import { isPlainObject } from "../shared/bytes.js";
import { jcsStringify } from "./core/jcs_and_ids.js";
import {
  isValidTag, TC_FLAG_FINAL, HEX64_RE, MAX_CODE_EPOCH, MAX_REBASE_EPOCH,
} from "./code_sync_constants.js";
import { toBytesOrEmpty, liveTagsOf, MAX_VERIFIED_REBASE_TAGS } from "./code_sync_paths.js";
import { encodeTagCodeFrame } from "./code_sync_codec.js";

export function createCodeSyncRebase({
  clusterId = "", selfNodeId = "", isController = false, expectedRootPubHash = "",
  initialRebaseEpoch = 0, initialVerifiedRebaseCmds = null, signRebaseCmd = null,
  verifyRebaseCmd = null, now = () => Date.now(), getRoutingPolicy = () => null,
  getLocalTag = () => "blue", getLocalCodeHash = () => null, getTagCodeState = () => null,
  getPersistedTagState = () => null, getMaxLamport = () => 0, getMemberViews = () => ({}),
  isPeerCrdt2 = () => false, isSyncEnabledRole = () => true, isDestroyed = () => false,
  sendRebaseFrame = null, broadcastRebaseFrame = null, flushLocalSource = null,
  onRebaseEpochAdvance = null, onVerifiedEpochAdvanced = null, onVerifiedRebaseApply = null,
  persistSyncMetadata = null, log = () => {},
} = {}) {
  const verifiedRebaseEpochByTag = new Map();
  const verifiedRebaseCmdByTag = new Map();
  const seenRebaseCmds = new Set();
  const replayedProofsToPeer = new Map();
  let controllerRebaseEpoch =
    Number.isSafeInteger(initialRebaseEpoch) && initialRebaseEpoch >= 0 && initialRebaseEpoch <= MAX_REBASE_EPOCH
      ? initialRebaseEpoch : 0;

  const pruneEpochMaps = () => {
    while (verifiedRebaseCmdByTag.size > MAX_VERIFIED_REBASE_TAGS) {
      verifiedRebaseCmdByTag.delete(verifiedRebaseCmdByTag.keys().next().value);
    }
    while (verifiedRebaseEpochByTag.size > MAX_VERIFIED_REBASE_TAGS) {
      verifiedRebaseEpochByTag.delete(verifiedRebaseEpochByTag.keys().next().value);
    }
  };

  function noteVerifiedEpoch(tag, epoch) {
    if (!isValidTag(tag) || !Number.isSafeInteger(epoch) || epoch < 1 || epoch > MAX_REBASE_EPOCH) return;
    if (epoch > (verifiedRebaseEpochByTag.get(tag) || 0)) {
      verifiedRebaseEpochByTag.set(tag, epoch);
      pruneEpochMaps();
    }
  }

  if (initialVerifiedRebaseCmds && typeof initialVerifiedRebaseCmds === "object") {
    const items = Array.isArray(initialVerifiedRebaseCmds)
      ? initialVerifiedRebaseCmds
      : initialVerifiedRebaseCmds instanceof Map
        ? Array.from(initialVerifiedRebaseCmds.values())
        : Object.values(initialVerifiedRebaseCmds);
    for (const item of items) {
      if (!isPlainObject(item) || !isPlainObject(item.payload) || !isValidTag(item.payload.targetTag)) continue;
      let sig;
      try { sig = toBytesOrEmpty(item.sigBytes).slice(); } catch { continue; }
      if (typeof verifyRebaseCmd === "function") {
        const check = verifyRebaseCmd(item.payload, sig, {
          expectedClusterId: clusterId, expectedRootPubHash, minRebaseEpoch: 0, nowMs: now(), allowExpired: true,
        });
        if (!check || !check.ok) continue;
      }
      const tTag = item.payload.targetTag, ep = item.payload.rebaseEpoch;
      if (!Number.isSafeInteger(ep) || ep < 1 || ep > MAX_REBASE_EPOCH) continue;
      if (ep >= (verifiedRebaseEpochByTag.get(tTag) || 0)) {
        verifiedRebaseEpochByTag.set(tTag, ep);
        verifiedRebaseCmdByTag.set(tTag, { payload: { ...item.payload }, sigBytes: sig });
      }
      seenRebaseCmds.add(`${tTag}|${ep}`);
      if (ep > controllerRebaseEpoch) controllerRebaseEpoch = ep;
    }
    pruneEpochMaps();
  }

  const getVerifiedRebaseEpoch = (tag) => (isValidTag(tag) ? verifiedRebaseEpochByTag.get(tag) || 0 : 0);

  function getVerifiedRebaseCmdsObj() {
    const out = {};
    for (const [t, item] of verifiedRebaseCmdByTag.entries()) {
      if (isValidTag(t) && item?.payload && item.sigBytes instanceof Uint8Array) {
        out[t] = { payload: { ...item.payload }, sigBytes: item.sigBytes };
      }
    }
    return out;
  }

  async function sendCachedRebaseCmdToPeer(peerId, targetTag) {
    if (isDestroyed() || !isSyncEnabledRole() || !isValidTag(targetTag) || !isPeerCrdt2(peerId)) return false;
    const cached = verifiedRebaseCmdByTag.get(targetTag);
    if (!cached?.payload || !(cached.sigBytes instanceof Uint8Array)) return false;
    const activeEpoch = Math.max(
      getTagCodeState(targetTag)?.rebaseEpoch || 0,
      getPersistedTagState(targetTag)?.rebaseEpoch || 0
    );
    if (liveTagsOf(getRoutingPolicy()).liveSet.has(targetTag) && activeEpoch < cached.payload.rebaseEpoch) {
      return false;
    }
    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL, rawJson: jcsStringify(cached.payload), body: cached.sigBytes, peerSupportsDeflate: false,
    });
    return isDestroyed() ? false : Boolean(await sendRebaseFrame?.(peerId, wireFrame));
  }

  async function replayProofsOnce(peerId) {
    if (isDestroyed() || !isPeerCrdt2(peerId)) return 0;
    let sent = replayedProofsToPeer.get(peerId);
    if (!sent) { sent = new Set(); replayedProofsToPeer.set(peerId, sent); }
    let count = 0;
    for (const [tTag, item] of verifiedRebaseCmdByTag.entries()) {
      const k = `${tTag}|${item.payload.rebaseEpoch}`;
      if (!sent.has(k) && await sendCachedRebaseCmdToPeer(peerId, tTag)) { sent.add(k); count += 1; }
    }
    return count;
  }

  const clearPeerProofs = (peerId) => { replayedProofsToPeer.delete(peerId); };

  async function handleRebaseCmd(peerId, frame) {
    if (typeof verifyRebaseCmd !== "function" || isDestroyed()) return;
    const payload = frame?.header, sigBytes = frame?.body, targetTag = payload?.targetTag;
    if (!isValidTag(targetTag)) return;

    const currentVerified = verifiedRebaseEpochByTag.get(targetTag) || 0;
    const incomingEpoch = payload?.rebaseEpoch;
    if (
      !Number.isSafeInteger(incomingEpoch) || incomingEpoch < 1 || incomingEpoch > MAX_REBASE_EPOCH ||
      !Number.isSafeInteger(payload?.targetCodeEpoch) || payload.targetCodeEpoch < 1 || payload.targetCodeEpoch > MAX_CODE_EPOCH
    ) return;
    if (incomingEpoch < currentVerified) return;
    if (incomingEpoch === currentVerified && verifiedRebaseCmdByTag.has(targetTag)) return;

    const nowMs = now();
    const minRebaseEpoch = incomingEpoch === currentVerified ? Math.max(0, currentVerified - 1) : currentVerified;
    const check = verifyRebaseCmd(payload, sigBytes, {
      expectedClusterId: clusterId, expectedRootPubHash, minRebaseEpoch, nowMs, allowExpired: true,
    });
    if (!check || !check.ok) {
      log(`[code-sync] Rejected TAG_CODE_REBASE_CMD from ${peerId} (${check?.error || "invalid"})`);
      return;
    }

    // Never allow a live-tag rebase command to poison an already-active live pool's verified epoch
    const isLiveTarget = liveTagsOf(getRoutingPolicy()).liveSet.has(targetTag);
    const curTagState = getTagCodeState(targetTag);
    if (isLiveTarget && curTagState && curTagState.rebaseEpoch < payload.rebaseEpoch) {
      log(`[code-sync] Rejected live-tag TAG_CODE_REBASE_CMD for active live tag ${targetTag}`);
      return;
    }

    const raisedVerified = payload.rebaseEpoch > currentVerified;
    const existingCached = verifiedRebaseCmdByTag.get(targetTag);
    verifiedRebaseEpochByTag.set(targetTag, Math.max(currentVerified, payload.rebaseEpoch));
    if (payload.rebaseEpoch >= (existingCached?.payload?.rebaseEpoch || 0)) {
      verifiedRebaseCmdByTag.set(targetTag, { payload: { ...payload }, sigBytes: toBytesOrEmpty(sigBytes).slice() });
    }
    if (payload.rebaseEpoch > controllerRebaseEpoch) controllerRebaseEpoch = payload.rebaseEpoch;
    pruneEpochMaps();
    onVerifiedEpochAdvanced?.(targetTag, payload.rebaseEpoch);
    persistSyncMetadata?.();

    const isExpired =
      Boolean(check.expired) || nowMs > payload.expiresAtMs + 120_000 || payload.issuedAtMs > nowMs + 120_000;
    const dedupKey = `${targetTag}|${payload.rebaseEpoch}`;
    const curTagRebaseEpoch = curTagState?.rebaseEpoch || 0;
    if (!raisedVerified || isLiveTarget || isExpired || seenRebaseCmds.has(dedupKey) || payload.rebaseEpoch <= curTagRebaseEpoch) {
      if (isLiveTarget) log(`[code-sync] Cached ML-DSA-87 epoch proof for live tag ${targetTag} without executing rebase`);
      return;
    }

    seenRebaseCmds.add(dedupKey);
    if (seenRebaseCmds.size > 512) seenRebaseCmds.delete(seenRebaseCmds.values().next().value);

    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL, rawJson: jcsStringify(payload), body: sigBytes, peerSupportsDeflate: false,
    });
    if (!isDestroyed()) void broadcastRebaseFrame?.(wireFrame, (pid) => pid !== peerId && isPeerCrdt2(pid));
    onVerifiedRebaseApply?.(payload);
  }

  async function syncTagFrom(targetTag, sourceTag) {
    if (isDestroyed() || !isController || typeof signRebaseCmd !== "function") {
      throw new Error("Only the cluster controller can rebase a tag");
    }
    if (!isValidTag(targetTag) || !isValidTag(sourceTag) || targetTag === sourceTag) {
      throw new Error("Invalid targetTag or sourceTag");
    }
    if (liveTagsOf(getRoutingPolicy()).liveSet.has(targetTag)) throw new Error("Cannot rebase a live tag");
    if (getLocalTag() === sourceTag && typeof flushLocalSource === "function") await flushLocalSource();

    const srcState = getTagCodeState(sourceTag);
    if (!srcState || !HEX64_RE.test(srcState.codeHash)) throw new Error("Source tag state is unavailable");
    const srcViews = getMemberViews()[sourceTag] || [];
    const hasHolder =
      (getLocalTag() === sourceTag && getLocalCodeHash() === srcState.codeHash) ||
      srcViews.some((v) => v.appliedCodeHash === srcState.codeHash);
    if (!hasHolder) throw new Error("Source tag has no reachable holder");
    if (!srcViews.every((v) => !v.error && !v.syncing && v.appliedCodeHash === srcState.codeHash)) {
      throw new Error("Source tag is not yet converged");
    }

    let maxObsRebase = controllerRebaseEpoch;
    for (const ep of verifiedRebaseEpochByTag.values()) if (ep > maxObsRebase) maxObsRebase = ep;
    if (maxObsRebase >= MAX_REBASE_EPOCH) throw new Error("Rebase epoch limit reached");
    controllerRebaseEpoch = maxObsRebase + 1;
    try { onRebaseEpochAdvance?.(controllerRebaseEpoch); } catch {}

    const nowMs = now();
    const targetCodeEpoch = Math.max(getMaxLamport(targetTag), srcState.codeEpoch) + 1;
    if (targetCodeEpoch > MAX_CODE_EPOCH) throw new Error("Target code epoch limit reached");

    const signed = signRebaseCmd({
      clusterId, targetTag, sourceTag, sourceCodeHash: srcState.codeHash,
      sourceCodeEpoch: srcState.codeEpoch, rebaseEpoch: controllerRebaseEpoch, targetCodeEpoch,
      controllerNodeId: selfNodeId, issuedAtMs: nowMs, expiresAtMs: nowMs + 600_000,
    });

    seenRebaseCmds.add(`${targetTag}|${signed.payload.rebaseEpoch}`);
    verifiedRebaseEpochByTag.set(targetTag, Math.max(verifiedRebaseEpochByTag.get(targetTag) || 0, signed.payload.rebaseEpoch));
    verifiedRebaseCmdByTag.set(targetTag, { payload: { ...signed.payload }, sigBytes: toBytesOrEmpty(signed.sigBytes).slice() });
    pruneEpochMaps();
    onVerifiedEpochAdvanced?.(targetTag, signed.payload.rebaseEpoch);
    persistSyncMetadata?.();

    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL, rawJson: signed.canonicalJson || jcsStringify(signed.payload),
      body: signed.sigBytes, peerSupportsDeflate: false,
    });
    await broadcastRebaseFrame?.(wireFrame, (pid) => isPeerCrdt2(pid));
    onVerifiedRebaseApply?.(signed.payload);
    return { payload: signed.payload, sigBytes: signed.sigBytes };
  }

  return {
    noteVerifiedEpoch, getVerifiedRebaseEpoch, getVerifiedRebaseCmdsObj,
    getControllerRebaseEpoch: () => controllerRebaseEpoch,
    sendCachedRebaseCmdToPeer, replayProofsOnce, clearPeerProofs, handleRebaseCmd, syncTagFrom,
  };
}
