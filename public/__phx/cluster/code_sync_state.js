// ============================================================================
// Code Sync Engine State Container, Hydration, Views & Snapshot Emitter
// ============================================================================
// Manages tag state maps, bounded LRU blob cache, orphan history, peer views,
// release status derivation, metadata persistence, and throttled state emission.

import { isPlainObject } from "../shared/bytes.js";
import {
  BUILTIN_TAGS,
  isValidTag,
  CODE_SYNC_ROLES,
  HEX64_RE,
  NODE_ID_SYNC_RE,
  MAX_CODE_EPOCH,
  MAX_REBASE_EPOCH,
} from "./code_sync_constants.js";
import {
  toBytesOrEmpty,
  deriveTagReleaseStatus,
  resolveEffectiveTag,
  MAX_ORPHANS_PER_TAG,
  MAX_BLOB_CACHE_BYTES,
  MAX_VERIFIED_REBASE_TAGS,
  STATE_EMIT_PROGRESS_INTERVAL_MS,
} from "./code_sync_paths.js";

export function createCodeSyncState(cfg, initOpts = {}) {
  const {
    clusterId,
    selfNodeId,
    selfRole,
    selfVariant,
    expectedRootPubHash,
    transport,
    verifyRebaseCmd,
    now,
    setTimeoutFn,
    clearTimeoutFn,
    onStateChange,
    onLog,
    onPersistTagCodeState,
  } = cfg;

  const {
    initialLocalTag = null,
    initialRoutingPolicy = null,
    initialVm = null,
    initialRebaseEpoch = 0,
    initialTagCodeState = null,
    initialVerifiedRebaseCmds = null,
  } = initOpts;

  const routingPolicy = initialRoutingPolicy;
  const localTag =
    initialLocalTag && isValidTag(initialLocalTag)
      ? initialLocalTag
      : resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);

  let transferBlobCacheBytes = 0;
  let lastStateEmitMs = 0;
  let progressEmitTimer = null;

  const st = {
    routingPolicy,
    localTag,
    vm: initialVm,
    destroyed: false,
    started: false,
    engineGen: 0,

    tagCodeState: new Map(),
    lamport: new Map(),
    peerAnnounces: new Map(),
    peerCaps: new Map(),
    mismatchSince: new Map(),
    tagCodeOrphans: new Map(),
    lastAppliedCodeHash: new Map(),
    seenRebaseCmds: new Set(),
    verifiedRebaseEpochByTag: new Map(),
    verifiedRebaseCmdByTag: new Map(),
    persistedLocalTagStates: new Map(),
    peerFrameChains: new Map(),
    transferBlobCache: new Map(),
    joinSettleExpectedPeers: new Set(),
    joinSettleReceivedPeers: new Set(),

    localManifest: [],
    localCodeHash: null,
    localSyncState: "idle",
    localSyncProgress: null,
    lastError: null,
    skippedOversize: [],
    applyingRemoteCodeSync: 0,
    suppressedLocalChangeDuringApply: false,
    pendingLocalFlushAfterSettle: false,
    tagSwitchFlushInFlight: false,
    pendingTagSwitchTarget: null,
    joinSettled: false,
    waitingLiveUnknown: false,
    vmReadyDeferred: false,
    vmReadyInFlight: false,
    controllerRebaseEpoch:
      Number.isSafeInteger(initialRebaseEpoch) &&
      initialRebaseEpoch >= 0 &&
      initialRebaseEpoch <= MAX_REBASE_EPOCH
        ? initialRebaseEpoch
        : 0,
  };

  // Hydrate persisted tag state and verified rebase commands cleanly
  if (initialTagCodeState && typeof initialTagCodeState === "object") {
    const entries =
      initialTagCodeState instanceof Map
        ? Array.from(initialTagCodeState.entries())
        : Object.entries(initialTagCodeState);
    for (const [tagKey, raw] of entries) {
      if (!isValidTag(tagKey) || !isPlainObject(raw)) continue;
      if (
        !Number.isSafeInteger(raw.rebaseEpoch) ||
        raw.rebaseEpoch < 0 ||
        raw.rebaseEpoch > MAX_REBASE_EPOCH ||
        !Number.isSafeInteger(raw.codeEpoch) ||
        raw.codeEpoch < 0 ||
        raw.codeEpoch > MAX_CODE_EPOCH ||
        typeof raw.codeHash !== "string" ||
        !HEX64_RE.test(raw.codeHash) ||
        typeof raw.updatedByNodeId !== "string" ||
        !NODE_ID_SYNC_RE.test(raw.updatedByNodeId)
      ) {
        continue;
      }
      const baseCodeHash =
        raw.baseCodeHash === null || raw.baseCodeHash === undefined
          ? null
          : typeof raw.baseCodeHash === "string" && HEX64_RE.test(raw.baseCodeHash)
            ? raw.baseCodeHash
            : null;
      const lastRebaseFromTag =
        typeof raw.lastRebaseFromTag === "string" && isValidTag(raw.lastRebaseFromTag)
          ? raw.lastRebaseFromTag
          : null;
      const sanitized = {
        tag: tagKey,
        rebaseEpoch: raw.rebaseEpoch,
        codeEpoch: raw.codeEpoch,
        codeHash: raw.codeHash,
        baseCodeHash,
        updatedByNodeId: raw.updatedByNodeId,
        updatedAtMs: Number.isSafeInteger(raw.updatedAtMs) && raw.updatedAtMs >= 0 ? raw.updatedAtMs : 0,
        lastRebaseFromTag,
      };
      st.persistedLocalTagStates.set(tagKey, sanitized);
      st.lamport.set(tagKey, Math.max(st.lamport.get(tagKey) || 0, sanitized.codeEpoch));
      if (sanitized.rebaseEpoch > 0) {
        st.verifiedRebaseEpochByTag.set(
          tagKey,
          Math.max(st.verifiedRebaseEpochByTag.get(tagKey) || 0, sanitized.rebaseEpoch)
        );
      }
    }
  }

  if (initialVerifiedRebaseCmds && typeof initialVerifiedRebaseCmds === "object") {
    const items = Array.isArray(initialVerifiedRebaseCmds)
      ? initialVerifiedRebaseCmds
      : initialVerifiedRebaseCmds instanceof Map
        ? Array.from(initialVerifiedRebaseCmds.values())
        : Object.values(initialVerifiedRebaseCmds);
    for (const item of items) {
      if (!isPlainObject(item) || !isPlainObject(item.payload)) continue;
      const tTag = item.payload.targetTag;
      if (!isValidTag(tTag)) continue;
      let sig;
      try {
        sig = toBytesOrEmpty(item.sigBytes).slice();
      } catch {
        continue;
      }
      if (typeof verifyRebaseCmd === "function") {
        const check = verifyRebaseCmd(item.payload, sig, {
          expectedClusterId: clusterId,
          expectedRootPubHash,
          minRebaseEpoch: 0,
          nowMs: now(),
          allowExpired: true,
        });
        if (!check || !check.ok) continue;
      }
      const ep = item.payload.rebaseEpoch;
      if (!Number.isSafeInteger(ep) || ep < 1 || ep > MAX_REBASE_EPOCH) continue;
      if (ep >= (st.verifiedRebaseEpochByTag.get(tTag) || 0)) {
        st.verifiedRebaseEpochByTag.set(tTag, ep);
        st.verifiedRebaseCmdByTag.set(tTag, { payload: { ...item.payload }, sigBytes: sig });
      }
      st.seenRebaseCmds.add(`${tTag}:${ep}`);
      if (ep > st.controllerRebaseEpoch) {
        st.controllerRebaseEpoch = ep;
      }
    }
  }

  function cacheVerifiedBlob(hash, bytes) {
    if (!HEX64_RE.test(hash) || !(bytes instanceof Uint8Array)) return;
    if (bytes.byteLength > MAX_BLOB_CACHE_BYTES) return;
    const prev = st.transferBlobCache.get(hash);
    if (prev) {
      transferBlobCacheBytes -= prev.byteLength;
      st.transferBlobCache.delete(hash);
    }
    while (
      transferBlobCacheBytes + bytes.byteLength > MAX_BLOB_CACHE_BYTES &&
      st.transferBlobCache.size > 0
    ) {
      const oldestKey = st.transferBlobCache.keys().next().value;
      const oldestVal = st.transferBlobCache.get(oldestKey);
      st.transferBlobCache.delete(oldestKey);
      transferBlobCacheBytes -= oldestVal.byteLength;
    }
    st.transferBlobCache.set(hash, bytes);
    transferBlobCacheBytes += bytes.byteLength;
  }

  function clearBlobCache() {
    st.transferBlobCache.clear();
    transferBlobCacheBytes = 0;
  }

  function log(line) {
    try {
      onLog?.(line);
    } catch {}
  }

  function isSyncEnabledRole() {
    return CODE_SYNC_ROLES.has(selfRole);
  }

  function getConnectedCodeSyncPeers() {
    if (!transport || typeof transport.getPeers !== "function") return [];
    const raw = transport.getPeers() || [];
    const out = [];
    for (const p of raw) {
      if (!p || typeof p.nodeId !== "string" || p.nodeId === selfNodeId) continue;
      if (!CODE_SYNC_ROLES.has(p.role)) continue;
      out.push({
        ...p,
        effectiveTag: resolveEffectiveTag(p, st.routingPolicy),
      });
    }
    return out;
  }

  function getKnownValidTags() {
    const known = new Set(BUILTIN_TAGS);
    if (isValidTag(st.localTag)) known.add(st.localTag);
    const p = isPlainObject(st.routingPolicy?.payload) ? st.routingPolicy.payload : st.routingPolicy;
    if (p && typeof p === "object") {
      if (isValidTag(p.activeVariant)) known.add(p.activeVariant);
      if (isPlainObject(p.weights)) {
        for (const t of Object.keys(p.weights)) {
          if (isValidTag(t)) known.add(t);
        }
      }
      if (isPlainObject(p.nodeSlots)) {
        for (const t of Object.values(p.nodeSlots)) {
          if (isValidTag(t)) known.add(t);
        }
      }
    }
    for (const peer of getConnectedCodeSyncPeers()) {
      if (isValidTag(peer.effectiveTag)) known.add(peer.effectiveTag);
    }
    return known;
  }

  function pruneUnknownTags() {
    const known = getKnownValidTags();
    for (const k of Array.from(st.tagCodeState.keys())) {
      if (!known.has(k)) st.tagCodeState.delete(k);
    }
    for (const k of Array.from(st.lamport.keys())) {
      if (!known.has(k)) st.lamport.delete(k);
    }
    for (const k of Array.from(st.tagCodeOrphans.keys())) {
      if (!known.has(k)) st.tagCodeOrphans.delete(k);
    }
    for (const k of Array.from(st.lastAppliedCodeHash.keys())) {
      if (!known.has(k)) st.lastAppliedCodeHash.delete(k);
    }
    while (st.verifiedRebaseCmdByTag.size > MAX_VERIFIED_REBASE_TAGS) {
      const oldest = st.verifiedRebaseCmdByTag.keys().next().value;
      st.verifiedRebaseCmdByTag.delete(oldest);
    }
    while (st.verifiedRebaseEpochByTag.size > MAX_VERIFIED_REBASE_TAGS) {
      const oldest = st.verifiedRebaseEpochByTag.keys().next().value;
      st.verifiedRebaseEpochByTag.delete(oldest);
    }
  }

  function persistSyncMetadata() {
    if (typeof onPersistTagCodeState !== "function") return;
    try {
      const tagStatesOut = {};
      for (const [t, state] of st.persistedLocalTagStates.entries()) {
        if (isValidTag(t) && state) tagStatesOut[t] = { ...state };
      }
      const cmdsOut = {};
      for (const [t, item] of st.verifiedRebaseCmdByTag.entries()) {
        if (isValidTag(t) && item && item.payload && item.sigBytes instanceof Uint8Array) {
          cmdsOut[t] = { payload: { ...item.payload }, sigBytes: item.sigBytes };
        }
      }
      onPersistTagCodeState({
        tagCodeState: tagStatesOut,
        verifiedRebaseCmds: cmdsOut,
      });
    } catch {}
  }

  function peerSupportsDeflate(peerId) {
    const caps = st.peerCaps.get(peerId);
    return Boolean(caps && caps.includes("deflate-raw"));
  }

  function recordOrphan(tag, state, manifestSnapshot, reason) {
    if (!tag || !state) return;
    let ring = st.tagCodeOrphans.get(tag);
    if (!ring) {
      ring = [];
      st.tagCodeOrphans.set(tag, ring);
    }
    ring.push({
      codeHash: state.codeHash,
      codeEpoch: state.codeEpoch,
      rebaseEpoch: state.rebaseEpoch,
      atMs: now(),
      reason,
      manifest: manifestSnapshot ? manifestSnapshot.map((e) => ({ ...e })) : [],
    });
    while (ring.length > MAX_ORPHANS_PER_TAG) {
      ring.shift();
    }
  }

  function buildTagCodeStateObj() {
    const out = {};
    for (const [tag, state] of st.tagCodeState.entries()) {
      out[tag] = { ...state };
    }
    return out;
  }

  function buildMemberViews() {
    const nowMs = now();
    const viewsByTag = {};
    const addView = (tag, view) => {
      if (!isValidTag(tag)) return;
      if (!Object.hasOwn(viewsByTag, tag)) viewsByTag[tag] = [];
      const state = st.tagCodeState.get(tag) || null;
      const key = `${tag}:${view.nodeId}`;
      const matches = Boolean(state && view.appliedCodeHash === state.codeHash);
      let msSince = null;
      if (!matches) {
        if (!st.mismatchSince.has(key)) {
          st.mismatchSince.set(key, nowMs);
        }
        msSince = st.mismatchSince.get(key);
      } else {
        st.mismatchSince.delete(key);
      }
      viewsByTag[tag].push({
        nodeId: view.nodeId,
        appliedCodeHash: view.appliedCodeHash,
        syncing: view.syncing ? { ...view.syncing } : null,
        error: view.error ? { ...view.error } : null,
        mismatchSinceMs: msSince,
      });
    };

    if (isSyncEnabledRole() && selfNodeId && isValidTag(st.localTag)) {
      const curState = st.tagCodeState.get(st.localTag);
      const selfSyncing =
        st.localSyncState === "syncing"
          ? st.localSyncProgress || { targetCodeHash: curState?.codeHash || "", pct: 0 }
          : null;
      addView(st.localTag, {
        nodeId: selfNodeId,
        appliedCodeHash: st.localCodeHash,
        syncing: selfSyncing,
        error: st.lastError,
      });
    }

    const activeKeys = new Set();
    if (isSyncEnabledRole() && selfNodeId && isValidTag(st.localTag)) {
      activeKeys.add(`${st.localTag}:${selfNodeId}`);
    }

    for (const p of getConnectedCodeSyncPeers()) {
      const pTag = p.effectiveTag;
      if (!isValidTag(pTag)) continue;
      activeKeys.add(`${pTag}:${p.nodeId}`);
      const ann = st.peerAnnounces.get(p.nodeId);
      if (ann && ann.tag === pTag) {
        addView(pTag, {
          nodeId: p.nodeId,
          appliedCodeHash: ann.applied ? ann.v.codeHash : ann.lastAppliedHash || null,
          syncing: ann.syncing || null,
          error: ann.error || null,
        });
      } else {
        addView(pTag, {
          nodeId: p.nodeId,
          appliedCodeHash: null,
          syncing: null,
          error: null,
        });
      }
    }

    for (const key of Array.from(st.mismatchSince.keys())) {
      if (!activeKeys.has(key)) st.mismatchSince.delete(key);
    }

    return viewsByTag;
  }

  function getTagReleaseStatus() {
    const nowMs = now();
    const stateObj = buildTagCodeStateObj();
    const memberViews = buildMemberViews();
    const out = {};
    for (const tag of Object.keys(memberViews)) {
      const status = deriveTagReleaseStatus(tag, {
        tagCodeState: stateObj,
        routingPolicy: st.routingPolicy,
        memberViews,
        nowMs,
      });
      if (status) out[tag] = status;
    }
    return out;
  }

  function getSnapshot() {
    const orphans = {};
    for (const [tag, list] of st.tagCodeOrphans.entries()) {
      orphans[tag] = list.map((x) => ({
        codeHash: x.codeHash,
        codeEpoch: x.codeEpoch,
        rebaseEpoch: x.rebaseEpoch,
        atMs: x.atMs,
        reason: x.reason,
        fileCount: Array.isArray(x.manifest) ? x.manifest.length : 0,
      }));
    }
    return {
      localTag: st.localTag,
      localCodeHash: st.localCodeHash,
      localSyncState: st.localSyncState,
      localSyncProgress: st.localSyncProgress ? { ...st.localSyncProgress } : null,
      lastError: st.lastError ? { ...st.lastError } : null,
      skippedOversize: st.skippedOversize.map((x) => ({ ...x })),
      tagCodeState: buildTagCodeStateObj(),
      tagReleaseStatus: getTagReleaseStatus(),
      tagCodeOrphans: orphans,
      controllerRebaseEpoch: st.controllerRebaseEpoch,
    };
  }

  function clearProgressEmitTimer() {
    if (progressEmitTimer) {
      clearTimeoutFn(progressEmitTimer);
      progressEmitTimer = null;
    }
  }

  function emitState({ progressTick = false } = {}) {
    if (st.destroyed) return;
    if (progressTick) {
      const elapsed = now() - lastStateEmitMs;
      if (elapsed < STATE_EMIT_PROGRESS_INTERVAL_MS) {
        if (!progressEmitTimer) {
          const delay = Math.max(10, STATE_EMIT_PROGRESS_INTERVAL_MS - elapsed);
          const myGen = st.engineGen;
          progressEmitTimer = setTimeoutFn(() => {
            progressEmitTimer = null;
            if (st.destroyed || myGen !== st.engineGen) return;
            lastStateEmitMs = now();
            try {
              onStateChange?.(getSnapshot());
            } catch {}
          }, delay);
        }
        return;
      }
    }
    clearProgressEmitTimer();
    lastStateEmitMs = now();
    try {
      onStateChange?.(getSnapshot());
    } catch {}
  }

  return Object.assign(st, {
    cacheVerifiedBlob,
    clearBlobCache,
    log,
    isSyncEnabledRole,
    getConnectedCodeSyncPeers,
    getKnownValidTags,
    pruneUnknownTags,
    persistSyncMetadata,
    peerSupportsDeflate,
    recordOrphan,
    buildTagCodeStateObj,
    buildMemberViews,
    getTagReleaseStatus,
    getSnapshot,
    clearProgressEmitTimer,
    emitState,
  });
}
