// Slim Stage B Tag-Scoped Code Sync Engine Orchestrator
// Composes manifest_sync, blob_fetch, crdt_buffer_sync, code_sync_rebase,
// code_sync_scan, and code_sync_paths with strict crdt2 version gating.

import {
  isValidTag, CODE_SYNC_ROLES, EMPTY_CODE_HASH, TC_JSON_MAX, TC_BODY_MAX, TC_FLAG_FINAL,
  MESH_MSG_TAG_CODE_ANNOUNCE, MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES, MESH_MSG_TAG_CODE_FILES_REQ, MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD, MESH_MSG_TAG_CODE_CRDT, LOCAL_DEBOUNCE_MS, LOCAL_MAX_WAIT_MS,
  HEX64_RE, NODE_ID_SYNC_RE, MAX_CODE_EPOCH,
} from "./code_sync_constants.js";
import {
  utf8Enc, utf8Dec, toBytesOrEmpty, sha256HexSync, defaultSha256HexAsync, isSyncablePath,
  validateBatch, compareUtf8Bytes, compareCodeVersion, computeCodeHash, liveTagsOf,
  deriveTagReleaseStatus, resolveEffectiveTag, isVmNotReadyError, MAX_ORPHANS_PER_TAG,
} from "./code_sync_paths.js";
import { encodeTagCodeFrame, decodeTagCodeFrame } from "./code_sync_codec.js";
import {
  scanLocalManifestFromVm, hydratePersistedTagStates, createBoundedBlobCache, entriesToRegister,
  registerToEntries, maxLamportOf, getKnownValidTags, buildCodeSyncMemberViews,
  parsePeerAnnounceHeader, computeLocalRegisterChanges, encodeRegisterManifestFrames,
  assembleRegisterManifestChunk, wrapCrdtBufferHandle, computeDirtyOpenCountByTag,
  pickBestPeerForTag, buildAnnounceHeaderObj, fetchMissingBlobsFromPeers,
  resolveAndApplyDiskBatch, restampLiveRegisterEntries, buildTagStateFromAnnounce,
  buildEngineSnapshotObj, pushOrphanRecord,
} from "./code_sync_scan.js";
import { CRDT2_CAP, mergeRegisterEntries, computeManifestDigest, createManifestSync } from "./manifest_sync.js";
import { createBlobFetch } from "./blob_fetch.js";
import { normalizeCrlf, createCrdtBufferSync } from "./crdt_buffer_sync.js";
import { createCodeSyncRebase } from "./code_sync_rebase.js";

const BULK_TYPES = new Set([MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_MANIFEST_RES, MESH_MSG_TAG_CODE_FILES_CHUNK]);
const defTimer = (fn, ms) => { const t = setTimeout(fn, ms); t?.unref?.(); return t; };
const defInterval = (fn, ms) => { const t = setInterval(fn, ms); t?.unref?.(); return t; };

export function createCodeSyncEngine(cfg = {}) {
  const clusterId = cfg.clusterId || "", selfNodeId = cfg.selfNodeId || "", selfRole = cfg.selfRole || "web";
  const selfVariant = cfg.selfVariant || "blue", isController = cfg.isController ?? selfRole === "control";
  const transport = cfg.transport || null, sha256 = cfg.sha256 || null, compress = cfg.compress || null, decompress = cfg.decompress || null;
  const now = cfg.now || (() => Date.now()), random = cfg.random || (() => Math.random());
  const setTimeoutFn = cfg.setTimeoutFn || defTimer, clearTimeoutFn = cfg.clearTimeoutFn || ((t) => clearTimeout(t));
  const setIntervalFn = cfg.setIntervalFn || defInterval, clearIntervalFn = cfg.clearIntervalFn || ((t) => clearInterval(t));
  const joinSettleMs = cfg.joinSettleMs ?? 3000, localDebounceMs = cfg.localDebounceMs ?? LOCAL_DEBOUNCE_MS;
  const localMaxWaitMs = cfg.localMaxWaitMs ?? LOCAL_MAX_WAIT_MS, heartbeatMs = cfg.heartbeatMs ?? 30_000;
  const hashBytes = async (b) => { const a = toBytesOrEmpty(b); return typeof sha256 === "function" ? String(await sha256(a)).toLowerCase() : defaultSha256HexAsync(a); };
  const log = (line) => { try { cfg.onLog?.(line); } catch {} };
  const isSyncEnabledRole = () => CODE_SYNC_ROLES.has(selfRole);

  let routingPolicy = cfg.routingPolicy ?? null, vm = cfg.vm ?? null, destroyed = false, started = false, engineGen = 0;
  let localTag = cfg.localTag && isValidTag(cfg.localTag) ? cfg.localTag : resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);
  let localManifest = [], localCodeHash = null, skippedOversize = [], localSyncState = "idle", localSyncProgress = null, lastError = null;
  let applyingRemoteCodeSync = 0, suppressedLocalChangeDuringApply = false, pendingLocalFlushAfterSettle = false;
  let tagSwitchFlushInFlight = false, pendingTagSwitchTarget = null, joinSettled = false, waitingLiveUnknown = false;
  let vmReadyDeferred = false, vmReadyInFlight = false, joinSettleTimer = null, heartbeatTimer = null;
  let localDebounceTimer = null, localMaxWaitTimer = null, syncDiskQueued = false, syncDiskInFlight = false;
  let syncDiskSourceHint = null, activeFetchAbort = null, protocolMismatch = null, fallbackMutexChain = Promise.resolve(), pendingCrossTagPull = null;

  const tagMeta = new Map(), peerAnnounces = new Map(), lastAppliedCodeHash = new Map(), mismatchSince = new Map();
  const tagCodeOrphans = new Map(), peerFrameChains = new Map(), pendingLocalPaths = new Set();
  const joinExpected = new Set(), joinReceived = new Set(), crossTagStreams = new Map(), blobCache = createBoundedBlobCache();

  const getConnectedPeers = () => (transport?.getPeers?.() || [])
    .filter((p) => p && typeof p.nodeId === "string" && p.nodeId !== selfNodeId && CODE_SYNC_ROLES.has(p.role))
    .map((p) => ({ ...p, effectiveTag: resolveEffectiveTag(p, routingPolicy) }));
  const pruneUnknownTags = () => {
    const known = getKnownValidTags(localTag, routingPolicy, getConnectedPeers());
    for (const m of [tagMeta, tagCodeOrphans, lastAppliedCodeHash]) for (const k of Array.from(m.keys())) if (!known.has(k)) m.delete(k);
  };
  const runExclusive = (kind, fn) => {
    if (vm?.runExclusive) return vm.runExclusive(kind, fn);
    const run = fallbackMutexChain.then(() => fn(), () => fn());
    fallbackMutexChain = run.catch(() => {}); return run;
  };
  const scanLocal = (rescan) => scanLocalManifestFromVm(vm, { rescan, fallbackManifest: localManifest, fallbackCodeHash: localCodeHash, fallbackSkippedOversize: skippedOversize, sha256, hashBytes });
  let manifestSync = null, blobFetch = null, crdtSync = null, rebase = null;

  const persistSyncMetadata = () => {
    if (typeof cfg.onPersistTagCodeState !== "function") return;
    try {
      const tagCodeState = Object.fromEntries(Array.from(persistedLocalTagStates.entries()).filter(([t, s]) => isValidTag(t) && s).map(([t, s]) => [t, { ...s }]));
      cfg.onPersistTagCodeState({ tagCodeState, verifiedRebaseCmds: rebase.getVerifiedRebaseCmdsObj() });
    } catch {}
  };
  const buildTagCodeStateObj = () => Object.fromEntries(Array.from(tagMeta.entries(), ([t, s]) => [t, { ...s }]));
  const buildMemberViews = () => buildCodeSyncMemberViews({ localTag, selfNodeId, isSyncEnabled: isSyncEnabledRole(), localCodeHash, localSyncState, localSyncProgress, lastError, tagMeta, peers: getConnectedPeers(), peerAnnounces, mismatchSince, nowMs: now() });
  const getTagReleaseStatus = (tag) => {
    const nowMs = now(), stateObj = buildTagCodeStateObj(), memberViews = buildMemberViews(), out = {};
    for (const t of Object.keys(memberViews)) { const s = deriveTagReleaseStatus(t, { tagCodeState: stateObj, routingPolicy, memberViews, nowMs }); if (s) out[t] = s; }
    return tag !== undefined ? (Object.hasOwn(out, tag) ? out[tag] : null) : out;
  };
  const getDirtyOpenCountByTag = () => computeDirtyOpenCountByTag(isSyncEnabledRole(), localTag, crdtSync, getConnectedPeers(), peerAnnounces);
  const getDirtyOpenCount = (tag = null) => (tag ? getDirtyOpenCountByTag()[tag] || 0 : crdtSync.getDirtyOpenCount());
  const getProtocolMismatch = () => protocolMismatch ? { peerId: protocolMismatch.peerId, peerCaps: [...protocolMismatch.peerCaps], message: protocolMismatch.message } : null;
  const getSnapshot = () => buildEngineSnapshotObj({
    localTag, localCodeHash, localSyncState, localSyncProgress, lastError, skippedOversize,
    tagCodeState: buildTagCodeStateObj(), tagReleaseStatus: getTagReleaseStatus(), tagCodeOrphans,
    controllerRebaseEpoch: rebase.getControllerRebaseEpoch(), dirtyOpenCount: crdtSync.getDirtyOpenCount(localTag),
    dirtyOpenCountByTag: getDirtyOpenCountByTag(), protocolMismatch: getProtocolMismatch(),
  });
  const emitState = () => { if (!destroyed) try { cfg.onStateChange?.(getSnapshot()); } catch {} };
  const buildAnnounceHeader = ({ allowUnsettled = false } = {}) => buildAnnounceHeaderObj({
    localTag, cur: tagMeta.get(localTag), base: manifestSync.buildAnnounceHeader(), localCodeHash, localSyncState,
    localSyncProgress, lastError, dirtyCount: crdtSync.getDirtyOpenCount(localTag), nowMs: now(), allowUnsettled, crdt2Cap: CRDT2_CAP,
  });

  async function sendOrBroadcastWire(msgType, wire, filter = null) {
    if (destroyed) return;
    if (typeof transport?.broadcastFrame === "function") return transport.broadcastFrame(msgType, wire, { filter, bulk: false });
    for (const p of getConnectedPeers()) if (!filter || filter(p.nodeId, p)) await transport?.sendFrame?.(p.nodeId, msgType, 0, wire, { bulk: false });
  }
  async function sendEncodedFrame(peerId, msgType, frame) {
    if (destroyed || !isSyncEnabledRole() || !transport?.sendFrame) return false;
    if (msgType !== MESH_MSG_TAG_CODE_ANNOUNCE && (!manifestSync.isPeerCrdt2(peerId) || !getConnectedPeers().some((p) => p.nodeId === peerId))) return false;
    const bodyBytes = toBytesOrEmpty(frame?.body);
    if (bodyBytes.byteLength > TC_BODY_MAX) return false;
    const hdr = msgType === MESH_MSG_TAG_CODE_ANNOUNCE ? (buildAnnounceHeader({ allowUnsettled: true }) || frame.header) : frame.header;
    if (utf8Enc.encode(JSON.stringify(hdr || {})).byteLength > TC_JSON_MAX) return false;
    const isBulk = BULK_TYPES.has(msgType);
    const wire = await encodeTagCodeFrame({ flags: frame.flags ?? TC_FLAG_FINAL, header: hdr, body: bodyBytes, compress, peerSupportsDeflate: Boolean(isBulk && (typeof compress === "function" || typeof globalThis.CompressionStream === "function")) });
    return destroyed ? false : Boolean(await transport.sendFrame(peerId, msgType, 0, wire, { bulk: isBulk }));
  }
  async function sendAnnounce(peerId = null, { filter = null, allowUnsettled = false } = {}) {
    const hdr = !destroyed && isSyncEnabledRole() ? buildAnnounceHeader({ allowUnsettled }) : null;
    if (!hdr) return false;
    const wire = await encodeTagCodeFrame({ flags: TC_FLAG_FINAL, header: hdr });
    if (destroyed) return false;
    if (peerId) return Boolean(await transport?.sendFrame?.(peerId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, wire, { bulk: false }));
    await sendOrBroadcastWire(MESH_MSG_TAG_CODE_ANNOUNCE, wire, filter); return true;
  }
  const markConverged = (tag, st, { announce = true } = {}) => {
    lastAppliedCodeHash.set(tag, st.codeHash); persistedLocalTagStates.set(tag, { ...st });
    localSyncState = "idle"; localSyncProgress = null; lastError = null; persistSyncMetadata(); emitState();
    if (announce) void sendAnnounce();
  };
  const adoptPersistedState = (persisted, entries, { announce = false } = {}) => {
    manifestSync.setLocalState({ tag: localTag, rebaseEpoch: persisted.rebaseEpoch, entries: entriesToRegister(entries, persisted.codeEpoch, persisted.updatedByNodeId) });
    tagMeta.set(localTag, { ...persisted }); lastAppliedCodeHash.set(localTag, persisted.codeHash);
    localSyncState = "idle"; localSyncProgress = null; lastError = null; emitState(); if (announce) void sendAnnounce();
  };
  const seedLocalTag = (entries, metaOpts, { announce = true } = {}) => {
    manifestSync.setLocalState({ tag: localTag, rebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), entries: entriesToRegister(entries, metaOpts.codeEpoch, metaOpts.updatedByNodeId) });
    markConverged(localTag, updateLocalTagMetaFromReg(manifestSync.getRegister(localTag), metaOpts), { announce });
  };
  const setErrState = (code, detail, announce = false) => {
    localSyncState = "error"; lastError = { code, detail, atMs: now() }; emitState(); if (announce) void sendAnnounce();
  };

  rebase = createCodeSyncRebase({
    clusterId, selfNodeId, isController, expectedRootPubHash: cfg.expectedRootPubHash || "",
    initialRebaseEpoch: cfg.initialRebaseEpoch || 0, initialVerifiedRebaseCmds: cfg.initialVerifiedRebaseCmds || null,
    signRebaseCmd: cfg.signRebaseCmd || null, verifyRebaseCmd: cfg.verifyRebaseCmd || null, now,
    getRoutingPolicy: () => routingPolicy, getLocalTag: () => localTag, getLocalCodeHash: () => localCodeHash,
    getTagCodeState: (t) => tagMeta.get(t) || null, getPersistedTagState: (t) => persistedLocalTagStates.get(t) || null,
    getMaxLamport: (t) => Math.max(tagMeta.get(t)?.codeEpoch || 0, maxLamportOf(manifestSync.getRegister(t))),
    getMemberViews: buildMemberViews, isPeerCrdt2: (pid) => manifestSync.isPeerCrdt2(pid), isSyncEnabledRole, isDestroyed: () => destroyed,
    sendRebaseFrame: (pid, wire) => transport?.sendFrame?.(pid, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wire, { bulk: false }),
    broadcastRebaseFrame: (wire, filter) => sendOrBroadcastWire(MESH_MSG_TAG_CODE_REBASE_CMD, wire, filter),
    flushLocalSource: () => flushLocal({ rescan: true }), onRebaseEpochAdvance: cfg.onRebaseEpochAdvance || null, persistSyncMetadata, log,
    onVerifiedEpochAdvanced: (tag, epoch) => { crdtSync.setVerifiedRebaseEpoch(tag, epoch); if (tag === localTag && !tagMeta.has(tag) && !destroyed) void sendAnnounce(null, { allowUnsettled: true }); },
    onVerifiedRebaseApply: (payload) => applyVerifiedRebase(payload),
  });
  const persistedLocalTagStates = hydratePersistedTagStates(cfg.initialTagCodeState, rebase.noteVerifiedEpoch);

  manifestSync = createManifestSync({
    localNodeId: selfNodeId || "node", getRoutingPolicy: () => routingPolicy, getLocalTag: () => localTag,
    getVerifiedRebaseEpoch: (t) => rebase.getVerifiedRebaseEpoch(t), sendFrame: sendEncodedFrame, now, joinSettleMs, setTimeoutFn, clearTimeoutFn,
    onEntriesMerged: (ev) => {
      if (destroyed || ev.tag !== localTag) return;
      const st = updateLocalTagMetaFromReg(ev.register, { sourcePeerId: ev.sourcePeerId, rebased: ev.rebased });
      if (vmReadyDeferred || localCodeHash === null) { emitState(); return; }
      if (localCodeHash === ev.digest) markConverged(localTag, st); else scheduleSyncToDisk(ev.sourcePeerId || null);
    },
    onProtocolMismatch: (info) => {
      protocolMismatch = { peerId: info.peerId, peerCaps: [...info.peerCaps], message: info.message };
      log(`[code-sync] Protocol mismatch with ${info.peerId} (${info.message})`);
      try { cfg.onProtocolMismatch?.(getProtocolMismatch()); } catch {} emitState();
    },
  });

  blobFetch = createBlobFetch({
    readLocalFileByHash: async (sha, relPath) => {
      if (blobCache.has(sha)) return blobCache.get(sha);
      if (!vm?.readFileBytes) return null;
      const entry = localManifest.find((e) => e.path === relPath && e.sha256 === sha) || localManifest.find((e) => e.sha256 === sha);
      if (!entry || !isSyncablePath(entry.path)) return null;
      const bytes = toBytesOrEmpty(await vm.readFileBytes(entry.path));
      if ((await hashBytes(bytes)) !== sha) return null;
      blobCache.set(sha, bytes); return { path: entry.path, bytes };
    },
    sendFrame: sendEncodedFrame, now, setTimeoutFn, clearTimeoutFn,
    verifyPeerAllowed: ({ peerId, peerRole, tag, rebaseEpoch, direction }) => {
      if (destroyed || !manifestSync.isPeerCrdt2(peerId)) return false;
      const peer = getConnectedPeers().find((p) => p.nodeId === peerId);
      if (!CODE_SYNC_ROLES.has(peerRole || peer?.role)) return false;
      return direction === "serve" ? tag === localTag && rebaseEpoch === rebase.getVerifiedRebaseEpoch(localTag)
        : Boolean(peer && peer.effectiveTag === tag && rebaseEpoch === rebase.getVerifiedRebaseEpoch(tag));
    },
  });

  crdtSync = createCrdtBufferSync({
    selfNodeId, selfRole, probeWaitMs: cfg.probeWaitMs ?? 200, reconcileIntervalMs: cfg.reconcileIntervalMs ?? 10_000,
    now, setTimeoutFn, clearTimeoutFn, setIntervalFn, clearIntervalFn, onLog: log,
    getPeers: () => getConnectedPeers().map((p) => ({ nodeId: p.nodeId, role: p.role, effectiveTag: p.effectiveTag, caps: manifestSync.isPeerCrdt2(p.nodeId) ? [CRDT2_CAP] : [] })),
    getVerifiedRebaseEpoch: (t) => rebase.getVerifiedRebaseEpoch(t),
    sendFrame: (peerId, msgType, payload) => (!destroyed && manifestSync.isPeerCrdt2(peerId)) ? (transport?.sendFrame?.(peerId, msgType, 0, payload, { bulk: false }) ?? false) : false,
    onDirtyChange: (p, info) => { try { cfg.onCrdtDirtyChange?.(p, info); } catch {} emitState(); void sendAnnounce(); },
    onBufferRebound: (p, buf) => { try { cfg.onCrdtBufferRebound?.(p, wrapCrdtBufferHandle(buf, crdtSync.closeBuffer)); } catch {} },
    onExternalConflict: (p, info) => { try { cfg.onCrdtExternalConflict?.(p, info); } catch {} },
    onRemoteRename: (info) => { try { cfg.onCrdtRemoteRename?.(info); } catch {} },
  });

  function updateLocalTagMetaFromReg(reg, { sourcePeerId = null, rebased = false, baseCodeHash, lastRebaseFromTag, codeEpoch, updatedByNodeId } = {}) {
    const prev = tagMeta.get(localTag) || null, peerAnn = sourcePeerId ? peerAnnounces.get(sourcePeerId) : null, digest = computeManifestDigest(reg);
    const next = {
      tag: localTag, rebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), codeHash: digest, updatedAtMs: now(),
      codeEpoch: Math.max(codeEpoch || 0, maxLamportOf(reg), prev?.codeEpoch || 0, 1),
      baseCodeHash: baseCodeHash !== undefined ? baseCodeHash : rebased ? digest : (prev ? prev.baseCodeHash : (peerAnn?.baseCodeHash ?? null)),
      updatedByNodeId: updatedByNodeId || peerAnn?.updatedByNodeId || selfNodeId,
      lastRebaseFromTag: lastRebaseFromTag !== undefined ? lastRebaseFromTag : (prev ? prev.lastRebaseFromTag : (peerAnn?.lastRebaseFromTag ?? null)),
    };
    tagMeta.set(localTag, next); return next;
  }

  function scheduleSyncToDisk(preferredPeerId = null, sourceHint = null) {
    if (destroyed || !vm || vmReadyDeferred || localCodeHash === null) return;
    syncDiskQueued = true;
    if (sourceHint) syncDiskSourceHint = sourceHint; else if (preferredPeerId && !syncDiskSourceHint) syncDiskSourceHint = { preferredPeerId };
    if (syncDiskInFlight) return;
    syncDiskInFlight = true; void syncToDiskLoop().finally(() => { syncDiskInFlight = false; });
  }

  async function syncToDiskLoop() {
    while (syncDiskQueued && !destroyed) {
      syncDiskQueued = false; const hint = syncDiskSourceHint; syncDiskSourceHint = null;
      const targetTag = localTag, targetEpoch = rebase.getVerifiedRebaseEpoch(targetTag);
      const reg = manifestSync.getRegister(targetTag), liveEntries = registerToEntries(reg), targetDigest = computeManifestDigest(reg);
      if (localCodeHash === targetDigest) { if (tagMeta.has(targetTag) && !lastError) markConverged(targetTag, tagMeta.get(targetTag)); continue; }
      const blobTag = hint?.blobSourceTag || targetTag, blobEpoch = hint?.blobSourceEpoch ?? rebase.getVerifiedRebaseEpoch(blobTag);
      const candidates = getConnectedPeers().filter((p) => p.effectiveTag === blobTag && manifestSync.isPeerCrdt2(p.nodeId));
      if (hint?.preferredPeerId) candidates.sort((a, b) => (a.nodeId === hint.preferredPeerId ? -1 : b.nodeId === hint.preferredPeerId ? 1 : 0));
      localSyncState = "syncing"; localSyncProgress = { targetCodeHash: targetDigest, pct: 0 }; emitState();
      const fRes = await fetchMissingBlobsFromPeers({ localManifest, liveEntries, reg, blobCache, crdtSync, candidates, blobFetch, blobTag, blobEpoch, setAbort: (ac) => { activeFetchAbort = ac; } });
      if (destroyed || localTag !== targetTag) return;
      if (!fRes.ok) {
        if (fRes.noCandidates) { localSyncState = "idle"; localSyncProgress = null; emitState(); continue; }
        setErrState(String(fRes.error?.message || "fetch_failed"), String(fRes.error?.message || fRes.error), true); continue;
      }
      if (syncDiskQueued && computeManifestDigest(manifestSync.getRegister(targetTag)) !== targetDigest) continue;
      let shouldAnnounce = false;
      await runExclusive("code_sync_apply", async () => {
        if (destroyed || localTag !== targetTag) return;
        const curReg = manifestSync.getRegister(targetTag), curEntries = registerToEntries(curReg);
        if (computeManifestDigest(curReg) !== targetDigest) { syncDiskQueued = true; return; }
        if (localCodeHash === targetDigest) { localSyncState = "idle"; localSyncProgress = null; return; }
        const version = tagMeta.get(targetTag) || { tag: targetTag, rebaseEpoch: targetEpoch, codeEpoch: 1, codeHash: targetDigest, updatedByNodeId: selfNodeId };
        const res = await resolveAndApplyDiskBatch({ vm, hashBytes, localManifest, curEntries, curReg, fetched: fRes.fetched, blobCache, crdtSync, targetTag, version, hintPeerId: hint?.preferredPeerId || null, onBeginApply: () => { applyingRemoteCodeSync += 1; }, onEndApply: () => { applyingRemoteCodeSync = Math.max(0, applyingRemoteCodeSync - 1); } });
        if (destroyed || res.status === "aborted") { localSyncState = "idle"; localSyncProgress = null; emitState(); return; }
        if (res.status === "requeue") { syncDiskQueued = true; return; }
        if (res.status === "vm_not_ready") { vmReadyDeferred = true; localSyncState = "idle"; localSyncProgress = null; lastError = null; emitState(); return; }
        if (res.status === "error") { setErrState(res.code, res.detail, false); shouldAnnounce = true; return; }
        localManifest = curEntries; localCodeHash = targetDigest;
        if (localTag !== targetTag) { emitState(); return; }
        lastAppliedCodeHash.set(targetTag, targetDigest); persistedLocalTagStates.set(targetTag, { ...version }); localSyncProgress = null;
        if (res.postApply?.ok === false) setErrState("post_apply_failed", String(res.postApply.error || res.postApply.reason || "Post-apply failed"), false);
        else { localSyncState = "idle"; lastError = null; emitState(); }
        persistSyncMetadata(); shouldAnnounce = true;
      });
      if (shouldAnnounce && !destroyed) await sendAnnounce();
      if (suppressedLocalChangeDuringApply && applyingRemoteCodeSync === 0 && !destroyed) { suppressedLocalChangeDuringApply = false; void flushLocal({ rescan: false }).catch(() => {}); }
    }
  }

  const requestCrossTagManifest = (req) => {
    pendingCrossTagPull = req;
    return sendEncodedFrame(req.sourcePeerId, MESH_MSG_TAG_CODE_MANIFEST_REQ, { flags: TC_FLAG_FINAL, header: { tag: req.sourceTag, rebaseEpoch: req.sourceRebaseEpoch, purpose: req.kind, haveDigest: localCodeHash || EMPTY_CODE_HASH } });
  };
  function applyVerifiedRebase(payload) {
    if (!payload || !isValidTag(payload.targetTag) || liveTagsOf(routingPolicy).liveSet.has(payload.targetTag)) return false;
    const cur = tagMeta.get(payload.targetTag) || null;
    const nextState = { tag: payload.targetTag, rebaseEpoch: payload.rebaseEpoch, codeEpoch: payload.targetCodeEpoch, codeHash: payload.sourceCodeHash, baseCodeHash: payload.sourceCodeHash, updatedByNodeId: payload.controllerNodeId, updatedAtMs: payload.issuedAtMs, lastRebaseFromTag: payload.sourceTag };
    if (cur && compareCodeVersion(nextState, cur) <= 0) return false;
    tagMeta.set(payload.targetTag, nextState);
    if (payload.targetTag !== localTag) { emitState(); return true; }
    if (cur && cur.updatedByNodeId === selfNodeId && cur.codeHash !== nextState.codeHash) pushOrphanRecord(tagCodeOrphans, MAX_ORPHANS_PER_TAG, localTag, cur, localManifest, "rebased", now());
    if (localCodeHash && localCodeHash === payload.sourceCodeHash) {
      manifestSync.setLocalState({ tag: localTag, rebaseEpoch: payload.rebaseEpoch, entries: entriesToRegister(localManifest, payload.targetCodeEpoch, payload.controllerNodeId) });
      for (const b of crdtSync.getOpenBuffers(localTag)) if (b.rebaseEpoch !== payload.rebaseEpoch) crdtSync.closeBuffer(b.path);
      markConverged(localTag, nextState); return true;
    }
    const holder = getConnectedPeers().find((p) => p.effectiveTag === payload.sourceTag && manifestSync.isPeerCrdt2(p.nodeId));
    pendingCrossTagPull = { kind: "rebase", targetTag: localTag, targetRebaseEpoch: payload.rebaseEpoch, sourceTag: payload.sourceTag, sourceRebaseEpoch: rebase.getVerifiedRebaseEpoch(payload.sourceTag), sourceCodeHash: payload.sourceCodeHash, targetCodeEpoch: payload.targetCodeEpoch, authorNodeId: payload.controllerNodeId, sourcePeerId: holder?.nodeId || null };
    if (holder) void requestCrossTagManifest(pendingCrossTagPull); emitState(); return true;
  }

  function evaluateJoinDecision() {
    if (destroyed || !isSyncEnabledRole()) return;
    const peers = getConnectedPeers(), { best: bestSame, bestId: bestSameId } = pickBestPeerForTag(peers, peerAnnounces, localTag);
    if (bestSame) {
      waitingLiveUnknown = false;
      const cur = tagMeta.get(localTag), chosen = !cur || compareCodeVersion(bestSame, cur) >= 0 ? bestSame : cur;
      tagMeta.set(localTag, chosen);
      if (!manifestSync.getRegister(localTag).size || computeManifestDigest(manifestSync.getRegister(localTag)) !== chosen.codeHash) {
        void sendEncodedFrame(bestSameId, MESH_MSG_TAG_CODE_MANIFEST_REQ, { flags: TC_FLAG_FINAL, header: { tag: localTag, rebaseEpoch: chosen.rebaseEpoch, haveDigest: localCodeHash || EMPTY_CODE_HASH } });
      } else if (localCodeHash === chosen.codeHash) { if (!lastError) markConverged(localTag, chosen); } else scheduleSyncToDisk(bestSameId);
      return;
    }
    const { refLiveTag } = liveTagsOf(routingPolicy);
    if (localTag === refLiveTag) {
      waitingLiveUnknown = false;
      if (!isController && peers.some((p) => p.effectiveTag === localTag && p.role === "control")) { emitState(); return; }
      if (!tagMeta.has(localTag) && localCodeHash !== null) seedLocalTag(localManifest, { baseCodeHash: null, lastRebaseFromTag: null, codeEpoch: 1, updatedByNodeId: selfNodeId });
      else { localSyncState = "idle"; emitState(); void sendAnnounce(); }
      return;
    }
    const { best: bestLive, bestId: bestLiveId } = pickBestPeerForTag(peers, peerAnnounces, refLiveTag);
    const persisted = persistedLocalTagStates.get(localTag) || tagMeta.get(localTag) || null;
    if (persisted && localCodeHash && localCodeHash !== EMPTY_CODE_HASH && persisted.codeHash === localCodeHash) {
      waitingLiveUnknown = false; if (bestLive) tagMeta.set(refLiveTag, bestLive);
      adoptPersistedState(persisted, localManifest, { announce: true }); return;
    }
    if (!bestLive) { waitingLiveUnknown = true; emitState(); return; }
    waitingLiveUnknown = false; tagMeta.set(refLiveTag, bestLive);
    if (localCodeHash === null || vmReadyDeferred) { emitState(); return; }
    const nextEp = Math.max(tagMeta.get(localTag)?.codeEpoch || 0, maxLamportOf(manifestSync.getRegister(localTag))) + 1;
    if (localCodeHash === bestLive.codeHash) seedLocalTag(localManifest, { rebased: true, baseCodeHash: bestLive.codeHash, lastRebaseFromTag: refLiveTag, codeEpoch: nextEp, updatedByNodeId: selfNodeId });
    else void requestCrossTagManifest({ kind: "fork", targetTag: localTag, targetRebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), sourceTag: refLiveTag, sourceRebaseEpoch: bestLive.rebaseEpoch, sourceCodeHash: bestLive.codeHash, targetCodeEpoch: nextEp, authorNodeId: selfNodeId, sourcePeerId: bestLiveId });
  }

  const clearJoinTimer = () => { if (joinSettleTimer) { clearTimeoutFn(joinSettleTimer); joinSettleTimer = null; } };
  const armJoinTimer = () => { if (!joinSettleTimer) { const g = engineGen; joinSettleTimer = setTimeoutFn(() => { joinSettleTimer = null; if (!destroyed && g === engineGen) completeJoinSettle(); }, joinSettleMs); } };
  function completeJoinSettle() {
    if (joinSettled || destroyed) return;
    joinSettled = true; clearJoinTimer(); joinExpected.clear(); joinReceived.clear(); evaluateJoinDecision();
    if (pendingLocalFlushAfterSettle && !waitingLiveUnknown && !vmReadyDeferred && localSyncState === "idle" && !destroyed) { pendingLocalFlushAfterSettle = false; void flushLocal({ rescan: true }).catch(() => {}); }
  }
  function beginJoinSettle() {
    clearJoinTimer(); joinSettled = false; joinExpected.clear(); joinReceived.clear();
    const peers = getConnectedPeers();
    if (!peers.length) {
      if ((Number(transport?.getTopologyPeerCount?.()) || 0) > 0) { armJoinTimer(); return; }
      const persisted = persistedLocalTagStates.get(localTag) || null;
      if (persisted && localCodeHash && localCodeHash !== EMPTY_CODE_HASH && persisted.codeHash === localCodeHash) { joinSettled = true; adoptPersistedState(persisted, localManifest); }
      else if (isController && localCodeHash !== null) { joinSettled = true; if (!tagMeta.has(localTag)) seedLocalTag(localManifest, { baseCodeHash: null, lastRebaseFromTag: null, codeEpoch: 1, updatedByNodeId: selfNodeId }, { announce: false }); else emitState(); }
      return;
    }
    for (const p of peers) { joinExpected.add(p.nodeId); const a = peerAnnounces.get(p.nodeId); if (a && (a.applied || a.codeEpoch > 0)) joinReceived.add(p.nodeId); }
    if (joinReceived.size >= joinExpected.size) completeJoinSettle(); else armJoinTimer();
  }

  async function processIncomingFrame({ peerId, peerRole, peerVariant = "blue", msgType, payload } = {}) {
    if (destroyed || !isSyncEnabledRole() || !CODE_SYNC_ROLES.has(peerRole) || typeof peerId !== "string" || !peerId || peerId === selfNodeId) return;
    if (msgType === MESH_MSG_TAG_CODE_CRDT) { if (manifestSync.isPeerCrdt2(peerId)) crdtSync.handleIncomingFrame(peerId, msgType, payload); return; }
    let frame; try { frame = await decodeTagCodeFrame(payload, { decompress }); } catch (err) { log(`[code-sync] Dropped malformed frame from ${peerId} (${err?.message || err})`); return; }
    if (destroyed) return;
    if (msgType === MESH_MSG_TAG_CODE_ANNOUNCE) {
      if (frame.header?.v?.updatedByNodeId !== undefined && !NODE_ID_SYNC_RE.test(String(frame.header.v.updatedByNodeId))) return;
      const wasCrdt2 = manifestSync.isPeerCrdt2(peerId), res = await manifestSync.handleAnnounce(peerId, peerRole, peerVariant, frame);
      if (!manifestSync.isPeerCrdt2(peerId)) return;
      if (!wasCrdt2) { await rebase.replayProofsOnce(peerId); await sendAnnounce(peerId); crdtSync.onPeerConnected(peerId); }
      else if (!res.ok && res.reason === "epoch_mismatch" && (await rebase.replayProofsOnce(peerId)) > 0) await sendAnnounce(peerId);
      if (!res.ok) return;
      const ann = parsePeerAnnounceHeader(peerId, frame.header, res, now()); peerAnnounces.set(peerId, ann);
      if (res.tag !== localTag && getKnownValidTags(localTag, routingPolicy, getConnectedPeers()).has(res.tag) && (ann.applied || ann.codeEpoch > 0)) {
        const cand = buildTagStateFromAnnounce(res.tag, ann);
        if (!tagMeta.has(res.tag) || compareCodeVersion(cand, tagMeta.get(res.tag)) > 0) tagMeta.set(res.tag, cand);
      }
      if (res.tag === localTag && ann.baseCodeHash && tagMeta.has(localTag) && !tagMeta.get(localTag).baseCodeHash) { tagMeta.get(localTag).baseCodeHash = ann.baseCodeHash; tagMeta.get(localTag).lastRebaseFromTag = ann.lastRebaseFromTag; }
      if (!joinSettled && joinExpected.has(peerId) && (ann.applied || ann.codeEpoch > 0)) { joinReceived.add(peerId); if (joinReceived.size >= joinExpected.size) completeJoinSettle(); }
      else if (joinSettled && (waitingLiveUnknown || !tagMeta.has(localTag)) && (res.tag === liveTagsOf(routingPolicy).refLiveTag || res.tag === localTag)) evaluateJoinDecision();
      if (pendingCrossTagPull && !pendingCrossTagPull.sourcePeerId && res.tag === pendingCrossTagPull.sourceTag && ann.applied) { pendingCrossTagPull.sourcePeerId = peerId; void requestCrossTagManifest(pendingCrossTagPull); }
      emitState(); return;
    }
    if (msgType === MESH_MSG_TAG_CODE_DELTA) { manifestSync.handleRegisterDelta(peerId, peerRole, peerVariant, frame); return; }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ) {
      const h = frame.header, eff = resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, routingPolicy);
      if (h?.tag === localTag && eff !== localTag && (h.purpose === "fork" || h.purpose === "rebase")) {
        if (!manifestSync.isPeerCrdt2(peerId) || h.rebaseEpoch !== rebase.getVerifiedRebaseEpoch(localTag) || (h.purpose === "fork" && !liveTagsOf(routingPolicy).liveSet.has(localTag))) return;
        const reg = manifestSync.getRegister(localTag);
        for (const f of encodeRegisterManifestFrames(reg, computeManifestDigest(reg), localTag, h.rebaseEpoch)) if (!destroyed) await sendEncodedFrame(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, f);
        return;
      }
      await manifestSync.handleManifestReq(peerId, peerRole, peerVariant, frame); return;
    }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_RES) {
      const h = frame.header;
      if (h?.tag && h.tag !== localTag) {
        const req = pendingCrossTagPull, eff = resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, routingPolicy);
        if (!req || !manifestSync.isPeerCrdt2(peerId) || eff !== h.tag || req.sourceTag !== h.tag || h.rebaseEpoch !== rebase.getVerifiedRebaseEpoch(h.tag)) return;
        const parsed = assembleRegisterManifestChunk(crossTagStreams, `${peerId}|${h.tag}|${h.rebaseEpoch}`, h, frame.body);
        const merged = parsed ? mergeRegisterEntries(new Map(), parsed) : null;
        if (!merged?.ok || req.targetTag !== localTag || (req.sourceCodeHash && merged.digest !== req.sourceCodeHash)) return;
        pendingCrossTagPull = null;
        if (!manifestSync.setLocalState({ tag: localTag, rebaseEpoch: req.targetRebaseEpoch, entries: restampLiveRegisterEntries(merged.register, req.targetCodeEpoch, req.authorNodeId) }).ok) return;
        if (req.kind === "rebase") for (const b of crdtSync.getOpenBuffers(localTag)) if (b.rebaseEpoch !== req.targetRebaseEpoch) crdtSync.closeBuffer(b.path);
        updateLocalTagMetaFromReg(manifestSync.getRegister(localTag), { rebased: true, baseCodeHash: merged.digest, lastRebaseFromTag: req.sourceTag, codeEpoch: req.targetCodeEpoch, updatedByNodeId: req.authorNodeId });
        scheduleSyncToDisk(peerId, { preferredPeerId: peerId, blobSourceTag: req.sourceTag, blobSourceEpoch: req.sourceRebaseEpoch }); return;
      }
      manifestSync.handleManifestRes(peerId, peerRole, peerVariant, frame); return;
    }
    if (msgType === MESH_MSG_TAG_CODE_FILES_REQ) await blobFetch.handleBlobReq(peerId, peerRole, peerVariant, frame);
    else if (msgType === MESH_MSG_TAG_CODE_FILES_CHUNK) await blobFetch.handleBlobChunk(peerId, peerRole, peerVariant, frame);
    else if (msgType === MESH_MSG_TAG_CODE_REBASE_CMD) await rebase.handleRebaseCmd(peerId, frame);
  }

  function handleIncomingFrame(ev = {}) {
    if (destroyed || !isSyncEnabledRole() || !CODE_SYNC_ROLES.has(ev?.peerRole) || typeof ev?.peerId !== "string" || !ev.peerId || ev.peerId === selfNodeId) return Promise.resolve();
    const next = (peerFrameChains.get(ev.peerId) || Promise.resolve()).then(() => processIncomingFrame(ev)).catch((err) => log(`[code-sync] Incoming frame error from ${ev.peerId} (${err?.message || err})`));
    peerFrameChains.set(ev.peerId, next); next.finally(() => { if (peerFrameChains.get(ev.peerId) === next) peerFrameChains.delete(ev.peerId); }); return next;
  }

  const clearDebounce = () => { if (localDebounceTimer) { clearTimeoutFn(localDebounceTimer); localDebounceTimer = null; } if (localMaxWaitTimer) { clearTimeoutFn(localMaxWaitTimer); localMaxWaitTimer = null; } };
  const hasPendingLocalChanges = () => pendingLocalPaths.size > 0 || Boolean(localDebounceTimer) || Boolean(localMaxWaitTimer);
  function noteLocalChange(relPaths = []) {
    if (destroyed || !isSyncEnabledRole()) return;
    for (const p of Array.isArray(relPaths) ? relPaths : typeof relPaths === "string" ? [relPaths] : []) if (p) pendingLocalPaths.add(p);
    if (applyingRemoteCodeSync > 0) { suppressedLocalChangeDuringApply = true; return; }
    if (localDebounceTimer) { clearTimeoutFn(localDebounceTimer); localDebounceTimer = null; }
    if (!localMaxWaitTimer) localMaxWaitTimer = setTimeoutFn(() => { localMaxWaitTimer = null; void flushLocal({ rescan: true }).catch(() => {}); }, localMaxWaitMs);
    localDebounceTimer = setTimeoutFn(() => { localDebounceTimer = null; void flushLocal({ rescan: false }).catch(() => {}); }, localDebounceMs);
  }

  const commitLocalTagState = (cur, lamport) => {
    const nextSt = updateLocalTagMetaFromReg(manifestSync.getRegister(localTag), { baseCodeHash: cur ? cur.baseCodeHash : null, lastRebaseFromTag: cur ? cur.lastRebaseFromTag : null, codeEpoch: lamport, updatedByNodeId: selfNodeId });
    persistedLocalTagStates.set(localTag, { ...nextSt }); lastAppliedCodeHash.delete(localTag);
    localSyncState = "idle"; localSyncProgress = null; lastError = null; persistSyncMetadata(); emitState();
    return nextSt;
  };
  async function flushLocal({ rescan = true } = {}) {
    clearDebounce(); pendingLocalPaths.clear();
    if (destroyed || !isSyncEnabledRole() || !vm) return null;
    if (vmReadyDeferred && (tagMeta.has(localTag) || joinSettled || getConnectedPeers().length > 0)) { await notifyVmReady(); return null; }
    const out = await runExclusive("code_sync_commit", async () => {
      if (destroyed || applyingRemoteCodeSync > 0 || waitingLiveUnknown) { if (applyingRemoteCodeSync > 0) suppressedLocalChangeDuringApply = true; return null; }
      if (started && !joinSettled && getConnectedPeers().length > 0) { pendingLocalFlushAfterSettle = true; return null; }
      const startTag = localTag, prevHash = localCodeHash;
      let scan; try { scan = await scanLocal(rescan); } catch (err) { if (isVmNotReadyError(err)) return null; throw err; }
      skippedOversize = scan.skippedOversize;
      if (destroyed || applyingRemoteCodeSync > 0 || localTag !== startTag) return null;
      if (started && !joinSettled) {
        if (getConnectedPeers().length > 0) { pendingLocalFlushAfterSettle = true; return null; }
        localManifest = scan.entries; localCodeHash = scan.codeHash;
        const persisted = persistedLocalTagStates.get(localTag) || null;
        if (persisted && scan.codeHash !== EMPTY_CODE_HASH && persisted.codeHash === scan.codeHash) { joinSettled = true; adoptPersistedState(persisted, scan.entries); return null; }
        if (isController) joinSettled = true; else return null;
      }
      const batchCheck = validateBatch(scan.entries, []);
      if (!batchCheck.ok) { setErrState(batchCheck.code, batchCheck.detail, false); return { kind: "err" }; }
      localManifest = scan.entries; localCodeHash = scan.codeHash; vmReadyDeferred = false;
      const cur = tagMeta.get(localTag) || null;
      if (cur && prevHash !== cur.codeHash) {
        if (scan.codeHash === cur.codeHash) { markConverged(localTag, cur, { announce: false }); return { kind: "ann" }; }
        scheduleSyncToDisk(); return null;
      }
      if (cur && (scan.codeHash === cur.codeHash || scan.codeHash === lastAppliedCodeHash.get(localTag))) return null;
      const changes = computeLocalRegisterChanges(scan.entries, manifestSync.getRegister(localTag));
      let lamport = (cur?.codeEpoch || 0) + 1;
      if (changes.length > 0) {
        const res = await manifestSync.commitLocalChanges(changes);
        if (!res.ok) { setErrState(res.code, res.detail, false); return { kind: "err" }; }
        lamport = Math.max(res.lamport, lamport);
      } else if (cur) return null;
      if (lamport > MAX_CODE_EPOCH) { setErrState("limit:epoch", "Code epoch limit exceeded", false); return { kind: "err" }; }
      return { kind: "commit", state: commitLocalTagState(cur, lamport) };
    });
    if (!out || destroyed) return null;
    await sendAnnounce(); return out.kind === "commit" ? out.state : null;
  }

  function finishLocalTagSwitch(nextTag) {
    if (destroyed || !isValidTag(nextTag) || nextTag === localTag) return;
    activeFetchAbort?.abort(); clearDebounce(); pendingLocalPaths.clear(); pendingCrossTagPull = null;
    for (const b of crdtSync.getOpenBuffers(localTag)) crdtSync.closeBuffer(b.path);
    localTag = nextTag; waitingLiveUnknown = false; localSyncState = "idle"; localSyncProgress = null; lastError = null;
    pruneUnknownTags(); if (started) beginJoinSettle(); emitState();
  }
  function setLocalTag(nextTag) {
    if (destroyed || !isValidTag(nextTag)) return false;
    if (tagSwitchFlushInFlight) { if (nextTag === pendingTagSwitchTarget) return false; pendingTagSwitchTarget = nextTag; return true; }
    if (nextTag === localTag) return false;
    if (hasPendingLocalChanges() && vm) {
      const oldTag = localTag; if (tagMeta.has(oldTag)) pushOrphanRecord(tagCodeOrphans, MAX_ORPHANS_PER_TAG, oldTag, tagMeta.get(oldTag), localManifest, "tag_switch_pending", now());
      tagSwitchFlushInFlight = true; pendingTagSwitchTarget = nextTag;
      void flushLocal({ rescan: true }).catch(() => {}).finally(() => { const tgt = pendingTagSwitchTarget; tagSwitchFlushInFlight = false; pendingTagSwitchTarget = null; if (!destroyed && isValidTag(tgt) && tgt !== localTag && localTag === oldTag) finishLocalTagSwitch(tgt); });
      return true;
    }
    finishLocalTagSwitch(nextTag); return true;
  }
  function handleRoutingPolicyUpdate(nextPolicy) {
    routingPolicy = nextPolicy; pruneUnknownTags();
    const nextTag = resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);
    if (isValidTag(nextTag) && nextTag !== (tagSwitchFlushInFlight && pendingTagSwitchTarget ? pendingTagSwitchTarget : localTag)) { setLocalTag(nextTag); return; }
    if (waitingLiveUnknown) evaluateJoinDecision(); emitState();
  }
  function scheduleHeartbeat() {
    if (heartbeatTimer) { clearTimeoutFn(heartbeatTimer); heartbeatTimer = null; }
    if (destroyed || !started || !isSyncEnabledRole() || !Number.isFinite(heartbeatMs) || heartbeatMs <= 0) return;
    const g = engineGen; heartbeatTimer = setTimeoutFn(() => { heartbeatTimer = null; if (!destroyed && g === engineGen) { void sendAnnounce(); scheduleHeartbeat(); } }, Math.max(50, Math.round(heartbeatMs * (0.8 + 0.4 * random()))));
  }
  async function refreshDiskScan() {
    const g = engineGen;
    try { const s = await scanLocal(true); if (destroyed || g !== engineGen) return "stale"; localManifest = s.entries; localCodeHash = s.codeHash; skippedOversize = s.skippedOversize; vmReadyDeferred = false; return "ok"; }
    catch (err) { if (isVmNotReadyError(err)) { vmReadyDeferred = true; return "deferred"; } log(`[code-sync] Scan deferred (${err?.message || err})`); return "err"; }
  }
  async function start() {
    if (destroyed || !isSyncEnabledRole()) return getSnapshot();
    started = true; engineGen += 1; if (vm) await refreshDiskScan();
    beginJoinSettle(); if (joinSettled) void sendAnnounce(); scheduleHeartbeat(); emitState(); return getSnapshot();
  }
  async function notifyVmReady() {
    if (destroyed || !started || !isSyncEnabledRole() || !vm || vmReadyInFlight || (localCodeHash !== null && !vmReadyDeferred)) return getSnapshot();
    vmReadyInFlight = true; const r = await refreshDiskScan(); vmReadyInFlight = false;
    if (r !== "ok" || destroyed) return getSnapshot();
    if (!joinSettled) { beginJoinSettle(); if (joinSettled) void sendAnnounce(); emitState(); return getSnapshot(); }
    if (waitingLiveUnknown || !tagMeta.has(localTag)) { evaluateJoinDecision(); return getSnapshot(); }
    const target = tagMeta.get(localTag); if (localCodeHash === target.codeHash) markConverged(localTag, target); else scheduleSyncToDisk();
    return getSnapshot();
  }
  function handlePeerConnected(peerInfoOrId, role, variant) {
    if (destroyed || !isSyncEnabledRole()) return;
    const p = typeof peerInfoOrId === "string" ? { nodeId: peerInfoOrId, role: role || "web", variant: variant || "blue" } : peerInfoOrId;
    if (!p || !CODE_SYNC_ROLES.has(p.role) || p.nodeId === selfNodeId) return;
    void (async () => { if (manifestSync.isPeerCrdt2(p.nodeId)) { await rebase.replayProofsOnce(p.nodeId); crdtSync.onPeerConnected(p.nodeId); } await sendAnnounce(p.nodeId, { allowUnsettled: true }); })().catch(() => {});
    if (started && !joinSettled) { joinExpected.add(p.nodeId); armJoinTimer(); } emitState();
  }
  function handlePeerDisconnected(peerId) {
    if (destroyed || !peerId) return;
    peerAnnounces.delete(peerId); peerFrameChains.delete(peerId); rebase.clearPeerProofs(peerId); crdtSync.onPeerDisconnected(peerId);
    if (!joinSettled && joinExpected.has(peerId)) { joinExpected.delete(peerId); joinReceived.delete(peerId); if (!joinExpected.size || joinReceived.size >= joinExpected.size) completeJoinSettle(); }
    pruneUnknownTags();
    const activeNonLocal = new Set(getConnectedPeers().map((p) => p.effectiveTag));
    for (const t of Array.from(tagMeta.keys())) if (t !== localTag && !activeNonLocal.has(t)) tagMeta.delete(t);
    emitState();
  }
  async function openCrdtBuffer({ path, rawBytes, genesisSha = null } = {}) {
    if (destroyed || !isSyncEnabledRole() || !isSyncablePath(path)) return null;
    let bytes = rawBytes; if (bytes === undefined && vm?.readFileBytes) { try { bytes = await vm.readFileBytes(path); } catch { return null; } }
    if (bytes === undefined) return null;
    const res = await crdtSync.openBuffer({ path, tag: localTag, rebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), rawBytes: bytes, genesisSha });
    return res?.ok ? wrapCrdtBufferHandle(res.buffer, crdtSync.closeBuffer) : null;
  }
  async function checkpointCrdtSave({ path, rawBytes, sha256: givenSha = null, docKey = null } = {}) {
    if (destroyed || !isSyncEnabledRole() || !isSyncablePath(path)) return { ok: false, reason: "invalid" };
    const bytes = typeof rawBytes === "string" ? utf8Enc.encode(rawBytes) : toBytesOrEmpty(rawBytes);
    const sha = HEX64_RE.test(givenSha || "") ? givenSha.toLowerCase() : await hashBytes(bytes);
    let normSha = sha; try { normSha = sha256HexSync(normalizeCrlf(utf8Dec.decode(bytes))); } catch {}
    const effectiveDocKey = docKey || crdtSync.getOpenBuffer(path)?.docKey || null;
    const cp = crdtSync.checkpointSave(path, { committedSha256: sha, committedNormalizedSha: normSha, docKey: effectiveDocKey, rawBytes: bytes });
    blobCache.set(sha, bytes);
    const commit = await manifestSync.commitLocalChanges([{ path, sha256: sha, size: bytes.byteLength, kind: "text", docKey: effectiveDocKey, committedNormalizedSha: normSha }]);
    if (!commit.ok) return commit;
    localManifest = [...localManifest.filter((e) => e.path !== path), { path, size: bytes.byteLength, sha256: sha }].sort((a, b) => compareUtf8Bytes(a.path, b.path));
    localCodeHash = computeCodeHash(localManifest);
    const cur = tagMeta.get(localTag) || null;
    commitLocalTagState(cur, Math.max(commit.lamport, (cur?.codeEpoch || 0) + 1));
    await sendAnnounce();
    return { ok: true, path, sha256: sha, committedNormalizedSha: normSha, docKey: effectiveDocKey, digest: localCodeHash, checkpoint: cp };
  }
  async function rescanLocalManifestSilently() {
    if (destroyed || !started || !isSyncEnabledRole() || !vm || (await refreshDiskScan()) !== "ok") return false;
    const t = tagMeta.get(localTag); if (t && localCodeHash === t.codeHash) markConverged(localTag, t); return true;
  }
  function retrySync() {
    if (destroyed || !isSyncEnabledRole()) return;
    lastError = null; localSyncState = "idle"; localSyncProgress = null;
    const target = tagMeta.get(localTag);
    if (pendingCrossTagPull?.sourcePeerId) void requestCrossTagManifest(pendingCrossTagPull);
    else if (target && localCodeHash !== target.codeHash) scheduleSyncToDisk();
    else if (!joinSettled || waitingLiveUnknown) evaluateJoinDecision();
    else { emitState(); void sendAnnounce(); }
  }
  function destroy() {
    if (destroyed) return;
    destroyed = true; engineGen += 1; tagSwitchFlushInFlight = false; pendingTagSwitchTarget = null;
    clearDebounce(); clearJoinTimer(); if (heartbeatTimer) { clearTimeoutFn(heartbeatTimer); heartbeatTimer = null; }
    activeFetchAbort?.abort(); manifestSync.destroy(); blobFetch.destroy(); crdtSync.destroy();
    peerFrameChains.clear(); blobCache.clear(); crossTagStreams.clear();
  }

  return {
    start, stop: destroy, destroy, isStarted: () => started && !destroyed,
    setVmAdapter: (nextVm) => { vm = nextVm || null; if (vm && started && !destroyed && (localCodeHash === null || vmReadyDeferred)) void notifyVmReady(); },
    notifyVmReady, rescanLocalManifestSilently, refreshManifest: rescanLocalManifestSilently,
    setLocalTag, handleRoutingPolicyUpdate, handlePolicyUpdated: handleRoutingPolicyUpdate,
    handlePeerConnected, handlePeerDisconnected, handleIncomingFrame, handleFrame: handleIncomingFrame,
    noteLocalChange, notifyLocalChange: noteLocalChange, flushLocal,
    syncTagFrom: rebase.syncTagFrom, requestTagRebase: rebase.syncTagFrom, retrySync,
    getLocalTag: () => localTag, getLocalCodeHash: () => localCodeHash,
    getLocalManifest: () => localManifest.map((e) => ({ ...e })),
    getTagCodeState: buildTagCodeStateObj, getTagReleaseStatus, getMemberViews: buildMemberViews,
    getSnapshot, getProtocolMismatch, isApplyingRemoteCodeSync: () => applyingRemoteCodeSync > 0,
    openCrdtBuffer, closeCrdtBuffer: (p) => crdtSync.closeBuffer(p),
    renameCrdtBuffer: (o, n) => crdtSync.renameBuffer(o, n), checkpointCrdtSave,
    getOpenCrdtBuffer: (p) => wrapCrdtBufferHandle(crdtSync.getOpenBuffer(p), crdtSync.closeBuffer),
    getDirtyOpenCount, getDirtyOpenCountByTag,
  };
}
