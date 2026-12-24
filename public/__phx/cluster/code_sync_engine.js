// Slim Stage B Tag-Scoped Code Sync Engine Orchestrator
// Composes code_sync_fsm, manifest_sync, blob_fetch, crdt_buffer_sync,
// code_sync_rebase, code_sync_scan, and code_sync_paths with crdt2 gating.

import {
  isValidTag, CODE_SYNC_ROLES, EMPTY_CODE_HASH, TC_FLAG_FINAL, MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_MANIFEST_REQ, MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ, MESH_MSG_TAG_CODE_FILES_CHUNK, MESH_MSG_TAG_CODE_REBASE_CMD,
  MESH_MSG_TAG_CODE_CRDT, LOCAL_DEBOUNCE_MS, LOCAL_MAX_WAIT_MS, HEX64_RE, NODE_ID_SYNC_RE, MAX_CODE_EPOCH,
} from "./code_sync_constants.js";
import {
  utf8Enc, utf8Dec, toBytesOrEmpty, sha256HexSync, defaultSha256HexAsync, isSyncablePath,
  validateBatch, compareUtf8Bytes, compareCodeVersion, computeCodeHash, liveTagsOf,
  resolveEffectiveTag, isVmNotReadyError, MAX_ORPHANS_PER_TAG,
} from "./code_sync_paths.js";
import { decodeTagCodeFrame } from "./code_sync_codec.js";
import {
  scanLocalManifestFromVm, hydratePersistedTagStates, createBoundedBlobCache, entriesToRegister,
  registerToEntries, maxLamportOf, getKnownValidTags, buildCodeSyncMemberViews, parsePeerAnnounceHeader,
  computeManifestDiffChanges, computeLocalRegisterChanges, attachCrdtMetadataToChanges,
  encodeRegisterManifestFrames, assembleRegisterManifestChunk, wrapCrdtBufferHandle,
  computeDirtyOpenCountByTag, pickBestPeerForTag, buildAnnounceHeaderObj, fetchMissingBlobsFromPeers,
  resolveAndApplyDiskBatch, restampLiveRegisterEntries, buildTagStateFromAnnounce, buildEngineSnapshotObj,
  pushOrphanRecord, buildTagReleaseStatusMap, buildNextTagMeta, createTagCodeFrameSender,
} from "./code_sync_scan.js";
import { CRDT2_CAP, mergeRegisterEntries, computeManifestDigest, createManifestSync } from "./manifest_sync.js";
import { createBlobFetch } from "./blob_fetch.js";
import { normalizeCrlf, createCrdtBufferSync } from "./crdt_buffer_sync.js";
import { createCodeSyncRebase } from "./code_sync_rebase.js";
import { canUseCrdt, canAcceptCommit, createCodeSyncMailbox } from "./code_sync_fsm.js";

export const CODE_SYNC_EFFECT_HANDLER_KEYS = Object.freeze([
  "abort_fetch", "clear_timers", "arm_heartbeat", "begin_join_settle", "evaluate_join",
  "start_fetch", "start_apply", "start_commit", "start_tag_switch",
  "update_tag_switch_target", "finish_tag_switch", "announce", "announce_error", "retry_eval",
]);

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
  const log = (line) => { try { cfg.onLog?.(line); } catch {} }, isSyncEnabledRole = () => CODE_SYNC_ROLES.has(selfRole);

  let routingPolicy = cfg.routingPolicy ?? null, vm = cfg.vm ?? null, destroyed = false, scanGen = 0;
  let localTag = cfg.localTag && isValidTag(cfg.localTag) ? cfg.localTag : resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);
  let localManifest = [], localCodeHash = null, skippedOversize = [], localSyncProgress = null, lastError = null;
  let applyingRemoteCodeSync = 0, vmReadyInFlight = false, startInFlight = null, activeTagSwitchOpGen = 0, preStartTagSwitchTarget = null;
  let joinSettleTimer = null, heartbeatTimer = null, localDebounceTimer = null, localMaxWaitTimer = null;
  let pendingSyncHint = null, pendingApplyCtx = null, activeFetchAbort = null, protocolMismatch = null;
  let fallbackMutexChain = Promise.resolve(), pendingCrossTagPull = null;
  const tagMeta = new Map(), peerAnnounces = new Map(), lastAppliedCodeHash = new Map(), mismatchSince = new Map();
  const tagCodeOrphans = new Map(), peerFrameChains = new Map(), pendingLocalPaths = new Set();
  const joinExpected = new Set(), joinReceived = new Set(), crossTagStreams = new Map();
  const pendingResolvers = new Set(), blobCache = createBoundedBlobCache();
  let manifestSync = null, blobFetch = null, crdtSync = null, rebase = null, mailbox = null;

  const getConnectedPeers = () => (transport?.getPeers?.() || [])
    .filter((p) => p && typeof p.nodeId === "string" && p.nodeId !== selfNodeId && CODE_SYNC_ROLES.has(p.role))
    .map((p) => ({ ...p, effectiveTag: resolveEffectiveTag(p, routingPolicy) }));
  const pruneUnknownTags = () => { const known = getKnownValidTags(localTag, routingPolicy, getConnectedPeers()); for (const m of [tagMeta, tagCodeOrphans, lastAppliedCodeHash]) for (const k of Array.from(m.keys())) if (!known.has(k)) m.delete(k); };
  const runExclusive = (kind, fn) => { if (vm?.runExclusive) return vm.runExclusive(kind, fn); const r = fallbackMutexChain.then(() => fn(), () => fn()); fallbackMutexChain = r.catch(() => {}); return r; };
  const scanLocal = (rescan) => scanLocalManifestFromVm(vm, { rescan, fallbackManifest: localManifest, fallbackCodeHash: localCodeHash, fallbackSkippedOversize: skippedOversize, sha256, hashBytes });
  const getLocalSyncState = () => { const p = mailbox?.getState?.()?.phase || "stopped"; return lastError || p === "error" ? "error" : (p === "pulling" || p === "applying") ? "syncing" : "idle"; };
  const isCrdtReady = () => Boolean(!destroyed && isSyncEnabledRole() && canUseCrdt(mailbox.getState()) && localCodeHash !== null && (!tagMeta.has(localTag) || localCodeHash === tagMeta.get(localTag)?.codeHash));
  const queueSyncHint = (preferredPeerId = null, sourceHint = null) => { if (sourceHint) pendingSyncHint = sourceHint; else if (preferredPeerId && !pendingSyncHint) pendingSyncHint = { preferredPeerId }; };
  const clearJoinTimer = () => { if (joinSettleTimer) { clearTimeoutFn(joinSettleTimer); joinSettleTimer = null; } }, clearHeartbeat = () => { if (heartbeatTimer) { clearTimeoutFn(heartbeatTimer); heartbeatTimer = null; } };
  const clearDebounce = () => { if (localDebounceTimer) { clearTimeoutFn(localDebounceTimer); localDebounceTimer = null; } if (localMaxWaitTimer) { clearTimeoutFn(localMaxWaitTimer); localMaxWaitTimer = null; } };
  const hasPendingLocalChanges = () => pendingLocalPaths.size > 0 || Boolean(localDebounceTimer) || Boolean(localMaxWaitTimer);
  const trackResolver = (resolve, abortValue) => { const e = { resolve, abortValue }; pendingResolvers.add(e); return e; }, settleResolver = (e, value) => { if (e && pendingResolvers.delete(e)) e.resolve(value); };

  const persistSyncMetadata = () => { if (typeof cfg.onPersistTagCodeState === "function") try { cfg.onPersistTagCodeState({ tagCodeState: Object.fromEntries(Array.from(persistedLocalTagStates.entries()).filter(([t, s]) => isValidTag(t) && s).map(([t, s]) => [t, { ...s }])), verifiedRebaseCmds: rebase.getVerifiedRebaseCmdsObj() }); } catch {} };
  const buildTagCodeStateObj = () => Object.fromEntries(Array.from(tagMeta.entries(), ([t, s]) => [t, { ...s }]));
  const buildMemberViews = () => buildCodeSyncMemberViews({ localTag, selfNodeId, isSyncEnabled: isSyncEnabledRole(), localCodeHash, localSyncState: getLocalSyncState(), localSyncProgress, lastError, tagMeta, peers: getConnectedPeers(), peerAnnounces, mismatchSince, nowMs: now() });
  const getTagReleaseStatus = (tag) => buildTagReleaseStatusMap({ tagCodeState: buildTagCodeStateObj(), routingPolicy, memberViews: buildMemberViews(), nowMs: now(), tag });
  const getDirtyOpenCountByTag = () => computeDirtyOpenCountByTag(isSyncEnabledRole(), localTag, crdtSync, getConnectedPeers(), peerAnnounces);
  const getDirtyOpenCount = (tag = null) => (tag ? getDirtyOpenCountByTag()[tag] || 0 : crdtSync.getDirtyOpenCount());
  const getProtocolMismatch = () => protocolMismatch ? { peerId: protocolMismatch.peerId, peerCaps: [...protocolMismatch.peerCaps], message: protocolMismatch.message } : null;
  const getSnapshot = () => buildEngineSnapshotObj({ localTag, localCodeHash, localSyncState: getLocalSyncState(), localSyncProgress, lastError, skippedOversize, tagCodeState: buildTagCodeStateObj(), tagReleaseStatus: getTagReleaseStatus(), tagCodeOrphans, controllerRebaseEpoch: rebase.getControllerRebaseEpoch(), dirtyOpenCount: crdtSync.getDirtyOpenCount(localTag), dirtyOpenCountByTag: getDirtyOpenCountByTag(), protocolMismatch: getProtocolMismatch() });
  const emitState = () => { if (!destroyed) try { cfg.onStateChange?.(getSnapshot()); } catch {} };
  const buildAnnounceHeader = ({ allowUnsettled = false } = {}) => buildAnnounceHeaderObj({ localTag, cur: tagMeta.get(localTag), base: manifestSync.buildAnnounceHeader(), localCodeHash, localSyncState: getLocalSyncState(), localSyncProgress, lastError, dirtyCount: crdtSync.getDirtyOpenCount(localTag), nowMs: now(), allowUnsettled, crdt2Cap: CRDT2_CAP });
  const { sendOrBroadcastWire, sendEncodedFrame, sendAnnounce } = createTagCodeFrameSender({ transport, compress, isDestroyed: () => destroyed, isSyncEnabledRole, isPeerCrdt2: (pid) => manifestSync.isPeerCrdt2(pid), getConnectedPeers, buildAnnounceHeader });
  const markConverged = (tag, st, { announce = true } = {}) => { lastAppliedCodeHash.set(tag, st.codeHash); persistedLocalTagStates.set(tag, { ...st }); localSyncProgress = null; lastError = null; persistSyncMetadata(); emitState(); if (announce) void sendAnnounce(); };
  const adoptPersistedState = (persisted, entries, { announce = false } = {}) => { manifestSync.setLocalState({ tag: localTag, rebaseEpoch: persisted.rebaseEpoch, entries: entriesToRegister(entries, persisted.codeEpoch, persisted.updatedByNodeId) }); tagMeta.set(localTag, { ...persisted }); lastAppliedCodeHash.set(localTag, persisted.codeHash); localSyncProgress = null; lastError = null; emitState(); if (announce) void sendAnnounce(); };
  const updateLocalTagMetaFromReg = (reg, opts = {}) => { const next = buildNextTagMeta({ localTag, prev: tagMeta.get(localTag) || null, peerAnn: opts.sourcePeerId ? peerAnnounces.get(opts.sourcePeerId) : null, digest: computeManifestDigest(reg), rebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), reg, selfNodeId, nowMs: now(), ...opts }); tagMeta.set(localTag, next); return next; };
  const seedLocalTag = (entries, metaOpts, { announce = true } = {}) => { manifestSync.setLocalState({ tag: localTag, rebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), entries: entriesToRegister(entries, metaOpts.codeEpoch, metaOpts.updatedByNodeId) }); markConverged(localTag, updateLocalTagMetaFromReg(manifestSync.getRegister(localTag), metaOpts), { announce }); };
  const setErrState = (code, detail, announce = false) => { lastError = { code, detail, atMs: now() }; localSyncProgress = null; emitState(); if (announce) void sendAnnounce(); return lastError; };
  const commitLocalTagState = (cur, lamport) => { const nextSt = updateLocalTagMetaFromReg(manifestSync.getRegister(localTag), { baseCodeHash: cur ? cur.baseCodeHash : null, lastRebaseFromTag: cur ? cur.lastRebaseFromTag : null, codeEpoch: lamport, updatedByNodeId: selfNodeId }); persistedLocalTagStates.set(localTag, { ...nextSt }); lastAppliedCodeHash.delete(localTag); localSyncProgress = null; lastError = null; persistSyncMetadata(); emitState(); return nextSt; };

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
    getVerifiedRebaseEpoch: (t) => rebase.getVerifiedRebaseEpoch(t), sendFrame: sendEncodedFrame, now,
    onEntriesMerged: (ev) => {
      if (destroyed || ev.tag !== localTag) return;
      const st = updateLocalTagMetaFromReg(ev.register, { sourcePeerId: ev.sourcePeerId, rebased: ev.rebased });
      if (!mailbox.getState().hasVm || localCodeHash === null) return emitState();
      if (localCodeHash === ev.digest) { markConverged(localTag, st); if (mailbox.getState().phase === "waiting_live") mailbox.dispatch({ type: "join_settled", outcome: "converged" }); }
      else { queueSyncHint(ev.sourcePeerId || null, null); mailbox.dispatch({ type: "need_sync", peerId: ev.sourcePeerId || null }); }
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
    now, setTimeoutFn, clearTimeoutFn, setIntervalFn, clearIntervalFn, onLog: log, canAnswerPeers: () => isCrdtReady(),
    getPeers: () => getConnectedPeers().map((p) => ({ nodeId: p.nodeId, role: p.role, effectiveTag: p.effectiveTag, label: p.label || p.nodeId, caps: manifestSync.isPeerCrdt2(p.nodeId) ? [CRDT2_CAP] : [] })),
    getVerifiedRebaseEpoch: (t) => rebase.getVerifiedRebaseEpoch(t),
    getPathLamport: (p, t) => Number(manifestSync.getRegister(t || localTag)?.get(p)?.lamport || 0),
    sendFrame: (peerId, msgType, payload) => (!destroyed && manifestSync.isPeerCrdt2(peerId)) ? (transport?.sendFrame?.(peerId, msgType, 0, payload, { bulk: false }) ?? false) : false,
    onDirtyChange: (p, info) => { try { cfg.onCrdtDirtyChange?.(p, info); } catch {} emitState(); void sendAnnounce(); },
    onBufferRebound: (p, buf) => { try { cfg.onCrdtBufferRebound?.(p, wrapCrdtBufferHandle(buf, crdtSync.closeBuffer)); } catch {} },
    onBufferClosed: (p, info) => { try { cfg.onCrdtBufferClosed?.(p, info); } catch {} },
    onExternalConflict: (p, info) => { try { cfg.onCrdtExternalConflict?.(p, info); } catch {} }, onRemoteRename: (info) => { try { cfg.onCrdtRemoteRename?.(info); } catch {} }, onRemoteCursorsChange: (p, cursors) => { try { cfg.onCrdtCursorsChange?.(p, cursors); } catch {} },
  });

  async function runFetchOp(opGen, peerId = null, sourceHint = null) {
    if (destroyed || mailbox.getState().opGen !== opGen) return;
    queueSyncHint(peerId, sourceHint); const hint = pendingSyncHint; pendingSyncHint = null;
    const targetTag = localTag, targetEpoch = rebase.getVerifiedRebaseEpoch(targetTag);
    const reg = manifestSync.getRegister(targetTag), liveEntries = registerToEntries(reg), targetDigest = computeManifestDigest(reg);
    if (localCodeHash === targetDigest) { if (tagMeta.has(targetTag) && !lastError) markConverged(targetTag, tagMeta.get(targetTag)); return mailbox.dispatch({ type: "fetch_done", opGen, skipped: true }); }
    const blobTag = hint?.blobSourceTag || targetTag, blobEpoch = hint?.blobSourceEpoch ?? rebase.getVerifiedRebaseEpoch(blobTag);
    const candidates = getConnectedPeers().filter((p) => p.effectiveTag === blobTag && manifestSync.isPeerCrdt2(p.nodeId));
    if (hint?.preferredPeerId) candidates.sort((a, b) => (a.nodeId === hint.preferredPeerId ? -1 : b.nodeId === hint.preferredPeerId ? 1 : 0));
    localSyncProgress = { targetCodeHash: targetDigest, pct: 0 }; lastError = null; emitState();
    const fRes = await fetchMissingBlobsFromPeers({ localManifest, liveEntries, reg, blobCache, crdtSync, candidates, blobFetch, blobTag, blobEpoch, setAbort: (ac, owner) => { if (ac) activeFetchAbort = ac; else if (!owner || activeFetchAbort === owner) activeFetchAbort = null; } });
    if (destroyed || mailbox.getState().opGen !== opGen || localTag !== targetTag) return;
    if (!fRes.ok) {
      if (fRes.noCandidates) { localSyncProgress = null; emitState(); return mailbox.dispatch({ type: "fetch_failed", opGen, noCandidates: true }); }
      return mailbox.dispatch({ type: "fetch_failed", opGen, error: setErrState(String(fRes.error?.message || "fetch_failed"), String(fRes.error?.message || fRes.error), false) });
    }
    pendingApplyCtx = { targetTag, targetEpoch, targetDigest, fetched: fRes.fetched, hint };
    mailbox.dispatch({ type: "fetch_done", opGen, skipped: false });
  }

  async function runApplyOp(opGen) {
    const ctx = pendingApplyCtx; pendingApplyCtx = null;
    if (!ctx || destroyed || mailbox.getState().opGen !== opGen) return;
    let doneEv = null;
    await runExclusive("code_sync_apply", async () => {
      if (destroyed || mailbox.getState().opGen !== opGen || localTag !== ctx.targetTag) return;
      const curReg = manifestSync.getRegister(ctx.targetTag), curEntries = registerToEntries(curReg);
      if (computeManifestDigest(curReg) !== ctx.targetDigest) { if (ctx.hint) pendingSyncHint = ctx.hint; doneEv = { type: "apply_requeue", opGen }; return; }
      if (localCodeHash === ctx.targetDigest) { localSyncProgress = null; lastError = null; doneEv = { type: "apply_done", opGen }; return; }
      const version = tagMeta.get(ctx.targetTag) || { tag: ctx.targetTag, rebaseEpoch: ctx.targetEpoch, codeEpoch: 1, codeHash: ctx.targetDigest, updatedByNodeId: selfNodeId };
      const res = await resolveAndApplyDiskBatch({ vm, hashBytes, localManifest, curEntries, curReg, fetched: ctx.fetched, blobCache, crdtSync, targetTag: ctx.targetTag, version, hintPeerId: ctx.hint?.preferredPeerId || null, onBeginApply: () => { applyingRemoteCodeSync += 1; }, onEndApply: () => { applyingRemoteCodeSync = Math.max(0, applyingRemoteCodeSync - 1); } });
      if (destroyed || mailbox.getState().opGen !== opGen || localTag !== ctx.targetTag) return;
      if (res.status === "aborted") { localSyncProgress = null; emitState(); doneEv = { type: "apply_failed", opGen, aborted: true }; return; }
      if (res.status === "missing_local_copy") { await refreshDiskScan(); if (ctx.hint) pendingSyncHint = ctx.hint; doneEv = { type: "apply_requeue", opGen }; return; }
      if (res.status === "requeue") { if (ctx.hint) pendingSyncHint = ctx.hint; doneEv = { type: "apply_requeue", opGen }; return; }
      if (res.status === "vm_not_ready") { localSyncProgress = null; lastError = null; emitState(); doneEv = { type: "apply_failed", opGen, vmNotReady: true }; return; }
      if (res.status === "error") { doneEv = { type: "apply_failed", opGen, error: setErrState(res.code, res.detail, false) }; return; }
      localManifest = curEntries; localCodeHash = ctx.targetDigest;
      lastAppliedCodeHash.set(ctx.targetTag, ctx.targetDigest); persistedLocalTagStates.set(ctx.targetTag, { ...version }); localSyncProgress = null;
      if (res.postApply?.ok === false) { const errObj = setErrState("post_apply_failed", String(res.postApply.error || res.postApply.reason || "Post-apply failed"), false); persistSyncMetadata(); doneEv = { type: "apply_done", opGen, postApplyError: errObj }; }
      else { lastError = null; persistSyncMetadata(); emitState(); doneEv = { type: "apply_done", opGen }; }
    });
    if (doneEv && !destroyed && mailbox.getState().opGen === opGen) mailbox.dispatch(doneEv);
  }

  async function runCommitTask(task, opGen, bodyFn, fallbackResult) {
    const isFsmOp = opGen !== null, isStale = () => destroyed || (isFsmOp && mailbox.getState().opGen !== opGen);
    let doneEv = null, out = { announce: false, value: fallbackResult };
    const done = (ev, announce = false, value = fallbackResult) => { doneEv = ev; return { announce, value }; };
    try {
      out = await runExclusive("code_sync_commit", () => bodyFn(isStale, done)) || out;
      if (out.announce && !destroyed) await sendAnnounce();
    } catch (err) {
      const msg = String(err?.message || err);
      out = { announce: false, value: fallbackResult ? { ok: false, reason: msg } : null };
      if (isFsmOp && !isStale() && !doneEv) doneEv = { type: "commit_failed", opGen, error: setErrState("commit_failed", msg, false) };
    } finally {
      if (isFsmOp && !isStale()) mailbox.dispatch(doneEv || { type: "commit_done", opGen, needSync: false });
      if (task?.resolverEntry) settleResolver(task.resolverEntry, out.value);
    }
    return out.value;
  }

  const runLocalCommit = (task, opGen) => runCommitTask(task, opGen, async (isStale, done) => {
    if (isStale() || !isSyncEnabledRole() || !vm || applyingRemoteCodeSync > 0) return null;
    const startTag = localTag, prevHash = localCodeHash, baseManifest = localManifest;
    let scan;
    try { scan = await scanLocal(task?.rescan !== false); }
    catch (err) { if (isVmNotReadyError(err)) return done({ type: "commit_failed", opGen, vmNotReady: true }); throw err; }
    skippedOversize = scan.skippedOversize;
    if (isStale() || applyingRemoteCodeSync > 0 || localTag !== startTag) return null;
    const batchCheck = validateBatch(scan.entries, []);
    if (!batchCheck.ok) return done({ type: "commit_failed", opGen, error: setErrState(batchCheck.code, batchCheck.detail, false) }, true);
    localManifest = scan.entries; localCodeHash = scan.codeHash;
    const cur = tagMeta.get(localTag) || null;
    let changes = null;
    if (cur && prevHash !== cur.codeHash) {
      changes = prevHash !== null ? computeManifestDiffChanges(scan.entries, baseManifest, manifestSync.getRegister(localTag)) : [];
      if (!changes.length) {
        if (scan.codeHash === cur.codeHash) { markConverged(localTag, cur, { announce: false }); return done({ type: "commit_done", opGen, needSync: false }, true); }
        return done({ type: "commit_done", opGen, needSync: true });
      }
    } else {
      if (cur && (scan.codeHash === cur.codeHash || scan.codeHash === lastAppliedCodeHash.get(localTag))) return done({ type: "commit_done", opGen, needSync: false });
      changes = computeLocalRegisterChanges(scan.entries, manifestSync.getRegister(localTag));
      if (!changes.length && cur) return done({ type: "commit_done", opGen, needSync: false });
    }
    let lamport = (cur?.codeEpoch || 0) + 1;
    if (changes.length > 0) {
      if (!(await attachCrdtMetadataToChanges({ changes, crdtSync, vm, hashBytes, normalizeCrlf, blobCache, shouldAbort: () => isStale() || localTag !== startTag })) || isStale()) return null;
      const res = await manifestSync.commitLocalChanges(changes);
      if (!res.ok) return done({ type: "commit_failed", opGen, error: setErrState(res.code, res.detail, false) }, true);
      lamport = Math.max(res.lamport, lamport);
    }
    if (lamport > MAX_CODE_EPOCH) return done({ type: "commit_failed", opGen, error: setErrState("limit:epoch", "Code epoch limit exceeded", false) }, true);
    const nextSt = commitLocalTagState(cur, lamport);
    return done({ type: "commit_done", opGen, needSync: localCodeHash !== nextSt.codeHash }, true, nextSt);
  }, null);

  const executeCheckpointSave = (task, opGen) => runCommitTask(task, opGen, async (isStale, done) => {
    if (isStale() || !isSyncEnabledRole()) return { announce: false, value: { ok: false, reason: destroyed ? "destroyed" : "aborted" } };
    if (task.tag && task.tag !== localTag) return done({ type: "commit_done", opGen, needSync: false }, false, { ok: false, reason: "tag_changed" });
    if (task.deferred && typeof vm?.readFileBytes === "function") {
      try {
        const diskBytes = toBytesOrEmpty(await vm.readFileBytes(task.path));
        if ((await hashBytes(diskBytes)) !== task.sha) return done({ type: "commit_done", opGen, needSync: false }, false, { ok: false, reason: "stale_disk" });
      } catch {
        return done({ type: "commit_done", opGen, needSync: false }, false, { ok: false, reason: "stale_disk" });
      }
      if (isStale()) return { announce: false, value: { ok: false, reason: "aborted" } };
    }
    const effectiveDocKey = task.docKey || crdtSync.getOpenBuffer(task.path)?.docKey || null;
    const cp = crdtSync.checkpointSave(task.path, { committedSha256: task.sha, committedNormalizedSha: task.normSha, docKey: effectiveDocKey, rawBytes: task.bytes });
    blobCache.set(task.sha, task.bytes);
    const commit = await manifestSync.commitLocalChanges([{ path: task.path, sha256: task.sha, size: task.bytes.byteLength, kind: "text", docKey: effectiveDocKey, committedNormalizedSha: task.normSha }]);
    if (isStale()) return { announce: false, value: { ok: false, reason: "aborted" } };
    if (!commit.ok) return done({ type: "commit_failed", opGen, error: setErrState(commit.code, commit.detail, false) }, false, commit);
    localManifest = [...localManifest.filter((e) => e.path !== task.path), { path: task.path, size: task.bytes.byteLength, sha256: task.sha }].sort((a, b) => compareUtf8Bytes(a.path, b.path));
    localCodeHash = computeCodeHash(localManifest);
    const cur = tagMeta.get(localTag) || null, nextSt = commitLocalTagState(cur, Math.max(commit.lamport, (cur?.codeEpoch || 0) + 1));
    return done({ type: "commit_done", opGen, needSync: localCodeHash !== nextSt.codeHash }, true, { ok: true, path: task.path, sha256: task.sha, committedNormalizedSha: task.normSha, docKey: effectiveDocKey, digest: localCodeHash, checkpoint: cp });
  }, { ok: false, reason: "aborted" });

  const requestCrossTagManifest = (req) => { pendingCrossTagPull = req; return sendEncodedFrame(req.sourcePeerId, MESH_MSG_TAG_CODE_MANIFEST_REQ, { flags: TC_FLAG_FINAL, header: { tag: req.sourceTag, rebaseEpoch: req.sourceRebaseEpoch, purpose: req.kind, haveDigest: localCodeHash || EMPTY_CODE_HASH } }); };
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
      markConverged(localTag, nextState); mailbox.dispatch({ type: "rebase_verified", needSync: false }); return true;
    }
    const holder = getConnectedPeers().find((p) => p.effectiveTag === payload.sourceTag && manifestSync.isPeerCrdt2(p.nodeId));
    pendingCrossTagPull = { kind: "rebase", targetTag: localTag, targetRebaseEpoch: payload.rebaseEpoch, sourceTag: payload.sourceTag, sourceRebaseEpoch: rebase.getVerifiedRebaseEpoch(payload.sourceTag), sourceCodeHash: payload.sourceCodeHash, targetCodeEpoch: payload.targetCodeEpoch, authorNodeId: payload.controllerNodeId, sourcePeerId: holder?.nodeId || null };
    if (holder) void requestCrossTagManifest(pendingCrossTagPull);
    mailbox.dispatch({ type: "rebase_verified", awaitingManifest: true }); emitState(); return true;
  }

  function evaluateJoinDecision(settleOpGen = null) {
    const st = mailbox.getState();
    if (destroyed || !isSyncEnabledRole() || st.phase === "stopped") return;
    const done = (outcome, extra = {}) => mailbox.dispatch(st.phase === "join_settling" ? { type: "join_settled", opGen: settleOpGen ?? st.opGen, outcome, ...extra } : outcome === "waiting_live" ? { type: "live_unknown" } : outcome === "need_sync" ? { type: "need_sync", ...extra } : { type: "join_settled", outcome: "converged" });
    const peers = getConnectedPeers(), { best: bestSame, bestId: bestSameId } = pickBestPeerForTag(peers, peerAnnounces, localTag);
    if (bestSame) {
      const cur = tagMeta.get(localTag), chosen = !cur || compareCodeVersion(bestSame, cur) >= 0 ? bestSame : cur;
      tagMeta.set(localTag, chosen);
      if (!manifestSync.getRegister(localTag).size || computeManifestDigest(manifestSync.getRegister(localTag)) !== chosen.codeHash) {
        void sendEncodedFrame(bestSameId, MESH_MSG_TAG_CODE_MANIFEST_REQ, { flags: TC_FLAG_FINAL, header: { tag: localTag, rebaseEpoch: chosen.rebaseEpoch, haveDigest: localCodeHash || EMPTY_CODE_HASH } });
        return done("waiting_live");
      }
      if (localCodeHash === chosen.codeHash) { if (!lastError) markConverged(localTag, chosen); return done("converged"); }
      queueSyncHint(bestSameId, null); return done("need_sync", { peerId: bestSameId });
    }
    const { refLiveTag } = liveTagsOf(routingPolicy);
    if (localTag === refLiveTag) {
      if (!isController && peers.some((p) => p.effectiveTag === localTag && p.role === "control")) { done("waiting_live"); return emitState(); }
      if (!tagMeta.has(localTag) && localCodeHash !== null) { seedLocalTag(localManifest, { baseCodeHash: null, lastRebaseFromTag: null, codeEpoch: 1, updatedByNodeId: selfNodeId }); return done("converged"); }
      emitState(); void sendAnnounce(); return done(tagMeta.has(localTag) && localCodeHash === tagMeta.get(localTag).codeHash ? "converged" : tagMeta.has(localTag) && localCodeHash !== null ? "need_sync" : "waiting_live");
    }
    const { best: bestLive, bestId: bestLiveId } = pickBestPeerForTag(peers, peerAnnounces, refLiveTag), persisted = persistedLocalTagStates.get(localTag) || tagMeta.get(localTag) || null;
    if (persisted && localCodeHash && localCodeHash !== EMPTY_CODE_HASH && persisted.codeHash === localCodeHash) {
      if (bestLive) tagMeta.set(refLiveTag, bestLive);
      adoptPersistedState(persisted, localManifest, { announce: true }); return done("converged");
    }
    if (!bestLive) { done("waiting_live"); return emitState(); }
    tagMeta.set(refLiveTag, bestLive);
    if (localCodeHash === null || !mailbox.getState().hasVm) return emitState();
    const nextEp = Math.max(tagMeta.get(localTag)?.codeEpoch || 0, maxLamportOf(manifestSync.getRegister(localTag))) + 1;
    if (localCodeHash === bestLive.codeHash) { seedLocalTag(localManifest, { rebased: true, baseCodeHash: bestLive.codeHash, lastRebaseFromTag: refLiveTag, codeEpoch: nextEp, updatedByNodeId: selfNodeId }); return done("converged"); }
    void requestCrossTagManifest({ kind: "fork", targetTag: localTag, targetRebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), sourceTag: refLiveTag, sourceRebaseEpoch: bestLive.rebaseEpoch, sourceCodeHash: bestLive.codeHash, targetCodeEpoch: nextEp, authorNodeId: selfNodeId, sourcePeerId: bestLiveId });
    done("waiting_live");
  }

  const armJoinTimer = (opGen) => { if (!joinSettleTimer) joinSettleTimer = setTimeoutFn(() => { joinSettleTimer = null; if (!destroyed && mailbox.getState().opGen === opGen) completeJoinSettle(opGen); }, joinSettleMs); };
  const completeJoinSettle = (opGen) => { const st = mailbox.getState(); if (destroyed || st.phase !== "join_settling" || (opGen !== undefined && st.opGen !== opGen)) return; clearJoinTimer(); joinExpected.clear(); joinReceived.clear(); evaluateJoinDecision(opGen); };
  function beginJoinSettle(opGen) {
    clearJoinTimer(); joinExpected.clear(); joinReceived.clear();
    const peers = getConnectedPeers();
    if (!peers.length) {
      if ((Number(transport?.getTopologyPeerCount?.()) || 0) > 0) return armJoinTimer(opGen);
      const persisted = persistedLocalTagStates.get(localTag) || null;
      if (persisted && localCodeHash && localCodeHash !== EMPTY_CODE_HASH && persisted.codeHash === localCodeHash) { adoptPersistedState(persisted, localManifest, { announce: true }); mailbox.dispatch({ type: "join_settled", opGen, outcome: "converged" }); }
      else if (isController && localCodeHash !== null) {
        if (!tagMeta.has(localTag)) seedLocalTag(localManifest, { baseCodeHash: null, lastRebaseFromTag: null, codeEpoch: 1, updatedByNodeId: selfNodeId }, { announce: true });
        else { emitState(); void sendAnnounce(); }
        mailbox.dispatch({ type: "join_settled", opGen, outcome: "converged" });
      }
      return;
    }
    for (const p of peers) { joinExpected.add(p.nodeId); const a = peerAnnounces.get(p.nodeId); if (a && (a.applied || a.codeEpoch > 0)) joinReceived.add(p.nodeId); }
    if (joinReceived.size >= joinExpected.size) completeJoinSettle(opGen); else armJoinTimer(opGen);
  }
  function finishLocalTagSwitch(nextTag) {
    if (destroyed || !isValidTag(nextTag) || nextTag === localTag) return;
    activeFetchAbort?.abort(); clearDebounce(); pendingLocalPaths.clear(); pendingCrossTagPull = null; pendingSyncHint = null; pendingApplyCtx = null;
    for (const b of crdtSync.getOpenBuffers(localTag)) crdtSync.closeBuffer(b.path);
    localTag = nextTag; localSyncProgress = null; lastError = null; pruneUnknownTags(); emitState();
  }
  function scheduleHeartbeat() {
    clearHeartbeat();
    if (destroyed || mailbox.getState().phase === "stopped" || !isSyncEnabledRole() || !Number.isFinite(heartbeatMs) || heartbeatMs <= 0) return;
    const g = scanGen;
    heartbeatTimer = setTimeoutFn(() => { heartbeatTimer = null; if (!destroyed && g === scanGen && mailbox.getState().phase !== "stopped") { void sendAnnounce(); scheduleHeartbeat(); } }, Math.max(50, Math.round(heartbeatMs * (0.8 + 0.4 * random()))));
  }

  const effectHandlers = {
    abort_fetch: () => activeFetchAbort?.abort(), clear_timers: () => { clearDebounce(); clearJoinTimer(); clearHeartbeat(); },
    arm_heartbeat: scheduleHeartbeat, begin_join_settle: (e) => beginJoinSettle(e.opGen), evaluate_join: () => evaluateJoinDecision(),
    start_fetch: (e) => void runFetchOp(e.opGen, e.peerId, e.sourceHint), start_apply: (e) => void runApplyOp(e.opGen),
    start_commit: (e) => void (e.kind === "editor_save" ? executeCheckpointSave(e.payload, e.opGen) : runLocalCommit(e.payload || { rescan: e.rescan !== false }, e.opGen)),
    start_tag_switch: (e) => { activeTagSwitchOpGen = e.opGen; void runLocalCommit({ rescan: true }, null).catch(() => {}).finally(() => { if (!destroyed) mailbox.dispatch({ type: "tag_switch_done", opGen: activeTagSwitchOpGen }); }); },
    update_tag_switch_target: (e) => { activeTagSwitchOpGen = e.opGen; }, finish_tag_switch: (e) => finishLocalTagSwitch(e.targetTag),
    announce: () => void sendAnnounce(), announce_error: () => void sendAnnounce(), retry_eval: () => { if (vm) void notifyVmReady(); },
  };
  mailbox = createCodeSyncMailbox({
    onTransition: (prev, next) => { if (!destroyed && !canUseCrdt(prev) && canUseCrdt(next) && isCrdtReady()) try { cfg.onCrdtConvergenceReady?.({ localTag, localCodeHash, phase: next.phase }); } catch {} },
    onPostponeDropped: (ev, reason) => { if (ev?.payload?.resolverEntry) settleResolver(ev.payload.resolverEntry, reason === "stopped" ? ev.payload.resolverEntry.abortValue : { ok: false, reason: reason === "coalesced" ? "coalesced" : "queue_overflow" }); },
    runEffect: (eff) => { if (!destroyed) effectHandlers[eff.type]?.(eff); },
  });

  async function processIncomingFrame({ peerId, peerRole, peerVariant = "blue", msgType, payload } = {}) {
    if (destroyed || !isSyncEnabledRole() || !CODE_SYNC_ROLES.has(peerRole) || typeof peerId !== "string" || !peerId || peerId === selfNodeId) return;
    if (msgType === MESH_MSG_TAG_CODE_CRDT) return void (manifestSync.isPeerCrdt2(peerId) && crdtSync.handleIncomingFrame(peerId, msgType, payload));
    let frame; try { frame = await decodeTagCodeFrame(payload, { decompress }); } catch (err) { return log(`[code-sync] Dropped malformed frame from ${peerId} (${err?.message || err})`); }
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
        const cand = buildTagStateFromAnnounce(res.tag, ann); if (!tagMeta.has(res.tag) || compareCodeVersion(cand, tagMeta.get(res.tag)) > 0) tagMeta.set(res.tag, cand);
      }
      if (res.tag === localTag && ann.baseCodeHash && tagMeta.has(localTag) && !tagMeta.get(localTag).baseCodeHash) { tagMeta.get(localTag).baseCodeHash = ann.baseCodeHash; tagMeta.get(localTag).lastRebaseFromTag = ann.lastRebaseFromTag; }
      const st = mailbox.getState();
      if (st.phase === "join_settling" && (joinExpected.has(peerId) || !joinExpected.size) && (ann.applied || ann.codeEpoch > 0)) { joinReceived.add(peerId); if (!joinExpected.size || joinReceived.size >= joinExpected.size) completeJoinSettle(st.opGen); }
      else if ((st.phase === "waiting_live" || (st.joinSettled && !tagMeta.has(localTag))) && (res.tag === liveTagsOf(routingPolicy).refLiveTag || res.tag === localTag)) evaluateJoinDecision();
      if (pendingCrossTagPull && !pendingCrossTagPull.sourcePeerId && res.tag === pendingCrossTagPull.sourceTag && ann.applied) { pendingCrossTagPull.sourcePeerId = peerId; void requestCrossTagManifest(pendingCrossTagPull); }
      return emitState();
    }
    if (msgType === MESH_MSG_TAG_CODE_DELTA) return void manifestSync.handleRegisterDelta(peerId, peerRole, peerVariant, frame);
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ) {
      const h = frame.header, eff = resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, routingPolicy);
      if (h?.tag === localTag && eff !== localTag && (h.purpose === "fork" || h.purpose === "rebase")) {
        if (!manifestSync.isPeerCrdt2(peerId) || h.rebaseEpoch !== rebase.getVerifiedRebaseEpoch(localTag) || (h.purpose === "fork" && !liveTagsOf(routingPolicy).liveSet.has(localTag))) return;
        const reg = manifestSync.getRegister(localTag);
        for (const f of encodeRegisterManifestFrames(reg, computeManifestDigest(reg), localTag, h.rebaseEpoch)) if (!destroyed) await sendEncodedFrame(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, f);
        return;
      }
      return void (await manifestSync.handleManifestReq(peerId, peerRole, peerVariant, frame));
    }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_RES) {
      const h = frame.header;
      if (!h?.tag || h.tag === localTag) return void manifestSync.handleManifestRes(peerId, peerRole, peerVariant, frame);
      const req = pendingCrossTagPull, eff = resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, routingPolicy);
      if (!req || !manifestSync.isPeerCrdt2(peerId) || eff !== h.tag || req.sourceTag !== h.tag || h.rebaseEpoch !== rebase.getVerifiedRebaseEpoch(h.tag)) return;
      const parsed = assembleRegisterManifestChunk(crossTagStreams, `${peerId}|${h.tag}|${h.rebaseEpoch}`, h, frame.body);
      const merged = parsed ? mergeRegisterEntries(new Map(), parsed) : null;
      if (!merged?.ok || req.targetTag !== localTag || (req.sourceCodeHash && merged.digest !== req.sourceCodeHash)) return;
      pendingCrossTagPull = null;
      if (!manifestSync.setLocalState({ tag: localTag, rebaseEpoch: req.targetRebaseEpoch, entries: restampLiveRegisterEntries(merged.register, req.targetCodeEpoch, req.authorNodeId) }).ok) return;
      if (req.kind === "rebase") for (const b of crdtSync.getOpenBuffers(localTag)) if (b.rebaseEpoch !== req.targetRebaseEpoch) crdtSync.closeBuffer(b.path);
      updateLocalTagMetaFromReg(manifestSync.getRegister(localTag), { rebased: true, baseCodeHash: merged.digest, lastRebaseFromTag: req.sourceTag, codeEpoch: req.targetCodeEpoch, updatedByNodeId: req.authorNodeId });
      const hint = { preferredPeerId: peerId, blobSourceTag: req.sourceTag, blobSourceEpoch: req.sourceRebaseEpoch };
      queueSyncHint(peerId, hint); return void mailbox.dispatch({ type: "need_sync", peerId, sourceHint: hint });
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
  function noteLocalChange(relPaths = []) {
    if (destroyed || !isSyncEnabledRole()) return;
    for (const p of Array.isArray(relPaths) ? relPaths : typeof relPaths === "string" ? [relPaths] : []) if (p) pendingLocalPaths.add(p);
    if (applyingRemoteCodeSync > 0) return void mailbox.dispatch({ type: "local_dirty", rescan: false });
    if (localDebounceTimer) { clearTimeoutFn(localDebounceTimer); localDebounceTimer = null; }
    if (!localMaxWaitTimer) localMaxWaitTimer = setTimeoutFn(() => { localMaxWaitTimer = null; void flushLocal({ rescan: true }).catch(() => {}); }, localMaxWaitMs);
    localDebounceTimer = setTimeoutFn(() => { localDebounceTimer = null; void flushLocal({ rescan: false }).catch(() => {}); }, localDebounceMs);
  }
  async function flushLocal({ rescan = true } = {}) {
    clearDebounce(); pendingLocalPaths.clear();
    if (destroyed || !isSyncEnabledRole() || !vm) return null;
    const st = mailbox.getState();
    if (st.phase === "stopped") return runLocalCommit({ rescan }, null);
    if (st.phase === "no_vm") {
      if (tagMeta.has(localTag) || st.joinSettled || getConnectedPeers().length > 0 || !isController) { await notifyVmReady(); return null; }
      if ((await refreshDiskScan()) !== "ok" || destroyed) return null;
      mailbox.dispatch({ type: "vm_ready" }); return tagMeta.has(localTag) ? { ...tagMeta.get(localTag) } : null;
    }
    if (st.phase === "converged" || (st.phase === "error" && st.hasVm && st.joinSettled && !st.waitingLiveUnknown && !st.dirtyDiskPending)) {
      return new Promise((resolve) => { mailbox.dispatch({ type: "local_dirty", rescan, payload: { rescan, resolverEntry: trackResolver(resolve, null) } }); });
    }
    mailbox.dispatch({ type: "local_dirty", rescan }); return null;
  }
  function setLocalTag(nextTag) {
    if (destroyed || !isValidTag(nextTag)) return false;
    const st = mailbox.getState(), flushFirst = Boolean(hasPendingLocalChanges() && vm);
    if (st.phase === "tag_switching") { if (nextTag === st.pendingTagSwitch) return false; mailbox.dispatch({ type: "tag_changed", targetTag: nextTag, flushFirst: true }); return true; }
    if (st.phase === "stopped" && preStartTagSwitchTarget !== null) { if (nextTag === preStartTagSwitchTarget) return false; preStartTagSwitchTarget = nextTag; return true; }
    if (nextTag === localTag) return false;
    if (flushFirst && tagMeta.has(localTag)) pushOrphanRecord(tagCodeOrphans, MAX_ORPHANS_PER_TAG, localTag, tagMeta.get(localTag), localManifest, "tag_switch_pending", now());
    if (st.phase !== "stopped") { mailbox.dispatch({ type: "tag_changed", targetTag: nextTag, flushFirst }); return true; }
    if (!flushFirst) { finishLocalTagSwitch(nextTag); return true; }
    const oldTag = localTag; preStartTagSwitchTarget = nextTag;
    void runLocalCommit({ rescan: true }, null).catch(() => {}).finally(() => { const tgt = preStartTagSwitchTarget; preStartTagSwitchTarget = null; if (!destroyed && isValidTag(tgt) && tgt !== localTag && localTag === oldTag) finishLocalTagSwitch(tgt); });
    return true;
  }
  function handleRoutingPolicyUpdate(nextPolicy) {
    routingPolicy = nextPolicy; pruneUnknownTags(); crdtSync.pruneNonTagPeers?.();
    const st = mailbox.getState(), curTarget = st.phase === "tag_switching" && st.pendingTagSwitch ? st.pendingTagSwitch : preStartTagSwitchTarget || localTag;
    const nextTag = resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);
    if (isValidTag(nextTag) && nextTag !== curTarget) return void setLocalTag(nextTag);
    if (st.phase === "waiting_live") evaluateJoinDecision();
    emitState();
  }
  async function refreshDiskScan() {
    const g = scanGen;
    try { const s = await scanLocal(true); if (destroyed || g !== scanGen) return "stale"; localManifest = s.entries; localCodeHash = s.codeHash; skippedOversize = s.skippedOversize; return "ok"; }
    catch (err) { if (isVmNotReadyError(err)) return "deferred"; log(`[code-sync] Scan deferred (${err?.message || err})`); return "err"; }
  }
  async function start() {
    if (destroyed || !isSyncEnabledRole()) return getSnapshot();
    if (startInFlight) return startInFlight;
    startInFlight = (async () => {
      if (mailbox.getState().phase !== "stopped") return getSnapshot();
      scanGen += 1;
      const hasVm = vm ? (await refreshDiskScan()) === "ok" : false;
      if (!destroyed) mailbox.dispatch({ type: "start", hasVm });
      emitState(); return getSnapshot();
    })().finally(() => { startInFlight = null; });
    return startInFlight;
  }
  async function notifyVmReady() {
    const st = mailbox.getState();
    if (destroyed || st.phase === "stopped" || !isSyncEnabledRole() || !vm || vmReadyInFlight || (st.hasVm && localCodeHash !== null)) return getSnapshot();
    vmReadyInFlight = true; const r = await refreshDiskScan(); vmReadyInFlight = false;
    if (r === "ok" && !destroyed) { mailbox.dispatch({ type: "vm_ready" }); emitState(); }
    return getSnapshot();
  }
  function handlePeerConnected(peerInfoOrId, role, variant) {
    if (destroyed || !isSyncEnabledRole()) return;
    const p = typeof peerInfoOrId === "string" ? { nodeId: peerInfoOrId, role: role || "web", variant: variant || "blue" } : peerInfoOrId;
    if (!p || !CODE_SYNC_ROLES.has(p.role) || p.nodeId === selfNodeId) return;
    void (async () => { if (manifestSync.isPeerCrdt2(p.nodeId)) { await rebase.replayProofsOnce(p.nodeId); crdtSync.onPeerConnected(p.nodeId); } await sendAnnounce(p.nodeId, { allowUnsettled: true }); })().catch(() => {});
    const st = mailbox.getState(); if (st.phase === "join_settling") { joinExpected.add(p.nodeId); armJoinTimer(st.opGen); } emitState();
  }
  function handlePeerDisconnected(peerId) {
    if (destroyed || !peerId) return;
    peerAnnounces.delete(peerId); peerFrameChains.delete(peerId); manifestSync.handlePeerDisconnected?.(peerId);
    if (protocolMismatch?.peerId === peerId) protocolMismatch = null;
    rebase.clearPeerProofs(peerId); crdtSync.onPeerDisconnected(peerId);
    const st = mailbox.getState();
    if (st.phase === "join_settling" && joinExpected.has(peerId)) { joinExpected.delete(peerId); joinReceived.delete(peerId); if (!joinExpected.size || joinReceived.size >= joinExpected.size) completeJoinSettle(st.opGen); }
    pruneUnknownTags(); const activeNonLocal = new Set(getConnectedPeers().map((p) => p.effectiveTag));
    for (const t of Array.from(tagMeta.keys())) if (t !== localTag && !activeNonLocal.has(t)) tagMeta.delete(t);
    emitState();
  }
  async function openCrdtBuffer({ path, rawBytes, genesisSha = null, existingDocKey = null, seedUtf16Length = null, skipProbe = false } = {}) {
    if (!isCrdtReady() || !isSyncablePath(path)) return null;
    let bytes = rawBytes; if (bytes === undefined && vm?.readFileBytes) try { bytes = await vm.readFileBytes(path); } catch { return null; }
    if (bytes === undefined) return null;
    const res = await crdtSync.openBuffer({ path, tag: localTag, rebaseEpoch: rebase.getVerifiedRebaseEpoch(localTag), rawBytes: bytes, genesisSha, existingDocKey, seedUtf16Length, skipProbe });
    return res?.ok ? wrapCrdtBufferHandle(res.buffer, crdtSync.closeBuffer) : null;
  }
  async function checkpointCrdtSave({ path, rawBytes, sha256: givenSha = null, docKey = null } = {}) {
    if (destroyed || !isSyncEnabledRole() || !isSyncablePath(path)) return { ok: false, reason: "invalid" };
    const bytes = typeof rawBytes === "string" ? utf8Enc.encode(rawBytes) : toBytesOrEmpty(rawBytes);
    const sha = HEX64_RE.test(givenSha || "") ? givenSha.toLowerCase() : await hashBytes(bytes);
    let normSha = sha; try { normSha = sha256HexSync(normalizeCrlf(utf8Dec.decode(bytes))); } catch {}
    if (destroyed) return { ok: false, reason: "destroyed" };
    const st = mailbox.getState();
    if (st.phase === "stopped") return executeCheckpointSave({ path, bytes, sha, normSha, docKey, tag: localTag }, null);
    if (!canAcceptCommit(st)) {
      mailbox.dispatch({ type: "editor_save", payload: { path, bytes, sha, normSha, docKey, tag: localTag, deferred: true } });
      return { ok: true, deferred: true, path, sha256: sha, committedNormalizedSha: normSha, docKey };
    }
    return new Promise((resolve) => { mailbox.dispatch({ type: "editor_save", payload: { path, bytes, sha, normSha, docKey, tag: localTag, resolverEntry: trackResolver(resolve, { ok: false, reason: "destroyed" }) } }); });
  }
  async function rescanLocalManifestSilently() {
    if (destroyed || mailbox.getState().phase === "stopped" || !isSyncEnabledRole() || !vm || (await refreshDiskScan()) !== "ok") return false;
    if (!mailbox.getState().hasVm) { mailbox.dispatch({ type: "vm_ready" }); return true; }
    const t = tagMeta.get(localTag); if (t && localCodeHash === t.codeHash) { markConverged(localTag, t); if (mailbox.getState().phase === "waiting_live") mailbox.dispatch({ type: "join_settled", outcome: "converged" }); }
    return true;
  }
  function retrySync() {
    if (destroyed || !isSyncEnabledRole()) return;
    lastError = null; localSyncProgress = null;
    if (pendingCrossTagPull?.sourcePeerId) { void requestCrossTagManifest(pendingCrossTagPull); return emitState(); }
    const target = tagMeta.get(localTag); mailbox.dispatch({ type: "retry", needSync: Boolean(target && localCodeHash !== target.codeHash), waitingLive: !target }); emitState();
  }
  function destroy() {
    if (destroyed) return;
    destroyed = true; scanGen += 1; preStartTagSwitchTarget = null; mailbox.dispatch({ type: "stop" });
    for (const entry of Array.from(pendingResolvers)) settleResolver(entry, entry.abortValue);
    manifestSync.destroy(); blobFetch.destroy(); crdtSync.destroy(); peerFrameChains.clear(); blobCache.clear(); crossTagStreams.clear();
  }

  return {
    start, stop: destroy, destroy, isStarted: () => !destroyed && mailbox.getState().phase !== "stopped",
    isCrdtReady, getFsmState: () => mailbox.getState(), notifyVmReady, rescanLocalManifestSilently, refreshManifest: rescanLocalManifestSilently,
    setVmAdapter: (nextVm) => {
      const prevVm = vm;
      vm = nextVm || null;
      if (!vm || (prevVm && vm !== prevVm)) {
        scanGen += 1; localCodeHash = null; localManifest = [];
        if (!destroyed) mailbox.dispatch({ type: "vm_not_ready" });
      }
      const st = mailbox.getState();
      if (vm && st.phase !== "stopped" && !destroyed && (!st.hasVm || localCodeHash === null)) void notifyVmReady();
    },
    setLocalTag, handleRoutingPolicyUpdate, handlePolicyUpdated: handleRoutingPolicyUpdate,
    handlePeerConnected, handlePeerDisconnected, handleIncomingFrame, handleFrame: handleIncomingFrame,
    noteLocalChange, notifyLocalChange: noteLocalChange, flushLocal, syncTagFrom: rebase.syncTagFrom,
    requestTagRebase: rebase.syncTagFrom, retrySync, getLocalTag: () => localTag, getLocalCodeHash: () => localCodeHash,
    getLocalManifest: () => localManifest.map((e) => ({ ...e })),
    getPathRegisterEntry: (p) => { const e = manifestSync.getRegister(localTag)?.get(p); return e ? { ...e } : null; },
    getTagCodeState: buildTagCodeStateObj,
    getTagReleaseStatus, getMemberViews: buildMemberViews, getSnapshot, getProtocolMismatch,
    isApplyingRemoteCodeSync: () => applyingRemoteCodeSync > 0, openCrdtBuffer,
    closeCrdtBuffer: (p) => crdtSync.closeBuffer(p), renameCrdtBuffer: (o, n) => crdtSync.renameBuffer(o, n),
    checkpointCrdtSave, getOpenCrdtBuffer: (p) => wrapCrdtBufferHandle(crdtSync.getOpenBuffer(p), crdtSync.closeBuffer),
    publishCrdtCursor: (path, pos) => crdtSync.publishCursor?.(path, pos) ?? false,
    getRemoteCrdtCursors: (path) => crdtSync.getRemoteCursors?.(path) || [], getDirtyOpenCount, getDirtyOpenCountByTag,
  };
}
