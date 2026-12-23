// Per-path Lamport merge register and crdt2 protocol version gate for Stage B
// cluster code synchronization.

import { isPlainObject, concatUint8Arrays } from "../shared/bytes.js";
import {
  isValidTag, CODE_SYNC_ROLES, EMPTY_CODE_HASH, MAX_SYNC_FILES, MAX_SYNC_FILE_BYTES,
  MAX_SYNC_TOTAL_BYTES, SYNC_CHUNK_BYTES, TC_FLAG_FINAL, MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_MANIFEST_REQ, MESH_MSG_TAG_CODE_MANIFEST_RES,
  HEX64_RE, NODE_ID_SYNC_RE,
} from "./code_sync_constants.js";
import {
  utf8Enc, utf8Dec, cmpAscii, toBytesOrEmpty, isSyncablePath, findPathPrefixCollision,
  compareUtf8Bytes, computeCodeHash, liveTagsOf, resolveEffectiveTag,
  MAX_MANIFEST_BYTES, MAX_MANIFEST_SEQS,
} from "./code_sync_paths.js";

export const CRDT2_CAP = "crdt2";
export const JOIN_SETTLE_MS = 3000;
export const PROTOCOL_MISMATCH_MESSAGE = "Cluster peer is running an incompatible sync version, reload that tab";

const MAX_TOMBSTONES = MAX_SYNC_FILES * 2, CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/, INLINE_DELTA_JSON_MAX = 6 * 1024;
const fail = (code, detail) => ({ ok: false, code, detail });
const isNonNegInt = (n) => Number.isSafeInteger(n) && n >= 0;
const maxLamportOf = (reg) => { let m = 0; for (const e of reg.values()) if (e.lamport > m) m = e.lamport; return m; };
const parseJsonBytes = (bytes) => { try { return { ok: true, data: JSON.parse(utf8Dec.decode(bytes)) }; } catch { return { ok: false }; } };

function normalizeEntries(input) {
  if (input == null) return { ok: true, pairs: [] };
  if (input instanceof Map) return { ok: true, pairs: Array.from(input.entries()) };
  if (Array.isArray(input)) {
    const pairs = [];
    for (const item of input) { if (!isPlainObject(item) || typeof item.path !== "string") return fail("invalid_entry", "Item missing path"); pairs.push([item.path, item]); }
    return { ok: true, pairs };
  }
  return isPlainObject(input) ? { ok: true, pairs: Object.keys(input).map((p) => [p, input[p]]) } : fail("invalid_entry", "Unsupported register collection");
}

export function validateRegisterEntry(relPath, entry) {
  if (!isSyncablePath(relPath)) return fail("limit_path", `Invalid path (${String(relPath || "")})`);
  if (!isPlainObject(entry) || !isNonNegInt(entry.lamport)) return fail("invalid_entry", `Invalid entry (${relPath})`);
  if (typeof entry.nodeId !== "string" || !NODE_ID_SYNC_RE.test(entry.nodeId)) return fail("invalid_entry", `Invalid nodeId (${relPath})`);
  if (entry.deleted !== undefined && typeof entry.deleted !== "boolean") return fail("invalid_entry", `Invalid deleted (${relPath})`);
  if (entry.deleted === true) return { ok: true, entry: { lamport: entry.lamport, nodeId: entry.nodeId, deleted: true } };
  if (typeof entry.sha256 !== "string" || !HEX64_RE.test(entry.sha256)) return fail("invalid_entry", `Invalid sha256 (${relPath})`);
  if (!isNonNegInt(entry.size) || entry.size > MAX_SYNC_FILE_BYTES) return fail("limit_file", `Invalid size (${relPath})`);
  if (entry.kind !== "text" && entry.kind !== "binary") return fail("invalid_entry", `Invalid kind (${relPath})`);
  const out = { lamport: entry.lamport, nodeId: entry.nodeId, sha256: entry.sha256, size: entry.size, kind: entry.kind };
  if (entry.docKey != null) {
    if (typeof entry.docKey !== "string" || !entry.docKey.length || entry.docKey.length > 512 || CONTROL_CHAR_RE.test(entry.docKey)) return fail("invalid_entry", `Invalid docKey (${relPath})`);
    out.docKey = entry.docKey;
  }
  if (entry.committedNormalizedSha != null) {
    if (typeof entry.committedNormalizedSha !== "string" || !HEX64_RE.test(entry.committedNormalizedSha)) return fail("invalid_entry", `Invalid committedNormalizedSha (${relPath})`);
    out.committedNormalizedSha = entry.committedNormalizedSha;
  }
  return { ok: true, entry: out };
}

export function compareRegisterEntry(a, b) {
  if (!a || !b) return a ? 1 : b ? -1 : 0;
  if (a.lamport !== b.lamport) return a.lamport > b.lamport ? 1 : -1;
  const nodeCmp = cmpAscii(a.nodeId || "", b.nodeId || "");
  if (nodeCmp !== 0) return nodeCmp;
  const liveDiff = (a.deleted === true ? 0 : 1) - (b.deleted === true ? 0 : 1);
  return liveDiff !== 0 ? liveDiff : a.deleted === true ? 0 : cmpAscii(a.sha256 || "", b.sha256 || "") || (a.size || 0) - (b.size || 0);
}

export function computeManifestDigest(register) {
  const norm = normalizeEntries(register);
  if (!norm.ok) throw new Error(norm.detail);
  const live = norm.pairs.filter(([, e]) => e && e.deleted !== true).map(([path, e]) => ({ path, sha256: e.sha256 }));
  return live.length === 0 ? EMPTY_CODE_HASH : computeCodeHash(live);
}

export function mergeRegisterEntries(baseRegister, incomingEntries) {
  const baseNorm = normalizeEntries(baseRegister), incNorm = normalizeEntries(incomingEntries);
  if (!baseNorm.ok) return baseNorm;
  if (!incNorm.ok) return incNorm;
  const merged = new Map(), changedPaths = [], contentChangedPaths = [], seen = new Set();
  for (const [p, raw] of baseNorm.pairs) { const chk = validateRegisterEntry(p, raw); if (!chk.ok) return chk; merged.set(p, chk.entry); }
  for (const [p, raw] of incNorm.pairs) {
    const chk = validateRegisterEntry(p, raw);
    if (!chk.ok) return chk;
    if (seen.has(p)) return fail("limit_path", `Duplicate incoming path (${p})`);
    seen.add(p);
    const inc = chk.entry, cur = merged.get(p);
    if (!cur || compareRegisterEntry(inc, cur) > 0) {
      merged.set(p, inc); changedPaths.push(p);
      const changed = !cur ? inc.deleted !== true : Boolean(cur.deleted) !== Boolean(inc.deleted) || (inc.deleted !== true && (cur.sha256 !== inc.sha256 || cur.size !== inc.size));
      if (changed) contentChangedPaths.push(p);
    }
  }
  let liveCount = 0, tombstones = 0, totalBytes = 0;
  const livePaths = new Set();
  for (const [p, e] of merged.entries()) {
    if (e.deleted === true) { if (++tombstones > MAX_TOMBSTONES) return fail("limit_files", "Tombstone count exceeds cap"); continue; }
    if (++liveCount > MAX_SYNC_FILES) return fail("limit_files", `File count exceeds ${MAX_SYNC_FILES}`);
    if ((totalBytes += e.size) > MAX_SYNC_TOTAL_BYTES) return fail("limit_total", `Total bytes exceeds ${MAX_SYNC_TOTAL_BYTES}`);
    livePaths.add(p);
  }
  const collision = findPathPrefixCollision(livePaths);
  if (collision) return fail("limit_path", `Path prefix collision (${collision.prev})`);
  changedPaths.sort(compareUtf8Bytes); contentChangedPaths.sort(compareUtf8Bytes);
  return { ok: true, register: merged, changedPaths, contentChangedPaths, liveCount, totalBytes, digest: computeManifestDigest(merged) };
}

export function canSendStageBFrame({ msgType, peerCaps, peerRole = "web" } = {}) {
  if (!CODE_SYNC_ROLES.has(peerRole)) return false;
  if (msgType === MESH_MSG_TAG_CODE_ANNOUNCE) return true;
  return peerCaps instanceof Set ? peerCaps.has(CRDT2_CAP) : Array.isArray(peerCaps) && peerCaps.includes(CRDT2_CAP);
}

export function createManifestSync({
  localNodeId, getRoutingPolicy = () => null, getLocalTag = () => "blue",
  getVerifiedRebaseEpoch = () => 0, sendFrame = null, onEntriesMerged = null,
  onProtocolMismatch = null, now = () => Date.now(), joinSettleMs = JOIN_SETTLE_MS,
  setTimeoutFn = (fn, ms) => { const t = setTimeout(fn, ms); t?.unref?.(); return t; },
  clearTimeoutFn = (t) => clearTimeout(t),
} = {}) {
  if (typeof localNodeId !== "string" || !NODE_ID_SYNC_RE.test(localNodeId)) throw new TypeError("Valid localNodeId is required");
  const registersByScope = new Map(), verifiedEpochByTag = new Map(), lamportByTag = new Map();
  const peerCaps = new Map(), peerMeta = new Map(), peerAnnounces = new Map();
  const mismatchNotified = new Set(), inboundStreams = new Map(), joinExpected = new Set(), joinReceived = new Set();
  let joinSettled = false, waitingLiveUnknown = false, joinTimer = null, destroyed = false;

  const scopeKey = (tag, epoch) => `${tag}|${epoch}`;
  const activeTag = () => { const t = getLocalTag?.(); return isValidTag(t) ? t : "blue"; };
  const verifiedEpochFor = (tag) => { const ext = getVerifiedRebaseEpoch?.(tag), loc = verifiedEpochByTag.get(tag) || 0; return isNonNegInt(ext) ? Math.max(ext, loc) : loc; };
  const getScopeReg = (tag, epoch = verifiedEpochFor(tag)) => registersByScope.get(scopeKey(tag, epoch)) || new Map();
  const isPeerCrdt2 = (peerId) => Boolean(peerCaps.get(peerId)?.has(CRDT2_CAP));
  const clearJoinTimer = () => { if (joinTimer) { clearTimeoutFn(joinTimer); joinTimer = null; } };
  const notifyMismatch = (peerId, capsArr) => {
    if (mismatchNotified.has(peerId)) return;
    mismatchNotified.add(peerId);
    try { onProtocolMismatch?.({ peerId, peerCaps: [...capsArr], message: PROTOCOL_MISMATCH_MESSAGE }); } catch {}
  };
  async function emitFrame(peerId, peerRole, msgType, frame) {
    if (destroyed || typeof sendFrame !== "function") return false;
    const caps = peerCaps.get(peerId);
    if (!canSendStageBFrame({ msgType, peerCaps: caps, peerRole })) {
      if (CODE_SYNC_ROLES.has(peerRole) && msgType !== MESH_MSG_TAG_CODE_ANNOUNCE) notifyMismatch(peerId, caps ? [...caps] : []);
      return false;
    }
    await sendFrame(peerId, msgType, frame); return true;
  }
  function updateLiveUnknownGuard() {
    const tag = activeTag(), { liveSet, refLiveTag } = liveTagsOf(getRoutingPolicy?.());
    if (liveSet.has(tag) || getScopeReg(tag).size > 0) return (waitingLiveUnknown = false);
    const liveEpoch = verifiedEpochFor(refLiveTag);
    let known = registersByScope.has(scopeKey(refLiveTag, liveEpoch));
    for (const ann of peerAnnounces.values()) if (ann.tag === refLiveTag && ann.rebaseEpoch === liveEpoch) known = true;
    return (waitingLiveUnknown = !known);
  }
  function commitScopeReg(tag, epoch, reg, merged = null, extra = null) {
    registersByScope.set(scopeKey(tag, epoch), reg);
    lamportByTag.set(tag, Math.max(lamportByTag.get(tag) || 0, maxLamportOf(reg)));
    updateLiveUnknownGuard();
    if (merged && (extra?.rebased || merged.changedPaths.length > 0)) {
      try { onEntriesMerged?.({ tag, rebaseEpoch: epoch, changedPaths: merged.changedPaths, contentChangedPaths: merged.contentChangedPaths, register: getRegister(tag), digest: merged.digest, ...extra }); } catch {}
    }
  }
  function validateInbound(peerId, peerRole, peerVariant, frame, { requireLocalTag = true, checkCrdt2 = true } = {}) {
    if (destroyed) return { ok: false, reason: "destroyed" };
    if (!CODE_SYNC_ROLES.has(peerRole)) return { ok: false, reason: "role_denied" };
    if (typeof peerId !== "string" || !NODE_ID_SYNC_RE.test(peerId) || peerId === localNodeId || !isPlainObject(frame?.header)) return { ok: false, reason: "bad_frame" };
    const header = frame.header;
    if (checkCrdt2 && !isPeerCrdt2(peerId)) { notifyMismatch(peerId, peerCaps.get(peerId) ? [...peerCaps.get(peerId)] : []); return { ok: false, reason: "protocol_mismatch" }; }
    const tag = header.tag;
    if (!isValidTag(tag)) return { ok: false, reason: "invalid_tag" };
    if (resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, getRoutingPolicy?.()) !== tag) return { ok: false, reason: "cross_tag_denied" };
    if (requireLocalTag && tag !== activeTag()) return { ok: false, reason: "wrong_local_tag" };
    const epoch = header.rebaseEpoch ?? header.v?.rebaseEpoch;
    if (!isNonNegInt(epoch) || epoch !== verifiedEpochFor(tag)) return { ok: false, reason: "epoch_mismatch" };
    return { ok: true, header, tag, rebaseEpoch: epoch };
  }
  const completeJoinSettle = () => { if (!destroyed && !joinSettled) { joinSettled = true; clearJoinTimer(); updateLiveUnknownGuard(); } };
  function beginJoinSettle({ expectedPeerIds = [] } = {}) {
    if (destroyed) return;
    clearJoinTimer(); joinSettled = false; joinExpected.clear(); joinReceived.clear();
    for (const id of expectedPeerIds) if (typeof id === "string" && id !== localNodeId) { joinExpected.add(id); if (peerAnnounces.has(id)) joinReceived.add(id); }
    if (joinExpected.size > 0 && joinReceived.size >= joinExpected.size) return completeJoinSettle();
    joinTimer = setTimeoutFn(() => { joinTimer = null; completeJoinSettle(); }, joinSettleMs);
  }
  function setLocalState({ tag = activeTag(), rebaseEpoch = 0, entries = new Map(), diskDigest } = {}) {
    if (destroyed || !isValidTag(tag) || !isNonNegInt(rebaseEpoch)) return { ok: false, adopted: false, reason: destroyed ? "destroyed" : "invalid_scope" };
    const merged = mergeRegisterEntries(new Map(), entries);
    if (!merged.ok) return { ok: false, adopted: false, code: merged.code, detail: merged.detail };
    if (diskDigest != null && (typeof diskDigest !== "string" || !HEX64_RE.test(diskDigest) || merged.digest !== diskDigest)) return { ok: false, adopted: false, reason: "disk_digest_mismatch", manifestDigest: merged.digest, diskDigest };
    verifiedEpochByTag.set(tag, Math.max(verifiedEpochByTag.get(tag) || 0, rebaseEpoch));
    commitScopeReg(tag, rebaseEpoch, merged.register);
    return { ok: true, adopted: true, tag, rebaseEpoch, digest: merged.digest };
  }
  async function commitLocalChanges(changes = [], { docKey = null, committedNormalizedSha = null } = {}) {
    if (destroyed) return fail("destroyed", "Manifest sync destroyed");
    if (!Array.isArray(changes) || !changes.length) return fail("invalid_entry", "Changes must be non-empty");
    const tag = activeTag(), rebaseEpoch = verifiedEpochFor(tag), curReg = getScopeReg(tag, rebaseEpoch);
    const nextLamport = Math.max(lamportByTag.get(tag) || 0, maxLamportOf(curReg)) + 1, deltaObj = Object.create(null);
    for (const ch of changes) {
      if (!isPlainObject(ch) || typeof ch.path !== "string") return fail("invalid_entry", "Change missing path");
      if (ch.deleted === true) { deltaObj[ch.path] = { lamport: nextLamport, nodeId: localNodeId, deleted: true }; continue; }
      const e = { lamport: nextLamport, nodeId: localNodeId, sha256: ch.sha256, size: ch.size, kind: ch.kind === undefined ? "text" : ch.kind };
      const dk = ch.docKey !== undefined ? ch.docKey : docKey, ns = ch.committedNormalizedSha !== undefined ? ch.committedNormalizedSha : committedNormalizedSha;
      if (dk != null) e.docKey = dk;
      if (ns != null) e.committedNormalizedSha = ns;
      deltaObj[ch.path] = e;
    }
    const merged = mergeRegisterEntries(curReg, deltaObj);
    if (!merged.ok) return merged;
    commitScopeReg(tag, rebaseEpoch, merged.register); lamportByTag.set(tag, nextLamport);
    const jsonBytes = utf8Enc.encode(JSON.stringify(deltaObj));
    const frame = jsonBytes.byteLength <= INLINE_DELTA_JSON_MAX
      ? { flags: TC_FLAG_FINAL, header: { tag, rebaseEpoch, digest: merged.digest, entries: deltaObj } }
      : { flags: TC_FLAG_FINAL, header: { tag, rebaseEpoch, digest: merged.digest }, body: jsonBytes };
    const policy = getRoutingPolicy?.() || null;
    for (const [peerId, meta] of peerMeta.entries()) if (resolveEffectiveTag({ nodeId: peerId, variant: meta.variant }, policy) === tag) await emitFrame(peerId, meta.role, MESH_MSG_TAG_CODE_DELTA, frame);
    return { ok: true, tag, rebaseEpoch, lamport: nextLamport, digest: merged.digest, changedPaths: merged.changedPaths, contentChangedPaths: merged.contentChangedPaths, entries: deltaObj };
  }
  function buildAnnounceHeader() {
    const tag = activeTag(), rebaseEpoch = verifiedEpochFor(tag), reg = getScopeReg(tag, rebaseEpoch);
    let fileCount = 0, totalBytes = 0;
    for (const e of reg.values()) if (e.deleted !== true) { fileCount += 1; totalBytes += e.size; }
    const maxLamport = Math.max(lamportByTag.get(tag) || 0, maxLamportOf(reg)), digest = computeManifestDigest(reg);
    return { tag, rebaseEpoch, digest, codeHash: digest, maxLamport, entryCount: reg.size, fileCount, totalBytes, updatedAtMs: now(), v: { rebaseEpoch, codeEpoch: maxLamport, updatedByNodeId: localNodeId, codeHash: digest }, caps: [CRDT2_CAP] };
  }
  const sendAnnounce = (peerId, peerRole = "web") => emitFrame(peerId, peerRole, MESH_MSG_TAG_CODE_ANNOUNCE, { flags: TC_FLAG_FINAL, header: buildAnnounceHeader() });
  async function handleAnnounce(peerId, peerRole, peerVariant, frame) {
    if (destroyed || !CODE_SYNC_ROLES.has(peerRole)) return { ok: false, reason: destroyed ? "destroyed" : "role_denied" };
    if (typeof peerId !== "string" || !NODE_ID_SYNC_RE.test(peerId) || peerId === localNodeId || !isPlainObject(frame?.header)) return { ok: false, reason: "bad_frame" };
    const caps = Array.isArray(frame.header.caps) ? frame.header.caps.filter((c) => typeof c === "string") : [];
    peerCaps.set(peerId, new Set(caps)); peerMeta.set(peerId, { role: peerRole, variant: peerVariant });
    if (!caps.includes(CRDT2_CAP)) { notifyMismatch(peerId, caps); return { ok: false, reason: "protocol_mismatch" }; }
    const v = validateInbound(peerId, peerRole, peerVariant, frame, { requireLocalTag: false, checkCrdt2: true });
    if (!v.ok) return v;
    const digest = HEX64_RE.test(v.header.digest || "") ? v.header.digest : HEX64_RE.test(v.header.codeHash || "") ? v.header.codeHash : null;
    if (!digest) return { ok: false, reason: "bad_digest" };
    const peerMaxL = isNonNegInt(v.header.maxLamport) ? v.header.maxLamport : 0, peerEntries = isNonNegInt(v.header.entryCount) ? v.header.entryCount : 0;
    peerAnnounces.set(peerId, { tag: v.tag, rebaseEpoch: v.rebaseEpoch, digest, maxLamport: peerMaxL, entryCount: peerEntries, atMs: now() });
    if (joinExpected.has(peerId)) { joinReceived.add(peerId); if (joinReceived.size >= joinExpected.size) completeJoinSettle(); }
    updateLiveUnknownGuard();
    if (v.tag === activeTag()) {
      const localReg = getScopeReg(v.tag, v.rebaseEpoch), localDigest = computeManifestDigest(localReg);
      if (digest !== localDigest || peerMaxL > maxLamportOf(localReg) || peerEntries > localReg.size) {
        await emitFrame(peerId, peerRole, MESH_MSG_TAG_CODE_MANIFEST_REQ, { flags: TC_FLAG_FINAL, header: { tag: v.tag, rebaseEpoch: v.rebaseEpoch, haveDigest: localDigest } });
      }
    }
    return { ok: true, tag: v.tag, rebaseEpoch: v.rebaseEpoch, digest };
  }
  async function handleManifestReq(peerId, peerRole, peerVariant, frame) {
    const v = validateInbound(peerId, peerRole, peerVariant, frame);
    if (!v.ok) return v;
    const reg = getScopeReg(v.tag, v.rebaseEpoch), digest = computeManifestDigest(reg);
    const bodyBytes = utf8Enc.encode(JSON.stringify(Object.fromEntries(Array.from(reg.entries()).sort(([a], [b]) => compareUtf8Bytes(a, b)))));
    const totalChunks = Math.max(1, Math.ceil(bodyBytes.byteLength / SYNC_CHUNK_BYTES));
    for (let seq = 0; seq < totalChunks; seq++) {
      if (destroyed) return { ok: false, reason: "destroyed" };
      const start = seq * SYNC_CHUNK_BYTES, final = seq === totalChunks - 1;
      await emitFrame(peerId, peerRole, MESH_MSG_TAG_CODE_MANIFEST_RES, { flags: final ? TC_FLAG_FINAL : 0, header: { tag: v.tag, rebaseEpoch: v.rebaseEpoch, digest, seq, totalChunks, final }, body: bodyBytes.subarray(start, Math.min(bodyBytes.byteLength, start + SYNC_CHUNK_BYTES)) });
    }
    return { ok: true, chunksSent: totalChunks, digest };
  }
  const applyIncoming = (peerId, tag, rebaseEpoch, incoming) => {
    const merged = mergeRegisterEntries(getScopeReg(tag, rebaseEpoch), incoming);
    if (!merged.ok) return merged;
    commitScopeReg(tag, rebaseEpoch, merged.register, merged, { sourcePeerId: peerId });
    return { ok: true, changedPaths: merged.changedPaths, contentChangedPaths: merged.contentChangedPaths, digest: merged.digest };
  };
  function handleManifestRes(peerId, peerRole, peerVariant, frame) {
    const v = validateInbound(peerId, peerRole, peerVariant, frame);
    if (!v.ok) return v;
    if (v.header.entries !== undefined) return applyIncoming(peerId, v.tag, v.rebaseEpoch, v.header.entries);
    const seq = v.header.seq ?? 0, totalChunks = v.header.totalChunks ?? 1;
    if (!isNonNegInt(seq) || seq > MAX_MANIFEST_SEQS || !isNonNegInt(totalChunks) || totalChunks < 1 || totalChunks > MAX_MANIFEST_SEQS + 1 || seq >= totalChunks) return { ok: false, reason: "bad_chunk" };
    const body = toBytesOrEmpty(frame.body), key = `${peerId}|${v.tag}|${v.rebaseEpoch}`;
    let st = inboundStreams.get(key);
    if (!st || st.totalChunks !== totalChunks) { st = { totalChunks, chunks: new Map(), receivedBytes: 0 }; inboundStreams.set(key, st); }
    if (st.chunks.has(seq) || st.receivedBytes + body.byteLength > MAX_MANIFEST_BYTES) { inboundStreams.delete(key); return { ok: false, reason: "bad_chunk" }; }
    st.chunks.set(seq, body); st.receivedBytes += body.byteLength;
    if (st.chunks.size < st.totalChunks) return { ok: true, pending: true };
    inboundStreams.delete(key);
    const parsed = parseJsonBytes(concatUint8Arrays(Array.from({ length: st.totalChunks }, (_, i) => st.chunks.get(i)), st.receivedBytes));
    return parsed.ok ? applyIncoming(peerId, v.tag, v.rebaseEpoch, parsed.data) : { ok: false, reason: "bad_json" };
  }
  function handleRegisterDelta(peerId, peerRole, peerVariant, frame) {
    const v = validateInbound(peerId, peerRole, peerVariant, frame);
    if (!v.ok) return v;
    if (v.header.entries !== undefined) return applyIncoming(peerId, v.tag, v.rebaseEpoch, v.header.entries);
    const body = toBytesOrEmpty(frame.body);
    if (!body.byteLength || body.byteLength > MAX_MANIFEST_BYTES) return { ok: false, reason: "bad_frame" };
    const parsed = parseJsonBytes(body);
    return parsed.ok ? applyIncoming(peerId, v.tag, v.rebaseEpoch, parsed.data) : { ok: false, reason: "bad_json" };
  }
  const getRegister = (tag = activeTag()) => new Map(isValidTag(tag) ? Array.from(getScopeReg(tag).entries(), ([p, e]) => [p, { ...e }]) : []);
  function getMissingBlobs(localHashSet = new Set(), tag = activeTag()) {
    const have = localHashSet instanceof Set ? localHashSet : new Set(localHashSet || []), reg = getScopeReg(tag), seen = new Set(), missing = [];
    for (const p of Array.from(reg.keys()).sort(compareUtf8Bytes)) {
      const e = reg.get(p);
      if (!e || e.deleted === true || have.has(e.sha256) || seen.has(e.sha256)) continue;
      seen.add(e.sha256); missing.push({ path: p, sha256: e.sha256, size: e.size, kind: e.kind });
    }
    return missing;
  }
  function applyVerifiedRebase({ tag, rebaseEpoch, entries } = {}) {
    if (destroyed || !isValidTag(tag)) return { ok: false, reason: destroyed ? "destroyed" : "invalid_tag" };
    if (!isNonNegInt(rebaseEpoch) || rebaseEpoch <= verifiedEpochFor(tag)) return { ok: false, reason: "stale_rebase_epoch" };
    if (entries == null) return { ok: false, reason: "LIVE_UNKNOWN" };
    const merged = mergeRegisterEntries(new Map(), entries);
    if (!merged.ok) return merged;
    for (const k of Array.from(registersByScope.keys())) if (k.startsWith(`${tag}|`)) registersByScope.delete(k);
    for (const k of Array.from(inboundStreams.keys())) if (k.includes(`|${tag}|`)) inboundStreams.delete(k);
    verifiedEpochByTag.set(tag, rebaseEpoch);
    commitScopeReg(tag, rebaseEpoch, merged.register, tag === activeTag() ? merged : null, { rebased: true });
    return { ok: true, tag, rebaseEpoch, digest: merged.digest, changedPaths: merged.changedPaths };
  }
  function handlePeerDisconnected(peerId) {
    if (destroyed || typeof peerId !== "string" || !peerId) return;
    peerCaps.delete(peerId); peerMeta.delete(peerId); peerAnnounces.delete(peerId);
    mismatchNotified.delete(peerId); joinExpected.delete(peerId); joinReceived.delete(peerId);
    for (const k of Array.from(inboundStreams.keys())) if (k.startsWith(`${peerId}|`)) inboundStreams.delete(k);
    updateLiveUnknownGuard();
  }
  function destroy() {
    if (destroyed) return;
    destroyed = true; clearJoinTimer();
    for (const col of [registersByScope, peerCaps, peerMeta, peerAnnounces, mismatchNotified, inboundStreams, joinExpected, joinReceived]) col.clear();
  }
  updateLiveUnknownGuard();
  return {
    setLocalState, commitLocalChanges, buildAnnounceHeader, sendAnnounce, handleAnnounce,
    handleManifestReq, handleManifestRes, handleRegisterDelta, handlePeerDisconnected, getRegister, getMissingBlobs,
    isPeerCrdt2, applyVerifiedRebase, beginJoinSettle, isJoinSettled: () => joinSettled, isLiveUnknown: () => waitingLiveUnknown, destroy,
  };
}
