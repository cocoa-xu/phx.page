// Lazy checkpointed Yjs open-buffer CRDT sync over PQC AEAD mesh frames (0x11)
// with explicit buffer phase FSM, deterministic clientID 0 seeding, pre-apply
// tamper checks, hydration recovery, and per-peer budgets.

import * as Y from "../../vendor/yjs.min.mjs";
import { isPlainObject } from "../shared/bytes.js";
import { CODE_SYNC_ROLES, MAX_SYNC_FILE_BYTES, MAX_REBASE_EPOCH, HEX64_RE, isValidTag } from "./code_sync_constants.js";
import { utf8Enc, utf8Dec, toBytesOrEmpty, sha256HexSync, isSyncablePath, cmpAscii } from "./code_sync_paths.js";
import { createCrdtCursorPresence } from "./crdt_cursor_presence.js";

export const MESH_MSG_TAG_CODE_CRDT = 0x11;

const SEED_VERSION = 1, ROOT_KEY = "content", MAX_HEADER_JSON_BYTES = 8 * 1024;
const isValidEpoch = (e) => Number.isSafeInteger(e) && e >= 0 && e <= MAX_REBASE_EPOCH;
const isValidHex64 = (s) => typeof s === "string" && HEX64_RE.test(s.toLowerCase());
const hasCrdt2Cap = (p) => (Array.isArray(p?.caps) ? p.caps.includes("crdt2") : p?.caps instanceof Set ? p.caps.has("crdt2") : false);
const peerEffectiveTag = (p) => { const t = p?.effectiveTag ?? p?.tag ?? p?.variant ?? ""; return isValidTag(t) ? t : ""; };

export const normalizeCrlf = (text) => String(text ?? "").replace(/\r\n?/g, "\n");

function createLiveDoc() { const doc = new Y.Doc(); if (doc.clientID === 0) doc.clientID = 1; return doc; }

export function buildDocKey({ tag, rebaseEpoch, genesisPath, genesisSha, seedVersion = SEED_VERSION } = {}) {
  if (seedVersion !== SEED_VERSION || !isValidTag(tag) || !isValidEpoch(rebaseEpoch) || !isSyncablePath(genesisPath) || !isValidHex64(genesisSha)) throw new RangeError("Invalid CRDT docKey fields");
  return JSON.stringify([SEED_VERSION, tag, rebaseEpoch, genesisPath, genesisSha.toLowerCase()]);
}

export function parseDocKey(docKey) {
  if (typeof docKey !== "string" || !docKey || docKey.length > 2048) return null;
  let arr;
  try { arr = JSON.parse(docKey); } catch { return null; }
  if (!Array.isArray(arr) || arr.length !== 5) return null;
  const [seedVersion, tag, rebaseEpoch, genesisPath, genesisSha] = arr;
  if (seedVersion !== SEED_VERSION || !isValidTag(tag) || !isValidEpoch(rebaseEpoch) || !isSyncablePath(genesisPath) || typeof genesisSha !== "string" || !HEX64_RE.test(genesisSha)) return null;
  return { tag, rebaseEpoch, genesisPath, genesisSha, seedVersion };
}

export function buildBaseSeedUpdate(normalizedText, rootKey = ROOT_KEY) {
  const text = normalizeCrlf(normalizedText), seedDoc = new Y.Doc();
  seedDoc.clientID = 0;
  if (text.length > 0) seedDoc.getText(rootKey).insert(0, text);
  const bytes = Y.encodeStateAsUpdate(seedDoc);
  seedDoc.destroy();
  return bytes;
}

export function validateIncomingYjsUpdate(
  updateBytes,
  { seedUtf16Length, allowSeedStructs = false, expectedSeedText = null, rootKey = ROOT_KEY, maxBytes = MAX_SYNC_FILE_BYTES } = {}
) {
  if (!(updateBytes instanceof Uint8Array) || updateBytes.byteLength === 0) return { ok: false, reason: "empty-or-invalid-update-bytes" };
  if (updateBytes.byteLength > maxBytes) return { ok: false, reason: "update-exceeds-buffer-cap" };
  if (!Number.isSafeInteger(seedUtf16Length) || seedUtf16Length < 0) return { ok: false, reason: "invalid-seed-length" };
  let decoded;
  try { decoded = Y.decodeUpdate(updateBytes); } catch { return { ok: false, reason: "decode-error" }; }
  for (const s of decoded.structs) {
    if (s.id.client !== 0) {
      if (s instanceof Y.GC || s instanceof Y.Skip) continue;
      if (!(s instanceof Y.Item) || s.parentSub !== null || (s.parent !== null && s.parent !== rootKey) || !(s.content instanceof Y.ContentString || s.content instanceof Y.ContentDeleted)) return { ok: false, reason: "peer-invalid-struct" };
      continue;
    }
    if (!allowSeedStructs) return { ok: false, reason: "forged-client0-in-incremental-update" };
    if (s.id.clock < 0 || s.id.clock + s.length > seedUtf16Length) return { ok: false, reason: "client0-clock-exceeds-seed-length" };
    if (s instanceof Y.Skip) return { ok: false, reason: "client0-skip-struct-forbidden" };
    if (s instanceof Y.GC) continue;
    if (!(s instanceof Y.Item)) return { ok: false, reason: "client0-unknown-struct" };
    if (s.parentSub !== null) return { ok: false, reason: "client0-non-text-parentSub" };
    if (s.rightOrigin !== null) return { ok: false, reason: "client0-invalid-rightOrigin" };
    if (s.origin !== null && s.origin.client !== 0) return { ok: false, reason: "client0-invalid-origin" };
    if ((s.origin === null && s.parent !== rootKey) || (s.parent !== null && s.parent !== rootKey)) return { ok: false, reason: "client0-wrong-root-key" };
    if (!(s.content instanceof Y.ContentString || s.content instanceof Y.ContentDeleted)) return { ok: false, reason: "client0-non-seed-content-type" };
    if (expectedSeedText !== null && s.content instanceof Y.ContentString && s.content.str !== expectedSeedText.slice(s.id.clock, s.id.clock + s.length)) return { ok: false, reason: "client0-seed-text-mismatch" };
  }
  return { ok: true, decoded };
}

export function encodeCrdtFrame(header, bin = null) {
  const jsonBytes = utf8Enc.encode(JSON.stringify(header));
  if (jsonBytes.byteLength > MAX_HEADER_JSON_BYTES) throw new RangeError("CRDT frame header exceeds limit");
  const binBytes = bin ? toBytesOrEmpty(bin) : new Uint8Array(0);
  const out = new Uint8Array(4 + jsonBytes.byteLength + binBytes.byteLength);
  new DataView(out.buffer).setUint32(0, jsonBytes.byteLength, false);
  out.set(jsonBytes, 4);
  if (binBytes.byteLength > 0) out.set(binBytes, 4 + jsonBytes.byteLength);
  return out;
}

export function decodeCrdtFrame(rawPayload, maxBinBytes = MAX_SYNC_FILE_BYTES) {
  let bytes;
  try { bytes = toBytesOrEmpty(rawPayload); } catch { return { ok: false, reason: "invalid-frame-bytes" }; }
  if (bytes.byteLength < 4 || bytes.byteLength > 4 + MAX_HEADER_JSON_BYTES + maxBinBytes) return { ok: false, reason: "frame-oversize" };
  const jsonLen = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, false);
  if (jsonLen < 2 || jsonLen > MAX_HEADER_JSON_BYTES || 4 + jsonLen > bytes.byteLength) return { ok: false, reason: "invalid-frame-header-length" };
  const bin = bytes.subarray(4 + jsonLen);
  if (bin.byteLength > maxBinBytes) return { ok: false, reason: "update-exceeds-buffer-cap" };
  let header;
  try { header = JSON.parse(utf8Dec.decode(bytes.subarray(4, 4 + jsonLen))); } catch { return { ok: false, reason: "invalid-frame-json" }; }
  return isPlainObject(header) && typeof header.kind === "string" ? { ok: true, header, bin, byteLength: bytes.byteLength } : { ok: false, reason: "invalid-frame-header" };
}

function decodeUtf8Text(rawBytes, maxBytes) {
  if (typeof rawBytes === "string") {
    const enc = utf8Enc.encode(rawBytes);
    return enc.byteLength > maxBytes ? { ok: false, reason: "file-too-large" } : { ok: true, text: rawBytes, rawSha: sha256HexSync(enc) };
  }
  const bytes = toBytesOrEmpty(rawBytes);
  if (bytes.byteLength > maxBytes) return { ok: false, reason: "file-too-large" };
  try { return { ok: true, text: utf8Dec.decode(bytes), rawSha: sha256HexSync(bytes) }; } catch { return { ok: false, reason: "non-utf8-binary" }; }
}

export function createCrdtBufferSync({
  selfNodeId = "", selfRole = "web", transport = null, sendFrame = null,
  getPeers = null, getPeerInfo = null, verifiedRebaseEpochByTag = null, getVerifiedRebaseEpoch = null, getPathLamport = null,
  canAnswerPeers = () => true, now = () => Date.now(),
  setTimeoutFn = (fn, ms) => { const t = setTimeout(fn, ms); t?.unref?.(); return t; },
  clearTimeoutFn = (t) => clearTimeout(t),
  setIntervalFn = (fn, ms) => { const t = setInterval(fn, ms); t?.unref?.(); return t; },
  clearIntervalFn = (t) => clearInterval(t),
  probeWaitMs = 200, hydrationTimeoutMs = 2000, reconcileIntervalMs = 10_000,
  sustainedBytesPerSec = 64 * 1024, unsolicitedBurstBytes = 512 * 1024,
  maxBuffersPerTag = 16, maxBufferUpdateBytes = MAX_SYNC_FILE_BYTES,
  solicitedReplyTtlMs = 10_000, cursorThrottleMs = 60, cursorStaleTtlMs = 15_000,
  onDirtyChange = null, onBufferRebound = null, onBufferClosed = null, onExternalConflict = null,
  onRemoteRename = null, onRemoteCursorsChange = null, onPeerAbuse = null, onLog = null,
} = {}) {
  const epochMap = new Map(verifiedRebaseEpochByTag instanceof Map ? verifiedRebaseEpochByTag : isPlainObject(verifiedRebaseEpochByTag) ? Object.entries(verifiedRebaseEpochByTag) : []);
  const buffersByPath = new Map(), pendingOpens = new Map(), peerBuckets = new Map();
  const pendingProbes = new Map(), pendingSvReqs = new Map();
  let reqSeq = 0, reconcileTimer = null, destroyed = false;

  const isSelfEligible = () => CODE_SYNC_ROLES.has(selfRole);
  const canAnswer = () => (typeof canAnswerPeers === "function" ? Boolean(canAnswerPeers()) : true);
  const pathLamportFor = (p, t) => { const v = typeof getPathLamport === "function" ? Number(getPathLamport(p, t)) : 0; return Number.isSafeInteger(v) && v >= 0 ? v : 0; };
  const nextReqId = () => `${selfNodeId || "n"}_${++reqSeq}`;
  const fail = (reason) => ({ ok: false, reason, buffer: null });
  const validSeedLen = (n) => Number.isSafeInteger(n) && n >= 0 && n <= maxBufferUpdateBytes;
  const flagAbuse = (peerId, reason) => { onLog?.(`[crdt] Dropped frame from ${peerId} (${reason})`); onPeerAbuse?.(peerId, reason); };
  const bufHdr = (b, kind, extra = null) => ({ kind, tag: b.tag, rebaseEpoch: b.rebaseEpoch, path: b.path, docKey: b.docKey, ...extra });
  const getVerifiedEpoch = (tag) => typeof getVerifiedRebaseEpoch === "function" ? getVerifiedRebaseEpoch(tag) : verifiedRebaseEpochByTag instanceof Map && verifiedRebaseEpochByTag.has(tag) ? verifiedRebaseEpochByTag.get(tag) : epochMap.get(tag);
  const setVerifiedRebaseEpoch = (tag, epoch) => { if (!isValidTag(tag) || !isValidEpoch(epoch)) return false; epochMap.set(tag, epoch); if (verifiedRebaseEpochByTag instanceof Map) verifiedRebaseEpochByTag.set(tag, epoch); return true; };
  const listPeers = () => (typeof getPeers === "function" ? getPeers() || [] : []);
  const resolvePeer = (peerId) => (typeof getPeerInfo === "function" ? getPeerInfo(peerId) || null : listPeers().find((p) => (p?.nodeId || p?.peerId || p?.id) === peerId) || null);
  const isEligiblePeer = (p, tag = null) => Boolean(p && CODE_SYNC_ROLES.has(p.role) && hasCrdt2Cap(p) && peerEffectiveTag(p) && (tag === null || peerEffectiveTag(p) === tag));
  const eligiblePeersForTag = (tag) => listPeers().map((p) => ({ id: p?.nodeId || p?.peerId || p?.id, peer: p })).filter((x) => x.id && x.id !== selfNodeId && isEligiblePeer(x.peer, tag));
  const broadcastTag = (tag, hdr, bin = null, resyncPath = null) => { for (const { id } of eligiblePeersForTag(tag)) sendRaw(id, hdr, bin, resyncPath); };
  const getDirtyOpenCount = (tag = null) => Array.from(buffersByPath.values()).filter((b) => b.dirty && (tag === null || b.tag === tag)).length;
  const clearHydrationTimer = (buf) => { if (buf?.hydrationTimer) { clearTimeoutFn(buf.hydrationTimer); buf.hydrationTimer = null; } };

  function sendRaw(peerId, header, bin = null, resyncPath = null) {
    if (destroyed || !isSelfEligible() || !isEligiblePeer(resolvePeer(peerId), header.tag)) return false;
    let payload;
    try { payload = encodeCrdtFrame(header, bin); } catch { return false; }
    const onDrop = () => { if (resyncPath && !destroyed) syncPeer(peerId, resyncPath); };
    try {
      const res = typeof sendFrame === "function" ? sendFrame(peerId, MESH_MSG_TAG_CODE_CRDT, payload)
        : typeof transport?.sendTagCodeFrame === "function" ? transport.sendTagCodeFrame(peerId, MESH_MSG_TAG_CODE_CRDT, 0, payload)
        : typeof transport?.sendFrame === "function" ? transport.sendFrame(peerId, MESH_MSG_TAG_CODE_CRDT, 0, payload) : false;
      if (res && typeof res.then === "function") { res.then((ok) => ok === false && onDrop(), onDrop); return true; }
      if (res === false) { onDrop(); return false; }
      return true;
    } catch { onDrop(); return false; }
  }

  const cursors = createCrdtCursorPresence({
    isDestroyed: () => destroyed, isSelfEligible, getBuffer: (p) => buffersByPath.get(p) || null,
    getAllBuffers: () => buffersByPath.values(), resolvePeer, isEligiblePeer, bufHdr, sendRaw,
    broadcastTag, flagAbuse, onRemoteCursorsChange, now, setTimeoutFn, clearTimeoutFn, cursorThrottleMs, cursorStaleTtlMs,
  });

  function recomputeDirty(buf, local = false) {
    if (buf.phase !== "live") return;
    const nextDirty = sha256HexSync(buf.yText.toString()) !== buf.lastCommittedNormalizedSha;
    if (nextDirty !== buf.dirty) { buf.dirty = nextDirty; onDirtyChange?.(buf.path, { dirty: buf.dirty, docKey: buf.docKey, tag: buf.tag, local, dirtyOpenCount: getDirtyOpenCount(buf.tag) }); }
  }

  function requestHydrationFromPeers(buf) {
    if (destroyed || buf.phase !== "hydrating") return;
    const peers = eligiblePeersForTag(buf.tag);
    if (buf.hydrationPeerId && peers.some((p) => p.id === buf.hydrationPeerId)) sendSvReq(buf.hydrationPeerId, buf, false);
    for (const { id } of peers) if (buf.phase === "hydrating" && id !== buf.hydrationPeerId) sendSvReq(id, buf, false);
  }

  function armHydrationTimer(buf) {
    clearHydrationTimer(buf);
    if (destroyed || buf.phase !== "hydrating" || hydrationTimeoutMs <= 0) return;
    buf.hydrationTimer = setTimeoutFn(() => {
      buf.hydrationTimer = null;
      if (destroyed || buf.phase !== "hydrating" || buffersByPath.get(buf.path) !== buf) return;
      if (!buf.hydrationRetried) { buf.hydrationRetried = true; requestHydrationFromPeers(buf); if (!destroyed && buf.phase === "hydrating" && buffersByPath.get(buf.path) === buf) armHydrationTimer(buf); return; }
      const fallbackText = typeof buf.fallbackText === "string" ? buf.fallbackText : "";
      const nextGenesisSha = isValidHex64(buf.localGenesisSha) ? buf.localGenesisSha : sha256HexSync(fallbackText);
      const nextDocKey = buildDocKey({ tag: buf.tag, rebaseEpoch: buf.rebaseEpoch, genesisPath: buf.path, genesisSha: nextGenesisSha });
      rebindCleanBuffer(buf, { docKey: nextDocKey, seedUtf16Length: fallbackText.length, expectedSeedText: fallbackText, fallbackText, localGenesisSha: nextGenesisSha, lastCommittedNormalizedSha: buf.lastCommittedNormalizedSha, initialPhase: "live", syncPeerId: null });
    }, hydrationTimeoutMs);
  }
  const syncNewBuffer = (buf, peerId, needReverse) => {
    if (peerId && (buf.phase === "hydrating" || !needReverse)) sendSvReq(peerId, buf, false);
    else for (const { id } of eligiblePeersForTag(buf.tag)) sendSvReq(id, buf, needReverse && buf.phase === "live");
    if (buf.phase === "hydrating") armHydrationTimer(buf);
  };

  function buildBufferObj(cfg) {
    const doc = createLiveDoc(), phase = cfg.initialPhase === "live" ? "live" : "hydrating";
    if (phase === "live" && cfg.expectedSeedText !== null) Y.applyUpdate(doc, buildBaseSeedUpdate(cfg.expectedSeedText), "base-seed");
    const yText = doc.getText(ROOT_KEY);
    const fallbackText = typeof cfg.fallbackText === "string" ? cfg.fallbackText : typeof cfg.expectedSeedText === "string" ? cfg.expectedSeedText : "";
    const buf = cursors.initBuffer({
      path: cfg.path, tag: cfg.tag, rebaseEpoch: cfg.rebaseEpoch, docKey: cfg.docKey,
      seedUtf16Length: cfg.seedUtf16Length, expectedSeedText: cfg.expectedSeedText, fallbackText,
      localGenesisSha: cfg.localGenesisSha, lastCommittedNormalizedSha: cfg.lastCommittedNormalizedSha,
      committedLamport: Number.isSafeInteger(cfg.committedLamport) ? cfg.committedLamport : pathLamportFor(cfg.path, cfg.tag),
      hydrationPeerId: cfg.syncPeerId || null, hydrationRetried: false, hydrationTimer: null,
      doc, yText, phase, dirty: false, getText: () => yText.toString(), isDirty: () => buf.dirty,
    });
    doc.on("update", (u, _origin, _d, tr) => {
      if (destroyed || buf.phase !== "live") return;
      recomputeDirty(buf, Boolean(tr?.local));
      if (tr?.local === true && u.byteLength <= maxBufferUpdateBytes) broadcastTag(buf.tag, bufHdr(buf, "y_update"), u, buf.path);
      cursors.onBufferUpdate(buf);
    });
    return buf;
  }

  function sendSvReq(peerId, buf, needReverse = false) {
    if (destroyed || buf.phase === "closed") return;
    const reqId = nextReqId();
    pendingSvReqs.set(reqId, { peerId, docKey: buf.docKey, expiresAtMs: now() + solicitedReplyTtlMs });
    sendRaw(peerId, bufHdr(buf, "sv_req", { reqId, seedUtf16Length: buf.seedUtf16Length, needReverse }), Y.encodeStateVector(buf.doc));
  }

  function syncPeer(peerId, path = null) {
    if (destroyed || !isSelfEligible()) return;
    const peer = resolvePeer(peerId);
    if (!isEligiblePeer(peer)) return;
    const pTag = peerEffectiveTag(peer);
    for (const buf of path ? [buffersByPath.get(path)] : buffersByPath.values()) if (buf && buf.phase !== "closed" && buf.tag === pTag) sendSvReq(peerId, buf, buf.phase === "live");
  }

  function probePeersForPath(path, tag, rebaseEpoch) {
    const peers = eligiblePeersForTag(tag);
    if (peers.length === 0 || probeWaitMs <= 0) return Promise.resolve([]);
    const reqId = nextReqId();
    return new Promise((resolve) => {
      const entry = {
        pendingPeers: new Set(peers.map((p) => p.id)), foundReplies: [], expiresAtMs: now() + probeWaitMs + solicitedReplyTtlMs, timer: null,
        finish() { if (entry.done) return; entry.done = true; if (entry.timer) clearTimeoutFn(entry.timer); pendingProbes.delete(reqId); resolve(entry.foundReplies); },
      };
      pendingProbes.set(reqId, entry);
      for (const { id } of peers) if (!sendRaw(id, { kind: "buf_probe", tag, rebaseEpoch, path, reqId })) entry.pendingPeers.delete(id);
      if (entry.pendingPeers.size === 0) return entry.finish();
      entry.timer = setTimeoutFn(() => entry.finish(), probeWaitMs);
    });
  }

  function moveBufferPath(oldPath, newPath) {
    const buf = buffersByPath.get(oldPath);
    if (!buf) return null;
    if (buffersByPath.has(newPath)) closeBuffer(newPath);
    buffersByPath.delete(oldPath); buf.path = newPath; buffersByPath.set(newPath, buf);
    cursors.onBufferMoved(buf, oldPath); return buf;
  }

  function openBuffer(params = {}) {
    const { path } = params;
    if (typeof path === "string" && pendingOpens.get(path)?.phase === "probing") return pendingOpens.get(path).promise;
    const probeState = { phase: "probing", promise: null };
    const p = openBufferImpl(params, probeState).finally(() => { if (typeof path === "string" && pendingOpens.get(path) === probeState) pendingOpens.delete(path); });
    probeState.promise = p; if (typeof path === "string") pendingOpens.set(path, probeState);
    return p;
  }

  async function openBufferImpl({ path, tag, rebaseEpoch, rawBytes = "", genesisSha = null, existingDocKey = null, seedUtf16Length = null, skipProbe = false } = {}, probeState = null) {
    if (destroyed) return fail("destroyed");
    if (!isSyncablePath(path)) return fail("invalid-path");
    if (!isValidTag(tag)) return fail("invalid-tag");
    if (!isValidEpoch(rebaseEpoch)) return fail("invalid-epoch");
    const existing = buffersByPath.get(path);
    if (existing && existing.tag === tag && existing.rebaseEpoch === rebaseEpoch) return { ok: true, buffer: existing, docKey: existing.docKey, doc: existing.doc, yText: existing.yText };
    if (Array.from(buffersByPath.values()).filter((b) => b.tag === tag && b.path !== path).length >= maxBuffersPerTag) return fail("max-buffers-per-tag");
    const decoded = decodeUtf8Text(rawBytes, maxBufferUpdateBytes);
    if (!decoded.ok) return fail(decoded.reason);
    const normText = normalizeCrlf(decoded.text), normSha = sha256HexSync(normText);
    const localGenesisSha = isValidHex64(genesisSha) ? genesisSha.toLowerCase() : decoded.rawSha;
    let docKey = null, seedLen = normText.length, expectedSeedText = normText, initialPhase = "live", winnerPeerId = null, needProbe = !skipProbe;
    if (existingDocKey) {
      const parsed = parseDocKey(existingDocKey);
      if (!parsed || parsed.tag !== tag || parsed.rebaseEpoch !== rebaseEpoch) return fail("invalid-doc-key");
      if (parsed.genesisSha === localGenesisSha || parsed.genesisSha === normSha) { docKey = existingDocKey; needProbe = false; }
      else if (validSeedLen(seedUtf16Length)) { docKey = existingDocKey; seedLen = seedUtf16Length; expectedSeedText = null; initialPhase = "hydrating"; needProbe = false; }
    }
    if (needProbe) {
      const replies = await probePeersForPath(path, tag, rebaseEpoch);
      if (destroyed || probeState?.phase === "closed") return fail(destroyed ? "destroyed" : "closed");
      const valid = [];
      const myLamport = pathLamportFor(path, tag);
      for (const r of replies) {
        const parsed = parseDocKey(r.docKey);
        if (!parsed || parsed.tag !== tag || parsed.rebaseEpoch !== rebaseEpoch) continue;
        if (myLamport > 0 && (!Number.isSafeInteger(r.pathLamport) || r.pathLamport < myLamport)) continue;
        const matches = parsed.genesisSha === localGenesisSha || parsed.genesisSha === normSha;
        if (matches && r.seedUtf16Length !== normText.length) { flagAbuse(r.peerId, "buf-probe-seed-length-mismatch"); continue; }
        valid.push({ ...r, matches });
      }
      valid.sort((a, b) => (existingDocKey && a.docKey === existingDocKey ? -1 : existingDocKey && b.docKey === existingDocKey ? 1 : a.matches !== b.matches ? (a.matches ? -1 : 1) : cmpAscii(a.docKey, b.docKey)));
      if (valid.length > 0) { ({ docKey, seedUtf16Length: seedLen, peerId: winnerPeerId } = valid[0]); initialPhase = valid[0].matches ? "live" : "hydrating"; expectedSeedText = valid[0].matches ? normText : null; }
    }
    if (!docKey) docKey = buildDocKey({ tag, rebaseEpoch, genesisPath: path, genesisSha: localGenesisSha });
    if (existing) closeBuffer(path);
    const buf = buildBufferObj({ path, tag, rebaseEpoch, docKey, seedUtf16Length: seedLen, expectedSeedText, fallbackText: normText, localGenesisSha, lastCommittedNormalizedSha: normSha, initialPhase, syncPeerId: winnerPeerId });
    buffersByPath.set(path, buf);
    if (!reconcileTimer && reconcileIntervalMs > 0) reconcileTimer = setIntervalFn(() => runReconcileTick(), reconcileIntervalMs);
    syncNewBuffer(buf, winnerPeerId, true);
    return { ok: true, buffer: buf, docKey: buf.docKey, doc: buf.doc, yText: buf.yText };
  }

  function closeBuffer(path) {
    const pending = pendingOpens.get(path);
    if (pending) { pending.phase = "closed"; pendingOpens.delete(path); }
    const buf = buffersByPath.get(path);
    if (!buf) return false;
    const wasDirty = buf.dirty; clearHydrationTimer(buf);
    const hadCursors = cursors.releaseBufferCursors(buf, { broadcastBlur: true });
    buf.phase = "closed"; buffersByPath.delete(path); buf.doc.destroy();
    if (reconcileTimer && buffersByPath.size === 0) { clearIntervalFn(reconcileTimer); reconcileTimer = null; }
    if (hadCursors) cursors.notifyCursors(path, []);
    if (wasDirty) onDirtyChange?.(path, { dirty: false, docKey: buf.docKey, tag: buf.tag, local: false, dirtyOpenCount: getDirtyOpenCount(buf.tag) });
    onBufferClosed?.(path, { docKey: buf.docKey, tag: buf.tag, rebaseEpoch: buf.rebaseEpoch });
    return true;
  }

  function rebindCleanBuffer(buf, next) {
    clearHydrationTimer(buf);
    const hadCursors = cursors.releaseBufferCursors(buf, { broadcastBlur: true });
    buf.phase = "closed"; buf.doc.destroy();
    const nextBuf = buildBufferObj({ path: buf.path, tag: buf.tag, rebaseEpoch: buf.rebaseEpoch, ...next });
    buffersByPath.set(buf.path, nextBuf); syncNewBuffer(nextBuf, next.syncPeerId || null, false);
    if (hadCursors) cursors.notifyCursors(buf.path, []);
    if (nextBuf.phase === "live" && !nextBuf._reboundEmitted) { nextBuf._reboundEmitted = true; onBufferRebound?.(buf.path, nextBuf); }
    else if (nextBuf.phase !== "live") onBufferClosed?.(buf.path, { docKey: buf.docKey, tag: buf.tag, rebaseEpoch: buf.rebaseEpoch });
    return nextBuf;
  }

  function checkpointSave(path, { committedSha256 = null, committedNormalizedSha = null, docKey = null, rawBytes = null, seedUtf16Length = null, peerId = null } = {}) {
    const buf = buffersByPath.get(path);
    if (!buf) return { status: "not_open" };
    const decoded = rawBytes !== null ? decodeUtf8Text(rawBytes, maxBufferUpdateBytes) : null;
    const normSha = isValidHex64(committedNormalizedSha) ? committedNormalizedSha.toLowerCase()
      : decoded?.ok ? sha256HexSync(normalizeCrlf(decoded.text))
      : isValidHex64(committedSha256) ? committedSha256.toLowerCase() : sha256HexSync(buf.yText.toString());

    if (docKey === buf.docKey) {
      buf.lastCommittedNormalizedSha = normSha; buf.committedLamport = Math.max(buf.committedLamport || 0, pathLamportFor(path, buf.tag));
      recomputeDirty(buf, false);
      if (buf.dirty && peerId) sendSvReq(peerId, buf, false);
      return { status: "checkpointed", docKey: buf.docKey, dirty: buf.dirty, lastCommittedNormalizedSha: normSha, buffer: buf };
    }
    if (buf.phase === "live" && sha256HexSync(buf.yText.toString()) !== buf.lastCommittedNormalizedSha) {
      onExternalConflict?.(path, { kind: "external_commit", path, localDocKey: buf.docKey, remoteDocKey: docKey || null, committedSha256, committedNormalizedSha: normSha, rawBytes, peerId });
      return { status: "conflict", docKey: buf.docKey, dirty: true, buffer: buf };
    }
    if (rawBytes !== null && !decoded.ok) { closeBuffer(path); return { status: "closed_binary" }; }
    const normText = decoded?.ok ? normalizeCrlf(decoded.text) : null, fallbackText = normText !== null ? normText : buf.fallbackText;
    if (docKey) {
      const parsed = parseDocKey(docKey);
      if (!parsed || parsed.tag !== buf.tag || parsed.rebaseEpoch !== buf.rebaseEpoch) return { status: "ignored_invalid_doc_key" };
      const matchNorm = normText !== null && (parsed.genesisSha === decoded.rawSha || parsed.genesisSha === sha256HexSync(normText));
      const seedText = matchNorm ? normText : (parsed.genesisSha === buf.localGenesisSha && buf.expectedSeedText !== null ? buf.expectedSeedText : null);
      if (seedText !== null || validSeedLen(seedUtf16Length)) {
        const nextBuf = rebindCleanBuffer(buf, { docKey, seedUtf16Length: seedText !== null ? seedText.length : seedUtf16Length, expectedSeedText: seedText, fallbackText, localGenesisSha: decoded?.rawSha || buf.localGenesisSha, lastCommittedNormalizedSha: normSha, initialPhase: seedText !== null ? "live" : "hydrating", syncPeerId: peerId });
        return { status: "rebound", docKey: nextBuf.docKey, dirty: nextBuf.dirty, buffer: nextBuf };
      }
    }
    if (normText === null) return { status: "ignored_missing_seed", docKey: buf.docKey, dirty: buf.dirty, buffer: buf };
    const nextGenesisSha = isValidHex64(committedSha256) ? committedSha256.toLowerCase() : decoded?.rawSha || normSha;
    const nextDocKey = buildDocKey({ tag: buf.tag, rebaseEpoch: buf.rebaseEpoch, genesisPath: path, genesisSha: nextGenesisSha });
    const nextBuf = rebindCleanBuffer(buf, { docKey: nextDocKey, seedUtf16Length: normText.length, expectedSeedText: normText, fallbackText: normText, localGenesisSha: nextGenesisSha, lastCommittedNormalizedSha: normSha, initialPhase: "live", syncPeerId: null });
    return { status: "rebound", docKey: nextBuf.docKey, dirty: nextBuf.dirty, buffer: nextBuf };
  }

  function renameBuffer(oldPath, newPath) {
    if (!isSyncablePath(oldPath) || !isSyncablePath(newPath) || oldPath === newPath) return false;
    const buf = moveBufferPath(oldPath, newPath);
    if (!buf) return false;
    broadcastTag(buf.tag, { kind: "buf_rename", tag: buf.tag, rebaseEpoch: buf.rebaseEpoch, oldPath, newPath, docKey: buf.docKey }); return true;
  }

  function chargeUnsolicitedBudget(peerId, byteLength) {
    if (byteLength > unsolicitedBurstBytes) { flagAbuse(peerId, "unsolicited-burst-exceeded"); return false; }
    const t = now(); let bucket = peerBuckets.get(peerId);
    if (!bucket) { bucket = { tokens: unsolicitedBurstBytes, lastMs: t }; peerBuckets.set(peerId, bucket); }
    else { bucket.tokens = Math.min(unsolicitedBurstBytes, bucket.tokens + Math.max(0, (t - bucket.lastMs) / 1000) * sustainedBytesPerSec); bucket.lastMs = t; }
    if (byteLength > bucket.tokens) { flagAbuse(peerId, "rate-limit-exceeded"); return false; }
    bucket.tokens -= byteLength; return true;
  }

  function consumeSolicitedGrant(peerId, hdr) {
    const t = now();
    if (hdr.kind === "buf_probe_res" && typeof hdr.reqId === "string") { const p = pendingProbes.get(hdr.reqId); if (p && p.expiresAtMs >= t && p.pendingPeers.has(peerId)) return true; }
    if (hdr.kind === "sv_res" && typeof hdr.reqId === "string") { const g = pendingSvReqs.get(hdr.reqId); if (g && g.peerId === peerId && g.docKey === hdr.docKey && g.expiresAtMs >= t) { pendingSvReqs.delete(hdr.reqId); return true; } }
    return false;
  }

  function handleIncomingFrame(peerId, msgType, rawPayload) {
    if (destroyed || msgType !== MESH_MSG_TAG_CODE_CRDT || !isSelfEligible() || peerId === selfNodeId) return false;
    const peer = resolvePeer(peerId);
    if (!isEligiblePeer(peer)) return false;
    const frame = decodeCrdtFrame(rawPayload, maxBufferUpdateBytes);
    if (!frame.ok) { flagAbuse(peerId, frame.reason); return false; }
    const { header: hdr, bin, byteLength } = frame;
    if (!isValidTag(hdr.tag) || peerEffectiveTag(peer) !== hdr.tag) { flagAbuse(peerId, "cross-tag-mismatch"); return false; }
    const verifiedEpoch = getVerifiedEpoch(hdr.tag);
    if (!isValidEpoch(hdr.rebaseEpoch) || verifiedEpoch === undefined || hdr.rebaseEpoch !== verifiedEpoch) { flagAbuse(peerId, "rebase-epoch-mismatch"); return false; }
    if (hdr.kind === "buf_rename" ? (!isSyncablePath(hdr.oldPath) || !isSyncablePath(hdr.newPath)) : !isSyncablePath(hdr.path)) { flagAbuse(peerId, "invalid-path"); return false; }
    const isSolicited = consumeSolicitedGrant(peerId, hdr);
    if (!isSolicited && !chargeUnsolicitedBudget(peerId, byteLength)) return false;

    if (hdr.kind === "buf_probe") {
      if (typeof hdr.reqId !== "string" || !hdr.reqId || hdr.reqId.length > 128 || !canAnswer()) return false;
      const buf = buffersByPath.get(hdr.path), found = Boolean(buf && buf.phase === "live" && buf.tag === hdr.tag && buf.rebaseEpoch === hdr.rebaseEpoch);
      sendRaw(peerId, { kind: "buf_probe_res", tag: hdr.tag, rebaseEpoch: hdr.rebaseEpoch, path: hdr.path, reqId: hdr.reqId, found, ...(found ? { docKey: buf.docKey, seedUtf16Length: buf.seedUtf16Length, pathLamport: buf.committedLamport || 0 } : {}) });
      return true;
    }
    if (hdr.kind === "buf_probe_res") {
      const entry = pendingProbes.get(hdr.reqId);
      if (!entry || !entry.pendingPeers.has(peerId)) return false;
      entry.pendingPeers.delete(peerId);
      if (hdr.found && typeof hdr.docKey === "string" && validSeedLen(hdr.seedUtf16Length)) entry.foundReplies.push({ peerId, docKey: hdr.docKey, seedUtf16Length: hdr.seedUtf16Length, pathLamport: Number.isSafeInteger(hdr.pathLamport) && hdr.pathLamport >= 0 ? hdr.pathLamport : null });
      if (entry.pendingPeers.size === 0) entry.finish();
      return true;
    }
    if (hdr.kind === "buf_rename") {
      const cur = buffersByPath.get(hdr.oldPath);
      if (!cur || cur.docKey !== hdr.docKey) return false;
      const moved = moveBufferPath(hdr.oldPath, hdr.newPath);
      onRemoteRename?.({ oldPath: hdr.oldPath, newPath: hdr.newPath, docKey: moved.docKey, buffer: moved });
      return true;
    }
    const buf = buffersByPath.get(hdr.path);
    if (!buf || buf.phase === "closed" || buf.tag !== hdr.tag || buf.rebaseEpoch !== hdr.rebaseEpoch) return false;
    if (hdr.kind === "sv_req") {
      if (!canAnswer() || buf.phase !== "live" || buf.docKey !== hdr.docKey || typeof hdr.reqId !== "string") return false;
      let diff;
      try { diff = Y.encodeStateAsUpdate(buf.doc, bin.byteLength > 0 ? bin : undefined); } catch { flagAbuse(peerId, "invalid-state-vector"); return false; }
      if (diff.byteLength > maxBufferUpdateBytes) return false;
      sendRaw(peerId, bufHdr(buf, "sv_res", { reqId: hdr.reqId, seedUtf16Length: buf.seedUtf16Length }), diff);
      cursors.sendCursorToPeer(peerId, buf);
      if (hdr.needReverse) sendSvReq(peerId, buf, false);
      return true;
    }
    if (hdr.kind === "buf_cursor") return cursors.handleCursorFrame(peerId, peer, buf, hdr);
    if (hdr.kind === "sv_res" || hdr.kind === "y_update") {
      if (buf.docKey !== hdr.docKey) return false;
      if (hdr.kind === "sv_res" && !isSolicited) { flagAbuse(peerId, "unsolicited-sv-res"); return false; }
      const check = validateIncomingYjsUpdate(bin, { seedUtf16Length: buf.seedUtf16Length, allowSeedStructs: hdr.kind === "sv_res", expectedSeedText: buf.expectedSeedText, maxBytes: maxBufferUpdateBytes });
      if (!check.ok) { flagAbuse(peerId, check.reason); return false; }
      Y.applyUpdate(buf.doc, bin, "remote-peer");
      if (hdr.kind === "sv_res" && buf.phase === "hydrating") { clearHydrationTimer(buf); buf.phase = "live"; recomputeDirty(buf, false); cursors.onBufferUpdate(buf); if (!buf._reboundEmitted) { buf._reboundEmitted = true; onBufferRebound?.(buf.path, buf); } }
      return true;
    }
    if (hdr.kind === "buf_reconcile") {
      if (hdr.docKey === buf.docKey) {
        if (buf.phase === "live" && typeof hdr.contentSha256 === "string" && sha256HexSync(buf.yText.toString()) !== hdr.contentSha256) sendSvReq(peerId, buf, true);
        return true;
      }
      const parsed = parseDocKey(hdr.docKey);
      if (!parsed || parsed.tag !== buf.tag || parsed.rebaseEpoch !== buf.rebaseEpoch || !validSeedLen(hdr.seedUtf16Length)) return false;
      if (buf.isDirty()) return true;
      const myLamport = Math.max(buf.committedLamport || 0, pathLamportFor(buf.path, buf.tag));
      if (myLamport > 0 && (!Number.isSafeInteger(hdr.pathLamport) || hdr.pathLamport < myLamport)) return true;
      if (hdr.dirty === true || cmpAscii(hdr.docKey, buf.docKey) < 0) {
        const match = parsed.genesisSha === buf.localGenesisSha && buf.expectedSeedText !== null;
        rebindCleanBuffer(buf, { docKey: hdr.docKey, seedUtf16Length: match ? buf.expectedSeedText.length : hdr.seedUtf16Length, expectedSeedText: match ? buf.expectedSeedText : null, fallbackText: buf.fallbackText, localGenesisSha: buf.localGenesisSha, lastCommittedNormalizedSha: buf.lastCommittedNormalizedSha, initialPhase: match ? "live" : "hydrating", syncPeerId: peerId });
      }
      return true;
    }
    flagAbuse(peerId, "unknown-crdt-kind");
    return false;
  }
  function runReconcileTick() {
    if (destroyed || !isSelfEligible()) return;
    const t = now(), allowAnswer = canAnswer();
    for (const [id, g] of pendingSvReqs.entries()) if (g.expiresAtMs < t) pendingSvReqs.delete(id);
    for (const buf of buffersByPath.values()) {
      cursors.pruneBufferCursors(buf);
      if (buf.phase === "hydrating") { requestHydrationFromPeers(buf); continue; }
      if (!allowAnswer || buf.phase !== "live") continue;
      broadcastTag(buf.tag, bufHdr(buf, "buf_reconcile", { seedUtf16Length: buf.seedUtf16Length, contentSha256: sha256HexSync(buf.yText.toString()), pathLamport: buf.committedLamport || 0, dirty: buf.isDirty() }));
    }
  }

  function onPeerDisconnected(peerId) {
    peerBuckets.delete(peerId);
    for (const [id, g] of pendingSvReqs.entries()) if (g.peerId === peerId) pendingSvReqs.delete(id);
    for (const entry of pendingProbes.values()) if (entry.pendingPeers.delete(peerId) && entry.pendingPeers.size === 0) entry.finish();
    cursors.clearPeerCursors(peerId);
  }
  function destroy() {
    if (destroyed) return;
    destroyed = true;
    if (reconcileTimer) { clearIntervalFn(reconcileTimer); reconcileTimer = null; }
    for (const entry of Array.from(pendingProbes.values())) entry.finish();
    for (const pending of Array.from(pendingOpens.values())) pending.phase = "closed";
    pendingProbes.clear(); pendingSvReqs.clear(); peerBuckets.clear(); pendingOpens.clear();
    for (const buf of Array.from(buffersByPath.values())) { clearHydrationTimer(buf); cursors.releaseBufferCursors(buf, { broadcastBlur: false }); buf.phase = "closed"; buf.doc.destroy(); }
    buffersByPath.clear();
  }
  return {
    openBuffer, closeBuffer, renameBuffer, checkpointSave, handleIncomingFrame, publishCursor: cursors.publishCursor,
    getRemoteCursors: cursors.getRemoteCursors, onPeerConnected: (peerId) => syncPeer(peerId), onPeerDisconnected,
    pruneNonTagPeers: () => cursors.pruneAllBuffers(), onPeerBackpressureDrop: (peerId, path = null) => syncPeer(peerId, path),
    runReconcileTick, setVerifiedRebaseEpoch, getDirtyOpenCount, getOpenBuffer: (path) => buffersByPath.get(path) || null,
    getOpenBuffers: (tag = null) => Array.from(buffersByPath.values()).filter((b) => tag === null || b.tag === tag), destroy,
  };
}
