// Ephemeral remote cursor presence for open Yjs CRDT buffers over 0x11 frames.
// Handles relative-position encoding, 60ms outbound throttling, 15s staleness
// TTL, authenticated peer label/color derivation, and peer/buffer teardown.

import * as Y from "../../vendor/yjs.min.mjs";
import { isPlainObject, bytesToBase64Url, base64UrlToBytes } from "../shared/bytes.js";
import { cmpAscii } from "./code_sync_paths.js";

export const MAX_CURSOR_REL_POS_BYTES = 128;
export const MAX_CURSOR_B64_LEN = 172;
export const CURSOR_PALETTE_SIZE = 8;

export const stripCursorCtrl = (s) =>
  Array.from(String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "").trim()).slice(0, 32).join("");
export const derivePeerLabel = (peer, peerId) => stripCursorCtrl(peer?.label) || stripCursorCtrl(peer?.nodeId) || stripCursorCtrl(peerId) || "peer";

export function peerColorIndex(peerId) {
  const s = String(peerId || "");
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return ((h ^ (h >>> 16)) >>> 0) % CURSOR_PALETTE_SIZE;
}

export function encodeRelPair(aRel, hRel) {
  const aBytes = Y.encodeRelativePosition(aRel);
  const hBytes = hRel === aRel ? aBytes : Y.encodeRelativePosition(hRel);
  if (aBytes.byteLength > MAX_CURSOR_REL_POS_BYTES || hBytes.byteLength > MAX_CURSOR_REL_POS_BYTES) return null;
  const anchorB64 = bytesToBase64Url(aBytes);
  return { anchorB64, headB64: hBytes === aBytes ? anchorB64 : bytesToBase64Url(hBytes) };
}

export function decodeCursorRelPos(b64) {
  if (typeof b64 !== "string" || !b64 || b64.length > MAX_CURSOR_B64_LEN) return null;
  try {
    const bytes = base64UrlToBytes(b64, { strictCanonical: true, allowEmpty: false });
    if (bytes.byteLength === 0 || bytes.byteLength > MAX_CURSOR_REL_POS_BYTES) return null;
    const rp = Y.decodeRelativePosition(bytes);
    if (!rp || typeof rp !== "object") return null;
    const itemAnchored = Boolean(rp.item && rp.type === null && rp.tname === null);
    const rootAnchored = Boolean(rp.item === null && rp.type === null && rp.tname === "content");
    return itemAnchored || rootAnchored ? rp : null;
  } catch { return null; }
}

export function createCrdtCursorPresence({
  isDestroyed, isSelfEligible, getBuffer, getAllBuffers, resolvePeer, isEligiblePeer,
  bufHdr, sendRaw, broadcastTag, flagAbuse, onRemoteCursorsChange = null,
  now, setTimeoutFn, clearTimeoutFn, cursorThrottleMs = 60, cursorStaleTtlMs = 15_000,
}) {
  const notifyCursors = (path, cursors) => { try { onRemoteCursorsChange?.(path, cursors); } catch {} };

  function initBuffer(buf) {
    buf.remoteCursors = new Map();
    buf.localCursor = null;
    buf.lastCursorSentMs = -Infinity;
    buf.cursorTimer = null;
    buf.pendingCursor = null;
    buf.cursorExpiryTimer = null;
    return buf;
  }

  function clearCursorSendTimer(buf) {
    if (buf.cursorTimer) { clearTimeoutFn(buf.cursorTimer); buf.cursorTimer = null; }
    buf.pendingCursor = null;
  }

  function clearCursorTimers(buf) {
    clearCursorSendTimer(buf);
    if (buf.cursorExpiryTimer) { clearTimeoutFn(buf.cursorExpiryTimer); buf.cursorExpiryTimer = null; }
  }

  function scheduleCursorExpiry(buf) {
    if (buf.cursorExpiryTimer) { clearTimeoutFn(buf.cursorExpiryTimer); buf.cursorExpiryTimer = null; }
    if (isDestroyed() || buf.phase === "closed" || buf.remoteCursors.size === 0 || cursorStaleTtlMs <= 0) return;
    let oldest = Infinity;
    for (const e of buf.remoteCursors.values()) if (e.updatedAtMs < oldest) oldest = e.updatedAtMs;
    buf.cursorExpiryTimer = setTimeoutFn(() => {
      buf.cursorExpiryTimer = null;
      if (!isDestroyed() && buf.phase !== "closed") emitRemoteCursors(buf, true);
    }, Math.max(1, oldest + cursorStaleTtlMs - now()));
  }

  function resolveRemoteCursors(buf, emitIfPruned = false) {
    const t = now(), len = buf.yText.length, out = [];
    let pruned = false;
    for (const [pid, e] of Array.from(buf.remoteCursors.entries())) {
      const peer = resolvePeer(pid);
      if (!isEligiblePeer(peer, buf.tag) || (cursorStaleTtlMs > 0 && t - e.updatedAtMs >= cursorStaleTtlMs)) {
        buf.remoteCursors.delete(pid);
        pruned = true;
        continue;
      }
      let a, h;
      try {
        a = Y.createAbsolutePositionFromRelativePosition(e.anchorRel, buf.doc);
        h = Y.createAbsolutePositionFromRelativePosition(e.headRel, buf.doc);
      } catch {
        buf.remoteCursors.delete(pid);
        pruned = true;
        continue;
      }
      if (!a || !h || a.type !== buf.yText || h.type !== buf.yText) continue;
      e.label = derivePeerLabel(peer, pid);
      out.push({ peerId: pid, label: e.label, colorIndex: e.colorIndex, anchor: Math.max(0, Math.min(len, a.index)), head: Math.max(0, Math.min(len, h.index)) });
    }
    out.sort((x, y) => cmpAscii(x.peerId, y.peerId));
    if (pruned) {
      scheduleCursorExpiry(buf);
      if (emitIfPruned && !isDestroyed() && buf.phase !== "closed") notifyCursors(buf.path, out);
    }
    return out;
  }

  function emitRemoteCursors(buf, onlyIfPruned = false) {
    const had = buf.remoteCursors.size;
    const cursors = resolveRemoteCursors(buf, onlyIfPruned);
    if (!onlyIfPruned && !isDestroyed() && buf.phase !== "closed") notifyCursors(buf.path, cursors);
    else if (onlyIfPruned && had > 0 && buf.remoteCursors.size === had) scheduleCursorExpiry(buf);
    return cursors;
  }

  function sendLocalCursorNow(buf, pos) {
    if (isDestroyed() || buf.phase === "closed" || !isSelfEligible()) return false;
    if (pos?.focused === false) {
      buf.localCursor = null;
      broadcastTag(buf.tag, bufHdr(buf, "buf_cursor", { anchorB64: "", headB64: "", focused: false }));
      return true;
    }
    if (buf.phase !== "live") return false;
    const len = buf.yText.length, clamp = (n) => Math.max(0, Math.min(len, Number.isFinite(n) ? Math.trunc(n) : 0));
    const a = clamp(pos?.anchor), h = clamp(pos?.head);
    const aRel = Y.createRelativePositionFromTypeIndex(buf.yText, a);
    const hRel = h === a ? aRel : Y.createRelativePositionFromTypeIndex(buf.yText, h);
    const enc = encodeRelPair(aRel, hRel);
    if (!enc) return false;
    const t = now();
    buf.localCursor = { anchorRel: aRel, headRel: hRel, updatedAtMs: t };
    buf.lastCursorSentMs = t;
    broadcastTag(buf.tag, bufHdr(buf, "buf_cursor", { anchorB64: enc.anchorB64, headB64: enc.headB64, focused: true }));
    return true;
  }

  function publishCursor(path, pos = {}) {
    if (isPlainObject(path)) { pos = path; path = pos.path; }
    const buf = !isDestroyed() && isSelfEligible() && typeof path === "string" ? getBuffer(path) : null;
    if (!buf || buf.phase === "closed") return false;
    if (pos?.focused === false) { clearCursorSendTimer(buf); return sendLocalCursorNow(buf, { anchor: 0, head: 0, focused: false }); }
    if (buf.phase !== "live") return false;
    const elapsed = now() - buf.lastCursorSentMs;
    if (cursorThrottleMs <= 0 || elapsed >= cursorThrottleMs) { clearCursorSendTimer(buf); return sendLocalCursorNow(buf, pos); }
    buf.pendingCursor = { anchor: pos?.anchor, head: pos?.head, focused: true };
    if (!buf.cursorTimer) {
      buf.cursorTimer = setTimeoutFn(() => {
        buf.cursorTimer = null;
        const next = buf.pendingCursor;
        buf.pendingCursor = null;
        if (next && !isDestroyed() && buf.phase === "live") sendLocalCursorNow(buf, next);
      }, Math.max(1, cursorThrottleMs - elapsed));
    }
    return true;
  }

  function handleCursorFrame(peerId, peer, buf, hdr) {
    if (buf.phase === "closed" || buf.docKey !== hdr.docKey) return false;
    if (typeof hdr.focused !== "boolean") { flagAbuse(peerId, "invalid-cursor-frame"); return false; }
    if (!hdr.focused) {
      if (buf.remoteCursors.delete(peerId)) { scheduleCursorExpiry(buf); emitRemoteCursors(buf, false); }
      return true;
    }
    const anchorRel = decodeCursorRelPos(hdr.anchorB64), headRel = decodeCursorRelPos(hdr.headB64);
    if (!anchorRel || !headRel) { flagAbuse(peerId, "invalid-cursor-position"); return false; }
    buf.remoteCursors.set(peerId, { peerId, label: derivePeerLabel(peer, peerId), colorIndex: peerColorIndex(peerId), anchorRel, headRel, updatedAtMs: now() });
    scheduleCursorExpiry(buf);
    emitRemoteCursors(buf, false);
    return true;
  }

  function sendCursorToPeer(peerId, buf) {
    if (isDestroyed() || buf.phase !== "live" || !buf.localCursor) return false;
    if (cursorStaleTtlMs > 0 && now() - buf.localCursor.updatedAtMs >= cursorStaleTtlMs) return false;
    const enc = encodeRelPair(buf.localCursor.anchorRel, buf.localCursor.headRel);
    return enc ? sendRaw(peerId, bufHdr(buf, "buf_cursor", { anchorB64: enc.anchorB64, headB64: enc.headB64, focused: true })) : false;
  }

  function clearPeerCursors(peerId) {
    for (const buf of getAllBuffers()) {
      if (buf.phase !== "closed" && buf.remoteCursors.delete(peerId)) { scheduleCursorExpiry(buf); emitRemoteCursors(buf, false); }
    }
  }

  function releaseBufferCursors(buf, { broadcastBlur = true } = {}) {
    const hadCursors = buf.remoteCursors.size > 0;
    clearCursorTimers(buf);
    if (broadcastBlur && buf.localCursor) {
      buf.localCursor = null;
      broadcastTag(buf.tag, bufHdr(buf, "buf_cursor", { anchorB64: "", headB64: "", focused: false }));
    } else buf.localCursor = null;
    buf.remoteCursors.clear();
    return hadCursors;
  }

  return {
    initBuffer, notifyCursors, publishCursor, handleCursorFrame, resolveRemoteCursors,
    getRemoteCursors: (path) => { const b = !isDestroyed() && typeof path === "string" ? getBuffer(path) : null; return b && b.phase !== "closed" ? resolveRemoteCursors(b, true) : []; },
    clearPeerCursors, sendCursorToPeer, releaseBufferCursors,
    onBufferUpdate: (buf) => { if (buf.remoteCursors.size > 0) emitRemoteCursors(buf, false); },
    onBufferMoved: (buf, oldPath) => { if (buf.remoteCursors.size > 0) { notifyCursors(oldPath, []); emitRemoteCursors(buf, false); } },
    pruneBufferCursors: (buf) => { if (buf.remoteCursors.size > 0) emitRemoteCursors(buf, true); },
    pruneAllBuffers: () => { for (const buf of getAllBuffers()) if (buf.phase !== "closed" && buf.remoteCursors.size > 0) emitRemoteCursors(buf, true); },
  };
}
