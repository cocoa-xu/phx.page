// Pure zero-dependency helpers for authenticated cluster peer labels & colors.

export const CURSOR_PALETTE_SIZE = 8;
export const BIDI_CTRL_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\ufeff]/g;

export const stripCursorCtrl = (s, maxLen = 32) =>
  Array.from(String(s ?? "").replace(BIDI_CTRL_RE, "").replace(/\s+/g, " ").trim())
    .slice(0, maxLen)
    .join("");

export const derivePeerLabel = (peer, peerId, maxLen = 32) =>
  stripCursorCtrl(peer?.label, maxLen) || stripCursorCtrl(peer?.nodeId, maxLen) || stripCursorCtrl(peerId, maxLen) || "peer";

export function peerColorIndex(peerId) {
  const s = String(peerId || "");
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return ((h ^ (h >>> 16)) >>> 0) % CURSOR_PALETTE_SIZE;
}
