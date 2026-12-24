// Livebook-style CodeMirror 6 remote caret and selection overlay.
// Zero top-level DOM, storage, or vendor imports; accepts cm module parameter.

const MAX_CURSOR_LABEL_CHARS = 32;
const MAX_RENDERED_CURSORS = 64;

export const REMOTE_CURSOR_PALETTE = Object.freeze([
  Object.freeze({ index: 0, name: "sky", color: "#38bdf8", bg: "rgba(56, 189, 248, 0.22)" }),
  Object.freeze({ index: 1, name: "amber", color: "#f59e0b", bg: "rgba(245, 158, 11, 0.22)" }),
  Object.freeze({ index: 2, name: "emerald", color: "#34d399", bg: "rgba(52, 211, 153, 0.22)" }),
  Object.freeze({ index: 3, name: "rose", color: "#f472b6", bg: "rgba(244, 114, 182, 0.22)" }),
  Object.freeze({ index: 4, name: "violet", color: "#a78bfa", bg: "rgba(167, 139, 250, 0.22)" }),
  Object.freeze({ index: 5, name: "orange", color: "#fb923c", bg: "rgba(251, 146, 60, 0.22)" }),
  Object.freeze({ index: 6, name: "teal", color: "#2dd4bf", bg: "rgba(45, 212, 191, 0.22)" }),
  Object.freeze({ index: 7, name: "fuchsia", color: "#e879f9", bg: "rgba(232, 121, 249, 0.22)" }),
]);

export function sanitizeCursorLabel(raw, maxLen = MAX_CURSOR_LABEL_CHARS) {
  const clean = Array.from(
    String(raw ?? "")
      .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\ufeff]/g, "")
      .replace(/\s+/g, " ")
      .trim()
  )
    .slice(0, maxLen)
    .join("");
  return clean || "peer";
}

export function normalizeColorIndex(colorIndex) {
  const n = Number.isFinite(colorIndex) ? Math.trunc(colorIndex) : 0;
  const len = REMOTE_CURSOR_PALETTE.length;
  return ((n % len) + len) % len;
}

function clampDocOffset(offset, docLen) {
  const n = Number.isFinite(offset) ? Math.trunc(offset) : 0;
  if (n < 0) return 0;
  if (n > docLen) return docLen;
  return n;
}

const supportCache = new WeakMap();

export function createRemoteCursorSupport(cm) {
  if (!cm?.StateEffect || !cm?.StateField || !cm?.Decoration || !cm?.WidgetType || !cm?.EditorView) {
    throw new TypeError("Valid CM6 module with StateEffect, StateField, Decoration, WidgetType, and EditorView is required");
  }

  const cacheKey = cm.StateField;
  const cached = supportCache.get(cacheKey);
  if (cached) return cached;

  class RemoteCaretWidget extends cm.WidgetType {
    constructor(label, colorIndex, isFirstLine = false) {
      super();
      this.label = sanitizeCursorLabel(label);
      this.colorIndex = normalizeColorIndex(colorIndex);
      this.isFirstLine = Boolean(isFirstLine);
    }

    eq(other) {
      return (
        other instanceof RemoteCaretWidget &&
        other.label === this.label &&
        other.colorIndex === this.colorIndex &&
        other.isFirstLine === this.isFirstLine
      );
    }

    toDOM(view) {
      const docObj = view?.dom?.ownerDocument || globalThis.document;
      const caret = docObj.createElement("span");
      caret.className = `cm-phx-remote-caret cm-phx-peer-c${this.colorIndex}${this.isFirstLine ? " is-first-line" : ""}`;
      caret.setAttribute("aria-hidden", "true");

      const badge = docObj.createElement("span");
      badge.className = "cm-phx-remote-label";
      badge.textContent = this.label;

      caret.appendChild(badge);
      return caret;
    }

    ignoreEvent() {
      return true;
    }
  }

  const setRemoteCursorsEffect = cm.StateEffect.define();

  function buildCursorDecorations(doc, cursors) {
    if (!Array.isArray(cursors) || cursors.length === 0) return cm.Decoration.none;

    const deduped = [];
    const seenByPeer = new Map();
    for (const entry of cursors) {
      if (!entry || typeof entry !== "object") continue;
      const pid = typeof entry.peerId === "string" && entry.peerId ? entry.peerId : "";
      if (pid) {
        if (seenByPeer.has(pid)) {
          deduped[seenByPeer.get(pid)] = entry;
          continue;
        }
        if (deduped.length >= MAX_RENDERED_CURSORS) continue;
        seenByPeer.set(pid, deduped.length);
      } else if (deduped.length >= MAX_RENDERED_CURSORS) {
        continue;
      }
      deduped.push(entry);
    }

    const docLen = doc.length;
    const ranges = [];
    for (const c of deduped) {
      const colorIndex = normalizeColorIndex(c.colorIndex);
      const label = sanitizeCursorLabel(c.label || c.peerId);
      const anchor = clampDocOffset(c.anchor, docLen);
      const head = clampDocOffset(c.head, docLen);

      if (anchor !== head) {
        const from = Math.min(anchor, head);
        const to = Math.max(anchor, head);
        if (to > from) {
          ranges.push(
            cm.Decoration.mark({
              class: `cm-phx-remote-sel cm-phx-peer-c${colorIndex}`,
            }).range(from, to)
          );
        }
      }

      const isFirstLine = doc.lineAt(head).number === 1;
      ranges.push(
        cm.Decoration.widget({
          widget: new RemoteCaretWidget(label, colorIndex, isFirstLine),
          side: 1,
        }).range(head)
      );
    }

    return ranges.length > 0 ? cm.Decoration.set(ranges, true) : cm.Decoration.none;
  }

  function recomputeFirstLineIfNeeded(deco, doc) {
    let needsRebuild = false;
    const scan = deco.iter();
    while (scan.value) {
      const w = scan.value.spec?.widget;
      if (w instanceof RemoteCaretWidget) {
        const clampedHead = clampDocOffset(scan.from, doc.length);
        if (w.isFirstLine !== (doc.lineAt(clampedHead).number === 1)) {
          needsRebuild = true;
          break;
        }
      }
      scan.next();
    }
    if (!needsRebuild) return deco;

    const ranges = [];
    const iter = deco.iter();
    while (iter.value) {
      const w = iter.value.spec?.widget;
      if (w instanceof RemoteCaretWidget) {
        const clampedHead = clampDocOffset(iter.from, doc.length);
        const nextFirstLine = doc.lineAt(clampedHead).number === 1;
        const widget =
          w.isFirstLine === nextFirstLine
            ? w
            : new RemoteCaretWidget(w.label, w.colorIndex, nextFirstLine);
        ranges.push(
          cm.Decoration.widget({
            widget,
            side: iter.value.spec?.side ?? 1,
          }).range(clampedHead)
        );
      } else if (iter.to > iter.from) {
        ranges.push(iter.value.range(iter.from, iter.to));
      }
      iter.next();
    }
    return ranges.length > 0 ? cm.Decoration.set(ranges, true) : cm.Decoration.none;
  }

  const remoteCursorsField = cm.StateField.define({
    create() {
      return cm.Decoration.none;
    },
    update(deco, tr) {
      let hasEffect = false;
      let next = deco;
      for (const eff of tr.effects) {
        if (eff.is(setRemoteCursorsEffect)) {
          next = buildCursorDecorations(tr.state.doc, eff.value);
          hasEffect = true;
        }
      }
      if (!hasEffect && tr.docChanged) {
        next = recomputeFirstLineIfNeeded(deco.map(tr.changes), tr.state.doc);
      }
      return next;
    },
    provide: (f) => cm.EditorView.decorations.from(f),
  });

  const support = {
    setRemoteCursorsEffect,
    remoteCursorsField,
    extension: remoteCursorsField,
    RemoteCaretWidget,
    palette: REMOTE_CURSOR_PALETTE,
  };
  supportCache.set(cacheKey, support);
  return support;
}
