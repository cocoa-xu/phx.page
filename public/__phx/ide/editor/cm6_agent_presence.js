// Orthogonal CodeMirror 6 AI Agent Presence overlay.
// Renders non-intrusive virtual carets, floating agent badges, reading line
// highlights, and real diff writing highlights without touching user selection,
// cursor, scroll position, or Cluster CRDT peer cursors.
// Zero top-level DOM, storage, or vendor imports.

import { normalizeColorIndex, sanitizeCursorLabel } from "./cm6_cursor_overlay.js";

const MAX_AGENTS = 16;
const MAX_LOCAL_ENTRIES = 10;
const MAX_REMOTE_ENTRIES = 6;
const MAX_RANGES_PER_AGENT = 64;
const MAX_LINES_PER_RANGE = 240;

const ACTION_VERBS = Object.freeze({
  reading: "reading",
  writing: "editing",
  inspecting: "inspecting",
});

function firstNonSpaceOffset(line) {
  const text = line.text || "";
  const idx = text.search(/\S/);
  return idx >= 0 ? line.from + idx : line.from;
}

function offsetToLineCol(doc, offset) {
  const clamped = Math.max(0, Math.min(doc.length, offset));
  const line = doc.lineAt(clamped);
  return { line: line.number, column: clamped - line.from + 1 };
}

function readVisibleLineRange(view, doc) {
  if (!doc || doc.lines < 1) return null;
  const scroller = view?.scrollDOM;
  if (
    scroller &&
    Number.isFinite(scroller.clientHeight) &&
    scroller.clientHeight > 0 &&
    typeof view.lineBlockAtHeight === "function"
  ) {
    try {
      const topBlock = view.lineBlockAtHeight(Math.max(0, scroller.scrollTop));
      const botBlock = view.lineBlockAtHeight(Math.max(0, scroller.scrollTop + scroller.clientHeight - 1));
      const start = doc.lineAt(Math.max(0, Math.min(doc.length, topBlock.from))).number;
      const end = doc.lineAt(Math.max(0, Math.min(doc.length, botBlock.to))).number;
      return { start, end: Math.max(start, end) };
    } catch {}
  }
  const vp = view?.viewport;
  if (vp && Number.isFinite(vp.from) && Number.isFinite(vp.to)) {
    const start = doc.lineAt(Math.max(0, Math.min(doc.length, vp.from))).number;
    const end = doc.lineAt(Math.max(0, Math.min(doc.length, vp.to))).number;
    return { start, end: Math.max(start, end) };
  }
  return { start: 1, end: doc.lines };
}

const supportCache = new WeakMap();

export function createAgentPresenceSupport(cm) {
  if (!cm?.StateEffect || !cm?.StateField || !cm?.Decoration || !cm?.WidgetType || !cm?.EditorView) {
    throw new TypeError("Valid CM6 module with StateEffect, StateField, Decoration, WidgetType, and EditorView is required");
  }

  const cacheKey = cm.StateField;
  const cached = supportCache.get(cacheKey);
  if (cached) return cached;

  class AgentCaretWidget extends cm.WidgetType {
    constructor(agentName, action, colorIndex, isFirstLine = false) {
      super();
      const cleaned = sanitizeCursorLabel(agentName || "Agent", 44);
      this.agentName = cleaned === "peer" && !String(agentName || "").trim() ? "Agent" : cleaned;
      this.action = Object.hasOwn(ACTION_VERBS, action) ? action : "inspecting";
      this.colorIndex = normalizeColorIndex(colorIndex);
      this.isFirstLine = Boolean(isFirstLine);
    }

    eq(other) {
      return (
        other instanceof AgentCaretWidget &&
        other.agentName === this.agentName &&
        other.action === this.action &&
        other.colorIndex === this.colorIndex &&
        other.isFirstLine === this.isFirstLine
      );
    }

    toDOM(view) {
      const docObj = view?.dom?.ownerDocument || globalThis.document;
      const caret = docObj.createElement("span");
      caret.className =
        `cm-phx-agent-caret cm-phx-peer-c${this.colorIndex} is-${this.action}` +
        (this.isFirstLine ? " is-first-line" : "");
      caret.setAttribute("aria-hidden", "true");

      const pill = docObj.createElement("span");
      pill.className = "cm-phx-agent-pill";
      pill.textContent = `${this.agentName} ${ACTION_VERBS[this.action]}`;

      caret.appendChild(pill);
      return caret;
    }

    ignoreEvent() {
      return true;
    }
  }

  const setAgentPresenceEffect = cm.StateEffect.define();

  function buildPresenceDecorations(doc, entries) {
    if (!Array.isArray(entries) || entries.length === 0 || doc.lines < 1) {
      return cm.Decoration.none;
    }

    const deduped = [];
    const seen = new Map();
    for (const raw of entries) {
      if (!raw || typeof raw !== "object") continue;
      const aid = typeof raw.renderKey === "string" && raw.renderKey
        ? raw.renderKey
        : typeof raw.agentId === "string" && raw.agentId ? raw.agentId : "";
      if (aid) {
        if (seen.has(aid)) {
          deduped[seen.get(aid)] = raw;
          continue;
        }
        if (deduped.length >= MAX_AGENTS) continue;
        seen.set(aid, deduped.length);
      } else if (deduped.length >= MAX_AGENTS) {
        continue;
      }
      deduped.push(raw);
    }

    const decos = [];
    for (const entry of deduped) {
      const colorIndex = normalizeColorIndex(entry.colorIndex);
      const action = Object.hasOwn(ACTION_VERBS, entry.action) ? entry.action : "inspecting";
      const agentName = sanitizeCursorLabel(entry.agentName || "Agent", 44);
      const ranges = Array.isArray(entry.ranges) ? entry.ranges.slice(0, MAX_RANGES_PER_AGENT) : [];

      for (const r of ranges) {
        if (!r || typeof r !== "object") continue;
        const rawFrom = Number.isFinite(r.fromLine) ? Math.trunc(r.fromLine) : 0;
        // Skip ranges beyond current document length instead of collapsing onto the last line
        if (rawFrom < 1 || rawFrom > doc.lines) continue;
        const rawTo = Number.isFinite(r.toLine) ? Math.trunc(r.toLine) : rawFrom;
        const toNo = Math.min(doc.lines, Math.max(rawFrom, rawTo), rawFrom + MAX_LINES_PER_RANGE - 1);
        const kind = r.kind || (action === "reading" ? "reading" : "modified");
        let cls = "";
        if (kind === "reading") cls = `cm-phx-agent-line cm-phx-agent-reading cm-phx-peer-c${colorIndex}`;
        else if (kind === "added") cls = "cm-phx-agent-line cm-phx-agent-added";
        else if (kind === "modified") cls = "cm-phx-agent-line cm-phx-agent-modified";
        else if (kind === "deleted") cls = "cm-phx-agent-line cm-phx-agent-deleted-mark";
        if (!cls) continue;

        const endLine = kind === "deleted" ? rawFrom : toNo;
        for (let ln = rawFrom; ln <= endLine; ln += 1) {
          const line = doc.line(ln);
          decos.push(cm.Decoration.line({ class: cls }).range(line.from));
        }
      }

      if (Number.isInteger(entry.caretLine) && entry.caretLine >= 1 && entry.caretLine <= doc.lines) {
        const line = doc.line(entry.caretLine);
        let pos;
        if (Number.isInteger(entry.caretCol) && entry.caretCol >= 1) {
          pos = Math.min(line.to, line.from + entry.caretCol - 1);
        } else {
          pos = firstNonSpaceOffset(line);
        }
        const isFirstLine = entry.caretLine === 1;
        decos.push(
          cm.Decoration.widget({
            widget: new AgentCaretWidget(agentName, action, colorIndex, isFirstLine),
            side: 1,
          }).range(pos)
        );
      }
    }

    return decos.length > 0 ? cm.Decoration.set(decos, true) : cm.Decoration.none;
  }

  function normalizeMappedDecorations(deco, doc) {
    let needsRebuild = false;
    const scan = deco.iter();
    while (scan.value) {
      const w = scan.value.spec?.widget;
      const clamped = Math.max(0, Math.min(doc.length, scan.from));
      const line = doc.lineAt(clamped);
      if (w instanceof AgentCaretWidget) {
        if (w.isFirstLine !== (line.number === 1)) {
          needsRebuild = true;
          break;
        }
      } else if (scan.from === scan.to && clamped !== line.from) {
        // Line decoration shifted off line start (e.g. newline deleted); must rebuild to keep CM6 invariant
        needsRebuild = true;
        break;
      }
      scan.next();
    }
    if (!needsRebuild) return deco;

    const out = [];
    const seenLineKey = new Set();
    const iter = deco.iter();
    while (iter.value) {
      const w = iter.value.spec?.widget;
      const clamped = Math.max(0, Math.min(doc.length, iter.from));
      const line = doc.lineAt(clamped);
      if (w instanceof AgentCaretWidget) {
        const nextFirst = line.number === 1;
        const widget =
          w.isFirstLine === nextFirst
            ? w
            : new AgentCaretWidget(w.agentName, w.action, w.colorIndex, nextFirst);
        out.push(cm.Decoration.widget({ widget, side: iter.value.spec?.side ?? 1 }).range(clamped));
      } else if (iter.from === iter.to) {
        // Drop line decorations that collapsed mid-line or duplicate an existing line+class
        if (clamped === line.from) {
          const cls = iter.value.spec?.class || "";
          const key = `${line.from}:${cls}`;
          if (!seenLineKey.has(key)) {
            seenLineKey.add(key);
            out.push(iter.value.range(line.from, line.from));
          }
        }
      } else {
        out.push(iter.value.range(iter.from, iter.to));
      }
      iter.next();
    }
    return out.length > 0 ? cm.Decoration.set(out, true) : cm.Decoration.none;
  }

  const agentPresenceField = cm.StateField.define({
    create() {
      return cm.Decoration.none;
    },
    update(deco, tr) {
      let updated = false;
      let next = deco;
      for (const eff of tr.effects) {
        if (eff.is(setAgentPresenceEffect)) {
          next = buildPresenceDecorations(tr.state.doc, eff.value);
          updated = true;
        }
      }
      if (!updated && tr.docChanged) {
        next = normalizeMappedDecorations(deco.map(tr.changes), tr.state.doc);
      }
      return next;
    },
    provide: (f) => cm.EditorView.decorations.from(f),
  });

  const support = {
    setAgentPresenceEffect,
    agentPresenceField,
    extension: agentPresenceField,
    AgentCaretWidget,
  };
  supportCache.set(cacheKey, support);
  return support;
}

export function createDockHostAgentBridge({
  docs,
  dockPanes,
  primitives,
  cm,
  getActiveFile,
  getDocText,
  forEachPane,
  normalizeRelPath,
  filePanelId,
  scrollViewToLineNonIntrusive,
}) {
  // Two orthogonal presence sources ("local" MCP tab + "remote" PQC cluster peers)
  // merged cleanly per path so neither ever overwrites the other.
  const presenceBySource = new Map(); // source -> Map<path, entries[]>

  function getMergedPresence(path) {
    // Always prioritize "local" before "remote" with independent caps so remote peers can never evict local highlights
    const localList = (presenceBySource.get("local")?.get(path) || []).slice(0, MAX_LOCAL_ENTRIES);
    const remoteList = (presenceBySource.get("remote")?.get(path) || []).slice(0, MAX_REMOTE_ENTRIES);
    const out = [...localList, ...remoteList];
    for (const [src, map] of presenceBySource.entries()) {
      if (src === "local" || src === "remote") continue;
      const list = map.get(path);
      if (Array.isArray(list) && list.length > 0) out.push(...list.slice(0, MAX_REMOTE_ENTRIES));
    }
    return out;
  }

  function applyInitialPresence(path, paneRef) {
    const initial = getMergedPresence(path);
    const eff = primitives?.agentPresence?.setAgentPresenceEffect;
    if (initial.length > 0 && paneRef?.view && !paneRef.view.destroyed && eff) {
      paneRef.view.dispatch({ effects: eff.of(initial) });
    }
  }

  function dispatchMergedForPath(path) {
    const eff = primitives?.agentPresence?.setAgentPresenceEffect;
    if (!eff) return false;
    const merged = getMergedPresence(path);
    let applied = false;
    forEachPane((ref) => {
      if (ref.path === path && ref.view && !ref.view.destroyed) {
        ref.view.dispatch({ effects: eff.of(merged) });
        applied = true;
      }
    });
    return applied;
  }

  function updateAgentPresence(rawPath, entries, source = "local") {
    const path = normalizeRelPath(rawPath);
    if (!path) return false;
    const srcKey = String(source || "local");
    let srcMap = presenceBySource.get(srcKey);
    if (!srcMap) {
      srcMap = new Map();
      presenceBySource.set(srcKey, srcMap);
    }
    const list = Array.isArray(entries) ? entries : [];
    if (list.length > 0) srcMap.set(path, list);
    else srcMap.delete(path);
    return dispatchMergedForPath(path);
  }

  function renamePath(rawOldPath, rawNewPath) {
    const oldPath = normalizeRelPath(rawOldPath);
    const newPath = normalizeRelPath(rawNewPath);
    if (!oldPath || !newPath || oldPath === newPath) return;
    presenceBySource.get("local")?.delete(oldPath);
    dispatchMergedForPath(oldPath);
    dispatchMergedForPath(newPath);
  }

  function clearPath(rawPath) {
    const path = normalizeRelPath(rawPath);
    if (!path) return;
    presenceBySource.get("local")?.delete(path);
    dispatchMergedForPath(path);
  }

  function getOpenTabDocs() {
    const seen = new Set();
    const out = [];
    forEachPane((ref) => {
      if (!ref?.path || seen.has(ref.path)) return;
      seen.add(ref.path);
      const d = docs.get(ref.path);
      if (!d || d.loading) return;
      const text = ref.view && !ref.view.destroyed ? ref.view.state.doc.toString() : getDocText(ref.path, d);
      const saved = typeof d.savedContent === "string" ? d.savedContent : null;
      const dirty = Boolean(d.dirty || ref.yjsBinding?.buffer?.isDirty?.() || (saved !== null && text !== saved));
      out.push({ path: ref.path, content: text, dirty });
    });
    return out;
  }

  // Synchronous plain snapshot so awaits in MCP callers cannot race live EditorView edits
  function getActiveEditorContext() {
    const active = getActiveFile();
    if (!active) return null;
    const paneRef = dockPanes.get(filePanelId(active)) || null;
    const doc = docs.get(active) || null;
    if (!doc || doc.loading) return null;
    const view = paneRef?.view || null;
    const liveDoc = view?.state?.doc || null;
    const text = liveDoc ? liveDoc.toString() : getDocText(active, doc);
    const savedContent = typeof doc.savedContent === "string" ? doc.savedContent : null;
    const dirty = Boolean(
      doc.dirty ||
      paneRef?.yjsBinding?.buffer?.isDirty?.() ||
      (savedContent !== null && text !== savedContent)
    );

    let cursor = { line: 1, column: 1 };
    let selection = null;
    let visibleRange = null;
    if (liveDoc) {
      const main = view.state.selection?.main;
      if (main) {
        cursor = offsetToLineCol(liveDoc, main.head);
        if (main.from !== main.to) {
          selection = {
            start: offsetToLineCol(liveDoc, main.from),
            end: offsetToLineCol(liveDoc, main.to),
            rawText: liveDoc.sliceString(main.from, main.to),
          };
        }
      }
      visibleRange = readVisibleLineRange(view, liveDoc);
    }

    return {
      path: active,
      text,
      savedContent,
      dirty,
      cursor,
      selection,
      visibleRange,
    };
  }

  function scrollPathToLine(rawPath, lineNumber) {
    const path = normalizeRelPath(rawPath);
    const paneRef = path ? dockPanes.get(filePanelId(path)) : null;
    if (!paneRef?.view || paneRef.view.destroyed) return false;
    scrollViewToLineNonIntrusive(paneRef.view, lineNumber, cm);
    return true;
  }

  return {
    applyInitialPresence,
    updateAgentPresence,
    renamePath,
    clearPath,
    getOpenTabDocs,
    getActiveEditorContext,
    scrollPathToLine,
    clear: (source = "local") => {
      if (source && source !== "all") {
        const srcMap = presenceBySource.get(String(source));
        if (!srcMap) return;
        const paths = Array.from(srcMap.keys());
        srcMap.clear();
        for (const p of paths) dispatchMergedForPath(p);
      } else {
        const allPaths = new Set();
        for (const m of presenceBySource.values()) for (const p of m.keys()) allPaths.add(p);
        presenceBySource.clear();
        for (const p of allPaths) dispatchMergedForPath(p);
      }
    },
  };
}
