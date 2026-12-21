// ============================================================================
// VS Code-grade File Explorer Tree + Unified Free-Docking CodeMirror 6 Engine
//
// Features:
//   - Unified Dock Mode (when `dock` is provided): every opened file registers
//     as a first-class dynamic dock panel (`file:<relPath>`) supporting free
//     horizontal (left/right) and vertical (top/bottom) splits and drag-docking
//     alongside Terminals, Live Preview, LiveDebugger, Logs, and AI Agent.
//   - Backwards-compatible Legacy Split-Group Mode (when `dock` is omitted).
//   - Pixel-perfect Elixir + ~H""" + .html.heex TextMate highlighting via
//     tm_highlight.js (Shiki pure-JS engine, zero WASM) + Lezer Elixir
//     structural editing (do..end folding, auto-indent, auto-end, brackets).
//   - Live language + Expert LSP compartment reconfiguration (even across file
//     renames without losing scroll position or undo history).
//   - Sibling views displaying the same file sync edits live while keeping
//     independent cursors, selections, and scroll positions.
//   - Complete File Explorer: `⋯` overflow menu + right-click context menu on
//     every file and folder, inline rename & inline new file/folder creation,
//     empty folder rendering, and external-file-only Drag & Drop onto OPFS.
//   - 100% safe DOM node construction (zero HTML string injection sinks).
// ============================================================================

import {
  EditorView,
  EditorState,
  StateField,
  StateEffect,
  Compartment,
  Annotation,
  Decoration,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  drawSelection,
  dropCursor,
  rectangularSelection,
  crosshairCursor,
  indentUnit,
  indentOnInput,
  bracketMatching,
  foldGutter,
  foldKeymap,
  defaultKeymap,
  history,
  historyKeymap,
  indentWithTab,
  searchKeymap,
  highlightSelectionMatches,
  closeBrackets,
  closeBracketsKeymap,
  autocompletion,
  completionKeymap,
  lintGutter,
  elixir,
} from "/vendor/cm6.min.mjs";
import { createTextMateHighlightExtension, ensureTmHighlighter } from "/tm_highlight.js";
import { createEditorCodeSyncConflictHelper } from "./cluster_code_sync.js";

const syncAnnotation = Annotation.define();
const flashLineEffect = StateEffect.define();

export const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";
export const CODE_FONT_SIZE_STEPS = [10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20];
export const DEFAULT_CODE_FONT_SIZE = 12.5;

export function normalizeCodeFontSize(raw) {
  const parsed = raw !== null && raw !== undefined && raw !== "" ? Number(raw) : NaN;
  if (!Number.isFinite(parsed)) return DEFAULT_CODE_FONT_SIZE;
  const minStep = CODE_FONT_SIZE_STEPS[0];
  const maxStep = CODE_FONT_SIZE_STEPS[CODE_FONT_SIZE_STEPS.length - 1];
  const clamped = Math.max(minStep, Math.min(maxStep, parsed));
  return CODE_FONT_SIZE_STEPS.reduce(
    (best, step) => (Math.abs(step - clamped) < Math.abs(best - clamped) ? step : best),
    minStep
  );
}

export function stepCodeFontSize(current, delta) {
  const normalized = normalizeCodeFontSize(current);
  const idx = CODE_FONT_SIZE_STEPS.indexOf(normalized);
  const baseIdx = idx === -1 ? CODE_FONT_SIZE_STEPS.indexOf(DEFAULT_CODE_FONT_SIZE) : idx;
  const stepDelta = delta > 0 ? 1 : delta < 0 ? -1 : 0;
  const nextIdx = Math.max(0, Math.min(CODE_FONT_SIZE_STEPS.length - 1, baseIdx + stepDelta));
  return CODE_FONT_SIZE_STEPS[nextIdx];
}

const flashLineField = StateField.define({
  create() {
    return Decoration.none;
  },
  update(deco, tr) {
    deco = deco.map(tr.changes);
    for (const e of tr.effects) {
      if (e.is(flashLineEffect)) {
        const lineNo = e.value;
        if (!lineNo || lineNo < 1 || lineNo > tr.state.doc.lines) return Decoration.none;
        const line = tr.state.doc.line(lineNo);
        return Decoration.set([Decoration.line({ class: "cm-jump-highlight" }).range(line.from)]);
      }
    }
    return deco;
  },
  provide: (f) => EditorView.decorations.from(f),
});

const ideDarkTheme = EditorView.theme(
  {
    "&": {
      height: "100%",
      backgroundColor: "#090c12",
      color: "#e6edf3",
      fontSize: "var(--code-font-size, 12.5px)",
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    },
    ".cm-scroller": {
      overflow: "auto",
      overscrollBehaviorX: "none",
      lineHeight: "1.55",
      fontFamily: "inherit",
    },
    ".cm-content": {
      padding: "8px 0",
      caretColor: "#818cf8",
    },
    ".cm-cursor, .cm-dropCursor": {
      borderLeftColor: "#818cf8",
      borderLeftWidth: "2px",
    },
    ".cm-gutters": {
      backgroundColor: "#0b0f17",
      color: "#4b5870",
      borderRight: "1px solid #151c29",
      minWidth: "44px",
      userSelect: "none",
    },
    ".cm-lineNumbers .cm-gutterElement": {
      padding: "0 8px 0 6px",
    },
    ".cm-foldGutter .cm-gutterElement": {
      padding: "0 3px",
      color: "#4b5870",
      cursor: "pointer",
    },
    ".cm-foldGutter .cm-gutterElement:hover": {
      color: "#c7d2fe",
    },
    ".cm-activeLine": {
      backgroundColor: "rgba(99, 102, 241, 0.07)",
    },
    ".cm-activeLineGutter": {
      backgroundColor: "rgba(99, 102, 241, 0.12)",
      color: "#a5b4fc",
    },
    "&.cm-focused": {
      outline: "none",
    },
    "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection": {
      backgroundColor: "rgba(99, 102, 241, 0.32)",
    },
    ".cm-selectionMatch": {
      backgroundColor: "rgba(99, 102, 241, 0.18)",
      borderRadius: "2px",
    },
    ".cm-matchingBracket": {
      backgroundColor: "rgba(129, 140, 248, 0.25)",
      outline: "1px solid rgba(129, 140, 248, 0.55)",
      borderRadius: "2px",
    },
    ".cm-jump-highlight": {
      backgroundColor: "rgba(99, 102, 241, 0.28) !important",
      boxShadow: "inset 3px 0 0 #818cf8",
      animation: "hlPulse 1.2s ease-out",
    },
    ".cm-panels": {
      backgroundColor: "#0e121a",
      color: "#e6ebf5",
      borderTop: "1px solid #202938",
    },
    ".cm-search input, .cm-search button": {
      backgroundColor: "#141a25",
      color: "#e6ebf5",
      border: "1px solid #303d54",
      borderRadius: "4px",
    },
    ".cm-tooltip": {
      backgroundColor: "#131924",
      border: "1px solid #303d54",
      color: "#e6ebf5",
      borderRadius: "6px",
      boxShadow: "0 10px 28px rgba(0, 0, 0, 0.55)",
    },
    ".cm-tooltip-autocomplete > ul > li[aria-selected]": {
      backgroundColor: "rgba(99, 102, 241, 0.28)",
      color: "#ffffff",
    },
  },
  { dark: true }
);

const SVG_NS = "http://www.w3.org/2000/svg";
const CTX_VIEWPORT_MARGIN = 8;
const CTX_PORTAL_Z = "320";

const WORKBENCH_BASE_CSS = `
.cm-dock-pane {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--bg-0, #050507);
}
.cm-dock-pane > .cm-host {
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
  width: 100%;
  height: auto;
  overflow: hidden;
}
.cm-dock-statusbar {
  width: 100%;
  height: 22px;
  flex: 0 0 22px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 0 8px 0 10px;
  background: var(--bg-1, #0b0b0e);
  border-top: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.05));
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 10.5px;
  color: var(--text-muted, #666672);
  user-select: none;
  min-width: 0;
  container-type: inline-size;
}
.cm-dock-path {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
  flex: 1 1 auto;
}
.cm-dock-status-right {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex: 0 0 auto;
}
.cm-dock-extra-slot {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex: 0 0 auto;
}
.cm-dock-extra-slot:empty {
  display: none;
}
.cm-dock-pos {
  color: var(--text-dim, #9c9ca6);
  white-space: nowrap;
}
.editor-font-ctrl {
  box-sizing: border-box;
  display: inline-flex;
  align-items: center;
  height: 16px;
  border-radius: 4px;
  background: rgba(255, 255, 255, 0.035);
  box-shadow: inset 0 0 0 1px var(--border-subtle, rgba(255, 255, 255, 0.08));
  overflow: hidden;
  flex: 0 0 auto;
}
.editor-font-btn,
.editor-font-reset {
  box-sizing: border-box;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 16px;
  margin: 0;
  border: none;
  background: transparent;
  color: var(--text-dim, #9c9ca6);
  line-height: 1;
  cursor: pointer;
  white-space: nowrap;
  touch-action: manipulation;
  transition: background-color 100ms ease, color 100ms ease;
}
.editor-font-btn {
  padding: 0 5px;
  font-family: var(--sans, -apple-system, BlinkMacSystemFont, sans-serif);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: -0.02em;
}
.editor-font-reset {
  min-width: 26px;
  padding: 0 4px;
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 9.5px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--text-muted, #666672);
  border-left: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.06));
  border-right: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.06));
}
.editor-font-reset.is-custom {
  color: var(--accent-hi, #7cc0ff);
}
.editor-font-btn:hover:not(:disabled),
.editor-font-reset:hover {
  background: rgba(255, 255, 255, 0.08);
  color: var(--text, #ededf0);
}
.editor-font-btn:disabled {
  opacity: 0.35;
  cursor: default;
}
.cm-dock-save-btn {
  box-sizing: border-box;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 16px;
  padding: 0 6px;
  border-radius: 4px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-muted, #666672);
  font-family: var(--sans, -apple-system, BlinkMacSystemFont, sans-serif);
  font-size: 10px;
  font-weight: 500;
  cursor: pointer;
  touch-action: manipulation;
  transition: background-color 100ms ease, color 100ms ease, border-color 100ms ease;
}
@container (max-width: 260px) {
  .cm-dock-pos {
    display: none;
  }
}
@container (max-width: 168px) {
  .cm-dock-path {
    display: none;
  }
  .cm-dock-status-right {
    width: 100%;
    justify-content: space-between;
  }
}
.cm-dock-save-btn:hover {
  background: rgba(255, 255, 255, 0.08);
  color: var(--text, #ededf0);
}
.cm-dock-save-btn.dirty {
  background: var(--accent-bg, rgba(82, 168, 255, 0.14));
  border-color: rgba(82, 168, 255, 0.32);
  color: var(--accent-hi, #7cc0ff);
}
.cm-dock-save-btn.dirty:hover {
  background: rgba(82, 168, 255, 0.24);
  color: #ffffff;
}
.tree-row {
  position: relative;
}
.tree-row.menu-open {
  background: rgba(255, 255, 255, 0.08);
  color: var(--text, #ededf0);
}
.tree-row.tree-drop-target {
  background: rgba(82, 168, 255, 0.16) !important;
  color: #ffffff !important;
  box-shadow: inset 2px 0 0 var(--accent, #52a8ff);
}
.tree-more-btn {
  display: none;
  opacity: 0;
  flex: 0 0 auto;
  width: 18px;
  height: 18px;
  padding: 0;
  border: none;
  border-radius: 4px;
  background: transparent;
  color: var(--text-muted, #666672);
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: opacity 100ms ease, background-color 100ms ease, color 100ms ease;
}
.tree-row:hover .tree-more-btn,
.tree-row:focus-within .tree-more-btn,
.tree-row.menu-open .tree-more-btn {
  display: inline-flex;
  opacity: 0.78;
}
@media (hover: none) {
  .tree-file.active .tree-more-btn {
    display: inline-flex;
    opacity: 0.78;
  }
}
.tree-more-btn:hover,
.tree-more-btn:focus-visible,
.tree-row.menu-open .tree-more-btn {
  opacity: 1 !important;
  background: rgba(255, 255, 255, 0.1);
  color: #ffffff;
}
.tree-inline-row {
  cursor: default;
}
.tree-inline-input {
  flex: 1 1 auto;
  min-width: 0;
  height: 20px;
  padding: 0 6px;
  border-radius: 3px;
  border: 1px solid rgba(255, 255, 255, 0.26);
  background: rgba(5, 5, 7, 0.94);
  color: var(--text, #ededf0);
  font-family: inherit;
  font-size: 12px;
  outline: none;
  box-shadow: none;
}
.tree-inline-input:focus,
.tree-inline-input:focus-visible {
  outline: none;
  border-color: rgba(255, 255, 255, 0.42);
  box-shadow: none;
}
.tree-inline-input.invalid,
.tree-inline-input.invalid:focus,
.tree-inline-input.invalid:focus-visible {
  border-color: var(--red, #ff6166);
  box-shadow: none;
}
.wb-ctx-menu {
  position: fixed;
  top: 0;
  left: 0;
  z-index: 320;
  min-width: 196px;
  max-width: 280px;
  padding: 4px;
  background: var(--popover-bg, rgba(16, 16, 20, 0.92));
  -webkit-backdrop-filter: var(--popover-blur, blur(22px) saturate(1.6));
  backdrop-filter: var(--popover-blur, blur(22px) saturate(1.6));
  border: 1px solid var(--popover-border, rgba(255, 255, 255, 0.12));
  border-radius: var(--radius-md, 10px);
  box-shadow: var(--popover-shadow, 0 16px 40px rgba(0, 0, 0, 0.6));
  overflow-y: auto;
  animation: popIn 0.11s cubic-bezier(0.2, 0.8, 0.2, 1);
  user-select: none;
}
.wb-ctx-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: var(--text, #ededf0);
  font-family: var(--sans, -apple-system, BlinkMacSystemFont, sans-serif);
  font-size: 12px;
  font-weight: 450;
  text-align: left;
  cursor: pointer;
  transition: background-color 90ms ease, color 90ms ease;
}
.wb-ctx-item:hover,
.wb-ctx-item:focus-visible {
  background: rgba(255, 255, 255, 0.08);
  outline: none;
}
.wb-ctx-item.danger {
  color: var(--red, #ff6166);
}
.wb-ctx-item.danger:hover,
.wb-ctx-item.danger:focus-visible {
  background: rgba(255, 97, 102, 0.14);
  color: #ff7b80;
}
.wb-ctx-item-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 14px;
  height: 14px;
  flex: 0 0 auto;
  opacity: 0.82;
}
.wb-ctx-item-label {
  flex: 1 1 auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.wb-ctx-divider {
  height: 1px;
  background: var(--border, rgba(255, 255, 255, 0.08));
  margin: 4px 4px;
}
.tree-drop-overlay {
  position: fixed;
  z-index: 240;
  display: none;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 16px;
  pointer-events: none;
  background: rgba(8, 10, 14, 0.84);
  -webkit-backdrop-filter: blur(10px);
  backdrop-filter: blur(10px);
  border: 1.5px dashed rgba(82, 168, 255, 0.72);
  border-radius: 8px;
  text-align: center;
  box-shadow: inset 0 0 0 1px rgba(124, 192, 255, 0.12);
}
.tree-drop-overlay.visible {
  display: flex;
}
.tree-drop-icon {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(82, 168, 255, 0.14);
  border: 1px solid rgba(82, 168, 255, 0.32);
  color: var(--accent-hi, #7cc0ff);
}
.tree-drop-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text, #ededf0);
  letter-spacing: -0.01em;
}
.tree-drop-sub {
  font-size: 11px;
  line-height: 1.4;
  color: var(--text-dim, #9c9ca6);
  max-width: 210px;
}
.tree-drop-target-pill {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 10px;
  color: var(--accent-hi, #7cc0ff);
  background: rgba(82, 168, 255, 0.12);
  border: 1px solid rgba(82, 168, 255, 0.24);
  border-radius: 999px;
  padding: 2px 8px;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
`;

function ensureWorkbenchStyles(doc = typeof document !== "undefined" ? document : null) {
  if (!doc || !doc.head || typeof doc.querySelector !== "function") return null;
  const existing = doc.querySelector("style[data-editor-workbench-styles]");
  if (existing) return existing;
  const style = doc.createElement("style");
  style.setAttribute("data-editor-workbench-styles", "1");
  style.textContent = WORKBENCH_BASE_CSS;
  // Prepend so app.css can override cleanly without !important
  if (doc.head.firstChild) {
    doc.head.insertBefore(style, doc.head.firstChild);
  } else {
    doc.head.appendChild(style);
  }
  return style;
}

function createSvgElement(attrs, children = [], doc = document) {
  const svg = doc.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries(attrs)) {
    svg.setAttribute(k, String(v));
  }
  for (const [tag, childAttrs] of children) {
    const el = doc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(childAttrs)) {
      el.setAttribute(k, String(v));
    }
    svg.appendChild(el);
  }
  return svg;
}

function buildCtxIcon(kind, doc = document) {
  const base = {
    viewBox: "0 0 16 16",
    width: "13",
    height: "13",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.45",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  };
  switch (kind) {
    case "open":
      return createSvgElement(
        base,
        [
          ["path", { d: "M4 2.5h5.2L12.5 5.8V13.5H4V2.5z" }],
          ["path", { d: "M9 2.5V6h3.5" }],
        ],
        doc
      );
    case "split-right":
      return createSvgElement(
        base,
        [
          ["rect", { x: "2", y: "2.5", width: "12", height: "11", rx: "1.5" }],
          ["path", { d: "M8 2.5v11" }],
        ],
        doc
      );
    case "split-down":
      return createSvgElement(
        base,
        [
          ["rect", { x: "2", y: "2.5", width: "12", height: "11", rx: "1.5" }],
          ["path", { d: "M2 8h12" }],
        ],
        doc
      );
    case "rename":
      return createSvgElement(
        base,
        [
          ["path", { d: "M10.75 2.75a1.5 1.5 0 0 1 2.12 2.12L6.25 11.5l-3 .75.75-3 6.75-6.5z" }],
        ],
        doc
      );
    case "duplicate":
      return createSvgElement(
        base,
        [
          ["rect", { x: "5.25", y: "5.25", width: "8.25", height: "8.25", rx: "1.5" }],
          ["path", { d: "M10.75 5.25V3.75A1.25 1.25 0 0 0 9.5 2.5H3.75A1.25 1.25 0 0 0 2.5 3.75V9.5a1.25 1.25 0 0 0 1.25 1.25h1.5" }],
        ],
        doc
      );
    case "download":
      return createSvgElement(
        base,
        [
          ["path", { d: "M8 2.5v7.25" }],
          ["path", { d: "M5.25 7.25L8 10l2.75-2.75" }],
          ["path", { d: "M3 12.75h10" }],
        ],
        doc
      );
    case "upload":
      return createSvgElement(
        base,
        [
          ["path", { d: "M8 10V2.75" }],
          ["path", { d: "M5.25 5.5L8 2.75 10.75 5.5" }],
          ["path", { d: "M3 10.5v2a1.25 1.25 0 0 0 1.25 1.25h7.5A1.25 1.25 0 0 0 13 12.5v-2" }],
        ],
        doc
      );
    case "copy":
      return createSvgElement(
        base,
        [
          ["rect", { x: "5.5", y: "5.5", width: "7.5", height: "8", rx: "1.3" }],
          ["path", { d: "M10.5 5.5V4a1.25 1.25 0 0 0-1.25-1.25H4A1.25 1.25 0 0 0 2.75 4v6.25A1.25 1.25 0 0 0 4 11.5h1.5" }],
        ],
        doc
      );
    case "new-file":
      return createSvgElement(
        base,
        [
          ["path", { d: "M4 2.5h5l3.5 3.5V13.5H4V2.5z" }],
          ["path", { d: "M8 7v4M6 9h4" }],
        ],
        doc
      );
    case "new-folder":
      return createSvgElement(
        base,
        [
          ["path", { d: "M2 4.25A1.25 1.25 0 0 1 3.25 3h3l1.25 1.5h5.25A1.25 1.25 0 0 1 14 5.75v6.5A1.25 1.25 0 0 1 12.75 13.5h-9.5A1.25 1.25 0 0 1 2 12.25v-8z" }],
          ["path", { d: "M8 7v3.5M6.25 8.75h3.5" }],
        ],
        doc
      );
    case "delete":
      return createSvgElement(
        base,
        [
          ["path", { d: "M3.25 4.5h9.5M6 4.5V3h4v1.5M5 4.5l.6 8.5h4.8l.6-8.5" }],
        ],
        doc
      );
    case "collapse":
      return createSvgElement(
        base,
        [
          ["path", { d: "M4.5 6.5L8 3.5l3.5 3M4.5 12.5L8 9.5l3.5 3" }],
        ],
        doc
      );
    case "expand":
      return createSvgElement(
        base,
        [
          ["path", { d: "M4.5 4.5L8 7.5l3.5-3M4.5 9.5L8 12.5l3.5-3" }],
        ],
        doc
      );
    default:
      return null;
  }
}

function buildMoreIcon(doc = document) {
  return createSvgElement(
    {
      viewBox: "0 0 16 16",
      width: "13",
      height: "13",
      fill: "currentColor",
      "aria-hidden": "true",
    },
    [
      ["circle", { cx: "3.5", cy: "8", r: "1.25" }],
      ["circle", { cx: "8", cy: "8", r: "1.25" }],
      ["circle", { cx: "12.5", cy: "8", r: "1.25" }],
    ],
    doc
  );
}

function buildUploadOverlayIcon(doc = document) {
  return createSvgElement(
    {
      viewBox: "0 0 24 24",
      width: "18",
      height: "18",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.75",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    },
    [
      ["path", { d: "M12 16V4" }],
      ["path", { d: "M7.5 8.5L12 4l4.5 4.5" }],
      ["path", { d: "M4 15.5v3A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5v-3" }],
    ],
    doc
  );
}

export function fileMeta(relPath) {
  const name = String(relPath || "").split("/").pop() || String(relPath || "");
  const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  if (name.endsWith(".html.heex") || ext === "heex") return { badge: "HX", cls: "ext-heex" };
  if (ext === "ex") return { badge: "EX", cls: "ext-ex" };
  if (ext === "exs") return { badge: "XS", cls: "ext-exs" };
  if (ext === "js" || ext === "mjs") return { badge: "JS", cls: "ext-js" };
  if (ext === "css") return { badge: "CS", cls: "ext-css" };
  if (ext === "json") return { badge: "{}", cls: "ext-json" };
  if (ext === "md") return { badge: "MD", cls: "ext-md" };
  return { badge: "F", cls: "ext-other" };
}

export function isExternalFileDrag(ev) {
  const dt = ev?.dataTransfer;
  if (!dt || !dt.types) return false;
  try {
    return Array.from(dt.types).includes("Files");
  } catch {
    return false;
  }
}

export function computeRenameSelectionEnd(name, isDir) {
  if (!name) return 0;
  if (isDir) return name.length;
  if (name.endsWith(".html.heex") && name.length > ".html.heex".length) {
    return name.length - ".html.heex".length;
  }
  const dotIdx = name.lastIndexOf(".");
  if (dotIdx > 0) return dotIdx;
  return name.length;
}

function filePanelId(relPath) {
  return `file:${relPath}`;
}

function panelIdToRelPath(panelId) {
  if (typeof panelId !== "string" || !panelId.startsWith("file:")) return null;
  const rel = panelId.slice(5);
  return rel.length > 0 ? rel : null;
}

function parentDirOf(relPath) {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? "" : relPath.slice(0, idx);
}

function basenameOf(relPath) {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? relPath : relPath.slice(idx + 1);
}

function isValidEntryName(rawName, allowNested = false) {
  const trimmed = String(rawName || "").trim();
  if (!trimmed || trimmed === "." || trimmed === "..") return false;
  if (/[\x00-\x1f\x7f\\]/.test(trimmed)) return false;
  if (!allowNested) {
    return !trimmed.includes("/");
  }
  if (trimmed.startsWith("/") || trimmed.endsWith("/")) return false;
  const segments = trimmed.split("/");
  return segments.every((s) => s.length > 0 && s !== "." && s !== "..");
}

function buildTreeNodes(filePaths, extraEmptyDirs = []) {
  const root = { name: "", path: "", type: "dir", children: new Map() };

  for (const rawDir of extraEmptyDirs) {
    const clean = String(rawDir || "").replace(/^\/+|\/+$/g, "");
    if (!clean) continue;
    const parts = clean.split("/").filter(Boolean);
    let cur = root;
    let acc = "";
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      acc = acc ? `${acc}/${part}` : part;
      if (!cur.children.has(part)) {
        cur.children.set(part, {
          name: part,
          path: acc,
          type: "dir",
          children: new Map(),
        });
      }
      const next = cur.children.get(part);
      if (next.type === "dir") cur = next;
    }
  }

  for (const raw of filePaths) {
    const clean = String(raw || "").replace(/^\/+/, "");
    if (!clean) continue;
    const parts = clean.split("/").filter(Boolean);
    let cur = root;
    let acc = "";
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      acc = acc ? `${acc}/${part}` : part;
      const isFile = i === parts.length - 1;
      if (!cur.children.has(part)) {
        cur.children.set(part, {
          name: part,
          path: acc,
          type: isFile ? "file" : "dir",
          children: isFile ? null : new Map(),
        });
      }
      cur = cur.children.get(part);
    }
  }
  return root;
}

function sortedEntries(node) {
  if (!node.children) return [];
  return Array.from(node.children.values()).sort((a, b) => {
    if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
}

export function createEditorWorkbench({
  treeEl,
  groupsEl = null,
  dock = null,
  readFile,
  writeFile,
  onSaveMetric = () => {},
  onActiveFileChange = () => {},
  onDocOpened = () => {},
  onDocSaved = () => {},
  onDocClosed = () => {},
  onNewFile = null,
  onCreateFile = null,
  onNewFolder = null,
  onCreateFolder = null,
  onRenamePath = null,
  onDeletePath = null,
  onDuplicateFile = null,
  onDownloadPath = null,
  onUploadToDir = null,
  onDropEntries = null,
  onCopyPath = null,
  renderStatusSlot = null,
  injectStyles = true,
}) {
  const docObj = treeEl?.ownerDocument || (typeof document !== "undefined" ? document : null);
  const winObj = docObj?.defaultView || (typeof window !== "undefined" ? window : null);

  if (injectStyles && docObj) {
    ensureWorkbenchStyles(docObj);
  }

  // Pre-warm Shiki pure-JS TextMate highlighter immediately in background (~2.6 ms)
  ensureTmHighlighter().catch((e) => console.error("[tm] init failed:", e));

  const useDockMode = Boolean(dock && typeof dock.openDynamicPanel === "function");

  let allFiles = [];
  const emptyDirs = new Set();
  const expandedDirs = new Set([
    "lib",
    "lib/demo",
    "lib/demo/tasks",
    "lib/demo_web",
    "lib/demo_web/live",
    "lib/demo_web/components",
    "lib/demo_web/components/layouts",
    "config",
    "mnt",
    "mnt/local",
  ]);

  // Shared document buffer across all split panes / dock panels
  // path -> { content: string, savedContent: string, dirty: boolean, loading: boolean, saveSeq?: number }
  const docs = new Map();
  let cacheGen = 0;
  const loadPromises = new Map();
  let activeSplitterCleanup = null;

  // Unified Dock Mode state
  // panelId ("file:<relPath>") -> { panelId, path, paneEl, cmHost, pathEl, statusPos, saveBtn, extraSlotEl, fontCtrl, view, langCompartment, lspCompartment }
  const dockPanes = new Map();
  let activeFilePath = null;
  const customStatusSlots = new Map(); // relPath -> Node | ((relPath, slotEl) => void)

  function readStoredCodeFontSize() {
    try {
      const stored = winObj?.localStorage?.getItem(CODE_FONT_SIZE_STORAGE_KEY);
      return normalizeCodeFontSize(stored);
    } catch {
      return DEFAULT_CODE_FONT_SIZE;
    }
  }

  function writeStoredCodeFontSize(size) {
    try {
      winObj?.localStorage?.setItem(CODE_FONT_SIZE_STORAGE_KEY, String(size));
    } catch {}
  }

  let codeFontSize = readStoredCodeFontSize();

  function syncFontCtrlVisual(ctrl) {
    if (!ctrl) return;
    const minStep = CODE_FONT_SIZE_STEPS[0];
    const maxStep = CODE_FONT_SIZE_STEPS[CODE_FONT_SIZE_STEPS.length - 1];
    ctrl.decBtn.disabled = codeFontSize <= minStep;
    ctrl.incBtn.disabled = codeFontSize >= maxStep;
    ctrl.resetBtn.textContent = String(codeFontSize);
    ctrl.resetBtn.classList.toggle("is-custom", codeFontSize !== DEFAULT_CODE_FONT_SIZE);
    ctrl.resetBtn.setAttribute(
      "aria-label",
      `Code font size ${codeFontSize}px, click to reset to default`
    );
  }

  function applyCodeFontSize(nextSize, { persist = true, measure = true } = {}) {
    codeFontSize = normalizeCodeFontSize(nextSize);
    docObj?.documentElement?.style?.setProperty("--code-font-size", `${codeFontSize}px`);
    if (persist) {
      writeStoredCodeFontSize(codeFontSize);
    }
    for (const paneRef of dockPanes.values()) {
      syncFontCtrlVisual(paneRef.fontCtrl);
    }
    if (measure) {
      forEachViewEntry((_k, ref) => {
        ref.view?.requestMeasure();
      });
    }
    return codeFontSize;
  }

  function createFontSizeControl() {
    const groupEl = docObj.createElement("div");
    groupEl.className = "editor-font-ctrl";
    groupEl.setAttribute("role", "group");
    groupEl.setAttribute("aria-label", "Code font size");

    const decBtn = docObj.createElement("button");
    decBtn.type = "button";
    decBtn.className = "editor-font-btn";
    decBtn.setAttribute("data-font-action", "dec");
    decBtn.setAttribute("aria-label", "Decrease code font size");
    decBtn.title = "Decrease font size";
    decBtn.textContent = "A-";

    const resetBtn = docObj.createElement("button");
    resetBtn.type = "button";
    resetBtn.className = "editor-font-reset";
    resetBtn.setAttribute("data-font-action", "reset");
    resetBtn.title = "Reset font size to default";

    const incBtn = docObj.createElement("button");
    incBtn.type = "button";
    incBtn.className = "editor-font-btn";
    incBtn.setAttribute("data-font-action", "inc");
    incBtn.setAttribute("aria-label", "Increase code font size");
    incBtn.title = "Increase font size";
    incBtn.textContent = "A+";

    const keepEditorFocus = (ev) => {
      ev.preventDefault();
    };
    decBtn.addEventListener("mousedown", keepEditorFocus);
    resetBtn.addEventListener("mousedown", keepEditorFocus);
    incBtn.addEventListener("mousedown", keepEditorFocus);

    decBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      applyCodeFontSize(stepCodeFontSize(codeFontSize, -1));
    });
    resetBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      applyCodeFontSize(DEFAULT_CODE_FONT_SIZE);
    });
    incBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      applyCodeFontSize(stepCodeFontSize(codeFontSize, 1));
    });

    groupEl.append(decBtn, resetBtn, incBtn);
    const ctrl = { groupEl, decBtn, resetBtn, incBtn };
    syncFontCtrlVisual(ctrl);
    return ctrl;
  }

  applyCodeFontSize(codeFontSize, { persist: false, measure: false });

  // Legacy Split-Group Mode state (when `dock` is omitted)
  let nextGroupSeq = 1;
  let groups = [{ id: `g${nextGroupSeq++}`, flex: 1, tabs: [], activeTab: null }];
  let activeGroupId = groups[0].id;
  // groupId -> { view, path, langCompartment, lspCompartment, statusPos, tabsEl, hostEl }
  const groupViews = new Map();

  let lspExtensionFactory = null;

  // Inline tree editing state: null | { mode: "rename", path, isDir } | { mode: "create-file" | "create-folder", dirPath }
  let inlineEdit = null;

  // Context menu portal state
  let activeCtxMenuEl = null;
  let activeCtxRowEl = null;
  let activeCtxOpenerEl = null;
  let ctxCleanup = null;

  // External file Drag & Drop overlay state
  let dropOverlayEl = null;
  let dropTargetPillEl = null;
  let dragDepth = 0;
  let currentDropTargetDir = "";
  let highlightedDropRowEl = null;
  let destroyed = false;

  function getGroup(id) {
    return groups.find((g) => g.id === id) || groups[0];
  }

  function activeGroup() {
    return getGroup(activeGroupId);
  }

  function normalizeRelPath(p) {
    return String(p || "")
      .trim()
      .replace(/^\/workspace\/app\//, "")
      .replace(/^\.\//, "")
      .replace(/^\/+/, "")
      .replace(/\/+$/, "");
  }

  function expandAncestors(relPath) {
    const parts = relPath.split("/").filter(Boolean);
    let acc = "";
    for (let i = 0; i < parts.length - 1; i++) {
      acc = acc ? `${acc}/${parts[i]}` : parts[i];
      expandedDirs.add(acc);
    }
  }

  function makeLanguageExtensions(relPath) {
    const isElixir = relPath.endsWith(".ex") || relPath.endsWith(".exs");
    return [
      ...(isElixir ? [elixir()] : []),
      createTextMateHighlightExtension(relPath),
    ];
  }

  function makeFileBadgeIcon(relPath) {
    const meta = fileMeta(relPath);
    return (d) => {
      const badgeSpan = d.createElement("span");
      badgeSpan.className = `file-badge ${meta.cls}`;
      badgeSpan.textContent = meta.badge;
      return badgeSpan;
    };
  }

  function getActiveFile() {
    if (useDockMode) {
      if (activeFilePath && dockPanes.has(filePanelId(activeFilePath))) {
        return activeFilePath;
      }
      const first = dockPanes.values().next().value;
      return first ? first.path : null;
    }
    return activeGroup()?.activeTab || null;
  }

  function isPathOpenInTabs(relPath) {
    const path = normalizeRelPath(relPath);
    if (!path) return false;
    if (useDockMode) {
      return dockPanes.has(filePanelId(path));
    }
    return groups.some((g) => g.tabs.includes(path));
  }

  function applyExternalContentToDoc(path, content) {
    const existing = docs.get(path);
    if (existing && !existing.loading) {
      existing.content = content;
      existing.savedContent = content;
      existing.dirty = false;
      existing.contentStale = false;
    } else {
      docs.set(path, {
        content,
        savedContent: content,
        dirty: false,
        loading: false,
        contentStale: false,
      });
    }
    forEachViewEntry((_key, ref) => {
      if (ref.path === path && ref.view) {
        const cur = ref.view.state.doc.toString();
        if (cur !== content) {
          ref.view.dispatch({
            changes: { from: 0, to: cur.length, insert: content },
            annotations: syncAnnotation.of(true),
          });
        }
      }
    });
    updateDirtyVisuals(path);
  }

  let legacyConflictBannerEl = null;
  let legacyConflictBannerFp = "";
  let hadAnyConflictVisuals = false;

  function buildConflictBannerFp(path) {
    if (!path || !codeSyncConflicts.isBannerVisible(path)) return "";
    const entry = codeSyncConflicts.getConflict(path);
    if (!entry) return "";
    return `${entry.path}|${entry.kind}|${entry.tag}|${entry.codeEpoch}|${entry.remoteContent === null ? "n" : "t"}`;
  }

  function closeStaleNonTextPath(rawRelPath) {
    const relPath = normalizeRelPath(rawRelPath);
    if (!relPath) return false;
    loadPromises.delete(relPath);
    docs.delete(relPath);
    codeSyncConflicts.clearPathConflict(relPath);
    let closedAny = false;
    if (useDockMode) {
      for (const [pid, paneRef] of Array.from(dockPanes.entries())) {
        if (paneRef.path !== relPath) continue;
        dock.closeDynamicPanel(pid, { destroy: true, force: true });
        closedAny = true;
      }
      if (activeFilePath === relPath) {
        const nextPane = dockPanes.values().next().value;
        activeFilePath = nextPane ? nextPane.path : null;
        onActiveFileChange(activeFilePath);
      }
    } else {
      for (const grp of groups.slice()) {
        if (grp.tabs.includes(relPath)) {
          closeTab(grp.id, relPath);
          closedAny = true;
        }
      }
    }
    if (closedAny) {
      renderAll();
    }
    return closedAny;
  }

  function syncCodeSyncConflictUi() {
    if (!docObj || destroyed) return;
    const conflictPaths = codeSyncConflicts.getConflictPaths();
    const hasAnyConflicts = conflictPaths.length > 0;
    if (!hasAnyConflicts && !hadAnyConflictVisuals) return;

    if (treeEl) {
      treeEl.querySelectorAll(".tree-file").forEach((el) => {
        const p = el.dataset.path;
        el.classList.toggle("has-conflict", codeSyncConflicts.hasConflict(p));
      });
    }

    if (useDockMode) {
      const dockTabByPanelId = new Map();
      if (typeof docObj.querySelectorAll === "function") {
        docObj.querySelectorAll(".dock-tab").forEach((tabEl) => {
          const panelId = tabEl.getAttribute("data-panel-id");
          if (panelId) {
            if (!dockTabByPanelId.has(panelId)) dockTabByPanelId.set(panelId, []);
            dockTabByPanelId.get(panelId).push(tabEl);
          }
        });
      }
      for (const [pid, paneRef] of dockPanes.entries()) {
        const hasConf = codeSyncConflicts.hasConflict(paneRef.path);
        paneRef.paneEl.classList.toggle("has-conflict", hasConf);
        const tabEls = dockTabByPanelId.get(pid);
        if (tabEls) {
          for (const tabEl of tabEls) {
            tabEl.classList.toggle("has-conflict", hasConf);
          }
        }
        const nextFp = hasConf ? buildConflictBannerFp(paneRef.path) : "";
        const prevFp = paneRef.conflictBannerFp || "";
        if (nextFp !== prevFp) {
          const existingBanner = paneRef.paneEl.querySelector(":scope > .ed-sync-conflict-banner");
          if (existingBanner) existingBanner.remove();
          if (nextFp) {
            const banner = codeSyncConflicts.buildBannerElement(docObj, { targetPath: paneRef.path });
            if (banner) {
              paneRef.paneEl.insertBefore(banner, paneRef.cmHost);
            }
          }
          paneRef.conflictBannerFp = nextFp;
          paneRef.view?.requestMeasure?.();
        }
      }
      hadAnyConflictVisuals = hasAnyConflicts;
      return;
    }

    if (groupsEl) {
      groupsEl.querySelectorAll(".ed-tab").forEach((el) => {
        const p = el.dataset.path;
        el.classList.toggle("has-conflict", codeSyncConflicts.hasConflict(p));
      });
      const activePath = getActiveFile();
      const nextLegacyFp = activePath ? buildConflictBannerFp(activePath) : "";
      if (nextLegacyFp !== legacyConflictBannerFp) {
        if (legacyConflictBannerEl && legacyConflictBannerEl.parentNode) {
          legacyConflictBannerEl.remove();
        }
        legacyConflictBannerEl = null;
        if (nextLegacyFp && activePath) {
          const banner = codeSyncConflicts.buildBannerElement(docObj, { targetPath: activePath });
          if (banner) {
            if (groupsEl.parentNode) {
              groupsEl.parentNode.insertBefore(banner, groupsEl);
            } else {
              groupsEl.insertBefore(banner, groupsEl.firstChild || null);
            }
            legacyConflictBannerEl = banner;
          }
        }
        legacyConflictBannerFp = nextLegacyFp;
        forEachViewEntry((_k, ref) => {
          ref.view?.requestMeasure?.();
        });
      }
    }
    hadAnyConflictVisuals = hasAnyConflicts;
  }

  const codeSyncConflicts = createEditorCodeSyncConflictHelper({
    isPathOpen: (path) => isPathOpenInTabs(path),
    getDoc: (path) => docs.get(path) || null,
    evictClosedDoc: (path) => {
      const existing = docs.get(path);
      if (existing && !existing.dirty) {
        docs.delete(path);
      }
    },
    applyExternalContent: (path, content) => applyExternalContentToDoc(path, content),
    adoptDiskBaseline: (path, remoteContent, kind) => {
      const existing = docs.get(path);
      if (!existing) return;
      existing.savedContent =
        kind === "deleted" ? null : typeof remoteContent === "string" ? remoteContent : null;
      const curText = getDocText(path, existing);
      existing.dirty = existing.savedContent === null ? true : curText !== existing.savedContent;
      updateDirtyVisuals(path);
    },
    closeNonTextPath: (path) => closeStaleNonTextPath(path),
    deleteOpenPath: (path) => handleDeletedPath(path, false),
    onConflictVisualsChange: () => syncCodeSyncConflictUi(),
  });

  function showCodeSyncConflictBanner(conflicts = []) {
    return codeSyncConflicts.showCodeSyncConflictBanner(conflicts);
  }

  function resolveCodeSyncConflict(path, action) {
    return codeSyncConflicts.resolveCodeSyncConflict(path, action);
  }

  function countViewsForPath(relPath) {
    let count = 0;
    if (useDockMode) {
      for (const pane of dockPanes.values()) {
        if (pane.path === relPath && pane.view) count += 1;
      }
    } else {
      for (const ref of groupViews.values()) {
        if (ref.path === relPath && ref.view) count += 1;
      }
    }
    return count;
  }

  function forEachViewEntry(fn) {
    if (useDockMode) {
      for (const [key, pane] of dockPanes.entries()) {
        fn(key, pane);
      }
    } else {
      for (const [key, ref] of groupViews.entries()) {
        fn(key, ref);
      }
    }
  }

  function getDocText(path, doc = docs.get(path)) {
    if (!doc) return "";
    if (doc.contentStale) {
      let liveView = null;
      if (useDockMode) {
        liveView = dockPanes.get(filePanelId(path))?.view || null;
      } else {
        forEachViewEntry((_k, r) => {
          if (!liveView && r.path === path && r.view) liveView = r.view;
        });
      }
      if (liveView) {
        doc.content = liveView.state.doc.toString();
        doc.contentStale = false;
      }
    }
    return doc.content ?? "";
  }

  async function ensureDocLoaded(relPath) {
    const path = normalizeRelPath(relPath);
    if (!path) return null;
    const existing = docs.get(path);
    if (existing && !existing.loading) return existing;

    const inFlight = loadPromises.get(path);
    if (inFlight) return inFlight;

    const myGen = cacheGen;
    const doc = { content: "", savedContent: "", dirty: false, loading: true, contentStale: false };
    docs.set(path, doc);

    let promise = null;
    promise = (async () => {
      try {
        const content = await readFile(path);
        if (myGen !== cacheGen) return null;
        const cur = docs.get(path);
        if (cur !== doc) return cur && !cur.loading ? cur : null;
        doc.content = content;
        doc.savedContent = content;
        doc.dirty = false;
        doc.loading = false;
        doc.contentStale = false;
        return doc;
      } catch (err) {
        if (myGen === cacheGen && docs.get(path) === doc) {
          doc.loading = false;
          docs.delete(path);
        }
        throw err;
      } finally {
        if (promise && loadPromises.get(path) === promise) {
          loadPromises.delete(path);
        }
      }
    })();

    loadPromises.set(path, promise);
    return promise;
  }

  function updateCursorStatus(ref, state) {
    if (!ref?.statusPos || !state) return;
    const head = state.selection.main.head;
    const line = state.doc.lineAt(head);
    ref.statusPos.textContent = `Ln ${line.number}, Col ${head - line.from + 1}`;
  }

  function createCmState(viewKey, getPath, content, langComp, lspComp) {
    const initialPath = getPath();
    const extensions = [
      ideDarkTheme,
      lineNumbers(),
      highlightActiveLineGutter(),
      highlightSpecialChars(),
      history(),
      foldGutter({ openText: "▾", closedText: "▸" }),
      drawSelection(),
      dropCursor(),
      EditorState.allowMultipleSelections.of(true),
      indentUnit.of("  "),
      indentOnInput(),
      bracketMatching(),
      closeBrackets(),
      autocompletion(),
      rectangularSelection(),
      crosshairCursor(),
      highlightActiveLine(),
      highlightSelectionMatches(),
      lintGutter(),
      flashLineField,
      langComp.of(makeLanguageExtensions(initialPath)),
      lspComp.of(lspExtensionFactory ? lspExtensionFactory(initialPath) : []),
      keymap.of([
        {
          key: "Mod-s",
          run: () => {
            const p = getPath();
            if (p) {
              savePath(p).catch((e) => onSaveMetric(`Save failed (${e.message})`, "err"));
            }
            return true;
          },
        },
        ...closeBracketsKeymap,
        ...defaultKeymap,
        ...searchKeymap,
        ...historyKeymap,
        ...foldKeymap,
        ...completionKeymap,
        indentWithTab,
      ]),
      EditorView.updateListener.of((update) => {
        const curPath = getPath();
        const ref = useDockMode ? dockPanes.get(filePanelId(curPath)) : groupViews.get(viewKey);
        if (update.selectionSet || update.docChanged) {
          updateCursorStatus(ref, update.state);
        }
        if (update.docChanged) {
          const isExternalSync = update.transactions.some((tr) => tr.annotation(syncAnnotation));
          if (isExternalSync) return;
          const d = docs.get(curPath);
          if (d) {
            const prevDirty = Boolean(d.dirty);
            const savedLen = typeof d.savedContent === "string" ? d.savedContent.length : -1;
            let nextDirty;
            if (update.state.doc.length !== savedLen) {
              d.contentStale = true;
              nextDirty = true;
            } else {
              const nextText = update.state.doc.toString();
              d.content = nextText;
              d.contentStale = false;
              nextDirty = nextText !== d.savedContent;
            }
            d.dirty = nextDirty;
            if (nextDirty !== prevDirty) {
              updateDirtyVisuals(curPath);
            }
          }
          // Mirror exact changes to sibling split panes displaying the same file
          forEachViewEntry((otherKey, oRef) => {
            if (oRef !== ref && oRef.path === curPath && oRef.view) {
              oRef.view.dispatch({
                changes: update.changes,
                annotations: syncAnnotation.of(true),
              });
            }
          });
        }
      }),
    ];

    return EditorState.create({ doc: content, extensions });
  }

  function populateExtraStatusSlot(paneRef) {
    if (!paneRef?.extraSlotEl) return;
    const relPath = paneRef.path;
    paneRef.extraSlotEl.replaceChildren();
    paneRef.extraSlotEl.setAttribute("data-file-status-slot", relPath);
    if (relPath === "mix.exs") {
      paneRef.extraSlotEl.setAttribute("data-mix-exs-slot", "1");
    } else {
      paneRef.extraSlotEl.removeAttribute("data-mix-exs-slot");
    }

    const custom = customStatusSlots.get(relPath);
    if (typeof custom === "function") {
      custom(relPath, paneRef.extraSlotEl, {
        save: () => savePath(paneRef.path),
        getContent: () => getDocText(paneRef.path),
      });
    } else if (custom && typeof custom.cloneNode === "function") {
      paneRef.extraSlotEl.appendChild(custom);
    }

    if (typeof renderStatusSlot === "function") {
      renderStatusSlot(relPath, paneRef.extraSlotEl, {
        save: () => savePath(paneRef.path),
        getContent: () => getDocText(paneRef.path),
      });
    }
  }

  function updateActiveTreeHighlight() {
    if (!treeEl) return;
    const active = getActiveFile() || "";
    treeEl.querySelectorAll(".tree-file").forEach((el) => {
      el.classList.toggle("active", el.dataset.path === active);
    });
  }

  function buildDockFilePane(path, doc) {
    const panelId = filePanelId(path);
    const paneEl = docObj.createElement("div");
    paneEl.className = "cm-dock-pane";
    paneEl.dataset.path = path;

    const cmHost = docObj.createElement("div");
    cmHost.className = "cm-host";

    const statusBar = docObj.createElement("div");
    statusBar.className = "cm-dock-statusbar";

    const pathEl = docObj.createElement("span");
    pathEl.className = "cm-dock-path";
    pathEl.textContent = path;
    pathEl.title = path;

    const statusRight = docObj.createElement("div");
    statusRight.className = "cm-dock-status-right";

    const extraSlotEl = docObj.createElement("div");
    extraSlotEl.className = "cm-dock-extra-slot";
    extraSlotEl.setAttribute("data-file-status-slot", path);
    if (path === "mix.exs") {
      extraSlotEl.setAttribute("data-mix-exs-slot", "1");
    }

    const posEl = docObj.createElement("span");
    posEl.className = "cm-dock-pos";
    posEl.textContent = "Ln 1, Col 1";

    const fontCtrl = createFontSizeControl();

    const saveBtn = docObj.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = `cm-dock-save-btn${doc.dirty ? " dirty" : ""}`;
    saveBtn.title = "Save file (Cmd+S)";
    saveBtn.textContent = "Save";

    statusRight.append(extraSlotEl, posEl, fontCtrl.groupEl, saveBtn);
    statusBar.append(pathEl, statusRight);
    paneEl.append(cmHost, statusBar);

    const langComp = new Compartment();
    const lspComp = new Compartment();
    const paneRef = {
      panelId,
      path,
      paneEl,
      cmHost,
      pathEl,
      statusPos: posEl,
      fontCtrl,
      saveBtn,
      extraSlotEl,
      view: null,
      langCompartment: langComp,
      lspCompartment: lspComp,
    };

    const state = createCmState(panelId, () => paneRef.path, getDocText(path, doc), langComp, lspComp);
    const view = new EditorView({ state, parent: cmHost });
    paneRef.view = view;
    updateCursorStatus(paneRef, state);

    saveBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      savePath(paneRef.path).catch((e) => onSaveMetric(`Save failed (${e.message})`, "err"));
    });

    const markFocused = () => {
      if (activeFilePath !== paneRef.path) {
        activeFilePath = paneRef.path;
        updateActiveTreeHighlight();
        onActiveFileChange(paneRef.path);
      }
    };
    paneEl.addEventListener("pointerdown", markFocused, { passive: true });
    paneEl.addEventListener("focusin", markFocused);

    populateExtraStatusSlot(paneRef);
    dockPanes.set(panelId, paneRef);
    return paneRef;
  }

  function makeDockPanelSpec(paneRef, doc) {
    return {
      id: paneRef.panelId,
      title: basenameOf(paneRef.path),
      tooltip: paneRef.path,
      icon: makeFileBadgeIcon(paneRef.path),
      closable: true,
      dirty: Boolean(doc?.dirty),
      kind: "file",
      contentEl: paneRef.paneEl,
      onActivate: () => {
        const curPath = paneRef.path;
        activeFilePath = curPath;
        updateActiveTreeHighlight();
        if (!codeSyncConflicts.reopenBannerForPath(curPath)) {
          syncCodeSyncConflictUi();
        }
        onActiveFileChange(curPath);
        paneRef.view?.requestMeasure();
      },
      onMountResize: () => {
        paneRef.view?.requestMeasure();
      },
      onClose: () => {
        const curPath = paneRef.path;
        const curId = paneRef.panelId;
        if (paneRef.view) {
          const curDoc = docs.get(curPath);
          if (curDoc && curDoc.contentStale) {
            curDoc.content = paneRef.view.state.doc.toString();
            curDoc.contentStale = false;
          }
        }
        dockPanes.delete(curId);
        if (paneRef.view) {
          paneRef.view.destroy();
          paneRef.view = null;
        }
        if (countViewsForPath(curPath) === 0) {
          codeSyncConflicts.clearPathConflict(curPath);
          onDocClosed(curPath);
        }
        if (activeFilePath === curPath) {
          const nextPane = dockPanes.values().next().value;
          activeFilePath = nextPane ? nextPane.path : null;
          updateActiveTreeHighlight();
          onActiveFileChange(activeFilePath);
        }
      },
    };
  }

  function scrollViewToLocation(view, lineNumber, colNumber = 1) {
    if (!view) return;
    const clampedLine = Math.max(1, Math.min(view.state.doc.lines, Math.floor(lineNumber || 1)));
    const line = view.state.doc.line(clampedLine);
    const col = typeof colNumber === "number" && colNumber > 1 ? Math.floor(colNumber) : null;
    const selection = col
      ? { anchor: Math.min(line.to, line.from + col - 1) }
      : { anchor: line.from, head: line.to };
    view.dispatch({
      selection,
      effects: [
        EditorView.scrollIntoView(line.from, { y: "center" }),
        flashLineEffect.of(clampedLine),
      ],
    });
    view.focus();
  }

  async function openFile(
    rawPath,
    {
      groupId = activeGroupId,
      splitRight = false,
      splitDir = null,
      targetLeafId = null,
      focus = true,
      line = null,
      col = null,
    } = {}
  ) {
    const path = normalizeRelPath(rawPath);
    if (!path) return null;
    const myGen = cacheGen;
    const loadedDoc = await ensureDocLoaded(path);
    if (myGen !== cacheGen || !loadedDoc) return null;

    const resolvedSplitDir = splitDir || (splitRight ? "right" : null);

    if (useDockMode) {
      const panelId = filePanelId(path);
      let paneRef = dockPanes.get(panelId);

      if (!paneRef) {
        paneRef = buildDockFilePane(path, loadedDoc);
        const spec = makeDockPanelSpec(paneRef, loadedDoc);
        dock.openDynamicPanel(spec, {
          targetLeafId,
          preferredGroupKind: "file",
          splitDir: resolvedSplitDir,
          focus,
        });
      } else {
        // Keep view content synced with shared doc before focusing
        if (paneRef.view && !loadedDoc.contentStale) {
          const cur = paneRef.view.state.doc.toString();
          if (cur !== loadedDoc.content) {
            paneRef.view.dispatch({
              changes: { from: 0, to: cur.length, insert: loadedDoc.content },
              annotations: syncAnnotation.of(true),
            });
          }
        }
        dock.openDynamicPanel(panelId, {
          targetLeafId,
          preferredGroupKind: "file",
          splitDir: resolvedSplitDir,
          focus,
        });
      }

      if (focus) {
        activeFilePath = path;
      }
      updateActiveTreeHighlight();
      const currentDoc = docs.get(path);
      if (currentDoc && !currentDoc.loading) onDocOpened(path, getDocText(path, currentDoc));

      if (typeof line === "number" && line > 0) {
        scrollViewToLocation(paneRef.view, line, col);
      } else if (focus && paneRef.view) {
        paneRef.view.focus();
      }
      return panelId;
    }

    // Legacy split-group mode
    let grp = getGroup(groupId);
    if (resolvedSplitDir === "right" || resolvedSplitDir === "down" || resolvedSplitDir === "bottom") {
      const idx = groups.indexOf(grp);
      const half = Math.max(0.25, (grp.flex || 1) / 2);
      grp.flex = half;
      const newGrp = { id: `g${nextGroupSeq++}`, flex: half, tabs: [path], activeTab: path };
      groups.splice(idx + 1, 0, newGrp);
      grp = newGrp;
    } else {
      if (!grp.tabs.includes(path)) grp.tabs.push(path);
      grp.activeTab = path;
    }

    activeGroupId = grp.id;
    renderAll();
    onActiveFileChange(path);
    const currentDoc = docs.get(path);
    if (currentDoc && !currentDoc.loading) onDocOpened(path, getDocText(path, currentDoc));

    if (typeof line === "number" && line > 0) {
      scrollToLine(grp.id, line, col);
    } else if (focus) {
      const ref = groupViews.get(grp.id);
      if (ref?.view) ref.view.focus();
    }
    return path;
  }

  async function restoreFilePanel(panelId) {
    if (!useDockMode) return null;
    const relPath = panelIdToRelPath(panelId);
    if (!relPath) return null;
    const path = normalizeRelPath(relPath);
    if (!path) return null;

    const targetPanelId = filePanelId(path);
    if (dockPanes.has(targetPanelId)) {
      return true;
    }

    const myCacheGen = cacheGen;
    let loadedDoc = null;
    try {
      loadedDoc = await ensureDocLoaded(path);
    } catch {
      return null;
    }
    if (!loadedDoc || destroyed || myCacheGen !== cacheGen || !dock.isPanelOpen(panelId)) {
      return null;
    }
    if (dockPanes.has(targetPanelId)) {
      return true;
    }

    const paneRef = buildDockFilePane(path, loadedDoc);
    const spec = makeDockPanelSpec(paneRef, loadedDoc);
    dock.registerDynamicPanel(spec);
    if (!activeFilePath) {
      activeFilePath = path;
      updateActiveTreeHighlight();
    }
    onDocOpened(path, getDocText(path, loadedDoc));
    return true;
  }

  function closeFile(rawPath, { force = false } = {}) {
    const path = normalizeRelPath(rawPath);
    if (!path) return false;
    if (useDockMode) {
      const panelId = filePanelId(path);
      if (!dockPanes.has(panelId)) return false;
      return dock.closeDynamicPanel(panelId, { destroy: true, force });
    }
    let closedAny = false;
    for (const grp of groups.slice()) {
      if (grp.tabs.includes(path)) {
        closeTab(grp.id, path);
        closedAny = true;
      }
    }
    return closedAny;
  }

  function splitGroup(groupId) {
    if (useDockMode) {
      const active = getActiveFile();
      if (active) {
        openFile(active, { splitDir: "right" }).catch((e) => console.error(e));
      }
      return;
    }
    const grp = getGroup(groupId);
    const idx = groups.indexOf(grp);
    const half = Math.max(0.2, (grp.flex || 1) / 2);
    grp.flex = half;
    const seedTabs = grp.activeTab ? [grp.activeTab] : [];
    const newGrp = {
      id: `g${nextGroupSeq++}`,
      flex: half,
      tabs: seedTabs,
      activeTab: grp.activeTab,
    };
    groups.splice(idx + 1, 0, newGrp);
    activeGroupId = newGrp.id;
    renderAll();
  }

  function closeGroup(groupId) {
    if (groups.length <= 1) return;
    const idx = groups.findIndex((g) => g.id === groupId);
    if (idx === -1) return;
    const removed = groups[idx];
    const oldRef = groupViews.get(groupId);
    const closedPath = oldRef?.path || null;
    if (oldRef?.view) {
      if (closedPath) {
        const oldDoc = docs.get(closedPath);
        if (oldDoc && oldDoc.contentStale) {
          oldDoc.content = oldRef.view.state.doc.toString();
          oldDoc.contentStale = false;
        }
      }
      oldRef.view.destroy();
    }
    groupViews.delete(groupId);

    groups.splice(idx, 1);
    const neighbor = groups[Math.max(0, idx - 1)];
    neighbor.flex = (neighbor.flex || 1) + (removed.flex || 1);
    if (activeGroupId === groupId) activeGroupId = neighbor.id;
    renderAll();
    if (closedPath && countViewsForPath(closedPath) === 0) {
      onDocClosed(closedPath);
    }
  }

  function closeTab(groupId, path) {
    const grp = getGroup(groupId);
    const idx = grp.tabs.indexOf(path);
    if (idx === -1) return;
    grp.tabs.splice(idx, 1);
    if (grp.activeTab === path) {
      grp.activeTab = grp.tabs[Math.min(idx, grp.tabs.length - 1)] || null;
    }
    if (grp.tabs.length === 0 && groups.length > 1) {
      closeGroup(groupId);
      return;
    }
    renderAll();
    if (countViewsForPath(path) === 0) {
      codeSyncConflicts.clearPathConflict(path);
      onDocClosed(path);
    }
    if (grp.id === activeGroupId && grp.activeTab) onActiveFileChange(grp.activeTab);
  }

  async function savePath(rawPath) {
    const path = normalizeRelPath(rawPath || getActiveFile());
    if (!path) return;
    const doc = docs.get(path);
    if (!doc) return;
    const myGen = cacheGen;
    const mySeq = (doc.saveSeq || 0) + 1;
    doc.saveSeq = mySeq;
    const savedText = getDocText(path, doc);
    onSaveMetric(`Saving ${basenameOf(path)}...`, "pending");
    const res = await writeFile(path, savedText);
    if (myGen !== cacheGen || docs.get(path) !== doc) return;
    if (doc.saveSeq === mySeq) {
      doc.savedContent = savedText;
    }
    const latestText = getDocText(path, doc);
    doc.dirty = latestText !== doc.savedContent;
    if (!doc.dirty) {
      codeSyncConflicts.clearPathConflict(path);
    }
    updateDirtyVisuals(path);
    onDocSaved(path, latestText);
    const timing =
      res && typeof res.totalMs === "number"
        ? ` (${res.totalMs} ms${typeof res.reloaderMs === "number" ? `, reloader ${res.reloaderMs} ms` : ""})`
        : "";
    onSaveMetric(`Saved ${basenameOf(path)}${timing}`, "ok");
  }

  function syncExternalFile(rawPath, content, { force = false } = {}) {
    return codeSyncConflicts.syncExternalFile(rawPath, content, { force });
  }

  function scrollToLine(groupId, lineNumber, colNumber = 1) {
    const ref = groupViews.get(groupId);
    if (!ref?.view) return;
    scrollViewToLocation(ref.view, lineNumber, colNumber);
  }

  function updateDirtyVisuals(specificPath = null) {
    if (treeEl) {
      treeEl.querySelectorAll(".tree-file").forEach((el) => {
        const p = el.dataset.path;
        if (specificPath && p !== specificPath) return;
        const d = docs.get(p);
        el.classList.toggle("dirty", Boolean(d?.dirty));
      });
    }
    if (useDockMode) {
      if (specificPath) {
        const pid = filePanelId(specificPath);
        const d = docs.get(specificPath);
        const dirty = Boolean(d?.dirty);
        const paneRef = dockPanes.get(pid);
        if (paneRef?.saveBtn) paneRef.saveBtn.classList.toggle("dirty", dirty);
        dock.updateDynamicPanel(pid, { dirty });
      } else {
        for (const [pid, paneRef] of dockPanes.entries()) {
          const d = docs.get(paneRef.path);
          const dirty = Boolean(d?.dirty);
          if (paneRef.saveBtn) paneRef.saveBtn.classList.toggle("dirty", dirty);
          dock.updateDynamicPanel(pid, { dirty });
        }
      }
    } else if (groupsEl) {
      groupsEl.querySelectorAll(".ed-tab").forEach((el) => {
        const p = el.dataset.path;
        if (specificPath && p !== specificPath) return;
        const d = docs.get(p);
        el.classList.toggle("dirty", Boolean(d?.dirty));
      });
    }
  }

  // ==========================================================================
  // Clipboard Helper
  // ==========================================================================

  async function copyRelativePath(relPath) {
    let copied = false;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(relPath);
        copied = true;
      }
    } catch {
      // Fallback below
    }
    if (!copied && docObj?.body) {
      try {
        const ta = docObj.createElement("textarea");
        ta.value = relPath;
        ta.setAttribute("readonly", "true");
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        ta.style.top = "-9999px";
        docObj.body.appendChild(ta);
        ta.select();
        copied = Boolean(docObj.execCommand?.("copy"));
        ta.remove();
      } catch {
        copied = false;
      }
    }
    onCopyPath?.(relPath, copied);
    onSaveMetric(copied ? `Copied ${relPath}` : relPath, "ok");
  }

  // ==========================================================================
  // Portaled Viewport-Clamped Obsidian Context Menu (Safe DOM Construction)
  // ==========================================================================

  function closeContextMenu({ restoreFocus = false } = {}) {
    if (ctxCleanup) {
      ctxCleanup();
      ctxCleanup = null;
    }
    if (activeCtxMenuEl && activeCtxMenuEl.parentNode) {
      activeCtxMenuEl.remove();
    }
    activeCtxMenuEl = null;
    if (activeCtxRowEl) {
      activeCtxRowEl.classList.remove("menu-open");
      activeCtxRowEl = null;
    }
    const opener = activeCtxOpenerEl;
    activeCtxOpenerEl = null;
    if (restoreFocus && opener && opener.isConnected) {
      opener.focus();
    }
  }

  function openContextMenu({ items, x = null, y = null, anchorEl = null, rowEl = null, openerEl = null }) {
    if (!docObj?.body) return;
    closeContextMenu({ restoreFocus: false });

    const menuEl = docObj.createElement("div");
    menuEl.className = "wb-ctx-menu";
    menuEl.setAttribute("role", "menu");
    menuEl.style.zIndex = CTX_PORTAL_Z;

    const itemButtons = [];

    for (const item of items) {
      if (item.divider) {
        const div = docObj.createElement("div");
        div.className = "wb-ctx-divider";
        div.setAttribute("role", "separator");
        menuEl.appendChild(div);
        continue;
      }

      const btn = docObj.createElement("button");
      btn.type = "button";
      btn.setAttribute("role", "menuitem");
      btn.className = `wb-ctx-item${item.danger ? " danger" : ""}`;
      if (item.id) btn.setAttribute("data-action", item.id);

      const iconWrap = docObj.createElement("span");
      iconWrap.className = "wb-ctx-item-icon";
      const iconSvg = item.icon ? buildCtxIcon(item.icon, docObj) : null;
      if (iconSvg) iconWrap.appendChild(iconSvg);

      const labelSpan = docObj.createElement("span");
      labelSpan.className = "wb-ctx-item-label";
      labelSpan.textContent = item.label;

      btn.append(iconWrap, labelSpan);
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closeContextMenu({ restoreFocus: false });
        try {
          item.onSelect?.();
        } catch (err) {
          console.error(`[workbench] Context menu action failed (${item.label}):`, err);
        }
      });

      itemButtons.push(btn);
      menuEl.appendChild(btn);
    }

    docObj.body.appendChild(menuEl);
    activeCtxMenuEl = menuEl;
    activeCtxRowEl = rowEl || null;
    activeCtxOpenerEl = openerEl || anchorEl || rowEl || null;
    if (activeCtxRowEl) {
      activeCtxRowEl.classList.add("menu-open");
    }

    // Clamp cleanly inside viewport
    const vw = winObj?.innerWidth || docObj.documentElement?.clientWidth || 1024;
    const vh = winObj?.innerHeight || docObj.documentElement?.clientHeight || 768;
    const maxW = Math.max(140, vw - CTX_VIEWPORT_MARGIN * 2);
    const maxH = Math.max(100, vh - CTX_VIEWPORT_MARGIN * 2);
    menuEl.style.maxWidth = `${maxW}px`;
    menuEl.style.maxHeight = `${maxH}px`;

    const rect = menuEl.getBoundingClientRect();
    const menuW = Math.min(rect.width || 210, maxW);
    const menuH = Math.min(rect.height || 240, maxH);

    let left = CTX_VIEWPORT_MARGIN;
    let top = CTX_VIEWPORT_MARGIN;

    if (typeof x === "number" && typeof y === "number") {
      left = x;
      top = y;
      if (left + menuW > vw - CTX_VIEWPORT_MARGIN) {
        left = Math.max(CTX_VIEWPORT_MARGIN, x - menuW);
      }
      if (top + menuH > vh - CTX_VIEWPORT_MARGIN) {
        top = Math.max(CTX_VIEWPORT_MARGIN, y - menuH);
      }
    } else if (anchorEl) {
      const aRect = anchorEl.getBoundingClientRect();
      left = aRect.left;
      if (left + menuW > vw - CTX_VIEWPORT_MARGIN) {
        left = Math.max(CTX_VIEWPORT_MARGIN, aRect.right - menuW);
      }
      const spaceBelow = vh - aRect.bottom - 4 - CTX_VIEWPORT_MARGIN;
      const spaceAbove = aRect.top - 4 - CTX_VIEWPORT_MARGIN;
      if (spaceBelow >= menuH || spaceBelow >= spaceAbove) {
        top = aRect.bottom + 4;
      } else {
        top = Math.max(CTX_VIEWPORT_MARGIN, aRect.top - 4 - menuH);
      }
    }

    left = Math.max(CTX_VIEWPORT_MARGIN, Math.min(left, vw - CTX_VIEWPORT_MARGIN - menuW));
    top = Math.max(CTX_VIEWPORT_MARGIN, Math.min(top, vh - CTX_VIEWPORT_MARGIN - menuH));

    menuEl.style.left = `${Math.round(left)}px`;
    menuEl.style.top = `${Math.round(top)}px`;

    // Keyboard navigation
    const onMenuKeydown = (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        closeContextMenu({ restoreFocus: true });
        return;
      }
      if (itemButtons.length === 0) return;
      const idx = itemButtons.indexOf(docObj.activeElement);
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        itemButtons[(idx + 1 + itemButtons.length) % itemButtons.length].focus();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        itemButtons[(idx - 1 + itemButtons.length) % itemButtons.length].focus();
      } else if (ev.key === "Home") {
        ev.preventDefault();
        itemButtons[0].focus();
      } else if (ev.key === "End") {
        ev.preventDefault();
        itemButtons[itemButtons.length - 1].focus();
      } else if (ev.key === "Tab") {
        closeContextMenu({ restoreFocus: false });
      }
    };

    const onOutsidePointerDown = (ev) => {
      if (menuEl.contains(ev.target)) return;
      closeContextMenu({ restoreFocus: false });
    };

    const onDocKeydown = (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeContextMenu({ restoreFocus: true });
      }
    };

    const onScrollOrResize = (ev) => {
      if (ev?.target && (ev.target === menuEl || (ev.target instanceof Node && menuEl.contains(ev.target)))) {
        return;
      }
      closeContextMenu({ restoreFocus: false });
    };

    menuEl.addEventListener("keydown", onMenuKeydown);
    docObj.addEventListener("pointerdown", onOutsidePointerDown, true);
    docObj.addEventListener("keydown", onDocKeydown);
    winObj?.addEventListener("resize", onScrollOrResize, { passive: true });
    winObj?.addEventListener("blur", onScrollOrResize);
    winObj?.addEventListener("scroll", onScrollOrResize, { capture: true, passive: true });

    ctxCleanup = () => {
      menuEl.removeEventListener("keydown", onMenuKeydown);
      docObj.removeEventListener("pointerdown", onOutsidePointerDown, true);
      docObj.removeEventListener("keydown", onDocKeydown);
      winObj?.removeEventListener("resize", onScrollOrResize);
      winObj?.removeEventListener("blur", onScrollOrResize);
      winObj?.removeEventListener("scroll", onScrollOrResize, { capture: true });
    };

    if (itemButtons.length > 0) {
      itemButtons[0].focus({ preventScroll: true });
    }
  }

  function buildFileMenuItems(fullPath) {
    return [
      {
        id: "open",
        label: "Open",
        icon: "open",
        onSelect: () => {
          openFile(fullPath, { focus: true }).catch((e) => console.error(e));
        },
      },
      {
        id: "open-right",
        label: "Open to the Right",
        icon: "split-right",
        onSelect: () => {
          openFile(fullPath, { splitDir: "right", focus: true }).catch((e) => console.error(e));
        },
      },
      {
        id: "open-down",
        label: "Open Below",
        icon: "split-down",
        onSelect: () => {
          openFile(fullPath, { splitDir: "down", focus: true }).catch((e) => console.error(e));
        },
      },
      { divider: true },
      {
        id: "rename",
        label: "Rename...",
        icon: "rename",
        onSelect: () => {
          startInlineRename(fullPath, false);
        },
      },
      {
        id: "duplicate",
        label: "Duplicate",
        icon: "duplicate",
        onSelect: () => {
          onDuplicateFile?.(fullPath);
        },
      },
      {
        id: "download",
        label: "Download",
        icon: "download",
        onSelect: () => {
          onDownloadPath?.(fullPath, false);
        },
      },
      {
        id: "copy-path",
        label: "Copy Relative Path",
        icon: "copy",
        onSelect: () => {
          copyRelativePath(fullPath);
        },
      },
      { divider: true },
      {
        id: "delete",
        label: "Delete",
        icon: "delete",
        danger: true,
        onSelect: () => {
          onDeletePath?.(fullPath, false);
        },
      },
    ];
  }

  function buildFolderMenuItems(fullPath) {
    return [
      {
        id: "new-file",
        label: "New File...",
        icon: "new-file",
        onSelect: () => {
          if (typeof onCreateFile === "function") {
            startInlineCreate(fullPath, "file");
          } else {
            onNewFile?.(fullPath);
          }
        },
      },
      {
        id: "new-folder",
        label: "New Folder...",
        icon: "new-folder",
        onSelect: () => {
          if (typeof onCreateFolder === "function") {
            startInlineCreate(fullPath, "folder");
          } else {
            onNewFolder?.(fullPath);
          }
        },
      },
      {
        id: "upload",
        label: "Upload Files / Folder Here...",
        icon: "upload",
        onSelect: () => {
          onUploadToDir?.(fullPath);
        },
      },
      { divider: true },
      {
        id: "rename",
        label: "Rename...",
        icon: "rename",
        onSelect: () => {
          startInlineRename(fullPath, true);
        },
      },
      {
        id: "download-folder",
        label: "Download Folder (.zip)",
        icon: "download",
        onSelect: () => {
          onDownloadPath?.(fullPath, true);
        },
      },
      {
        id: "copy-path",
        label: "Copy Relative Path",
        icon: "copy",
        onSelect: () => {
          copyRelativePath(fullPath);
        },
      },
      { divider: true },
      {
        id: "delete-folder",
        label: "Delete Folder",
        icon: "delete",
        danger: true,
        onSelect: () => {
          onDeletePath?.(fullPath, true);
        },
      },
    ];
  }

  function buildRootMenuItems() {
    return [
      {
        id: "new-file",
        label: "New File...",
        icon: "new-file",
        onSelect: () => {
          if (typeof onCreateFile === "function") {
            startInlineCreate("", "file");
          } else {
            onNewFile?.("");
          }
        },
      },
      {
        id: "new-folder",
        label: "New Folder...",
        icon: "new-folder",
        onSelect: () => {
          if (typeof onCreateFolder === "function") {
            startInlineCreate("", "folder");
          } else {
            onNewFolder?.("");
          }
        },
      },
      {
        id: "upload",
        label: "Upload Files / Folder Here...",
        icon: "upload",
        onSelect: () => {
          onUploadToDir?.("");
        },
      },
      { divider: true },
      {
        id: "collapse-all",
        label: "Collapse All Folders",
        icon: "collapse",
        onSelect: () => collapseAll(),
      },
      {
        id: "expand-all",
        label: "Expand All Folders",
        icon: "expand",
        onSelect: () => expandAll(),
      },
    ];
  }

  // ==========================================================================
  // Inline Rename & Inline Creation Helpers
  // ==========================================================================

  function startInlineRename(rawPath, isDir = false) {
    const path = normalizeRelPath(rawPath);
    if (!path) return;
    closeContextMenu({ restoreFocus: false });
    expandAncestors(path);
    inlineEdit = { mode: "rename", path, isDir: Boolean(isDir) };
    renderTree();
  }

  function startInlineCreate(rawDirPath = "", kind = "file") {
    const dirPath = normalizeRelPath(rawDirPath);
    closeContextMenu({ restoreFocus: false });
    if (dirPath) {
      expandAncestors(dirPath);
      expandedDirs.add(dirPath);
    }
    inlineEdit = {
      mode: kind === "folder" ? "create-folder" : "create-file",
      dirPath,
    };
    renderTree();
  }

  function buildInlineRenameInput(fullPath, currentName, isDir) {
    const input = docObj.createElement("input");
    input.type = "text";
    input.className = "tree-inline-input";
    input.value = currentName;
    input.setAttribute("aria-label", isDir ? `Rename folder ${currentName}` : `Rename file ${currentName}`);
    input.spellcheck = false;
    input.autocomplete = "off";

    let done = false;

    const cancel = () => {
      if (done) return;
      done = true;
      inlineEdit = null;
      renderTree();
    };

    const commit = () => {
      if (done) return;
      const nextName = input.value.trim();
      if (!nextName || nextName === currentName) {
        cancel();
        return;
      }
      if (!isValidEntryName(nextName, false)) {
        input.classList.add("invalid");
        onSaveMetric("Invalid name (cannot contain /, \\, or ..)", "err");
        input.focus();
        return;
      }
      const parent = parentDirOf(fullPath);
      const nextPath = parent ? `${parent}/${nextName}` : nextName;
      done = true;
      inlineEdit = null;
      renderTree();
      Promise.resolve(onRenamePath?.(fullPath, nextPath, isDir)).catch((err) => {
        onSaveMetric(`Rename failed (${err?.message || err})`, "err");
      });
    };

    input.addEventListener("input", () => {
      const v = input.value.trim();
      input.classList.toggle("invalid", Boolean(v) && !isValidEntryName(v, false));
    });
    input.addEventListener("click", (ev) => ev.stopPropagation());
    input.addEventListener("pointerdown", (ev) => ev.stopPropagation());
    input.addEventListener("keydown", (ev) => {
      ev.stopPropagation();
      if (ev.key === "Enter") {
        ev.preventDefault();
        commit();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        cancel();
      }
    });
    input.addEventListener("blur", () => {
      if (done) return;
      const v = input.value.trim();
      if (!v || v === currentName || !isValidEntryName(v, false)) {
        cancel();
      } else {
        commit();
      }
    });

    const focusSelect = () => {
      if (!input.isConnected) return;
      input.focus();
      const end = computeRenameSelectionEnd(currentName, isDir);
      try {
        input.setSelectionRange(0, end);
      } catch {
        input.select();
      }
    };
    if (winObj && typeof winObj.requestAnimationFrame === "function") {
      winObj.requestAnimationFrame(focusSelect);
    } else {
      focusSelect();
    }

    return input;
  }

  function buildInlineCreateRow(dirPath, isFolder, depth) {
    const row = docObj.createElement("div");
    row.className = "tree-row tree-inline-row";
    row.style.paddingLeft = `${(isFolder ? 8 : 18) + depth * 12}px`;

    if (isFolder) {
      const folderSvg = createSvgElement(
        {
          class: "tree-folder-ico",
          viewBox: "0 0 16 16",
          width: "13",
          height: "13",
          fill: "currentColor",
        },
        [
          [
            "path",
            {
              d: "M1.5 3A1.5 1.5 0 013 1.5h3.2c.4 0 .8.2 1.1.5l.8 1H13A1.5 1.5 0 0114.5 4.5v8A1.5 1.5 0 0113 14H3a1.5 1.5 0 01-1.5-1.5V3z",
            },
          ],
        ],
        docObj
      );
      row.appendChild(folderSvg);
    } else {
      const badge = docObj.createElement("span");
      badge.className = "file-badge ext-other";
      badge.textContent = "+";
      row.appendChild(badge);
    }

    const input = docObj.createElement("input");
    input.type = "text";
    input.className = "tree-inline-input";
    input.placeholder = isFolder ? "new_folder" : "new_file.ex";
    input.setAttribute("aria-label", isFolder ? "New folder name" : "New file name");
    input.spellcheck = false;
    input.autocomplete = "off";
    row.appendChild(input);

    let done = false;

    const cancel = () => {
      if (done) return;
      done = true;
      inlineEdit = null;
      renderTree();
    };

    const commit = () => {
      if (done) return;
      const val = input.value.trim();
      if (!val) {
        cancel();
        return;
      }
      if (!isValidEntryName(val, true)) {
        input.classList.add("invalid");
        onSaveMetric("Invalid path (cannot contain .. or \\)", "err");
        input.focus();
        return;
      }
      const relPath = dirPath ? `${dirPath}/${val}` : val;
      done = true;
      inlineEdit = null;
      renderTree();
      const cb = isFolder ? onCreateFolder : onCreateFile;
      Promise.resolve(cb?.(relPath)).catch((err) => {
        onSaveMetric(`Create failed (${err?.message || err})`, "err");
      });
    };

    input.addEventListener("input", () => {
      const v = input.value.trim();
      input.classList.toggle("invalid", Boolean(v) && !isValidEntryName(v, true));
    });
    input.addEventListener("keydown", (ev) => {
      ev.stopPropagation();
      if (ev.key === "Enter") {
        ev.preventDefault();
        commit();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        cancel();
      }
    });
    input.addEventListener("blur", () => {
      if (done) return;
      const v = input.value.trim();
      if (!v || !isValidEntryName(v, true)) {
        cancel();
      } else {
        commit();
      }
    });

    const focusInput = () => {
      if (input.isConnected) input.focus();
    };
    if (winObj && typeof winObj.requestAnimationFrame === "function") {
      winObj.requestAnimationFrame(focusInput);
    } else {
      focusInput();
    }

    return row;
  }

  // ==========================================================================
  // File Tree External Drag & Drop Overlay (Local-OPFS Reassurance)
  // ==========================================================================

  function ensureDropOverlay() {
    if (!treeEl || !docObj) return null;
    if (!dropOverlayEl) {
      dropOverlayEl = docObj.createElement("div");
      dropOverlayEl.className = "tree-drop-overlay";
      dropOverlayEl.setAttribute("aria-hidden", "true");

      const iconWrap = docObj.createElement("div");
      iconWrap.className = "tree-drop-icon";
      iconWrap.appendChild(buildUploadOverlayIcon(docObj));

      const titleEl = docObj.createElement("div");
      titleEl.className = "tree-drop-title";
      titleEl.textContent = "Drop files or folders";

      const subEl = docObj.createElement("div");
      subEl.className = "tree-drop-sub";
      subEl.textContent = "Saved locally in your browser OPFS. Never uploaded to any server.";

      dropTargetPillEl = docObj.createElement("div");
      dropTargetPillEl.className = "tree-drop-target-pill";
      dropTargetPillEl.textContent = "Drop into /workspace/app";

      dropOverlayEl.append(iconWrap, titleEl, subEl, dropTargetPillEl);
    }
    if (dropOverlayEl.parentNode !== treeEl) {
      treeEl.appendChild(dropOverlayEl);
    }
    return dropOverlayEl;
  }

  function syncDropOverlayRect() {
    if (!dropOverlayEl || !treeEl) return;
    const rect = treeEl.getBoundingClientRect();
    const pad = 6;
    const w = Math.max(0, rect.width - pad * 2);
    const h = Math.max(0, rect.height - pad * 2);
    dropOverlayEl.style.left = `${Math.round(rect.left + pad)}px`;
    dropOverlayEl.style.top = `${Math.round(rect.top + pad)}px`;
    dropOverlayEl.style.width = `${Math.round(w)}px`;
    dropOverlayEl.style.height = `${Math.round(h)}px`;
  }

  function clearDropFolderHighlight() {
    if (highlightedDropRowEl) {
      highlightedDropRowEl.classList.remove("tree-drop-target");
      highlightedDropRowEl = null;
    }
  }

  function hideDropOverlay() {
    dragDepth = 0;
    currentDropTargetDir = "";
    clearDropFolderHighlight();
    if (dropOverlayEl) {
      dropOverlayEl.classList.remove("visible");
    }
  }

  function updateDropTargetFromEvent(ev) {
    const target = ev.target;
    const dirRow = target?.closest?.(".tree-dir[data-dir]") || null;
    const fileRow = !dirRow ? target?.closest?.(".tree-file[data-path]") : null;
    const localSec = !dirRow && !fileRow ? target?.closest?.(".sec-local") : null;

    let nextDir = "";
    let highlightRow = null;
    if (dirRow) {
      nextDir = dirRow.dataset.dir || "";
      highlightRow = dirRow;
    } else if (fileRow) {
      nextDir = parentDirOf(fileRow.dataset.path || "");
      if (nextDir && treeEl) {
        for (const el of treeEl.querySelectorAll(".tree-dir[data-dir]")) {
          if (el.dataset.dir === nextDir) {
            highlightRow = el;
            break;
          }
        }
      }
    } else if (localSec) {
      nextDir = "mnt/local";
    }

    currentDropTargetDir = nextDir;
    if (highlightedDropRowEl !== highlightRow) {
      clearDropFolderHighlight();
      if (highlightRow) {
        highlightRow.classList.add("tree-drop-target");
        highlightedDropRowEl = highlightRow;
      }
    }
    if (dropTargetPillEl) {
      dropTargetPillEl.textContent = nextDir ? `Drop into ${nextDir}/` : "Drop into /workspace/app";
    }
  }

  function showDropOverlay(ev) {
    const ov = ensureDropOverlay();
    if (!ov) return;
    syncDropOverlayRect();
    updateDropTargetFromEvent(ev);
    ov.classList.add("visible");
  }

  function onTreeDragEnter(ev) {
    if (destroyed || !isExternalFileDrag(ev)) return;
    ev.preventDefault();
    dragDepth += 1;
    showDropOverlay(ev);
  }

  function onTreeDragOver(ev) {
    if (destroyed || !isExternalFileDrag(ev)) return;
    ev.preventDefault();
    if (ev.dataTransfer) {
      try {
        ev.dataTransfer.dropEffect = "copy";
      } catch {
        // ignore in synthetic events
      }
    }
    showDropOverlay(ev);
  }

  function onTreeDragLeave(ev) {
    if (destroyed) return;
    if (dragDepth <= 0 && !dropOverlayEl?.classList.contains("visible")) return;
    if (!isExternalFileDrag(ev)) {
      hideDropOverlay();
      return;
    }
    dragDepth = Math.max(0, dragDepth - 1);
    const related = ev.relatedTarget;
    if (dragDepth === 0 || !related || (treeEl && !treeEl.contains(related))) {
      hideDropOverlay();
    }
  }

  function onTreeDrop(ev) {
    if (destroyed || !isExternalFileDrag(ev)) return;
    ev.preventDefault();
    ev.stopPropagation();
    updateDropTargetFromEvent(ev);
    const targetDir = currentDropTargetDir;
    const dt = ev.dataTransfer;
    const rootEntries = [];
    const fallbackFiles = [];
    if (dt?.items && dt.items.length > 0) {
      for (let i = 0; i < dt.items.length; i += 1) {
        const it = dt.items[i];
        if (!it || (it.kind && it.kind !== "file")) continue;
        if (typeof it.webkitGetAsEntry === "function") {
          const entry = it.webkitGetAsEntry();
          if (entry) {
            rootEntries.push(entry);
            continue;
          }
        }
        if (typeof it.getAsFile === "function") {
          const f = it.getAsFile();
          if (f) fallbackFiles.push(f);
        }
      }
    }
    if (rootEntries.length === 0 && fallbackFiles.length === 0 && dt?.files && dt.files.length > 0) {
      for (let i = 0; i < dt.files.length; i += 1) {
        const f = dt.files[i];
        if (f) fallbackFiles.push(f);
      }
    }
    const snapshot = { rootEntries, fallbackFiles };
    hideDropOverlay();
    if (typeof onDropEntries === "function") {
      Promise.resolve(onDropEntries(snapshot, targetDir)).catch((err) => {
        onSaveMetric(`Drop failed (${err?.message || err})`, "err");
      });
    }
  }

  function onTreeBackgroundContextMenu(ev) {
    if (destroyed) return;
    if (ev.target?.closest?.(".tree-file, .tree-dir, .tree-inline-row")) return;
    ev.preventDefault();
    openContextMenu({
      items: buildRootMenuItems(),
      x: ev.clientX,
      y: ev.clientY,
    });
  }

  function onWindowDragEnd() {
    if (dragDepth > 0 || dropOverlayEl?.classList.contains("visible")) {
      hideDropOverlay();
    }
  }

  if (treeEl) {
    treeEl.addEventListener("dragenter", onTreeDragEnter);
    treeEl.addEventListener("dragover", onTreeDragOver);
    treeEl.addEventListener("dragleave", onTreeDragLeave);
    treeEl.addEventListener("drop", onTreeDrop);
    treeEl.addEventListener("contextmenu", onTreeBackgroundContextMenu);
  }
  winObj?.addEventListener("dragend", onWindowDragEnd);
  winObj?.addEventListener("drop", onWindowDragEnd);

  // ==========================================================================
  // File Tree Rendering
  // ==========================================================================

  function renderTree() {
    if (!treeEl || !docObj) return;
    closeContextMenu({ restoreFocus: false });
    clearDropFolderHighlight();
    treeEl.replaceChildren();

    const activePath = getActiveFile() || "";
    const appFiles = allFiles.filter((f) => !f.startsWith("mnt/local/"));
    const localFiles = allFiles.filter((f) => f.startsWith("mnt/local/"));
    const appEmptyDirs = Array.from(emptyDirs).filter(
      (d) => d && d !== "mnt/local" && !d.startsWith("mnt/local/")
    );
    const localEmptyDirs = Array.from(emptyDirs)
      .filter((d) => d.startsWith("mnt/local/"))
      .map((d) => d.slice("mnt/local/".length));

    const renderSection = (title, files, sectionEmptyDirs, sectionCls, stripPrefix = "") => {
      const sec = docObj.createElement("div");
      sec.className = `tree-section ${sectionCls}`;

      const hdr = docObj.createElement("div");
      hdr.className = "tree-section-title";
      hdr.textContent = title;
      sec.appendChild(hdr);

      const tree = buildTreeNodes(
        files.map((f) => (stripPrefix ? f.slice(stripPrefix.length) : f)),
        sectionEmptyDirs
      );

      // Root-level inline create row (for APP section when dirPath === "")
      if (
        !stripPrefix &&
        inlineEdit &&
        (inlineEdit.mode === "create-file" || inlineEdit.mode === "create-folder") &&
        inlineEdit.dirPath === ""
      ) {
        sec.appendChild(buildInlineCreateRow("", inlineEdit.mode === "create-folder", 0));
      }

      const walk = (node, depth) => {
        for (const child of sortedEntries(node)) {
          const fullPath = stripPrefix ? `${stripPrefix}${child.path}` : child.path;

          if (child.type === "dir") {
            const isOpen = expandedDirs.has(fullPath);
            const isRenaming =
              inlineEdit && inlineEdit.mode === "rename" && inlineEdit.isDir && inlineEdit.path === fullPath;

            const row = docObj.createElement("div");
            row.className = `tree-row tree-dir${isOpen ? " open" : ""}`;
            row.setAttribute("role", "button");
            row.setAttribute("tabindex", "0");
            row.setAttribute("aria-expanded", isOpen ? "true" : "false");
            row.dataset.dir = fullPath;
            row.dataset.path = fullPath;
            row.style.paddingLeft = `${8 + depth * 12}px`;
            row.title = fullPath;

            const chevSvg = createSvgElement(
              {
                class: "tree-chev",
                viewBox: "0 0 16 16",
                width: "12",
                height: "12",
                fill: "none",
                stroke: "currentColor",
                "stroke-width": "1.8",
              },
              [["path", { d: "M6 4l4 4-4 4" }]],
              docObj
            );
            const folderSvg = createSvgElement(
              {
                class: "tree-folder-ico",
                viewBox: "0 0 16 16",
                width: "13",
                height: "13",
                fill: "currentColor",
              },
              [
                [
                  "path",
                  {
                    d: "M1.5 3A1.5 1.5 0 013 1.5h3.2c.4 0 .8.2 1.1.5l.8 1H13A1.5 1.5 0 0114.5 4.5v8A1.5 1.5 0 0113 14H3a1.5 1.5 0 01-1.5-1.5V3z",
                  },
                ],
              ],
              docObj
            );

            if (isRenaming) {
              const inp = buildInlineRenameInput(fullPath, child.name, true);
              row.append(chevSvg, folderSvg, inp);
            } else {
              const nameSpan = docObj.createElement("span");
              nameSpan.className = "tree-name";
              nameSpan.textContent = child.name;

              const moreBtn = docObj.createElement("button");
              moreBtn.type = "button";
              moreBtn.className = "tree-more-btn";
              moreBtn.title = "Folder actions";
              moreBtn.setAttribute("aria-label", `Actions for folder ${child.name}`);
              moreBtn.setAttribute("aria-haspopup", "menu");
              moreBtn.appendChild(buildMoreIcon(docObj));

              moreBtn.addEventListener("click", (ev) => {
                ev.stopPropagation();
                openContextMenu({
                  items: buildFolderMenuItems(fullPath),
                  anchorEl: moreBtn,
                  rowEl: row,
                  openerEl: moreBtn,
                });
              });

              row.append(chevSvg, folderSvg, nameSpan, moreBtn);

              row.addEventListener("click", (ev) => {
                if (ev.target.closest(".tree-more-btn, .tree-inline-input")) return;
                if (expandedDirs.has(fullPath)) expandedDirs.delete(fullPath);
                else expandedDirs.add(fullPath);
                renderTree();
              });
              row.addEventListener("keydown", (ev) => {
                if (ev.target !== row) return;
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  if (expandedDirs.has(fullPath)) expandedDirs.delete(fullPath);
                  else expandedDirs.add(fullPath);
                  renderTree();
                } else if (ev.key === "F2") {
                  ev.preventDefault();
                  startInlineRename(fullPath, true);
                }
              });
              row.addEventListener("contextmenu", (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                openContextMenu({
                  items: buildFolderMenuItems(fullPath),
                  x: ev.clientX,
                  y: ev.clientY,
                  rowEl: row,
                  openerEl: row,
                });
              });
            }

            sec.appendChild(row);
            if (isOpen) {
              if (
                inlineEdit &&
                (inlineEdit.mode === "create-file" || inlineEdit.mode === "create-folder") &&
                inlineEdit.dirPath === fullPath
              ) {
                sec.appendChild(
                  buildInlineCreateRow(fullPath, inlineEdit.mode === "create-folder", depth + 1)
                );
              }
              walk(child, depth + 1);
            }
          } else {
            const meta = fileMeta(child.name);
            const doc = docs.get(fullPath);
            const isRenaming =
              inlineEdit && inlineEdit.mode === "rename" && !inlineEdit.isDir && inlineEdit.path === fullPath;

            const row = docObj.createElement("div");
            row.className = `tree-row tree-file${fullPath === activePath ? " active" : ""}${doc?.dirty ? " dirty" : ""}`;
            row.dataset.path = fullPath;
            row.setAttribute("tabindex", "0");
            row.style.paddingLeft = `${18 + depth * 12}px`;
            row.title = fullPath;

            const badgeSpan = docObj.createElement("span");
            badgeSpan.className = `file-badge ${meta.cls}`;
            badgeSpan.textContent = meta.badge;

            if (isRenaming) {
              const inp = buildInlineRenameInput(fullPath, child.name, false);
              row.append(badgeSpan, inp);
            } else {
              const nameSpan = docObj.createElement("span");
              nameSpan.className = "tree-name";
              nameSpan.textContent = child.name;

              const dirtyDot = docObj.createElement("span");
              dirtyDot.className = "dirty-dot";

              const moreBtn = docObj.createElement("button");
              moreBtn.type = "button";
              moreBtn.className = "tree-more-btn";
              moreBtn.title = "File actions";
              moreBtn.setAttribute("aria-label", `Actions for file ${child.name}`);
              moreBtn.setAttribute("aria-haspopup", "menu");
              moreBtn.appendChild(buildMoreIcon(docObj));

              moreBtn.addEventListener("click", (ev) => {
                ev.stopPropagation();
                openContextMenu({
                  items: buildFileMenuItems(fullPath),
                  anchorEl: moreBtn,
                  rowEl: row,
                  openerEl: moreBtn,
                });
              });

              row.append(badgeSpan, nameSpan, dirtyDot, moreBtn);
              row.addEventListener("click", (ev) => {
                if (ev.target.closest(".tree-more-btn, .tree-inline-input")) return;
                openFile(fullPath, { splitDir: ev.altKey ? "right" : null }).catch((e) =>
                  console.error(e)
                );
              });
              row.addEventListener("keydown", (ev) => {
                if (ev.target !== row) return;
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  openFile(fullPath, { splitDir: ev.altKey ? "right" : null }).catch((e) =>
                    console.error(e)
                  );
                } else if (ev.key === "F2") {
                  ev.preventDefault();
                  startInlineRename(fullPath, false);
                }
              });
              row.addEventListener("contextmenu", (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                openContextMenu({
                  items: buildFileMenuItems(fullPath),
                  x: ev.clientX,
                  y: ev.clientY,
                  rowEl: row,
                  openerEl: row,
                });
              });
            }

            sec.appendChild(row);
          }
        }
      };

      walk(tree, 0);
      treeEl.appendChild(sec);
    };

    renderSection("APP (/workspace/app)", appFiles, appEmptyDirs, "sec-app");
    if (localFiles.length > 0 || localEmptyDirs.length > 0) {
      renderSection("LOCAL MOUNT (/mnt/local)", localFiles, localEmptyDirs, "sec-local", "mnt/local/");
    }

    // Keep drop overlay attached inside treeEl
    ensureDropOverlay();
  }

  // ==========================================================================
  // Legacy Split-Group Renderer (preserved when `dock` is not provided)
  // ==========================================================================

  function attachGroupSplitter(handle, leftIndex, rightIndex) {
    handle.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      ev.preventDefault();
      if (activeSplitterCleanup) activeSplitterCleanup();

      const leftGrp = groups[leftIndex];
      const rightGrp = groups[rightIndex];
      const leftEl = handle.previousElementSibling;
      const rightEl = handle.nextElementSibling;
      if (!leftGrp || !rightGrp || !leftEl || !rightEl) return;

      const pointerId = ev.pointerId;
      const startX = ev.clientX;
      const leftW = leftEl.getBoundingClientRect().width;
      const rightW = rightEl.getBoundingClientRect().width;
      const totalW = Math.max(1, leftW + rightW);
      const totalFlex = (leftGrp.flex || 1) + (rightGrp.flex || 1);

      try {
        handle.setPointerCapture(pointerId);
      } catch {
        // Ignore if pointer capture is unavailable
      }

      docObj.body.classList.add("resizing", "resizing-col");
      handle.classList.add("dragging");

      let finished = false;

      const onMove = (mEv) => {
        if (mEv.pointerId !== pointerId) return;
        const dx = mEv.clientX - startX;
        const minPx = 32;
        const nextLeft = Math.max(minPx, Math.min(totalW - minPx, leftW + dx));
        const ratio = nextLeft / totalW;
        leftGrp.flex = totalFlex * ratio;
        rightGrp.flex = totalFlex * (1 - ratio);
        leftEl.style.flex = `${leftGrp.flex} 1 0px`;
        rightEl.style.flex = `${rightGrp.flex} 1 0px`;
      };

      const cleanup = () => {
        if (finished) return;
        finished = true;
        if (activeSplitterCleanup === cleanup) activeSplitterCleanup = null;
        docObj.body.classList.remove("resizing", "resizing-col");
        handle.classList.remove("dragging");
        try {
          if (handle.hasPointerCapture?.(pointerId)) {
            handle.releasePointerCapture(pointerId);
          }
        } catch {
          // Ignore release errors when handle is detached
        }
        winObj?.removeEventListener("pointermove", onMove);
        winObj?.removeEventListener("pointerup", onEnd);
        winObj?.removeEventListener("pointercancel", onEnd);
        winObj?.removeEventListener("blur", cleanup);
        handle.removeEventListener("lostpointercapture", onLostCapture);
      };

      const onEnd = (eEv) => {
        if (eEv.pointerId !== pointerId) return;
        cleanup();
      };

      const onLostCapture = (lEv) => {
        if (lEv.pointerId !== undefined && lEv.pointerId !== pointerId) return;
        cleanup();
      };

      activeSplitterCleanup = cleanup;
      winObj?.addEventListener("pointermove", onMove);
      winObj?.addEventListener("pointerup", onEnd);
      winObj?.addEventListener("pointercancel", onEnd);
      winObj?.addEventListener("blur", cleanup);
      handle.addEventListener("lostpointercapture", onLostCapture);
    });
  }

  function renderGroups() {
    if (useDockMode || !groupsEl || !docObj) return;
    if (activeSplitterCleanup) activeSplitterCleanup();

    // Destroy old CM6 views cleanly only for groups that no longer exist
    const liveIds = new Set(groups.map((g) => g.id));
    for (const [id, ref] of Array.from(groupViews.entries())) {
      if (!liveIds.has(id)) {
        if (ref.view) ref.view.destroy();
        groupViews.delete(id);
      }
    }

    groupsEl.replaceChildren();

    groups.forEach((grp, idx) => {
      const pane = docObj.createElement("div");
      pane.className = `ed-group${grp.id === activeGroupId ? " focused" : ""}`;
      pane.style.flex = `${grp.flex || 1} 1 0px`;
      pane.addEventListener("pointerdown", () => {
        if (activeGroupId !== grp.id) {
          activeGroupId = grp.id;
          groupsEl.querySelectorAll(".ed-group").forEach((el, i) => {
            el.classList.toggle("focused", groups[i]?.id === activeGroupId);
          });
          renderTree();
          if (grp.activeTab) onActiveFileChange(grp.activeTab);
        }
      });

      const tabBar = docObj.createElement("div");
      tabBar.className = "ed-tabbar";

      const tabsWrap = docObj.createElement("div");
      tabsWrap.className = "ed-tabs";

      for (const path of grp.tabs) {
        const doc = docs.get(path);
        const name = basenameOf(path);
        const meta = fileMeta(name);
        const tab = docObj.createElement("div");
        tab.className = `ed-tab${grp.activeTab === path ? " active" : ""}${doc?.dirty ? " dirty" : ""}${codeSyncConflicts.hasConflict(path) ? " has-conflict" : ""}`;
        tab.dataset.path = path;
        tab.title = path;

        const badgeSpan = docObj.createElement("span");
        badgeSpan.className = `file-badge ${meta.cls}`;
        badgeSpan.textContent = meta.badge;

        const nameSpan = docObj.createElement("span");
        nameSpan.className = "ed-tab-name";
        nameSpan.textContent = name;

        const dirtyDot = docObj.createElement("span");
        dirtyDot.className = "dirty-dot";

        const closeBtn = docObj.createElement("button");
        closeBtn.className = "ed-tab-close";
        closeBtn.type = "button";
        closeBtn.title = "Close";
        closeBtn.textContent = "×";

        tab.append(badgeSpan, nameSpan, dirtyDot, closeBtn);
        tab.addEventListener("click", (ev) => {
          if (ev.target.closest(".ed-tab-close")) return;
          grp.activeTab = path;
          activeGroupId = grp.id;
          codeSyncConflicts.reopenBannerForPath(path);
          renderAll();
          onActiveFileChange(path);
        });
        closeBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          closeTab(grp.id, path);
        });
        tabsWrap.appendChild(tab);
      }

      const actions = docObj.createElement("div");
      actions.className = "ed-group-actions";

      const btnSave = docObj.createElement("button");
      btnSave.type = "button";
      btnSave.className = "icon-btn";
      btnSave.title = "Save file (Cmd+S)";
      btnSave.appendChild(
        createSvgElement(
          {
            viewBox: "0 0 16 16",
            width: "13",
            height: "13",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "1.6",
          },
          [
            ["path", { d: "M3 2h8l2 2v10H3V2z" }],
            ["path", { d: "M5 2v4h5V2" }],
            ["path", { d: "M5 10h6" }],
          ],
          docObj
        )
      );
      btnSave.addEventListener("click", () => {
        if (grp.activeTab) savePath(grp.activeTab).catch((e) => onSaveMetric(`Save failed (${e.message})`, "err"));
      });

      const btnSplit = docObj.createElement("button");
      btnSplit.type = "button";
      btnSplit.className = "icon-btn";
      btnSplit.title = "Split Editor Right";
      btnSplit.appendChild(
        createSvgElement(
          {
            viewBox: "0 0 16 16",
            width: "13",
            height: "13",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "1.6",
          },
          [
            ["rect", { x: "2", y: "2.5", width: "12", height: "11", rx: "1.5" }],
            ["path", { d: "M8 2.5v11" }],
          ],
          docObj
        )
      );
      btnSplit.addEventListener("click", () => splitGroup(grp.id));

      actions.appendChild(btnSave);
      actions.appendChild(btnSplit);

      if (groups.length > 1) {
        const btnClose = docObj.createElement("button");
        btnClose.type = "button";
        btnClose.className = "icon-btn";
        btnClose.title = "Close Split Pane";
        btnClose.textContent = "×";
        btnClose.addEventListener("click", () => closeGroup(grp.id));
        actions.appendChild(btnClose);
      }

      tabBar.appendChild(tabsWrap);
      tabBar.appendChild(actions);
      pane.appendChild(tabBar);

      const body = docObj.createElement("div");
      body.className = "ed-body";

      if (!grp.activeTab || !docs.has(grp.activeTab)) {
        const prevRef = groupViews.get(grp.id);
        if (prevRef?.view) {
          if (prevRef.path) {
            const prevDoc = docs.get(prevRef.path);
            if (prevDoc && prevDoc.contentStale) {
              prevDoc.content = prevRef.view.state.doc.toString();
              prevDoc.contentStale = false;
            }
          }
          prevRef.view.destroy();
          groupViews.delete(grp.id);
        }
        const empty = docObj.createElement("div");
        empty.className = "ed-empty";
        empty.textContent = "Select a file from Explorer or Pick an element in Live Preview";
        body.appendChild(empty);
      } else {
        const path = grp.activeTab;
        const doc = docs.get(path);

        const breadcrumb = docObj.createElement("div");
        breadcrumb.className = "ed-breadcrumb";
        const pathSpan = docObj.createElement("span");
        pathSpan.textContent = path;
        const posSpan = docObj.createElement("span");
        posSpan.className = "ed-pos";
        posSpan.textContent = "Ln 1, Col 1";
        breadcrumb.appendChild(pathSpan);
        breadcrumb.appendChild(posSpan);
        pane.appendChild(breadcrumb);

        const cmHost = docObj.createElement("div");
        cmHost.className = "cm-host";
        body.appendChild(cmHost);

        let ref = groupViews.get(grp.id);
        if (ref && ref.view) {
          cmHost.appendChild(ref.view.dom);
          ref.statusPos = posSpan;
          ref.tabsEl = tabsWrap;
          if (ref.path !== path) {
            if (ref.path) {
              const prevDoc = docs.get(ref.path);
              if (prevDoc && prevDoc.contentStale) {
                prevDoc.content = ref.view.state.doc.toString();
                prevDoc.contentStale = false;
              }
            }
            ref.path = path;
            ref.view.setState(
              createCmState(grp.id, () => ref.path, getDocText(path, doc), ref.langCompartment, ref.lspCompartment)
            );
          } else if (!doc.contentStale) {
            const cur = ref.view.state.doc.toString();
            if (cur !== doc.content) {
              ref.view.dispatch({
                changes: { from: 0, to: cur.length, insert: doc.content },
                annotations: syncAnnotation.of(true),
              });
            }
          }
          updateCursorStatus(ref, ref.view.state);
        } else {
          const langComp = new Compartment();
          const lspComp = new Compartment();
          const nextRef = {
            view: null,
            path,
            langCompartment: langComp,
            lspCompartment: lspComp,
            statusPos: posSpan,
            tabsEl: tabsWrap,
          };
          const state = createCmState(grp.id, () => nextRef.path, getDocText(path, doc), langComp, lspComp);
          const view = new EditorView({ state, parent: cmHost });
          nextRef.view = view;
          groupViews.set(grp.id, nextRef);
          updateCursorStatus(nextRef, state);
        }
      }

      pane.appendChild(body);
      groupsEl.appendChild(pane);

      if (idx < groups.length - 1) {
        const handle = docObj.createElement("div");
        handle.className = "split-gutter-v";
        attachGroupSplitter(handle, idx, idx + 1);
        groupsEl.appendChild(handle);
      }
    });
  }

  function renderAll() {
    renderTree();
    if (!useDockMode) {
      renderGroups();
    }
    syncCodeSyncConflictUi();
  }

  // ==========================================================================
  // Tree State Helpers: collapseAll, expandAll, setEmptyDirs, Rename & Delete
  // ==========================================================================

  function collapseAll() {
    expandedDirs.clear();
    renderTree();
  }

  function expandAll() {
    const addAncestorsAndSelf = (p, includeSelf) => {
      const parts = String(p || "").split("/").filter(Boolean);
      const limit = includeSelf ? parts.length : parts.length - 1;
      let acc = "";
      for (let i = 0; i < limit; i++) {
        acc = acc ? `${acc}/${parts[i]}` : parts[i];
        expandedDirs.add(acc);
      }
    };
    for (const f of allFiles) addAncestorsAndSelf(f, false);
    for (const d of emptyDirs) addAncestorsAndSelf(d, true);
    renderTree();
  }

  function setEmptyDirs(dirs = []) {
    emptyDirs.clear();
    if (Array.isArray(dirs) || dirs instanceof Set) {
      for (const raw of dirs) {
        const clean = normalizeRelPath(raw);
        if (clean) emptyDirs.add(clean);
      }
    }
    renderTree();
  }

  function handleRenamedPath(rawOldPath, rawNewPath, isDir = false) {
    const oldPath = normalizeRelPath(rawOldPath);
    const newPath = normalizeRelPath(rawNewPath);
    if (!oldPath || !newPath || oldPath === newPath) return;

    const matchPath = (p) =>
      isDir ? p === oldPath || p.startsWith(`${oldPath}/`) : p === oldPath;
    const mapPath = (p) => (isDir ? `${newPath}${p.slice(oldPath.length)}` : newPath);

    // 1. Update allFiles
    allFiles = allFiles.map((f) => (matchPath(f) ? mapPath(f) : f));

    // 2. Update emptyDirs
    const nextEmpty = new Set();
    for (const d of emptyDirs) {
      nextEmpty.add(matchPath(d) ? mapPath(d) : d);
    }
    emptyDirs.clear();
    for (const d of nextEmpty) emptyDirs.add(d);

    // 3. Update expandedDirs
    const nextExpanded = new Set();
    for (const d of expandedDirs) {
      nextExpanded.add(matchPath(d) ? mapPath(d) : d);
    }
    expandedDirs.clear();
    for (const d of nextExpanded) expandedDirs.add(d);
    expandAncestors(newPath);

    // 4. Update shared docs map
    for (const [p, doc] of Array.from(docs.entries())) {
      if (!matchPath(p)) continue;
      const nextP = mapPath(p);
      docs.delete(p);
      docs.set(nextP, doc);
    }

    // 5. Update custom status slots
    for (const [p, val] of Array.from(customStatusSlots.entries())) {
      if (!matchPath(p)) continue;
      customStatusSlots.delete(p);
      customStatusSlots.set(mapPath(p), val);
    }

    // 6. Update open editors / dock tabs
    let activeChanged = false;
    if (useDockMode) {
      for (const [oldPid, paneRef] of Array.from(dockPanes.entries())) {
        if (!matchPath(paneRef.path)) continue;
        const prevP = paneRef.path;
        const nextP = mapPath(prevP);
        const nextPid = filePanelId(nextP);

        dockPanes.delete(oldPid);
        paneRef.path = nextP;
        paneRef.panelId = nextPid;
        paneRef.paneEl.dataset.path = nextP;
        paneRef.pathEl.textContent = nextP;
        paneRef.pathEl.title = nextP;
        dockPanes.set(nextPid, paneRef);

        if (paneRef.view) {
          const effects = [
            paneRef.langCompartment.reconfigure(makeLanguageExtensions(nextP)),
          ];
          if (paneRef.lspCompartment) {
            effects.push(
              paneRef.lspCompartment.reconfigure(lspExtensionFactory ? lspExtensionFactory(nextP) : [])
            );
          }
          paneRef.view.dispatch({ effects });
        }

        populateExtraStatusSlot(paneRef);

        dock.renameDynamicPanel(oldPid, nextPid, {
          title: basenameOf(nextP),
          tooltip: nextP,
          icon: makeFileBadgeIcon(nextP),
        });

        onDocClosed(prevP);
        const movedDoc = docs.get(nextP);
        if (movedDoc && !movedDoc.loading) {
          onDocOpened(nextP, getDocText(nextP, movedDoc));
        }
      }

      if (activeFilePath && matchPath(activeFilePath)) {
        activeFilePath = mapPath(activeFilePath);
        activeChanged = true;
      }
    } else {
      for (const grp of groups) {
        grp.tabs = grp.tabs.map((t) => (matchPath(t) ? mapPath(t) : t));
        if (grp.activeTab && matchPath(grp.activeTab)) {
          grp.activeTab = mapPath(grp.activeTab);
          if (grp.id === activeGroupId) activeChanged = true;
        }
      }
      for (const ref of groupViews.values()) {
        if (!matchPath(ref.path)) continue;
        const prevP = ref.path;
        const nextP = mapPath(prevP);
        ref.path = nextP;
        if (ref.view) {
          const effects = [
            ref.langCompartment.reconfigure(makeLanguageExtensions(nextP)),
          ];
          if (ref.lspCompartment) {
            effects.push(
              ref.lspCompartment.reconfigure(lspExtensionFactory ? lspExtensionFactory(nextP) : [])
            );
          }
          ref.view.dispatch({ effects });
        }
        onDocClosed(prevP);
        const movedDoc = docs.get(nextP);
        if (movedDoc && !movedDoc.loading) {
          onDocOpened(nextP, getDocText(nextP, movedDoc));
        }
      }
    }

    renderAll();
    if (activeChanged) {
      onActiveFileChange(getActiveFile());
    }
  }

  function handleDeletedPath(rawRelPath, isDir = false) {
    const relPath = normalizeRelPath(rawRelPath);
    if (!relPath) return;

    const matchPath = (p) =>
      isDir ? p === relPath || p.startsWith(`${relPath}/`) : p === relPath;

    allFiles = allFiles.filter((f) => !matchPath(f));

    for (const d of Array.from(emptyDirs)) {
      if (matchPath(d)) emptyDirs.delete(d);
    }
    for (const d of Array.from(expandedDirs)) {
      if (matchPath(d)) expandedDirs.delete(d);
    }
    for (const p of Array.from(loadPromises.keys())) {
      if (matchPath(p)) loadPromises.delete(p);
    }
    for (const p of Array.from(docs.keys())) {
      if (matchPath(p)) docs.delete(p);
    }
    for (const p of Array.from(customStatusSlots.keys())) {
      if (matchPath(p)) customStatusSlots.delete(p);
    }
    for (const p of codeSyncConflicts.getConflictPaths()) {
      if (matchPath(p)) codeSyncConflicts.clearPathConflict(p);
    }

    if (useDockMode) {
      for (const [pid, paneRef] of Array.from(dockPanes.entries())) {
        if (!matchPath(paneRef.path)) continue;
        dock.closeDynamicPanel(pid, { destroy: true, force: true });
      }
      if (activeFilePath && matchPath(activeFilePath)) {
        const nextPane = dockPanes.values().next().value;
        activeFilePath = nextPane ? nextPane.path : null;
        onActiveFileChange(activeFilePath);
      }
    } else {
      for (const grp of groups.slice()) {
        const removedTabs = grp.tabs.filter((t) => matchPath(t));
        for (const t of removedTabs) {
          closeTab(grp.id, t);
        }
      }
    }

    renderAll();
  }

  async function setFiles(files, defaultOpen = "lib/demo_web/live/home_live.ex") {
    allFiles = Array.isArray(files) ? files.map((f) => normalizeRelPath(f)).filter(Boolean) : [];
    renderTree();

    if (useDockMode) {
      const existingOpen = dock.getDynamicPanelIds("file:");
      const existingPending =
        typeof dock.getPendingDynamicPanelIds === "function"
          ? dock.getPendingDynamicPanelIds().filter((id) => id.startsWith("file:"))
          : [];
      if (defaultOpen && existingOpen.length === 0 && existingPending.length === 0 && allFiles.length > 0) {
        const target = allFiles.includes(defaultOpen) ? defaultOpen : allFiles[0];
        await openFile(target);
      }
      return;
    }

    const cur = activeGroup();
    if (cur && !cur.activeTab && allFiles.length > 0 && defaultOpen) {
      const target = allFiles.includes(defaultOpen) ? defaultOpen : allFiles[0];
      await openFile(target);
    }
  }

  async function revealLocation(filePath, lineNumber = 1, colNumber = 1) {
    const clean = normalizeRelPath(filePath);
    if (!clean) return;
    expandAncestors(clean);
    await openFile(clean, {
      groupId: activeGroupId,
      focus: true,
      line: lineNumber || 1,
      col: colNumber || 1,
    });
  }

  function setLspExtensionFactory(factory) {
    lspExtensionFactory = factory || null;
    forEachViewEntry((_key, ref) => {
      if (ref.view && ref.lspCompartment) {
        const exts = lspExtensionFactory ? lspExtensionFactory(ref.path) : [];
        ref.view.dispatch({ effects: ref.lspCompartment.reconfigure(exts) });
      }
    });
  }

  function setFileStatusSlot(rawPath, nodeOrFactory) {
    const path = normalizeRelPath(rawPath);
    if (!path) return;
    if (nodeOrFactory == null) {
      customStatusSlots.delete(path);
    } else {
      customStatusSlots.set(path, nodeOrFactory);
    }
    const paneRef = dockPanes.get(filePanelId(path));
    if (paneRef) populateExtraStatusSlot(paneRef);
  }

  function getStatusSlotEl(rawPath) {
    const path = normalizeRelPath(rawPath);
    return dockPanes.get(filePanelId(path))?.extraSlotEl || null;
  }

  function refreshStatusSlot(rawPath) {
    const path = normalizeRelPath(rawPath);
    const paneRef = dockPanes.get(filePanelId(path));
    if (paneRef) populateExtraStatusSlot(paneRef);
  }

  function clearCache() {
    cacheGen += 1;
    loadPromises.clear();
    closeContextMenu({ restoreFocus: false });
    hideDropOverlay();
    inlineEdit = null;
    if (activeSplitterCleanup) activeSplitterCleanup();

    if (useDockMode) {
      for (const pid of Array.from(dockPanes.keys())) {
        dock.closeDynamicPanel(pid, { destroy: true, force: true });
      }
      dockPanes.clear();
      activeFilePath = null;
    } else {
      for (const [, ref] of groupViews.entries()) {
        if (ref.view) ref.view.destroy();
      }
      groupViews.clear();
      groups = [{ id: `g${nextGroupSeq++}`, flex: 1, tabs: [], activeTab: null }];
      activeGroupId = groups[0].id;
    }

    docs.clear();
    codeSyncConflicts.clearAllConflicts();
    renderAll();
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    closeContextMenu({ restoreFocus: false });
    hideDropOverlay();
    if (activeSplitterCleanup) activeSplitterCleanup();

    if (treeEl) {
      treeEl.removeEventListener("dragenter", onTreeDragEnter);
      treeEl.removeEventListener("dragover", onTreeDragOver);
      treeEl.removeEventListener("dragleave", onTreeDragLeave);
      treeEl.removeEventListener("drop", onTreeDrop);
      treeEl.removeEventListener("contextmenu", onTreeBackgroundContextMenu);
    }
    winObj?.removeEventListener("dragend", onWindowDragEnd);
    winObj?.removeEventListener("drop", onWindowDragEnd);

    if (dropOverlayEl && dropOverlayEl.parentNode) {
      dropOverlayEl.remove();
    }
    dropOverlayEl = null;
    dropTargetPillEl = null;

    for (const paneRef of dockPanes.values()) {
      if (paneRef.view) paneRef.view.destroy();
    }
    dockPanes.clear();
    for (const ref of groupViews.values()) {
      if (ref.view) ref.view.destroy();
    }
    groupViews.clear();
    docs.clear();
    codeSyncConflicts.clearAllConflicts();
  }

  return {
    setFiles,
    openFile,
    closeFile,
    restoreFilePanel,
    revealLocation,
    saveActive: () => savePath(getActiveFile()),
    savePath,
    syncExternalFile,
    closeStaleNonTextPath,
    showCodeSyncConflictBanner,
    resolveCodeSyncConflict,
    getActiveFile,
    getAllFiles: () => allFiles.slice(),
    getDirtyFiles: () =>
      Array.from(docs.entries())
        .filter(([, d]) => !d.loading && Boolean(d.dirty))
        .map(([path]) => path),
    getOpenDocs: () =>
      Array.from(docs.entries())
        .filter(([, d]) => !d.loading)
        .map(([path, d]) => ({ path, content: getDocText(path, d), dirty: Boolean(d.dirty) })),
    getViewsForPath: (relPath) => {
      const clean = normalizeRelPath(relPath);
      const out = [];
      forEachViewEntry((_key, ref) => {
        if (ref.path === clean && ref.view) out.push(ref.view);
      });
      return out;
    },
    setLspExtensionFactory,
    setFileStatusSlot,
    getStatusSlotEl,
    refreshStatusSlot,
    getCodeFontSize: () => codeFontSize,
    setCodeFontSize: (size) => applyCodeFontSize(size),
    stepCodeFontSize: (delta) => applyCodeFontSize(stepCodeFontSize(codeFontSize, delta)),
    resetCodeFontSize: () => applyCodeFontSize(DEFAULT_CODE_FONT_SIZE),
    collapseAll,
    expandAll,
    setEmptyDirs,
    getEmptyDirs: () => Array.from(emptyDirs),
    handleRenamedPath,
    handleDeletedPath,
    startInlineRename,
    startInlineCreate,
    closeContextMenu,
    clearCache,
    destroy,
  };
}
