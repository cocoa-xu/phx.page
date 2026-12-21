// ============================================================================
// Dockable Panel & Split Layout Engine (VS Code / Dockview-grade, Zero-Dep)
//
// Features:
//   - Serializable binary split tree with strictly clamped proportional ratios
//     ([0.15, 0.85]) so viewport resizes never collapse panes to 0px.
//   - Zero-reload iframe portal synchronization: fixed-mounted portal elements
//     (e.g. Live Preview :4000, LiveDebugger :4007) are NEVER reparented and
//     NEVER given display:none; they track lightweight .dock-portal-slot rects.
//   - Incremental DOM reconciliation + hidden .dock-park staging bin preserves
//     CodeMirror instances, scroll offsets, and focus on untouched panes.
//   - Pointer-Events drag-and-drop tab docking (works cleanly over iframes via
//     body.resizing shielding) with 5 drop zones (center/left/right/top/bottom)
//     and same-leaf tab reordering.
//   - Draggable hairline splitters with pointer capture, double-click 50/50
//     reset, and keyboard arrow support.
//   - Non-destructive leaf maximize / restore preserving exact split ratios.
//   - Schema-versioned localStorage persistence (v: 1) with strict recursive
//     validation & sanitization (zero cookies, zero tracking).
//   - 100% safe DOM node construction (zero HTML string injection sinks).
// ============================================================================

export const SCHEMA_VERSION = 1;
export const DEFAULT_DOCK_STORAGE_KEY = "phx_poc_dock_layout_v3";
export const DEFAULT_DYNAMIC_PREFIXES = ["file:", "term:"];
export const MIN_SPLIT_RATIO = 0.15;
export const MAX_SPLIT_RATIO = 0.85;
export const MIN_SIDEBAR_RATIO = 0.10;
export const MAX_SIDEBAR_RATIO = 0.35;
export const DEFAULT_SIDEBAR_RATIO = 0.17;
export const MIN_MOBILE_SPLIT_RATIO = 0.22;
export const MAX_MOBILE_SPLIT_RATIO = 0.78;
export const DEFAULT_MOBILE_SPLIT_RATIO = 0.48;
export const MAX_TREE_DEPTH = 12;

const DRAG_THRESHOLD_PX = 5;
const SVG_NS = "http://www.w3.org/2000/svg";
const VALID_DIRS = new Set(["row", "col"]);
const VALID_DROP_ZONES = new Set(["center", "left", "right", "top", "bottom"]);
const SPLIT_ZONES = new Set(["left", "right", "top", "bottom"]);

// ============================================================================
// Safe DOM & Icon Helpers
// ============================================================================

function svgEl(doc, tag, attrs = {}) {
  const node = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function buildCloseIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 12 12",
    width: 10,
    height: 10,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.35,
    "stroke-linecap": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M3 3l6 6M9 3l-6 6" }));
  return svg;
}

function buildMaximizeIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: 12,
    height: 12,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.55,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M9.75 2.75h3.5v3.5M6.25 13.25h-3.5v-3.5M13.25 2.75L9.25 6.75M2.75 13.25l4-4" }));
  return svg;
}

function buildRestoreIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: 12,
    height: 12,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.55,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M9.5 6.5H13M9.5 6.5V3M6.5 9.5H3M6.5 9.5V13M13.25 2.75l-3.75 3.75M2.75 13.25l3.75-3.75" }));
  return svg;
}

function buildPlusIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 12 12",
    width: 11,
    height: 11,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.55,
    "stroke-linecap": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M6 2.25v7.5M2.25 6h7.5" }));
  return svg;
}

function buildTerminalIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: 12,
    height: 12,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.5,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "rect", { x: 1.75, y: 2.75, width: 12.5, height: 10.5, rx: 2 }));
  svg.appendChild(svgEl(doc, "path", { d: "M4.5 6.25L7 8.25L4.5 10.25M8.25 10.25h3" }));
  return svg;
}

function buildFileIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: 12,
    height: 12,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.45,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M4 2.25h5.25L12.5 5.5v8.25a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z" }));
  svg.appendChild(svgEl(doc, "path", { d: "M9 2.25V5.75h3.5" }));
  return svg;
}

function buildFilesDrawerIcon(doc) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: 13,
    height: 13,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.5,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M2.25 4.75A1.5 1.5 0 0 1 3.75 3.25h2.7l1.35 1.5h4.45a1.5 1.5 0 0 1 1.5 1.5v5a1.5 1.5 0 0 1-1.5 1.5h-8.5a1.5 1.5 0 0 1-1.5-1.5v-6.5z" }));
  return svg;
}

function buildMobileChevronIcon(doc, dir = "down", size = 15) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.65,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  let d = "M4 6l4 4 4-4";
  if (dir === "up") d = "M4 10l4-4 4 4";
  else if (dir === "left") d = "M10 4L6 8l4 4";
  else if (dir === "right") d = "M6 4l4 4-4 4";
  svg.appendChild(svgEl(doc, "path", { d }));
  return svg;
}

function buildMobileSwapIcon(doc, direction = "vertical", size = 15) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.55,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  if (direction === "horizontal") {
    svg.appendChild(svgEl(doc, "path", { d: "M3 5.5h9.75M10.25 3l2.5 2.5-2.5 2.5" }));
    svg.appendChild(svgEl(doc, "path", { d: "M13 10.5H3.25M5.75 8L3.25 10.5L5.75 13" }));
  } else {
    svg.appendChild(svgEl(doc, "path", { d: "M5.5 13V3.25M3 5.75L5.5 3.25L8 5.75" }));
    svg.appendChild(svgEl(doc, "path", { d: "M10.5 3v9.75M8 10.25l2.5 2.5 2.5-2.5" }));
  }
  return svg;
}

function buildMobileCloseIcon(doc, size = 15) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.6,
    "stroke-linecap": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M4.25 4.25l7.5 7.5M11.75 4.25l-7.5 7.5" }));
  return svg;
}

function buildMobilePlusIcon(doc, size = 15) {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 16 16",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.65,
    "stroke-linecap": "round",
    "aria-hidden": "true",
  });
  svg.appendChild(svgEl(doc, "path", { d: "M8 3.25v9.5M3.25 8h9.5" }));
  return svg;
}

function resolveTabIconNode(doc, iconSpec) {
  if (!iconSpec) return null;
  if (typeof iconSpec === "function") {
    return iconSpec(doc) || null;
  }
  if (typeof iconSpec === "string") {
    if (iconSpec === "terminal") return buildTerminalIcon(doc);
    if (iconSpec === "file") return buildFileIcon(doc);
    const span = doc.createElement("span");
    span.textContent = iconSpec;
    return span;
  }
  if (typeof iconSpec.cloneNode === "function") {
    return iconSpec.cloneNode(true);
  }
  return null;
}

const BASE_CSS = `
.dock-root {
  position: relative;
  display: flex;
  flex-direction: column;
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--bg-0, #050507);
}
.dock-tree {
  display: flex;
  flex: 1 1 auto;
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
.dock-park {
  display: none !important;
}
.dock-maximize-layer {
  position: absolute;
  inset: 0;
  z-index: 15;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  background: var(--bg-0, #050507);
}
.dock-mobile-split-layer {
  position: absolute;
  inset: 0;
  z-index: 15;
  display: flex;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--bg-0, #050507);
}
.dock-mobile-split-layer.dock-mobile-split-vertical {
  flex-direction: column;
}
.dock-mobile-split-layer.dock-mobile-split-horizontal {
  flex-direction: row;
}
.dock-mobile-split-pane {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
.dock-mobile-split-pane.dock-hidden,
.dock-mobile-splitter.dock-hidden,
.dock-mobile-collapsed-bar.dock-hidden,
.dock-mobile-pane-tools.dock-hidden,
.dock-mobile-pane-new-term-btn.dock-hidden,
.dock-mobile-pane-action-btn.dock-hidden {
  display: none !important;
}
.dock-mobile-pane-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 5px;
  height: 30px;
  flex: 0 0 30px;
  padding: 0 5px 0 6px;
  background: var(--bg-1, #0b0b0e);
  border-bottom: 1px solid var(--border, rgba(255, 255, 255, 0.08));
  user-select: none;
  min-width: 0;
  overflow: hidden;
}
.dock-mobile-pane-left {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
  flex: 0 1 auto;
  overflow: hidden;
}
.dock-mobile-pane-picker {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border: 1px solid var(--border, rgba(255, 255, 255, 0.1));
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.045);
  color: var(--text-dim, #9c9ca6);
  font-family: inherit;
  font-size: 12px;
  font-weight: 500;
  white-space: nowrap;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
  cursor: pointer;
  touch-action: manipulation;
  transition: background-color 110ms ease, border-color 110ms ease, color 110ms ease;
}
.dock-mobile-pane-picker.focused {
  border-color: rgba(82, 168, 255, 0.44);
  background: rgba(82, 168, 255, 0.12);
  color: var(--text, #ededf0);
}
.dock-mobile-pane-focus-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--accent, #52a8ff);
  opacity: 0.28;
  transition: opacity 110ms ease, box-shadow 110ms ease;
}
.dock-mobile-pane-picker.focused .dock-mobile-pane-focus-dot {
  opacity: 1;
  box-shadow: 0 0 6px rgba(82, 168, 255, 0.55);
}
.dock-mobile-pane-picker-label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.dock-mobile-pane-picker-chevron {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  opacity: 0.72;
}
.dock-mobile-pane-new-term-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 22px;
  min-width: 24px;
  flex: 0 0 auto;
  padding: 0;
  border: 1px solid var(--border, rgba(255, 255, 255, 0.1));
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.045);
  color: var(--text-dim, #9c9ca6);
  cursor: pointer;
  touch-action: manipulation;
}
.dock-mobile-pane-tools {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  gap: 4px;
  flex: 1 1 0%;
  min-width: 0;
  overflow-x: auto;
  overflow-y: hidden;
  scrollbar-width: none;
  touch-action: pan-x;
}
.dock-mobile-pane-tools > * {
  margin-left: auto;
  flex: 0 0 auto;
}
.dock-mobile-pane-tools::-webkit-scrollbar {
  display: none;
}
.dock-mobile-pane-actions {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  flex: 0 0 auto;
}
.dock-mobile-pane-action-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 26px;
  width: 26px;
  height: 24px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 6px;
  background: transparent;
  color: var(--text-dim, #9c9ca6);
  cursor: pointer;
  touch-action: manipulation;
  transition: background-color 110ms ease, color 110ms ease;
}
.dock-mobile-pane-action-btn:hover,
.dock-mobile-pane-action-btn:active {
  background: rgba(255, 255, 255, 0.08);
  color: var(--text, #ededf0);
}
.dock-mobile-collapsed-bar {
  display: flex;
  align-items: center;
  background: var(--bg-1, #0b0b0e);
  color: var(--text, #ededf0);
  user-select: none;
  overflow: hidden;
  min-width: 0;
  min-height: 0;
}
.dock-mobile-collapsed-vertical {
  flex: 0 0 34px;
  height: 34px;
  width: 100%;
  flex-direction: row;
  padding: 0 4px 0 8px;
}
.dock-mobile-collapsed-vertical.dock-mobile-collapsed-primary {
  border-bottom: 1px solid var(--border, rgba(255, 255, 255, 0.08));
}
.dock-mobile-collapsed-vertical.dock-mobile-collapsed-secondary {
  border-top: 1px solid var(--border, rgba(255, 255, 255, 0.08));
}
.dock-mobile-collapsed-horizontal {
  flex: 0 0 34px;
  width: 34px;
  height: 100%;
  flex-direction: column;
  padding: 6px 0 4px;
}
.dock-mobile-collapsed-horizontal.dock-mobile-collapsed-primary {
  border-right: 1px solid var(--border, rgba(255, 255, 255, 0.08));
}
.dock-mobile-collapsed-horizontal.dock-mobile-collapsed-secondary {
  border-left: 1px solid var(--border, rgba(255, 255, 255, 0.08));
}
.dock-mobile-collapsed-expand {
  display: flex;
  align-items: center;
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  gap: 8px;
  padding: 0 6px;
  border: none;
  background: transparent;
  color: inherit;
  font-family: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  touch-action: manipulation;
}
.dock-mobile-collapsed-vertical .dock-mobile-collapsed-expand {
  height: 100%;
  flex-direction: row;
}
.dock-mobile-collapsed-horizontal .dock-mobile-collapsed-expand {
  width: 100%;
  flex-direction: column;
  justify-content: flex-start;
  padding: 4px 0;
}
.dock-mobile-collapsed-chevron {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  color: var(--text-dim, #9c9ca6);
}
.dock-mobile-collapsed-label {
  min-width: 0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.dock-mobile-collapsed-horizontal .dock-mobile-collapsed-label {
  display: block;
  flex: 0 1 auto;
  min-height: 0;
  max-height: 100%;
  line-height: 1;
  writing-mode: vertical-rl;
  text-orientation: mixed;
  margin: auto 0;
}
.dock-mobile-collapsed-hint {
  flex: 0 0 auto;
  margin-left: auto;
  font-size: 11.5px;
  font-weight: 400;
  color: var(--text-muted, #666672);
  white-space: nowrap;
}
.dock-mobile-collapsed-horizontal .dock-mobile-collapsed-hint {
  display: none;
}
.dock-mobile-collapsed-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 28px;
  width: 28px;
  height: 28px;
  min-width: 28px;
  min-height: 28px;
  padding: 0;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: var(--text-dim, #9c9ca6);
  font-size: 12px;
  cursor: pointer;
  touch-action: manipulation;
}
.dock-mobile-collapsed-close:hover,
.dock-mobile-collapsed-close:active {
  background: rgba(255, 255, 255, 0.08);
  color: var(--text, #ededf0);
}
.dock-mobile-splitter {
  position: relative;
  flex: 0 0 16px;
  min-width: 16px;
  min-height: 16px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--bg-1, #0b0b0e);
  z-index: 8;
  touch-action: none;
  user-select: none;
  outline: none;
}
.dock-mobile-splitter-vertical {
  width: 100%;
  height: 16px;
  cursor: row-resize;
  border-top: 1px solid var(--border, rgba(255, 255, 255, 0.08));
  border-bottom: 1px solid var(--border, rgba(255, 255, 255, 0.08));
}
.dock-mobile-splitter-horizontal {
  width: 16px;
  height: 100%;
  cursor: col-resize;
  border-left: 1px solid var(--border, rgba(255, 255, 255, 0.08));
  border-right: 1px solid var(--border, rgba(255, 255, 255, 0.08));
}
.dock-mobile-splitter-pill {
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.28);
  pointer-events: none;
  transition: background-color 120ms ease;
}
.dock-mobile-splitter-vertical .dock-mobile-splitter-pill {
  width: 32px;
  height: 3px;
}
.dock-mobile-splitter-horizontal .dock-mobile-splitter-pill {
  width: 3px;
  height: 32px;
}
.dock-mobile-splitter:hover .dock-mobile-splitter-pill,
.dock-mobile-splitter:focus-visible .dock-mobile-splitter-pill,
.dock-mobile-splitter.dragging .dock-mobile-splitter-pill {
  background: var(--accent, #52a8ff);
}
.dock-leaf-files-btn {
  display: none;
  align-items: center;
  gap: 5px;
  align-self: center;
  height: 32px;
  margin: 0 6px 0 8px;
  padding: 0 10px;
  border: 1px solid var(--border, rgba(255, 255, 255, 0.1));
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.045);
  color: var(--text-dim, #9c9ca6);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
  flex: 0 0 auto;
  cursor: pointer;
  touch-action: manipulation;
  transition: background-color 110ms ease, border-color 110ms ease, color 110ms ease;
}
.dock-leaf-files-btn:active,
.dock-leaf-files-btn:hover {
  background: rgba(255, 255, 255, 0.09);
  border-color: var(--border-hi, rgba(255, 255, 255, 0.16));
  color: var(--text, #ededf0);
}
.dock-leaf-files-btn.dock-hidden {
  display: none !important;
}
.dock-maximize-layer.dock-hidden,
.dock-mobile-split-layer.dock-hidden,
.dock-tree.dock-hidden {
  display: none !important;
}
.dock-split {
  display: flex;
  flex: 1 1 auto;
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
.dock-split-row {
  flex-direction: row;
}
.dock-split-col {
  flex-direction: column;
}
.dock-split-child {
  display: flex;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
.dock-splitter {
  position: relative;
  flex: 0 0 1px;
  background: var(--border, rgba(255, 255, 255, 0.08));
  z-index: 6;
  transition: background-color 120ms ease;
  touch-action: none;
  outline: none;
}
.dock-splitter::before {
  content: "";
  position: absolute;
  z-index: 1;
}
.dock-splitter-row {
  cursor: col-resize;
}
.dock-splitter-row::before {
  top: 0;
  bottom: 0;
  left: -3px;
  right: -3px;
}
.dock-splitter-col {
  cursor: row-resize;
}
.dock-splitter-col::before {
  left: 0;
  right: 0;
  top: -3px;
  bottom: -3px;
}
.dock-splitter:hover,
.dock-splitter:focus-visible,
.dock-splitter.dragging {
  background: var(--accent, #52a8ff);
}
.dock-leaf {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--bg-1, #0b0b0e);
}
.dock-leaf-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  height: 32px;
  flex: 0 0 32px;
  padding: 0 6px 0 0;
  background: var(--bg-1, #0b0b0e);
  border-bottom: 1px solid var(--border, rgba(255, 255, 255, 0.08));
  user-select: none;
  min-width: 0;
  overflow: hidden;
}
.dock-tabs {
  display: flex;
  align-items: stretch;
  gap: 0;
  flex: 1 1 auto;
  min-width: 0;
  height: 100%;
  overflow-x: auto;
  overflow-y: hidden;
  overscroll-behavior-x: none;
  scrollbar-width: none;
}
.dock-tabs::-webkit-scrollbar {
  display: none;
}
.dock-tab {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 100%;
  padding: 0 6px 0 10px;
  border: none;
  border-right: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.05));
  border-radius: 0;
  background: transparent;
  color: var(--text-muted, #666672);
  font-size: 11.5px;
  font-weight: 500;
  letter-spacing: -0.005em;
  white-space: nowrap;
  cursor: pointer;
  flex: 0 2 auto;
  min-width: min(60px, 100%);
  max-width: 100%;
  overflow: hidden;
  transition: background-color 110ms ease, color 110ms ease, opacity 110ms ease;
  touch-action: none;
}
.dock-tab.dock-tab-no-close {
  padding: 0 10px;
  min-width: min(44px, 100%);
}
.dock-tab:hover {
  color: var(--text-dim, #9c9ca6);
  background: rgba(255, 255, 255, 0.025);
}
.dock-tab.active {
  flex: 0 1 auto;
  color: var(--text, #ededf0);
  background: var(--bg-0, #050507);
  border-right-color: var(--border, rgba(255, 255, 255, 0.08));
  box-shadow: inset 0 1.5px 0 var(--border-hi, rgba(255, 255, 255, 0.28));
}
.dock-tab.dock-tab-dragging {
  opacity: 0.42;
}
.dock-tab-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  color: var(--text-dim, #9c9ca6);
}
.dock-tab.active .dock-tab-icon {
  color: var(--text, #ededf0);
}
.dock-tab-title {
  line-height: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
  flex: 1 1 auto;
}
.dock-tab-badge {
  flex: 0 0 auto;
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 10px;
  color: var(--text-muted, #666672);
  padding: 1px 4px;
  border-radius: 4px;
  background: rgba(255, 255, 255, 0.04);
}
.dock-tab.active .dock-tab-badge {
  color: var(--text-dim, #9c9ca6);
}
.dock-tab-dirty-dot {
  display: none;
  flex: 0 0 auto;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent, #52a8ff);
  margin: 0 1px;
}
.dock-tab.dock-tab-dirty .dock-tab-dirty-dot {
  display: inline-block;
}
.dock-tab-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  width: 16px;
  height: 16px;
  margin: 0;
  padding: 0;
  border: none;
  border-radius: 4px;
  background: transparent;
  color: var(--text-muted, #666672);
  cursor: pointer;
  opacity: 0;
  transition: opacity 100ms ease, background-color 100ms ease, color 100ms ease;
}
.dock-tab.active .dock-tab-close {
  opacity: 0.48;
}
.dock-tab:hover .dock-tab-close,
.dock-tab:focus-within .dock-tab-close,
.dock-tab-close:focus-visible {
  opacity: 0.85;
}
.dock-tab-close:hover {
  opacity: 1 !important;
  background: rgba(255, 255, 255, 0.1);
  color: var(--text, #ededf0);
}
.dock-tab-close.dock-hidden {
  display: none !important;
}
.dock-tab-ctx-menu {
  position: fixed;
  top: 0;
  left: 0;
  z-index: 360;
  min-width: 184px;
  max-width: 240px;
  padding: 4px;
  background: var(--popover-bg, rgba(16, 16, 20, 0.94));
  -webkit-backdrop-filter: var(--popover-blur, blur(22px) saturate(1.6));
  backdrop-filter: var(--popover-blur, blur(22px) saturate(1.6));
  border: 1px solid var(--popover-border, rgba(255, 255, 255, 0.12));
  border-radius: var(--radius-md, 10px);
  box-shadow: var(--popover-shadow, 0 16px 40px rgba(0, 0, 0, 0.6));
  user-select: none;
}
.dock-tab-ctx-item {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 6px 10px;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: var(--text, #ededf0);
  font-family: inherit;
  font-size: 12px;
  text-align: left;
  cursor: pointer;
  outline: none;
  transition: background-color 90ms ease, color 90ms ease;
}
.dock-tab-ctx-item:hover:not(:disabled),
.dock-tab-ctx-item:focus-visible:not(:disabled) {
  background: rgba(255, 255, 255, 0.08);
  color: #ffffff;
}
.dock-tab-ctx-item:disabled {
  opacity: 0.36;
  cursor: default;
}
.dock-tab-ctx-sep {
  height: 1px;
  margin: 4px 6px;
  background: var(--border, rgba(255, 255, 255, 0.08));
}
.dock-leaf-actions {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  flex: 0 0 auto;
}
.dock-leaf-tools {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex: 0 0 auto;
}
.dock-leaf-max-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 6px;
  background: transparent;
  color: var(--text-dim, #9c9ca6);
  cursor: pointer;
  transition: background-color 110ms ease, color 110ms ease, border-color 110ms ease;
}
.dock-leaf-max-btn:hover {
  background: rgba(255, 255, 255, 0.07);
  color: var(--text, #ededf0);
}
.dock-leaf-max-btn.active {
  background: var(--accent-bg, rgba(82, 168, 255, 0.14));
  border-color: rgba(82, 168, 255, 0.35);
  color: var(--accent-hi, #7cc0ff);
}
.dock-leaf-new-term-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 6px;
  background: transparent;
  color: var(--text-dim, #9c9ca6);
  cursor: pointer;
  transition: background-color 110ms ease, color 110ms ease, border-color 110ms ease;
}
.dock-leaf-new-term-btn:hover {
  background: rgba(255, 255, 255, 0.07);
  color: var(--text, #ededf0);
}
.dock-leaf-new-term-btn.dock-hidden {
  display: none !important;
}
.dock-portal-host {
  position: absolute;
  inset: 0;
  pointer-events: none;
  z-index: 20;
  overflow: hidden;
}
.dock-portal-panel {
  position: absolute;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--bg-0, #050507);
}
.dock-pending-placeholder {
  flex: 1 1 auto;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  color: var(--text-muted, #666672);
  font-size: 12px;
  background: var(--bg-0, #050507);
  user-select: none;
}
.dock-leaf-body {
  position: relative;
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
.dock-leaf-body > * {
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
}
.dock-portal-slot {
  width: 100%;
  height: 100%;
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
  pointer-events: none;
}
.dock-drop-overlay {
  position: fixed;
  pointer-events: none;
  z-index: 9998;
  display: none;
  border-radius: 8px;
  background: rgba(82, 168, 255, 0.18);
  border: 1.5px solid rgba(82, 168, 255, 0.78);
  box-shadow: inset 0 0 0 1px rgba(124, 192, 255, 0.18), 0 8px 28px rgba(0, 0, 0, 0.35);
  transition: left 75ms cubic-bezier(0.2, 0.8, 0.2, 1),
              top 75ms cubic-bezier(0.2, 0.8, 0.2, 1),
              width 75ms cubic-bezier(0.2, 0.8, 0.2, 1),
              height 75ms cubic-bezier(0.2, 0.8, 0.2, 1);
}
.dock-drop-overlay.visible {
  display: block;
}
.dock-drop-overlay.dock-drop-tab-indicator {
  border-radius: 2px;
  background: var(--accent, #52a8ff);
  border: none;
  box-shadow: 0 0 8px rgba(82, 168, 255, 0.65);
}
.dock-drag-ghost {
  position: fixed;
  top: 0;
  left: 0;
  pointer-events: none;
  z-index: 9999;
  display: none;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 8px;
  background: rgba(20, 20, 26, 0.92);
  border: 1px solid rgba(82, 168, 255, 0.45);
  color: var(--text, #ededf0);
  font-size: 11.5px;
  font-weight: 500;
  box-shadow: 0 12px 30px rgba(0, 0, 0, 0.55);
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  white-space: nowrap;
}
.dock-drag-ghost.visible {
  display: inline-flex;
}
body.dock-dragging {
  cursor: grabbing !important;
  user-select: none;
}
body.dock-drag-pending iframe {
  pointer-events: none !important;
}
body.dock-dragging iframe {
  pointer-events: none !important;
}
body.resizing .dock-portal-panel,
body.dock-dragging .dock-portal-panel,
body.dock-drag-pending .dock-portal-panel {
  pointer-events: none !important;
}
`;

export function ensureDockStyles(doc = typeof document !== "undefined" ? document : null) {
  if (!doc || !doc.head || typeof doc.querySelector !== "function") return null;
  const existing = doc.querySelector("style[data-dock-layout-styles]");
  if (existing) return existing;
  const style = doc.createElement("style");
  style.setAttribute("data-dock-layout-styles", "1");
  style.textContent = BASE_CSS;
  // Prepend so app.css rules always win cleanly without !important
  if (doc.head.firstChild) {
    doc.head.insertBefore(style, doc.head.firstChild);
  } else {
    doc.head.appendChild(style);
  }
  return style;
}

// ============================================================================
// Pure Tree Model, Validation, Sanitization & Geometry
// ============================================================================

export function clampRatio(
  ratio,
  min = MIN_SPLIT_RATIO,
  max = MAX_SPLIT_RATIO,
  fallback = 0.5
) {
  if (typeof ratio !== "number" || !Number.isFinite(ratio)) return fallback;
  if (ratio < min) return min;
  if (ratio > max) return max;
  return ratio;
}

function isPlainObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isValidIdString(v) {
  return typeof v === "string" && v.length > 0 && v.length <= 512 && !/[\x00-\x1f\x7f]/.test(v);
}

function normalizeDynamicPrefixes(prefixes) {
  if (!Array.isArray(prefixes) || prefixes.length === 0) return null;
  const clean = prefixes.filter((p) => typeof p === "string" && p.length > 0);
  return clean.length > 0 ? clean : null;
}

function matchesDynamicPrefix(id, prefixes) {
  if (!prefixes || !isValidIdString(id)) return false;
  for (const prefix of prefixes) {
    if (id.length > prefix.length && id.startsWith(prefix)) return true;
  }
  return false;
}

function normalizeSplitDirToZone(dir) {
  if (typeof dir !== "string") return null;
  const d = dir.trim().toLowerCase();
  if (d === "right") return "right";
  if (d === "left") return "left";
  if (d === "down" || d === "bottom") return "bottom";
  if (d === "up" || d === "top") return "top";
  if (d === "center") return "center";
  return null;
}

function toValidPanelSet(validPanelIds) {
  if (!validPanelIds) return null;
  if (validPanelIds instanceof Set) return validPanelIds;
  if (Array.isArray(validPanelIds)) return new Set(validPanelIds);
  if (isPlainObject(validPanelIds)) return new Set(Object.keys(validPanelIds));
  return null;
}

/**
 * Default workbench layout:
 *   Left column (0.48): vertical split (0.62) -> top ["editor"], bottom ["agent"]
 *   Right column (0.52): leaf ["preview", "debugger", "logs"] (active "preview")
 */
export function createDefaultLayout() {
  return {
    type: "split",
    id: "root",
    dir: "row",
    ratio: 0.48,
    first: {
      type: "split",
      id: "left-col",
      dir: "col",
      ratio: 0.62,
      first: {
        type: "leaf",
        id: "leaf-editor",
        tabs: ["editor"],
        activeTab: "editor",
      },
      second: {
        type: "leaf",
        id: "leaf-agent",
        tabs: ["agent"],
        activeTab: "agent",
      },
    },
    second: {
      type: "leaf",
      id: "leaf-stage",
      tabs: ["preview", "debugger", "logs"],
      activeTab: "preview",
    },
  };
}

export function cloneTree(node) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") {
    return {
      type: "leaf",
      id: String(node.id),
      tabs: Array.isArray(node.tabs) ? node.tabs.slice() : [],
      activeTab: typeof node.activeTab === "string" ? node.activeTab : "",
    };
  }
  if (node.type === "split") {
    return {
      type: "split",
      id: String(node.id),
      dir: node.dir === "col" ? "col" : "row",
      ratio: clampRatio(node.ratio),
      first: cloneTree(node.first),
      second: cloneTree(node.second),
    };
  }
  return null;
}

export function collectPanelIds(node, out = []) {
  if (!isPlainObject(node)) return out;
  if (node.type === "leaf") {
    if (Array.isArray(node.tabs)) {
      for (const id of node.tabs) out.push(id);
    }
    return out;
  }
  if (node.type === "split") {
    collectPanelIds(node.first, out);
    collectPanelIds(node.second, out);
  }
  return out;
}

export function collectNodeIds(node, out = new Set()) {
  if (!isPlainObject(node)) return out;
  if (isValidIdString(node.id)) out.add(node.id);
  if (node.type === "split") {
    collectNodeIds(node.first, out);
    collectNodeIds(node.second, out);
  }
  return out;
}

function makeUniqueNodeId(prefix, usedIds) {
  let n = 1;
  while (usedIds.has(`${prefix}-${n}`)) n += 1;
  const id = `${prefix}-${n}`;
  usedIds.add(id);
  return id;
}

export function findLeafById(node, leafId) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") return node.id === leafId ? node : null;
  if (node.type === "split") {
    return findLeafById(node.first, leafId) || findLeafById(node.second, leafId);
  }
  return null;
}

export function findLeafByPanel(node, panelId) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") {
    return Array.isArray(node.tabs) && node.tabs.includes(panelId) ? node : null;
  }
  if (node.type === "split") {
    return findLeafByPanel(node.first, panelId) || findLeafByPanel(node.second, panelId);
  }
  return null;
}

export function findSplitById(node, splitId) {
  if (!isPlainObject(node) || node.type !== "split") return null;
  if (node.id === splitId) return node;
  return findSplitById(node.first, splitId) || findSplitById(node.second, splitId);
}

export function findFirstLeaf(node) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") return node;
  if (node.type === "split") return findFirstLeaf(node.first) || findFirstLeaf(node.second);
  return null;
}

export function findFirstLeafMatching(node, predicate) {
  if (!isPlainObject(node) || typeof predicate !== "function") return null;
  if (node.type === "leaf") return predicate(node) ? node : null;
  if (node.type === "split") {
    return (
      findFirstLeafMatching(node.first, predicate) ||
      findFirstLeafMatching(node.second, predicate)
    );
  }
  return null;
}

/**
 * Atomically swaps oldId -> newId across all leaves (tabs + activeTab) in a tree.
 */
export function renamePanelInTree(node, oldId, newId) {
  if (!isPlainObject(node) || !isValidIdString(oldId) || !isValidIdString(newId) || oldId === newId) {
    return { tree: node, changed: false };
  }
  if (findLeafByPanel(node, newId)) {
    return { tree: node, changed: false };
  }
  let changed = false;

  function walk(cur) {
    if (!isPlainObject(cur)) return cur;
    if (cur.type === "leaf") {
      if (!Array.isArray(cur.tabs) || !cur.tabs.includes(oldId)) return cur;
      changed = true;
      const nextTabs = cur.tabs.map((t) => (t === oldId ? newId : t));
      const nextActive = cur.activeTab === oldId ? newId : cur.activeTab;
      return { ...cur, tabs: nextTabs, activeTab: nextActive };
    }
    if (cur.type === "split") {
      const nextFirst = walk(cur.first);
      const nextSecond = walk(cur.second);
      if (nextFirst === cur.first && nextSecond === cur.second) return cur;
      return { ...cur, first: nextFirst, second: nextSecond };
    }
    return cur;
  }

  const nextTree = walk(node);
  return { tree: nextTree, changed };
}

export function getTreeDepth(node, depth = 0) {
  if (!isPlainObject(node)) return depth;
  if (depth > MAX_TREE_DEPTH + 1) return depth;
  if (node.type === "leaf") return depth;
  if (node.type === "split") {
    return Math.max(
      getTreeDepth(node.first, depth + 1),
      getTreeDepth(node.second, depth + 1)
    );
  }
  return depth;
}

/**
 * Strict validator: checks every structural and semantic invariant without mutating.
 */
export function validateTree(node, validPanelIds = null, { allowDynamicPrefixes = null } = {}) {
  const errors = [];
  const validSet = toValidPanelSet(validPanelIds);
  const dynPrefixes = normalizeDynamicPrefixes(allowDynamicPrefixes);
  const seenPanels = new Set();
  const seenNodeIds = new Set();

  function walk(cur, depth) {
    if (depth > MAX_TREE_DEPTH) {
      errors.push(`Exceeded max tree depth (${MAX_TREE_DEPTH})`);
      return;
    }
    if (!isPlainObject(cur)) {
      errors.push("Node must be a plain object");
      return;
    }
    if (!isValidIdString(cur.id)) {
      errors.push("Node missing valid id");
    } else if (seenNodeIds.has(cur.id)) {
      errors.push(`Duplicate node id: ${cur.id}`);
    } else {
      seenNodeIds.add(cur.id);
    }

    if (cur.type === "leaf") {
      if (!Array.isArray(cur.tabs) || cur.tabs.length === 0) {
        errors.push(`Leaf ${cur.id || "?"} has empty or invalid tabs`);
        return;
      }
      for (const tabId of cur.tabs) {
        if (!isValidIdString(tabId)) {
          errors.push(`Invalid tab id in leaf ${cur.id || "?"}`);
          continue;
        }
        if (validSet && !validSet.has(tabId) && !matchesDynamicPrefix(tabId, dynPrefixes)) {
          errors.push(`Unknown panel id: ${tabId}`);
        }
        if (seenPanels.has(tabId)) {
          errors.push(`Duplicate panel id: ${tabId}`);
        } else {
          seenPanels.add(tabId);
        }
      }
      if (typeof cur.activeTab !== "string" || !cur.tabs.includes(cur.activeTab)) {
        errors.push(`Leaf ${cur.id || "?"} activeTab not in tabs`);
      }
      return;
    }

    if (cur.type === "split") {
      if (!VALID_DIRS.has(cur.dir)) {
        errors.push(`Split ${cur.id || "?"} has invalid dir`);
      }
      if (
        typeof cur.ratio !== "number" ||
        !Number.isFinite(cur.ratio) ||
        cur.ratio < MIN_SPLIT_RATIO ||
        cur.ratio > MAX_SPLIT_RATIO
      ) {
        errors.push(`Split ${cur.id || "?"} has out-of-range or invalid ratio`);
      }
      walk(cur.first, depth + 1);
      walk(cur.second, depth + 1);
      return;
    }

    errors.push(`Unknown node type: ${String(cur.type)}`);
  }

  walk(node, 0);
  if (seenPanels.size === 0) {
    errors.push("Tree contains no open panels");
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Recursive sanitizer & normalizer:
 *   - Rejects non-objects, corrupt node types/dirs, excessive depth (> 12), and
 *     trees that end up with zero valid panels (returns null).
 *   - Strips unknown panel IDs (when validPanelIds is provided) and deduplicates
 *     repeated panel IDs.
 *   - Collapses empty leaves cleanly so splits never contain empty children.
 *   - Rejects non-finite split ratios or clamps finite ratios into [0.15, 0.85].
 *   - Guarantees unique node IDs and valid activeTab on every leaf.
 */
export function sanitizeTree(
  rawNode,
  validPanelIds = null,
  { rejectInvalidRatio = false, allowDynamicPrefixes = null } = {}
) {
  const validSet = toValidPanelSet(validPanelIds);
  const dynPrefixes = normalizeDynamicPrefixes(allowDynamicPrefixes);
  const seenPanels = new Set();
  const seenNodeIds = new Set();
  let aborted = false;

  function cleanNodeId(rawId, prefix) {
    if (isValidIdString(rawId) && !seenNodeIds.has(rawId)) {
      seenNodeIds.add(rawId);
      return rawId;
    }
    return makeUniqueNodeId(prefix, seenNodeIds);
  }

  function walk(cur, depth) {
    if (aborted) return null;
    if (depth > MAX_TREE_DEPTH) {
      aborted = true;
      return null;
    }
    if (!isPlainObject(cur)) return null;

    if (cur.type === "leaf") {
      if (!Array.isArray(cur.tabs)) return null;
      const tabs = [];
      for (const rawId of cur.tabs) {
        if (!isValidIdString(rawId)) continue;
        if (validSet && !validSet.has(rawId) && !matchesDynamicPrefix(rawId, dynPrefixes)) continue;
        if (seenPanels.has(rawId)) continue;
        seenPanels.add(rawId);
        tabs.push(rawId);
      }
      if (tabs.length === 0) return null;
      const activeTab =
        typeof cur.activeTab === "string" && tabs.includes(cur.activeTab)
          ? cur.activeTab
          : tabs[0];
      return {
        type: "leaf",
        id: cleanNodeId(cur.id, "leaf"),
        tabs,
        activeTab,
      };
    }

    if (cur.type === "split") {
      if (!VALID_DIRS.has(cur.dir)) {
        aborted = true;
        return null;
      }
      const ratioFinite = typeof cur.ratio === "number" && Number.isFinite(cur.ratio);
      if (!ratioFinite && rejectInvalidRatio) {
        aborted = true;
        return null;
      }
      const ratio = clampRatio(cur.ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
      const id = cleanNodeId(cur.id, "split");
      const first = walk(cur.first, depth + 1);
      const second = walk(cur.second, depth + 1);
      if (aborted) return null;
      if (!first && !second) return null;
      if (!first) return second;
      if (!second) return first;
      return {
        type: "split",
        id,
        dir: cur.dir,
        ratio,
        first,
        second,
      };
    }

    aborted = true;
    return null;
  }

  const result = walk(rawNode, 0);
  if (aborted || !result) return null;
  return result;
}

/**
 * Computes which of the 5 VS Code drop zones a cursor falls into inside a leaf body rect:
 *   - Center 40% x 40% ([0.30, 0.70] x [0.30, 0.70]) -> "center"
 *   - Outer 30% edges (corners disambiguated by nearest edge) -> "left" | "right" | "top" | "bottom"
 */
export function computeDropZone(rect, clientX, clientY) {
  if (!rect || rect.width <= 0 || rect.height <= 0) return null;
  const rx = (clientX - rect.left) / rect.width;
  const ry = (clientY - rect.top) / rect.height;
  if (rx < 0 || rx > 1 || ry < 0 || ry > 1) return null;

  if (rx >= 0.30 && rx <= 0.70 && ry >= 0.30 && ry <= 0.70) {
    return "center";
  }

  const dLeft = rx;
  const dRight = 1 - rx;
  const dTop = ry;
  const dBottom = 1 - ry;
  const minDist = Math.min(dLeft, dRight, dTop, dBottom);

  if (minDist === dLeft) return "left";
  if (minDist === dRight) return "right";
  if (minDist === dTop) return "top";
  return "bottom";
}

/**
 * Computes the exact viewport overlay rectangle for a given leaf body rect and drop zone.
 */
export function computeDropOverlayRect(rect, zone) {
  if (!rect || rect.width <= 0 || rect.height <= 0 || !VALID_DROP_ZONES.has(zone)) {
    return null;
  }
  const halfW = rect.width / 2;
  const halfH = rect.height / 2;
  switch (zone) {
    case "center":
      return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
    case "left":
      return { left: rect.left, top: rect.top, width: halfW, height: rect.height };
    case "right":
      return { left: rect.left + halfW, top: rect.top, width: halfW, height: rect.height };
    case "top":
      return { left: rect.left, top: rect.top, width: rect.width, height: halfH };
    case "bottom":
      return { left: rect.left, top: rect.top + halfH, width: rect.width, height: halfH };
    default:
      return null;
  }
}

function getLeafDepth(node, leafId, depth = 0) {
  if (!isPlainObject(node)) return -1;
  if (node.type === "leaf") return node.id === leafId ? depth : -1;
  if (node.type === "split") {
    const l = getLeafDepth(node.first, leafId, depth + 1);
    if (l !== -1) return l;
    return getLeafDepth(node.second, leafId, depth + 1);
  }
  return -1;
}

/**
 * Guards no-op and illegal drops:
 *   - Dropping a single-tab leaf onto its own center/left/right/top/bottom
 *   - Dropping a multi-tab leaf onto its own body center (without tab reorder)
 *   - Reordering a tab to its exact current position
 *   - Splitting beyond MAX_TREE_DEPTH
 */
export function isNoOpDrop(tree, panelId, targetLeafId, zone, insertIndex = null) {
  if (!tree || !VALID_DROP_ZONES.has(zone)) return true;
  const sourceLeaf = findLeafByPanel(tree, panelId);
  const targetLeaf = findLeafById(tree, targetLeafId);
  if (!sourceLeaf || !targetLeaf) return true;

  if (sourceLeaf.id === targetLeaf.id) {
    if (sourceLeaf.tabs.length <= 1) {
      return true;
    }
    if (zone === "center") {
      if (typeof insertIndex !== "number" || !Number.isInteger(insertIndex)) {
        return true;
      }
      const curIdx = sourceLeaf.tabs.indexOf(panelId);
      const clamped = Math.max(0, Math.min(sourceLeaf.tabs.length, insertIndex));
      return clamped === curIdx || clamped === curIdx + 1;
    }
  }

  if (SPLIT_ZONES.has(zone)) {
    const depth = getLeafDepth(tree, targetLeafId);
    if (depth === -1 || depth + 1 > MAX_TREE_DEPTH) return true;
  }

  return false;
}

function replaceLeafInTree(node, targetLeafId, replacer) {
  if (!isPlainObject(node)) return node;
  if (node.type === "leaf") {
    return node.id === targetLeafId ? replacer(node) : node;
  }
  if (node.type === "split") {
    const nextFirst = replaceLeafInTree(node.first, targetLeafId, replacer);
    const nextSecond = replaceLeafInTree(node.second, targetLeafId, replacer);
    if (nextFirst === node.first && nextSecond === node.second) return node;
    return { ...node, first: nextFirst, second: nextSecond };
  }
  return node;
}

function removePanelAllowEmpty(node, panelId) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") {
    const idx = node.tabs.indexOf(panelId);
    if (idx === -1) return node;
    const nextTabs = node.tabs.filter((t) => t !== panelId);
    if (nextTabs.length === 0) return null;
    const nextActive =
      node.activeTab === panelId
        ? nextTabs[Math.min(idx, nextTabs.length - 1)]
        : node.activeTab;
    return { ...node, tabs: nextTabs, activeTab: nextActive };
  }
  if (node.type === "split") {
    const nextFirst = removePanelAllowEmpty(node.first, panelId);
    const nextSecond = removePanelAllowEmpty(node.second, panelId);
    if (!nextFirst && !nextSecond) return null;
    if (!nextFirst) return nextSecond;
    if (!nextSecond) return nextFirst;
    if (nextFirst === node.first && nextSecond === node.second) return node;
    return { ...node, first: nextFirst, second: nextSecond };
  }
  return node;
}

/**
 * Moves/docks an already-open panel to targetLeafId in one of the 5 zones.
 * Automatically collapses any emptied source leaf and its parent split.
 */
export function movePanelInTree(tree, panelId, targetLeafId, zone, { insertIndex = null, ratio = 0.5 } = {}) {
  if (isNoOpDrop(tree, panelId, targetLeafId, zone, insertIndex)) {
    return { tree, changed: false };
  }

  const sourceLeaf = findLeafByPanel(tree, panelId);
  const targetLeaf = findLeafById(tree, targetLeafId);
  const usedIds = collectNodeIds(tree);
  const splitRatio = clampRatio(ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);

  // Case 1: Same multi-tab leaf
  if (sourceLeaf.id === targetLeaf.id) {
    if (zone === "center") {
      // Reorder tabs in same leaf
      const nextTree = replaceLeafInTree(tree, targetLeaf.id, (leaf) => {
        const curIdx = leaf.tabs.indexOf(panelId);
        const filtered = leaf.tabs.filter((t) => t !== panelId);
        const rawTarget = Math.max(0, Math.min(leaf.tabs.length, insertIndex));
        const adjusted = rawTarget > curIdx ? rawTarget - 1 : rawTarget;
        const clamped = Math.max(0, Math.min(filtered.length, adjusted));
        filtered.splice(clamped, 0, panelId);
        return { ...leaf, tabs: filtered, activeTab: panelId };
      });
      return { tree: nextTree, changed: true };
    }

    // Split panel out of its own multi-tab leaf
    const nextTree = replaceLeafInTree(tree, targetLeaf.id, (leaf) => {
      const oldIdx = leaf.tabs.indexOf(panelId);
      const remainingTabs = leaf.tabs.filter((t) => t !== panelId);
      const remainingActive =
        leaf.activeTab === panelId
          ? remainingTabs[Math.min(oldIdx, remainingTabs.length - 1)]
          : leaf.activeTab;
      const remainingLeaf = {
        ...leaf,
        tabs: remainingTabs,
        activeTab: remainingActive,
      };
      const newLeaf = {
        type: "leaf",
        id: makeUniqueNodeId("leaf", usedIds),
        tabs: [panelId],
        activeTab: panelId,
      };
      const dir = zone === "left" || zone === "right" ? "row" : "col";
      const putFirst = zone === "left" || zone === "top";
      return {
        type: "split",
        id: makeUniqueNodeId("split", usedIds),
        dir,
        ratio: splitRatio,
        first: putFirst ? newLeaf : remainingLeaf,
        second: putFirst ? remainingLeaf : newLeaf,
      };
    });
    return { tree: nextTree, changed: true };
  }

  // Case 2: Different source and target leaves
  // Step 1: remove panelId from source leaf & collapse if empty
  const collapsedTree = removePanelAllowEmpty(tree, panelId);
  if (!collapsedTree) return { tree, changed: false };

  // Step 2: insert panelId into targetLeaf
  const nextTree = replaceLeafInTree(collapsedTree, targetLeafId, (leaf) => {
    if (zone === "center") {
      const nextTabs = leaf.tabs.slice();
      if (typeof insertIndex === "number" && Number.isInteger(insertIndex)) {
        const clamped = Math.max(0, Math.min(nextTabs.length, insertIndex));
        nextTabs.splice(clamped, 0, panelId);
      } else {
        nextTabs.push(panelId);
      }
      return { ...leaf, tabs: nextTabs, activeTab: panelId };
    }

    const newLeaf = {
      type: "leaf",
      id: makeUniqueNodeId("leaf", usedIds),
      tabs: [panelId],
      activeTab: panelId,
    };
    const dir = zone === "left" || zone === "right" ? "row" : "col";
    const putFirst = zone === "left" || zone === "top";
    return {
      type: "split",
      id: makeUniqueNodeId("split", usedIds),
      dir,
      ratio: splitRatio,
      first: putFirst ? newLeaf : leaf,
      second: putFirst ? leaf : newLeaf,
    };
  });

  return { tree: nextTree, changed: true };
}

/**
 * Removes a panel from the tree and collapses emptied leaves/splits.
 * Refuses to remove the very last panel in the tree.
 */
export function removePanelFromTree(tree, panelId) {
  if (!tree) return { tree, changed: false };
  const open = collectPanelIds(tree);
  if (open.length <= 1 || !open.includes(panelId)) {
    return { tree, changed: false };
  }
  const nextTree = removePanelAllowEmpty(tree, panelId);
  if (!nextTree) return { tree, changed: false };
  return { tree: nextTree, changed: true };
}

/**
 * Activates a panel if it is currently open in the tree.
 */
export function activatePanelInTree(tree, panelId) {
  const leaf = findLeafByPanel(tree, panelId);
  if (!leaf) return { tree, changed: false, leafId: null };
  if (leaf.activeTab === panelId) return { tree, changed: false, leafId: leaf.id };
  const nextTree = replaceLeafInTree(tree, leaf.id, (cur) => ({
    ...cur,
    activeTab: panelId,
  }));
  return { tree: nextTree, changed: true, leafId: leaf.id };
}

/**
 * Updates a split node's ratio (clamped strictly to [0.15, 0.85]).
 */
export function setSplitRatioInTree(tree, splitId, ratio) {
  const clamped = clampRatio(ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
  let changed = false;

  function walk(node) {
    if (!isPlainObject(node)) return node;
    if (node.type === "split") {
      if (node.id === splitId) {
        if (Math.abs(node.ratio - clamped) < 1e-9) return node;
        changed = true;
        return { ...node, ratio: clamped };
      }
      const nextFirst = walk(node.first);
      const nextSecond = walk(node.second);
      if (nextFirst === node.first && nextSecond === node.second) return node;
      return { ...node, first: nextFirst, second: nextSecond };
    }
    return node;
  }

  const nextTree = walk(tree);
  return { tree: nextTree, changed };
}

function findRightmostLeaf(node) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") return node;
  if (node.type === "split") return findRightmostLeaf(node.second) || findRightmostLeaf(node.first);
  return null;
}

function resolveDefaultPlacement(tree, panelId, panelPlacementHint = null) {
  if (panelPlacementHint && isPlainObject(panelPlacementHint)) {
    const anchorLeaf = panelPlacementHint.anchorPanelId
      ? findLeafByPanel(tree, panelPlacementHint.anchorPanelId)
      : null;
    if (anchorLeaf) {
      return {
        targetLeafId: anchorLeaf.id,
        position: VALID_DROP_ZONES.has(panelPlacementHint.position)
          ? panelPlacementHint.position
          : "center",
        ratio: panelPlacementHint.ratio,
      };
    }
  }

  if (panelId === "agent") {
    const editorLeaf = findLeafByPanel(tree, "editor");
    if (editorLeaf) return { targetLeafId: editorLeaf.id, position: "bottom", ratio: 0.62 };
    return { targetLeafId: null, position: "bottom", ratio: 0.62 };
  }

  if (panelId === "editor") {
    const agentLeaf = findLeafByPanel(tree, "agent");
    if (agentLeaf) return { targetLeafId: agentLeaf.id, position: "top", ratio: 0.62 };
    return { targetLeafId: null, position: "left", ratio: 0.48 };
  }

  if (panelId === "debugger") {
    const previewLeaf = findLeafByPanel(tree, "preview");
    if (previewLeaf) return { targetLeafId: previewLeaf.id, position: "center", ratio: 0.5 };
    const logsLeaf = findLeafByPanel(tree, "logs");
    if (logsLeaf) return { targetLeafId: logsLeaf.id, position: "center", ratio: 0.5 };
    return { targetLeafId: null, position: "right", ratio: 0.5 };
  }

  if (panelId === "logs") {
    const previewLeaf = findLeafByPanel(tree, "preview");
    if (previewLeaf) return { targetLeafId: previewLeaf.id, position: "center", ratio: 0.5 };
    const dbgLeaf = findLeafByPanel(tree, "debugger");
    if (dbgLeaf) return { targetLeafId: dbgLeaf.id, position: "center", ratio: 0.5 };
    return { targetLeafId: null, position: "right", ratio: 0.5 };
  }

  if (panelId === "preview") {
    const dbgLeaf = findLeafByPanel(tree, "debugger");
    if (dbgLeaf) return { targetLeafId: dbgLeaf.id, position: "center", ratio: 0.5 };
    const logsLeaf = findLeafByPanel(tree, "logs");
    if (logsLeaf) return { targetLeafId: logsLeaf.id, position: "center", ratio: 0.5 };
    return { targetLeafId: null, position: "right", ratio: 0.48 };
  }

  return { targetLeafId: null, position: "right", ratio: 0.5 };
}

/**
 * Opens a closed panel into a sensible slot (or activates it if already open).
 * Supports explicit { targetLeafId, position, ratio } overrides.
 */
export function openPanelInTree(
  tree,
  panelId,
  { targetLeafId = null, position = null, ratio = null, defaultPlacement = null, activate = true } = {}
) {
  if (!isValidIdString(panelId)) return { tree, changed: false, leafId: null };

  // If tree is empty/null, bootstrap single leaf
  if (!tree) {
    const leaf = { type: "leaf", id: "leaf-1", tabs: [panelId], activeTab: panelId };
    return { tree: leaf, changed: true, leafId: leaf.id };
  }

  // Already open -> activate its tab (unless activate === false)
  const existingLeaf = findLeafByPanel(tree, panelId);
  if (existingLeaf) {
    if (!activate) {
      return { tree, changed: false, leafId: existingLeaf.id };
    }
    return activatePanelInTree(tree, panelId);
  }

  const usedIds = collectNodeIds(tree);
  const fallbackPlan = resolveDefaultPlacement(tree, panelId, defaultPlacement);

  let resolvedTargetLeafId =
    targetLeafId && findLeafById(tree, targetLeafId) ? targetLeafId : fallbackPlan.targetLeafId;
  let resolvedPosition = VALID_DROP_ZONES.has(position) ? position : fallbackPlan.position;
  const resolvedRatio = clampRatio(
    typeof ratio === "number" ? ratio : fallbackPlan.ratio,
    MIN_SPLIT_RATIO,
    MAX_SPLIT_RATIO,
    0.5
  );

  // Guard depth limit: if splitting would exceed MAX_TREE_DEPTH, merge into target leaf instead
  if (resolvedTargetLeafId && SPLIT_ZONES.has(resolvedPosition)) {
    const leafDepth = getLeafDepth(tree, resolvedTargetLeafId);
    if (leafDepth + 1 > MAX_TREE_DEPTH) {
      resolvedPosition = "center";
    }
  } else if (!resolvedTargetLeafId && SPLIT_ZONES.has(resolvedPosition)) {
    if (getTreeDepth(tree) + 1 > MAX_TREE_DEPTH) {
      const rightLeaf = findRightmostLeaf(tree);
      if (rightLeaf) {
        resolvedTargetLeafId = rightLeaf.id;
        resolvedPosition = "center";
      }
    }
  }

  // Attach to a specific leaf (merge or split leaf)
  if (resolvedTargetLeafId) {
    let createdLeafId = resolvedTargetLeafId;
    const nextTree = replaceLeafInTree(tree, resolvedTargetLeafId, (leaf) => {
      if (resolvedPosition === "center") {
        const nextTabs = [...leaf.tabs, panelId];
        return {
          ...leaf,
          tabs: nextTabs,
          activeTab: activate || !leaf.activeTab ? panelId : leaf.activeTab,
        };
      }
      const newLeaf = {
        type: "leaf",
        id: makeUniqueNodeId("leaf", usedIds),
        tabs: [panelId],
        activeTab: panelId,
      };
      createdLeafId = newLeaf.id;
      const dir = resolvedPosition === "left" || resolvedPosition === "right" ? "row" : "col";
      const putFirst = resolvedPosition === "left" || resolvedPosition === "top";
      return {
        type: "split",
        id: makeUniqueNodeId("split", usedIds),
        dir,
        ratio: resolvedRatio,
        first: putFirst ? newLeaf : leaf,
        second: putFirst ? leaf : newLeaf,
      };
    });
    return { tree: nextTree, changed: true, leafId: createdLeafId };
  }

  // Position === "center" without targetLeafId -> merge into rightmost leaf
  if (resolvedPosition === "center") {
    const rightLeaf = findRightmostLeaf(tree);
    if (rightLeaf) {
      const nextTree = replaceLeafInTree(tree, rightLeaf.id, (leaf) => ({
        ...leaf,
        tabs: [...leaf.tabs, panelId],
        activeTab: activate || !leaf.activeTab ? panelId : leaf.activeTab,
      }));
      return { tree: nextTree, changed: true, leafId: rightLeaf.id };
    }
  }

  // Fallback: split root
  const newLeaf = {
    type: "leaf",
    id: makeUniqueNodeId("leaf", usedIds),
    tabs: [panelId],
    activeTab: panelId,
  };
  const dir = resolvedPosition === "left" || resolvedPosition === "right" ? "row" : "col";
  const putFirst = resolvedPosition === "left" || resolvedPosition === "top";
  const nextTree = {
    type: "split",
    id: makeUniqueNodeId("split", usedIds),
    dir,
    ratio: resolvedRatio,
    first: putFirst ? newLeaf : tree,
    second: putFirst ? tree : newLeaf,
  };
  return { tree: nextTree, changed: true, leafId: newLeaf.id };
}

// ============================================================================
// Persistent Proportional Layout Storage (localStorage, zero cookies/tracking)
// ============================================================================

function getDefaultStorage() {
  try {
    if (typeof globalThis !== "undefined" && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    // Storage access blocked (e.g. strict sandbox)
  }
  return null;
}

function normalizeFallbackState(
  fallbackResult,
  validPanelIds,
  { allowDynamicPrefixes = null } = {}
) {
  const validSet = toValidPanelSet(validPanelIds);
  let rawTree = null;
  let sidebarOpen = true;
  let sidebarRatio = DEFAULT_SIDEBAR_RATIO;

  if (isPlainObject(fallbackResult)) {
    if (fallbackResult.type === "leaf" || fallbackResult.type === "split") {
      rawTree = fallbackResult;
    } else if (isPlainObject(fallbackResult.tree)) {
      rawTree = fallbackResult.tree;
      if (typeof fallbackResult.sidebarOpen === "boolean") {
        sidebarOpen = fallbackResult.sidebarOpen;
      }
      sidebarRatio = clampRatio(
        fallbackResult.sidebarRatio,
        MIN_SIDEBAR_RATIO,
        MAX_SIDEBAR_RATIO,
        DEFAULT_SIDEBAR_RATIO
      );
    }
  }

  let tree = sanitizeTree(rawTree, validSet, { allowDynamicPrefixes });
  if (!tree) {
    // Last-resort valid leaf from validPanelIds
    const firstValid = validSet ? Array.from(validSet)[0] : "editor";
    tree = firstValid
      ? {
          type: "leaf",
          id: "leaf-fallback",
          tabs: [firstValid],
          activeTab: firstValid,
        }
      : null;
  }

  return {
    v: SCHEMA_VERSION,
    tree,
    sidebarOpen,
    sidebarRatio,
    restored: false,
  };
}

/**
 * Persists layout tree + optional proportional sidebar state to localStorage.
 * Accepts either { tree, sidebarOpen?, sidebarRatio? } or a bare tree node.
 */
export function saveLayout(storageKey, state, storage = getDefaultStorage()) {
  if (!isValidIdString(storageKey) || !storage) return false;

  let rawTree = null;
  let sidebarOpen = true;
  let sidebarRatio = DEFAULT_SIDEBAR_RATIO;

  if (isPlainObject(state)) {
    if (state.type === "leaf" || state.type === "split") {
      rawTree = state;
    } else if (isPlainObject(state.tree)) {
      rawTree = state.tree;
      if (typeof state.sidebarOpen === "boolean") {
        sidebarOpen = state.sidebarOpen;
      }
      sidebarRatio = clampRatio(
        state.sidebarRatio,
        MIN_SIDEBAR_RATIO,
        MAX_SIDEBAR_RATIO,
        DEFAULT_SIDEBAR_RATIO
      );
    }
  }

  const cleanTree = sanitizeTree(rawTree, null);
  if (!cleanTree) return false;

  const payload = {
    v: SCHEMA_VERSION,
    tree: cleanTree,
    sidebarOpen,
    sidebarRatio,
  };

  try {
    storage.setItem(storageKey, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

/**
 * Loads, strictly validates, and sanitizes a saved layout from localStorage.
 * Rejects corrupt JSON, wrong schema versions, non-finite ratios, excessive depth (> 12),
 * empty trees, unknown panel IDs, and duplicate panel IDs.
 */
export function loadLayout(
  storageKey,
  validPanelIds,
  fallbackFactory = createDefaultLayout,
  storage = getDefaultStorage(),
  { allowDynamicPrefixes = null } = {}
) {
  const buildFallback = () => {
    const fb = typeof fallbackFactory === "function" ? fallbackFactory() : createDefaultLayout();
    return normalizeFallbackState(fb, validPanelIds, { allowDynamicPrefixes });
  };

  if (!isValidIdString(storageKey) || !storage) {
    return buildFallback();
  }

  let rawText = null;
  try {
    rawText = storage.getItem(storageKey);
  } catch {
    return buildFallback();
  }

  if (typeof rawText !== "string" || rawText.length === 0) {
    return buildFallback();
  }

  let parsed = null;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return buildFallback();
  }

  if (!isPlainObject(parsed) || parsed.v !== SCHEMA_VERSION) {
    return buildFallback();
  }

  const cleanTree = sanitizeTree(parsed.tree, validPanelIds, {
    rejectInvalidRatio: true,
    allowDynamicPrefixes,
  });
  if (!cleanTree) {
    return buildFallback();
  }

  const fallbackDefaults = buildFallback();
  const sidebarOpen =
    typeof parsed.sidebarOpen === "boolean" ? parsed.sidebarOpen : fallbackDefaults.sidebarOpen;
  const sidebarRatio = clampRatio(
    parsed.sidebarRatio,
    MIN_SIDEBAR_RATIO,
    MAX_SIDEBAR_RATIO,
    fallbackDefaults.sidebarRatio
  );

  return {
    v: SCHEMA_VERSION,
    tree: cleanTree,
    sidebarOpen,
    sidebarRatio,
    restored: true,
  };
}

export function clearLayout(storageKey, storage = getDefaultStorage()) {
  if (!isValidIdString(storageKey) || !storage) return false;
  try {
    storage.removeItem(storageKey);
    return true;
  } catch {
    return false;
  }
}

// ============================================================================
// Interactive Dock Controller
// ============================================================================

export function createDockLayout({
  container,
  portalHost = null,
  overlayHost = null,
  panels = {},
  storageKey = null,
  storage = getDefaultStorage(),
  defaultLayoutFactory = createDefaultLayout,
  initialLayout = null,
  sidebarOpen: initialSidebarOpen = undefined,
  sidebarRatio: initialSidebarRatio = undefined,
  injectStyles = true,
  dynamicPrefixes = DEFAULT_DYNAMIC_PREFIXES,
  onNewTerminal = null,
  onRestoreDynamicPanel = null,
  onLayoutChange = null,
  onActivePanelChange = null,
  onMaximizeChange = null,
  onMobileSplitChange = null,
  onMobileSplitRatioChange = null,
  onMobileFilesToggle = null,
  onMobileSplitPickerOpen = null,
  onMobileSplitSwap = null,
  onMobileSplitCollapse = null,
  onMobileSplitRestore = null,
  onMobileSplitClose = null,
  onMobileSplitFocus = null,
  getMobileSplitPanelLabel = null,
} = {}) {
  if (!container) {
    throw new Error("createDockLayout requires a container element");
  }

  const doc = container.ownerDocument || (typeof document !== "undefined" ? document : null);
  const win = doc?.defaultView || (typeof window !== "undefined" ? window : null);
  if (!doc) {
    throw new Error("createDockLayout requires a Document");
  }

  if (injectStyles) {
    ensureDockStyles(doc);
  }

  const resolvedDynamicPrefixes = normalizeDynamicPrefixes(dynamicPrefixes);

  // Panel registry (mutable copy of descriptors)
  const panelRegistry = new Map();
  for (const [id, desc] of Object.entries(panels)) {
    if (isValidIdString(id) && isPlainObject(desc)) {
      panelRegistry.set(id, { ...desc });
    }
  }

  const getValidPanelIds = () => new Set(panelRegistry.keys());

  // Initialize state from explicit initialLayout OR localStorage OR defaultLayoutFactory
  let tree;
  let sidebarOpen = typeof initialSidebarOpen === "boolean" ? initialSidebarOpen : true;
  let sidebarRatio = clampRatio(
    initialSidebarRatio,
    MIN_SIDEBAR_RATIO,
    MAX_SIDEBAR_RATIO,
    DEFAULT_SIDEBAR_RATIO
  );
  let maximizedPanelId = null;
  let maximizedTransient = false;
  let mobileSplit = null;
  let destroyed = false;
  let lastActiveLeafId = null;
  const lastActiveLeafByKind = new Map();
  const pendingDynamicIds = new Set();
  const closingPanels = new Set();
  const panelFocusCleanups = new Map();

  if (initialLayout) {
    const normalized = normalizeFallbackState(initialLayout, getValidPanelIds(), {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = normalized.tree;
    if (initialSidebarOpen === undefined && isPlainObject(initialLayout) && typeof initialLayout.sidebarOpen === "boolean") {
      sidebarOpen = initialLayout.sidebarOpen;
    }
    if (initialSidebarRatio === undefined && isPlainObject(initialLayout) && typeof initialLayout.sidebarRatio === "number") {
      sidebarRatio = normalized.sidebarRatio;
    }
  } else if (storageKey) {
    const loaded = loadLayout(storageKey, getValidPanelIds(), defaultLayoutFactory, storage, {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = loaded.tree;
    if (initialSidebarOpen === undefined) sidebarOpen = loaded.sidebarOpen;
    if (initialSidebarRatio === undefined) sidebarRatio = loaded.sidebarRatio;
  } else {
    const normalized = normalizeFallbackState(defaultLayoutFactory(), getValidPanelIds(), {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = normalized.tree;
  }

  // Root DOM scaffold
  container.classList.add("dock-root");

  const treeHostEl = doc.createElement("div");
  treeHostEl.className = "dock-tree";

  const maximizeLayerEl = doc.createElement("div");
  maximizeLayerEl.className = "dock-maximize-layer dock-hidden";

  const mobileSplitLayerEl = doc.createElement("div");
  mobileSplitLayerEl.className = "dock-mobile-split-layer dock-hidden";

  const parkEl = doc.createElement("div");
  parkEl.className = "dock-park";
  parkEl.setAttribute("aria-hidden", "true");

  container.appendChild(treeHostEl);
  container.appendChild(maximizeLayerEl);
  container.appendChild(mobileSplitLayerEl);
  container.appendChild(parkEl);

  let ownPortalHostEl = null;
  let boundPortalHostEl = null;

  function handlePortalHostFocusEvent(ev) {
    if (destroyed || !mobileSplit) return;
    const target = ev?.target;
    if (!target) return;
    const checkSlot = (slot, panelId) => {
      if (!panelId || mobileSplit.collapsedSlot === slot) return false;
      const desc = panelRegistry.get(panelId);
      if (desc?.portalEl && desc.portalEl.contains(target)) {
        focusMobileSplitSlot(slot);
        return true;
      }
      return false;
    };
    if (!checkSlot("primary", mobileSplit.primaryPanelId)) {
      checkSlot("secondary", mobileSplit.secondaryPanelId);
    }
  }

  function bindPortalHostFocusTracking(hostEl) {
    if (!hostEl || hostEl === boundPortalHostEl || typeof hostEl.addEventListener !== "function") return;
    if (boundPortalHostEl && typeof boundPortalHostEl.removeEventListener === "function") {
      boundPortalHostEl.removeEventListener("pointerdown", handlePortalHostFocusEvent);
      boundPortalHostEl.removeEventListener("focusin", handlePortalHostFocusEvent);
    }
    hostEl.addEventListener("pointerdown", handlePortalHostFocusEvent, { passive: true });
    hostEl.addEventListener("focusin", handlePortalHostFocusEvent);
    boundPortalHostEl = hostEl;
  }

  if (portalHost) {
    bindPortalHostFocusTracking(portalHost);
  }

  function getPortalHost() {
    if (portalHost) return portalHost;
    if (!ownPortalHostEl) {
      ownPortalHostEl = doc.createElement("div");
      ownPortalHostEl.className = "dock-portal-host";
      container.appendChild(ownPortalHostEl);
      bindPortalHostFocusTracking(ownPortalHostEl);
      if (resizeObserver) {
        try {
          resizeObserver.observe(ownPortalHostEl);
        } catch {
          // ignore
        }
      }
    }
    return ownPortalHostEl;
  }

  function inferPanelKind(panelId) {
    const desc = panelRegistry.get(panelId);
    if (desc && typeof desc.kind === "string" && desc.kind.length > 0) {
      return desc.kind;
    }
    if (typeof panelId === "string") {
      if (panelId.startsWith("file:")) return "file";
      if (panelId.startsWith("term:")) return "terminal";
    }
    return null;
  }

  function leafHasKind(leaf, kind) {
    if (!leaf || !Array.isArray(leaf.tabs)) return false;
    return leaf.tabs.some((tid) => inferPanelKind(tid) === kind);
  }

  function recordActiveLeaf(leafId, panelId = null) {
    if (!leafId || !tree || !findLeafById(tree, leafId)) return;
    lastActiveLeafId = leafId;
    const kind = panelId ? inferPanelKind(panelId) : null;
    if (kind) {
      lastActiveLeafByKind.set(kind, leafId);
    }
  }

  function derivePendingSpec(panelId) {
    if (panelId.startsWith("file:")) {
      const rel = panelId.slice(5);
      const title = rel.split("/").pop() || rel;
      return {
        id: panelId,
        title,
        tooltip: rel,
        icon: "file",
        kind: "file",
        closable: true,
        dirty: false,
      };
    }
    if (panelId.startsWith("term:")) {
      const suffix = panelId.slice(5);
      const title = /^\d+$/.test(suffix) ? `Terminal ${suffix}` : suffix || "Terminal";
      return {
        id: panelId,
        title,
        tooltip: title,
        icon: "terminal",
        kind: "terminal",
        closable: true,
        dirty: false,
      };
    }
    return {
      id: panelId,
      title: panelId,
      tooltip: panelId,
      icon: null,
      kind: "dynamic",
      closable: true,
      dirty: false,
    };
  }

  function detachPanelFocusTracking(panelId) {
    const cleanup = panelFocusCleanups.get(panelId);
    if (cleanup) {
      cleanup();
      panelFocusCleanups.delete(panelId);
    }
  }

  function attachPanelFocusTracking(idHolder, el) {
    if (!el || typeof el.addEventListener !== "function") return;
    const onFocusOrPointer = () => {
      if (destroyed) return;
      const curId = idHolder.id;
      if (mobileSplit) {
        if (mobileSplit.primaryPanelId === curId && mobileSplit.collapsedSlot !== "primary") {
          focusMobileSplitSlot("primary");
        } else if (mobileSplit.secondaryPanelId === curId && mobileSplit.collapsedSlot !== "secondary") {
          focusMobileSplitSlot("secondary");
        }
      }
      const leaf = findLeafByPanel(tree, curId);
      if (!leaf) return;
      recordActiveLeaf(leaf.id, curId);
      onActivePanelChange?.({ panelId: curId, leafId: leaf.id });
    };
    el.addEventListener("pointerdown", onFocusOrPointer, { passive: true });
    el.addEventListener("focusin", onFocusOrPointer);
    panelFocusCleanups.set(idHolder.id, () => {
      el.removeEventListener("pointerdown", onFocusOrPointer);
      el.removeEventListener("focusin", onFocusOrPointer);
    });
  }

  // Floating overlays live on body (or overlayHost) so they ALWAYS paint cleanly above portal iframes
  const resolvedOverlayHost = overlayHost || doc.body || container;
  const dropOverlayEl = doc.createElement("div");
  dropOverlayEl.className = "dock-drop-overlay";
  dropOverlayEl.setAttribute("aria-hidden", "true");

  const dragGhostEl = doc.createElement("div");
  dragGhostEl.className = "dock-drag-ghost";
  dragGhostEl.setAttribute("aria-hidden", "true");

  resolvedOverlayHost.appendChild(dropOverlayEl);
  resolvedOverlayHost.appendChild(dragGhostEl);

  // Live DOM indices updated on every render
  const leafDomMap = new Map();       // leafId -> { el, headerEl, tabsEl, toolsEl, maxBtnEl, bodyEl }
  const portalSlotEls = new Map();    // panelId -> slot HTMLElement (for currently active portal panels)
  const portalLastRects = new Map();  // panelId -> { left, top, width, height, visible }
  const visiblePanels = new Set();    // currently visible panelIds (for onVisibilityChange transitions)
  let portalSyncRaf = 0;

  // Park all regular panels & header tools initially so nothing dangles
  function parkElementIfOwned(el) {
    if (!el || !el.parentNode) {
      if (el) parkEl.appendChild(el);
      return;
    }
    if (el.parentNode !== parkEl) {
      parkEl.appendChild(el);
    }
  }

  // Rescue any mounted regular panel elements or headerToolsEl inside a subtree before detaching it
  function rescueRegisteredNodesIn(subtreeEl) {
    if (!subtreeEl) return;
    for (const desc of panelRegistry.values()) {
      if (desc.el && !desc.portalEl && subtreeEl.contains(desc.el)) {
        parkEl.appendChild(desc.el);
      }
      if (desc.headerToolsEl && subtreeEl.contains(desc.headerToolsEl)) {
        parkEl.appendChild(desc.headerToolsEl);
      }
    }
  }

  // Ensure any regular panel / headerToolsEl NOT mounted in the active DOM is parked cleanly
  function parkInactiveElements(activeContentEls, activeToolsEls) {
    for (const desc of panelRegistry.values()) {
      if (desc.el && !desc.portalEl && !activeContentEls.has(desc.el)) {
        parkElementIfOwned(desc.el);
      }
      if (desc.headerToolsEl && !activeToolsEls.has(desc.headerToolsEl)) {
        parkElementIfOwned(desc.headerToolsEl);
      }
    }
  }

  // ResizeObserver for zero-lag portal tracking
  let resizeObserver = null;
  const observedSlots = new Set();

  function setupResizeObserver() {
    if (typeof ResizeObserver === "undefined") return;
    resizeObserver = new ResizeObserver(() => {
      schedulePortalSync();
    });
    resizeObserver.observe(container);
    if (portalHost && portalHost !== container) {
      resizeObserver.observe(portalHost);
    }
  }

  function refreshObservedPortalSlots() {
    if (!resizeObserver) return;
    const nextSlots = new Set(portalSlotEls.values());
    for (const oldSlot of observedSlots) {
      if (!nextSlots.has(oldSlot)) {
        try {
          resizeObserver.unobserve(oldSlot);
        } catch {
          // ignore
        }
        observedSlots.delete(oldSlot);
      }
    }
    for (const slot of nextSlots) {
      if (!observedSlots.has(slot)) {
        try {
          resizeObserver.observe(slot);
        } catch {
          // ignore
        }
        observedSlots.add(slot);
      }
    }
  }

  setupResizeObserver();

  function handleWindowResize() {
    schedulePortalSync();
  }
  if (win && typeof win.addEventListener === "function") {
    win.addEventListener("resize", handleWindowResize, { passive: true });
  }

  // ==========================================================================
  // Portal Sync (Zero-Reload Iframe Alignment)
  // ==========================================================================

  function getActiveVisiblePanelMap() {
    const map = new Map(); // panelId -> leafId
    if (mobileSplit) {
      if (mobileSplit.collapsedSlot !== "primary" && panelRegistry.has(mobileSplit.primaryPanelId)) {
        const pLeaf = findLeafByPanel(tree, mobileSplit.primaryPanelId);
        map.set(mobileSplit.primaryPanelId, pLeaf ? pLeaf.id : "mobile-split-primary");
      }
      if (mobileSplit.collapsedSlot !== "secondary" && panelRegistry.has(mobileSplit.secondaryPanelId)) {
        const sLeaf = findLeafByPanel(tree, mobileSplit.secondaryPanelId);
        map.set(mobileSplit.secondaryPanelId, sLeaf ? sLeaf.id : "mobile-split-secondary");
      }
      return map;
    }
    if (maximizedPanelId) {
      const leaf = findLeafByPanel(tree, maximizedPanelId);
      if (leaf) {
        map.set(maximizedPanelId, leaf.id);
        return map;
      }
      if (maximizedTransient && panelRegistry.has(maximizedPanelId)) {
        map.set(maximizedPanelId, "dock-max-transient");
        return map;
      }
    }
    function walk(node) {
      if (!node) return;
      if (node.type === "leaf") {
        if (node.activeTab) map.set(node.activeTab, node.id);
        return;
      }
      if (node.type === "split") {
        walk(node.first);
        walk(node.second);
      }
    }
    walk(tree);
    return map;
  }

  function hidePortalElement(panelId, portalEl) {
    const prev = portalLastRects.get(panelId);
    if (prev && prev.visible === false) return;

    portalEl.style.position = "absolute";
    portalEl.style.display = "flex";
    portalEl.style.visibility = "hidden";
    portalEl.style.pointerEvents = "none";
    portalEl.style.zIndex = "-1";
    portalEl.style.left = "-99999px";
    portalEl.style.top = "-99999px";
    // NEVER set display: none so live WebSocket iframes stay connected & never reload!
    portalEl.classList.remove("dock-portal-visible");
    portalEl.classList.add("dock-portal-hidden");
    portalEl.setAttribute("aria-hidden", "true");
    portalLastRects.set(panelId, { left: -99999, top: -99999, width: prev?.width || 0, height: prev?.height || 0, visible: false });
  }

  function syncPortals() {
    if (destroyed) return;
    if (portalSyncRaf && win && typeof win.cancelAnimationFrame === "function") {
      win.cancelAnimationFrame(portalSyncRaf);
      portalSyncRaf = 0;
    }

    const activeMap = getActiveVisiblePanelMap();
    const toHide = [];
    const toShow = [];
    const hostRectCache = new Map();

    // Pass 1: Pure layout READs (collect bounding rects without any DOM writes)
    for (const [panelId, desc] of panelRegistry.entries()) {
      const portalEl = desc.portalEl;
      if (!portalEl) continue;

      const slotEl = portalSlotEls.get(panelId);
      const shouldShow = activeMap.has(panelId) && Boolean(slotEl);

      if (!shouldShow) {
        toHide.push({ panelId, portalEl });
        continue;
      }

      const slotRect = slotEl.getBoundingClientRect();
      if (!slotRect || slotRect.width <= 0 || slotRect.height <= 0) {
        toHide.push({ panelId, portalEl });
        continue;
      }

      const refHost = portalHost || ownPortalHostEl || portalEl.parentElement || container;
      let hostRect = hostRectCache.get(refHost);
      if (!hostRect) {
        hostRect = refHost.getBoundingClientRect();
        hostRectCache.set(refHost, hostRect);
      }

      toShow.push({
        panelId,
        desc,
        portalEl,
        left: slotRect.left - hostRect.left,
        top: slotRect.top - hostRect.top,
        width: Math.max(0, slotRect.width),
        height: Math.max(0, slotRect.height),
      });
    }

    // Pass 2: Pure DOM style/attribute WRITEs (zero interleaved layout reads)
    for (let i = 0; i < toHide.length; i++) {
      hidePortalElement(toHide[i].panelId, toHide[i].portalEl);
    }

    const pendingResizeCallbacks = [];
    for (let i = 0; i < toShow.length; i++) {
      const { panelId, desc, portalEl, left, top, width, height } = toShow[i];
      const prev = portalLastRects.get(panelId);
      const unchanged =
        prev &&
        prev.visible === true &&
        Math.abs(prev.left - left) < 0.25 &&
        Math.abs(prev.top - top) < 0.25 &&
        Math.abs(prev.width - width) < 0.25 &&
        Math.abs(prev.height - height) < 0.25;

      if (unchanged) continue;

      const sizeChanged =
        !prev ||
        prev.visible !== true ||
        Math.abs(prev.width - width) >= 0.5 ||
        Math.abs(prev.height - height) >= 0.5;

      portalEl.style.position = "absolute";
      portalEl.style.display = "flex";
      portalEl.style.left = `${left}px`;
      portalEl.style.top = `${top}px`;
      portalEl.style.width = `${width}px`;
      portalEl.style.height = `${height}px`;
      portalEl.style.visibility = "visible";
      portalEl.style.pointerEvents = "auto";
      portalEl.style.zIndex = "";
      portalEl.classList.add("dock-portal-visible");
      portalEl.classList.remove("dock-portal-hidden");
      portalEl.removeAttribute("aria-hidden");

      portalLastRects.set(panelId, { left, top, width, height, visible: true });

      if (sizeChanged && typeof desc.onMountResize === "function") {
        pendingResizeCallbacks.push({
          desc,
          payload: {
            panelId,
            leafId: activeMap.get(panelId) || null,
            width,
            height,
            left,
            top,
          },
        });
      }
    }

    for (let i = 0; i < pendingResizeCallbacks.length; i++) {
      const { desc, payload } = pendingResizeCallbacks[i];
      try {
        desc.onMountResize(payload);
      } catch (err) {
        console.error(`[dock] onMountResize failed for ${payload.panelId}`, err);
      }
    }
  }

  function schedulePortalSync() {
    if (destroyed) return;
    if (portalSyncRaf) return;
    if (win && typeof win.requestAnimationFrame === "function") {
      portalSyncRaf = win.requestAnimationFrame(() => {
        portalSyncRaf = 0;
        syncPortals();
      });
    } else {
      syncPortals();
    }
  }

  function notifyVisibilityTransitions() {
    const nextVisibleMap = getActiveVisiblePanelMap();
    // Panels that became hidden
    for (const prevId of Array.from(visiblePanels)) {
      if (!nextVisibleMap.has(prevId)) {
        visiblePanels.delete(prevId);
        const desc = panelRegistry.get(prevId);
        desc?.onVisibilityChange?.(false, { panelId: prevId, leafId: null });
      }
    }
    // Panels that became visible
    for (const [panelId, leafId] of nextVisibleMap.entries()) {
      if (!visiblePanels.has(panelId)) {
        visiblePanels.add(panelId);
        const desc = panelRegistry.get(panelId);
        desc?.onVisibilityChange?.(true, { panelId, leafId });
      }
    }
  }

  // ==========================================================================
  // Persistence & Notifications
  // ==========================================================================

  function save() {
    if (!storageKey) return false;
    if (doc.body?.classList?.contains("mobile-mode")) return false;
    return saveLayout(storageKey, { tree, sidebarOpen, sidebarRatio }, storage);
  }

  function getOpenPanels() {
    return collectPanelIds(tree);
  }

  function getClosedPanels() {
    const openSet = new Set(collectPanelIds(tree));
    const closed = [];
    for (const id of panelRegistry.keys()) {
      if (!openSet.has(id)) closed.push(id);
    }
    return closed;
  }

  function emitLayoutChange(reason) {
    if (typeof onLayoutChange === "function") {
      onLayoutChange({
        reason,
        tree: cloneTree(tree),
        openPanels: getOpenPanels(),
        closedPanels: getClosedPanels(),
        maximizedPanelId,
        sidebarOpen,
        sidebarRatio,
      });
    }
  }

  function canClosePanel(panelId) {
    const desc = panelRegistry.get(panelId);
    if (!desc || desc.closable === false) return false;
    return collectPanelIds(tree).length > 1;
  }

  // ==========================================================================
  // Splitter Dragging (Pointer Capture + body.resizing + rAF Portal Sync)
  // ==========================================================================

  let activeSplitterCleanup = null;

  function startSplitterDrag(ev, splitId, dir, splitEl, splitterEl, firstSlot, secondSlot) {
    if (ev.button !== 0 || destroyed) return;
    ev.preventDefault();
    ev.stopPropagation();
    activeSplitterCleanup?.();

    const splitRect = splitEl.getBoundingClientRect();
    const splitterRect = splitterEl.getBoundingClientRect();
    const axisStart = dir === "row" ? splitRect.left : splitRect.top;
    const splitterSize = dir === "row" ? splitterRect.width : splitterRect.height;
    const axisLen = (dir === "row" ? splitRect.width : splitRect.height) - splitterSize;
    if (axisLen <= 0) return;

    const halfSplitter = splitterSize / 2;
    const pointerId = ev.pointerId;
    const cursorClass = dir === "row" ? "resizing-col" : "resizing-row";

    try {
      splitterEl.setPointerCapture?.(pointerId);
    } catch {
      // Synthetic events or unsupported environments
    }

    doc.body?.classList.add("resizing", cursorClass);
    splitterEl.classList.add("dragging");

    let finished = false;
    let moved = false;

    function onMove(moveEv) {
      if (finished || moveEv.pointerId !== pointerId) return;
      const pos = dir === "row" ? moveEv.clientX : moveEv.clientY;
      const rawRatio = (pos - axisStart - halfSplitter) / axisLen;
      const nextRatio = clampRatio(rawRatio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);

      const res = setSplitRatioInTree(tree, splitId, nextRatio);
      if (res.changed) {
        tree = res.tree;
        moved = true;
        firstSlot.style.flex = `${nextRatio} 1 0%`;
        secondSlot.style.flex = `${1 - nextRatio} 1 0%`;
        splitterEl.setAttribute("aria-valuenow", String(Math.round(nextRatio * 100)));
        schedulePortalSync();
      }
    }

    function finish(endEv) {
      if (endEv && endEv.pointerId != null && endEv.pointerId !== pointerId) return;
      if (finished) return;
      finished = true;
      activeSplitterCleanup = null;

      try {
        if (splitterEl.hasPointerCapture?.(pointerId)) {
          splitterEl.releasePointerCapture(pointerId);
        }
      } catch {
        // ignore
      }

      doc.body?.classList.remove("resizing", cursorClass);
      splitterEl.classList.remove("dragging");

      if (win) {
        win.removeEventListener("pointermove", onMove);
        win.removeEventListener("pointerup", finish);
        win.removeEventListener("pointercancel", finish);
        win.removeEventListener("blur", finish);
      }
      splitterEl.removeEventListener("lostpointercapture", finish);

      syncPortals();
      if (moved) {
        save();
        emitLayoutChange("resize");
      }
    }

    activeSplitterCleanup = finish;
    if (win) {
      win.addEventListener("pointermove", onMove);
      win.addEventListener("pointerup", finish);
      win.addEventListener("pointercancel", finish);
      win.addEventListener("blur", finish);
    }
    splitterEl.addEventListener("lostpointercapture", finish);
  }

  function handleSplitterKeydown(ev, splitId, dir, firstSlot, secondSlot, splitterEl) {
    const decKey = dir === "row" ? "ArrowLeft" : "ArrowUp";
    const incKey = dir === "row" ? "ArrowRight" : "ArrowDown";
    if (ev.key !== decKey && ev.key !== incKey && ev.key !== "Home" && ev.key !== "End") return;
    ev.preventDefault();

    const splitNode = findSplitById(tree, splitId);
    if (!splitNode) return;
    let targetRatio = splitNode.ratio;
    if (ev.key === decKey) targetRatio -= 0.03;
    else if (ev.key === incKey) targetRatio += 0.03;
    else if (ev.key === "Home") targetRatio = 0.5;
    else if (ev.key === "End") targetRatio = 0.5;

    const clamped = clampRatio(targetRatio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
    const res = setSplitRatioInTree(tree, splitId, clamped);
    if (res.changed) {
      tree = res.tree;
      firstSlot.style.flex = `${clamped} 1 0%`;
      secondSlot.style.flex = `${1 - clamped} 1 0%`;
      splitterEl.setAttribute("aria-valuenow", String(Math.round(clamped * 100)));
      syncPortals();
      save();
      emitLayoutChange("resize");
    }
  }

  // ==========================================================================
  // Pointer-Events Drag-and-Drop Tab Docking (5 Zones + Tab Reorder)
  // ==========================================================================

  let activeDragCleanup = null;

  function hideDropFeedback() {
    dropOverlayEl.classList.remove("visible", "dock-drop-tab-indicator");
    dragGhostEl.classList.remove("visible");
  }

  function showDropOverlayRect(rect, isTabIndicator = false) {
    if (!rect) {
      dropOverlayEl.classList.remove("visible", "dock-drop-tab-indicator");
      return;
    }
    dropOverlayEl.style.left = `${rect.left}px`;
    dropOverlayEl.style.top = `${rect.top}px`;
    dropOverlayEl.style.width = `${Math.max(0, rect.width)}px`;
    dropOverlayEl.style.height = `${Math.max(0, rect.height)}px`;
    dropOverlayEl.classList.toggle("dock-drop-tab-indicator", isTabIndicator);
    dropOverlayEl.classList.add("visible");
  }

  function computeHeaderTabInsertTarget(tabsEl, clientX) {
    const tabEls = Array.from(tabsEl.querySelectorAll(".dock-tab"));
    if (tabEls.length === 0) {
      const r = tabsEl.getBoundingClientRect();
      return { index: 0, indicatorRect: { left: r.left + 2, top: r.top + 4, width: 2, height: Math.max(14, r.height - 8) } };
    }
    for (let i = 0; i < tabEls.length; i++) {
      const r = tabEls[i].getBoundingClientRect();
      const mid = r.left + r.width / 2;
      if (clientX < mid) {
        return {
          index: i,
          indicatorRect: { left: r.left - 1, top: r.top, width: 2, height: r.height },
        };
      }
    }
    const lastRect = tabEls[tabEls.length - 1].getBoundingClientRect();
    return {
      index: tabEls.length,
      indicatorRect: { left: lastRect.right + 1, top: lastRect.top, width: 2, height: lastRect.height },
    };
  }

  function hitTestDropTarget(panelId, clientX, clientY) {
    for (const [leafId, dom] of leafDomMap.entries()) {
      const leafRect = dom.el.getBoundingClientRect();
      if (
        clientX < leafRect.left ||
        clientX > leafRect.right ||
        clientY < leafRect.top ||
        clientY > leafRect.bottom
      ) {
        continue;
      }

      // Check header/tab bar first -> center merge / tab reorder
      const headerRect = dom.headerEl.getBoundingClientRect();
      if (
        clientX >= headerRect.left &&
        clientX <= headerRect.right &&
        clientY >= headerRect.top &&
        clientY <= headerRect.bottom
      ) {
        const { index, indicatorRect } = computeHeaderTabInsertTarget(dom.tabsEl, clientX);
        if (isNoOpDrop(tree, panelId, leafId, "center", index)) {
          return null;
        }
        return {
          targetLeafId: leafId,
          zone: "center",
          insertIndex: index,
          overlayRect: indicatorRect,
          isTabIndicator: true,
        };
      }

      // Check leaf body -> 5-zone dock computation
      const bodyRect = dom.bodyEl.getBoundingClientRect();
      const zone = computeDropZone(bodyRect, clientX, clientY);
      if (!zone) return null;
      if (isNoOpDrop(tree, panelId, leafId, zone, null)) {
        return null;
      }
      return {
        targetLeafId: leafId,
        zone,
        insertIndex: null,
        overlayRect: computeDropOverlayRect(bodyRect, zone),
        isTabIndicator: false,
      };
    }
    return null;
  }

  function startTabDrag(ev, panelId, sourceLeafId, tabEl) {
    if (ev.button !== 0 || destroyed) return;
    if (ev.pointerType === "touch") return;
    if (doc.body?.classList?.contains("mobile-mode")) return;
    if (maximizedPanelId || mobileSplit) return;
    if (collectPanelIds(tree).length <= 1) return;
    activeDragCleanup?.();

    const desc = panelRegistry.get(panelId);
    const pointerId = ev.pointerId;
    const startX = ev.clientX;
    const startY = ev.clientY;

    let active = false;
    let finished = false;
    let currentHit = null;

    doc.body?.classList.add("dock-drag-pending");

    function updateGhost(x, y) {
      dragGhostEl.style.transform = `translate3d(${Math.round(x + 12)}px, ${Math.round(y + 12)}px, 0)`;
    }

    function onMove(moveEv) {
      if (finished || moveEv.pointerId !== pointerId) return;
      if (moveEv.pointerType === "mouse" && (moveEv.buttons & 1) === 0) {
        cleanup();
        return;
      }
      const dx = moveEv.clientX - startX;
      const dy = moveEv.clientY - startY;

      if (!active) {
        if (Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
        active = true;
        tabEl._dockSuppressClick = true;
        doc.body?.classList.add("resizing", "dock-dragging");
        tabEl.classList.add("dock-tab-dragging");
        dragGhostEl.textContent = desc?.title || panelId;
        dragGhostEl.classList.add("visible");
      }

      moveEv.preventDefault();
      updateGhost(moveEv.clientX, moveEv.clientY);

      currentHit = hitTestDropTarget(panelId, moveEv.clientX, moveEv.clientY);
      if (currentHit) {
        showDropOverlayRect(currentHit.overlayRect, currentHit.isTabIndicator);
      } else {
        dropOverlayEl.classList.remove("visible", "dock-drop-tab-indicator");
      }
    }

    function cleanup() {
      if (finished) return;
      finished = true;
      activeDragCleanup = null;

      doc.body?.classList.remove("dock-drag-pending");
      if (active) {
        doc.body?.classList.remove("resizing", "dock-dragging");
        tabEl.classList.remove("dock-tab-dragging");
        hideDropFeedback();
        setTimeout(() => {
          tabEl._dockSuppressClick = false;
        }, 0);
      }
      if (win) {
        win.removeEventListener("pointermove", onMove);
        win.removeEventListener("pointerup", onUp);
        win.removeEventListener("pointercancel", onCancel);
        win.removeEventListener("keydown", onKeydown);
        win.removeEventListener("blur", onCancel);
      }
    }

    function onUp(upEv) {
      if (finished || upEv.pointerId !== pointerId) return;
      const hit = active ? currentHit : null;
      const wasActive = active;
      cleanup();

      if (wasActive && hit) {
        movePanel(panelId, hit.targetLeafId, hit.zone, {
          insertIndex: hit.insertIndex,
        });
      }
    }

    function onCancel(cancelEv) {
      if (cancelEv && cancelEv.pointerId != null && cancelEv.pointerId !== pointerId) return;
      cleanup();
    }

    function onKeydown(keyEv) {
      if (keyEv.key === "Escape") {
        cleanup();
      }
    }

    activeDragCleanup = cleanup;
    if (win) {
      win.addEventListener("pointermove", onMove);
      win.addEventListener("pointerup", onUp);
      win.addEventListener("pointercancel", onCancel);
      win.addEventListener("keydown", onKeydown);
      win.addEventListener("blur", onCancel);
    }
  }

  // ==========================================================================
  // Incremental DOM Reconciler (Preserves CodeMirror, Focus & Scroll State)
  // ==========================================================================

  function createLeafElement(leafId, isMaximizedView = false) {
    const leafEl = doc.createElement("section");
    leafEl.className = isMaximizedView ? "dock-leaf dock-leaf-maximized" : "dock-leaf";
    leafEl.setAttribute("data-leaf-id", leafId);

    const headerEl = doc.createElement("header");
    headerEl.className = "dock-leaf-header";
    headerEl.setAttribute("data-leaf-id", leafId);

    const filesBtnEl = doc.createElement("button");
    filesBtnEl.type = "button";
    filesBtnEl.className = "dock-leaf-files-btn dock-hidden";
    filesBtnEl.title = "Open Files Drawer";
    filesBtnEl.setAttribute("aria-label", "Open Files Drawer");
    filesBtnEl.appendChild(buildFilesDrawerIcon(doc));
    const filesLabelEl = doc.createElement("span");
    filesLabelEl.textContent = "Files";
    filesBtnEl.appendChild(filesLabelEl);

    const tabsEl = doc.createElement("div");
    tabsEl.className = "dock-tabs";
    tabsEl.setAttribute("role", "tablist");

    const actionsEl = doc.createElement("div");
    actionsEl.className = "dock-leaf-actions";

    const toolsEl = doc.createElement("div");
    toolsEl.className = "dock-leaf-tools";

    const newTermBtnEl = doc.createElement("button");
    newTermBtnEl.type = "button";
    newTermBtnEl.className = "dock-leaf-new-term-btn dock-hidden";
    newTermBtnEl.title = "New Terminal";
    newTermBtnEl.setAttribute("aria-label", "New Terminal");
    newTermBtnEl.appendChild(buildPlusIcon(doc));

    const maxBtnEl = doc.createElement("button");
    maxBtnEl.type = "button";
    maxBtnEl.className = "dock-leaf-max-btn";

    actionsEl.appendChild(toolsEl);
    actionsEl.appendChild(newTermBtnEl);
    actionsEl.appendChild(maxBtnEl);
    headerEl.appendChild(filesBtnEl);
    headerEl.appendChild(tabsEl);
    headerEl.appendChild(actionsEl);

    const bodyEl = doc.createElement("div");
    bodyEl.className = "dock-leaf-body";
    bodyEl.setAttribute("data-leaf-id", leafId);

    leafEl.appendChild(headerEl);
    leafEl.appendChild(bodyEl);

    leafEl.addEventListener(
      "pointerdown",
      () => {
        if (destroyed) return;
        const curLeafId = leafEl.getAttribute("data-leaf-id");
        const curPanelId = leafEl.getAttribute("data-active-panel") || null;
        if (curLeafId) recordActiveLeaf(curLeafId, curPanelId);
      },
      { passive: true }
    );

    const dom = {
      el: leafEl,
      headerEl,
      filesBtnEl,
      tabsEl,
      toolsEl,
      newTermBtnEl,
      maxBtnEl,
      bodyEl,
      renderedPortalSlot: null,
      renderedPortalFor: null,
    };
    leafEl._dockType = "leaf";
    leafEl._dockId = leafId;
    leafEl._dockLeafDom = dom;
    return dom;
  }

  function buildTabElement(leafId, panelId, isActive, allowClose) {
    const desc = panelRegistry.get(panelId) || { title: panelId, closable: true };
    const panelKind = desc.kind || inferPanelKind(panelId) || "";

    const tabEl = doc.createElement("div");
    const hasClose = desc.closable !== false && allowClose;
    const isDirty = Boolean(desc.dirty);
    tabEl.className = `dock-tab${isActive ? " active" : ""}${isDirty ? " dock-tab-dirty" : ""}${hasClose ? "" : " dock-tab-no-close"}`;
    tabEl.setAttribute("role", "tab");
    tabEl.setAttribute("aria-selected", isActive ? "true" : "false");
    tabEl.setAttribute("tabindex", isActive ? "0" : "-1");
    tabEl.setAttribute("data-panel-id", panelId);
    tabEl.setAttribute("data-leaf-id", leafId);
    if (panelKind) {
      tabEl.setAttribute("data-panel-kind", panelKind);
    }

    const iconSpec = desc.iconEl ?? desc.icon ?? null;
    if (iconSpec) {
      const iconNode = resolveTabIconNode(doc, iconSpec);
      if (iconNode) {
        const iconWrap = doc.createElement("span");
        iconWrap.className = "dock-tab-icon";
        iconWrap.appendChild(iconNode);
        tabEl.appendChild(iconWrap);
      }
    }

    const titleEl = doc.createElement("span");
    titleEl.className = "dock-tab-title";
    const tabTitle = desc.title || panelId;
    const tabTooltip = desc.tooltip || tabTitle;
    titleEl.textContent = tabTitle;
    titleEl.title = tabTooltip;
    tabEl.title = tabTooltip;
    tabEl.appendChild(titleEl);

    if (desc.badge) {
      const badgeEl = doc.createElement("span");
      badgeEl.className = "dock-tab-badge";
      badgeEl.textContent = String(desc.badge);
      tabEl.appendChild(badgeEl);
    }

    const dirtyDotEl = doc.createElement("span");
    dirtyDotEl.className = "dock-tab-dirty-dot";
    dirtyDotEl.title = "Unsaved changes";
    dirtyDotEl.setAttribute("aria-hidden", "true");
    tabEl.appendChild(dirtyDotEl);

    if (desc.closable !== false) {
      const closeBtn = doc.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = allowClose ? "dock-tab-close" : "dock-tab-close dock-hidden";
      closeBtn.disabled = !allowClose;
      const label = `Close ${desc.title || panelId}`;
      closeBtn.title = label;
      closeBtn.setAttribute("aria-label", label);
      closeBtn.appendChild(buildCloseIcon(doc));

      closeBtn.addEventListener("pointerdown", (ev) => {
        ev.stopPropagation();
      });
      closeBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closePanel(panelId);
      });
      tabEl.appendChild(closeBtn);
    }

    tabEl.addEventListener("pointerdown", (ev) => {
      if (ev.button === 1) {
        // Middle click closes closable tab
        if (canClosePanel(panelId)) {
          ev.preventDefault();
          closePanel(panelId);
        }
        return;
      }
      if (ev.button !== 0) return;
      startTabDrag(ev, panelId, leafId, tabEl);
    });

    tabEl.addEventListener("click", () => {
      if (tabEl._dockSuppressClick) {
        tabEl._dockSuppressClick = false;
        return;
      }
      if (mobileSplit) {
        const slotRole =
          typeof tabEl.closest === "function"
            ? tabEl.closest(".dock-mobile-split-pane")?.getAttribute("data-mobile-split-slot")
            : null;
        activatePanel(panelId);
        if (
          slotRole === "primary" &&
          mobileSplit.primaryPanelId !== panelId &&
          mobileSplit.secondaryPanelId !== panelId
        ) {
          setMobileSplit({ ...mobileSplit, primaryPanelId: panelId, focusedSlot: "primary" });
        } else if (
          slotRole === "secondary" &&
          mobileSplit.secondaryPanelId !== panelId &&
          mobileSplit.primaryPanelId !== panelId
        ) {
          setMobileSplit({ ...mobileSplit, secondaryPanelId: panelId, focusedSlot: "secondary" });
        } else if (slotRole === "primary" || slotRole === "secondary") {
          focusMobileSplitSlot(slotRole);
        }
        return;
      }
      if (maximizedPanelId && maximizedPanelId !== panelId) {
        activatePanel(panelId);
        setMaximized(panelId, { transient: maximizedTransient });
        return;
      }
      activatePanel(panelId);
    });

    tabEl.addEventListener("contextmenu", (ev) => {
      if (destroyed) return;
      ev.preventDefault();
      ev.stopPropagation();
      openTabContextMenu(ev, leafId, panelId, tabEl);
    });

    tabEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        if (mobileSplit) {
          const slotRole =
            typeof tabEl.closest === "function"
              ? tabEl.closest(".dock-mobile-split-pane")?.getAttribute("data-mobile-split-slot")
              : null;
          activatePanel(panelId);
          if (
            slotRole === "primary" &&
            mobileSplit.primaryPanelId !== panelId &&
            mobileSplit.secondaryPanelId !== panelId
          ) {
            setMobileSplit({ ...mobileSplit, primaryPanelId: panelId, focusedSlot: "primary" });
          } else if (
            slotRole === "secondary" &&
            mobileSplit.secondaryPanelId !== panelId &&
            mobileSplit.primaryPanelId !== panelId
          ) {
            setMobileSplit({ ...mobileSplit, secondaryPanelId: panelId, focusedSlot: "secondary" });
          } else if (slotRole === "primary" || slotRole === "secondary") {
            focusMobileSplitSlot(slotRole);
          }
          return;
        }
        if (maximizedPanelId && maximizedPanelId !== panelId) {
          activatePanel(panelId);
          setMaximized(panelId, { transient: maximizedTransient });
          return;
        }
        activatePanel(panelId);
      }
    });

    return tabEl;
  }

  function updateLeafDom(dom, leafNode, activeContentEls, activeToolsEls, viewOpts = false) {
    const isMaximizedView = typeof viewOpts === "boolean" ? viewOpts : Boolean(viewOpts?.isMaximizedView);
    const isMobileSplit = typeof viewOpts === "object" && Boolean(viewOpts?.isMobileSplit);
    const forcedActivePanelId = typeof viewOpts === "object" ? viewOpts?.forcedActivePanelId || null : null;
    const mobileToolsHostEl = typeof viewOpts === "object" ? viewOpts?.mobileToolsHostEl || null : null;
    const activePanelId = forcedActivePanelId || (isMaximizedView ? maximizedPanelId : leafNode.activeTab);
    const activeDesc = panelRegistry.get(activePanelId);
    const activeKind = inferPanelKind(activePanelId) || "";
    const totalOpen = collectPanelIds(tree).length;

    dom.el.setAttribute("data-leaf-id", leafNode.id);
    dom.el.setAttribute("data-active-panel", activePanelId || "");
    dom.el.setAttribute("data-active-kind", activeKind);

    const showFilesBtn =
      !isMobileSplit &&
      typeof onMobileFilesToggle === "function" &&
      activeKind === "file";
    dom.filesBtnEl.classList.toggle("dock-hidden", !showFilesBtn);
    if (showFilesBtn) {
      dom.filesBtnEl.onclick = (ev) => {
        ev.stopPropagation();
        onMobileFilesToggle({ leafId: leafNode.id, activePanelId });
      };
    } else {
      dom.filesBtnEl.onclick = null;
    }

    // Rebuild lightweight tab strip
    dom.tabsEl.replaceChildren();
    let activeTabEl = null;
    for (const tabId of leafNode.tabs) {
      const desc = panelRegistry.get(tabId);
      const allowClose = totalOpen > 1 && desc?.closable !== false;
      const isActive = tabId === activePanelId;
      const tabEl = buildTabElement(leafNode.id, tabId, isActive, allowClose);
      if (isActive) activeTabEl = tabEl;
      dom.tabsEl.appendChild(tabEl);
    }

    // Keep the active tab (and its close button) scrolled into view if tabs overflow
    if (activeTabEl) {
      const ensureActiveVisible = () => {
        if (destroyed || activeTabEl.parentNode !== dom.tabsEl) return;
        const viewW = dom.tabsEl.clientWidth;
        if (!(viewW > 0) || !(dom.tabsEl.scrollWidth > viewW)) return;
        const left = activeTabEl.offsetLeft;
        const right = left + activeTabEl.offsetWidth;
        if (right > dom.tabsEl.scrollLeft + viewW) {
          dom.tabsEl.scrollLeft = Math.max(0, right - viewW);
        } else if (left < dom.tabsEl.scrollLeft) {
          dom.tabsEl.scrollLeft = left;
        }
      };
      if (dom.tabsEl.clientWidth > 0) {
        ensureActiveVisible();
      } else if (win && typeof win.requestAnimationFrame === "function") {
        win.requestAnimationFrame(ensureActiveVisible);
      }
    }

    // Mount active panel headerToolsEl without destroying prior toolsEl
    const desiredTools = activeDesc?.headerToolsEl || null;
    const toolsTargetEl = isMobileSplit && mobileToolsHostEl ? mobileToolsHostEl : dom.toolsEl;
    if (isMobileSplit && mobileToolsHostEl) {
      while (dom.toolsEl.firstChild) {
        parkEl.appendChild(dom.toolsEl.firstChild);
      }
    }
    if (desiredTools) {
      activeToolsEls.add(desiredTools);
      if (desiredTools.parentNode !== toolsTargetEl) {
        while (toolsTargetEl.firstChild) {
          parkEl.appendChild(toolsTargetEl.firstChild);
        }
        toolsTargetEl.appendChild(desiredTools);
      }
    } else {
      while (toolsTargetEl.firstChild) {
        parkEl.appendChild(toolsTargetEl.firstChild);
      }
    }
    if (mobileToolsHostEl) {
      const showInlineTools = Boolean(desiredTools) && activePanelId !== "preview";
      mobileToolsHostEl.classList.toggle("dock-hidden", !showInlineTools);
    }

    // Terminal '+' Quick-Add button (visible when any tab in this leaf is kind === "terminal")
    const showNewTermBtn =
      !isMobileSplit &&
      typeof onNewTerminal === "function" &&
      leafNode.tabs.some((tid) => inferPanelKind(tid) === "terminal");
    dom.newTermBtnEl.classList.toggle("dock-hidden", !showNewTermBtn);
    if (showNewTermBtn) {
      dom.newTermBtnEl.onclick = (ev) => {
        ev.stopPropagation();
        onNewTerminal({ targetLeafId: leafNode.id, activePanelId });
      };
    } else {
      dom.newTermBtnEl.onclick = null;
    }

    // Maximize / Restore button
    const isThisMax = Boolean(maximizedPanelId && maximizedPanelId === activePanelId);
    dom.maxBtnEl.className = isThisMax ? "dock-leaf-max-btn active" : "dock-leaf-max-btn";
    const maxTitle = isThisMax ? "Restore split layout" : `Maximize ${activeDesc?.title || activePanelId}`;
    dom.maxBtnEl.title = maxTitle;
    dom.maxBtnEl.setAttribute("aria-label", maxTitle);
    dom.maxBtnEl.setAttribute("aria-pressed", isThisMax ? "true" : "false");
    dom.maxBtnEl.replaceChildren(isThisMax ? buildRestoreIcon(doc) : buildMaximizeIcon(doc));
    dom.maxBtnEl.onclick = (ev) => {
      ev.stopPropagation();
      toggleMaximized(activePanelId);
    };

    // Mount body content: portal slot OR regular element (NEVER detach if already mounted!)
    if (activeDesc?.portalEl) {
      // Rescue any regular panel currently inside bodyEl
      for (const child of Array.from(dom.bodyEl.childNodes)) {
        if (child !== dom.renderedPortalSlot) {
          if (child.classList?.contains("dock-portal-slot")) {
            child.remove();
          } else {
            parkEl.appendChild(child);
          }
        }
      }
      if (!dom.renderedPortalSlot || dom.renderedPortalSlot.parentNode !== dom.bodyEl) {
        const slot = doc.createElement("div");
        slot.className = "dock-portal-slot";
        dom.bodyEl.appendChild(slot);
        dom.renderedPortalSlot = slot;
      }
      dom.renderedPortalSlot.setAttribute("data-portal-for", activePanelId);
      dom.renderedPortalFor = activePanelId;
      portalSlotEls.set(activePanelId, dom.renderedPortalSlot);
    } else if (activeDesc?.el) {
      activeContentEls.add(activeDesc.el);
      if (dom.renderedPortalSlot && dom.renderedPortalSlot.parentNode === dom.bodyEl) {
        dom.renderedPortalSlot.remove();
      }
      dom.renderedPortalSlot = null;
      dom.renderedPortalFor = null;

      if (activeDesc.el.parentNode !== dom.bodyEl) {
        for (const child of Array.from(dom.bodyEl.childNodes)) {
          if (child.classList?.contains("dock-portal-slot")) {
            child.remove();
          } else {
            parkEl.appendChild(child);
          }
        }
        dom.bodyEl.appendChild(activeDesc.el);
      } else {
        // Already mounted in place! Just strip any stray sibling nodes
        for (const child of Array.from(dom.bodyEl.childNodes)) {
          if (child !== activeDesc.el) {
            if (child.classList?.contains("dock-portal-slot")) {
              child.remove();
            } else {
              parkEl.appendChild(child);
            }
          }
        }
      }
    } else {
      for (const child of Array.from(dom.bodyEl.childNodes)) {
        if (child.classList?.contains("dock-portal-slot")) {
          child.remove();
        } else {
          parkEl.appendChild(child);
        }
      }
      dom.renderedPortalSlot = null;
      dom.renderedPortalFor = null;
    }

    if (!isMaximizedView && !isMobileSplit) {
      leafDomMap.set(leafNode.id, dom);
    }
  }

  function createSplitElement(splitNode) {
    const splitEl = doc.createElement("div");
    const firstSlot = doc.createElement("div");
    firstSlot.className = "dock-split-child dock-split-first";

    const splitterEl = doc.createElement("div");
    splitterEl.setAttribute("role", "separator");
    splitterEl.setAttribute("tabindex", "0");
    splitterEl.setAttribute("aria-valuemin", String(Math.round(MIN_SPLIT_RATIO * 100)));
    splitterEl.setAttribute("aria-valuemax", String(Math.round(MAX_SPLIT_RATIO * 100)));
    splitterEl.title = "Drag to resize (double-click to reset 50/50)";

    const secondSlot = doc.createElement("div");
    secondSlot.className = "dock-split-child dock-split-second";

    splitEl.appendChild(firstSlot);
    splitEl.appendChild(splitterEl);
    splitEl.appendChild(secondSlot);

    const dom = {
      el: splitEl,
      firstSlot,
      splitterEl,
      secondSlot,
      splitId: splitNode.id,
      dir: splitNode.dir,
    };

    splitterEl.addEventListener("pointerdown", (ev) => {
      startSplitterDrag(ev, dom.splitId, dom.dir, splitEl, splitterEl, firstSlot, secondSlot);
    });
    splitterEl.addEventListener("dblclick", (ev) => {
      ev.preventDefault();
      const res = setSplitRatioInTree(tree, dom.splitId, 0.5);
      if (res.changed) {
        tree = res.tree;
        firstSlot.style.flex = "0.5 1 0%";
        secondSlot.style.flex = "0.5 1 0%";
        splitterEl.setAttribute("aria-valuenow", "50");
        syncPortals();
        save();
        emitLayoutChange("resize");
      }
    });
    splitterEl.addEventListener("keydown", (ev) => {
      handleSplitterKeydown(ev, dom.splitId, dom.dir, firstSlot, secondSlot, splitterEl);
    });

    splitEl._dockType = "split";
    splitEl._dockId = splitNode.id;
    splitEl._dockSplitDom = dom;
    return dom;
  }

  function reconcileNode(slotEl, node, activeContentEls, activeToolsEls) {
    const existing = slotEl.firstElementChild;

    if (node.type === "leaf") {
      let leafDom;
      if (existing && existing._dockType === "leaf" && existing._dockId === node.id) {
        leafDom = existing._dockLeafDom;
      } else {
        if (existing) {
          rescueRegisteredNodesIn(existing);
          existing.remove();
        }
        leafDom = createLeafElement(node.id, false);
        slotEl.appendChild(leafDom.el);
      }
      updateLeafDom(leafDom, node, activeContentEls, activeToolsEls, false);
      return;
    }

    if (node.type === "split") {
      let splitDom;
      if (existing && existing._dockType === "split" && existing._dockId === node.id) {
        splitDom = existing._dockSplitDom;
      } else {
        if (existing) {
          rescueRegisteredNodesIn(existing);
          existing.remove();
        }
        splitDom = createSplitElement(node);
        slotEl.appendChild(splitDom.el);
      }

      splitDom.splitId = node.id;
      splitDom.dir = node.dir;
      splitDom.el.className = `dock-split dock-split-${node.dir}`;
      splitDom.el.setAttribute("data-split-id", node.id);
      splitDom.el.setAttribute("data-dir", node.dir);

      splitDom.splitterEl.className = `dock-splitter dock-splitter-${node.dir}`;
      splitDom.splitterEl.setAttribute("data-split-id", node.id);
      splitDom.splitterEl.setAttribute(
        "aria-orientation",
        node.dir === "row" ? "vertical" : "horizontal"
      );
      splitDom.splitterEl.setAttribute("aria-valuenow", String(Math.round(node.ratio * 100)));

      const r = clampRatio(node.ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
      splitDom.firstSlot.style.flex = `${r} 1 0%`;
      splitDom.secondSlot.style.flex = `${1 - r} 1 0%`;

      reconcileNode(splitDom.firstSlot, node.first, activeContentEls, activeToolsEls);
      reconcileNode(splitDom.secondSlot, node.second, activeContentEls, activeToolsEls);
    }
  }

  let maximizedLeafDom = null;
  let mobileSplitDom = null;
  let activeMobileSplitterCleanup = null;

  function buildTransientLeaf(panelId, fallbackLeafId) {
    const realLeaf = findLeafByPanel(tree, panelId);
    const kind = inferPanelKind(panelId);
    if (kind === "file" || kind === "terminal") {
      const sameKind = tree
        ? collectPanelIds(tree).filter((tid) => inferPanelKind(tid) === kind)
        : [];
      const tabs = sameKind.includes(panelId) ? sameKind : [panelId, ...sameKind];
      return {
        id: realLeaf ? realLeaf.id : fallbackLeafId,
        tabs,
        activeTab: panelId,
      };
    }
    return {
      id: realLeaf ? realLeaf.id : fallbackLeafId,
      tabs: [panelId],
      activeTab: panelId,
    };
  }

  function resolveMobileSplitLabel(panelId) {
    const desc = panelRegistry.get(panelId);
    if (typeof getMobileSplitPanelLabel === "function") {
      const custom = getMobileSplitPanelLabel(panelId, desc);
      if (typeof custom === "string" && custom.length > 0) return custom;
    }
    if (typeof desc?.mobileLabel === "string" && desc.mobileLabel.length > 0) {
      return desc.mobileLabel;
    }
    if (panelId === "preview") return "Preview";
    if (panelId === "agent") return "AI";
    if (panelId === "debugger") return "LiveDebugger";
    if (panelId === "database") return "Database";
    if (panelId === "env") return "Env";
    if (panelId === "logs") return "Logs";
    const kind = inferPanelKind(panelId);
    if (kind === "file") return "Code";
    if (kind === "terminal") return "Terminal";
    return desc?.title || panelId || "";
  }

  function syncMobileSplitFocusDom() {
    if (!mobileSplit || !mobileSplitDom) return;
    const collapsed = mobileSplit.collapsedSlot || null;
    let focused = mobileSplit.focusedSlot === "secondary" ? "secondary" : "primary";
    if (collapsed && focused === collapsed) {
      focused = collapsed === "primary" ? "secondary" : "primary";
    }
    mobileSplitLayerEl.setAttribute("data-mobile-split-focused", focused);
    const pFocused = focused === "primary" && collapsed !== "primary";
    const sFocused = focused === "secondary" && collapsed !== "secondary";
    mobileSplitDom.primaryPaneEl.classList.toggle("dock-mobile-pane-focused", pFocused);
    mobileSplitDom.secondaryPaneEl.classList.toggle("dock-mobile-pane-focused", sFocused);
    mobileSplitDom.primaryBar.pickerBtnEl.classList.toggle("focused", pFocused);
    mobileSplitDom.secondaryBar.pickerBtnEl.classList.toggle("focused", sFocused);
  }

  function focusMobileSplitSlot(slot) {
    if (destroyed || !mobileSplit) return;
    if (slot !== "primary" && slot !== "secondary") return;
    if (mobileSplit.collapsedSlot === slot) return;
    if (mobileSplit.focusedSlot === slot) return;
    mobileSplit = { ...mobileSplit, focusedSlot: slot };
    syncMobileSplitFocusDom();
    const panelId = slot === "secondary" ? mobileSplit.secondaryPanelId : mobileSplit.primaryPanelId;
    onMobileSplitFocus?.(slot, { panelId, ...mobileSplit });
  }

  function applyMobileSplitRatioToDom(ratio) {
    if (!mobileSplitDom) return;
    const collapsed = mobileSplit?.collapsedSlot || null;
    const r = clampRatio(ratio, MIN_MOBILE_SPLIT_RATIO, MAX_MOBILE_SPLIT_RATIO, DEFAULT_MOBILE_SPLIT_RATIO);
    if (collapsed === "primary") {
      mobileSplitDom.primaryPaneEl.style.flex = "";
      mobileSplitDom.secondaryPaneEl.style.flex = "1 1 0%";
    } else if (collapsed === "secondary") {
      mobileSplitDom.primaryPaneEl.style.flex = "1 1 0%";
      mobileSplitDom.secondaryPaneEl.style.flex = "";
    } else {
      mobileSplitDom.primaryPaneEl.style.flex = `${r} 1 0%`;
      mobileSplitDom.secondaryPaneEl.style.flex = `${1 - r} 1 0%`;
      mobileSplitDom.splitterEl.setAttribute("aria-valuenow", String(Math.round(r * 100)));
    }
  }

  function startMobileSplitterDrag(ev) {
    if (destroyed || !mobileSplit || !mobileSplitDom || mobileSplit.collapsedSlot) return;
    if (ev.pointerType === "mouse" && ev.button !== 0) return;
    ev.preventDefault();
    ev.stopPropagation();
    activeMobileSplitterCleanup?.();

    const { splitterEl } = mobileSplitDom;
    const dir = mobileSplit.direction === "horizontal" ? "horizontal" : "vertical";
    const isHoriz = dir === "horizontal";
    const layerRect = mobileSplitLayerEl.getBoundingClientRect();
    const splitterRect = splitterEl.getBoundingClientRect();
    const axisStart = isHoriz ? layerRect.left : layerRect.top;
    const splitterSize = isHoriz ? splitterRect.width : splitterRect.height;
    const axisLen = (isHoriz ? layerRect.width : layerRect.height) - splitterSize;
    if (axisLen <= 0) return;

    const halfSplitter = splitterSize / 2;
    const pointerId = ev.pointerId;
    const cursorClass = isHoriz ? "resizing-col" : "resizing-row";

    try {
      splitterEl.setPointerCapture?.(pointerId);
    } catch {
      // Synthetic events or unsupported environments
    }

    doc.body?.classList?.add("resizing", cursorClass);
    splitterEl.classList.add("dragging");

    let finished = false;
    let moved = false;

    function onMove(moveEv) {
      if (finished || !mobileSplit) return;
      if (pointerId != null && moveEv.pointerId != null && moveEv.pointerId !== pointerId) return;
      const pos = isHoriz ? moveEv.clientX : moveEv.clientY;
      const rawRatio = (pos - axisStart - halfSplitter) / axisLen;
      const nextRatio = clampRatio(
        rawRatio,
        MIN_MOBILE_SPLIT_RATIO,
        MAX_MOBILE_SPLIT_RATIO,
        DEFAULT_MOBILE_SPLIT_RATIO
      );
      if (Math.abs(nextRatio - mobileSplit.ratio) > 1e-4) {
        mobileSplit = { ...mobileSplit, ratio: nextRatio };
        moved = true;
        applyMobileSplitRatioToDom(nextRatio);
        schedulePortalSync();
      }
    }

    function finish(endEv) {
      if (endEv && pointerId != null && endEv.pointerId != null && endEv.pointerId !== pointerId) return;
      if (finished) return;
      finished = true;
      activeMobileSplitterCleanup = null;

      try {
        if (pointerId != null && splitterEl.hasPointerCapture?.(pointerId)) {
          splitterEl.releasePointerCapture(pointerId);
        }
      } catch {
        // ignore
      }

      doc.body?.classList?.remove("resizing", cursorClass);
      splitterEl.classList.remove("dragging");

      if (win) {
        win.removeEventListener("pointermove", onMove);
        win.removeEventListener("pointerup", finish);
        win.removeEventListener("pointercancel", finish);
        win.removeEventListener("blur", finish);
      }
      splitterEl.removeEventListener("lostpointercapture", finish);

      syncPortals();
      if (moved && mobileSplit) {
        onMobileSplitRatioChange?.(mobileSplit.ratio, { ...mobileSplit });
      }
    }

    activeMobileSplitterCleanup = finish;
    if (win) {
      win.addEventListener("pointermove", onMove);
      win.addEventListener("pointerup", finish);
      win.addEventListener("pointercancel", finish);
      win.addEventListener("blur", finish);
    }
    splitterEl.addEventListener("lostpointercapture", finish);
  }

  function handleMobileSplitterKeydown(ev) {
    if (destroyed || !mobileSplit || mobileSplit.collapsedSlot) return;
    const isHoriz = mobileSplit.direction === "horizontal";
    const decKey = isHoriz ? "ArrowLeft" : "ArrowUp";
    const incKey = isHoriz ? "ArrowRight" : "ArrowDown";
    if (ev.key !== decKey && ev.key !== incKey && ev.key !== "Home" && ev.key !== "End") return;
    ev.preventDefault();

    let targetRatio = mobileSplit.ratio;
    if (ev.key === decKey) targetRatio -= 0.03;
    else if (ev.key === incKey) targetRatio += 0.03;
    else targetRatio = DEFAULT_MOBILE_SPLIT_RATIO;

    const clamped = clampRatio(
      targetRatio,
      MIN_MOBILE_SPLIT_RATIO,
      MAX_MOBILE_SPLIT_RATIO,
      DEFAULT_MOBILE_SPLIT_RATIO
    );
    if (Math.abs(clamped - mobileSplit.ratio) > 1e-4) {
      mobileSplit = { ...mobileSplit, ratio: clamped };
      applyMobileSplitRatioToDom(clamped);
      syncPortals();
      onMobileSplitRatioChange?.(clamped, { ...mobileSplit });
    }
  }

  function createMobilePaneBar(slot) {
    const barEl = doc.createElement("div");
    barEl.className = "dock-mobile-pane-bar";
    barEl.setAttribute("data-mobile-pane-bar", slot);

    const leftEl = doc.createElement("div");
    leftEl.className = "dock-mobile-pane-left";

    const pickerBtnEl = doc.createElement("button");
    pickerBtnEl.type = "button";
    pickerBtnEl.className = "dock-mobile-pane-picker";
    pickerBtnEl.setAttribute("data-mobile-picker-slot", slot);
    pickerBtnEl.setAttribute("aria-haspopup", "dialog");

    const focusDotEl = doc.createElement("span");
    focusDotEl.className = "dock-mobile-pane-focus-dot";
    focusDotEl.setAttribute("aria-hidden", "true");

    const pickerLabelEl = doc.createElement("span");
    pickerLabelEl.className = "dock-mobile-pane-picker-label";

    const pickerChevronEl = doc.createElement("span");
    pickerChevronEl.className = "dock-mobile-pane-picker-chevron";
    pickerChevronEl.setAttribute("aria-hidden", "true");
    pickerChevronEl.appendChild(buildMobileChevronIcon(doc, "down", 13));

    pickerBtnEl.appendChild(focusDotEl);
    pickerBtnEl.appendChild(pickerLabelEl);
    pickerBtnEl.appendChild(pickerChevronEl);

    const filesBtnEl = doc.createElement("button");
    filesBtnEl.type = "button";
    filesBtnEl.className = "dock-leaf-files-btn dock-mobile-pane-files-btn dock-hidden";
    filesBtnEl.title = "Open Files Drawer";
    filesBtnEl.setAttribute("aria-label", "Open Files Drawer");
    filesBtnEl.appendChild(buildFilesDrawerIcon(doc));
    const filesLabelEl = doc.createElement("span");
    filesLabelEl.textContent = "Files";
    filesBtnEl.appendChild(filesLabelEl);

    const newTermBtnEl = doc.createElement("button");
    newTermBtnEl.type = "button";
    newTermBtnEl.className = "dock-mobile-pane-new-term-btn dock-hidden";
    newTermBtnEl.title = "New Terminal";
    newTermBtnEl.setAttribute("aria-label", "New Terminal");
    newTermBtnEl.appendChild(buildMobilePlusIcon(doc, 13));

    leftEl.appendChild(pickerBtnEl);
    leftEl.appendChild(filesBtnEl);
    leftEl.appendChild(newTermBtnEl);

    const toolsEl = doc.createElement("div");
    toolsEl.className = "dock-mobile-pane-tools dock-hidden";

    const actionsEl = doc.createElement("div");
    actionsEl.className = "dock-mobile-pane-actions";

    let swapBtnEl = null;
    if (slot === "primary") {
      swapBtnEl = doc.createElement("button");
      swapBtnEl.type = "button";
      swapBtnEl.className = "dock-mobile-pane-action-btn dock-mobile-pane-swap-btn";
      swapBtnEl.title = "Swap panes";
      swapBtnEl.setAttribute("aria-label", "Swap panes");
      swapBtnEl.appendChild(buildMobileSwapIcon(doc, "vertical", 14));
      swapBtnEl.addEventListener("pointerdown", (ev) => {
        ev.stopPropagation();
      });
      swapBtnEl.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (destroyed || !mobileSplit || mobileSplit.collapsedSlot) return;
        if (typeof onMobileSplitSwap === "function") {
          onMobileSplitSwap({ ...mobileSplit });
          return;
        }
        const nextFocus = mobileSplit.focusedSlot === "primary" ? "secondary" : "primary";
        setMobileSplit({
          ...mobileSplit,
          primaryPanelId: mobileSplit.secondaryPanelId,
          secondaryPanelId: mobileSplit.primaryPanelId,
          focusedSlot: nextFocus,
        });
      });
      actionsEl.appendChild(swapBtnEl);
    }

    const collapseBtnEl = doc.createElement("button");
    collapseBtnEl.type = "button";
    collapseBtnEl.className = "dock-mobile-pane-action-btn dock-mobile-pane-collapse-btn";
    collapseBtnEl.title = "Collapse pane";
    collapseBtnEl.setAttribute("aria-label", "Collapse pane");
    collapseBtnEl.setAttribute("data-mobile-collapse-slot", slot);
    collapseBtnEl.appendChild(buildMobileChevronIcon(doc, slot === "primary" ? "up" : "down", 14));
    collapseBtnEl.addEventListener("pointerdown", (ev) => {
      ev.stopPropagation();
    });
    collapseBtnEl.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (destroyed || !mobileSplit || mobileSplit.collapsedSlot) return;
      if (typeof onMobileSplitCollapse === "function") {
        onMobileSplitCollapse(slot, { ...mobileSplit });
        return;
      }
      setMobileSplit({
        ...mobileSplit,
        collapsedSlot: slot,
        focusedSlot: slot === "primary" ? "secondary" : "primary",
      });
    });
    actionsEl.appendChild(collapseBtnEl);

    pickerBtnEl.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (destroyed || !mobileSplit) return;
      focusMobileSplitSlot(slot);
      const panelId = slot === "secondary" ? mobileSplit.secondaryPanelId : mobileSplit.primaryPanelId;
      onMobileSplitPickerOpen?.({ slot, panelId, direction: mobileSplit.direction });
    });

    barEl.appendChild(leftEl);
    barEl.appendChild(toolsEl);
    barEl.appendChild(actionsEl);

    return {
      el: barEl,
      leftEl,
      pickerBtnEl,
      pickerLabelEl,
      filesBtnEl,
      newTermBtnEl,
      toolsEl,
      actionsEl,
      swapBtnEl,
      collapseBtnEl,
    };
  }

  function createMobileCollapsedBar(slot) {
    const barEl = doc.createElement("div");
    barEl.className = `dock-mobile-collapsed-bar dock-mobile-collapsed-${slot} dock-mobile-collapsed-vertical dock-hidden`;
    barEl.setAttribute("data-mobile-collapsed-slot", slot);

    const expandBtnEl = doc.createElement("button");
    expandBtnEl.type = "button";
    expandBtnEl.className = "dock-mobile-collapsed-expand";
    expandBtnEl.setAttribute("data-mobile-expand-slot", slot);

    const chevronEl = doc.createElement("span");
    chevronEl.className = "dock-mobile-collapsed-chevron";
    chevronEl.setAttribute("aria-hidden", "true");
    chevronEl.appendChild(buildMobileChevronIcon(doc, slot === "primary" ? "down" : "up", 14));

    const labelEl = doc.createElement("span");
    labelEl.className = "dock-mobile-collapsed-label";

    const hintEl = doc.createElement("span");
    hintEl.className = "dock-mobile-collapsed-hint";
    hintEl.textContent = "Tap to expand";

    expandBtnEl.appendChild(chevronEl);
    expandBtnEl.appendChild(labelEl);
    expandBtnEl.appendChild(hintEl);

    expandBtnEl.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (destroyed || !mobileSplit) return;
      if (typeof onMobileSplitRestore === "function") {
        onMobileSplitRestore(slot, { ...mobileSplit });
        return;
      }
      setMobileSplit({
        ...mobileSplit,
        collapsedSlot: null,
        focusedSlot: slot,
      });
    });

    const closeBtnEl = doc.createElement("button");
    closeBtnEl.type = "button";
    closeBtnEl.className = "dock-mobile-collapsed-close";
    closeBtnEl.title = "Close split pane";
    closeBtnEl.setAttribute("aria-label", "Close split pane");
    closeBtnEl.setAttribute("data-mobile-close-split-slot", slot);
    closeBtnEl.appendChild(buildMobileCloseIcon(doc, 14));

    closeBtnEl.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (destroyed || !mobileSplit) return;
      const remainingSlot = slot === "primary" ? "secondary" : "primary";
      const remainingPanelId =
        remainingSlot === "primary" ? mobileSplit.primaryPanelId : mobileSplit.secondaryPanelId;
      if (typeof onMobileSplitClose === "function") {
        onMobileSplitClose(slot, { remainingSlot, remainingPanelId, ...mobileSplit });
        return;
      }
      setMaximized(remainingPanelId, { transient: true });
    });

    barEl.appendChild(expandBtnEl);
    barEl.appendChild(closeBtnEl);

    return {
      el: barEl,
      expandBtnEl,
      chevronEl,
      labelEl,
      hintEl,
      closeBtnEl,
    };
  }

  function updateMobilePaneBar(bar, slot, dir, panelId, leafId, collapsedSlot) {
    const label = resolveMobileSplitLabel(panelId);
    const kind = inferPanelKind(panelId) || "";
    const posName =
      dir === "horizontal"
        ? slot === "primary"
          ? "Left pane"
          : "Right pane"
        : slot === "primary"
          ? "Top pane"
          : "Bottom pane";

    bar.pickerLabelEl.textContent = label;
    bar.pickerBtnEl.setAttribute("aria-label", `Choose panel for ${posName}, ${label}`);
    bar.pickerBtnEl.title = `Choose panel for ${posName}`;

    const showFiles = typeof onMobileFilesToggle === "function" && kind === "file";
    bar.filesBtnEl.classList.toggle("dock-hidden", !showFiles);
    if (showFiles) {
      bar.filesBtnEl.onclick = (ev) => {
        ev.stopPropagation();
        focusMobileSplitSlot(slot);
        onMobileFilesToggle({ leafId, activePanelId: panelId, slot });
      };
    } else {
      bar.filesBtnEl.onclick = null;
    }

    const showNewTerm = typeof onNewTerminal === "function" && kind === "terminal";
    bar.newTermBtnEl.classList.toggle("dock-hidden", !showNewTerm);
    if (showNewTerm) {
      bar.newTermBtnEl.onclick = (ev) => {
        ev.stopPropagation();
        focusMobileSplitSlot(slot);
        onNewTerminal({ targetLeafId: leafId, activePanelId: panelId, slot });
      };
    } else {
      bar.newTermBtnEl.onclick = null;
    }

    const canCollapseOrSwap = !collapsedSlot;
    if (bar.swapBtnEl) {
      bar.swapBtnEl.classList.toggle("dock-hidden", !canCollapseOrSwap);
      bar.swapBtnEl.disabled = !canCollapseOrSwap;
      bar.swapBtnEl.replaceChildren(buildMobileSwapIcon(doc, dir, 14));
    }

    const collapseChevronDir =
      dir === "horizontal"
        ? slot === "primary"
          ? "left"
          : "right"
        : slot === "primary"
          ? "up"
          : "down";
    bar.collapseBtnEl.classList.toggle("dock-hidden", !canCollapseOrSwap);
    bar.collapseBtnEl.disabled = !canCollapseOrSwap;
    bar.collapseBtnEl.replaceChildren(buildMobileChevronIcon(doc, collapseChevronDir, 14));
  }

  function updateMobileCollapsedBar(bar, slot, dir, panelId) {
    const label = resolveMobileSplitLabel(panelId);
    bar.el.className = `dock-mobile-collapsed-bar dock-mobile-collapsed-${slot} dock-mobile-collapsed-${dir}`;
    const expandDir =
      dir === "horizontal"
        ? slot === "primary"
          ? "right"
          : "left"
        : slot === "primary"
          ? "down"
          : "up";
    bar.chevronEl.replaceChildren(buildMobileChevronIcon(doc, expandDir, 14));
    bar.labelEl.textContent = label;
    bar.expandBtnEl.setAttribute("aria-label", `Expand ${label} pane`);
    bar.expandBtnEl.title = `Expand ${label} pane`;
  }

  function ensureMobileSplitDom() {
    if (mobileSplitDom) return mobileSplitDom;

    const primaryCollapsedBar = createMobileCollapsedBar("primary");
    const secondaryCollapsedBar = createMobileCollapsedBar("secondary");

    const primaryPaneEl = doc.createElement("div");
    primaryPaneEl.className = "dock-mobile-split-pane dock-mobile-split-primary";
    primaryPaneEl.setAttribute("data-mobile-split-slot", "primary");

    const splitterEl = doc.createElement("div");
    splitterEl.className = "dock-mobile-splitter dock-mobile-splitter-vertical";
    splitterEl.setAttribute("role", "separator");
    splitterEl.setAttribute("tabindex", "0");
    splitterEl.setAttribute("aria-valuemin", String(Math.round(MIN_MOBILE_SPLIT_RATIO * 100)));
    splitterEl.setAttribute("aria-valuemax", String(Math.round(MAX_MOBILE_SPLIT_RATIO * 100)));
    splitterEl.title = "Drag to resize split panes";

    const pillEl = doc.createElement("span");
    pillEl.className = "dock-mobile-splitter-pill";
    pillEl.setAttribute("aria-hidden", "true");
    splitterEl.appendChild(pillEl);

    const secondaryPaneEl = doc.createElement("div");
    secondaryPaneEl.className = "dock-mobile-split-pane dock-mobile-split-secondary";
    secondaryPaneEl.setAttribute("data-mobile-split-slot", "secondary");

    const primaryBar = createMobilePaneBar("primary");
    const secondaryBar = createMobilePaneBar("secondary");
    const primaryLeafDom = createLeafElement("mobile-split-primary", false);
    const secondaryLeafDom = createLeafElement("mobile-split-secondary", false);

    primaryPaneEl.appendChild(primaryBar.el);
    primaryPaneEl.appendChild(primaryLeafDom.el);
    secondaryPaneEl.appendChild(secondaryBar.el);
    secondaryPaneEl.appendChild(secondaryLeafDom.el);

    primaryPaneEl.addEventListener("pointerdown", () => focusMobileSplitSlot("primary"), { passive: true });
    primaryPaneEl.addEventListener("focusin", () => focusMobileSplitSlot("primary"));
    secondaryPaneEl.addEventListener("pointerdown", () => focusMobileSplitSlot("secondary"), { passive: true });
    secondaryPaneEl.addEventListener("focusin", () => focusMobileSplitSlot("secondary"));

    mobileSplitLayerEl.appendChild(primaryCollapsedBar.el);
    mobileSplitLayerEl.appendChild(primaryPaneEl);
    mobileSplitLayerEl.appendChild(splitterEl);
    mobileSplitLayerEl.appendChild(secondaryPaneEl);
    mobileSplitLayerEl.appendChild(secondaryCollapsedBar.el);

    splitterEl.addEventListener("pointerdown", startMobileSplitterDrag);
    splitterEl.addEventListener("dblclick", (ev) => {
      if (destroyed || !mobileSplit || mobileSplit.collapsedSlot) return;
      ev.preventDefault();
      mobileSplit = { ...mobileSplit, ratio: DEFAULT_MOBILE_SPLIT_RATIO };
      applyMobileSplitRatioToDom(DEFAULT_MOBILE_SPLIT_RATIO);
      syncPortals();
      onMobileSplitRatioChange?.(mobileSplit.ratio, { ...mobileSplit });
    });
    splitterEl.addEventListener("keydown", handleMobileSplitterKeydown);

    mobileSplitDom = {
      primaryCollapsedBar,
      secondaryCollapsedBar,
      primaryPaneEl,
      splitterEl,
      secondaryPaneEl,
      primaryBar,
      secondaryBar,
      primaryLeafDom,
      secondaryLeafDom,
    };
    return mobileSplitDom;
  }

  function reconcileMobileSplitAfterRemoval(removedPanelId) {
    if (!mobileSplit) return;
    if (
      mobileSplit.primaryPanelId !== removedPanelId &&
      mobileSplit.secondaryPanelId !== removedPanelId
    ) {
      return;
    }
    const kind = inferPanelKind(removedPanelId);
    const otherId =
      mobileSplit.primaryPanelId === removedPanelId
        ? mobileSplit.secondaryPanelId
        : mobileSplit.primaryPanelId;
    let replacement = null;
    if (kind && tree) {
      replacement =
        collectPanelIds(tree).find(
          (tid) => tid !== removedPanelId && tid !== otherId && inferPanelKind(tid) === kind && panelRegistry.has(tid)
        ) || null;
    }
    if (replacement) {
      mobileSplit =
        mobileSplit.primaryPanelId === removedPanelId
          ? { ...mobileSplit, primaryPanelId: replacement }
          : { ...mobileSplit, secondaryPanelId: replacement };
    } else {
      activeMobileSplitterCleanup?.();
      mobileSplit = null;
    }
    onMobileSplitChange?.(mobileSplit ? { ...mobileSplit } : null);
  }

  function render() {
    if (destroyed) return;

    leafDomMap.clear();
    portalSlotEls.clear();
    const activeContentEls = new Set();
    const activeToolsEls = new Set();

    if (mobileSplit) {
      const validMobileSplit =
        panelRegistry.has(mobileSplit.primaryPanelId) &&
        panelRegistry.has(mobileSplit.secondaryPanelId) &&
        mobileSplit.primaryPanelId !== mobileSplit.secondaryPanelId;
      if (!validMobileSplit) {
        activeMobileSplitterCleanup?.();
        mobileSplit = null;
        onMobileSplitChange?.(null);
      }
    }

    if (!tree && !mobileSplit && !(maximizedPanelId && maximizedTransient && panelRegistry.has(maximizedPanelId))) {
      rescueRegisteredNodesIn(treeHostEl);
      if (maximizedLeafDom) {
        rescueRegisteredNodesIn(maximizedLeafDom.el);
      }
      if (mobileSplitDom) {
        rescueRegisteredNodesIn(mobileSplitLayerEl);
      }
      treeHostEl.replaceChildren();
      maximizeLayerEl.classList.add("dock-hidden");
      mobileSplitLayerEl.classList.add("dock-hidden");
      treeHostEl.classList.remove("dock-hidden");
      if (maximizedPanelId) {
        maximizedPanelId = null;
        maximizedTransient = false;
        onMaximizeChange?.(null);
      }
      parkInactiveElements(activeContentEls, activeToolsEls);
      refreshObservedPortalSlots();
      syncPortals();
      notifyVisibilityTransitions();
      return;
    }

    // Ensure maximizedPanelId is still valid
    if (maximizedPanelId) {
      const inTree = Boolean(tree && findLeafByPanel(tree, maximizedPanelId));
      const validTransient = Boolean(maximizedTransient && panelRegistry.has(maximizedPanelId));
      if (!inTree && !validTransient) {
        maximizedPanelId = null;
        maximizedTransient = false;
        onMaximizeChange?.(null);
      }
    }

    if (mobileSplit) {
      const splitDom = ensureMobileSplitDom();
      const dir = mobileSplit.direction === "horizontal" ? "horizontal" : "vertical";
      const collapsedSlot = mobileSplit.collapsedSlot || null;
      treeHostEl.classList.add("dock-hidden");
      maximizeLayerEl.classList.add("dock-hidden");
      if (maximizedLeafDom) {
        rescueRegisteredNodesIn(maximizedLeafDom.el);
      }
      mobileSplitLayerEl.className = `dock-mobile-split-layer dock-mobile-split-${dir}`;
      mobileSplitLayerEl.setAttribute("data-mobile-split-dir", dir);
      mobileSplitLayerEl.setAttribute("data-mobile-split-collapsed", collapsedSlot || "");
      splitDom.splitterEl.className = `dock-mobile-splitter dock-mobile-splitter-${dir}${collapsedSlot ? " dock-hidden" : ""}`;
      splitDom.splitterEl.setAttribute("aria-orientation", dir === "horizontal" ? "vertical" : "horizontal");

      const primaryCollapsed = collapsedSlot === "primary";
      const secondaryCollapsed = collapsedSlot === "secondary";

      splitDom.primaryPaneEl.classList.toggle("dock-hidden", primaryCollapsed);
      splitDom.secondaryPaneEl.classList.toggle("dock-hidden", secondaryCollapsed);
      splitDom.primaryPaneEl.setAttribute("data-active-panel", mobileSplit.primaryPanelId);
      splitDom.primaryPaneEl.setAttribute("data-active-kind", inferPanelKind(mobileSplit.primaryPanelId) || "");
      splitDom.secondaryPaneEl.setAttribute("data-active-panel", mobileSplit.secondaryPanelId);
      splitDom.secondaryPaneEl.setAttribute("data-active-kind", inferPanelKind(mobileSplit.secondaryPanelId) || "");

      if (primaryCollapsed) {
        updateMobileCollapsedBar(splitDom.primaryCollapsedBar, "primary", dir, mobileSplit.primaryPanelId);
        rescueRegisteredNodesIn(splitDom.primaryPaneEl);
      } else {
        splitDom.primaryCollapsedBar.el.classList.add("dock-hidden");
      }

      if (secondaryCollapsed) {
        updateMobileCollapsedBar(splitDom.secondaryCollapsedBar, "secondary", dir, mobileSplit.secondaryPanelId);
        rescueRegisteredNodesIn(splitDom.secondaryPaneEl);
      } else {
        splitDom.secondaryCollapsedBar.el.classList.add("dock-hidden");
      }

      applyMobileSplitRatioToDom(mobileSplit.ratio);

      if (!primaryCollapsed) {
        const primaryLeaf = buildTransientLeaf(mobileSplit.primaryPanelId, "mobile-split-primary");
        updateMobilePaneBar(
          splitDom.primaryBar,
          "primary",
          dir,
          mobileSplit.primaryPanelId,
          primaryLeaf.id,
          collapsedSlot
        );
        updateLeafDom(splitDom.primaryLeafDom, primaryLeaf, activeContentEls, activeToolsEls, {
          isMaximizedView: false,
          isMobileSplit: true,
          forcedActivePanelId: mobileSplit.primaryPanelId,
          mobileToolsHostEl: splitDom.primaryBar.toolsEl,
        });
      }

      if (!secondaryCollapsed) {
        const secondaryLeaf = buildTransientLeaf(mobileSplit.secondaryPanelId, "mobile-split-secondary");
        updateMobilePaneBar(
          splitDom.secondaryBar,
          "secondary",
          dir,
          mobileSplit.secondaryPanelId,
          secondaryLeaf.id,
          collapsedSlot
        );
        updateLeafDom(splitDom.secondaryLeafDom, secondaryLeaf, activeContentEls, activeToolsEls, {
          isMaximizedView: false,
          isMobileSplit: true,
          forcedActivePanelId: mobileSplit.secondaryPanelId,
          mobileToolsHostEl: splitDom.secondaryBar.toolsEl,
        });
      }

      syncMobileSplitFocusDom();
    } else if (maximizedPanelId) {
      mobileSplitLayerEl.classList.add("dock-hidden");
      if (mobileSplitDom) {
        rescueRegisteredNodesIn(mobileSplitLayerEl);
      }
      const useTransientLeaf =
        maximizedTransient || Boolean(doc.body?.classList?.contains("mobile-mode"));
      const maxLeaf = useTransientLeaf
        ? buildTransientLeaf(maximizedPanelId, "dock-max-transient")
        : findLeafByPanel(tree, maximizedPanelId);
      treeHostEl.classList.add("dock-hidden");
      maximizeLayerEl.classList.remove("dock-hidden");

      if (!maximizedLeafDom) {
        maximizedLeafDom = createLeafElement(maxLeaf.id, true);
        maximizeLayerEl.appendChild(maximizedLeafDom.el);
      }
      updateLeafDom(maximizedLeafDom, maxLeaf, activeContentEls, activeToolsEls, true);
    } else {
      maximizeLayerEl.classList.add("dock-hidden");
      mobileSplitLayerEl.classList.add("dock-hidden");
      if (maximizedLeafDom) {
        rescueRegisteredNodesIn(maximizedLeafDom.el);
      }
      if (mobileSplitDom) {
        rescueRegisteredNodesIn(mobileSplitLayerEl);
      }
      treeHostEl.classList.remove("dock-hidden");
      reconcileNode(treeHostEl, tree, activeContentEls, activeToolsEls);
    }

    parkInactiveElements(activeContentEls, activeToolsEls);
    refreshObservedPortalSlots();
    syncPortals();
    notifyVisibilityTransitions();
  }

  // ==========================================================================
  // Dynamic Panel Registration, Opening, Updating, Renaming, Closing & Restore
  // ==========================================================================

  function createPendingPlaceholderEl(panelId, title) {
    const el = doc.createElement("div");
    el.className = "dock-portal-panel dock-pending-placeholder";
    el.setAttribute("data-panel-id", panelId);
    el.setAttribute("data-pending-panel", "1");
    el.textContent = `Restoring ${title}...`;
    return el;
  }

  function registerPendingPlaceholder(panelId) {
    if (panelRegistry.has(panelId)) return;
    const spec = derivePendingSpec(panelId);
    const placeholderEl = createPendingPlaceholderEl(panelId, spec.title);
    const host = getPortalHost();
    host.appendChild(placeholderEl);
    hidePortalElement(panelId, placeholderEl);
    const idHolder = { id: panelId };
    panelRegistry.set(panelId, {
      ...spec,
      iconEl: spec.icon,
      portalEl: placeholderEl,
      dynamic: true,
      pending: true,
      idHolder,
    });
    pendingDynamicIds.add(panelId);
  }

  function getActiveLeafId(preferredKind = null) {
    if (!tree) return null;
    if (preferredKind) {
      const remembered = lastActiveLeafByKind.get(preferredKind);
      if (remembered) {
        const leaf = findLeafById(tree, remembered);
        if (leaf && leafHasKind(leaf, preferredKind)) return leaf.id;
      }
      if (lastActiveLeafId) {
        const leaf = findLeafById(tree, lastActiveLeafId);
        if (leaf && leafHasKind(leaf, preferredKind)) return leaf.id;
      }
      const matching = findFirstLeafMatching(tree, (leaf) => leafHasKind(leaf, preferredKind));
      return matching ? matching.id : null;
    }
    if (lastActiveLeafId && findLeafById(tree, lastActiveLeafId)) {
      return lastActiveLeafId;
    }
    return findFirstLeaf(tree)?.id || null;
  }

  function getPanelLeafId(panelId) {
    if (!tree || !isValidIdString(panelId)) return null;
    return findLeafByPanel(tree, panelId)?.id || null;
  }

  function registerDynamicPanel(spec) {
    if (destroyed || !isPlainObject(spec) || !isValidIdString(spec.id)) return false;
    const {
      id,
      title = id,
      icon = null,
      iconEl = null,
      badge = null,
      tooltip = null,
      closable = true,
      dirty = false,
      kind = null,
      contentEl = null,
      portalEl = null,
      el = null,
      headerToolsEl = null,
      defaultPlacement = null,
      onActivate = null,
      onClose = null,
      onMountResize = null,
      onVisibilityChange = null,
    } = spec;

    const mountedEl = contentEl || portalEl || el || null;
    const prevDesc = panelRegistry.get(id);
    const wasPending = Boolean(prevDesc?.pending);

    if (prevDesc) {
      detachPanelFocusTracking(id);
      if (prevDesc.portalEl && prevDesc.portalEl !== mountedEl && (prevDesc.dynamic || prevDesc.pending)) {
        if (prevDesc.portalEl.parentNode) prevDesc.portalEl.remove();
      }
      if (
        prevDesc.headerToolsEl &&
        prevDesc.headerToolsEl !== headerToolsEl &&
        prevDesc.headerToolsEl.parentNode === parkEl
      ) {
        prevDesc.headerToolsEl.remove();
      }
      portalLastRects.delete(id);
    }

    const resolvedKind = kind || inferPanelKind(id) || "file";
    const idHolder = { id };

    if (mountedEl) {
      const host = getPortalHost();
      mountedEl.classList.add("dock-portal-panel");
      mountedEl.setAttribute("data-panel-id", id);
      mountedEl.setAttribute("data-dynamic-panel", "1");
      if (mountedEl.parentNode !== host) {
        host.appendChild(mountedEl);
      }
      if (!findLeafByPanel(tree, id)) {
        hidePortalElement(id, mountedEl);
      }
      attachPanelFocusTracking(idHolder, mountedEl);
    }

    panelRegistry.set(id, {
      id,
      title,
      icon,
      iconEl: iconEl ?? icon ?? null,
      badge,
      tooltip: tooltip ?? null,
      closable: closable !== false,
      dirty: Boolean(dirty),
      kind: resolvedKind,
      portalEl: mountedEl,
      headerToolsEl: headerToolsEl || null,
      defaultPlacement: defaultPlacement || null,
      onActivate: typeof onActivate === "function" ? onActivate : null,
      onClose: typeof onClose === "function" ? onClose : null,
      onMountResize: typeof onMountResize === "function" ? onMountResize : null,
      onVisibilityChange: typeof onVisibilityChange === "function" ? onVisibilityChange : null,
      dynamic: true,
      pending: false,
      idHolder,
    });

    pendingDynamicIds.delete(id);

    if (wasPending || findLeafByPanel(tree, id)) {
      render();
    }
    return true;
  }

  function resolveDynamicPlacement(panelId, kind, desc) {
    if (desc?.defaultPlacement && isPlainObject(desc.defaultPlacement)) {
      return {
        targetLeafId: null,
        position: null,
        ratio: null,
        defaultPlacement: desc.defaultPlacement,
      };
    }

    if (kind === "file") {
      const editorLeaf = findLeafByPanel(tree, "editor");
      if (editorLeaf) {
        return { targetLeafId: editorLeaf.id, position: "center", ratio: 0.5, defaultPlacement: null };
      }
      const agentLeaf = findLeafByPanel(tree, "agent");
      if (agentLeaf) {
        return { targetLeafId: agentLeaf.id, position: "top", ratio: 0.62, defaultPlacement: null };
      }
      const termLeaf = findFirstLeafMatching(tree, (leaf) => leafHasKind(leaf, "terminal"));
      if (termLeaf) {
        return { targetLeafId: termLeaf.id, position: "top", ratio: 0.65, defaultPlacement: null };
      }
      return { targetLeafId: null, position: "left", ratio: 0.48, defaultPlacement: null };
    }

    if (kind === "terminal") {
      const fileLeaf = findFirstLeafMatching(tree, (leaf) => leafHasKind(leaf, "file"));
      if (fileLeaf) {
        return { targetLeafId: fileLeaf.id, position: "bottom", ratio: 0.65, defaultPlacement: null };
      }
      const editorLeaf = findLeafByPanel(tree, "editor");
      if (editorLeaf) {
        return { targetLeafId: editorLeaf.id, position: "bottom", ratio: 0.65, defaultPlacement: null };
      }
      return { targetLeafId: null, position: "bottom", ratio: 0.68, defaultPlacement: null };
    }

    return { targetLeafId: null, position: "right", ratio: 0.5, defaultPlacement: null };
  }

  function openDynamicPanel(
    specOrId,
    {
      targetLeafId = null,
      preferredGroupKind = null,
      splitDir = null,
      position = null,
      focus = true,
      ratio = null,
    } = {}
  ) {
    if (destroyed) return null;

    let panelId = null;
    if (typeof specOrId === "string") {
      panelId = specOrId;
    } else if (isPlainObject(specOrId) && isValidIdString(specOrId.id)) {
      panelId = specOrId.id;
      const existing = panelRegistry.get(panelId);
      if (!existing || existing.pending || specOrId.contentEl || specOrId.portalEl || specOrId.el) {
        registerDynamicPanel(specOrId);
      } else {
        updateDynamicPanel(panelId, specOrId);
      }
    }

    if (!isValidIdString(panelId) || !panelRegistry.has(panelId)) return null;
    const desc = panelRegistry.get(panelId);
    const kind = preferredGroupKind || desc.kind || inferPanelKind(panelId);
    const splitZone = normalizeSplitDirToZone(splitDir || position);
    const existingLeaf = findLeafByPanel(tree, panelId);

    // Case 1: Already open in the tree
    if (existingLeaf) {
      let changed = false;
      let finalLeafId = existingLeaf.id;

      if (splitZone && SPLIT_ZONES.has(splitZone)) {
        const resolvedTarget =
          targetLeafId && findLeafById(tree, targetLeafId) ? targetLeafId : existingLeaf.id;
        if (resolvedTarget !== existingLeaf.id || existingLeaf.tabs.length > 1) {
          const moved = movePanelInTree(tree, panelId, resolvedTarget, splitZone, {
            ratio: typeof ratio === "number" ? ratio : 0.5,
          });
          if (moved.changed) {
            tree = moved.tree;
            changed = true;
            finalLeafId = findLeafByPanel(tree, panelId)?.id || finalLeafId;
          }
        }
      } else if (targetLeafId && targetLeafId !== existingLeaf.id && findLeafById(tree, targetLeafId)) {
        const moved = movePanelInTree(tree, panelId, targetLeafId, "center");
        if (moved.changed) {
          tree = moved.tree;
          changed = true;
          finalLeafId = targetLeafId;
        }
      }

      let unmaximized = false;
      let maxSwitched = false;
      if (focus) {
        const act = activatePanelInTree(tree, panelId);
        if (act.changed) {
          tree = act.tree;
          changed = true;
        }
        finalLeafId = act.leafId || finalLeafId;
        if (maximizedPanelId && maximizedPanelId !== panelId) {
          if (maximizedTransient || doc.body?.classList?.contains("mobile-mode")) {
            maximizedPanelId = panelId;
            maxSwitched = true;
          } else {
            maximizedPanelId = null;
            maximizedTransient = false;
            unmaximized = true;
          }
        }
        recordActiveLeaf(finalLeafId, panelId);
      }

      if (changed || unmaximized || maxSwitched) {
        render();
        if (unmaximized) onMaximizeChange?.(null);
        else if (maxSwitched) onMaximizeChange?.(maximizedPanelId);
        if (changed) save();
        emitLayoutChange(changed ? (splitZone ? "move" : "activate") : "maximize");
      }

      if (focus) {
        desc?.onActivate?.({ panelId, leafId: finalLeafId });
        onActivePanelChange?.({ panelId, leafId: finalLeafId });
      }
      return finalLeafId;
    }

    // Case 2: Not yet open in tree
    let resolvedTargetLeafId =
      targetLeafId && tree && findLeafById(tree, targetLeafId) ? targetLeafId : null;
    let resolvedPosition = null;
    let resolvedRatio = typeof ratio === "number" ? ratio : null;
    let resolvedDefaultPlacement = null;

    if (splitZone && SPLIT_ZONES.has(splitZone)) {
      if (!resolvedTargetLeafId) {
        resolvedTargetLeafId = (kind ? getActiveLeafId(kind) : null) || getActiveLeafId();
      }
      resolvedPosition = splitZone;
      if (resolvedRatio === null) resolvedRatio = 0.5;
    } else if (resolvedTargetLeafId) {
      resolvedPosition = "center";
    } else {
      const sameKindLeafId = kind ? getActiveLeafId(kind) : null;
      if (sameKindLeafId) {
        resolvedTargetLeafId = sameKindLeafId;
        resolvedPosition = "center";
      } else if (tree) {
        const plan = resolveDynamicPlacement(panelId, kind, desc);
        resolvedTargetLeafId = plan.targetLeafId;
        resolvedPosition = plan.position;
        if (resolvedRatio === null) resolvedRatio = plan.ratio;
        resolvedDefaultPlacement = plan.defaultPlacement;
      }
    }

    const res = openPanelInTree(tree, panelId, {
      targetLeafId: resolvedTargetLeafId,
      position: resolvedPosition,
      ratio: resolvedRatio,
      defaultPlacement: resolvedDefaultPlacement,
      activate: focus,
    });
    if (!res.leafId) return null;

    tree = res.tree;
    let unmaximized = false;
    let maxSwitched = false;
    if (focus && maximizedPanelId && maximizedPanelId !== panelId) {
      if (maximizedTransient || doc.body?.classList?.contains("mobile-mode")) {
        maximizedPanelId = panelId;
        maxSwitched = true;
      } else {
        maximizedPanelId = null;
        maximizedTransient = false;
        unmaximized = true;
      }
    }
    if (focus) {
      recordActiveLeaf(res.leafId, panelId);
    }

    render();
    if (unmaximized) onMaximizeChange?.(null);
    else if (maxSwitched) onMaximizeChange?.(maximizedPanelId);
    save();
    emitLayoutChange("open");

    if (focus) {
      desc?.onActivate?.({ panelId, leafId: res.leafId });
      onActivePanelChange?.({ panelId, leafId: res.leafId });
    }
    return res.leafId;
  }

  function updateDynamicPanel(panelId, patch = {}) {
    if (destroyed || !panelRegistry.has(panelId) || !isPlainObject(patch)) return false;
    const desc = panelRegistry.get(panelId);
    let needsFullRender = false;

    if (typeof patch.title === "string" && patch.title !== desc.title) {
      desc.title = patch.title;
    }
    if (typeof patch.dirty === "boolean") {
      desc.dirty = patch.dirty;
    }
    if ("tooltip" in patch) {
      desc.tooltip = patch.tooltip ?? null;
    }
    if ("badge" in patch && patch.badge !== desc.badge) {
      desc.badge = patch.badge;
      needsFullRender = true;
    }
    if ("icon" in patch) {
      desc.icon = patch.icon;
      desc.iconEl = patch.icon;
      needsFullRender = true;
    }
    if ("iconEl" in patch) {
      desc.iconEl = patch.iconEl;
      needsFullRender = true;
    }
    if (typeof patch.closable === "boolean" && patch.closable !== desc.closable) {
      desc.closable = patch.closable;
      needsFullRender = true;
    }
    if ("headerToolsEl" in patch && patch.headerToolsEl !== desc.headerToolsEl) {
      desc.headerToolsEl = patch.headerToolsEl;
      needsFullRender = true;
    }
    if (typeof patch.kind === "string" && patch.kind !== desc.kind) {
      desc.kind = patch.kind;
      needsFullRender = true;
    }
    if (typeof patch.onActivate === "function") desc.onActivate = patch.onActivate;
    if (typeof patch.onClose === "function") desc.onClose = patch.onClose;
    if (typeof patch.onMountResize === "function") desc.onMountResize = patch.onMountResize;
    if (typeof patch.onVisibilityChange === "function") desc.onVisibilityChange = patch.onVisibilityChange;

    if (needsFullRender) {
      render();
      return true;
    }

    // Fast in-place tab update without re-rendering tree
    const tabTitle = desc.title || panelId;
    const tabTooltip = desc.tooltip || tabTitle;
    const isDirty = Boolean(desc.dirty);
    const updateTabsIn = (rootEl) => {
      if (!rootEl) return;
      rootEl.querySelectorAll(".dock-tab").forEach((tabEl) => {
        if (tabEl.getAttribute("data-panel-id") !== panelId) return;
        tabEl.classList.toggle("dock-tab-dirty", isDirty);
        tabEl.title = tabTooltip;
        const titleNode = tabEl.querySelector(".dock-tab-title");
        if (titleNode) {
          titleNode.textContent = tabTitle;
          titleNode.title = tabTooltip;
        }
        const closeBtn = tabEl.querySelector(".dock-tab-close");
        if (closeBtn) {
          const lbl = `Close ${tabTitle}`;
          closeBtn.title = lbl;
          closeBtn.setAttribute("aria-label", lbl);
        }
      });
    };
    updateTabsIn(treeHostEl);
    updateTabsIn(maximizeLayerEl);
    updateTabsIn(mobileSplitLayerEl);
    return true;
  }

  function renameDynamicPanel(oldId, newId, patch = {}) {
    if (destroyed || !isValidIdString(oldId) || !isValidIdString(newId)) return false;
    if (!panelRegistry.has(oldId)) return false;
    if (oldId === newId) {
      return updateDynamicPanel(oldId, patch);
    }
    if (panelRegistry.has(newId)) return false;

    const desc = panelRegistry.get(oldId);
    desc.id = newId;
    if (typeof patch.title === "string") desc.title = patch.title;
    if ("tooltip" in patch) desc.tooltip = patch.tooltip ?? null;
    if ("icon" in patch) {
      desc.icon = patch.icon;
      desc.iconEl = patch.icon;
    }
    if ("iconEl" in patch) desc.iconEl = patch.iconEl;
    if ("badge" in patch) desc.badge = patch.badge;
    if (typeof patch.dirty === "boolean") desc.dirty = patch.dirty;

    // Atomically swap registry + mutable focus holder + portal indices without detaching DOM
    panelRegistry.delete(oldId);
    panelRegistry.set(newId, desc);

    if (desc.idHolder) {
      desc.idHolder.id = newId;
    }
    if (panelFocusCleanups.has(oldId)) {
      const fn = panelFocusCleanups.get(oldId);
      panelFocusCleanups.delete(oldId);
      panelFocusCleanups.set(newId, fn);
    }
    if (desc.portalEl) {
      desc.portalEl.setAttribute("data-panel-id", newId);
    }
    if (portalSlotEls.has(oldId)) {
      const slot = portalSlotEls.get(oldId);
      portalSlotEls.delete(oldId);
      portalSlotEls.set(newId, slot);
      slot.setAttribute("data-portal-for", newId);
    }
    for (const dom of leafDomMap.values()) {
      if (dom.renderedPortalFor === oldId) {
        dom.renderedPortalFor = newId;
      }
    }
    if (maximizedLeafDom && maximizedLeafDom.renderedPortalFor === oldId) {
      maximizedLeafDom.renderedPortalFor = newId;
    }
    if (mobileSplitDom) {
      if (mobileSplitDom.primaryLeafDom.renderedPortalFor === oldId) {
        mobileSplitDom.primaryLeafDom.renderedPortalFor = newId;
      }
      if (mobileSplitDom.secondaryLeafDom.renderedPortalFor === oldId) {
        mobileSplitDom.secondaryLeafDom.renderedPortalFor = newId;
      }
    }
    if (portalLastRects.has(oldId)) {
      const rect = portalLastRects.get(oldId);
      portalLastRects.delete(oldId);
      portalLastRects.set(newId, rect);
    }
    if (visiblePanels.has(oldId)) {
      visiblePanels.delete(oldId);
      visiblePanels.add(newId);
    }
    if (maximizedPanelId === oldId) {
      maximizedPanelId = newId;
    }
    if (mobileSplit) {
      if (mobileSplit.primaryPanelId === oldId) {
        mobileSplit = { ...mobileSplit, primaryPanelId: newId };
      }
      if (mobileSplit.secondaryPanelId === oldId) {
        mobileSplit = { ...mobileSplit, secondaryPanelId: newId };
      }
    }
    if (pendingDynamicIds.has(oldId)) {
      pendingDynamicIds.delete(oldId);
      pendingDynamicIds.add(newId);
    }

    const renamed = renamePanelInTree(tree, oldId, newId);
    if (renamed.changed) {
      tree = renamed.tree;
    }

    render();
    save();
    emitLayoutChange("rename");
    return true;
  }

  function isDynamicPanelDescriptor(panelId, desc) {
    return Boolean(
      desc?.dynamic ||
        desc?.isDynamic ||
        desc?.pending ||
        matchesDynamicPrefix(panelId, resolvedDynamicPrefixes)
    );
  }

  function reconcileDynamicPanelsForTree(nextTree) {
    const nextIds = new Set(collectPanelIds(nextTree));

    for (const [id, desc] of Array.from(panelRegistry.entries())) {
      if (!isDynamicPanelDescriptor(id, desc)) continue;
      if (nextIds.has(id)) continue;
      if (closingPanels.has(id)) continue;

      closingPanels.add(id);
      try {
        if (visiblePanels.has(id)) {
          visiblePanels.delete(id);
          try {
            desc?.onVisibilityChange?.(false, { panelId: id, leafId: null });
          } catch (err) {
            console.error(`[dock] onVisibilityChange(false) error for ${id}`, err);
          }
        }
        pendingDynamicIds.delete(id);
        if (!desc?.pending && typeof desc?.onClose === "function") {
          try {
            desc.onClose(id);
          } catch (err) {
            console.error(`[dock] onClose error for ${id}`, err);
          }
        }
        unregisterDynamicPanel(id);
      } finally {
        closingPanels.delete(id);
      }
    }

    for (const id of Array.from(pendingDynamicIds)) {
      if (!nextIds.has(id)) {
        pendingDynamicIds.delete(id);
      }
    }

    for (const id of nextIds) {
      if (!panelRegistry.has(id)) {
        registerPendingPlaceholder(id);
      }
    }
  }

  function unregisterDynamicPanel(panelId) {
    if (destroyed || !panelRegistry.has(panelId)) return false;
    const desc = panelRegistry.get(panelId);
    const isDyn = isDynamicPanelDescriptor(panelId, desc);

    detachPanelFocusTracking(panelId);
    pendingDynamicIds.delete(panelId);

    if (tree && findLeafByPanel(tree, panelId)) {
      const open = collectPanelIds(tree);
      if (open.length > 1) {
        const res = removePanelFromTree(tree, panelId);
        if (res.changed) tree = res.tree;
      } else {
        tree = null;
      }
    }

    if (desc?.portalEl && isDyn && desc.portalEl.parentNode) {
      desc.portalEl.remove();
    }
    if (desc?.el && isDyn && desc.el.parentNode) {
      desc.el.remove();
    }
    if (desc?.headerToolsEl && isDyn && desc.headerToolsEl.parentNode) {
      desc.headerToolsEl.remove();
    }

    panelRegistry.delete(panelId);
    portalSlotEls.delete(panelId);
    portalLastRects.delete(panelId);
    visiblePanels.delete(panelId);

    if (maximizedPanelId === panelId) {
      maximizedPanelId = null;
      maximizedTransient = false;
      onMaximizeChange?.(null);
    }
    reconcileMobileSplitAfterRemoval(panelId);
    return true;
  }

  function findFallbackStaticPanelId(excludeId) {
    const preferred = ["preview", "agent", "logs", "debugger", "editor"];
    for (const id of preferred) {
      if (id !== excludeId && panelRegistry.has(id) && !panelRegistry.get(id)?.dynamic) {
        return id;
      }
    }
    for (const [id, desc] of panelRegistry.entries()) {
      if (id !== excludeId && !desc?.dynamic) return id;
    }
    return null;
  }

  function closeDynamicPanel(panelId, { destroy = true, force = false } = {}) {
    if (destroyed || !panelRegistry.has(panelId)) return false;
    if (closingPanels.has(panelId)) return false;

    const desc = panelRegistry.get(panelId);
    const isOpen = Boolean(tree && findLeafByPanel(tree, panelId));

    if (isOpen) {
      const openIds = collectPanelIds(tree);
      if (openIds.length <= 1) {
        if (!force) {
          return false;
        }
        const fallbackId = findFallbackStaticPanelId(panelId);
        if (fallbackId) {
          tree = {
            type: "leaf",
            id: "leaf-fallback",
            tabs: [fallbackId],
            activeTab: fallbackId,
          };
        } else {
          tree = null;
        }
      } else {
        const res = removePanelFromTree(tree, panelId);
        if (!res.changed) return false;
        tree = res.tree;
      }
    }

    closingPanels.add(panelId);
    try {
      if (maximizedPanelId === panelId) {
        maximizedPanelId = null;
        maximizedTransient = false;
        onMaximizeChange?.(null);
      }
      reconcileMobileSplitAfterRemoval(panelId);

      if (visiblePanels.has(panelId)) {
        visiblePanels.delete(panelId);
        try {
          desc?.onVisibilityChange?.(false, { panelId, leafId: null });
        } catch (err) {
          console.error(`[dock] onVisibilityChange(false) error for ${panelId}:`, err);
        }
      }

      pendingDynamicIds.delete(panelId);

      if (typeof desc?.onClose === "function") {
        try {
          desc.onClose(panelId);
        } catch (err) {
          console.error(`[dock] onClose error for ${panelId}:`, err);
        }
      }

      if (destroy) {
        unregisterDynamicPanel(panelId);
      }
    } finally {
      closingPanels.delete(panelId);
    }

    render();
    save();
    emitLayoutChange("close");
    return true;
  }

  function getDynamicPanelIds(prefix = "") {
    const p = typeof prefix === "string" ? prefix : "";
    const openIds = tree ? new Set(collectPanelIds(tree)) : new Set();
    const out = [];
    for (const [id, desc] of panelRegistry.entries()) {
      if (!(desc?.dynamic || desc?.isDynamic) || desc?.pending) continue;
      if (!openIds.has(id)) continue;
      if (!p || id.startsWith(p)) out.push(id);
    }
    return out;
  }

  function getPendingDynamicPanelIds() {
    return Array.from(pendingDynamicIds);
  }

  function prunePendingPanel(panelId) {
    const desc = panelRegistry.get(panelId);
    if (!desc?.pending) return;
    pendingDynamicIds.delete(panelId);
    detachPanelFocusTracking(panelId);
    if (desc.portalEl && desc.portalEl.parentNode) {
      desc.portalEl.remove();
    }
    panelRegistry.delete(panelId);
    portalSlotEls.delete(panelId);
    portalLastRects.delete(panelId);
    visiblePanels.delete(panelId);
    if (tree && findLeafByPanel(tree, panelId)) {
      const next = removePanelAllowEmpty(tree, panelId);
      tree = next;
    }
    if (maximizedPanelId === panelId) {
      maximizedPanelId = null;
      maximizedTransient = false;
      onMaximizeChange?.(null);
    }
    reconcileMobileSplitAfterRemoval(panelId);
  }

  function ensureNonEmptyTreeAfterRestore() {
    if (tree) return;
    const staticIds = new Set();
    for (const [id, desc] of panelRegistry.entries()) {
      if (!desc?.pending) staticIds.add(id);
    }
    if (staticIds.size > 0) {
      const fb = normalizeFallbackState(defaultLayoutFactory(), staticIds, {
        allowDynamicPrefixes: null,
      });
      tree = fb.tree;
    }
  }

  function applyResolvedDynamicResult(panelId, result, restored, pruned) {
    if (destroyed) return;
    // If resolver already registered or user already closed this panel, handle cleanly
    if (!pendingDynamicIds.has(panelId)) {
      if (panelRegistry.has(panelId) && !panelRegistry.get(panelId).pending) {
        restored.push(panelId);
      }
      return;
    }

    if (isPlainObject(result) && (result.contentEl || result.portalEl || result.el || result.title)) {
      registerDynamicPanel({ ...result, id: result.id || panelId });
      restored.push(result.id || panelId);
      return;
    }
    if (result === true && panelRegistry.has(panelId) && !panelRegistry.get(panelId).pending) {
      restored.push(panelId);
      return;
    }
    prunePendingPanel(panelId);
    pruned.push(panelId);
  }

  function restorePendingDynamicPanels(resolver) {
    if (destroyed || typeof resolver !== "function" || pendingDynamicIds.size === 0) {
      return Promise.resolve({ restored: [], pruned: [] });
    }

    const ids = Array.from(pendingDynamicIds);
    const restored = [];
    const pruned = [];
    const asyncTasks = [];

    for (const id of ids) {
      if (destroyed) break;
      if (!pendingDynamicIds.has(id)) continue;
      let outcome;
      try {
        outcome = resolver(id);
      } catch (err) {
        console.error(`[dock] Failed restoring dynamic panel ${id}:`, err);
        prunePendingPanel(id);
        pruned.push(id);
        continue;
      }

      if (outcome && typeof outcome.then === "function") {
        asyncTasks.push(
          Promise.resolve(outcome)
            .then((val) => {
              applyResolvedDynamicResult(id, val, restored, pruned);
            })
            .catch((err) => {
              console.error(`[dock] Failed restoring dynamic panel ${id}:`, err);
              if (!destroyed && pendingDynamicIds.has(id)) {
                prunePendingPanel(id);
                pruned.push(id);
              }
            })
        );
      } else {
        applyResolvedDynamicResult(id, outcome, restored, pruned);
      }
    }

    if (asyncTasks.length === 0) {
      ensureNonEmptyTreeAfterRestore();
      render();
      save();
      emitLayoutChange("restore");
      return Promise.resolve({ restored, pruned });
    }

    // Render placeholders immediately while async restorers settle
    render();

    return Promise.all(asyncTasks).then(() => {
      if (destroyed) return { restored, pruned };
      ensureNonEmptyTreeAfterRestore();
      render();
      save();
      emitLayoutChange("restore");
      return { restored, pruned };
    });
  }

  // ==========================================================================
  // Public Controller Methods
  // ==========================================================================

  function activatePanel(panelId) {
    if (destroyed || !panelRegistry.has(panelId)) return false;
    const res = activatePanelInTree(tree, panelId);
    if (!res.leafId) return false;
    const changed = res.changed;
    tree = res.tree;
    recordActiveLeaf(res.leafId, panelId);
    if (changed) {
      render();
      save();
      emitLayoutChange("activate");
    }
    const desc = panelRegistry.get(panelId);
    desc?.onActivate?.({ panelId, leafId: res.leafId });
    onActivePanelChange?.({ panelId, leafId: res.leafId });
    return true;
  }

  function openPanel(panelId, opts = {}) {
    if (destroyed || !panelRegistry.has(panelId)) return false;
    const desc = panelRegistry.get(panelId);
    const wasOpen = Boolean(findLeafByPanel(tree, panelId));
    const res = openPanelInTree(tree, panelId, {
      targetLeafId: opts.targetLeafId ?? null,
      position: opts.position ?? null,
      ratio: opts.ratio ?? null,
      defaultPlacement: desc?.defaultPlacement ?? null,
    });
    if (!res.leafId) return false;
    tree = res.tree;
    recordActiveLeaf(res.leafId, panelId);
    let unmaximized = false;
    let maxSwitched = false;
    if (maximizedPanelId && maximizedPanelId !== panelId) {
      if (maximizedTransient || doc.body?.classList?.contains("mobile-mode")) {
        maximizedPanelId = panelId;
        maxSwitched = true;
      } else {
        maximizedPanelId = null;
        maximizedTransient = false;
        unmaximized = true;
      }
    }
    if (res.changed || !wasOpen || unmaximized || maxSwitched) {
      render();
      if (unmaximized) {
        onMaximizeChange?.(null);
      } else if (maxSwitched) {
        onMaximizeChange?.(maximizedPanelId);
      }
      if (res.changed || !wasOpen) {
        save();
      }
      emitLayoutChange(wasOpen ? (unmaximized || maxSwitched ? "maximize" : "activate") : "open");
    }
    desc?.onActivate?.({ panelId, leafId: res.leafId });
    onActivePanelChange?.({ panelId, leafId: res.leafId });
    return true;
  }

  // ==========================================================================
  // Tab Context Menu & Batch Close Helpers
  // ==========================================================================

  let activeTabMenuCleanup = null;

  function closeTabContextMenu({ restoreFocus = false } = {}) {
    if (typeof activeTabMenuCleanup === "function") {
      const fn = activeTabMenuCleanup;
      activeTabMenuCleanup = null;
      fn(restoreFocus);
    }
  }

  function closeOtherPanels(panelId) {
    if (destroyed || !tree) return 0;
    const leaf = findLeafByPanel(tree, panelId);
    if (!leaf) return 0;
    const targets = leaf.tabs.filter(
      (id) => id !== panelId && panelRegistry.get(id)?.closable !== false
    );
    let closed = 0;
    for (const id of targets) {
      if (closePanel(id)) closed += 1;
    }
    if (closed > 0 && findLeafByPanel(tree, panelId)) {
      activatePanel(panelId);
    }
    return closed;
  }

  function closePanelsToRight(panelId) {
    if (destroyed || !tree) return 0;
    const leaf = findLeafByPanel(tree, panelId);
    if (!leaf) return 0;
    const idx = leaf.tabs.indexOf(panelId);
    if (idx < 0) return 0;
    const targets = leaf.tabs
      .slice(idx + 1)
      .filter((id) => panelRegistry.get(id)?.closable !== false);
    let closed = 0;
    for (const id of targets) {
      if (closePanel(id)) closed += 1;
    }
    return closed;
  }

  function closePanelsToLeft(panelId) {
    if (destroyed || !tree) return 0;
    const leaf = findLeafByPanel(tree, panelId);
    if (!leaf) return 0;
    const idx = leaf.tabs.indexOf(panelId);
    if (idx <= 0) return 0;
    const targets = leaf.tabs
      .slice(0, idx)
      .filter((id) => panelRegistry.get(id)?.closable !== false);
    let closed = 0;
    for (const id of targets) {
      if (closePanel(id)) closed += 1;
    }
    return closed;
  }

  function closeAllPanelsInLeaf(leafId) {
    if (destroyed || !tree) return 0;
    const leaf = findLeafById(tree, leafId);
    if (!leaf) return 0;
    const targets = leaf.tabs.filter((id) => panelRegistry.get(id)?.closable !== false);
    let closed = 0;
    for (const id of targets) {
      if (closePanel(id)) closed += 1;
    }
    return closed;
  }

  function openTabContextMenu(ev, leafId, panelId, openerEl) {
    closeTabContextMenu();
    if (destroyed || !doc?.body || !tree) return;
    const leaf = findLeafByPanel(tree, panelId) || findLeafById(tree, leafId);
    if (!leaf) return;
    const idx = leaf.tabs.indexOf(panelId);
    if (idx < 0) return;

    const totalOpen = collectPanelIds(tree).length;
    const isClosable = (id) => panelRegistry.get(id)?.closable !== false;
    const canCloseSelf = canClosePanel(panelId);
    const hasOthers = leaf.tabs.some((id) => id !== panelId && isClosable(id));
    const hasRight = leaf.tabs.slice(idx + 1).some(isClosable);
    const hasLeft = leaf.tabs.slice(0, idx).some(isClosable);
    const hasAnyClosable = totalOpen > 1 && leaf.tabs.some(isClosable);

    const menuEl = doc.createElement("div");
    menuEl.className = "dock-tab-ctx-menu";
    menuEl.setAttribute("role", "menu");
    menuEl.setAttribute("aria-label", "Tab actions");

    const items = [
      { label: "Close", enabled: canCloseSelf, run: () => closePanel(panelId) },
      { label: "Close Others", enabled: hasOthers, run: () => closeOtherPanels(panelId) },
      { label: "Close to the Right", enabled: hasRight, run: () => closePanelsToRight(panelId) },
      { label: "Close to the Left", enabled: hasLeft, run: () => closePanelsToLeft(panelId) },
      { separator: true },
      { label: "Close All", enabled: hasAnyClosable, run: () => closeAllPanelsInLeaf(leaf.id) },
    ];

    const buttons = [];
    for (const item of items) {
      if (item.separator) {
        const sep = doc.createElement("div");
        sep.className = "dock-tab-ctx-sep";
        sep.setAttribute("role", "separator");
        menuEl.appendChild(sep);
        continue;
      }
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = "dock-tab-ctx-item";
      btn.setAttribute("role", "menuitem");
      btn.textContent = item.label;
      btn.disabled = !item.enabled;
      btn.addEventListener("click", (clickEv) => {
        clickEv.stopPropagation();
        if (btn.disabled) return;
        closeTabContextMenu();
        item.run();
      });
      menuEl.appendChild(btn);
      if (item.enabled) buttons.push(btn);
    }

    doc.body.appendChild(menuEl);
    const rect = menuEl.getBoundingClientRect();
    const vw = win?.innerWidth || 1024;
    const vh = win?.innerHeight || 768;
    const pad = 8;
    const rawX = typeof ev?.clientX === "number" ? ev.clientX : 0;
    const rawY = typeof ev?.clientY === "number" ? ev.clientY : 0;
    const left = Math.max(pad, Math.min(rawX, vw - rect.width - pad));
    const top = Math.max(pad, Math.min(rawY, vh - rect.height - pad));
    menuEl.style.left = `${Math.round(left)}px`;
    menuEl.style.top = `${Math.round(top)}px`;

    const onPointerDown = (pe) => {
      if (!menuEl.contains(pe.target)) {
        closeTabContextMenu();
      }
    };
    const onContextOutside = (ce) => {
      if (!menuEl.contains(ce.target)) {
        closeTabContextMenu();
      }
    };
    const onKeyDown = (ke) => {
      if (ke.key === "Escape") {
        ke.preventDefault();
        closeTabContextMenu({ restoreFocus: true });
        return;
      }
      if (buttons.length === 0) return;
      const curIdx = buttons.indexOf(doc.activeElement);
      if (ke.key === "ArrowDown") {
        ke.preventDefault();
        buttons[(curIdx + 1) % buttons.length]?.focus();
      } else if (ke.key === "ArrowUp") {
        ke.preventDefault();
        buttons[(curIdx <= 0 ? buttons.length : curIdx) - 1]?.focus();
      } else if (ke.key === "Home") {
        ke.preventDefault();
        buttons[0]?.focus();
      } else if (ke.key === "End") {
        ke.preventDefault();
        buttons[buttons.length - 1]?.focus();
      }
    };
    const onDismiss = (de) => {
      if (de?.target && menuEl.contains(de.target)) return;
      closeTabContextMenu();
    };

    doc.addEventListener("pointerdown", onPointerDown, true);
    doc.addEventListener("contextmenu", onContextOutside, true);
    doc.addEventListener("keydown", onKeyDown, true);
    win?.addEventListener("blur", onDismiss);
    win?.addEventListener("resize", onDismiss);
    win?.addEventListener("scroll", onDismiss, true);

    activeTabMenuCleanup = (restoreFocus = false) => {
      doc.removeEventListener("pointerdown", onPointerDown, true);
      doc.removeEventListener("contextmenu", onContextOutside, true);
      doc.removeEventListener("keydown", onKeyDown, true);
      win?.removeEventListener("blur", onDismiss);
      win?.removeEventListener("resize", onDismiss);
      win?.removeEventListener("scroll", onDismiss, true);
      if (menuEl.parentNode) menuEl.remove();
      if (restoreFocus && openerEl && openerEl.isConnected && typeof openerEl.focus === "function") {
        openerEl.focus();
      }
    };

    if (buttons.length > 0) {
      buttons[0].focus();
    }
  }

  function closePanel(panelId) {
    if (destroyed || !canClosePanel(panelId)) return false;
    const desc = panelRegistry.get(panelId);
    if (desc?.dynamic || desc?.isDynamic) {
      return closeDynamicPanel(panelId, { destroy: true, force: false });
    }
    const res = removePanelFromTree(tree, panelId);
    if (!res.changed) return false;
    tree = res.tree;
    if (maximizedPanelId === panelId) {
      maximizedPanelId = null;
      maximizedTransient = false;
      onMaximizeChange?.(null);
    }
    reconcileMobileSplitAfterRemoval(panelId);
    render();
    save();
    emitLayoutChange("close");
    return true;
  }

  function togglePanel(panelId, opts = {}) {
    if (destroyed || !panelRegistry.has(panelId)) return false;
    if (findLeafByPanel(tree, panelId)) {
      if (!canClosePanel(panelId)) return true; // stays open
      closePanel(panelId);
      return false;
    }
    openPanel(panelId, opts);
    return true;
  }

  function movePanel(panelId, targetLeafId, zone, opts = {}) {
    if (destroyed) return false;
    const res = movePanelInTree(tree, panelId, targetLeafId, zone, opts);
    if (!res.changed) return false;
    tree = res.tree;
    const movedLeaf = findLeafByPanel(tree, panelId);
    if (movedLeaf) recordActiveLeaf(movedLeaf.id, panelId);
    render();
    save();
    emitLayoutChange("move");
    if (movedLeaf) {
      const desc = panelRegistry.get(panelId);
      desc?.onActivate?.({ panelId, leafId: movedLeaf.id });
      onActivePanelChange?.({ panelId, leafId: movedLeaf.id });
    }
    return true;
  }

  function setMaximized(panelId, { transient = false } = {}) {
    if (destroyed) return null;
    if (panelId === null || panelId === undefined) {
      if (maximizedPanelId === null) return null;
      maximizedPanelId = null;
      maximizedTransient = false;
      render();
      onMaximizeChange?.(null);
      emitLayoutChange("maximize");
      return null;
    }

    if (!panelRegistry.has(panelId)) return maximizedPanelId;

    const useTransient = Boolean(transient);
    const hadMobileSplit = mobileSplit !== null;
    if (hadMobileSplit) {
      activeMobileSplitterCleanup?.();
      mobileSplit = null;
    }

    if (!useTransient) {
      // Ensure panel is open and active in its leaf without losing tree structure
      if (!findLeafByPanel(tree, panelId)) {
        const opened = openPanelInTree(tree, panelId, {
          defaultPlacement: panelRegistry.get(panelId)?.defaultPlacement ?? null,
        });
        if (!opened.leafId) return maximizedPanelId;
        tree = opened.tree;
        save();
      } else {
        const activated = activatePanelInTree(tree, panelId);
        if (activated.changed) {
          tree = activated.tree;
          save();
        }
      }
    }

    const alreadySame =
      maximizedPanelId === panelId &&
      maximizedTransient === useTransient &&
      !hadMobileSplit;
    if (alreadySame) return maximizedPanelId;

    maximizedPanelId = panelId;
    maximizedTransient = useTransient;
    render();
    if (hadMobileSplit) {
      onMobileSplitChange?.(null);
    }
    onMaximizeChange?.(maximizedPanelId);
    emitLayoutChange("maximize");
    const leaf = findLeafByPanel(tree, panelId);
    if (leaf) recordActiveLeaf(leaf.id, panelId);
    panelRegistry.get(panelId)?.onActivate?.({ panelId, leafId: leaf?.id || null });
    return maximizedPanelId;
  }

  function setMobileSplit(spec) {
    if (destroyed) return null;
    if (spec === null || spec === undefined) {
      if (mobileSplit === null) return null;
      activeMobileSplitterCleanup?.();
      mobileSplit = null;
      render();
      onMobileSplitChange?.(null);
      emitLayoutChange("mobile-split");
      return null;
    }

    if (!isPlainObject(spec)) return mobileSplit ? { ...mobileSplit } : null;
    const direction = spec.direction === "horizontal" ? "horizontal" : "vertical";
    const primaryPanelId = isValidIdString(spec.primaryPanelId) ? spec.primaryPanelId : null;
    const secondaryPanelId = isValidIdString(spec.secondaryPanelId) ? spec.secondaryPanelId : null;
    if (
      !primaryPanelId ||
      !secondaryPanelId ||
      primaryPanelId === secondaryPanelId ||
      !panelRegistry.has(primaryPanelId) ||
      !panelRegistry.has(secondaryPanelId)
    ) {
      return mobileSplit ? { ...mobileSplit } : null;
    }

    const ratio = clampRatio(
      spec.ratio,
      MIN_MOBILE_SPLIT_RATIO,
      MAX_MOBILE_SPLIT_RATIO,
      mobileSplit?.ratio ?? DEFAULT_MOBILE_SPLIT_RATIO
    );
    const collapsedSlot =
      spec.collapsedSlot === "primary" || spec.collapsedSlot === "secondary"
        ? spec.collapsedSlot
        : null;
    let focusedSlot =
      spec.focusedSlot === "primary" || spec.focusedSlot === "secondary"
        ? spec.focusedSlot
        : mobileSplit?.focusedSlot === "secondary"
          ? "secondary"
          : "primary";
    if (collapsedSlot && focusedSlot === collapsedSlot) {
      focusedSlot = collapsedSlot === "primary" ? "secondary" : "primary";
    }

    const prevPrimary = mobileSplit?.primaryPanelId || null;
    const prevSecondary = mobileSplit?.secondaryPanelId || null;
    const prevCollapsed = mobileSplit?.collapsedSlot || null;
    const hadMaximized = maximizedPanelId !== null;

    if (
      mobileSplit &&
      !hadMaximized &&
      mobileSplit.direction === direction &&
      mobileSplit.primaryPanelId === primaryPanelId &&
      mobileSplit.secondaryPanelId === secondaryPanelId &&
      mobileSplit.collapsedSlot === collapsedSlot &&
      Math.abs(mobileSplit.ratio - ratio) <= 1e-6
    ) {
      if (mobileSplit.focusedSlot !== focusedSlot) {
        mobileSplit = { ...mobileSplit, focusedSlot };
        syncMobileSplitFocusDom();
        onMobileSplitChange?.({ ...mobileSplit });
      }
      return { ...mobileSplit };
    }

    if (collapsedSlot) {
      activeMobileSplitterCleanup?.();
    }
    if (hadMaximized) {
      maximizedPanelId = null;
      maximizedTransient = false;
    }

    mobileSplit = { direction, primaryPanelId, secondaryPanelId, ratio, focusedSlot, collapsedSlot };
    render();
    if (hadMaximized) {
      onMaximizeChange?.(null);
    }
    const wasPrimaryVis = Boolean(prevPrimary && prevCollapsed !== "primary");
    const wasSecondaryVis = Boolean(prevSecondary && prevCollapsed !== "secondary");
    const wasVisibleInSplit = (id) =>
      (wasPrimaryVis && id === prevPrimary) || (wasSecondaryVis && id === prevSecondary);
    if (collapsedSlot !== "primary" && !wasVisibleInSplit(primaryPanelId)) {
      const pLeaf = findLeafByPanel(tree, primaryPanelId);
      panelRegistry.get(primaryPanelId)?.onActivate?.({ panelId: primaryPanelId, leafId: pLeaf?.id || "mobile-split-primary" });
    }
    if (collapsedSlot !== "secondary" && !wasVisibleInSplit(secondaryPanelId)) {
      const sLeaf = findLeafByPanel(tree, secondaryPanelId);
      panelRegistry.get(secondaryPanelId)?.onActivate?.({ panelId: secondaryPanelId, leafId: sLeaf?.id || "mobile-split-secondary" });
    }
    onMobileSplitChange?.({ ...mobileSplit });
    emitLayoutChange("mobile-split");
    return { ...mobileSplit };
  }

  function getMobileSplit() {
    return mobileSplit ? { ...mobileSplit } : null;
  }

  function toggleMaximized(panelId) {
    if (maximizedPanelId && (!panelId || maximizedPanelId === panelId)) {
      return setMaximized(null);
    }
    return setMaximized(panelId);
  }

  function setLayout(treeOrState, { persist = true, reason = "setLayout" } = {}) {
    if (destroyed) return false;
    const rawTree =
      isPlainObject(treeOrState) && (treeOrState.type === "leaf" || treeOrState.type === "split")
        ? treeOrState
        : isPlainObject(treeOrState)
          ? treeOrState.tree
          : null;
    const clean = sanitizeTree(rawTree, getValidPanelIds(), {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    if (!clean) return false;

    tree = clean;
    if (isPlainObject(treeOrState) && !treeOrState.type) {
      if (typeof treeOrState.sidebarOpen === "boolean") {
        sidebarOpen = treeOrState.sidebarOpen;
      }
      if (typeof treeOrState.sidebarRatio === "number") {
        sidebarRatio = clampRatio(
          treeOrState.sidebarRatio,
          MIN_SIDEBAR_RATIO,
          MAX_SIDEBAR_RATIO,
          sidebarRatio
        );
      }
    }
    const wasMax = Boolean(maximizedPanelId && !findLeafByPanel(tree, maximizedPanelId));
    if (wasMax) {
      maximizedPanelId = null;
    }
    reconcileDynamicPanelsForTree(tree);
    render();
    if (wasMax) {
      onMaximizeChange?.(null);
    }
    if (persist) save();
    emitLayoutChange(reason);
    return true;
  }

  function resetLayout({ persist = true } = {}) {
    if (destroyed) return false;
    if (storageKey && persist) {
      clearLayout(storageKey, storage);
    }
    const normalized = normalizeFallbackState(defaultLayoutFactory(), getValidPanelIds(), {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = normalized.tree;
    sidebarOpen = normalized.sidebarOpen;
    sidebarRatio = normalized.sidebarRatio;
    const wasMax = maximizedPanelId !== null;
    const wasMobileSplit = mobileSplit !== null;
    maximizedPanelId = null;
    maximizedTransient = false;
    if (wasMobileSplit) {
      activeMobileSplitterCleanup?.();
      mobileSplit = null;
    }
    reconcileDynamicPanelsForTree(tree);
    render();
    if (wasMax) onMaximizeChange?.(null);
    if (wasMobileSplit) onMobileSplitChange?.(null);
    if (persist) save();
    emitLayoutChange("reset");
    return true;
  }

  function setSidebarState(next = {}, { persist = true } = {}) {
    if (destroyed || !isPlainObject(next)) return getSidebarState();
    let changed = false;
    if (typeof next.sidebarOpen === "boolean" && next.sidebarOpen !== sidebarOpen) {
      sidebarOpen = next.sidebarOpen;
      changed = true;
    }
    if (typeof next.sidebarRatio === "number" && Number.isFinite(next.sidebarRatio)) {
      const clamped = clampRatio(
        next.sidebarRatio,
        MIN_SIDEBAR_RATIO,
        MAX_SIDEBAR_RATIO,
        sidebarRatio
      );
      if (Math.abs(clamped - sidebarRatio) > 1e-9) {
        sidebarRatio = clamped;
        changed = true;
      }
    }
    if (changed) {
      if (persist) save();
      schedulePortalSync();
      emitLayoutChange("sidebar");
    }
    return getSidebarState();
  }

  function getSidebarState() {
    return { sidebarOpen, sidebarRatio };
  }

  function updatePanelMeta(panelId, patch = {}) {
    return updateDynamicPanel(panelId, patch);
  }

  function registerPanel(panelId, descriptor) {
    if (destroyed || !isValidIdString(panelId) || !isPlainObject(descriptor)) return false;
    panelRegistry.set(panelId, { ...descriptor });
    render();
    return true;
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;

    activeSplitterCleanup?.();
    activeMobileSplitterCleanup?.();
    activeDragCleanup?.();
    closeTabContextMenu();

    for (const cleanup of panelFocusCleanups.values()) {
      cleanup();
    }
    panelFocusCleanups.clear();

    if (portalSyncRaf && win && typeof win.cancelAnimationFrame === "function") {
      win.cancelAnimationFrame(portalSyncRaf);
      portalSyncRaf = 0;
    }
    if (win && typeof win.removeEventListener === "function") {
      win.removeEventListener("resize", handleWindowResize);
    }
    if (boundPortalHostEl && typeof boundPortalHostEl.removeEventListener === "function") {
      boundPortalHostEl.removeEventListener("pointerdown", handlePortalHostFocusEvent);
      boundPortalHostEl.removeEventListener("focusin", handlePortalHostFocusEvent);
      boundPortalHostEl = null;
    }
    if (resizeObserver) {
      try {
        resizeObserver.disconnect();
      } catch {
        // ignore
      }
      resizeObserver = null;
    }

    // Rescue regular panels & tools before removing dock scaffolding
    rescueRegisteredNodesIn(treeHostEl);
    rescueRegisteredNodesIn(maximizeLayerEl);
    rescueRegisteredNodesIn(mobileSplitLayerEl);

    // Clean up dynamically owned portal elements
    for (const desc of panelRegistry.values()) {
      if ((desc.dynamic || desc.pending) && desc.portalEl && desc.portalEl.parentNode) {
        desc.portalEl.remove();
      }
    }

    dropOverlayEl.remove();
    dragGhostEl.remove();
    treeHostEl.remove();
    maximizeLayerEl.remove();
    mobileSplitLayerEl.remove();
    parkEl.remove();
    if (ownPortalHostEl) {
      ownPortalHostEl.remove();
      ownPortalHostEl = null;
    }
    container.classList.remove("dock-root");

    leafDomMap.clear();
    portalSlotEls.clear();
    portalLastRects.clear();
    visiblePanels.clear();
    pendingDynamicIds.clear();
    lastActiveLeafByKind.clear();
  }

  // Register pending placeholders for any restored dynamic panel IDs in tree
  if (tree) {
    for (const id of collectPanelIds(tree)) {
      if (!panelRegistry.has(id)) {
        registerPendingPlaceholder(id);
      }
    }
  }

  // Initial render (and auto-restore if onRestoreDynamicPanel factory was supplied)
  if (typeof onRestoreDynamicPanel === "function" && pendingDynamicIds.size > 0) {
    void restorePendingDynamicPanels(onRestoreDynamicPanel);
  } else {
    render();
  }

  return {
    getLayout: () => cloneTree(tree),
    getState: () => ({
      v: SCHEMA_VERSION,
      tree: cloneTree(tree),
      sidebarOpen,
      sidebarRatio,
      maximizedPanelId,
    }),
    setLayout,
    resetLayout,
    activatePanel,
    focusPanel: openPanel,
    openPanel,
    closePanel,
    closeOtherPanels,
    closePanelsToRight,
    closePanelsToLeft,
    closeAllPanelsInLeaf,
    togglePanel,
    movePanel,
    registerDynamicPanel,
    openDynamicPanel,
    updateDynamicPanel,
    renameDynamicPanel,
    closeDynamicPanel,
    unregisterDynamicPanel,
    getDynamicPanelIds,
    getPendingDynamicPanelIds,
    restorePendingDynamicPanels,
    getActiveLeafId,
    getPanelLeafId,
    isPanelOpen: (panelId) => Boolean(findLeafByPanel(tree, panelId)),
    isPanelVisible: (panelId) => visiblePanels.has(panelId),
    getOpenPanels,
    getClosedPanels,
    getVisiblePanels: () => Array.from(visiblePanels),
    setMaximized,
    toggleMaximized,
    getMaximized: () => maximizedPanelId,
    setMobileSplit,
    getMobileSplit,
    setSidebarState,
    getSidebarState,
    updatePanelMeta,
    registerPanel,
    syncPortals,
    save,
    destroy,
  };
}
