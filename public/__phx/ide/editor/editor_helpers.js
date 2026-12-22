// Shared pure helpers, code font size utilities, SVG icon builders, path
// normalization, file tree node builders, and stylesheet link guard for the
// dock-mode Editor Workbench. Zero top-level DOM or storage I/O.

import {
  CODE_FONT_SIZE_STORAGE_KEY,
  CODE_FONT_SIZE_STEPS,
  DEFAULT_CODE_FONT_SIZE,
  normalizeCodeFontSizePref,
} from "../core/runtime_env.js";

export {
  CODE_FONT_SIZE_STORAGE_KEY,
  CODE_FONT_SIZE_STEPS,
  DEFAULT_CODE_FONT_SIZE,
};

export const WORKBENCH_STYLESHEET_HREF = "/__phx/styles/00a-editor-base.css";
const SVG_NS = "http://www.w3.org/2000/svg";

export function normalizeCodeFontSize(raw) {
  return normalizeCodeFontSizePref(raw);
}

export function stepCodeFontSize(current, delta) {
  const normalized = normalizeCodeFontSize(current);
  const idx = CODE_FONT_SIZE_STEPS.indexOf(normalized);
  const baseIdx = idx === -1 ? CODE_FONT_SIZE_STEPS.indexOf(DEFAULT_CODE_FONT_SIZE) : idx;
  const stepDelta = delta > 0 ? 1 : delta < 0 ? -1 : 0;
  const nextIdx = Math.max(0, Math.min(CODE_FONT_SIZE_STEPS.length - 1, baseIdx + stepDelta));
  return CODE_FONT_SIZE_STEPS[nextIdx];
}

function findExistingWorkbenchStylesheet(doc) {
  const head = doc.head;
  if (!head) return null;
  const candidates =
    typeof head.querySelectorAll === "function"
      ? Array.from(head.querySelectorAll("link"))
      : Array.from(head.children || head.childNodes || []);

  for (const node of candidates) {
    const tag = String(node?.tagName || "").toLowerCase();
    if (tag !== "link") continue;
    const rel = String(node.getAttribute?.("rel") || node.rel || "").toLowerCase();
    const href = String(node.getAttribute?.("href") || node.href || "");
    if (rel.split(/\s+/).includes("stylesheet") && href.includes(WORKBENCH_STYLESHEET_HREF)) {
      return node;
    }
  }

  if (typeof doc.querySelector === "function") {
    const taggedLink = doc.querySelector("link[data-editor-workbench-styles]");
    if (taggedLink) return taggedLink;
    const legacyStyle = doc.querySelector("style[data-editor-workbench-styles]");
    if (legacyStyle) return legacyStyle;
  }
  return null;
}

export function ensureWorkbenchStyles(doc) {
  const targetDoc = doc === undefined ? (typeof document !== "undefined" ? document : null) : doc;
  if (!targetDoc || !targetDoc.head || typeof targetDoc.createElement !== "function") return null;
  const existing = findExistingWorkbenchStylesheet(targetDoc);
  if (existing) return existing;

  const link = targetDoc.createElement("link");
  link.setAttribute("rel", "stylesheet");
  link.setAttribute("href", WORKBENCH_STYLESHEET_HREF);
  link.setAttribute("data-editor-workbench-styles", "1");
  // Prepend so app stylesheets override cleanly without !important
  if (targetDoc.head.firstChild && typeof targetDoc.head.insertBefore === "function") {
    targetDoc.head.insertBefore(link, targetDoc.head.firstChild);
  } else if (typeof targetDoc.head.appendChild === "function") {
    targetDoc.head.appendChild(link);
  }
  return link;
}

export function createSvgElement(attrs, children = [], doc) {
  const targetDoc = doc || (typeof document !== "undefined" ? document : null);
  const svg = targetDoc.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries(attrs)) {
    svg.setAttribute(k, String(v));
  }
  for (const [tag, childAttrs] of children) {
    const el = targetDoc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(childAttrs)) {
      el.setAttribute(k, String(v));
    }
    svg.appendChild(el);
  }
  return svg;
}

export function buildCtxIcon(kind, doc) {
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

export function buildMoreIcon(doc) {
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

export function buildUploadOverlayIcon(doc) {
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

export function makeFileBadgeIcon(relPath) {
  const meta = fileMeta(relPath);
  return (d) => {
    const badgeSpan = d.createElement("span");
    badgeSpan.className = `file-badge ${meta.cls}`;
    badgeSpan.textContent = meta.badge;
    return badgeSpan;
  };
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

export function normalizeRelPath(p) {
  return String(p || "")
    .trim()
    .replace(/^\/workspace\/app\//, "")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function filePanelId(relPath) {
  return `file:${relPath}`;
}

export function panelIdToRelPath(panelId) {
  if (typeof panelId !== "string" || !panelId.startsWith("file:")) return null;
  const rel = panelId.slice(5);
  return rel.length > 0 ? rel : null;
}

export function parentDirOf(relPath) {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? "" : relPath.slice(0, idx);
}

export function basenameOf(relPath) {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? relPath : relPath.slice(idx + 1);
}

export function isValidEntryName(rawName, allowNested = false) {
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

export function buildTreeNodes(filePaths, extraEmptyDirs = []) {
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

export function sortedEntries(node) {
  if (!node.children) return [];
  return Array.from(node.children.values()).sort((a, b) => {
    if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
}
