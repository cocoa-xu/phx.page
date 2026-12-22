// SVG icon builders, tab icon resolution, and dock stylesheet guard.

const SVG_NS = "http://www.w3.org/2000/svg";

export const DOCK_BASE_STYLESHEET_PATH = "/__phx/styles/00b-dock-base.css";

export function svgEl(doc, tag, attrs = {}) {
  const node = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

export function buildCloseIcon(doc) {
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

export function buildMaximizeIcon(doc) {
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
  svg.appendChild(
    svgEl(doc, "path", {
      d: "M9.75 2.75h3.5v3.5M6.25 13.25h-3.5v-3.5M13.25 2.75L9.25 6.75M2.75 13.25l4-4",
    })
  );
  return svg;
}

export function buildRestoreIcon(doc) {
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
  svg.appendChild(
    svgEl(doc, "path", {
      d: "M9.5 6.5H13M9.5 6.5V3M6.5 9.5H3M6.5 9.5V13M13.25 2.75l-3.75 3.75M2.75 13.25l3.75-3.75",
    })
  );
  return svg;
}

export function buildPlusIcon(doc) {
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

export function buildTerminalIcon(doc) {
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

export function buildFileIcon(doc) {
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
  svg.appendChild(
    svgEl(doc, "path", {
      d: "M4 2.25h5.25L12.5 5.5v8.25a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z",
    })
  );
  svg.appendChild(svgEl(doc, "path", { d: "M9 2.25V5.75h3.5" }));
  return svg;
}

export function buildFilesDrawerIcon(doc) {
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
  svg.appendChild(
    svgEl(doc, "path", {
      d: "M2.25 4.75A1.5 1.5 0 0 1 3.75 3.25h2.7l1.35 1.5h4.45a1.5 1.5 0 0 1 1.5 1.5v5a1.5 1.5 0 0 1-1.5 1.5h-8.5a1.5 1.5 0 0 1-1.5-1.5v-6.5z",
    })
  );
  return svg;
}

export function buildMobileChevronIcon(doc, dir = "down", size = 15) {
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

export function buildMobileSwapIcon(doc, direction = "vertical", size = 15) {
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

export function buildMobileCloseIcon(doc, size = 15) {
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

export function buildMobilePlusIcon(doc, size = 15) {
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

export function resolveTabIconNode(doc, iconSpec) {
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

function findDockStylesheetLink(doc) {
  if (!doc || !doc.head) return null;
  const candidates =
    typeof doc.head.querySelectorAll === "function"
      ? doc.head.querySelectorAll("link")
      : Array.isArray(doc.head.childNodes)
        ? doc.head.childNodes
        : [];
  for (let i = 0; i < candidates.length; i++) {
    const node = candidates[i];
    if (!node || String(node.tagName || "").toUpperCase() !== "LINK") continue;
    const rel = String(node.getAttribute?.("rel") || node.rel || "").toLowerCase();
    const href = String(node.getAttribute?.("href") || node.href || "");
    if (rel === "stylesheet" && href.includes(DOCK_BASE_STYLESHEET_PATH)) {
      return node;
    }
  }
  return null;
}

export function ensureDockStyles(doc = null) {
  const targetDoc = doc || (typeof document !== "undefined" ? document : null);
  if (!targetDoc || !targetDoc.head) return null;

  const linked = findDockStylesheetLink(targetDoc);
  if (linked) return linked;

  if (typeof targetDoc.querySelector === "function") {
    const existingLink = targetDoc.querySelector("link[data-dock-layout-styles]");
    if (existingLink) return existingLink;
    const existingStyle = targetDoc.querySelector("style[data-dock-layout-styles]");
    if (existingStyle) return existingStyle;
  }

  if (typeof targetDoc.createElement !== "function") return null;

  const link = targetDoc.createElement("link");
  link.setAttribute?.("rel", "stylesheet");
  link.setAttribute?.("href", DOCK_BASE_STYLESHEET_PATH);
  link.setAttribute?.("data-dock-layout-styles", "1");

  // Prepend so app.css cascade layers always override dock base styles cleanly
  if (targetDoc.head.firstChild && typeof targetDoc.head.insertBefore === "function") {
    targetDoc.head.insertBefore(link, targetDoc.head.firstChild);
  } else if (typeof targetDoc.head.appendChild === "function") {
    targetDoc.head.appendChild(link);
  }
  return link;
}
