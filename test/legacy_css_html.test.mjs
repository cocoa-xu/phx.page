// Holding test suite for legacy CSS, HTML, OG image, dock_layout.js,
// and editor_workbench.js assertions (retired in Wave 6 when those
// monoliths are refactored).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  createDockLayout,
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "../public/dock_layout.js";
import { createEditorCodeSyncConflictHelper } from "../public/cluster_code_sync.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const FORBIDDEN_SINK_RE = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), "utf8");
}

function walkJs(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkJs(full, out);
    else if (entry.isFile() && /\.(?:m?js)$/.test(entry.name)) out.push(full);
  }
  return out.sort();
}

function assertBalancedBraces(cssSrc, label = "app.css") {
  let depth = 0;
  for (const ch of cssSrc) {
    if (ch === "{") depth += 1;
    else if (ch === "}") depth -= 1;
    assert.ok(depth >= 0, `${label} must never have unmatched closing brace`);
  }
  assert.equal(depth, 0, `${label} braces must remain balanced`);
}

function makeMockDockDom() {
  const createClassList = (el) => {
    const getSet = () =>
      new Set(
        String(el._className || "")
          .split(/\s+/)
          .filter(Boolean)
      );
    const writeSet = (s) => {
      el._className = Array.from(s).join(" ");
    };
    return {
      add(...cls) {
        const s = getSet();
        for (const c of cls) if (c) s.add(c);
        writeSet(s);
      },
      remove(...cls) {
        const s = getSet();
        for (const c of cls) s.delete(c);
        writeSet(s);
      },
      toggle(c, force) {
        const s = getSet();
        const next = force === undefined ? !s.has(c) : Boolean(force);
        if (next) s.add(c);
        else s.delete(c);
        writeSet(s);
        return next;
      },
      contains(c) {
        return getSet().has(c);
      },
    };
  };

  function matchesSimpleSelector(el, sel) {
    if (!el || !sel) return false;
    const trimmed = sel.trim();
    if (trimmed.startsWith(".")) {
      return el.classList.contains(trimmed.slice(1));
    }
    const attrM = /^([a-z0-9_-]*)\[([^=\]]+)(?:="([^"]*)")?\]$/i.exec(trimmed);
    if (attrM) {
      const [, tag, attr, val] = attrM;
      if (tag && el.tagName.toLowerCase() !== tag.toLowerCase()) return false;
      const actual = el.getAttribute(attr);
      return val === undefined ? actual !== null : actual === val;
    }
    return el.tagName.toLowerCase() === trimmed.toLowerCase();
  }

  function makeEl(tag, ownerDocument) {
    const listeners = new Map();
    const attrs = new Map();
    const captured = new Set();
    const el = {
      tagName: String(tag).toUpperCase(),
      ownerDocument,
      parentNode: null,
      get parentElement() {
        return this.parentNode;
      },
      childNodes: [],
      get children() {
        return this.childNodes;
      },
      get firstChild() {
        return this.childNodes[0] || null;
      },
      get firstElementChild() {
        return this.childNodes[0] || null;
      },
      _className: "",
      get className() {
        return this._className;
      },
      set className(v) {
        this._className = String(v || "");
      },
      style: {},
      textContent: "",
      title: "",
      disabled: false,
      onclick: null,
      clientWidth: 360,
      scrollWidth: 360,
      scrollLeft: 0,
      offsetLeft: 0,
      offsetWidth: 80,
      get isConnected() {
        let cur = this;
        while (cur) {
          if (cur === ownerDocument.body || cur === ownerDocument.head) return true;
          cur = cur.parentNode;
        }
        return false;
      },
      setAttribute(k, v) {
        attrs.set(String(k), String(v));
      },
      getAttribute(k) {
        return attrs.has(String(k)) ? attrs.get(String(k)) : null;
      },
      removeAttribute(k) {
        attrs.delete(String(k));
      },
      appendChild(child) {
        if (!child) return child;
        if (child.parentNode && child.parentNode !== this) {
          const idx = child.parentNode.childNodes.indexOf(child);
          if (idx >= 0) child.parentNode.childNodes.splice(idx, 1);
        }
        const existingIdx = this.childNodes.indexOf(child);
        if (existingIdx >= 0) this.childNodes.splice(existingIdx, 1);
        child.parentNode = this;
        this.childNodes.push(child);
        return child;
      },
      insertBefore(child, ref) {
        if (!ref) return this.appendChild(child);
        if (child.parentNode) {
          const idx = child.parentNode.childNodes.indexOf(child);
          if (idx >= 0) child.parentNode.childNodes.splice(idx, 1);
        }
        const refIdx = this.childNodes.indexOf(ref);
        child.parentNode = this;
        if (refIdx < 0) this.childNodes.push(child);
        else this.childNodes.splice(refIdx, 0, child);
        return child;
      },
      remove() {
        if (!this.parentNode) return;
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
        this.parentNode = null;
      },
      replaceChildren(...nodes) {
        for (const c of this.childNodes.slice()) c.parentNode = null;
        this.childNodes = [];
        for (const n of nodes) this.appendChild(n);
      },
      contains(target) {
        let cur = target;
        while (cur) {
          if (cur === this) return true;
          cur = cur.parentNode;
        }
        return false;
      },
      closest(sel) {
        let cur = this;
        while (cur) {
          if (matchesSimpleSelector(cur, sel)) return cur;
          cur = cur.parentNode;
        }
        return null;
      },
      querySelectorAll(sel) {
        const out = [];
        const walk = (node) => {
          for (const c of node.childNodes) {
            if (matchesSimpleSelector(c, sel)) out.push(c);
            walk(c);
          }
        };
        walk(this);
        return out;
      },
      querySelector(sel) {
        return this.querySelectorAll(sel)[0] || null;
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type).add(fn);
      },
      removeEventListener(type, fn) {
        listeners.get(type)?.delete(fn);
      },
      dispatchEvent(ev) {
        const eventObj = {
          preventDefault() {},
          stopPropagation() {},
          target: this,
          ...ev,
        };
        if (ev.type === "click" && typeof this.onclick === "function") {
          this.onclick(eventObj);
        }
        for (const fn of Array.from(listeners.get(ev.type) || [])) {
          fn(eventObj);
        }
      },
      setPointerCapture(id) {
        captured.add(id);
      },
      hasPointerCapture(id) {
        return captured.has(id);
      },
      releasePointerCapture(id) {
        captured.delete(id);
      },
      getBoundingClientRect() {
        if (this.classList.contains("dock-mobile-splitter")) {
          return { left: 0, top: 200, width: 20, height: 20, right: 20, bottom: 220 };
        }
        if (this.classList.contains("dock-mobile-split-layer")) {
          return { left: 0, top: 0, width: 420, height: 620, right: 420, bottom: 620 };
        }
        if (this.classList.contains("dock-portal-slot")) {
          return { left: 10, top: 40, width: 340, height: 260, right: 350, bottom: 300 };
        }
        return { left: 0, top: 0, width: 360, height: 640, right: 360, bottom: 640 };
      },
    };
    el.classList = createClassList(el);
    return el;
  }

  const winListeners = new Map();
  const win = {
    innerWidth: 390,
    innerHeight: 844,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      winListeners.get(type)?.delete(fn);
    },
    dispatchEvent(ev) {
      const eventObj = { preventDefault() {}, stopPropagation() {}, ...ev };
      for (const fn of Array.from(winListeners.get(ev.type) || [])) {
        fn(eventObj);
      }
    },
  };

  const doc = {
    defaultView: win,
    head: null,
    body: null,
    createElement(tag) {
      return makeEl(tag, doc);
    },
    createElementNS(_ns, tag) {
      return makeEl(tag, doc);
    },
    querySelector(sel) {
      return doc.head.querySelector(sel) || doc.body.querySelector(sel);
    },
    addEventListener() {},
    removeEventListener() {},
  };
  doc.head = makeEl("head", doc);
  doc.body = makeEl("body", doc);
  return { doc, win };
}

test("21.1 OG image PNG 1200x630 integrity, OpenGraph meta tags, sw.js allowlist, and CORP header", () => {
  const ogPath = path.join(ROOT, "public/og-image.png");
  assert.ok(fs.existsSync(ogPath), "public/og-image.png must exist");
  const ogBuf = fs.readFileSync(ogPath);
  assert.equal(ogBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "public/og-image.png must be a valid PNG");
  const w = ogBuf.readUInt32BE(16);
  const h = ogBuf.readUInt32BE(20);
  assert.equal(w, 1200, `og-image.png width must be 1200, got ${w}`);
  assert.equal(h, 630, `og-image.png height must be 630, got ${h}`);

  const ideHtml = readRepoFile("public/ide.html");
  const shareHtml = readRepoFile("public/share.html");
  const swSrc = readRepoFile("public/sw.js");
  const buildDistSrc = readRepoFile("infra/site/build_dist.mjs");

  assert.ok(ideHtml.includes('property="og:image" content="https://phx.page/og-image.png"'));
  assert.ok(ideHtml.includes('name="twitter:card" content="summary_large_image"'));
  assert.ok(shareHtml.includes('property="og:image" content="https://live.phx.page/og-image.png"'));
  assert.ok(shareHtml.includes('name="twitter:card" content="summary_large_image"'));
  assert.ok(swSrc.includes('pathname === "/og-image.png"'));
  assert.ok(buildDistSrc.includes('"og-image.png"'));
  assert.ok(buildDistSrc.includes("Cross-Origin-Resource-Policy: cross-origin"));
});

test("21.6 Tab context menu batch close (Close / Others / Right / Left / All) + overscroll-behavior-x swipe guard & location.replace", () => {
  const dockSrc = readRepoFile("public/dock_layout.js");
  for (const label of [
    '"Close"',
    '"Close Others"',
    '"Close to the Right"',
    '"Close to the Left"',
    '"Close All"',
  ]) {
    assert.ok(dockSrc.includes(label), `dock_layout.js tab context menu must include ${label}`);
  }
  for (const fn of [
    "function closeOtherPanels(",
    "function closePanelsToRight(",
    "function closePanelsToLeft(",
    "function closeAllPanelsInLeaf(",
    "function openTabContextMenu(",
    "function closeTabContextMenu(",
  ]) {
    assert.ok(dockSrc.includes(fn), `dock_layout.js must implement ${fn}`);
  }
  assert.ok(
    dockSrc.includes("overscroll-behavior-x: none;"),
    "dock_layout.js .dock-tabs must set overscroll-behavior-x: none"
  );

  // Verify zero innerHTML in new tab context menu
  const menuIdx = dockSrc.indexOf("function openTabContextMenu(");
  const menuSlice = dockSrc.slice(menuIdx, menuIdx + 4200);
  assert.equal(menuSlice.includes("innerHTML"), false, "openTabContextMenu must NEVER use innerHTML");

  const cssSrc = readRepoFile("public/app.css");
  assert.ok(cssSrc.includes("overscroll-behavior-x: none;"), "app.css must disable horizontal overscroll navigation");

  const wbSrc = readRepoFile("public/editor_workbench.js");
  assert.ok(wbSrc.includes('overscrollBehaviorX: "none"'), "CodeMirror scroller must set overscrollBehaviorX: none");

  const navCtrlSrc = readRepoFile("public/__phx/ide/ui/preview_nav_controller.js");
  assert.ok(
    navCtrlSrc.includes("win.location.replace(resolvedUrl)") &&
      navCtrlSrc.includes("applyGuestOverscrollGuard(previewFrame)") &&
      navCtrlSrc.includes("applyGuestOverscrollGuard(debuggerFrame)") &&
      navCtrlSrc.includes("overscroll-behavior-x: none !important"),
    "preview_nav_controller.js must use location.replace and inject overscroll-behavior-x guard into guest iframes"
  );

  // Zero direct previewFrame.src = or debuggerFrame.src = assignments remain anywhere across public/app.js or public/__phx/ide/
  const ideFiles = [
    path.join(ROOT, "public/app.js"),
    ...walkJs(path.join(ROOT, "public/__phx/ide")),
  ];
  for (const file of ideFiles) {
    const rel = path.relative(ROOT, file);
    const src = fs.readFileSync(file, "utf8");
    assert.equal(
      /\bpreviewFrame\.src\s*=/.test(src),
      false,
      `No direct previewFrame.src assignment should bypass replaceFrameUrl (${rel})`
    );
    assert.equal(
      /\bdebuggerFrame\.src\s*=/.test(src),
      false,
      `No direct debuggerFrame.src assignment should bypass replaceFrameUrl (${rel})`
    );
  }
});

test("24.1 dock_layout.js setMobileSplit (vertical & horizontal), portal visibility, mutual exclusion, touch drag guard, and zero persistence mutation", () => {
  const { doc, win } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);

  const previewPortal = doc.createElement("div");
  const debuggerPortal = doc.createElement("div");
  const agentEl = doc.createElement("div");
  const logsEl = doc.createElement("div");
  const dbEl = doc.createElement("div");
  portalHost.appendChild(previewPortal);
  portalHost.appendChild(debuggerPortal);

  const storeMap = new Map();
  const memStorage = {
    getItem: (k) => (storeMap.has(k) ? storeMap.get(k) : null),
    setItem: (k, v) => {
      storeMap.set(k, String(v));
    },
    removeItem: (k) => {
      storeMap.delete(k);
    },
  };

  const visEvents = [];
  const mobileSplitEvents = [];
  const ratioEvents = [];
  const maxEvents = [];
  let filesToggleCount = 0;

  const dock = createDockLayout({
    container,
    portalHost,
    storageKey: "test_mobile_dock_v1",
    storage: memStorage,
    sidebarOpen: true,
    sidebarRatio: 0.22,
    onMobileSplitChange: (spec) => mobileSplitEvents.push(spec),
    onMobileSplitRatioChange: (r) => ratioEvents.push(r),
    onMaximizeChange: (id) => maxEvents.push(id),
    onMobileFilesToggle: () => {
      filesToggleCount += 1;
    },
    defaultLayoutFactory: () => ({
      type: "split",
      id: "root",
      dir: "row",
      ratio: 0.5,
      first: { type: "leaf", id: "leaf-left", tabs: ["agent"], activeTab: "agent" },
      second: { type: "leaf", id: "leaf-right", tabs: ["preview", "debugger", "logs"], activeTab: "preview" },
    }),
    panels: {
      preview: {
        title: "Live Preview",
        portalEl: previewPortal,
        closable: false,
        onVisibilityChange: (v) => visEvents.push(["preview", v]),
      },
      debugger: {
        title: "LiveDebugger",
        portalEl: debuggerPortal,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["debugger", v]),
      },
      agent: {
        title: "AI Agent",
        el: agentEl,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["agent", v]),
      },
      logs: {
        title: "Logs",
        el: logsEl,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["logs", v]),
      },
      database: {
        title: "Database",
        el: dbEl,
        closable: true,
        onVisibilityChange: (v) => visEvents.push(["database", v]),
      },
    },
  });

  // Register a dynamic file portal panel and persist baseline desktop layout
  const filePortal = doc.createElement("div");
  dock.openDynamicPanel({
    id: "file:lib/demo_web/live/home_live.ex",
    title: "home_live.ex",
    kind: "file",
    contentEl: filePortal,
    onVisibilityChange: (v) => visEvents.push(["file", v]),
  });
  dock.save();
  const savedBefore = memStorage.getItem("test_mobile_dock_v1");
  assert.ok(savedBefore && savedBefore.includes('"sidebarRatio":0.22'), "Baseline desktop layout must persist cleanly");

  // 1. Vertical mobile split (Top / Bottom)
  const vSplit = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "file:lib/demo_web/live/home_live.ex",
    ratio: 0.48,
  });
  assert.deepEqual(vSplit, {
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "file:lib/demo_web/live/home_live.ex",
    ratio: 0.48,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.deepEqual(dock.getMobileSplit(), vSplit);
  assert.equal(dock.isPanelVisible("preview"), true);
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), true);
  assert.equal(dock.isPanelVisible("debugger"), false);
  assert.equal(previewPortal.classList.contains("dock-portal-visible"), true);
  assert.equal(filePortal.classList.contains("dock-portal-visible"), true);
  assert.equal(debuggerPortal.classList.contains("dock-portal-hidden"), true);
  assert.notEqual(debuggerPortal.style.display, "none", "Hidden iframe portal must NEVER use display:none");

  const splitLayer = container.querySelector(".dock-mobile-split-layer");
  assert.ok(splitLayer && !splitLayer.classList.contains("dock-hidden"));
  assert.equal(splitLayer.classList.contains("dock-mobile-split-vertical"), true);

  // Clicking Files button in mobile split file header triggers onMobileFilesToggle
  const primaryPane = splitLayer.querySelector(".dock-mobile-split-primary");
  const secondaryPane = splitLayer.querySelector(".dock-mobile-split-secondary");
  const previewFilesBtn = primaryPane.querySelector(".dock-leaf-files-btn");
  const codeFilesBtn = secondaryPane.querySelector(".dock-leaf-files-btn");
  assert.equal(previewFilesBtn.classList.contains("dock-hidden"), true, "Preview pane must hide Files drawer button");
  assert.ok(codeFilesBtn && !codeFilesBtn.classList.contains("dock-hidden"), "Code pane must expose Files drawer button");
  codeFilesBtn.dispatchEvent({ type: "click" });
  assert.equal(filesToggleCount, 1);

  // 2. Horizontal mobile split (Side by Side) + ratio clamping + pointer drag
  const hSplit = dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "database",
    secondaryPanelId: "preview",
    ratio: 0.99,
  });
  assert.equal(hSplit.direction, "horizontal");
  assert.equal(hSplit.ratio, MAX_MOBILE_SPLIT_RATIO);
  assert.equal(splitLayer.classList.contains("dock-mobile-split-horizontal"), true);
  assert.equal(dock.isPanelVisible("database"), true);
  assert.equal(dock.isPanelVisible("preview"), true);
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), false);

  const splitterEl = splitLayer.querySelector(".dock-mobile-splitter");
  assert.ok(splitterEl, "Mobile split layer must include draggable splitter handle");
  splitterEl.dispatchEvent({ type: "pointerdown", pointerType: "touch", pointerId: 11, button: 0, clientX: 200, clientY: 100 });
  win.dispatchEvent({ type: "pointermove", pointerType: "touch", pointerId: 11, clientX: 150, clientY: 100 });
  win.dispatchEvent({ type: "pointerup", pointerType: "touch", pointerId: 11, clientX: 150, clientY: 100 });
  assert.ok(ratioEvents.length >= 1, "Dragging mobile splitter must invoke onMobileSplitRatioChange");
  assert.ok(
    ratioEvents.at(-1) >= MIN_MOBILE_SPLIT_RATIO && ratioEvents.at(-1) <= MAX_MOBILE_SPLIT_RATIO,
    "Dragged mobile split ratio must remain clamped to 0.22..0.78"
  );

  // 3. Mutual exclusion between setMaximized and setMobileSplit
  dock.setMaximized("logs", { transient: true });
  assert.equal(dock.getMaximized(), "logs");
  assert.equal(dock.getMobileSplit(), null, "setMaximized must clear active mobileSplit");
  assert.equal(mobileSplitEvents.at(-1), null);
  assert.equal(dock.isPanelVisible("logs"), true);
  assert.equal(dock.isPanelVisible("preview"), false);

  const minSplit = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "agent",
    ratio: 0.05,
  });
  assert.equal(minSplit.ratio, MIN_MOBILE_SPLIT_RATIO);
  assert.equal(dock.getMaximized(), null, "setMobileSplit must clear active maximizedPanelId");
  assert.equal(maxEvents.at(-1), null);

  // 4. Clearing mobileSplit restores desktop tree
  dock.setMobileSplit(null);
  assert.equal(dock.getMobileSplit(), null);
  assert.equal(splitLayer.classList.contains("dock-hidden"), true);
  assert.equal(container.querySelector(".dock-tree").classList.contains("dock-hidden"), false);

  // 5. ZERO persistence mutation for mobileSplit or transient maximizedPanelId
  const savedAfter = memStorage.getItem("test_mobile_dock_v1");
  assert.equal(savedAfter, savedBefore, "Transient mobileSplit and mobile maximize must NEVER overwrite desktop layout");
  assert.equal(savedAfter.includes("mobileSplit"), false);
  assert.equal(savedAfter.includes("maximizedPanelId"), false);

  // 6. Touch drag guard (pointerType === "touch" and body.mobile-mode)
  const anyTab = container.querySelector(".dock-tree").querySelector(".dock-tab");
  assert.ok(anyTab, "Desktop tree must render tabs");
  anyTab.dispatchEvent({ type: "pointerdown", button: 0, pointerType: "touch", pointerId: 21, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), false, "Touch pointerdown must NOT start tab drag");

  anyTab.dispatchEvent({ type: "pointerdown", button: 0, pointerType: "mouse", pointerId: 22, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), true, "Desktop mouse pointerdown must still start tab drag");
  win.dispatchEvent({ type: "pointerup", pointerId: 22, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), false);

  doc.body.classList.add("mobile-mode");
  anyTab.dispatchEvent({ type: "pointerdown", button: 0, pointerType: "mouse", pointerId: 23, clientX: 20, clientY: 12 });
  assert.equal(doc.body.classList.contains("dock-drag-pending"), false, "body.mobile-mode must block tab drag");
  assert.equal(dock.save(), false, "dock.save() must refuse persisting while body.mobile-mode is active");

  dock.destroy();
  assert.equal(DEFAULT_MOBILE_SPLIT_RATIO, 0.48);
});

test("24.2 ide.html has viewport-fit=cover, mobile sheets and tabbar, zero banned punctuation, and zero XSS sinks", () => {
  const htmlSrc = readRepoFile("public/ide.html");
  const dockSrc = readRepoFile("public/dock_layout.js");
  const appSrc = readRepoFile("public/app.js");

  assert.ok(
    htmlSrc.includes('content="width=device-width, initial-scale=1.0, viewport-fit=cover"'),
    "ide.html viewport meta must include viewport-fit=cover"
  );
  for (const id of [
    'id="mobile-tabbar"',
    'id="mobile-tools-sheet"',
    'id="mobile-menu-sheet"',
    'id="mobile-sheet-backdrop"',
    'id="btn-mobile-more-menu"',
    'id="mp-mobile-layout-tile"',
    'id="btn-mp-mobile-layout"',
    'id="btn-mobile-close-explorer"',
  ]) {
    assert.ok(htmlSrc.includes(id), `ide.html must include ${id}`);
  }
  for (const mode of [
    'data-layout-mode="single"',
    'data-layout-mode="split-v"',
    'data-layout-mode="split-h"',
    'data-layout-mode="desktop"',
  ]) {
    assert.ok(htmlSrc.includes(mode), `ide.html must expose layout mode ${mode}`);
  }
  for (const panel of [
    'data-mobile-panel="database"',
    'data-mobile-panel="env"',
    'data-mobile-panel="logs"',
    'data-mobile-panel="debugger"',
    'data-mobile-panel="terminal"',
    'data-mobile-panel="agent"',
  ]) {
    assert.ok(htmlSrc.includes(panel), `ide.html mobile tools sheet must list ${panel}`);
  }

  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(FORBIDDEN_SINK_RE.test(htmlSrc), false, "ide.html must contain zero XSS sinks");
  assert.equal(FORBIDDEN_SINK_RE.test(dockSrc), false, "dock_layout.js must contain zero XSS sinks");
  assert.equal(FORBIDDEN_SINK_RE.test(appSrc), false, "app.js must contain zero XSS sinks");
});

test("24.3 app.css has 100dvh, safe-area-inset-bottom, unified SQL parity inputs, and bottom-sheet modals", () => {
  const cssSrc = readRepoFile("public/app.css");

  assert.ok(cssSrc.includes("100dvh"), "app.css must use 100dvh root heights");
  assert.ok(cssSrc.includes("calc(52px + env(safe-area-inset-bottom))"), "app.css must size #mobile-tabbar with safe-area-inset-bottom");
  assert.ok(cssSrc.includes("width: min(300px, 84vw)"), "app.css must style mobile slide-over Explorer drawer width");
  assert.ok(cssSrc.includes("touch-action: pan-x"), "app.css must keep horizontally scrollable dock tabs on mobile");

  assert.match(
    cssSrc,
    /\.dbv-sql-input,\s*\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "app.css must pair BOTH .dbv-sql-input and .dbv-sql-highlight identically on var(--code-font-size, 12.5px) on mobile"
  );
  for (const selector of [
    "#agent-prompt",
    ".preview-url-input",
    ".ai-field-input",
    ".modal-input",
    ".cdd-custom-input",
    ".env-input",
    ".hex-search-input",
    ".p2p-url-row",
    ".ai-format-grid",
    ".cc-bg-row",
    ".cc-form-row",
    ".env-form-row",
    ".p2p-knock-toast",
    ".cdd-menu.cdd-menu-portaled",
  ]) {
    assert.ok(cssSrc.includes(selector), `app.css must include mobile rules for ${selector}`);
  }
});

test("24.5 prunePendingPanel fires onMaximizeChange(null) when pruning the maximized pending panel", async () => {
  const { doc } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);

  const previewPortal = doc.createElement("div");
  const agentEl = doc.createElement("div");
  portalHost.appendChild(previewPortal);

  const maxEvents = [];
  const dock = createDockLayout({
    container,
    portalHost,
    onMaximizeChange: (id) => maxEvents.push(id),
    defaultLayoutFactory: () => ({
      type: "split",
      id: "root",
      dir: "row",
      ratio: 0.5,
      first: { type: "leaf", id: "leaf-files", tabs: ["file:lib/deleted_file.ex"], activeTab: "file:lib/deleted_file.ex" },
      second: { type: "leaf", id: "leaf-stage", tabs: ["preview", "agent"], activeTab: "preview" },
    }),
    panels: {
      preview: { title: "Live Preview", portalEl: previewPortal, closable: false },
      agent: { title: "AI Agent", el: agentEl, closable: true },
    },
  });

  assert.deepEqual(dock.getPendingDynamicPanelIds(), ["file:lib/deleted_file.ex"]);
  dock.setMaximized("file:lib/deleted_file.ex", { transient: true });
  assert.equal(dock.getMaximized(), "file:lib/deleted_file.ex");
  assert.equal(maxEvents.at(-1), "file:lib/deleted_file.ex");

  const res = await dock.restorePendingDynamicPanels(() => null);
  assert.deepEqual(res.pruned, ["file:lib/deleted_file.ex"]);
  assert.equal(dock.getMaximized(), null);
  assert.equal(maxEvents.at(-1), null, "prunePendingPanel must invoke onMaximizeChange(null) when pruning maximized panel");

  // Also verify sleek 16px touch target and 3px pill on .dock-mobile-splitter without occluded ::before overhang
  const dockSrc = readRepoFile("public/dock_layout.js");
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter\s*\{[\s\S]{0,160}flex:\s*0 0 16px;[\s\S]{0,120}min-width:\s*16px;[\s\S]{0,120}min-height:\s*16px;/,
    "dock_layout.js must size .dock-mobile-splitter to a sleek 16px draggable zone"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-vertical\s*\{[^}]*height:\s*16px;[^}]*\}/,
    "dock_layout.js must set vertical .dock-mobile-splitter height to 16px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-horizontal\s*\{[^}]*width:\s*16px;[^}]*\}/,
    "dock_layout.js must set horizontal .dock-mobile-splitter width to 16px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-vertical\s+\.dock-mobile-splitter-pill\s*\{[^}]*width:\s*32px;[^}]*height:\s*3px;[^}]*\}/,
    "dock_layout.js must size vertical splitter pill to 32x3px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-splitter-horizontal\s+\.dock-mobile-splitter-pill\s*\{[^}]*width:\s*3px;[^}]*height:\s*32px;[^}]*\}/,
    "dock_layout.js must size horizontal splitter pill to 3x32px"
  );
  assert.equal(dockSrc.includes(".dock-mobile-splitter::before"), false, "Occluded splitter ::before overhang must be removed");

  dock.destroy();
});

test("24.9 dock_layout.js free split-pane pairs, pane header bars, 1-tap swap, collapse-to-edge, instant restore, and zero persistence mutation", () => {
  const { doc } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);

  const previewPortal = doc.createElement("div");
  const debuggerPortal = doc.createElement("div");
  const agentEl = doc.createElement("div");
  const logsEl = doc.createElement("div");
  const logsToolsEl = doc.createElement("div");
  const dbEl = doc.createElement("div");
  const envEl = doc.createElement("div");
  portalHost.appendChild(previewPortal);
  portalHost.appendChild(debuggerPortal);

  const storeMap = new Map();
  const memStorage = {
    getItem: (k) => (storeMap.has(k) ? storeMap.get(k) : null),
    setItem: (k, v) => {
      storeMap.set(k, String(v));
    },
    removeItem: (k) => {
      storeMap.delete(k);
    },
  };

  const pickerEvents = [];
  const swapEvents = [];
  const collapseEvents = [];
  const restoreEvents = [];
  const closeEvents = [];
  const focusEvents = [];
  const newTermEvents = [];
  const resizeEvents = [];
  const activateEvents = [];

  const dock = createDockLayout({
    container,
    portalHost,
    storageKey: "test_free_split_dock_v1",
    storage: memStorage,
    sidebarOpen: true,
    sidebarRatio: 0.2,
    onMobileFilesToggle: () => {},
    onNewTerminal: (info) => newTermEvents.push(info),
    onMobileSplitPickerOpen: (info) => pickerEvents.push(info),
    onMobileSplitSwap: (spec) => swapEvents.push(spec),
    onMobileSplitCollapse: (slot, spec) => collapseEvents.push({ slot, spec }),
    onMobileSplitRestore: (slot, spec) => restoreEvents.push({ slot, spec }),
    onMobileSplitClose: (slot, info) => closeEvents.push({ slot, info }),
    onMobileSplitFocus: (slot, info) => focusEvents.push({ slot, info }),
    defaultLayoutFactory: () => ({
      type: "split",
      id: "root",
      dir: "row",
      ratio: 0.5,
      first: { type: "leaf", id: "leaf-left", tabs: ["agent"], activeTab: "agent" },
      second: { type: "leaf", id: "leaf-right", tabs: ["preview", "debugger", "logs", "database", "env"], activeTab: "preview" },
    }),
    panels: {
      preview: {
        title: "Live Preview",
        portalEl: previewPortal,
        closable: false,
        onMountResize: (p) => resizeEvents.push(p.panelId),
      },
      debugger: {
        title: "LiveDebugger",
        portalEl: debuggerPortal,
        closable: true,
      },
      agent: {
        title: "AI Agent",
        el: agentEl,
        closable: true,
      },
      logs: {
        title: "Logs",
        el: logsEl,
        headerToolsEl: logsToolsEl,
        closable: true,
      },
      database: {
        title: "Database",
        el: dbEl,
        closable: true,
      },
      env: {
        title: "Env",
        el: envEl,
        closable: true,
      },
    },
  });

  const filePortal = doc.createElement("div");
  dock.openDynamicPanel({
    id: "file:lib/demo_web/live/home_live.ex",
    title: "home_live.ex",
    kind: "file",
    contentEl: filePortal,
    onMountResize: (p) => resizeEvents.push(p.panelId),
    onActivate: (p) => activateEvents.push(p.panelId),
  });
  const termPortal = doc.createElement("div");
  dock.openDynamicPanel({
    id: "term:1",
    title: "Terminal 1",
    kind: "terminal",
    contentEl: termPortal,
    onMountResize: (p) => resizeEvents.push(p.panelId),
  });
  dock.save();
  const baselineSaved = memStorage.getItem("test_free_split_dock_v1");

  // 1. Arbitrary non-preview pair (Code + Logs in vertical split)
  const codeLogs = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "file:lib/demo_web/live/home_live.ex",
    secondaryPanelId: "logs",
    ratio: 0.54,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.equal(codeLogs.primaryPanelId, "file:lib/demo_web/live/home_live.ex");
  assert.equal(codeLogs.secondaryPanelId, "logs");
  assert.equal(codeLogs.focusedSlot, "primary");
  assert.equal(codeLogs.collapsedSlot, null);
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), true);
  assert.equal(dock.isPanelVisible("logs"), true);
  assert.equal(dock.isPanelVisible("preview"), false);
  assert.equal(previewPortal.classList.contains("dock-portal-hidden"), true);
  assert.notEqual(previewPortal.style.display, "none");

  const splitLayer = container.querySelector(".dock-mobile-split-layer");
  const primaryPane = splitLayer.querySelector(".dock-mobile-split-primary");
  const secondaryPane = splitLayer.querySelector(".dock-mobile-split-secondary");
  const primaryPicker = primaryPane.querySelector(".dock-mobile-pane-picker");
  const secondaryPicker = secondaryPane.querySelector(".dock-mobile-pane-picker");
  assert.equal(primaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "Code");
  assert.equal(secondaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "Logs");
  assert.equal(primaryPicker.classList.contains("focused"), true);
  assert.equal(secondaryPicker.classList.contains("focused"), false);
  assert.equal(primaryPane.querySelector(".dock-mobile-pane-files-btn").classList.contains("dock-hidden"), false);
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-files-btn").classList.contains("dock-hidden"), true);
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-tools").contains(logsToolsEl), true);
  assert.ok(primaryPane.querySelector(".dock-mobile-pane-swap-btn"), "Primary pane header must expose Swap button");
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-swap-btn"), null, "Secondary pane header must not duplicate Swap button");

  // Picker, Swap, Collapse, Focus callbacks
  secondaryPane.dispatchEvent({ type: "pointerdown" });
  assert.equal(dock.getMobileSplit().focusedSlot, "secondary");
  assert.equal(focusEvents.at(-1).slot, "secondary");
  assert.equal(secondaryPicker.classList.contains("focused"), true);

  primaryPicker.dispatchEvent({ type: "click" });
  assert.equal(pickerEvents.length, 1);
  assert.equal(pickerEvents[0].slot, "primary");
  assert.equal(pickerEvents[0].panelId, "file:lib/demo_web/live/home_live.ex");

  primaryPane.querySelector(".dock-mobile-pane-swap-btn").dispatchEvent({ type: "click" });
  assert.equal(swapEvents.length, 1);

  primaryPane.querySelector(".dock-mobile-pane-collapse-btn").dispatchEvent({ type: "click" });
  assert.equal(collapseEvents.length, 1);
  assert.equal(collapseEvents[0].slot, "primary");

  // 2. Collapse primary (Code portal hidden offscreen without unmounting, splitter hidden, collapsed strip visible)
  const collapsedPrimary = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "file:lib/demo_web/live/home_live.ex",
    secondaryPanelId: "logs",
    ratio: 0.54,
    focusedSlot: "primary",
    collapsedSlot: "primary",
  });
  assert.equal(collapsedPrimary.collapsedSlot, "primary");
  assert.equal(collapsedPrimary.focusedSlot, "secondary", "Collapsing focused primary must auto-shift focus to secondary");
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), false);
  assert.equal(dock.isPanelVisible("logs"), true);
  assert.equal(filePortal.parentNode, portalHost, "Collapsed portal must stay mounted inside portalHost");
  assert.equal(filePortal.classList.contains("dock-portal-hidden"), true);
  assert.equal(filePortal.style.visibility, "hidden");
  assert.notEqual(filePortal.style.display, "none", "Collapsed portal must NEVER use display none");

  const splitterEl = splitLayer.querySelector(".dock-mobile-splitter");
  assert.equal(splitterEl.classList.contains("dock-hidden"), true, "Splitter must hide while a pane is collapsed");
  const primaryCollapsedBar = splitLayer.querySelector(".dock-mobile-collapsed-primary");
  assert.equal(primaryCollapsedBar.classList.contains("dock-hidden"), false);
  assert.equal(primaryCollapsedBar.querySelector(".dock-mobile-collapsed-label").textContent, "Code");
  assert.equal(primaryCollapsedBar.querySelector(".dock-mobile-collapsed-hint").textContent, "Tap to expand");
  assert.equal(secondaryPane.querySelector(".dock-mobile-pane-collapse-btn").classList.contains("dock-hidden"), true);
  assert.equal(secondaryPane.style.flex, "1 1 0%");

  // Clicking expand area invokes onMobileSplitRestore("primary")
  primaryCollapsedBar.querySelector(".dock-mobile-collapsed-expand").dispatchEvent({ type: "click" });
  assert.equal(restoreEvents.length, 1);
  assert.equal(restoreEvents[0].slot, "primary");

  // Restoring clears collapsedSlot, restores exact ratio 0.54, re-shows portal, and fires onMountResize
  resizeEvents.length = 0;
  activateEvents.length = 0;
  const restored = dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "file:lib/demo_web/live/home_live.ex",
    secondaryPanelId: "logs",
    ratio: 0.54,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.equal(restored.collapsedSlot, null);
  assert.equal(restored.ratio, 0.54);
  assert.equal(restored.focusedSlot, "primary");
  assert.equal(dock.isPanelVisible("file:lib/demo_web/live/home_live.ex"), true);
  assert.equal(filePortal.classList.contains("dock-portal-visible"), true);
  assert.equal(splitterEl.classList.contains("dock-hidden"), false);
  assert.equal(primaryCollapsedBar.classList.contains("dock-hidden"), true);
  assert.ok(resizeEvents.includes("file:lib/demo_web/live/home_live.ex"), "Restoring collapsed portal must trigger onMountResize");
  assert.ok(activateEvents.includes("file:lib/demo_web/live/home_live.ex"), "Restoring collapsed portal must trigger onActivate");

  // 3. Horizontal non-preview pair (AI + Database) + Terminal '+' button + secondary collapse & close button
  dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "agent",
    secondaryPanelId: "database",
    ratio: 0.45,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  assert.equal(primaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "AI");
  assert.equal(secondaryPicker.querySelector(".dock-mobile-pane-picker-label").textContent, "Database");
  assert.equal(dock.isPanelVisible("agent"), true);
  assert.equal(dock.isPanelVisible("database"), true);

  dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "term:1",
    secondaryPanelId: "preview",
    ratio: 0.45,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  const newTermBtn = primaryPane.querySelector(".dock-mobile-pane-new-term-btn");
  assert.ok(newTermBtn && !newTermBtn.classList.contains("dock-hidden"), "Terminal split pane header must show + button");
  newTermBtn.dispatchEvent({ type: "click" });
  assert.equal(newTermEvents.length, 1);
  assert.equal(newTermEvents[0].slot, "primary");

  dock.setMobileSplit({
    direction: "horizontal",
    primaryPanelId: "term:1",
    secondaryPanelId: "preview",
    ratio: 0.45,
    focusedSlot: "primary",
    collapsedSlot: "secondary",
  });
  assert.equal(previewPortal.classList.contains("dock-portal-hidden"), true);
  assert.notEqual(previewPortal.style.display, "none");
  const secondaryCollapsedBar = splitLayer.querySelector(".dock-mobile-collapsed-secondary");
  assert.equal(secondaryCollapsedBar.classList.contains("dock-hidden"), false);
  assert.equal(secondaryCollapsedBar.classList.contains("dock-mobile-collapsed-horizontal"), true);
  assert.equal(secondaryCollapsedBar.querySelector(".dock-mobile-collapsed-label").textContent, "Preview");

  secondaryCollapsedBar.querySelector(".dock-mobile-collapsed-close").dispatchEvent({ type: "click" });
  assert.equal(closeEvents.length, 1);
  assert.equal(closeEvents[0].slot, "secondary");
  assert.equal(closeEvents[0].info.remainingPanelId, "term:1");

  // 4. Desktop dock storage remains 100% untouched
  assert.equal(
    memStorage.getItem("test_free_split_dock_v1"),
    baselineSaved,
    "Free split pane pairs, focus, and collapse state must NEVER mutate desktop dock persistence"
  );

  dock.destroy();
});

test("24.10 ide.html pane picker sheet, dock_layout.js & app.css split header and collapsed strip styles, zero banned punctuation and XSS sinks", () => {
  const htmlSrc = readRepoFile("public/ide.html");
  const dockSrc = readRepoFile("public/dock_layout.js");
  const cssSrc = readRepoFile("public/app.css");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const splitBridgeSrc = readRepoFile("public/__phx/ide/ui/mobile_split_bridge.js");

  for (const id of [
    'id="mobile-pane-picker-sheet"',
    'id="mobile-pane-picker-title"',
    'id="btn-mobile-pane-picker-close"',
    'id="mobile-pane-picker-list"',
    'id="btn-mobile-pane-picker-fullscreen"',
  ]) {
    assert.ok(htmlSrc.includes(id), `ide.html must include ${id}`);
  }
  for (const panel of ["preview", "code", "database", "env", "logs", "debugger", "terminal", "agent"]) {
    assert.ok(
      htmlSrc.includes(`data-picker-panel="${panel}"`),
      `ide.html #mobile-pane-picker-sheet must list panel ${panel}`
    );
  }
  assert.ok(htmlSrc.includes("Show full screen"), "ide.html pane picker sheet must include Show full screen footer action");

  for (const token of [
    ".dock-mobile-pane-bar",
    ".dock-mobile-pane-picker",
    ".dock-mobile-pane-action-btn",
    ".dock-mobile-pane-new-term-btn",
    ".dock-mobile-collapsed-bar",
    "writing-mode: vertical-rl;",
    'aria-label", "Swap panes"',
    'aria-label", "Collapse pane"',
    'aria-label", "Close split pane"',
  ]) {
    assert.ok(dockSrc.includes(token), `dock_layout.js must include ${token}`);
  }

  for (const token of [
    ".mobile-pane-picker-sheet",
    ".mobile-pane-picker-item",
    ".mobile-pane-picker-badge.is-active",
    ".mobile-pane-picker-badge.is-swap",
    "body.mobile-mode .dock-mobile-pane-bar",
    "body.mobile-mode .dock-mobile-pane-action-btn",
    "body.mobile-mode .dock-mobile-collapsed-bar",
    'body.mobile-mode .dock-mobile-split-pane .dock-leaf[data-active-panel="preview"] .dock-leaf-header',
  ]) {
    assert.ok(cssSrc.includes(token), `app.css must include ${token}`);
  }

  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  for (const [label, src] of [
    ["ide.html", htmlSrc],
    ["dock_layout.js", dockSrc],
    ["mobile_layout_controller.js", layoutCtrlSrc],
    ["mobile_split_bridge.js", splitBridgeSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero XSS sinks`);
  }
});

test("25.5 Unified 12.5px code/SQL/DB/Logs/Env monospace scale, A-/A+ editor font controls, and iOS-only anti-autozoom viewport guard", () => {
  const htmlSrc = readRepoFile("public/ide.html");
  const cssSrc = readRepoFile("public/app.css");
  const appSrc = readRepoFile("public/app.js");
  const runtimeEnvSrc = readRepoFile("public/__phx/ide/core/runtime_env.js");
  const ideCtxSrc = readRepoFile("public/__phx/ide/core/ide_context.js");
  const wbSrc = readRepoFile("public/editor_workbench.js");

  // 1. Static ide.html viewport meta stays clean (zero maximum-scale or user-scalable=no)
  assert.match(
    htmlSrc,
    /<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1\.0,\s*viewport-fit=cover"\s*\/>/,
    "ide.html must keep clean static viewport meta without maximum-scale or user-scalable"
  );
  assert.equal(/maximum-scale|user-scalable/i.test(htmlSrc), false, "ide.html must never embed maximum-scale or user-scalable");

  // 2. iOS-only applyIosNoAutozoomViewport() and startup code font hydration in runtime_env.js, ide_context.js, and app.js
  for (const token of [
    'export const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";',
    "export const CODE_FONT_SIZE_STEPS = Object.freeze([10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20]);",
    "export const DEFAULT_CODE_FONT_SIZE = 12.5;",
    "function applySavedCodeFontSize(",
  ]) {
    assert.ok(runtimeEnvSrc.includes(token), `runtime_env.js must include ${token}`);
  }
  for (const token of [
    "export function applyIosNoAutozoomViewport(",
    "/iPad|iPhone|iPod/.test(ua)",
    'nav.platform === "MacIntel" && (nav.maxTouchPoints || 0) > 1',
    "!(win && win.MSStream)",
    "maximum-scale=1.0",
  ]) {
    assert.ok(ideCtxSrc.includes(token), `ide_context.js must include ${token}`);
  }
  assert.ok(appSrc.includes("applyIosNoAutozoomViewport();"), "app.js must invoke applyIosNoAutozoomViewport()");
  assert.ok(appSrc.includes("applySavedCodeFontSize();"), "app.js must invoke applySavedCodeFontSize()");
  assert.equal(/user-scalable\s*=\s*(?:no|0)/i.test(ideCtxSrc), false, "ide_context.js must NEVER set user-scalable=no");
  assert.equal(/user-scalable\s*=\s*(?:no|0)/i.test(appSrc), false, "app.js must NEVER set user-scalable=no");

  // 3. Unified --code-font-size: 12.5px across :root, CodeMirror, paired SQL, and mobile DB/Logs/Env
  assert.match(cssSrc, /:root\s*\{[^}]*--code-font-size:\s*12\.5px;/, "app.css :root must define --code-font-size: 12.5px");
  assert.match(
    cssSrc,
    /\.cm-editor,\s*\.cm-host\s+\.cm-editor,\s*\.cm-editor\s+\.cm-content,\s*\.cm-editor\s+\.cm-gutters\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\)\s*!important;[\s\S]{0,80}line-height:\s*1\.55\s*!important;/,
    "app.css must drive CodeMirror font size from var(--code-font-size, 12.5px)"
  );
  assert.match(
    cssSrc,
    /\.dbv-sql-highlight,\s*\.dbv-sql-input\s*\{[\s\S]{0,260}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,120}line-height:\s*1\.5;/,
    "app.css base SQL highlight and input must share var(--code-font-size, 12.5px) and line-height 1.5"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-input,\s*body\.mobile-mode\s+\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "app.css mobile SQL highlight and input must share var(--code-font-size, 12.5px) and line-height 1.5"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-grid,\s*body\.mobile-mode\s+\.dbv-ddl-code,\s*body\.mobile-mode\s+\.vm-logs,\s*body\.mobile-mode\s+\.env-key,\s*body\.mobile-mode\s+\.env-val\s*\{\s*font-size:\s*12\.5px;\s*\}/,
    "app.css must unify mobile DB Data, DDL, Logs, and Env monospace text to 12.5px"
  );
  assert.equal(/\.cm-editor[\s\S]{0,180}font-size:\s*16px/.test(cssSrc), false, "app.css must not override CodeMirror to 16px");
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.cm-dock-save-btn,\s*body\.mobile-mode\s+\.cm-dock-hex-btn,\s*body\.mobile-mode\s+\.editor-font-ctrl,\s*body\.mobile-mode\s+\.editor-font-btn,\s*body\.mobile-mode\s+\.editor-font-reset\s*\{[\s\S]{0,120}height:\s*22px;/,
    "app.css must unify mobile editor statusbar button heights to 22px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.cm-dock-pos\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide cursor telemetry in narrow split-h editor statusbar"
  );

  // 4. editor_workbench.js A-/A+/reset controls, localStorage persistence, and CodeMirror requestMeasure()
  for (const token of [
    'export const CODE_FONT_SIZE_STORAGE_KEY = "phx_code_font_size";',
    "export const CODE_FONT_SIZE_STEPS = [10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20];",
    "export const DEFAULT_CODE_FONT_SIZE = 12.5;",
    "export function normalizeCodeFontSize(raw)",
    "export function stepCodeFontSize(current, delta)",
    'fontSize: "var(--code-font-size, 12.5px)"',
    'groupEl.className = "editor-font-ctrl"',
    'decBtn.setAttribute("aria-label", "Decrease code font size")',
    'decBtn.title = "Decrease font size"',
    'decBtn.textContent = "A-"',
    'resetBtn.title = "Reset font size to default"',
    'incBtn.setAttribute("aria-label", "Increase code font size")',
    'incBtn.title = "Increase font size"',
    'incBtn.textContent = "A+"',
    'setProperty("--code-font-size", `${codeFontSize}px`)',
    "ref.view?.requestMeasure();",
    "@container (max-width: 260px)",
    "@container (max-width: 168px)",
    "getCodeFontSize:",
    "setCodeFontSize:",
    "stepCodeFontSize:",
    "resetCodeFontSize:",
  ]) {
    assert.ok(wbSrc.includes(token), `editor_workbench.js must include ${token}`);
  }

  // 5. Hygiene guards across all modified files
  for (const [label, src] of [
    ["ide.html", htmlSrc],
    ["app.js", appSrc],
    ["ide_context.js", ideCtxSrc],
    ["runtime_env.js", runtimeEnvSrc],
    ["editor_workbench.js", wbSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero XSS sinks`);
  }
  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(BANNED_PUNCT_RE.test(cssSrc), false, "app.css must contain zero banned punctuation");
  assertBalancedBraces(cssSrc, "app.css");
});

test("W2. editor_workbench.js dirty-tab conflict preservation and conflict banner actions", () => {
  function makeStubDoc() {
    function makeEl(tag) {
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      let textVal = "";
      return {
        tagName: String(tag).toUpperCase(),
        className: "",
        title: "",
        type: "",
        children,
        get innerHTML() {
          throw new Error("innerHTML access is strictly forbidden");
        },
        set innerHTML(_v) {
          throw new Error("innerHTML assignment is strictly forbidden");
        },
        get textContent() {
          return children.length === 0 ? textVal : children.map((c) => c.textContent).join("");
        },
        set textContent(v) {
          textVal = String(v ?? "");
          children.length = 0;
        },
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        getAttribute(k) {
          return attrs.get(k) ?? null;
        },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) {
          children.push(ch);
          return ch;
        },
        click() {
          for (const fn of listeners.get("click") || []) {
            fn({ stopPropagation() {} });
          }
        },
      };
    }
    return { createElement: (t) => makeEl(t) };
  }

  const openTabs = new Set(["lib/clean.ex", "lib/dirty.ex", "lib/deleted_dirty.ex"]);
  const docs = new Map([
    ["lib/clean.ex", { content: "old clean", savedContent: "old clean", dirty: false }],
    ["lib/dirty.ex", { content: "unsaved local edit", savedContent: "base", dirty: true }],
    ["lib/deleted_dirty.ex", { content: "unsaved deleted edit", savedContent: "base", dirty: true }],
    ["lib/closed_cached.ex", { content: "stale closed", savedContent: "stale closed", dirty: false }],
  ]);
  const deletedPaths = [];
  let visualUpdates = 0;

  const helper = createEditorCodeSyncConflictHelper({
    isPathOpen: (p) => openTabs.has(p),
    getDoc: (p) => docs.get(p) || null,
    evictClosedDoc: (p) => {
      const d = docs.get(p);
      if (d && !d.dirty) docs.delete(p);
    },
    applyExternalContent: (p, content) => {
      docs.set(p, { content, savedContent: content, dirty: false });
    },
    deleteOpenPath: (p) => {
      openTabs.delete(p);
      docs.delete(p);
      deletedPaths.push(p);
    },
    onConflictVisualsChange: () => {
      visualUpdates += 1;
    },
  });

  // Clean open tab reloads silently
  assert.equal(helper.syncExternalFile("lib/clean.ex", "new clean"), "reloaded");
  assert.equal(docs.get("lib/clean.ex").content, "new clean");
  assert.equal(docs.get("lib/clean.ex").dirty, false);

  // Closed tab returns not_open and evicts stale cached doc
  assert.equal(helper.syncExternalFile("lib/closed_cached.ex", "new closed"), "not_open");
  assert.equal(docs.has("lib/closed_cached.ex"), false);

  // Dirty open tab preserves unsaved buffer and returns skipped_dirty
  assert.equal(helper.syncExternalFile("lib/dirty.ex", "remote v1"), "skipped_dirty");
  assert.equal(docs.get("lib/dirty.ex").content, "unsaved local edit");
  assert.equal(docs.get("lib/dirty.ex").dirty, true);

  // Show conflict banner with zero innerHTML and zero banned punctuation
  helper.showCodeSyncConflictBanner([
    { path: "lib/dirty.ex", kind: "modified", tag: "green", remoteContent: "remote v1", codeEpoch: 14, fromNodeId: "node_a" },
  ]);
  assert.equal(helper.isBannerVisible(), true);
  assert.equal(helper.hasConflict("lib/dirty.ex"), true);

  // Newer sync replaces remoteContent without disturbing dirty buffer
  helper.showCodeSyncConflictBanner([
    { path: "lib/dirty.ex", kind: "modified", tag: "green", remoteContent: "remote v2", codeEpoch: 15, fromNodeId: "node_b" },
  ]);
  assert.equal(docs.get("lib/dirty.ex").content, "unsaved local edit");

  const stubDoc = makeStubDoc();
  const banner = helper.buildBannerElement(stubDoc);
  assert.ok(banner, "Conflict banner element must render");
  assert.equal(banner.className, "ed-sync-conflict-banner");
  assert.equal(banner.children[0].textContent, "1 open file updated on green (rev 15)");
  assert.equal(/[\u2013\u2014\u00b7\uff1a:]/.test(banner.children[0].textContent), false, "Banner copy must contain zero banned punctuation");

  const btns = banner.children[1].children;
  assert.deepEqual(
    btns.map((b) => b.textContent),
    ["Reload from Tag", "Keep My Version", "Dismiss"]
  );

  // Dismiss hides banner while keeping hasConflict active on tab, and reopen restores banner
  btns[2].click();
  assert.equal(helper.isBannerVisible(), false);
  assert.equal(helper.hasConflict("lib/dirty.ex"), true);
  assert.equal(helper.buildBannerElement(stubDoc), null);
  assert.equal(helper.reopenBannerForPath("lib/dirty.ex"), true);
  assert.equal(helper.isBannerVisible(), true);

  // Reload from Tag applies remote v2 (force: true) and clears dirty & conflict
  const banner2 = helper.buildBannerElement(stubDoc);
  banner2.children[1].children[0].click();
  assert.equal(docs.get("lib/dirty.ex").content, "remote v2");
  assert.equal(docs.get("lib/dirty.ex").dirty, false);
  assert.equal(helper.hasConflict("lib/dirty.ex"), false);
  assert.equal(helper.isBannerVisible(), false);

  // Keep My Version preserves dirty buffer and clears conflict
  docs.get("lib/dirty.ex").content = "user v3";
  docs.get("lib/dirty.ex").dirty = true;
  helper.showCodeSyncConflictBanner([
    { path: "lib/dirty.ex", kind: "modified", tag: "green", remoteContent: "remote v3", codeEpoch: 16, fromNodeId: "node_b" },
  ]);
  const banner3 = helper.buildBannerElement(stubDoc);
  banner3.children[1].children[1].click();
  assert.equal(docs.get("lib/dirty.ex").content, "user v3");
  assert.equal(docs.get("lib/dirty.ex").dirty, true);
  assert.equal(helper.hasConflict("lib/dirty.ex"), false);

  // Reload from Tag on a deleted dirty file closes/deletes open tab cleanly
  helper.showCodeSyncConflictBanner([
    { path: "lib/deleted_dirty.ex", kind: "deleted", tag: "green", remoteContent: null, codeEpoch: 17, fromNodeId: "node_b" },
  ]);
  const banner4 = helper.buildBannerElement(stubDoc);
  assert.equal(banner4.children[0].textContent, "1 open file removed on green (rev 17)");
  banner4.children[1].children[0].click();
  assert.deepEqual(deletedPaths, ["lib/deleted_dirty.ex"]);
  assert.equal(helper.hasConflict("lib/deleted_dirty.ex"), false);
  assert.ok(visualUpdates > 0);

  // Static check on editor_workbench.js wiring and XSS safety
  const wbSrc = readRepoFile("public/editor_workbench.js");
  assert.ok(wbSrc.includes("showCodeSyncConflictBanner"), "editor_workbench.js must export showCodeSyncConflictBanner");
  assert.ok(wbSrc.includes("resolveCodeSyncConflict"), "editor_workbench.js must export resolveCodeSyncConflict");
  assert.ok(wbSrc.includes("has-conflict"), "editor_workbench.js must toggle has-conflict on conflicted tabs");
  assert.equal(/\binnerHTML\b/.test(wbSrc), false, "editor_workbench.js must contain zero innerHTML");
  assert.equal(BANNED_PUNCT_RE.test(wbSrc), false, "editor_workbench.js must contain zero banned punctuation");
});

test("W5. Editor conflict Keep baseline adoption, per-pane scoping, non-text close, and tree CSS", () => {
  function makeStubDocLocal() {
    function makeEl(tag) {
      const listeners = new Map();
      const children = [];
      let textVal = "";
      return {
        tagName: tag.toUpperCase(),
        className: "",
        title: "",
        type: "",
        children,
        get textContent() {
          return children.length === 0 ? textVal : children.map((c) => c.textContent).join("");
        },
        set textContent(v) {
          textVal = String(v ?? "");
          children.length = 0;
        },
        setAttribute() {},
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) {
          children.push(ch);
          return ch;
        },
        click() {
          for (const fn of listeners.get("click") || []) fn({ stopPropagation() {} });
        },
      };
    }
    return { createElement: (t) => makeEl(t) };
  }

  const openTabs = new Set(["lib/a.ex", "lib/b.ex", "assets/bin.dat"]);
  const docs = new Map([
    ["lib/a.ex", { content: "local a", savedContent: "orig a", dirty: true }],
    ["lib/b.ex", { content: "local b", savedContent: "orig b", dirty: true }],
    ["assets/bin.dat", { content: "old text", savedContent: "old text", dirty: true }],
  ]);
  const closedNonText = [];

  const helper = createEditorCodeSyncConflictHelper({
    isPathOpen: (p) => openTabs.has(p),
    getDoc: (p) => docs.get(p) || null,
    applyExternalContent: (p, content) => {
      docs.set(p, { content, savedContent: content, dirty: false });
    },
    adoptDiskBaseline: (p, remoteContent, kind) => {
      const d = docs.get(p);
      if (!d) return;
      d.savedContent = kind === "deleted" ? null : typeof remoteContent === "string" ? remoteContent : null;
      d.dirty = d.savedContent === null ? true : d.content !== d.savedContent;
    },
    closeNonTextPath: (p) => {
      openTabs.delete(p);
      docs.delete(p);
      closedNonText.push(p);
    },
  });

  helper.showCodeSyncConflictBanner([
    { path: "lib/a.ex", kind: "modified", tag: "green", remoteContent: "remote a", codeEpoch: 4, fromNodeId: "n2" },
    { path: "lib/b.ex", kind: "modified", tag: "green", remoteContent: "remote b", codeEpoch: 4, fromNodeId: "n2" },
    { path: "assets/bin.dat", kind: "modified", tag: "green", remoteContent: null, codeEpoch: 4, fromNodeId: "n2" },
  ]);

  // Dismissing pane A hides only pane A banner while pane B banner stays visible
  const stubDoc = makeStubDocLocal();
  const bannerA = helper.buildBannerElement(stubDoc, { targetPath: "lib/a.ex" });
  assert.ok(bannerA);
  bannerA.children[1].children[2].click();
  assert.equal(helper.isBannerVisible("lib/a.ex"), false);
  assert.equal(helper.isBannerVisible("lib/b.ex"), true);
  assert.equal(helper.reopenBannerForPath("lib/a.ex"), true);
  assert.equal(helper.isBannerVisible("lib/a.ex"), true);

  // Keep My Version on pane A updates savedContent baseline to remote a and leaves pane B conflicted
  const bannerA2 = helper.buildBannerElement(stubDoc, { targetPath: "lib/a.ex" });
  bannerA2.children[1].children[1].click();
  assert.equal(helper.hasConflict("lib/a.ex"), false);
  assert.equal(helper.hasConflict("lib/b.ex"), true, "Resolving pane A must not touch pane B");
  assert.equal(docs.get("lib/a.ex").savedContent, "remote a");
  // Undoing back to pre-sync text keeps dirty true because savedContent is remote a
  docs.get("lib/a.ex").content = "orig a";
  assert.notEqual(docs.get("lib/a.ex").content, docs.get("lib/a.ex").savedContent);

  // Reloading a non-text conflict closes stale text tab via closeNonTextPath
  const bannerBin = helper.buildBannerElement(stubDoc, { targetPath: "assets/bin.dat" });
  bannerBin.children[1].children[0].click();
  assert.deepEqual(closedNonText, ["assets/bin.dat"]);
  assert.equal(helper.hasConflict("assets/bin.dat"), false);
  assert.equal(helper.hasConflict("lib/b.ex"), true);

  // Static verification of per-pane banner scoping, requestMeasure, and .tree-file.has-conflict CSS
  const wbSrc = readRepoFile("public/editor_workbench.js");
  const cssSrc = readRepoFile("public/app.css");
  assert.ok(wbSrc.includes("targetPath: paneRef.path"), "Dock pane conflict banner must scope to paneRef.path");
  assert.ok(wbSrc.includes("adoptDiskBaseline"), "editor_workbench.js must wire adoptDiskBaseline");
  assert.ok(wbSrc.includes("closeStaleNonTextPath"), "editor_workbench.js must expose closeStaleNonTextPath");
  assert.ok(wbSrc.includes("paneRef.view?.requestMeasure?.()"), "editor_workbench.js must call requestMeasure on banner toggle");
  assert.ok(cssSrc.includes(".tree-file.has-conflict"), "app.css must style .tree-file.has-conflict");
});
