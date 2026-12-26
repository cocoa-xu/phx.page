import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  buildBlankRootHeex,
  createWorkspaceDbController,
} from "../../public/workspace_db.js";
import { createDatabaseViewer } from "../../public/db_viewer.js";
import { createEnvPanel } from "../../public/env_panel.js";
import { createDockLayout } from "../../public/dock_layout.js";
import { applyIosNoAutozoomViewport } from "../../public/__phx/ide/core/ide_context.js";
import { getDefaultMobileSplitKeys } from "../../public/__phx/ide/ui/mobile_split_storage.js";
import { copyTextWithFallback } from "../../public/__phx/shared/clipboard_download.js";
import { readIdeStylesCss } from "../helpers/ide_styles.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

const FORBIDDEN_SINK_RE = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;
const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), "utf8");
}

function assertBalancedBraces(cssSrc, label = "app.css") {
  let depth = 0;
  for (const ch of cssSrc) {
    if (ch === "{") depth += 1;
    else if (ch === "}") depth -= 1;
    assert.ok(depth >= 0, `${label} must never have unmatched closing brace`);
  }
  assert.equal(depth, 0, `${label} braces must be balanced`);
}

function createSwHarness() {
  const swSrc = readRepoFile("public/sw.js");
  const listeners = new Map();
  const clientMap = new Map();

  let claimCalls = 0;
  const selfObj = {
    location: new URL("https://phx.page/sw.js"),
    skipWaiting: async () => {},
    clients: {
      claim: async () => {
        claimCalls += 1;
      },
      get: async (id) => clientMap.get(id) || undefined,
      matchAll: async () => Array.from(clientMap.values()),
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };

  const sandbox = {
    self: selfObj,
    URL,
    URLSearchParams,
    Headers,
    Response,
    Request,
    ReadableStream,
    MessageChannel,
    TextDecoder,
    TextEncoder,
    Uint8Array,
    ArrayBuffer,
    Map,
    Set,
    Promise,
    Date,
    Number,
    String,
    Boolean,
    Array,
    Object,
    RegExp,
    Error,
    setTimeout,
    clearTimeout,
    console,
    fetch: async () => new Response("fallback-network", { status: 200 }),
  };

  vm.runInNewContext(swSrc, sandbox, { filename: "public/sw.js" });

  const dispatchMessage = async (data, { source, ports = [] } = {}) => {
    const waited = [];
    const ev = {
      data,
      source,
      ports,
      waitUntil: (p) => waited.push(Promise.resolve(p)),
    };
    for (const fn of listeners.get("message") || []) {
      fn(ev);
    }
    await Promise.all(waited);
  };

  const dispatchFetch = async (request, { clientId = "", resultingClientId = "" } = {}) => {
    let respPromise = null;
    const waited = [];
    const ev = {
      request,
      clientId,
      resultingClientId,
      respondWith: (p) => {
        respPromise = Promise.resolve(p);
      },
      waitUntil: (p) => waited.push(Promise.resolve(p)),
    };
    for (const fn of listeners.get("fetch") || []) {
      fn(ev);
    }
    const resp = respPromise ? await respPromise : null;
    await Promise.all(waited);
    return resp;
  };

  return { clientMap, dispatchMessage, dispatchFetch, getClaimCalls: () => claimCalls };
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

test("21.2 Multi-step preview busy checklist markup, safe DOM rendering in preview_overlays.js, and structured state metadata", async () => {
  const ideHtml = readRepoFile("public/ide.html");
  const overlaysSrc = readRepoFile("public/__phx/ide/ui/preview_overlays.js");

  assert.ok(ideHtml.includes('id="preview-busy-overlay"'));
  assert.ok(ideHtml.includes('id="preview-busy-title"'));
  assert.ok(ideHtml.includes('id="preview-busy-steps"'));
  assert.ok(overlaysSrc.includes("function renderPreviewBusyChecklist("));
  assert.ok(overlaysSrc.includes("createCheckmarkSvgEl"));
  assert.equal(overlaysSrc.includes("previewBusyStepsEl.innerHTML"), false);
  assert.equal(FORBIDDEN_SINK_RE.test(overlaysSrc), false, "preview_overlays.js must contain zero XSS sinks");

  // Verify PG reload on SQLite preboot emits structured 3-step checklist
  const events = [];
  const metaJson = JSON.stringify({
    slug: "example-task-board",
    name: "Example Task Board",
    template: "example-task-board",
    dbEngine: "postgres",
  });
  const ctrl = createWorkspaceDbController({
    onServerState: (state, detail, meta) => events.push({ state, detail, meta: meta || null }),
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("OPFS_MOUNTED=$OPFS_MOUNTED")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${metaJson}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=RESTORED")) {
        return {
          code: 0,
          stdout:
            "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=1\nCODE_CHANGED=1\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=1\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.appBuildCached, true, "APP_BUILD_HIT=1 must set appBuildCached=true");
  assert.equal(initRes.needsRecompile, false, "Plan A cache hit must skip mix compile on PG reload");
  assert.equal(initRes.needsRestart, true, "SQLite preboot booting PG project still requires BEAM switch");
  const step0 = events.find(
    (e) => /^Restoring PostgreSQL (?:17|18|19) workspace$/.test(e.meta?.title || "") && e.meta?.activeIndex === 0
  );
  const step1 = events.find(
    (e) => /^Restoring PostgreSQL (?:17|18|19) workspace$/.test(e.meta?.title || "") && e.meta?.activeIndex === 1
  );
  assert.ok(step0 && step0.meta.steps.length === 3, "Must emit 3-step PG restore checklist at step 0");
  assert.ok(step1, "Must advance PG restore checklist to step 1 before PG start");
  ctrl.dispose();
});

test("24.4 Mobile layout modules wire 4 layout modes, visualViewport listener, breakpoints, and zero desktop sidebar mutation", () => {
  const splitStorageSrc = readRepoFile("public/__phx/ide/dock/mobile_split_state.js");
  const splitBridgeSrc = readRepoFile("public/__phx/ide/ui/mobile_split_bridge.js");
  const viewportKbdSrc = readRepoFile("public/__phx/ide/ui/mobile_viewport_kbd.js");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const dockCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_dock.js");
  const sidebarCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_sidebar_controls.js");

  for (const token of [
    'MOBILE_LAYOUT_STORAGE_KEY = "phx_mobile_layout_mode"',
    'MOBILE_SPLIT_RATIO_STORAGE_KEY = "phx_mobile_split_ratio"',
    'new Set(["single", "split-v", "split-h", "desktop"])',
  ]) {
    assert.ok(splitStorageSrc.includes(token), `mobile_split_storage.js must define ${token}`);
  }
  for (const token of [
    'matchMedia("(max-width: 768px)")',
    'matchMedia("(max-width: 1024px)")',
    'win?.visualViewport?.addEventListener("resize"',
  ]) {
    assert.ok(viewportKbdSrc.includes(token), `mobile_viewport_kbd.js must wire ${token}`);
  }
  assert.ok(splitBridgeSrc.includes("dock.setMobileSplit("), "mobile_split_bridge.js must wire dock.setMobileSplit(");
  assert.ok(splitBridgeSrc.includes("transient: true"), "mobile_split_bridge.js must pass transient: true");
  assert.ok(dockCtrlSrc.includes("onMobileFilesToggle"), "workstation_dock.js must wire onMobileFilesToggle");
  assert.ok(dockCtrlSrc.includes("onMobileSplitRatioChange"), "workstation_dock.js must wire onMobileSplitRatioChange");
  assert.ok(layoutCtrlSrc.includes("btnMpMobileLayout"), "mobile_layout_controller.js must wire btnMpMobileLayout");

  // Verify toggleExplorerSidebar returns early in mobile mode before dock.setSidebarState
  assert.match(
    sidebarCtrlSrc,
    /function toggleExplorerSidebar\(\)\s*\{[\s\S]{0,260}if\s*\(isMobileModeActive\(\)\)\s*\{\s*ctx\.actions\.setMobileExplorerOpen\?\.\(!ctx\.state\.mobileExplorerOpen\);\s*return;\s*\}[\s\S]{0,180}dock\.setSidebarState\(/,
    "toggleExplorerSidebar must NOT mutate dock.setSidebarState while mobile mode is active"
  );

  // Verify resolveEffectiveMobileLayoutMode returns desktop above 1024px without deleting saved preference
  assert.match(
    viewportKbdSrc,
    /function resolveEffectiveMobileLayoutMode\(\)\s*\{\s*if\s*\(!isCompactViewport\(\)\)\s*return "desktop";/,
    "Viewport > 1024px must always return desktop without erasing saved mobile preference"
  );
});

test("24.6 Adversarial mobile audit fixes (stacking, Full IDE escape hatch, fullscreen split guard, blur, kbd, and landscape SQL parity)", () => {
  const cssSrc = readIdeStylesCss(ROOT);
  const ddSrc = readRepoFile("public/ui_dropdown.js");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const viewportKbdSrc = readRepoFile("public/__phx/ide/ui/mobile_viewport_kbd.js");
  const dockCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_dock.js");
  const sidebarCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_sidebar_controls.js");

  // BLOCKER-1 .topbar must NOT create a z-index 40 stacking context trapping #machine-popover
  const topbarBlock = /\.topbar\s*\{([^}]*)\}/.exec(cssSrc);
  assert.ok(topbarBlock, "app.css must define .topbar");
  assert.equal(/\bz-index\s*:\s*40\b/.test(topbarBlock[1]), false, ".topbar must not set z-index 40");
  assert.equal(/\bz-index\s*:\s*\d+/.test(topbarBlock[1]), false, ".topbar must not create a numeric z-index stacking context");

  // BLOCKER-2 #btn-mobile-more-menu stays accessible on <= 1024px even outside body.mobile-mode
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*1024px\)\s*\{[\s\S]{0,160}#btn-mobile-more-menu\s*\{[\s\S]{0,80}display:\s*inline-flex;/,
    "app.css must keep #btn-mobile-more-menu visible under max-width 1024px even in Full IDE"
  );
  assert.match(
    cssSrc,
    /body:not\(\.mobile-mode\)\s+#btn-shortcuts,\s*body:not\(\.mobile-mode\)\s+\.brand-ext,\s*body:not\(\.mobile-mode\)\s+#cluster-btn-label\s*\{\s*display:\s*none;/,
    "app.css must compact Full IDE topbar on narrow phones"
  );
  assert.match(
    layoutCtrlSrc,
    /function setMobileMenuSheetOpen\(open\)\s*\{\s*const next = Boolean\(open\) && vp\.isCompactViewport\(\);/,
    "setMobileMenuSheetOpen must allow opening on any compact viewport even outside mobile-mode"
  );

  // BLOCKER-3 setStageFullscreen wraps setMaximized in mobileApplyingLayout and onMobileSplitChange guards stage-fullscreen
  assert.match(
    sidebarCtrlSrc,
    /function setStageFullscreen[\s\S]{0,650}m\.mobileApplyingLayout = true;\s*try\s*\{\s*dock\?\.setMaximized\(target,\s*\{\s*transient:\s*isMobileModeActive\(\)\s*\}\);\s*\}\s*finally\s*\{\s*m\.mobileApplyingLayout = false;\s*\}/,
    "setStageFullscreen(true) must wrap dock.setMaximized with mobileApplyingLayout"
  );
  assert.match(
    dockCtrlSrc,
    /onMobileSplitChange:\s*\(spec\)\s*=>\s*\{[\s\S]{0,400}!doc\?\.body\?\.classList\.contains\("stage-fullscreen"\)/,
    "onMobileSplitChange must not overwrite fullscreen when stage-fullscreen is active"
  );

  // HIGH-1 & HIGH-2 scrollable .dbv-topbar and #preview-addr-bar narrow split-h fixes
  assert.match(
    cssSrc,
    /\.dbv-topbar\s*\{[\s\S]{0,160}overflow-x:\s*auto;[\s\S]{0,120}scrollbar-width:\s*none;/,
    "app.css must make .dbv-topbar horizontally scrollable without visible scrollbar on phones"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-addr-bar\s*\{[\s\S]{0,200}overflow-x:\s*auto;[\s\S]{0,120}scrollbar-width:\s*none;/,
    "app.css must make mobile .preview-addr-bar scrollable"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-url-form\s*\{[\s\S]{0,80}min-width:\s*88px;/,
    "app.css must enforce min-width 88px on mobile .preview-url-form"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+#preview-share-start-label\s*\{\s*display:\s*none;\s*\}/,
    "app.css must collapse Share text label in narrow horizontal split"
  );

  // MEDIUM-1 ui_dropdown.js dismisses on window blur and syncMobileBackdrop covers phone #machine-popover
  assert.match(
    ddSrc,
    /window\.addEventListener\("blur",\s*\(\)\s*=>\s*closeAllDropdowns\(\)\)/,
    "ui_dropdown.js must close all dropdowns on window blur"
  );
  assert.match(
    layoutCtrlSrc,
    /const machineOpenMobile =\s*\(vp\.isMobileModeActive\(\) \|\| vp\.isPhoneViewport\(\)\) &&\s*Boolean\(ctx\.actions\.isMachinePopoverOpen\?\.\(\)\);/,
    "syncMobileBackdrop must cover phone #machine-popover even in Full IDE"
  );

  // MEDIUM-2 virtual keyboard detection and safe-area-inset-top on mobile topbar
  assert.match(
    viewportKbdSrc,
    /doc\?\.body\?\.classList\?\.toggle\("mobile-kbd-open",\s*kbdOpen\)/,
    "handleMobileViewportResize must toggle mobile-kbd-open"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s+#mobile-tabbar\s*\{\s*display:\s*none\s*!important;\s*\}/,
    "app.css must hide #mobile-tabbar when mobile-kbd-open is active"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s+\.workbench\s*\{\s*padding-bottom:\s*0\s*!important;\s*\}/,
    "app.css must clear .workbench bottom padding when mobile-kbd-open is active"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.topbar\s*\{[\s\S]{0,200}height:\s*calc\(48px \+ env\(safe-area-inset-top\)\);[\s\S]{0,200}padding-top:\s*env\(safe-area-inset-top\);/,
    "app.css must account for safe-area-inset-top on mobile .topbar"
  );

  // MEDIUM-4 btnResetLayout preserves mobileSinglePanelId and resets split ratio
  assert.match(
    sidebarCtrlSrc,
    /btnResetLayout\?\.addEventListener\("click",[\s\S]{0,450}ctx\.actions\.saveMobileSplitRatio\?\.\(DEFAULT_MOBILE_SPLIT_RATIO\);[\s\S]{0,260}m\.mobileApplyingLayout = true;[\s\S]{0,120}dock\.resetLayout\(\);/,
    "btnResetLayout must reset mobile split ratio and guard dock.resetLayout with mobileApplyingLayout"
  );

  // LOW-1 More tab highlight syncs on tools sheet open and close
  assert.match(
    layoutCtrlSrc,
    /function setMobileToolsSheetOpen\(open\)[\s\S]{0,420}syncMobileBackdrop\(\);\s*syncMobileTabBar\(\);/,
    "setMobileToolsSheetOpen must call syncMobileTabBar()"
  );
  assert.match(
    layoutCtrlSrc,
    /function closeMobileSheetsAndDrawer\(\)[\s\S]{0,700}syncMobileBackdrop\(\);\s*syncMobileTabBar\(\);/,
    "closeMobileSheetsAndDrawer must call syncMobileTabBar()"
  );

  // LOW-2 iPhone landscape coarse pointer unified SQL overlay parity and 16px form inputs
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*768px\),\s*\(pointer:\s*coarse\)\s*and\s*\(max-height:\s*500px\)\s*\{[\s\S]{0,300}\.dbv-sql-input,\s*\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "app.css must extend unified SQL highlight parity to landscape coarse pointer screens"
  );
});

test("24.7 Preview initial boot spinner, live progress wiring, error recovery, reduced motion, and mobile ergonomics", () => {
  const htmlSrc = readRepoFile("public/ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const dockSrc = readRepoFile("public/dock_layout.js");
  const bootOverlaySrc = readRepoFile("public/__phx/ide/ui/preview_boot_overlay.js");
  const overlaysSrc = readRepoFile("public/__phx/ide/ui/preview_overlays.js");
  const navCtrlSrc = readRepoFile("public/__phx/ide/ui/preview_nav_controller.js");
  const snapRestoreSrc = readRepoFile("public/__phx/ide/vm/snapshot_restore.js");
  const postBootSrc = readRepoFile("public/__phx/ide/vm/post_boot_hydrate.js");
  const dockCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_dock.js");

  // 1. Millisecond-0 visible preview boot overlay markup in ide.html
  assert.match(
    htmlSrc,
    /<div id="preview-boot-overlay" class="preview-boot-overlay"[^>]*aria-busy="true">/,
    "ide.html must render #preview-boot-overlay visible immediately without hidden class"
  );
  for (const token of [
    'class="preview-boot-spinner"',
    'id="preview-boot-title"',
    'id="preview-boot-meta"',
    'id="preview-boot-progress"',
    'id="preview-boot-progress-bar"',
    'id="preview-boot-sub"',
    'id="btn-preview-boot-reload"',
    'class="preview-url-input-wrap"',
  ]) {
    assert.ok(htmlSrc.includes(token), `ide.html must include ${token}`);
  }

  // Zero banned punctuation in ide.html and zero XSS sinks across modified modules
  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  for (const [label, src] of [
    ["ide.html", htmlSrc],
    ["dock_layout.js", dockSrc],
    ["preview_boot_overlay.js", bootOverlaySrc],
    ["preview_overlays.js", overlaysSrc],
    ["preview_nav_controller.js", navCtrlSrc],
    ["snapshot_restore.js", snapRestoreSrc],
    ["post_boot_hydrate.js", postBootSrc],
    ["workstation_dock.js", dockCtrlSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero XSS sinks`);
  }

  // 2. Live boot progress, reveal-on-load, error recovery, and busy-overlay handoff
  for (const token of [
    "function setPreviewBootState(",
    "function reportKernelWasmBootProgress(",
    "function handleKernelBootProgress(",
    "function showPreviewBootError(",
    "function hidePreviewBootOverlay(",
    "function armPreviewBootRevealOnLoad(",
    "function formatFriendlyBootError(",
    'btnPreviewBootReload?.addEventListener("click"',
    "win?.location?.reload()",
    "Restoring Phoenix snapshot...",
    "Downloading VM image...",
    "Starting Phoenix server...",
  ]) {
    assert.ok(bootOverlaySrc.includes(token), `preview_boot_overlay.js must wire ${token}`);
  }
  assert.ok(snapRestoreSrc.includes("onProgress: (p) => {"), "snapshot_restore.js must wire kernel onProgress");
  assert.ok(snapRestoreSrc.includes("Restoring Phoenix snapshot..."), "snapshot_restore.js must emit restore copy");
  assert.ok(snapRestoreSrc.includes("Downloading VM image..."), "snapshot_restore.js must emit download copy");
  assert.ok(postBootSrc.includes("Loading LiveView preview..."), "post_boot_hydrate.js must emit LiveView loading copy");
  assert.ok(postBootSrc.includes("Starting Phoenix server..."), "post_boot_hydrate.js must emit Phoenix start copy");
  assert.ok(dockCtrlSrc.includes('doc?.body?.classList.add("dock-ready")'), "workstation_dock.js must add dock-ready class");

  assert.match(
    overlaysSrc,
    /function showPreviewBusyOverlay\([^)]*\)\s*\{\s*bootOverlay\.hidePreviewBootOverlay\(\);/,
    "showPreviewBusyOverlay must hide #preview-boot-overlay so overlays never double-stack"
  );
  assert.match(
    navCtrlSrc,
    /previewFrame\?\.addEventListener\("load",\s*\(\)\s*=>\s*\{[\s\S]{0,280}hidePreviewBootOverlay\?\.\(\);/,
    "Global previewFrame load handler must guard against stuck boot overlay"
  );

  // 3. CSS spinner, shimmer, pre-JS layout, compact scaling, and prefers-reduced-motion
  for (const token of [
    ".preview-boot-overlay {",
    "z-index: 5;",
    "@keyframes previewBootRotate",
    "@keyframes previewBootShimmer",
    "#panel-debugger:not(.dock-portal-visible)",
    "#panel-preview:not(.dock-portal-visible):not(.dock-portal-hidden)",
    "@container (max-height: 230px)",
    ".preview-boot-spinner,",
    ".preview-busy-spinner {",
    ".preview-boot-progress.is-indeterminate .preview-boot-progress-bar",
  ]) {
    assert.ok(cssSrc.includes(token), `app.css must include ${token}`);
  }
  assert.match(
    cssSrc,
    /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]{0,240}\.preview-boot-spinner,\s*\.preview-busy-spinner\s*\{\s*animation:\s*none;\s*\}/,
    "app.css must disable preview spinner animations under prefers-reduced-motion"
  );

  // 4. Mobile Code header inset Files pill without full-height border-right stair-step
  const dockBaseCss = readRepoFile("public/__phx/styles/00b-dock-base.css");
  const dockFilesBtnBlock = /\.dock-leaf-files-btn\s*\{([^}]*)\}/.exec(dockBaseCss);
  assert.ok(dockFilesBtnBlock, "dock_layout.js must style .dock-leaf-files-btn");
  assert.equal(
    /border-right\s*:/.test(dockFilesBtnBlock[1]),
    false,
    "dock_layout.js .dock-leaf-files-btn must NOT draw a full-height border-right"
  );
  assert.ok(dockFilesBtnBlock[1].includes("height: 32px;"), "dock_layout.js .dock-leaf-files-btn must be 32px tall");
  assert.ok(dockFilesBtnBlock[1].includes("border-radius: 7px;"), "dock_layout.js .dock-leaf-files-btn must be an inset rounded pill");
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-leaf-files-btn:not\(\.dock-hidden\)\s*\{[\s\S]{0,260}border-radius:\s*var\(--m-r-ctrl\);[\s\S]{0,160}font-size:\s*13px;/,
    "app.css mobile .dock-leaf-files-btn must use unified --m-r-ctrl radius and 13px font"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-tab\s*\{[\s\S]{0,200}height:\s*44px;[\s\S]{0,120}font-size:\s*13px;/,
    "app.css mobile .dock-tab must use 44px height and 13px font"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-tab-close\s*\{[\s\S]{0,120}width:\s*28px;[\s\S]{0,60}height:\s*28px;/,
    "app.css mobile .dock-tab-close must be at least 28x28px"
  );

  // 5. Mobile Preview header hide, decluttered 36px address bar, and 16px scaled anti-zoom URL input
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-header-tools\s*\{\s*display:\s*none\s*!important;\s*\}/,
    "app.css must hide desktop mouse annotation tools in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-leaf\[data-active-panel="preview"\]\s+\.dock-leaf-header[\s\S]{0,340}display:\s*none;/,
    "app.css must hide empty preview dock-leaf-header in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-preview-forward\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide Forward button in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-preview-share-start\s*\{\s*display:\s*none\s*!important;\s*\}/,
    "app.css must hide duplicate idle Share button in mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-nav-btn\s*\{[\s\S]{0,160}min-width:\s*var\(--m-ctrl-bar\);[\s\S]{0,80}width:\s*var\(--m-ctrl-bar\);/,
    "app.css must size mobile preview nav buttons via --m-ctrl-bar token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-url-copy-btn\s*\{[\s\S]{0,160}min-width:\s*var\(--m-ctrl-bar\);[\s\S]{0,80}width:\s*var\(--m-ctrl-bar\);/,
    "app.css must size mobile preview copy button via --m-ctrl-bar token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-url-input\s*\{[\s\S]{0,180}width:\s*123\.08%;[\s\S]{0,120}font-size:\s*16px;[\s\S]{0,120}transform:\s*scale\(0\.8125\);/,
    "app.css must keep 16px anti-zoom font-size scaled visually to 13px on mobile .preview-url-input"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.tree-row\s*\{[\s\S]{0,180}min-height:\s*38px;[\s\S]{0,160}font-size:\s*13\.5px;/,
    "app.css must size mobile Explorer tree rows to 38px min-height and 13.5px font"
  );
});

test("24.8 Mobile preview prevents iOS input auto-zoom while preserving manual pinch zoom", async () => {
  const homeLiveSrc = readRepoFile("app/lib/demo_web/live/home_live.ex");
  const rootHeexSrc = readRepoFile("app/lib/demo_web/components/layouts/root.html.heex");
  const ideHtmlSrc = readRepoFile("public/ide.html");
  const shareHtmlSrc = readRepoFile("public/share.html");
  const swSrc = readRepoFile("public/sw.js");
  const viewportKbdSrc = readRepoFile("public/__phx/ide/ui/mobile_viewport_kbd.js");
  const cssSrc = readIdeStylesCss(ROOT);
  const viewerShellSrc = readRepoFile("public/__phx/share/viewer_shell.js");
  const blankRootSrc = buildBlankRootHeex("Test App");

  // 1. Demo Task Board input uses 16px on mobile and coarse pointers while keeping desktop 14px
  assert.match(
    homeLiveSrc,
    /placeholder="Add a task\.\.\."[\s\S]{0,180}text-base sm:text-sm pointer-coarse:text-base/,
    "home_live.ex Add a task input must use text-base sm:text-sm pointer-coarse:text-base"
  );

  // 2. Manual pinch-to-zoom remains 100% enabled across IDE, Share viewer, Demo, and Blank layouts
  for (const [label, src] of [
    ["ide.html", ideHtmlSrc],
    ["share.html", shareHtmlSrc],
    ["root.html.heex", rootHeexSrc],
    ["buildBlankRootHeex", blankRootSrc],
  ]) {
    assert.match(
      src,
      /<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1(?:\.0)?(?:,\s*viewport-fit=cover)?"\s*\/>/i,
      `${label} must keep zoomable viewport meta`
    );
    assert.equal(
      /maximum-scale\s*=\s*1\b/i.test(src),
      false,
      `${label} must NEVER disable pinch zoom with maximum-scale=1`
    );
    assert.equal(
      /user-scalable\s*=\s*(?:no|0)\b/i.test(src),
      false,
      `${label} must NEVER disable pinch zoom with user-scalable=no`
    );
  }

  // 3. Live SW harness verifies preview HTML receives touch-scoped 16px anti-autozoom style without touching desktop or blocking zoom
  const sw = createSwHarness();
  const hostClient = {
    id: "host-mobile-zoom-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        const replyPort = transfer[0];
        const bodyHtml =
          msg.path === "/no-head"
            ? '<form><input type="text" placeholder="Add a task..."></form>'
            : '<!DOCTYPE html><html><head><link rel="stylesheet" href="/assets/app.css"></head><body><input type="text" class="text-sm" placeholder="Add a task..."></body></html>';
        const buf = new TextEncoder().encode(bodyHtml).buffer;
        replyPort.postMessage(
          { status: 200, statusText: "OK", headers: [["Content-Type", "text/html; charset=utf-8"]], body: buf },
          [buf]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-zoom-tok1", debuggerToken: "dbg-zoom-tok1" },
    { source: hostClient }
  );

  const previewRes = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-zoom-tok1"),
    { clientId: "host-mobile-zoom-1", resultingClientId: "preview-zoom-frame-1" }
  );
  const previewHtml = await previewRes.text();
  assert.ok(previewHtml.includes('<style id="phx-mobile-input-guard">'), "sw.js must inject #phx-mobile-input-guard into port 4000 HTML");
  assert.ok(
    previewHtml.includes("@media (hover: none) and (pointer: coarse)"),
    "Preview input guard must be strictly scoped to touch devices so desktop stays untouched"
  );
  assert.ok(
    previewHtml.includes("font-size: max(16px, 1em);"),
    "Preview input guard must enforce at least 16px while scaling up with larger parent font sizes"
  );
  assert.equal(previewHtml.includes("!important"), false, "Preview input guard must avoid !important so inline larger font sizes stay intact");
  assert.ok(
    previewHtml.indexOf('<link rel="stylesheet" href="/assets/app.css">') <
      previewHtml.indexOf('<style id="phx-mobile-input-guard">'),
    "Preview input guard must be placed after app stylesheets before </head>"
  );
  assert.ok(
    previewHtml.indexOf('<style id="phx-mobile-input-guard">') < previewHtml.indexOf("</head>"),
    "Preview input guard must stay inside <head>"
  );
  assert.equal(
    /maximum-scale\s*=\s*1|user-scalable\s*=\s*(?:no|0)|touch-action\s*:\s*none/i.test(previewHtml),
    false,
    "Preview input guard must NEVER block manual pinch-to-zoom"
  );

  // Fragment HTML without </head> still receives guard cleanly
  const fragRes = await sw.dispatchFetch(
    new Request("https://phx.page/no-head?__vm=4000&__host=host-zoom-tok1"),
    { clientId: "host-mobile-zoom-1", resultingClientId: "preview-zoom-frame-2" }
  );
  const fragHtml = await fragRes.text();
  assert.ok(fragHtml.includes('<style id="phx-mobile-input-guard">'), "sw.js must inject input guard even when </head> is absent");

  // 4. mobile_viewport_kbd.js visualViewport handler preserves layout height during manual pinch zoom (scale > 1.05)
  assert.match(
    viewportKbdSrc,
    /const scale = Number\.isFinite\(vv\.scale\) && vv\.scale > 0 \? vv\.scale : 1;\s*const isPinchZoomed = scale > 1\.05;/,
    "handleMobileViewportResize must check visualViewport.scale so manual pinch zoom never collapses --mobile-vh"
  );

  // 5. app.css covers unattributed inputs, Cluster Console mobile heights, and foldable mobile-mode 16px inputs
  assert.ok(cssSrc.includes("input:not([type]),"), "app.css must enforce 16px on inputs without an explicit type attribute");
  assert.ok(cssSrc.includes("#cluster-console-modal .ai-field-input,"), "app.css must override fixed desktop height on Cluster Console inputs on mobile");
  assert.ok(cssSrc.includes("body.mobile-mode .dbv-sql-input,"), "app.css must extend 16px input guard to foldable body.mobile-mode viewports");
  for (const blockedSelector of [/^html,\s*body\s*\{([^}]*)\}/m, /^\.workbench\s*\{([^}]*)\}/m, /^\.preview-stage\s*\{([^}]*)\}/m]) {
    const m = blockedSelector.exec(cssSrc);
    if (m) {
      assert.equal(/touch-action\s*:\s*none/i.test(m[1]), false, "Root layout containers must NEVER set touch-action none");
    }
  }

  // 6. share viewer_shell.js clipboard fallback textarea uses 16px font-size
  assert.ok(viewerShellSrc.includes('ta.style.fontSize = "16px";'), "viewer_shell.js clipboard fallback textarea must set 16px font size");

  // 7. Zero XSS sinks and zero banned punctuation
  for (const [label, src] of [
    ["sw.js", swSrc],
    ["mobile_viewport_kbd.js", viewportKbdSrc],
    ["viewer_shell.js", viewerShellSrc],
    ["home_live.ex", homeLiveSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero XSS sinks`);
  }
  assert.equal(BANNED_PUNCT_RE.test(homeLiveSrc), false, "home_live.ex must contain zero banned punctuation");
  assert.equal(BANNED_PUNCT_RE.test(rootHeexSrc), false, "root.html.heex must contain zero banned punctuation");
});

test("24.11 Mobile split modules wire free split pair persistence, auto-swap, focused-pane bottom tab routing, iframe blur tracking, and collapse/restore/close", () => {
  const splitStorageSrc = [
    readRepoFile("public/__phx/ide/dock/mobile_split_state.js"),
    readRepoFile("public/__phx/ide/ui/mobile_split_storage.js"),
  ].join("\n");
  const splitBridgeSrc = readRepoFile("public/__phx/ide/ui/mobile_split_bridge.js");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const dockCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_dock.js");

  for (const token of [
    'MOBILE_SPLIT_PRIMARY_STORAGE_KEY = "phx_mobile_split_primary"',
    'MOBILE_SPLIT_SECONDARY_STORAGE_KEY = "phx_mobile_split_secondary"',
    "function readSavedMobileSplitPair(",
    "function saveMobileSplitPair(",
    "function clearSavedMobileSplitPair(",
    "function getDefaultMobileSplitKeys(",
    "function getEffectiveMobileSplitKeys(",
  ]) {
    assert.ok(splitStorageSrc.includes(token), `mobile_split_storage.js must implement ${token}`);
  }
  for (const token of [
    "function assignMobileSplitSlot(",
    "function swapMobileSplitPanes(",
    "function collapseMobileSplitPane(",
    "function restoreMobileSplitPane(",
    "function closeMobileSplitPane(",
    "function focusMobileSplitSlotForPanel(",
    "function syncMobileSplitFocusFromActiveElement(",
    "function recoverMobileSplitAfterRemoval(",
  ]) {
    assert.ok(splitBridgeSrc.includes(token), `mobile_split_bridge.js must implement ${token}`);
  }
  for (const token of ["function setMobilePanePickerOpen(", "function syncMobilePanePickerSheet("]) {
    assert.ok(layoutCtrlSrc.includes(token), `mobile_layout_controller.js must implement ${token}`);
  }
  for (const token of [
    "onMobileSplitPickerOpen:",
    "onMobileSplitSwap:",
    "onMobileSplitCollapse:",
    "onMobileSplitRestore:",
    "onMobileSplitClose:",
    "onMobileSplitFocus:",
  ]) {
    assert.ok(dockCtrlSrc.includes(token), `workstation_dock.js must wire ${token}`);
  }

  // Verify default pairs on first entry (split-v preview/code, split-h code/preview) both behaviorally and statically
  assert.deepEqual(getDefaultMobileSplitKeys("split-v"), { primaryKey: "preview", secondaryKey: "code" });
  assert.deepEqual(getDefaultMobileSplitKeys("split-h"), { primaryKey: "code", secondaryKey: "preview" });

  // Verify collapseMobileSplitPane guards against collapsing both panes
  assert.match(
    splitBridgeSrc,
    /function collapseMobileSplitPane\(slot\)[\s\S]{0,200}if\s*\(m\.mobileSplitCollapsedSlot !== null\)\s*return false;/,
    "collapseMobileSplitPane must refuse collapsing when another pane is already collapsed"
  );

  // Verify closeMobileSplitPane switches cleanly to Single mode with persist: true
  assert.match(
    splitBridgeSrc,
    /function closeMobileSplitPane\(slot\)[\s\S]{0,420}applyMobileLayoutMode\("single",\s*\{\s*persist:\s*true\s*\}\);/,
    "closeMobileSplitPane must exit into Single mode with persist true"
  );

  // Verify window blur tracks previewFrame and debuggerFrame focus
  assert.match(
    splitBridgeSrc,
    /if\s*\(ae === previewFrame\)\s*\{\s*focusMobileSplitSlotForPanel\("preview"\);\s*\}\s*else if\s*\(ae === debuggerFrame\)\s*\{\s*focusMobileSplitSlotForPanel\("debugger"\);\s*\}/,
    "syncMobileSplitFocusFromActiveElement must sync mobileSplitFocusedSlot for previewFrame and debuggerFrame"
  );

  // Verify bottom tabbar no longer hardcodes Preview active in split mode
  assert.equal(
    layoutCtrlSrc.includes("previewActive || !isSingle"),
    false,
    "syncMobileTabBar must reflect focused split pane instead of hardcoding Preview active"
  );
});

test("24.12 Free split and collapse audit regression fixes B1 B2 H1 H2 M1 M2 M3 M4 L1", () => {
  const dockSrc = readRepoFile("public/__phx/styles/00b-dock-base.css");
  const cssSrc = readIdeStylesCss(ROOT);
  const splitBridgeSrc = readRepoFile("public/__phx/ide/ui/mobile_split_bridge.js");
  const splitStorageSrc = [
    readRepoFile("public/__phx/ide/dock/mobile_split_state.js"),
    readRepoFile("public/__phx/ide/ui/mobile_split_storage.js"),
  ].join("\n");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const dockCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_dock.js");
  const termLogsSrc = readRepoFile("public/__phx/ide/ui/terminal_and_logs.js");

  // B1 pane bar flex scroll and narrow split-h compact rules
  assert.match(
    dockSrc,
    /\.dock-mobile-pane-left\s*\{[^}]*overflow:\s*hidden;[^}]*\}/,
    "dock_layout.js .dock-mobile-pane-left must set overflow hidden"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-pane-picker\s*\{[^}]*overflow:\s*hidden;[^}]*\}/,
    "dock_layout.js .dock-mobile-pane-picker must set overflow hidden"
  );
  const paneToolsBlock = /\.dock-mobile-pane-tools\s*\{([^}]*)\}/.exec(dockSrc);
  assert.ok(paneToolsBlock, "dock_layout.js must define .dock-mobile-pane-tools");
  assert.ok(
    paneToolsBlock[1].includes("flex: 1 1 0%;") && paneToolsBlock[1].includes("justify-content: flex-start;"),
    "dock_layout.js .dock-mobile-pane-tools must use flex 1 1 0% and justify-content flex-start"
  );
  assert.equal(
    paneToolsBlock[1].includes("justify-content: flex-end;"),
    false,
    "dock_layout.js .dock-mobile-pane-tools must not use justify-content flex-end"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-pane-tools\s*>\s*\*\s*\{[^}]*margin-left:\s*auto;[^}]*flex:\s*0 0 auto;[^}]*\}/,
    "dock_layout.js .dock-mobile-pane-tools > * must right-align when fitting and stay non-shrinking"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-tools\s+\.agent-header-tools\s*\{[^}]*max-width:\s*none;[^}]*overflow:\s*visible;[^}]*\}/,
    "app.css must unclip .agent-header-tools inside mobile pane tools"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-tools\s+\.agent-tw-status\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide .agent-tw-status inside mobile pane tools"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-bar\s*\{[^}]*padding:\s*0 4px 0 6px;[^}]*gap:\s*4px;[^}]*\}/,
    "app.css must compact split-h .dock-mobile-pane-bar"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-left\s*\{[^}]*gap:\s*4px;[^}]*\}/,
    "app.css must compact split-h .dock-mobile-pane-left"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-picker\s*\{[^}]*padding:\s*0 6px;[^}]*gap:\s*4px;[^}]*font-size:\s*11\.5px;[^}]*\}/,
    "app.css must compact split-h .dock-mobile-pane-picker horizontal spacing while inheriting unified --m-ctrl-xs height"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-focus-dot\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide focus dot in split-h"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-files-btn:not\(\.dock-hidden\)\s*\{[^}]*width:\s*var\(--m-ctrl-xs\);[^}]*min-width:\s*var\(--m-ctrl-xs\);[^}]*padding:\s*0;[^}]*\}/,
    "app.css must render split-h Files button as a unified --m-ctrl-xs square icon pill"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-files-btn:not\(\.dock-hidden\)\s+span\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide Files label span in split-h"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-new-term-btn:not\(\.dock-hidden\)\s*\{[^}]*width:\s*var\(--m-ctrl-xs\);[^}]*min-width:\s*var\(--m-ctrl-xs\);[^}]*border-radius:\s*var\(--m-r-ctrl\);[^}]*\}/,
    "app.css must size split new terminal button via unified --m-ctrl-xs token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-action-btn,\s*body\.mobile-mode\s+\.dock-mobile-pane-tools\s+\.icon-btn\.sm\s*\{[^}]*min-width:\s*var\(--m-ctrl-xs\);[^}]*width:\s*var\(--m-ctrl-xs\);[^}]*\}/,
    "app.css must size pane bar icon actions via unified --m-ctrl-xs token"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+\.logs-restart-btn,\s*body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+\.key-pill\s*\{[^}]*padding:\s*0 7px;[^}]*font-size:\s*11\.5px;[^}]*\}/,
    "app.css must compact split-h restart and key pill controls while sharing unified --m-ctrl-xs height"
  );

  // B2 showMobilePanel and terminal helpers default allowSwap to false and assignMobileSplitSlot forwards opts
  assert.match(
    splitBridgeSrc,
    /function showMobilePanel\(panelId,\s*opts = \{\}\)[\s\S]{0,1200}allowSwap:\s*Boolean\(opts\.allowSwap\)/,
    "showMobilePanel must default allowSwap to false via Boolean(opts.allowSwap)"
  );
  assert.equal(
    splitBridgeSrc.includes("allowSwap: opts.allowSwap !== false"),
    false,
    "showMobilePanel must not default allowSwap to true"
  );
  assert.match(
    termLogsSrc,
    /function openTerminalInDock\([\s\S]{0,220}allowSwap = false/,
    "openTerminalInDock must default allowSwap to false"
  );
  assert.match(
    termLogsSrc,
    /async function openNewTerminalPanel\(\{[\s\S]{0,260}allowSwap = false/,
    "openNewTerminalPanel must default allowSwap to false"
  );
  assert.match(
    termLogsSrc,
    /async function openOrFocusTerminal\(\{[\s\S]{0,120}allowSwap = false/,
    "openOrFocusTerminal must default allowSwap to false"
  );
  assert.match(
    splitBridgeSrc,
    /if \(targetKey === "terminal" && !isConcreteDynamic\)[\s\S]{0,360}openNewTerminalPanel\?\.\(\{[\s\S]{0,180}allowSwap,[\s\S]{0,60}persistPair,[\s\S]{0,60}expandIfCollapsed,/,
    "assignMobileSplitSlot must forward allowSwap persistPair and expandIfCollapsed when spawning terminal"
  );
  assert.match(
    layoutCtrlSrc,
    /mobilePanePickerListEl\?\.addEventListener\("click"[\s\S]{0,420}assignMobileSplitSlot\?\.\(slot,\s*targetKey,\s*\{[\s\S]{0,120}allowSwap:\s*true/,
    "Pane picker sheet must keep explicit allowSwap true"
  );

  // H1 opening already-assigned collapsed file or terminal restores its collapsed pane
  assert.match(
    dockCtrlSrc,
    /function routeMobileDynamicPanelActivation\(panelId\)[\s\S]{0,600}if \(cur && cur\.primaryPanelId === panelId\)\s*\{\s*if \(cur\.collapsedSlot === "primary"\)\s*\{\s*ctx\.actions\.restoreMobileSplitPane\?\.\("primary"\);\s*\}\s*else\s*\{\s*ctx\.actions\.focusMobileSplitSlotForPanel\?\.\(panelId\);\s*\}\s*\}\s*else if \(cur && cur\.secondaryPanelId === panelId\)\s*\{\s*if \(cur\.collapsedSlot === "secondary"\)\s*\{\s*ctx\.actions\.restoreMobileSplitPane\?\.\("secondary"\);\s*\}\s*else\s*\{\s*ctx\.actions\.focusMobileSplitSlotForPanel\?\.\(panelId\);\s*\}\s*\}/,
    "routeMobileDynamicPanelActivation must restore collapsed primary or secondary slot"
  );
  assert.match(
    dockCtrlSrc,
    /if \(panelId\.startsWith\("file:"\)\)\s*\{\s*ctx\.actions\.setMobileExplorerOpen\?\.\(false\);\s*routeMobileDynamicPanelActivation\(panelId\);\s*\}\s*else if \(panelId\.startsWith\("term:"\)\)\s*\{\s*routeMobileDynamicPanelActivation\(panelId\);\s*\}/,
    "onActivePanelChange must route both file and term dynamic panels through routeMobileDynamicPanelActivation"
  );

  // H2 same-key switch does not persist or mark pair customized
  assert.match(
    splitBridgeSrc,
    /if \(targetKey === targetCurKey\)\s*\{[\s\S]{0,320}shouldPersist = false;\s*\}/,
    "assignMobileSplitSlot must set shouldPersist false on same-key switch"
  );

  // M1 pendingTermSlot async restore guarded against mode and slot changes
  assert.match(
    splitBridgeSrc,
    /let pendingTermSlot = null;\s*let pendingTermFallbackId = null;/,
    "applyMobileLayoutMode must track pendingTermFallbackId"
  );
  assert.match(
    splitBridgeSrc,
    /if \(pendingTermSlot\)\s*\{\s*const expectedSlot = pendingTermSlot;\s*const expectedFallback = pendingTermFallbackId;\s*void ctx\.actions\s*\.openNewTerminalPanel\?\.\(\{\s*open:\s*true,\s*focus:\s*false\s*\}\)\s*\?\.then\(\(openedId\)\s*=>\s*\{\s*if \(!openedId \|\| !isMobileSplitMode\(\)\) return;\s*const cur = getDock\(\)\?\.getMobileSplit\?\.\(\);\s*const curSlotId = expectedSlot === "primary" \? cur\?\.primaryPanelId : cur\?\.secondaryPanelId;\s*if \(curSlotId === expectedFallback\)\s*\{\s*assignMobileSplitSlot\(expectedSlot,\s*openedId,\s*\{\s*persistPair:\s*false,\s*expandIfCollapsed:\s*false,\s*allowSwap:\s*false,\s*\}\);/,
    "applyMobileLayoutMode pendingTermSlot must guard against mode and slot changes"
  );
  assert.match(
    termLogsSrc,
    /if \(panelId && isMobileModeActive\(\) && \(focus \|\| \(mobileSplitSlot && isMobileSplitMode\(\)\)\)\)/,
    "openTerminalInDock must guard mobileSplitSlot routing with isMobileSplitMode"
  );

  // M2 iOS Safari false window blur focus flip guard and iframe blur
  assert.match(
    splitBridgeSrc,
    /function syncMobileSplitFocusFromActiveElement\(\)\s*\{\s*if\s*\(\s*!isMobileSplitMode\(\)\s*\|\|\s*doc\?\.hidden\s*\|\|\s*ctx\.state\.mobilePanePickerOpen\s*\|\|\s*ctx\.state\.mobileToolsSheetOpen\s*\|\|\s*ctx\.state\.mobileMenuSheetOpen\s*\|\|\s*ctx\.state\.mobileExplorerOpen\s*\|\|\s*ctx\.actions\.isMachinePopoverOpen\?\.\(\)\s*\)\s*\{\s*return;\s*\}/,
    "syncMobileSplitFocusFromActiveElement must skip when hidden or any mobile sheet drawer or popover is open"
  );
  assert.match(
    splitStorageSrc,
    /function blurUnfocusedMobileSplitIframes\([^)]*focusedPanelId\)\s*\{\s*try\s*\{[\s\S]{0,260}previewFrame\?\.blur\?\.\(\);[\s\S]{0,180}debuggerFrame\?\.blur\?\.\(\);[\s\S]{0,40}\}\s*catch\s*\{[\s\S]{0,80}\}\s*\}/,
    "mobile_split_state.js must safely blur unfocused previewFrame and debuggerFrame"
  );
  assert.match(
    splitBridgeSrc,
    /function commitMobileSplit\([\s\S]{0,1800}s\.blurUnfocusedMobileSplitIframes\(focusedPanelId\);/,
    "commitMobileSplit must blur unfocused iframe when focus moves away"
  );
  assert.match(
    dockCtrlSrc,
    /onMobileSplitFocus:\s*\(slot,\s*info\)\s*=>\s*\{[\s\S]{0,360}ctx\.actions\.blurUnfocusedMobileSplitIframes\?\.\(focusedPanelId\);/,
    "onMobileSplitFocus must blur unfocused iframe when focus moves away"
  );

  // M3 orthogonal vertical-rl alignment and overflow on collapsed strip
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-expand\s*\{[^}]*overflow:\s*hidden;[^}]*\}/,
    "dock_layout.js .dock-mobile-collapsed-expand must set overflow hidden"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-horizontal\s+\.dock-mobile-collapsed-expand\s*\{[^}]*justify-content:\s*flex-start;[^}]*\}/,
    "dock_layout.js horizontal collapsed expand must set justify-content flex-start"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-label\s*\{[^}]*min-width:\s*0;[^}]*\}/,
    "dock_layout.js .dock-mobile-collapsed-label must set min-width 0"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-horizontal\s+\.dock-mobile-collapsed-label\s*\{[^}]*display:\s*block;[^}]*flex:\s*0 1 auto;[^}]*min-height:\s*0;[^}]*max-height:\s*100%;[^}]*line-height:\s*1;[^}]*\}/,
    "dock_layout.js horizontal vertical-rl collapsed label must enforce block sizing and height clamping"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-hint\s*\{[^}]*flex:\s*0 0 auto;[^}]*\}/,
    "dock_layout.js .dock-mobile-collapsed-hint must set flex 0 0 auto"
  );

  // M4 sleek mobile split chrome proportions while keeping Single mode spacious
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-splitter\s*\{[^}]*flex:\s*0 0 16px;[^}]*min-width:\s*16px;[^}]*min-height:\s*16px;[^}]*\}/,
    "app.css must tighten mobile splitter to 16px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-vertical\s*\{[^}]*flex:\s*0 0 34px;[^}]*height:\s*34px;[^}]*\}/,
    "dock_layout.js must tighten vertical collapsed strip to 34px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-horizontal\s*\{[^}]*flex:\s*0 0 34px;[^}]*width:\s*34px;[^}]*\}/,
    "dock_layout.js must tighten horizontal collapsed strip to 34px"
  );
  assert.match(
    dockSrc,
    /\.dock-mobile-collapsed-close\s*\{[^}]*width:\s*28px;[^}]*height:\s*28px;[^}]*font-size:\s*12px;[^}]*\}/,
    "dock_layout.js must size collapsed strip close button to 28x28px with 12px font"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-bar\s*\{[^}]*height:\s*32px;[^}]*flex:\s*0 0 32px;[^}]*padding:\s*0 5px 0 6px;[^}]*gap:\s*5px;[^}]*\}/,
    "app.css must size mobile pane bar to 32px to frame unified 24px controls cleanly"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-pane-bar\s+\.dock-mobile-pane-picker,[\s\S]*?body\.mobile-mode\s+\.dock-mobile-pane-bar\s+\.dock-mobile-pane-tools\s+\.key-pill[\s\S]*?\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must unify all split pane bar controls to var(--m-ctrl-xs)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-split-pane\s+\.dock-leaf\[data-active-kind="file"\]\s+\.dock-leaf-header,\s*body\.mobile-mode\s+\.dock-mobile-split-pane\s+\.dock-leaf\[data-active-kind="terminal"\]\s+\.dock-leaf-header\s*\{[^}]*height:\s*26px;[^}]*flex:\s*0 0 26px;[^}]*\}/,
    "app.css must tighten split file and terminal leaf headers to 26px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dock-mobile-split-pane\s+\.dock-tab\s*\{[^}]*height:\s*100%;[^}]*font-size:\s*12px;[^}]*padding:\s*0 9px;[^}]*\}/,
    "app.css must set split .dock-tab height to 100% with 12px font so active underline is never clipped"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-addr-bar,\s*body\.mobile-mode-split-h\s+\.preview-addr-bar\s*\{[^}]*--m-ctrl-bar:\s*28px;[^}]*\}/,
    "app.css must set split preview address bar control token --m-ctrl-bar to 28px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-addr-bar,\s*body\.mobile-mode-split-h\s+\.preview-addr-bar\s*\{[^}]*height:\s*34px;[^}]*min-height:\s*34px;[^}]*flex:\s*0 0 34px;[^}]*padding:\s*3px 6px;[^}]*gap:\s*4px;[^}]*\}/,
    "app.css must tighten split preview address bar to 34px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-url-input,\s*body\.mobile-mode-split-h\s+\.preview-url-input\s*\{[^}]*width:\s*128\.2%;[^}]*height:\s*36px;[^}]*font-size:\s*16px;[^}]*line-height:\s*36px;[^}]*transform:\s*scale\(0\.78\);[^}]*transform-origin:\s*left center;[^}]*\}/,
    "app.css must keep 16px anti-zoom font scaled to 0.78 on split preview url input"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.topbar\s*\{[^}]*height:\s*calc\(48px \+ env\(safe-area-inset-top\)\);[^}]*\}/,
    "app.css must keep Single mode topbar at 48px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.preview-addr-bar\s*\{[^}]*height:\s*46px;[^}]*min-height:\s*46px;[^}]*flex:\s*0 0 46px;[^}]*\}/,
    "app.css must keep Single mode preview address bar at 46px"
  );

  // L1 live behavioral test proving onActivate fires when collapsed panel swaps directly into expanded slot
  const { doc } = makeMockDockDom();
  const container = doc.createElement("div");
  const portalHost = doc.createElement("div");
  doc.body.appendChild(container);
  doc.body.appendChild(portalHost);
  const previewPortal = doc.createElement("div");
  portalHost.appendChild(previewPortal);
  const dbEl = doc.createElement("div");
  const logsEl = doc.createElement("div");
  const activated = [];

  const dock = createDockLayout({
    container,
    portalHost,
    storageKey: "test_l1_swap_collapsed_v1",
    storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    defaultLayoutFactory: () => ({
      type: "leaf",
      id: "leaf-main",
      tabs: ["preview", "database", "logs"],
      activeTab: "preview",
    }),
    panels: {
      preview: {
        title: "Live Preview",
        portalEl: previewPortal,
        closable: false,
        onActivate: (p) => activated.push(p.panelId),
      },
      database: {
        title: "Database",
        el: dbEl,
        closable: true,
        onActivate: (p) => activated.push(p.panelId),
      },
      logs: {
        title: "Logs",
        el: logsEl,
        closable: true,
        onActivate: (p) => activated.push(p.panelId),
      },
    },
  });

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "database",
    ratio: 0.5,
    focusedSlot: "primary",
    collapsedSlot: "secondary",
  });
  activated.length = 0;

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "database",
    secondaryPanelId: "preview",
    ratio: 0.5,
    focusedSlot: "primary",
    collapsedSlot: "secondary",
  });
  assert.deepEqual(
    activated,
    ["database"],
    "Swapping collapsed secondary directly into expanded primary must fire onActivate for database only"
  );

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "logs",
    secondaryPanelId: "database",
    ratio: 0.5,
    focusedSlot: "secondary",
    collapsedSlot: "primary",
  });
  activated.length = 0;

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "database",
    secondaryPanelId: "logs",
    ratio: 0.5,
    focusedSlot: "secondary",
    collapsedSlot: "primary",
  });
  assert.deepEqual(
    activated,
    ["logs"],
    "Swapping collapsed primary directly into expanded secondary must fire onActivate for logs only"
  );

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "preview",
    secondaryPanelId: "logs",
    ratio: 0.5,
    focusedSlot: "primary",
    collapsedSlot: null,
  });
  activated.length = 0;

  dock.setMobileSplit({
    direction: "vertical",
    primaryPanelId: "logs",
    secondaryPanelId: "preview",
    ratio: 0.5,
    focusedSlot: "secondary",
    collapsedSlot: null,
  });
  assert.deepEqual(
    activated,
    [],
    "Swapping two already visible expanded panes must not spuriously re-fire onActivate"
  );
  dock.destroy();
});

test("24.13 Mobile 8-panel toolbar polish, icon-only DB actions, zero-clip Env and Split-H controls", () => {
  const cssSrc = readIdeStylesCss(ROOT);
  const viewerDomSrc = readRepoFile("public/__phx/ide/db/viewer_dom.js");
  const htmlSrc = readRepoFile("public/ide.html");
  const phxLifecycleSrc = readRepoFile("public/__phx/ide/vm/phoenix_lifecycle.js");

  // 1. Database viewer buttons expose explicit aria-labels when icon-only on mobile
  for (const token of [
    'btnAuto.setAttribute("aria-label", "Toggle auto-refresh")',
    'btnDownload.setAttribute("aria-label", "Download database")',
    'btnReset.setAttribute("aria-label", "Reset database")',
    'btnDelete.setAttribute("aria-label", "Delete database")',
    'el("span", "dbv-action-label", "Download")',
    'el("span", "dbv-action-label", "Reset")',
    'el("span", "dbv-action-label", "Delete")',
  ]) {
    assert.ok(viewerDomSrc.includes(token), `viewer_dom.js must include ${token}`);
  }

  // 2. Database mobile topbar (36px single / 32px split), icon-only actions, pager, and SQL toolbar
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-topbar\s*\{[\s\S]{0,160}height:\s*36px;[\s\S]{0,160}overflow-x:\s*auto;/,
    "app.css must size single mobile .dbv-topbar to 36px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-actions\s+\.dbv-btn\s*\{[\s\S]{0,160}width:\s*var\(--m-ctrl-sm\);[\s\S]{0,120}padding:\s*0;/,
    "app.css must render mobile DB secondary actions as square icon-only buttons via --m-ctrl-sm"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-actions\s+\.dbv-btn\s+span\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide text labels inside mobile DB action buttons"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.dbv-topbar,\s*body\.mobile-mode-split-h\s+\.dbv-topbar\s*\{[\s\S]{0,140}height:\s*32px;/,
    "app.css must tighten split mobile .dbv-topbar to 32px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v,\s*body\.mobile-mode-split-h\s*\{[\s\S]{0,80}--m-ctrl-sm:\s*24px;/,
    "app.css must tighten split DB topbar control token --m-ctrl-sm to 24px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-pager\s+\.dbv-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must keep mobile DB pager buttons unified to --m-ctrl-xs inside .dbv-pager"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-meta\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide desktop Cmd+Enter hint in mobile SQL toolbar"
  );

  // 3. Env panel mobile proportions and narrow split-h slot stacking
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-row-actions\s+\.env-badge,[^{]*body\.mobile-mode\s+\.env-row-actions\s+\.env-remove-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must unify all Env row badges and buttons to --m-ctrl-xs"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-slot-tab\s*\{[\s\S]{0,200}height:\s*auto;[\s\S]{0,200}flex-wrap:\s*wrap;/,
    "app.css must allow mobile .env-slot-tab to wrap cleanly without overflowing"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-h\s+\.env-slot-tabs\s*\{\s*grid-template-columns:\s*1fr;\s*\}/,
    "app.css must stack .env-slot-tabs cleanly in narrow split-h"
  );

  // 4. Explorer mobile drawer header fits all action icons plus close button inside 300px
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.sidebar-actions\s+\.icon-btn\.xs,\s*body\.mobile-mode\s+\.sidebar-actions\s+\.explorer-menu-dd\s+\.cdd-trigger,\s*body\.mobile-mode\s+\.sidebar-actions\s+\.mobile-explorer-close-btn\s*\{[\s\S]{0,120}width:\s*24px;/,
    "app.css must size mobile Explorer header action icons to fit inside 300px drawer"
  );

  // 5. Logs and AI icons, safe label updates, single-row composer footer, and narrow split-h icon mode
  for (const token of [
    'class="key-pill-icon"',
    'aria-label="Configure AI"',
    'class="logs-restart-icon"',
    'id="logs-restart-label"',
    'aria-label="Restart Phoenix server"',
  ]) {
    assert.ok(htmlSrc.includes(token), `ide.html must include ${token}`);
  }
  assert.ok(
    phxLifecycleSrc.includes('const btnRestartServerLabel = ctx.$("logs-restart-label")'),
    "phoenix_lifecycle.js must bind #logs-restart-label so icon child stays intact on restart state changes"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.composer-footer\s*\{[\s\S]{0,120}flex-wrap:\s*nowrap;/,
    "app.css must keep mobile AI .composer-footer on a single non-wrapping row"
  );
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*520px\)\s*\{[\s\S]{0,1800}body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+\.logs-restart-label,\s*body\.mobile-mode-split-h\s+\.dock-mobile-pane-tools\s+#key-pill-label\s*\{\s*display:\s*none;\s*\}/,
    "app.css must collapse narrow split-h Logs restart and AI configure labels to crisp icons"
  );

  // 6. Hygiene checks across all touched files
  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  for (const [label, src] of [
    ["ide.html", htmlSrc],
    ["viewer_dom.js", viewerDomSrc],
    ["phoenix_lifecycle.js", phxLifecycleSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero XSS sinks`);
  }
});

test("24.14 SQL mobile editor sync, iOS kbd detection, CM6/xterm touch 16px, Share backdrop, and desktop Live QR hover", async () => {
  const cssSrc = readIdeStylesCss(ROOT);
  const viewerDomSrc = readRepoFile("public/__phx/ide/db/viewer_dom.js");
  const viewerPollingSrc = readRepoFile("public/__phx/ide/db/viewer_polling.js");
  const ddSrc = readRepoFile("public/ui_dropdown.js");
  const htmlSrc = readRepoFile("public/ide.html");
  const ideCtxSrc = readRepoFile("public/__phx/ide/core/ide_context.js");
  const viewportKbdSrc = readRepoFile("public/__phx/ide/ui/mobile_viewport_kbd.js");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const exportActionsSrc = readRepoFile("public/__phx/ide/import/export_actions.js");
  const qrPopoverSrc = readRepoFile("public/__phx/ide/share/live_qr_popover.js");
  const shareToolbarSrc = readRepoFile("public/__phx/ide/share/live_share_toolbar.js");

  // 1A. Database SQL editor metrics parity, bounded mobile editor, scrollable SQL pane, and clean mobile Run label
  assert.match(
    cssSrc,
    /\.dbv-sql-highlight,\s*\.dbv-sql-input\s*\{[\s\S]{0,650}white-space:\s*pre-wrap;[\s\S]{0,120}overflow-wrap:\s*break-word;[\s\S]{0,120}word-break:\s*break-word;[\s\S]{0,200}-webkit-text-size-adjust:\s*100%;/,
    "app.css must enforce identical wrapping and text-size-adjust metrics on .dbv-sql-highlight and .dbv-sql-input"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-code-stage\s*\{[\s\S]{0,140}height:\s*92px;[\s\S]{0,80}min-height:\s*84px;[\s\S]{0,80}max-height:\s*104px;[\s\S]{0,60}resize:\s*none;/,
    "app.css must bound mobile .dbv-sql-code-stage to 84px..104px with resize none"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-root\[data-mode="sql"\]\s+\.dbv-body\s*\{[\s\S]{0,120}overflow-y:\s*auto;/,
    "app.css must make mobile SQL pane body scrollable when keyboard reduces height"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-sql-view\s*\{[\s\S]{0,120}overflow-y:\s*auto;/,
    "app.css must make mobile .dbv-sql-view scrollable so Clear and Run remain reachable"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-kbd-hint\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide .dbv-kbd-hint on body.mobile-mode"
  );
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*768px\),\s*\(pointer:\s*coarse\)\s*\{\s*\.dbv-kbd-hint\s*\{\s*display:\s*none;\s*\}\s*\}/,
    "app.css must hide .dbv-kbd-hint on narrow viewports and coarse pointers"
  );
  for (const token of [
    'sqlInput.setAttribute("autocapitalize", "off")',
    'sqlInput.setAttribute("autocorrect", "off")',
    'el("span", "dbv-sql-run-label", "Run")',
    'el("span", "dbv-kbd-hint", ` (${sqlRunKey})`)',
  ]) {
    assert.ok(viewerDomSrc.includes(token), `viewer_dom.js must include ${token}`);
  }
  for (const token of [
    'dom.sqlInput.addEventListener("scroll", syncSqlScroll)',
    'dom.sqlInput.addEventListener("focus", scheduleSqlScrollSync)',
  ]) {
    assert.ok(viewerPollingSrc.includes(token), `viewer_polling.js must include ${token}`);
  }

  // Functional DOM test of db_viewer.js SQL highlight + scroll sync + Run label split
  {
    const mkNode = (tag) => {
      const cls = new Set();
      return {
        tagName: tag.toUpperCase(),
        children: [],
        attrs: {},
        dataset: {},
        listeners: {},
        style: {},
        textContent: "",
        value: "",
        title: "",
        disabled: false,
        isConnected: true,
        scrollTop: 0,
        scrollLeft: 0,
        classList: {
          add: (...c) => c.forEach((x) => cls.add(x)),
          remove: (...c) => c.forEach((x) => cls.delete(x)),
          toggle: (c, f) => {
            if (f === undefined) {
              if (cls.has(c)) cls.delete(c);
              else cls.add(c);
            } else if (f) cls.add(c);
            else cls.delete(c);
          },
          contains: (c) => cls.has(c),
        },
        get className() {
          return Array.from(cls).join(" ");
        },
        set className(v) {
          cls.clear();
          String(v || "")
            .split(/\s+/)
            .filter(Boolean)
            .forEach((x) => cls.add(x));
        },
        setAttribute(k, v) {
          this.attrs[k] = String(v);
        },
        getAttribute(k) {
          return this.attrs[k] ?? null;
        },
        append(...items) {
          for (const it of items) {
            if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
            else if (it !== undefined && it !== null) this.children.push(it);
          }
        },
        replaceChildren(...items) {
          this.children = [];
          this.append(...items);
        },
        addEventListener(ev, fn) {
          (this.listeners[ev] ||= []).push(fn);
        },
        dispatch(ev) {
          (this.listeners[ev] || []).forEach((fn) => fn({ target: this, preventDefault() {} }));
        },
        closest() {
          return null;
        },
        focus() {},
      };
    };
    const findByClass = (rootNode, clsName) => {
      if (!rootNode || typeof rootNode !== "object") return null;
      if (rootNode.classList?.contains?.(clsName)) return rootNode;
      for (const ch of rootNode.children || []) {
        const hit = findByClass(ch, clsName);
        if (hit) return hit;
      }
      return null;
    };
    const collectText = (n) => {
      if (typeof n === "string") return n;
      if (!n || typeof n !== "object") return "";
      if (n.tagName === "#TEXT") return n.textContent;
      if ((n.children || []).length === 0) return n.textContent || "";
      return n.children.map(collectText).join("");
    };
    const prevDoc = globalThis.document;
    globalThis.document = {
      visibilityState: "visible",
      createElement: (tag) => mkNode(tag),
      createElementNS: (_ns, tag) => mkNode(tag),
      createDocumentFragment: () => mkNode("#FRAGMENT"),
      createTextNode: (t) => {
        const n = mkNode("#TEXT");
        n.textContent = String(t);
        return n;
      },
      addEventListener() {},
      removeEventListener() {},
    };
    try {
      const mount = mkNode("div");
      const viewer = createDatabaseViewer(mount, {
        fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }),
      });
      const sqlInput = findByClass(mount, "dbv-sql-input");
      const sqlHighlight = findByClass(mount, "dbv-sql-highlight");
      const runBtn = findByClass(mount, "dbv-sql-run");
      const runMain = findByClass(runBtn, "dbv-sql-run-label");
      const runHint = findByClass(runBtn, "dbv-kbd-hint");

      assert.ok(sqlInput && sqlHighlight && runBtn && runMain && runHint, "SQL editor nodes and split Run labels must exist");
      assert.equal(runMain.textContent, "Run");
      assert.match(runHint.textContent, /^ \((?:Cmd|Ctrl)\+Enter\)$/);
      assert.equal(runBtn.getAttribute("aria-label"), "Run SQL query");

      const sampleSql = "SELECT * FROM schema_migrations LIMIT 50;";
      sqlInput.value = sampleSql;
      sqlInput.scrollTop = 18;
      sqlInput.scrollLeft = 4;
      sqlInput.dispatch("input");
      assert.equal(collectText(sqlHighlight), sampleSql, "Highlight layer must losslessly render full SQL including trailing 50;");
      assert.equal(sqlHighlight.scrollTop, 18, "Highlight scrollTop must sync with textarea");
      assert.equal(sqlHighlight.scrollLeft, 4, "Highlight scrollLeft must sync with textarea");

      sqlInput.scrollTop = 42;
      sqlInput.dispatch("focus");
      assert.equal(sqlHighlight.scrollTop, 42, "Focus must resync highlight scrollTop");

      viewer.destroy();
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
    }
  }

  // 1B. Robust iOS virtual keyboard detection via baseline height and editable focusin/focusout
  for (const token of [
    "let mobileBaselineViewportHeight = 0;",
    "let mobileTextInputFocused = false;",
    "function isTextEditableElement(el)",
    "function isCoarseTouchDevice()",
    'win?.addEventListener("orientationchange"',
    'doc?.addEventListener("focusin"',
    'doc?.addEventListener("focusout"',
    "baselineHeight - vv.height > 120",
    "(isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused) || viewportShrunk;",
  ]) {
    assert.ok(viewportKbdSrc.includes(token), `mobile_viewport_kbd.js must include ${token}`);
  }

  // 2. Unified --code-font-size (12.5px default) on CodeMirror and 16px offscreen xterm helper textarea
  assert.match(
    cssSrc,
    /\.cm-editor,\s*\.cm-host\s+\.cm-editor,\s*\.cm-editor\s+\.cm-content,\s*\.cm-editor\s+\.cm-gutters\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\)\s*!important;[\s\S]{0,80}line-height:\s*1\.55\s*!important;/,
    "app.css must drive CodeMirror with unified var(--code-font-size, 12.5px) and 1.55 line-height"
  );
  assert.match(
    cssSrc,
    /@media\s*\(hover:\s*none\)\s*and\s*\(pointer:\s*coarse\)\s*\{[\s\S]{0,300}\.xterm-helper-textarea\s*\{[\s\S]{0,80}font-size:\s*16px\s*!important;/,
    "app.css must keep 16px !important on .xterm-helper-textarea inside (hover: none) and (pointer: coarse)"
  );
  assert.equal(/\.cm-editor[\s\S]{0,180}font-size:\s*16px/.test(cssSrc), false, "CodeMirror must never be forced to 16px");

  // 3. Mobile Share bottom sheet frosted-glass blur backdrop parity + ui_dropdown onOpenChange
  assert.ok(ddSrc.includes("onOpenChange = null"), "ui_dropdown.js must accept optional onOpenChange callback");
  assert.ok(ideCtxSrc.includes("exportDropdownOpen: false,"), "ide_context.js must track exportDropdownOpen");
  assert.match(
    layoutCtrlSrc,
    /const shareOpenMobile =\s*\(vp\.isMobileModeActive\(\) \|\| vp\.isPhoneViewport\(\)\) && Boolean\(ctx\.state\.exportDropdownOpen\);/,
    "syncMobileBackdrop must cover mobile Share dropdown"
  );
  assert.match(
    layoutCtrlSrc,
    /mobileSheetBackdropEl\?\.addEventListener\("click",[\s\S]{0,200}ctx\.state\.exportDropdown\?\.close\?\.\(\);/,
    "Tapping #mobile-sheet-backdrop must close exportDropdown"
  );
  assert.match(
    exportActionsSrc,
    /onOpenChange:\s*\(open\)\s*=>\s*\{\s*ctx\.state\.exportDropdownOpen = Boolean\(open\);\s*ctx\.actions\.syncMobileBackdrop\?\.\(\);\s*\}/,
    "exportDropdown must wire onOpenChange into exportDropdownOpen and syncMobileBackdrop"
  );
  const backdropZ = /\.mobile-sheet-backdrop\s*\{[\s\S]{0,120}z-index:\s*(\d+);/.exec(cssSrc);
  const cddZ = /body\.mobile-mode\s+\.cdd-menu\.cdd-menu-portaled\s*\{[\s\S]{0,400}z-index:\s*(\d+);/.exec(cssSrc);
  assert.ok(backdropZ && cddZ && Number(backdropZ[1]) < Number(cddZ[1]), "Backdrop z-index must sit behind portaled dropdown menu");

  // Functional unit test of ui_dropdown.js onOpenChange across open, close, Escape, item click, outside click, and blur
  {
    const docListeners = {};
    const winListeners = {};
    const makeDomNode = (tag) => {
      const cls = new Set();
      return {
        tagName: tag.toUpperCase(),
        children: [],
        parentNode: null,
        attrs: {},
        dataset: {},
        style: {},
        listeners: {},
        textContent: "",
        value: "",
        isConnected: true,
        scrollHeight: 160,
        classList: {
          add: (...c) => c.forEach((x) => cls.add(x)),
          remove: (...c) => c.forEach((x) => cls.delete(x)),
          toggle: (c, f) => {
            if (f === undefined) {
              if (cls.has(c)) cls.delete(c);
              else cls.add(c);
            } else if (f) cls.add(c);
            else cls.delete(c);
          },
          contains: (c) => cls.has(c),
        },
        get className() {
          return Array.from(cls).join(" ");
        },
        set className(v) {
          cls.clear();
          String(v || "")
            .split(/\s+/)
            .filter(Boolean)
            .forEach((x) => cls.add(x));
        },
        setAttribute(k, v) {
          this.attrs[k] = String(v);
        },
        getAttribute(k) {
          return this.attrs[k] ?? null;
        },
        appendChild(ch) {
          if (ch.tagName === "#FRAGMENT") {
            for (const c of ch.children) {
              c.parentNode = this;
              this.children.push(c);
            }
            return ch;
          }
          if (ch.parentNode) ch.parentNode.children = ch.parentNode.children.filter((x) => x !== ch);
          ch.parentNode = this;
          this.children.push(ch);
          return ch;
        },
        append(...items) {
          items.forEach((x) => this.appendChild(x));
        },
        replaceChildren(...items) {
          this.children.forEach((c) => {
            c.parentNode = null;
          });
          this.children = [];
          items.forEach((x) => this.appendChild(x));
        },
        remove() {
          if (this.parentNode) {
            this.parentNode.children = this.parentNode.children.filter((x) => x !== this);
            this.parentNode = null;
          }
        },
        contains(target) {
          if (target === this) return true;
          return this.children.some((c) => c.contains?.(target));
        },
        querySelectorAll(sel) {
          const wantCls = sel.startsWith(".") ? sel.slice(1) : "";
          const out = [];
          const walk = (n) => {
            if (wantCls && n.classList?.contains?.(wantCls)) out.push(n);
            (n.children || []).forEach(walk);
          };
          walk(this);
          return out;
        },
        querySelector(sel) {
          return this.querySelectorAll(sel)[0] || null;
        },
        getBoundingClientRect() {
          return { left: 260, top: 10, right: 360, bottom: 44, width: 100, height: 34 };
        },
        addEventListener(ev, fn) {
          (this.listeners[ev] ||= []).push(fn);
        },
        removeEventListener(ev, fn) {
          if (this.listeners[ev]) this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn);
        },
        dispatch(ev, payload = {}) {
          (this.listeners[ev] || []).forEach((fn) =>
            fn({ target: this, stopPropagation() {}, preventDefault() {}, ...payload })
          );
        },
        focus() {},
      };
    };
    const prevDoc = globalThis.document;
    const prevWin = globalThis.window;
    const prevNode = globalThis.Node;
    const body = makeDomNode("body");
    globalThis.Node = class MockNode {};
    globalThis.document = {
      body,
      activeElement: body,
      documentElement: { clientWidth: 390, clientHeight: 844 },
      createElement: (t) => makeDomNode(t),
      createElementNS: (_ns, t) => makeDomNode(t),
      createDocumentFragment: () => makeDomNode("#FRAGMENT"),
      addEventListener: (ev, fn) => {
        (docListeners[ev] ||= []).push(fn);
      },
      removeEventListener: (ev, fn) => {
        if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
      },
    };
    globalThis.window = {
      innerWidth: 390,
      innerHeight: 844,
      addEventListener: (ev, fn) => {
        (winListeners[ev] ||= []).push(fn);
      },
      removeEventListener: (ev, fn) => {
        if (winListeners[ev]) winListeners[ev] = winListeners[ev].filter((f) => f !== fn);
      },
    };
    try {
      const ddUrl = `${pathToFileURL(path.join(ROOT, "public/ui_dropdown.js")).href}?test_onopenchange=mobile_env_1`;
      const { createDropdown } = await import(ddUrl);
      const host = makeDomNode("div");
      body.appendChild(host);
      const events = [];
      const dd = createDropdown(host, {
        staticLabel: "Share",
        actionMenu: true,
        options: [{ value: "p2p", label: "Live Preview" }],
        onOpenChange: (isOpen) => events.push(isOpen),
      });

      dd.open();
      assert.deepEqual(events, [true], "open() must fire onOpenChange(true)");
      dd.close();
      dd.close();
      assert.deepEqual(events, [true, false], "close() must fire onOpenChange(false) exactly once");

      // Escape dismiss
      dd.open();
      let escPrevented = 0;
      let escStopped = 0;
      (docListeners.keydown || []).forEach((fn) =>
        fn({
          key: "Escape",
          preventDefault: () => {
            escPrevented += 1;
          },
          stopPropagation: () => {
            escStopped += 1;
          },
        })
      );
      assert.deepEqual(events, [true, false, true, false], "Escape must trigger onOpenChange(false)");
      assert.equal(escPrevented, 1, "Escape must call preventDefault() when closing an open dropdown");
      assert.equal(escStopped, 1, "Escape must call stopPropagation() when closing an open dropdown");
      (docListeners.keydown || []).forEach((fn) =>
        fn({
          key: "Escape",
          preventDefault: () => {
            escPrevented += 1;
          },
          stopPropagation: () => {
            escStopped += 1;
          },
        })
      );
      assert.equal(escPrevented, 1, "Escape must not call preventDefault() when no dropdown is open");
      assert.equal(escStopped, 1, "Escape must not call stopPropagation() when no dropdown is open");

      // Outside pointerdown dismiss
      dd.open();
      (docListeners.pointerdown || []).forEach((fn) => fn({ target: body }));
      assert.deepEqual(events, [true, false, true, false, true, false], "Outside pointerdown must trigger onOpenChange(false)");

      // Window blur dismiss
      dd.open();
      (winListeners.blur || []).forEach((fn) => fn());
      assert.deepEqual(events, [true, false, true, false, true, false, true, false], "Window blur must trigger onOpenChange(false)");

      // Item click dismiss
      dd.open();
      const item = dd.menu.querySelector(".cdd-item");
      item.dispatch("click");
      assert.deepEqual(
        events,
        [true, false, true, false, true, false, true, false, true, false],
        "Item click must trigger onOpenChange(false)"
      );

      dd.destroy();
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
      if (prevNode === undefined) delete globalThis.Node;
      else globalThis.Node = prevNode;
    }
  }

  // 4. Desktop Hover Quick-QR Popover on Live pills in live_qr_popover.js and live_share_toolbar.js
  for (const token of [
    "const LIVE_QR_HOVER_CLOSE_DELAY_MS = 160;",
    'ctx.win?.matchMedia?.("(hover: hover) and (pointer: fine)")?.matches',
    'pop.id = "live-qr-hover-popover"',
    'titleEl.textContent = "Scan to join Live Preview"',
    'copyBtn.textContent = "Copy link"',
    'copyBtn.textContent = "Copied"',
    'manageBtn.textContent = "Manage"',
    'bindLiveQrHoverTrigger(ctx.$("btn-preview-share-copy"))',
    'bindLiveQrHoverTrigger(ctx.$("btn-p2p-live-pill"))',
    'renderFn(url, { size: 148, fg: "#09090b", bg: "#ffffff" })',
    "doc.body.appendChild(pop)",
  ]) {
    assert.ok(qrPopoverSrc.includes(token), `live_qr_popover.js must include ${token}`);
  }
  assert.ok(shareToolbarSrc.includes('btnP2pLivePill.removeAttribute("title")'), "live_share_toolbar.js must strip hover title on btnP2pLivePill");
  assert.ok(
    shareToolbarSrc.includes('btnPreviewShareCopy.removeAttribute("title")'),
    "live_share_toolbar.js must strip hover title on btnPreviewShareCopy"
  );
  assert.match(
    cssSrc,
    /\.live-qr-hover-popover\s*\{[\s\S]{0,160}position:\s*fixed;[\s\S]{0,80}z-index:\s*190;/,
    "app.css must position #live-qr-hover-popover fixed at z-index 190"
  );
  assert.match(
    cssSrc,
    /\.live-qr-hover-frame\s*\{[\s\S]{0,160}padding:\s*8px;[\s\S]{0,80}border-radius:\s*10px;[\s\S]{0,80}background:\s*#ffffff;/,
    "app.css must frame hover QR code in a white 10px rounded frame"
  );
  assert.ok(
    htmlSrc.includes('id="btn-p2p-live-pill"') &&
      htmlSrc.includes('aria-label="Live Preview sharing active, click to manage"'),
    "ide.html must preserve aria-label on #btn-p2p-live-pill"
  );
  assert.ok(
    htmlSrc.includes('id="btn-preview-share-copy"') && htmlSrc.includes('aria-label="Copy Live Share link"'),
    "ide.html must preserve aria-label on #btn-preview-share-copy"
  );

  // 5. Strict zero XSS sinks & zero banned punctuation across all modified files
  for (const [name, src] of [
    ["ide.html", htmlSrc],
    ["viewer_dom.js", viewerDomSrc],
    ["viewer_polling.js", viewerPollingSrc],
    ["ui_dropdown.js", ddSrc],
    ["mobile_viewport_kbd.js", viewportKbdSrc],
    ["mobile_layout_controller.js", layoutCtrlSrc],
    ["export_actions.js", exportActionsSrc],
    ["live_qr_popover.js", qrPopoverSrc],
    ["live_share_toolbar.js", shareToolbarSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${name} must contain zero XSS sinks`);
  }
  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
});

test("24.15 Env panel 1-tap Copy icons on every row, 16px fallback copy, masked-copy safety, secret zeroing on error, and mobile card layout", async () => {
  const envShellSrc = readRepoFile("public/__phx/ide/ui/env_panel_shell.js");
  const envUiSrc = readRepoFile("public/__phx/ide/ui/env_panel_ui.js");
  const envParseSrc = readRepoFile("public/__phx/ide/ui/env_panel_parse.js");
  const clipSrc = readRepoFile("public/__phx/shared/clipboard_download.js");
  const cssSrc = readIdeStylesCss(ROOT);

  // Hygiene & 16px fallback check
  for (const [label, src] of [
    ["env_panel_shell.js", envShellSrc],
    ["env_panel_ui.js", envUiSrc],
    ["env_panel_parse.js", envParseSrc],
    ["clipboard_download.js", clipSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero XSS sinks`);
    assert.equal(BANNED_PUNCT_RE.test(src), false, `${label} must contain zero banned punctuation`);
  }
  assert.ok(clipSrc.includes('ta.style.fontSize = "16px";'), "clipboard_download.js fallback textarea must use 16px font size");

  // Mobile card layout: actions on key header row + full-width wrapping value on row 2
  assert.match(
    cssSrc,
    /@media\s*\(max-width:\s*560px\)\s*\{[\s\S]{0,220}grid-template-areas:\s*"key actions"\s*"val val";/,
    "app.css must place Env actions beside key and give value full width below <= 560px"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-row,\s*body\.mobile-mode\s+\.env-db-preview\s*\{[\s\S]{0,220}grid-template-areas:\s*"key actions"\s*"val val";/,
    "app.css must place Env actions beside key in body.mobile-mode"
  );
  assert.match(
    cssSrc,
    /\.env-copy-btn\.is-copied\s*\{[\s\S]{0,160}color:\s*#6ee7a8;/,
    "app.css must style copied checkmark state in green"
  );

  // Live functional test of createEnvPanel copy buttons across Effective, DB preview, and Staged custom rows
  const makeEl = (tag, ns = null) => {
    const cls = new Set();
    const attrs = new Map();
    const listeners = new Map();
    let _text = "";
    return {
      tagName: String(tag).toUpperCase(),
      ns,
      children: [],
      parentNode: null,
      dataset: {},
      style: {},
      disabled: false,
      type: "",
      value: "",
      title: "",
      placeholder: "",
      maxLength: 0,
      classList: {
        add: (...names) => names.forEach((n) => n && cls.add(n)),
        remove: (...names) => names.forEach((n) => n && cls.delete(n)),
        contains: (n) => cls.has(n),
        toggle: (n, f) => {
          if (f === undefined) {
            if (cls.has(n)) {
              cls.delete(n);
              return false;
            }
            cls.add(n);
            return true;
          }
          if (f) cls.add(n);
          else cls.delete(n);
          return Boolean(f);
        },
      },
      get className() {
        return Array.from(cls).join(" ");
      },
      set className(v) {
        cls.clear();
        String(v || "")
          .split(/\s+/)
          .filter(Boolean)
          .forEach((p) => cls.add(p));
      },
      get textContent() {
        return _text;
      },
      set textContent(v) {
        _text = String(v ?? "");
      },
      get firstChild() {
        return this.children[0] || null;
      },
      appendChild(ch) {
        if (ch.parentNode) ch.parentNode.removeChild(ch);
        ch.parentNode = this;
        this.children.push(ch);
        return ch;
      },
      removeChild(ch) {
        const i = this.children.indexOf(ch);
        if (i >= 0) {
          this.children.splice(i, 1);
          ch.parentNode = null;
        }
        return ch;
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
      async clickAsync() {
        for (const fn of listeners.get("click") || []) {
          await fn({ target: this, preventDefault() {} });
        }
      },
      focus() {},
      select() {},
      setSelectionRange() {},
    };
  };
  const walk = (n, pred, out = []) => {
    if (pred(n)) out.push(n);
    for (const c of n.children || []) walk(c, pred, out);
    return out;
  };

  const fallbackCopied = [];
  const mockBody = makeEl("body");
  let sawFallbackTextarea16px = false;
  let lastFallbackTextarea = null;
  let throwOnExecCommand = false;
  const mockDoc = {
    body: mockBody,
    createElement: (t) => makeEl(t),
    createElementNS: (ns, t) => makeEl(t, ns),
    execCommand: (cmd) => {
      if (cmd !== "copy") return false;
      const ta = mockBody.children.find((c) => c.tagName === "TEXTAREA");
      if (!ta) return false;
      lastFallbackTextarea = ta;
      if (throwOnExecCommand) throw new Error("Copy failed");
      if (ta.style.fontSize === "16px") sawFallbackTextarea16px = true;
      fallbackCopied.push(ta.value);
      return true;
    },
  };

  const container = makeEl("div");
  const rawDbPath = "/data/databases/sqlite/example_task_board_demo.db";
  const rawDbUrl = "postgres://postgres:s3cr3t_pw@127.0.0.1:5432/demo_dev";
  const rawSecret = "tok_super_secret_99";
  const state = {
    dbInfo: { engine: "postgres", dbName: "demo_dev", postgresRunning: true, canUsePostgres: true },
    effectiveSlot: "blue",
    effectiveEnvEpoch: 1,
    effectiveEnv: {
      DATABASE_URL: rawDbUrl,
      PHX_DB_PATH: rawDbPath,
      CLUSTER_SLOT: "blue",
      API_SECRET: rawSecret,
    },
    cluster: {
      active: true,
      connected: true,
      isController: true,
      clusterId: "cl_copy_test",
      nodeId: "node_ctrl_1",
      role: "control",
      nodes: [{ nodeId: "node_ctrl_1", label: "n1", role: "control", effectiveSlot: "blue", appliedEnvEpoch: 1, stale: false }],
      pgProviders: [{ nodeId: "node_ctrl_1", label: "n1", role: "control", dbName: "demo_dev", isSelf: true }],
      slotEnvConfig: {
        epoch: 1,
        slots: {
          blue: { pgProviderNodeId: "", env: { FEATURE_MODE: "fast", API_SECRET: rawSecret }, stagedEpoch: 1, applyEpoch: 1 },
          green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
        },
      },
    },
  };

  const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const clipboardCopied = [];
  let failClipboard = false;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        writeText: async (text) => {
          if (failClipboard) throw new Error("Denied");
          clipboardCopied.push(text);
        },
      },
    },
  });

  try {
    const panel = createEnvPanel({ containerEl: container, getState: () => state, doc: mockDoc });

    const copyBtns = walk(container, (n) => n.tagName === "BUTTON" && n.classList.contains("env-copy-btn"));
    const ariaLabels = copyBtns.map((b) => b.getAttribute("aria-label"));
    assert.ok(ariaLabels.includes("Copy value for PHX_DB_PATH"), "PHX_DB_PATH must have a 1-tap Copy button");
    assert.ok(ariaLabels.includes("Copy value for CLUSTER_SLOT"), "CLUSTER_SLOT must have a 1-tap Copy button");
    assert.ok(ariaLabels.includes("Copy value for FEATURE_MODE"), "Staged FEATURE_MODE must have a 1-tap Copy button");
    assert.equal(
      ariaLabels.filter((l) => l === "Copy value for DATABASE_URL").length,
      2,
      "Both Effective and Staged preview DATABASE_URL must have Copy buttons"
    );
    assert.equal(
      ariaLabels.filter((l) => l === "Copy value for API_SECRET").length,
      2,
      "Both Effective and Staged API_SECRET must have Copy buttons"
    );

    // 1. Clicking Copy on PHX_DB_PATH copies full raw path and flips icon to green checkmark
    const dbPathCopyBtn = copyBtns.find((b) => b.getAttribute("aria-label") === "Copy value for PHX_DB_PATH");
    await dbPathCopyBtn.clickAsync();
    assert.equal(clipboardCopied.at(-1), rawDbPath);
    assert.equal(dbPathCopyBtn.classList.contains("is-copied"), true, "Copied button must gain .is-copied state");
    assert.equal(dbPathCopyBtn.title, "Copied");

    // 2. Sensitive value stays masked in DOM while clicking Copy copies real raw secret
    assert.equal(walk(container, (n) => n.textContent === rawSecret).length, 0, "Masked secret must NOT leak into DOM text");
    const secretCopyBtn = copyBtns.find((b) => b.getAttribute("aria-label") === "Copy value for API_SECRET");
    await secretCopyBtn.clickAsync();
    assert.equal(clipboardCopied.at(-1), rawSecret, "Copy button on masked secret must copy real raw value");

    // 3. Fallback path uses 16px hidden textarea when navigator.clipboard fails and zeroes ta.value in finally
    failClipboard = true;
    const stagedCopyBtn = copyBtns.find((b) => b.getAttribute("aria-label") === "Copy value for FEATURE_MODE");
    await stagedCopyBtn.clickAsync();
    assert.equal(fallbackCopied.at(-1), "fast", "Fallback execCommand copy must copy raw value");
    assert.equal(sawFallbackTextarea16px, true, "Fallback textarea must use 16px font size to avoid iOS zoom");
    assert.ok(lastFallbackTextarea, "Fallback textarea reference must be observed");
    assert.equal(lastFallbackTextarea.value, "", "Fallback textarea value must be zeroed in finally");
    assert.equal(mockBody.children.length, 0, "Fallback textarea must be cleaned up immediately");

    // 4. Secret value is still zeroed in finally even when execCommand throws
    lastFallbackTextarea = null;
    throwOnExecCommand = true;
    await secretCopyBtn.clickAsync();
    assert.ok(lastFallbackTextarea, "Fallback textarea must still be created before throwing");
    assert.equal(lastFallbackTextarea.value, "", "Fallback textarea secret must be zeroed in finally on error");
    assert.equal(mockBody.children.length, 0, "Fallback textarea must be removed on error");

    // 5. Direct copyTextWithFallback call also zeroes secret on error
    lastFallbackTextarea = null;
    const directRes = await copyTextWithFallback("direct_secret_123", { nav: null, doc: mockDoc });
    assert.equal(directRes, false);
    assert.ok(lastFallbackTextarea);
    assert.equal(lastFallbackTextarea.value, "");
    assert.equal(mockBody.children.length, 0);
    throwOnExecCommand = false;

    panel.destroy();
  } finally {
    if (prevNavDesc) Object.defineProperty(globalThis, "navigator", prevNavDesc);
    else delete globalThis.navigator;
  }
});

test("24.16 UX and security audit fixes for mobile kbd lifecycle, QR popover scrubbing and layering, Env zeroing, and SQL scrollbar sync", async () => {
  const cssSrc = readIdeStylesCss(ROOT);
  const viewportKbdSrc = readRepoFile("public/__phx/ide/ui/mobile_viewport_kbd.js");
  const splitBridgeSrc = readRepoFile("public/__phx/ide/ui/mobile_split_bridge.js");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const vmTeardownSrc = readRepoFile("public/__phx/ide/vm/vm_teardown.js");
  const qrPopoverSrc = readRepoFile("public/__phx/ide/share/live_qr_popover.js");
  const shareToolbarSrc = readRepoFile("public/__phx/ide/share/live_share_toolbar.js");
  const shareRenderSrc = readRepoFile("public/__phx/ide/share/live_share_render.js");
  const chromeSrc = readRepoFile("public/__phx/ide/ui/workstation_chrome.js");
  const modalsSrc = readRepoFile("public/__phx/ide/ui/workstation_modals.js");
  const trustPolicySrc = readRepoFile("public/__phx/ide/import/trust_policy_controller.js");
  const clusterBridgeSrc = readRepoFile("public/__phx/ide/share/cluster_console_bridge.js");
  const clipSrc = readRepoFile("public/__phx/shared/clipboard_download.js");
  const viewerPollingSrc = readRepoFile("public/__phx/ide/db/viewer_polling.js");
  const viewerUiSrc = readRepoFile("public/__phx/ide/db/viewer_ui.js");

  // 1. HIGH-1 + MEDIUM-3 mobile-kbd-open lifecycle and pointer media query
  const coarseFn = viewportKbdSrc.match(/function isCoarseTouchDevice\(\)\s*\{[\s\S]{0,420}\n\s*\}/);
  assert.ok(coarseFn, "isCoarseTouchDevice must exist in mobile_viewport_kbd.js");
  assert.ok(
    coarseFn[0].includes('"(hover: none) and (pointer: coarse)"'),
    "isCoarseTouchDevice must check (hover: none) and (pointer: coarse)"
  );
  assert.equal(coarseFn[0].includes("any-pointer: coarse"), false, "isCoarseTouchDevice must not use any-pointer coarse");
  assert.match(
    viewportKbdSrc,
    /function isTextEditableElement\(el\)\s*\{[\s\S]{0,120}Boolean\(el\.isConnected\)/,
    "isTextEditableElement must verify Boolean(el.isConnected)"
  );
  for (const token of [
    "let mobileKbdSawShrink = false;",
    "let mobileKbdDismissedWhileFocused = false;",
    "function clearMobileKbdFocusState()",
    "const activeEditable = isTextEditableElement(doc?.activeElement);",
    "if (!mobileFocusOutTimer) {",
    "mobileTextInputFocused = activeEditable;",
    "activeEditable || (Boolean(mobileFocusOutTimer) && mobileTextInputFocused)",
    "mobileKbdSawShrink = true;",
    "mobileKbdDismissedWhileFocused = true;",
    "(isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused) || viewportShrunk;",
  ]) {
    assert.ok(viewportKbdSrc.includes(token), `mobile_viewport_kbd.js must include ${token}`);
  }
  assert.match(
    splitBridgeSrc,
    /function showMobilePanel\(panelId, opts = \{\}\)\s*\{[\s\S]{0,160}clearMobileKbdFocusState\(\);[\s\S]{0,900}handleMobileViewportResize\(\);/,
    "showMobilePanel must clear mobile kbd focus state and re-run handleMobileViewportResize"
  );
  assert.match(
    splitBridgeSrc,
    /if \(mode === "desktop"\)\s*\{\s*clearMobileKbdFocusState\(\);/,
    "applyMobileLayoutMode desktop branch must call clearMobileKbdFocusState"
  );
  assert.match(
    viewportKbdSrc,
    /win\?\.addEventListener\("blur",\s*\(\)\s*=>\s*\{\s*clearMobileKbdFocusState\(\);[\s\S]{0,120}handleMobileViewportResize\(\);/,
    "window blur handler must clear mobile kbd focus state and re-run handleMobileViewportResize"
  );
  assert.match(
    vmTeardownSrc,
    /ctx\.doc\?\.addEventListener\("visibilitychange",\s*\(\)\s*=>\s*\{\s*ctx\.actions\.clearMobileKbdFocusState\?\.\(\);[\s\S]{0,140}ctx\.actions\.handleMobileViewportResize\?\.\(\);/,
    "visibilitychange handler must clear mobile kbd focus state and re-run handleMobileViewportResize"
  );

  // 2. HIGH-2 clear stale Share URL and QR SVG when Live Share stops
  assert.match(
    qrPopoverSrc,
    /function hideLiveQrHoverPopover\(\{\s*clearContent = false\s*\} = \{\}\)\s*\{[\s\S]{0,520}if \(clearContent\)\s*\{[\s\S]{0,220}liveQrHoverRenderedUrl = null;[\s\S]{0,120}liveQrHoverUrlEl\.textContent = "";[\s\S]{0,120}liveQrHoverUrlEl\.removeAttribute\("title"\);[\s\S]{0,120}setLiveQrHoverPlaceholder\("Not sharing"\);/,
    "hideLiveQrHoverPopover must clear rendered URL, textContent, title, and QR frame when clearContent is true"
  );
  assert.match(
    shareToolbarSrc,
    /function stopP2pShare\([\s\S]{0,220}hideLiveQrHoverPopover\?\.\(\{\s*clearContent:\s*true\s*\}\);/,
    "stopP2pShare must call hideLiveQrHoverPopover({ clearContent: true })"
  );
  assert.match(
    qrPopoverSrc,
    /function syncLiveQrHoverForShareState[\s\S]{0,160}if \(state !== "live" \|\| !liveUrl\)\s*\{\s*hideLiveQrHoverPopover\(\{\s*clearContent:\s*true\s*\}\);/,
    "syncLiveQrHoverForShareState must clear QR hover content whenever share is not live"
  );
  assert.match(
    shareRenderSrc,
    /syncLiveQrHoverForShareState\(\{\s*state,\s*liveUrl,\s*modalOpen\s*\}\);[\s\S]{0,160}else if \(state !== "live" \|\| !liveUrl\)\s*\{\s*ctx\.actions\.hideLiveQrHoverPopover\?\.\(\{\s*clearContent:\s*true\s*\}\);/,
    "renderP2pShareUi must clear QR hover content whenever share is not live"
  );

  // 3. MEDIUM-4 live-qr-hover-popover never floats over modals
  const modalZ = /\.modal\s*\{[^}]*z-index:\s*(\d+);/.exec(cssSrc);
  const qrPopZ = /\.live-qr-hover-popover\s*\{[^}]*z-index:\s*(\d+);/.exec(cssSrc);
  const machinePopZ = /\.machine-popover\s*\{[^}]*z-index:\s*(\d+);/.exec(cssSrc);
  assert.ok(modalZ && qrPopZ && machinePopZ, "modal, live-qr-hover-popover, and machine-popover must declare z-index");
  assert.equal(Number(qrPopZ[1]), 190, ".live-qr-hover-popover z-index must be 190");
  assert.ok(
    Number(qrPopZ[1]) < Number(modalZ[1]) && Number(qrPopZ[1]) > Number(machinePopZ[1]),
    ".live-qr-hover-popover z-index must sit strictly below .modal and above .machine-popover"
  );
  assert.match(
    chromeSrc,
    /hideLiveQrHoverPopover\?\.\(\);[\s\S]{0,120}mountModal\?\.classList\.remove\("hidden"\);/,
    "workstation_chrome.js must dismiss live QR popover before opening mountModal"
  );
  assert.match(
    modalsSrc,
    /function openMountModal\([\s\S]{0,520}hideLiveQrHoverPopover\?\.\(\);[\s\S]{0,120}mountModal\?\.classList\.remove\("hidden"\);/,
    "workstation_modals.js openMountModal must dismiss live QR popover"
  );
  assert.match(
    modalsSrc,
    /function openCdpModal\([\s\S]{0,240}hideLiveQrHoverPopover\?\.\(\);[\s\S]{0,120}cdpModal\?\.classList\.remove\("hidden"\);/,
    "workstation_modals.js openCdpModal must dismiss live QR popover"
  );
  assert.match(
    trustPolicySrc,
    /hideLiveQrHoverPopover\?\.\(\);[\s\S]{0,120}untrustedImportModal\?\.classList\.remove\("hidden"\);/,
    "trust_policy_controller.js must dismiss live QR popover before untrustedImportModal"
  );
  assert.match(
    trustPolicySrc,
    /hideLiveQrHoverPopover\?\.\(\);[\s\S]{0,120}importModal\?\.classList\.remove\("hidden"\);/,
    "trust_policy_controller.js must dismiss live QR popover before importModal"
  );
  assert.match(
    clusterBridgeSrc,
    /hideLiveQrHoverPopover\?\.\(\);\s*suite\.console\?\.open\(\);/,
    "cluster_console_bridge.js must dismiss live QR popover before opening cluster console"
  );
  assert.match(
    clusterBridgeSrc,
    /hideLiveQrHoverPopover\?\.\(\);\s*ctx\.state\.clusterJoinDialogInstance\?\.show\(\{\}\);/,
    "cluster_console_bridge.js must dismiss live QR popover before invalid cluster join dialog"
  );
  assert.match(
    clusterBridgeSrc,
    /hideLiveQrHoverPopover\?\.\(\);\s*ctx\.state\.clusterJoinDialogInstance\?\.show\(\{[\s\S]{0,120}clusterId:/,
    "cluster_console_bridge.js must dismiss live QR popover before valid cluster join dialog"
  );

  // 4. MEDIUM-5 do not dismiss live QR popover on unrelated pane auto-scrolls
  assert.match(
    qrPopoverSrc,
    /onWinScroll[\s\S]{0,360}t === doc \|\|\s*t === win \|\|\s*\(liveQrHoverAnchorEl && isNode && typeof t\.contains === "function" && t\.contains\(liveQrHoverAnchorEl\)\)[\s\S]{0,80}hideLiveQrHoverPopover\(\);/,
    "QR hover capture scroll listener must only dismiss on document, window, or anchor ancestor scroll"
  );

  // 5. MEDIUM-6 clipboard_download.js unconditionally zeroes hidden textarea secret in finally
  assert.match(
    clipSrc,
    /finally\s*\{\s*if \(ta\)\s*\{\s*try\s*\{\s*ta\.value = "";\s*\}\s*catch\s*\{\}[\s\S]{0,120}if \(ta\.parentNode\)\s*\{[\s\S]{0,80}ta\.parentNode\.removeChild\(ta\);/,
    "clipboard_download.js copyTextWithFallback must unconditionally zero ta.value in finally before removing ta"
  );

  // 6. MEDIUM-7 SQL highlight scrollbar width parity + blur + setVisible(true) resync
  assert.ok(viewerPollingSrc.includes('dom.sqlInput.addEventListener("blur", scheduleSqlScrollSync);'), "viewer_polling.js must bind blur listener for SQL scroll sync");
  assert.match(
    viewerPollingSrc,
    /function syncSqlScroll\(\)\s*\{[\s\S]{0,280}offsetW - clientW > 0[\s\S]{0,120}sqlHighlightPre\.style\.width = `\$\{clientW\}px`;/,
    "syncSqlScroll must sync sqlHighlightPre width to sqlInput.clientWidth when classic scrollbar is present"
  );
  assert.match(
    viewerUiSrc,
    /setVisible\(bool\)\s*\{[\s\S]{0,260}if \(next && state\.mode === "sql"\)\s*sqlScroll\.scheduleSqlScrollSync\(\);/,
    "setVisible(true) must call scheduleSqlScrollSync when in sql mode"
  );

  // Functional DOM test for db_viewer.js scrollbar width parity, blur, and setVisible(true)
  {
    const mkNode = (tag) => {
      const cls = new Set();
      return {
        tagName: tag.toUpperCase(),
        children: [],
        attrs: {},
        dataset: {},
        listeners: {},
        style: {},
        textContent: "",
        value: "",
        title: "",
        disabled: false,
        isConnected: true,
        scrollTop: 0,
        scrollLeft: 0,
        clientWidth: 320,
        offsetWidth: 320,
        classList: {
          add: (...c) => c.forEach((x) => cls.add(x)),
          remove: (...c) => c.forEach((x) => cls.delete(x)),
          toggle: (c, f) => {
            if (f === undefined) {
              if (cls.has(c)) cls.delete(c);
              else cls.add(c);
            } else if (f) cls.add(c);
            else cls.delete(c);
          },
          contains: (c) => cls.has(c),
        },
        get className() {
          return Array.from(cls).join(" ");
        },
        set className(v) {
          cls.clear();
          String(v || "")
            .split(/\s+/)
            .filter(Boolean)
            .forEach((x) => cls.add(x));
        },
        setAttribute(k, v) {
          this.attrs[k] = String(v);
        },
        getAttribute(k) {
          return this.attrs[k] ?? null;
        },
        append(...items) {
          for (const it of items) {
            if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
            else if (it !== undefined && it !== null) this.children.push(it);
          }
        },
        replaceChildren(...items) {
          this.children = [];
          this.append(...items);
        },
        addEventListener(ev, fn) {
          (this.listeners[ev] ||= []).push(fn);
        },
        dispatch(ev) {
          (this.listeners[ev] || []).forEach((fn) => fn({ target: this, preventDefault() {} }));
        },
        closest() {
          return null;
        },
        focus() {},
      };
    };
    const findByClass = (rootNode, clsName) => {
      if (!rootNode || typeof rootNode !== "object") return null;
      if (rootNode.classList?.contains?.(clsName)) return rootNode;
      for (const ch of rootNode.children || []) {
        const hit = findByClass(ch, clsName);
        if (hit) return hit;
      }
      return null;
    };
    const findAll = (rootNode, pred, out = []) => {
      if (!rootNode || typeof rootNode !== "object") return out;
      if (pred(rootNode)) out.push(rootNode);
      for (const ch of rootNode.children || []) findAll(ch, pred, out);
      return out;
    };
    const prevDoc = globalThis.document;
    globalThis.document = {
      visibilityState: "visible",
      createElement: (tag) => mkNode(tag),
      createElementNS: (_ns, tag) => mkNode(tag),
      createDocumentFragment: () => mkNode("#FRAGMENT"),
      createTextNode: (t) => {
        const n = mkNode("#TEXT");
        n.textContent = String(t);
        return n;
      },
      addEventListener() {},
      removeEventListener() {},
    };
    try {
      const mount = mkNode("div");
      const viewer = createDatabaseViewer(mount, {
        fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }),
      });
      const sqlInput = findByClass(mount, "dbv-sql-input");
      const sqlHighlight = findByClass(mount, "dbv-sql-highlight");
      const sqlModeTab = findAll(
        mount,
        (n) => n.tagName === "BUTTON" && n.getAttribute("role") === "tab" && n.textContent === "SQL"
      )[0];
      assert.ok(sqlInput && sqlHighlight && sqlModeTab, "SQL mode tab and editor nodes must exist");

      // Classic 15px scrollbar width parity
      sqlInput.offsetWidth = 320;
      sqlInput.clientWidth = 305;
      sqlInput.scrollTop = 24;
      sqlInput.dispatch("scroll");
      assert.equal(sqlHighlight.style.width, "305px", "Classic scrollbar must constrain highlight width to clientWidth");
      assert.equal(sqlHighlight.scrollTop, 24);

      // Scrollbar disappears -> width clears back to empty string
      sqlInput.clientWidth = 320;
      sqlInput.scrollTop = 60;
      sqlInput.dispatch("blur");
      assert.equal(sqlHighlight.style.width, "", "Overlay or absent scrollbar must clear explicit highlight width");
      assert.equal(sqlHighlight.scrollTop, 60, "Blur event must resync highlight scrollTop");

      // Switch to SQL mode, hide and re-show -> setVisible(true) resyncs scroll and width
      sqlModeTab.dispatch("click");
      viewer.setVisible(false);
      sqlInput.offsetWidth = 340;
      sqlInput.clientWidth = 326;
      sqlInput.scrollTop = 88;
      viewer.setVisible(true);
      assert.equal(sqlHighlight.style.width, "326px", "setVisible(true) in sql mode must resync scrollbar width");
      assert.equal(sqlHighlight.scrollTop, 88, "setVisible(true) in sql mode must resync scrollTop");

      viewer.destroy();
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
    }
  }

  // 7. LOW-8 Escape dismisses live QR popover before exiting stage-fullscreen or maximized panel
  const escPopoverIdx = modalsSrc.indexOf("if (ctx.state.liveQrHoverOpen) {");
  const escFullscreenIdx = modalsSrc.indexOf('doc?.body?.classList?.contains("stage-fullscreen")');
  assert.ok(
    escPopoverIdx > 0 && escFullscreenIdx > 0,
    "Primary Escape handler in workstation_modals.js must include both liveQrHoverOpen and stage-fullscreen checks"
  );
  assert.ok(
    escPopoverIdx < escFullscreenIdx,
    "Escape must dismiss liveQrHoverOpen before exiting stage-fullscreen or maximized panel"
  );

  // 8. LOW-9 mobile sheet openers close any open dropdowns via closeOtherMobileOverlays
  assert.match(
    layoutCtrlSrc,
    /function closeOtherMobileOverlays\(except\)\s*\{\s*closeAllDropdowns\(\);/,
    "closeOtherMobileOverlays must call closeAllDropdowns()"
  );
  for (const fnName of [
    "setMobileExplorerOpen",
    "setMobileToolsSheetOpen",
    "setMobileMenuSheetOpen",
    "setMobilePanePickerOpen",
    "setMobileAiOptionsSheetOpen",
  ]) {
    const fnMatch = layoutCtrlSrc.match(
      new RegExp(`function ${fnName}\\([^)]*\\)\\s*\\{[\\s\\S]{0,240}if \\(next\\)\\s*\\{[\\s\\S]{0,160}closeOtherMobileOverlays\\(`)
    );
    assert.ok(fnMatch, `${fnName} must close dropdowns via closeOtherMobileOverlays() inside if (next)`);
  }

  // 9. Balanced CSS braces and strict hygiene checks
  assertBalancedBraces(cssSrc, "app.css");
  for (const [name, src] of [
    ["mobile_viewport_kbd.js", viewportKbdSrc],
    ["mobile_split_bridge.js", splitBridgeSrc],
    ["mobile_layout_controller.js", layoutCtrlSrc],
    ["live_qr_popover.js", qrPopoverSrc],
    ["clipboard_download.js", clipSrc],
    ["viewer_polling.js", viewerPollingSrc],
    ["viewer_ui.js", viewerUiSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${name} must contain zero XSS sinks`);
  }
});

test("25.3 db_controls.js, preview_nav_controller.js, post_boot_hydrate.js, and db_viewer.js gate DB polling on opfsWorkspaceInitSettled, handle boot failures, avoid duplicate RPCs, and track previewInitialLoadGen", async () => {
  // 1. Live createDatabaseViewer verification while waiting hidden vs becoming visible and offline transition
  const mkNode = (tag) => {
    const cls = new Set();
    const attrs = new Map();
    return {
      tagName: tag.toUpperCase(),
      isConnected: true,
      children: [],
      listeners: {},
      style: {},
      dataset: {},
      textContent: "",
      value: "",
      disabled: false,
      className: "",
      classList: {
        add: (...names) => names.forEach((n) => cls.add(n)),
        remove: (...names) => names.forEach((n) => cls.delete(n)),
        toggle: (n, f) => {
          const on = f === undefined ? !cls.has(n) : Boolean(f);
          if (on) cls.add(n);
          else cls.delete(n);
          return on;
        },
        contains: (n) => cls.has(n),
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      append(...items) {
        for (const it of items) {
          if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
          else if (it !== undefined && it !== null) this.children.push(it);
        }
      },
      replaceChildren(...items) {
        this.children = [];
        this.append(...items);
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        const list = this.listeners[ev];
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      },
      closest() {
        return null;
      },
      focus() {},
    };
  };
  const prevDoc = globalThis.document;
  globalThis.document = {
    visibilityState: "visible",
    createElement: (tag) => mkNode(tag),
    createElementNS: (_ns, tag) => mkNode(tag),
    createDocumentFragment: () => mkNode("#FRAGMENT"),
    createTextNode: (t) => {
      const n = mkNode("#TEXT");
      n.textContent = String(t);
      return n;
    },
    addEventListener() {},
    removeEventListener() {},
  };
  let rpcCalls = 0;
  try {
    const mount = mkNode("div");
    const viewer = createDatabaseViewer(mount, {
      fetchImpl: async () => {
        rpcCalls += 1;
        return { ok: false, status: 503, headers: new Headers(), text: async () => "" };
      },
    });
    assert.equal(rpcCalls, 0, "Freshly mounted viewer must issue zero RPCs while waiting");
    assert.equal(viewer.getState().status, "loading", "Freshly mounted viewer must start in loading state");

    viewer.setVisible(false);
    assert.equal(rpcCalls, 0, "setVisible(false) must issue zero RPCs while waiting for OPFS init");

    viewer.setVisible(true);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(rpcCalls, 1, "Becoming visible once OPFS init settles or boot fails must issue exactly one overview RPC");
    assert.equal(viewer.getState().visible, true);
    assert.equal(viewer.getState().status, "offline", "503 response after setVisible(true) must transition cleanly to offline");

    viewer.destroy();

    let stuckRpcCalls = 0;
    const stuckMount = mkNode("div");
    const stuckViewer = createDatabaseViewer(stuckMount, {
      fetchImpl: async () => {
        stuckRpcCalls += 1;
        return { ok: false, status: 503, headers: new Headers(), text: async () => "" };
      },
    });
    const wasDbVisible = Boolean(stuckViewer.getState().visible);
    assert.equal(wasDbVisible, true, "Newly constructed viewer defaults to visible before immediate setVisible(false)");
    stuckViewer.setVisible(true);
    if (wasDbVisible) {
      await stuckViewer.refresh();
    }
    assert.equal(stuckRpcCalls, 1, "Fallback refresh when already visible must issue one overview RPC");
    assert.equal(stuckViewer.getState().status, "offline", "Fallback refresh on boot failure must transition viewer to offline");
    stuckViewer.destroy();
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
  }

  // 2. Static and wiring verification of HIGH-2, HIGH-3, MEDIUM-4, and LOW-4 in extracted modules
  const ideCtxSrc = readRepoFile("public/__phx/ide/core/ide_context.js");
  const dbCtrlSrc = readRepoFile("public/__phx/ide/ui/db_controls.js");
  const dockCtrlSrc = readRepoFile("public/__phx/ide/ui/workstation_dock.js");
  const navCtrlSrc = readRepoFile("public/__phx/ide/ui/preview_nav_controller.js");
  const postBootSrc = readRepoFile("public/__phx/ide/vm/post_boot_hydrate.js");
  const bootHelpersSrc = readRepoFile("public/__phx/ide/vm/boot_helpers.js");
  const vmTeardownSrc = readRepoFile("public/__phx/ide/vm/vm_teardown.js");

  // HIGH-2 opfsWorkspaceInitSettled separate from opfsWorkspaceInitDone
  assert.match(
    ideCtxSrc,
    /opfsWorkspaceInitDone:\s*false,\s*opfsWorkspaceInitSettled:\s*false,/,
    "ide_context.js must declare opfsWorkspaceInitSettled separately from opfsWorkspaceInitDone"
  );
  assert.match(
    dbCtrlSrc,
    /const isWaitingOnOpfsInit = \(\) =>\s*\(!state\.vm \|\| !state\.opfsWorkspaceInitSettled\) && getPreviewBootPhase\(\) !== "error";/,
    "db_controls.js must gate waiting state on opfsWorkspaceInitSettled and previewBootPhase !== error"
  );
  assert.match(
    dbCtrlSrc,
    /function scheduleDeferredDatabaseRefresh\(expectedGen = state\.bootGen\)[\s\S]{0,650}await modules\.waitForOpfsWorkspaceReady\(expectedGen\);[\s\S]{0,450}if \(expectedGen !== state\.bootGen \|\| !state\.vm \|\| !state\.opfsWorkspaceInitSettled\) return;[\s\S]{0,250}state\.dock\?\.isPanelVisible\("database"\)[\s\S]{0,220}revealViewerAndMaybeRefresh\(viewer,/,
    "scheduleDeferredDatabaseRefresh must gate on opfsWorkspaceInitSettled instead of opfsWorkspaceInitDone"
  );
  assert.match(
    dbCtrlSrc,
    /async function ensureDatabaseViewerMounted\(triggerRefresh = false\)[\s\S]{0,600}state\.dbViewerInstance = createDatabaseViewer\(panelDatabaseEl, \{[\s\S]{0,300}\}\);\s*state\.dbViewerInstance\.setVisible\(false\);\s*return state\.dbViewerInstance;/,
    "ensureDatabaseViewerMounted must call dbViewerInstance.setVisible(false) immediately after createDatabaseViewer"
  );
  assert.match(
    dbCtrlSrc,
    /async function ensureDatabaseViewerMounted\(triggerRefresh = false\)[\s\S]{0,1200}if \(isWaitingOnOpfsInit\(\)\)[\s\S]{0,220}viewer\.setVisible\(false\);[\s\S]{0,200}scheduleDeferredDatabaseRefresh\(myGen\);/,
    "ensureDatabaseViewerMounted must gate on isWaitingOnOpfsInit()"
  );
  assert.match(
    dbCtrlSrc,
    /function handleDatabasePanelVisibility\(visible\)[\s\S]{0,400}void ensureDatabaseViewerMounted\(false\)[\s\S]{0,360}if \(isWaitingOnOpfsInit\(\)\)[\s\S]{0,180}viewer\.setVisible\(false\);[\s\S]{0,160}scheduleDeferredDatabaseRefresh\(myGen\);/,
    "handleDatabasePanelVisibility must pass false to ensureDatabaseViewerMounted and gate on isWaitingOnOpfsInit()"
  );
  assert.match(
    vmTeardownSrc,
    /ctx\.state\.opfsWorkspaceInitDone = false;\s*ctx\.state\.opfsWorkspaceInitSettled = false;\s*ctx\.state\.previewInitialLoadGen = 0;/,
    "vm_teardown.js must reset opfsWorkspaceInitSettled and previewInitialLoadGen"
  );
  assert.match(
    bootHelpersSrc,
    /ctx\.state\.opfsWorkspaceInitDone = false;\s*ctx\.state\.opfsWorkspaceInitSettled = false;\s*ctx\.state\.previewInitialLoadGen = 0;/,
    "boot_helpers.js must reset opfsWorkspaceInitSettled and previewInitialLoadGen"
  );
  assert.match(
    vmTeardownSrc,
    /ctx\.doc\.visibilityState === "hidden" &&\s*ctx\.state\.vm &&\s*ctx\.state\.opfsWorkspaceInitDone &&\s*ctx\.isPersistentOpfsActive\(\)/,
    "OPFS flush guard must remain strictly gated on opfsWorkspaceInitDone"
  );

  // HIGH-3 opfsWorkspaceTask finally triggers deferred DB refresh, non-Phoenix repo releases loading, bootPreset catch releases loading
  assert.match(
    postBootSrc,
    /\} finally \{\s*if \(isActiveBoot\(myGen, nextVm\)\) ctx\.state\.opfsWorkspaceInitSettled = true;\s*resolveOpfsInitOnly\?\.\(\);[\s\S]{0,400}ctx\.state\.dock\?\.isPanelVisible\("database"\) &&[\s\S]{0,220}ctx\.actions\.scheduleDeferredDatabaseRefresh\?\.\(myGen\);/,
    "hydratePostBootWorkspace finally must set opfsWorkspaceInitSettled before resolveOpfsInitOnly and trigger scheduleDeferredDatabaseRefresh when DB panel is visible"
  );
  assert.match(
    postBootSrc,
    /if \(initRes\?\.isNonPhoenixRepo\) \{[\s\S]{0,900}maybeTriggerDbViewerMount\(myGen, nextVm\);/,
    "isNonPhoenixRepo branch must release visible Database panel from loading state via maybeTriggerDbViewerMount"
  );
  assert.match(
    postBootSrc,
    /function maybeTriggerDbViewerMount\(myGen, nextVm\)[\s\S]{0,360}ctx\.state\.dock\?\.isPanelVisible\("database"\)[\s\S]{0,260}ensureDatabaseViewerMounted\?\.\(true\)/,
    "maybeTriggerDbViewerMount must trigger ensureDatabaseViewerMounted(true) when DB panel is visible"
  );
  assert.match(
    postBootSrc,
    /\} catch \(err\) \{[\s\S]{0,450}logVm\?\.\(`BOOT ERROR[\s\S]{0,220}if \(myGen === ctx\.state\.bootGen && ctx\.state\.dock\?\.isPanelVisible\("database"\) && ctx\.state\.dbViewerInstance\) \{\s*const wasDbVisible = Boolean\(ctx\.state\.dbViewerInstance\.getState\?\.\(\)\.visible\);\s*ctx\.state\.dbViewerInstance\.setVisible\(true\);\s*if \(wasDbVisible\) void ctx\.state\.dbViewerInstance\.refresh\(\);\s*\}/,
    "bootPreset catch must release Database panel via setVisible(true) and refresh when wasDbVisible is already true"
  );

  // LOW-4 no duplicate initial DB RPC from handleDatabasePanelVisibility or onActivate
  assert.match(
    dockCtrlSrc,
    /database:\s*\{[\s\S]{0,320}onActivate:\s*\(\) => \{\s*void ctx\.actions\.ensureDatabaseViewerMounted\?\.\(false\)\?\.catch\(\(\) => \{\}\);\s*\}/,
    "database panel onActivate must pass false to ensureDatabaseViewerMounted to avoid duplicate initial RPC"
  );
  assert.match(
    dbCtrlSrc,
    /function revealViewerAndMaybeRefresh\(viewer,\s*\{\s*refreshIfVisible = false\s*\} = \{\}\)\s*\{\s*const wasVisible = Boolean\(viewer\.getState\?\.\(\)\.visible\);\s*viewer\.setVisible\(true\);\s*if \(!wasVisible\) state\.dbViewerFirstRefreshDone = true;\s*else if \(refreshIfVisible\) \{/,
    "revealViewerAndMaybeRefresh must mark dbViewerFirstRefreshDone when transitioning from hidden to visible"
  );

  // MEDIUM-4 previewInitialLoadGen and self-removing non-blank load listener in refreshStalePlugDebuggerPreviewIfNeeded
  assert.ok(ideCtxSrc.includes("previewInitialLoadGen: 0,"), "ide_context.js must declare previewInitialLoadGen");
  assert.match(
    navCtrlSrc,
    /previewFrame\?\.addEventListener\("load", \(\) => \{[\s\S]{0,260}if \(!ctx\.state\.vm \|\| isPreviewFrameLoadedDocumentBlank\(\)\) return;[\s\S]{0,160}ctx\.state\.previewInitialLoadGen = ctx\.state\.bootGen;/,
    "previewFrame load listener must set previewInitialLoadGen = bootGen on non-blank loads"
  );
  assert.match(
    navCtrlSrc,
    /function refreshStalePlugDebuggerPreviewIfNeeded\(expectedGen, expectedVm\) \{[\s\S]{0,650}ctx\.state\.previewInitialLoadGen !== expectedGen \|\|\s*isPreviewFrameLoadedDocumentBlank\(\) \|\|\s*readyState !== "complete";[\s\S]{0,500}const onPreviewLoad = \(\) => \{[\s\S]{0,260}if \(isPreviewFrameLoadedDocumentBlank\(\)\) \{\s*return;\s*\}\s*previewFrame\.removeEventListener\("load", onPreviewLoad\);/,
    "refreshStalePlugDebuggerPreviewIfNeeded must track previewInitialLoadGen, check readyState !== complete, and ignore about:blank loads with a self-removing listener"
  );
  const refreshFnStart = navCtrlSrc.indexOf("function refreshStalePlugDebuggerPreviewIfNeeded(");
  const refreshFnBody = navCtrlSrc.slice(refreshFnStart, refreshFnStart + 1400);
  assert.equal(
    refreshFnBody.includes("{ once: true }"),
    false,
    "refreshStalePlugDebuggerPreviewIfNeeded must not use { once: true } that can be consumed by about:blank"
  );

  assert.ok(
    postBootSrc.indexOf("ctx.state.currentOpfsInitOnlyPromise = new Promise(") <
      postBootSrc.indexOf("reseedPrePaintEntropy(ctx,"),
    "currentOpfsInitOnlyPromise must be armed immediately on VM commit before the 800ms pre-paint entropy race"
  );
  assert.match(
    navCtrlSrc,
    /function isPreviewShowingPlugDebuggerAction\(frameEl = previewFrame\)[\s\S]{0,350}frameEl\.contentDocument[\s\S]{0,250}form\[action\*="\/__plug__\/debugger\/action"\]/,
    "isPreviewShowingPlugDebuggerAction must safely inspect previewFrame.contentDocument for Plug.Debugger action forms"
  );
  assert.ok(
    bootHelpersSrc.includes("nextVm.__phxPrePaintSecretRotated = prePaintSecretRotated;") &&
      bootHelpersSrc.includes("const lateSecretRotated = Boolean(!nextVm.__phxPrePaintSecretRotated && entropyRes?.secretRotated);"),
    "boot_helpers.js must detect late secret_key_base rotation after pre-paint cap"
  );
  assert.ok(
    postBootSrc.includes("lateSecretRotated") &&
      postBootSrc.includes("ctx.actions.refreshStalePlugDebuggerPreviewIfNeeded?.(myGen, nextVm);"),
    "post_boot_hydrate.js must reload stale Plug.Debugger preview on late secret rotation"
  );

  // 3. Strict hygiene checks across all modified files
  for (const rel of [
    "public/ws_shim.js",
    "public/sw.js",
    "public/app.js",
    "public/__phx/ide/ui/db_controls.js",
    "public/__phx/ide/ui/preview_nav_controller.js",
    "public/__phx/ide/vm/post_boot_hydrate.js",
    "public/__phx/ide/vm/boot_helpers.js",
    "public/__phx/ide/vm/vm_teardown.js",
  ]) {
    const src = readRepoFile(rel);
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${rel} must contain zero forbidden DOM/eval sinks`);
  }
});

test("25.4 Mobile Design System control height tokens, single-row AI composer + options sheet, mobile placeholder, and flush DB underline tabs", () => {
  const htmlSrc = readRepoFile("public/ide.html");
  const cssSrc = readIdeStylesCss(ROOT);
  const dropdownSrc = readRepoFile("public/ui_dropdown.js");
  const aiDropdownsSrc = readRepoFile("public/__phx/ide/ai/ai_dropdowns.js");
  const aiModalSrc = readRepoFile("public/__phx/ide/ai/ai_settings_modal.js");
  const layoutCtrlSrc = readRepoFile("public/__phx/ide/ui/mobile_layout_controller.js");
  const modalsSrc = readRepoFile("public/__phx/ide/ui/workstation_modals.js");
  const shareModalSrc = readRepoFile("public/__phx/ide/share/live_share_modal.js");
  const hexFlySrc = readRepoFile("public/__phx/ide/ui/hex_and_fly_modals.js");
  const clusterBridgeSrc = readRepoFile("public/__phx/ide/share/cluster_console_bridge.js");

  // 1. Centralized Mobile Design System custom property tokens on body.mobile-mode and split overrides
  assert.match(
    cssSrc,
    /body\.mobile-mode\s*\{[\s\S]{0,260}--m-ctrl-bar:\s*34px;[\s\S]{0,80}--m-ctrl-md:\s*30px;[\s\S]{0,80}--m-ctrl-sm:\s*26px;[\s\S]{0,80}--m-ctrl-xs:\s*24px;[\s\S]{0,80}--m-r-ctrl:\s*6px;[\s\S]{0,80}--m-r-md:\s*8px;/,
    "app.css must define centralized Mobile Design System height and radius tokens on body.mobile-mode"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v,\s*body\.mobile-mode-split-h\s*\{\s*--m-ctrl-sm:\s*24px;\s*\}/,
    "app.css must override --m-ctrl-sm to 24px in split modes"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\s+\.preview-addr-bar,\s*body\.mobile-mode-split-h\s+\.preview-addr-bar\s*\{\s*--m-ctrl-bar:\s*28px;\s*\}/,
    "app.css must override --m-ctrl-bar to 28px on split preview address bar"
  );

  // 2. Unified sibling height parity rules for all 4 token tiers
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#export-dropdown\s+\.cdd-trigger,\s*body\.mobile-mode\s+#btn-mobile-more-menu,\s*body\.mobile-mode\s+#btn-p2p-live-pill,[^{]*\{[^}]*height:\s*var\(--m-ctrl-bar\);/,
    "app.css must unify topbar and preview address bar controls under var(--m-ctrl-bar)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-ai-mobile-model,\s*body\.mobile-mode\s+#btn-send-agent,[^{]*\{[^}]*height:\s*var\(--m-ctrl-md\);/,
    "app.css must unify AI composer controls and modal/env primary actions under var(--m-ctrl-md)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-icon-btn,\s*body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-engine-pill,\s*body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-auto-btn,\s*body\.mobile-mode\s+\.dbv-topbar\s+\.dbv-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-sm\);/,
    "app.css must unify DB topbar, SQL toolbar, Logs/AI single headers, Explorer drawer, and Cluster header controls under var(--m-ctrl-sm)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-row-actions\s+\.env-badge,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-pill,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-mini-btn,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-icon-btn,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-reveal-btn,\s*body\.mobile-mode\s+\.env-row-actions\s+\.env-remove-btn,[^{]*\{[^}]*height:\s*var\(--m-ctrl-xs\);/,
    "app.css must unify Env row actions, split pane bars, DB pager, and Cluster node badges under var(--m-ctrl-xs)"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.env-section-head\s+\.env-pill,\s*body\.mobile-mode\s+\.env-section-head\s+\.env-mono-pill\s*\{[\s\S]{0,220}height:\s*22px;/,
    "app.css must size Env section header badges uniformly to 22px"
  );

  // 3. Single-row mobile AI composer + frosted-glass #mobile-ai-options-sheet + safe DOM reparenting
  for (const token of [
    'id="btn-ai-mobile-model"',
    'id="ai-mobile-model-label"',
    'id="mobile-ai-options-sheet"',
    'id="btn-mobile-ai-options-close"',
    'id="mobile-ai-slot-provider"',
    'id="mobile-ai-slot-model"',
    'id="mobile-ai-slot-reasoning"',
    'id="btn-mobile-ai-options-settings"',
    'id="btn-mobile-ai-options-done"',
  ]) {
    assert.ok(htmlSrc.includes(token), `ide.html must include ${token}`);
  }
  assert.match(
    cssSrc,
    /\.mobile-more-btn,\s*\.mobile-explorer-close-btn,\s*\.ai-mobile-model-btn\s*\{\s*display:\s*none;\s*\}/,
    "app.css must keep .ai-mobile-model-btn hidden on desktop"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.composer-footer\s*\{[\s\S]{0,120}flex-wrap:\s*nowrap;[\s\S]{0,120}justify-content:\s*space-between;/,
    "app.css must enforce single-row nowrap layout on mobile .composer-footer"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.composer-pickers\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide inline desktop .composer-pickers on mobile"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-send-agent\s*\{[\s\S]{0,160}width:\s*var\(--m-ctrl-md\);[\s\S]{0,100}padding:\s*0;/,
    "app.css must render mobile #btn-send-agent as a square icon-only button matching --m-ctrl-md"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+#btn-send-agent-label\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide Send label text on mobile"
  );

  assert.ok(aiDropdownsSrc.includes("function syncMobileAiModelTrigger()"), "ai_dropdowns.js must implement syncMobileAiModelTrigger");
  for (const token of [
    "function syncAgentPromptPlaceholder()",
    "function restoreComposerDropdownsToFooter()",
    "function mountComposerDropdownsInMobileSheet()",
    "function setMobileAiOptionsSheetOpen(open)",
    'const AGENT_PROMPT_PLACEHOLDER_MOBILE =\n  "Ask AI to inspect Tidewave or edit picked elements...";',
    'const AGENT_PROMPT_PLACEHOLDER_DESKTOP =\n  "Ask AI to inspect Tidewave or edit picked elements... (Cmd+Enter to send)";',
  ]) {
    assert.ok(layoutCtrlSrc.includes(token), `mobile_layout_controller.js must implement ${token}`);
  }
  assert.match(
    layoutCtrlSrc,
    /function closeMobileSheetsAndDrawer\(\)[\s\S]{0,420}restoreComposerDropdownsToFooter\(\);/,
    "closeMobileSheetsAndDrawer must restore reparented AI dropdown hosts back to .composer-pickers"
  );
  assert.match(
    aiModalSrc,
    /function openAiSettingsModal\([\s\S]{0,220}ctx\.actions\.setMobileAiOptionsSheetOpen\?\.\(false\);/,
    "openAiSettingsModal must close mobile AI options sheet cleanly"
  );

  // 4. Flush borderless underline tabs for mobile .dbv-mode-tabs while preserving desktop pill tabs
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-mode-tabs\s*\{[\s\S]{0,240}height:\s*100%;[\s\S]{0,120}border:\s*none;[\s\S]{0,80}border-radius:\s*0;[\s\S]{0,80}background:\s*transparent;/,
    "app.css must style mobile .dbv-mode-tabs as a borderless flush tab strip"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\s+\.dbv-mode-tab\.is-active,\s*body\.mobile-mode\s+\.dbv-mode-tab\.active\s*\{[\s\S]{0,140}box-shadow:\s*inset 0 -2px 0 var\(--accent\);/,
    "app.css must use a flush bottom accent underline on active mobile .dbv-mode-tab"
  );
  assert.match(
    cssSrc,
    /\.dbv-mode-tabs\s*\{[\s\S]{0,160}border:\s*1px solid var\(--border-subtle\);/,
    "Desktop .dbv-mode-tabs must remain untouched"
  );

  // 5. Audit polishes for env action padding specificity, Escape layering, modal sheet cleanup, and square preview nav buttons
  assert.match(
    cssSrc,
    /@media \(max-width:\s*560px\)[\s\S]*\.env-row-actions \.env-mini-btn\s*\{\s*padding:\s*0 8px;\s*\}\s*\.env-row-actions \.env-icon-btn,\s*\.env-row-actions \.env-reveal-btn,\s*\.env-row-actions \.env-remove-btn\s*\{[\s\S]{0,200}padding:\s*0;\s*\}/,
    "app.css @media (max-width: 560px) must scope .env-row-actions .env-reveal-btn so padding 0 beats .env-row-actions .env-mini-btn"
  );
  assert.match(
    dropdownSrc,
    /if \(ev\.key === "Escape" && openDropdowns\.size > 0\)\s*\{[\s\S]{0,160}ev\.preventDefault\(\);[\s\S]{0,120}ev\.stopPropagation\(\);/,
    "ui_dropdown.js Escape handler must call preventDefault() and stopPropagation() when closing open dropdowns"
  );
  assert.match(
    modalsSrc,
    /if \(ev\.key === "Escape"\)\s*\{\s*if \(ev\.defaultPrevented\) return;/,
    "workstation_modals.js primary Escape handler must early-return when ev.defaultPrevented is true"
  );
  assert.match(
    modalsSrc,
    /function openShortcutsModal\([^)]*\)\s*\{[\s\S]{0,240}closeMobileSheetsAndDrawer\?\.\(\);/,
    "openShortcutsModal must call closeMobileSheetsAndDrawer()"
  );
  assert.match(
    shareModalSrc,
    /function openP2pShareModal\([^)]*\)\s*\{[\s\S]{0,240}closeMobileSheetsAndDrawer\?\.\(\);/,
    "openP2pShareModal must call closeMobileSheetsAndDrawer()"
  );
  assert.match(
    hexFlySrc,
    /function openFlyGraduateModal\([^)]*\)\s*\{[\s\S]{0,240}closeMobileSheetsAndDrawer\?\.\(\);/,
    "openFlyGraduateModal must call closeMobileSheetsAndDrawer()"
  );
  assert.match(
    clusterBridgeSrc,
    /function openClusterConsoleModal\([^)]*\)\s*\{[\s\S]{0,240}closeMobileSheetsAndDrawer\?\.\(\);/,
    "openClusterConsoleModal must call closeMobileSheetsAndDrawer()"
  );
  assert.match(
    modalsSrc,
    /const anyMobileSheetOpen = Boolean\(ctx\.actions\.isAnyMobileSheetOpen\?\.\(\)\);[\s\S]{0,220}!anyModalOpen &&\s*!anyMobileSheetOpen &&[\s\S]{0,300}ev\.key\.toLowerCase\(\) === "j"[\s\S]{0,1600}if \(isAnyOtherModalOpen\(\) \|\| anyMobileSheetOpen\)/,
    "workstation_modals.js keydown handler must block Cmd+J and ? shortcuts while a mobile sheet is open"
  );
  assert.match(
    cssSrc,
    /@media \(max-width:\s*768px\)[\s\S]*\.preview-addr-bar \.preview-nav-btn\s*\{\s*width:\s*var\(--m-ctrl-bar\);\s*min-width:\s*var\(--m-ctrl-bar\);\s*\}/,
    "app.css @media (max-width: 768px) must keep .preview-addr-bar .preview-nav-btn square at var(--m-ctrl-bar)"
  );

  // 6. Hygiene guards across ide.html, app.css, ui_dropdown.js, and extracted modules
  for (const [label, src] of [
    ["ide.html", htmlSrc],
    ["ui_dropdown.js", dropdownSrc],
    ["mobile_layout_controller.js", layoutCtrlSrc],
    ["ai_settings_modal.js", aiModalSrc],
    ["workstation_modals.js", modalsSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${label} must contain zero forbidden DOM sinks`);
  }
  assert.equal(BANNED_PUNCT_RE.test(htmlSrc), false, "ide.html must contain zero banned punctuation");
  assert.equal(BANNED_PUNCT_RE.test(cssSrc), false, "app.css must contain zero banned punctuation");
  assert.equal(BANNED_PUNCT_RE.test(dropdownSrc), false, "ui_dropdown.js must contain zero banned punctuation");
  assertBalancedBraces(cssSrc, "app.css");
});

test("25.6 iOS Safari SQL tab no-autofocus on mobile, visualViewport offsetTop pinning, keyboard-open SQL compaction, applyIosNoAutozoomViewport, and db_viewer.js ResizeObserver cleanup", async () => {
  const viewerPollingSrc = readRepoFile("public/__phx/ide/db/viewer_polling.js");
  const viewerDomSrc = readRepoFile("public/__phx/ide/db/viewer_dom.js");
  const viewerUiSrc = readRepoFile("public/__phx/ide/db/viewer_ui.js");
  const appSrc = readRepoFile("public/app.js");
  const ideCtxSrc = readRepoFile("public/__phx/ide/core/ide_context.js");
  const viewportKbdSrc = readRepoFile("public/__phx/ide/ui/mobile_viewport_kbd.js");
  const cssSrc = readIdeStylesCss(ROOT);
  const dockSrc = readRepoFile("public/dock_layout.js");

  // 0. Live behavioral verification of applyIosNoAutozoomViewport
  {
    const makeMetaDoc = (initialContent) => {
      let content = initialContent;
      const meta = {
        getAttribute: (k) => (k === "content" ? content : null),
        setAttribute: (k, v) => {
          if (k === "content") content = String(v);
        },
      };
      return {
        doc: { querySelector: (sel) => (sel === 'meta[name="viewport"]' ? meta : null) },
        getContent: () => content,
      };
    };

    const iosDoc = makeMetaDoc("width=device-width, initial-scale=1.0, viewport-fit=cover");
    assert.equal(
      applyIosNoAutozoomViewport(iosDoc.doc, { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)" }, {}),
      true
    );
    assert.equal(
      iosDoc.getContent(),
      "width=device-width, initial-scale=1.0, viewport-fit=cover, maximum-scale=1.0"
    );
    assert.equal(iosDoc.getContent().includes("user-scalable"), false);

    // Idempotent if already present
    assert.equal(
      applyIosNoAutozoomViewport(iosDoc.doc, { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)" }, {}),
      true
    );
    assert.equal(iosDoc.getContent().match(/maximum-scale/g).length, 1);

    // iPadOS desktop-mode UA (MacIntel + maxTouchPoints > 1)
    const ipadDoc = makeMetaDoc("width=device-width, initial-scale=1.0");
    assert.equal(
      applyIosNoAutozoomViewport(ipadDoc.doc, { userAgent: "Macintosh", platform: "MacIntel", maxTouchPoints: 5 }, {}),
      true
    );
    assert.ok(ipadDoc.getContent().includes("maximum-scale=1.0"));

    // Non-iOS desktop & Android must stay untouched
    const deskDoc = makeMetaDoc("width=device-width, initial-scale=1.0, viewport-fit=cover");
    assert.equal(
      applyIosNoAutozoomViewport(deskDoc.doc, { userAgent: "Mozilla/5.0 (Linux; Android 14)", platform: "Linux", maxTouchPoints: 5 }, {}),
      false
    );
    assert.equal(deskDoc.getContent(), "width=device-width, initial-scale=1.0, viewport-fit=cover");

    // Legacy MSStream excluded
    const msDoc = makeMetaDoc("width=device-width, initial-scale=1.0");
    assert.equal(
      applyIosNoAutozoomViewport(msDoc.doc, { userAgent: "iPhone" }, { MSStream: true }),
      false
    );
    assert.equal(msDoc.getContent(), "width=device-width, initial-scale=1.0");
  }

  // 1. Live createDatabaseViewer mobile SQL behavior without auto-focus and with .dbv-body scroll alignment
  const mkNode = (tag) => {
    const cls = new Set();
    const attrs = new Map();
    return {
      tagName: tag.toUpperCase(),
      isConnected: true,
      children: [],
      listeners: {},
      style: {},
      dataset: {},
      textContent: "",
      value: "",
      disabled: false,
      className: "",
      scrollTop: 0,
      scrollLeft: 0,
      clientHeight: 160,
      clientWidth: 320,
      offsetWidth: 320,
      focusCalls: 0,
      _rect: { top: 0, bottom: 160, left: 0, right: 320, width: 320, height: 160 },
      classList: {
        add: (...names) => names.forEach((n) => cls.add(n)),
        remove: (...names) => names.forEach((n) => cls.delete(n)),
        toggle: (n, f) => {
          const on = f === undefined ? !cls.has(n) : Boolean(f);
          if (on) cls.add(n);
          else cls.delete(n);
          return on;
        },
        contains: (n) => cls.has(n),
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      append(...items) {
        for (const it of items) {
          if (it && it.tagName === "#FRAGMENT") this.children.push(...it.children);
          else if (it !== undefined && it !== null) this.children.push(it);
        }
      },
      replaceChildren(...items) {
        this.children = [];
        this.append(...items);
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        const list = this.listeners[ev];
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      },
      dispatch(ev) {
        for (const fn of this.listeners[ev] || []) fn({ target: this });
      },
      getBoundingClientRect() {
        return this._rect;
      },
      closest() {
        return null;
      },
      focus() {
        this.focusCalls += 1;
      },
    };
  };
  const findFirst = (rootNode, pred) => {
    if (!rootNode) return null;
    if (pred(rootNode)) return rootNode;
    for (const c of rootNode.children || []) {
      const hit = findFirst(c, pred);
      if (hit) return hit;
    }
    return null;
  };

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevRO = globalThis.ResizeObserver;
  const prevRAF = globalThis.requestAnimationFrame;
  const prevCAF = globalThis.cancelAnimationFrame;
  let coarseMatches = false;
  let winScrollCalls = 0;
  const observedTargets = [];
  let resizeCb = null;
  let resizeDisconnected = false;
  let nextRafId = 0;
  const pendingRafs = new Map();
  const cancelledRafIds = [];
  const bodyNode = mkNode("body");
  globalThis.document = {
    visibilityState: "visible",
    body: bodyNode,
    activeElement: null,
    createElement: (tag) => mkNode(tag),
    createElementNS: (_ns, tag) => mkNode(tag),
    createDocumentFragment: () => mkNode("#FRAGMENT"),
    createTextNode: (t) => {
      const n = mkNode("#TEXT");
      n.textContent = String(t);
      return n;
    },
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.window = {
    matchMedia: (q) => ({ matches: q.includes("pointer: coarse") ? coarseMatches : false }),
    scrollTo: () => {
      winScrollCalls += 1;
    },
  };
  globalThis.ResizeObserver = class {
    constructor(cb) {
      resizeCb = cb;
    }
    observe(target) {
      observedTargets.push(target);
    }
    disconnect() {
      resizeDisconnected = true;
    }
  };
  globalThis.requestAnimationFrame = (cb) => {
    const id = ++nextRafId;
    pendingRafs.set(id, cb);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => {
    cancelledRafIds.push(id);
    pendingRafs.delete(id);
  };

  try {
    const mount = mkNode("div");
    const viewer = createDatabaseViewer(mount, {
      fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }),
    });
    const sqlTabBtn = findFirst(mount, (n) => n.dataset?.mode === "sql");
    const dataTabBtn = findFirst(mount, (n) => n.dataset?.mode === "data");
    const sqlInput = findFirst(mount, (n) => String(n.className).includes("dbv-sql-input"));
    const sqlCodeStage = findFirst(mount, (n) => String(n.className).includes("dbv-sql-code-stage"));
    const dbvBody = findFirst(mount, (n) => String(n.className).includes("dbv-body"));
    const sqlEditorWrap = findFirst(mount, (n) => String(n.className).includes("dbv-sql-editor-wrap"));
    assert.ok(sqlTabBtn && dataTabBtn && sqlInput && sqlCodeStage && dbvBody && sqlEditorWrap, "DB viewer SQL elements must mount");
    assert.ok(observedTargets.includes(sqlCodeStage), "sqlStageResizeObserver must observe sqlCodeStage");
    assert.ok(observedTargets.includes(dbvBody), "sqlStageResizeObserver must observe .dbv-body");

    // 1a. Mobile body.mobile-mode skips sqlInput.focus() on SQL tab tap
    bodyNode.classList.add("mobile-mode");
    coarseMatches = false;
    sqlTabBtn.dispatch("click");
    assert.equal(viewer.getState().mode, "sql", "Clicking SQL tab must switch to sql mode");
    assert.equal(sqlInput.focusCalls, 0, "setMode('sql') must NOT auto-focus sqlInput when body.mobile-mode is active");

    // 1b. Coarse-touch pointer skips sqlInput.focus() even without body.mobile-mode
    dataTabBtn.dispatch("click");
    bodyNode.classList.remove("mobile-mode");
    coarseMatches = true;
    sqlTabBtn.dispatch("click");
    assert.equal(sqlInput.focusCalls, 0, "setMode('sql') must NOT auto-focus sqlInput on coarse-touch devices");

    // 1c. Desktop fine pointer retains sqlInput.focus() on SQL tab tap
    dataTabBtn.dispatch("click");
    coarseMatches = false;
    sqlTabBtn.dispatch("click");
    assert.equal(sqlInput.focusCalls, 1, "setMode('sql') must keep auto-focusing sqlInput on desktop");

    // 1d. Focusing sqlInput on mobile scrolls .dbv-body directly without calling window.scrollTo
    bodyNode.classList.add("mobile-mode");
    dbvBody.scrollTop = 120;
    dbvBody.clientHeight = 140;
    dbvBody._rect = { top: 300, bottom: 440, left: 0, right: 390, width: 390, height: 140 };
    sqlEditorWrap._rect = { top: 220, bottom: 320, left: 0, right: 390, width: 390, height: 100 };
    const focusListenersBefore = (sqlInput.listeners.focus || []).length;
    sqlInput.dispatch("focus");
    assert.equal(dbvBody.scrollTop, 40, "Focusing sqlInput on mobile must scroll .dbv-body to bring .dbv-sql-editor-wrap into view");
    assert.equal(winScrollCalls, 0, "Mobile SQL focus scroll adjustment must NEVER call window.scrollTo");

    // 1e. Repeated mobile focus cancels prior pending sqlFocusRaf before scheduling a new frame
    const firstFocusRafId = nextRafId;
    sqlInput.dispatch("focus");
    const secondFocusRafId = nextRafId;
    assert.ok(secondFocusRafId > firstFocusRafId, "Second mobile focus must schedule a fresh sqlFocusRaf");
    assert.ok(cancelledRafIds.includes(firstFocusRafId), "Second mobile focus must cancel prior pending sqlFocusRaf");

    // 1f. ResizeObserver on .dbv-body re-aligns .dbv-sql-editor-wrap after keyboard shrinks .dbv-body while sqlInput is active
    dbvBody.scrollTop = 0;
    dbvBody.clientHeight = 120;
    dbvBody._rect = { top: 200, bottom: 320, left: 0, right: 390, width: 390, height: 120 };
    sqlEditorWrap._rect = { top: 240, bottom: 340, left: 0, right: 390, width: 390, height: 100 };
    globalThis.document.activeElement = null;
    resizeCb();
    assert.equal(dbvBody.scrollTop, 0, "ResizeObserver must not scroll .dbv-body when sqlInput is not active");
    globalThis.document.activeElement = sqlInput;
    resizeCb();
    assert.equal(dbvBody.scrollTop, 20, "ResizeObserver on .dbv-body must scroll .dbv-sql-editor-wrap and toolbar into view when sqlInput is active");

    // 1g. destroy() cancels pending sqlFocusRaf, removes focus listener, and disconnects ResizeObserver
    viewer.destroy();
    assert.ok(cancelledRafIds.includes(secondFocusRafId), "destroy() must cancel pending sqlFocusRaf");
    assert.equal((sqlInput.listeners.focus || []).length, focusListenersBefore - 1, "destroy() must remove handleSqlMobileFocus listener from sqlInput");
    assert.equal(resizeDisconnected, true, "destroy() must disconnect sqlStageResizeObserver");

    // 1h. destroy() tolerates mock DOM nodes without removeEventListener via optional chaining
    const mountNoRemove = mkNode("div");
    const viewerNoRemove = createDatabaseViewer(mountNoRemove, {
      fetchImpl: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => "" }),
    });
    const sqlInputNoRemove = findFirst(mountNoRemove, (n) => String(n.className).includes("dbv-sql-input"));
    delete sqlInputNoRemove.removeEventListener;
    assert.doesNotThrow(() => viewerNoRemove.destroy(), "destroy() must not throw when sqlInput lacks removeEventListener");
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    if (prevRO === undefined) delete globalThis.ResizeObserver;
    else globalThis.ResizeObserver = prevRO;
    if (prevRAF === undefined) delete globalThis.requestAnimationFrame;
    else globalThis.requestAnimationFrame = prevRAF;
    if (prevCAF === undefined) delete globalThis.cancelAnimationFrame;
    else globalThis.cancelAnimationFrame = prevCAF;
  }

  // 2. viewer_polling.js source assertions for ResizeObserver body observation and sqlFocusRaf cleanup
  assert.ok(viewerPollingSrc.includes("sqlStageResizeObserver.observe(dom.body);"), "viewer_polling.js must observe body in sqlStageResizeObserver");
  assert.match(
    viewerPollingSrc,
    /sqlStageResizeObserver = new globalThis\.ResizeObserver\(\(\) => \{[\s\S]{0,360}document\.activeElement === dom\.sqlInput[\s\S]{0,120}ensureSqlEditorVisible\(\);/,
    "sqlStageResizeObserver callback must call ensureSqlEditorVisible when sqlInput is active on mobile"
  );
  assert.ok(viewerPollingSrc.includes("let sqlFocusRaf = 0;"), "viewer_polling.js must track sqlFocusRaf for cleanup");
  assert.ok(
    viewerPollingSrc.includes('dom.sqlInput.removeEventListener?.("focus", handleSqlMobileFocus);'),
    "viewer_polling.js destroy() must remove handleSqlMobileFocus with optional chaining"
  );

  // 3. app.js + ide_context.js + mobile_viewport_kbd.js startup iOS viewport guard, non-redundant --mobile-vh and --mobile-vv-top pinning, keyboard-dismiss scroll reset, and pinch-zoom cleanup
  assert.ok(appSrc.includes("\napplyIosNoAutozoomViewport();\n"), "app.js must call applyIosNoAutozoomViewport() unconditionally at startup");
  assert.ok(ideCtxSrc.includes("export function applyIosNoAutozoomViewport("), "ide_context.js must export applyIosNoAutozoomViewport");
  assert.match(
    viewportKbdSrc,
    /const wasKbdOpen = Boolean\(doc\?\.body\?\.classList\?\.contains\("mobile-kbd-open"\)\);/,
    "handleMobileViewportResize must track previous mobile-kbd-open state"
  );
  assert.match(
    viewportKbdSrc,
    /if \(\s*mobileActive &&\s*!pinchZoomed &&\s*kbdOpen &&\s*vv &&\s*Number\.isFinite\(vv\.height\) &&\s*vv\.height > 0\s*\)\s*\{[\s\S]{0,220}vv\.offsetTop[\s\S]{0,120}setProperty\("--mobile-vv-top"/,
    "handleMobileViewportResize must set --mobile-vv-top from visualViewport when keyboard is open and not pinch-zoomed"
  );
  const kbdPinBlockMatch = viewportKbdSrc.match(
    /if \(\s*mobileActive &&\s*!pinchZoomed &&\s*kbdOpen &&\s*vv &&\s*Number\.isFinite\(vv\.height\) &&\s*vv\.height > 0\s*\)\s*\{([\s\S]{0,400})\}\s*else\s*\{/
  );
  assert.ok(kbdPinBlockMatch, "handleMobileViewportResize must contain the keyboard-open --mobile-vv-top block");
  assert.equal(
    kbdPinBlockMatch[1].includes('setProperty("--mobile-vh"'),
    false,
    "handleMobileViewportResize must not redundantly double-write --mobile-vh inside the --mobile-vv-top block"
  );
  assert.match(
    viewportKbdSrc,
    /if \(isPinchZoomed\)\s*\{[\s\S]{0,180}removeProperty\("--mobile-vh"\);\s*doc\?\.documentElement\?\.style\.removeProperty\("--mobile-vv-top"\);/,
    "handleMobileViewportResize must remove both --mobile-vh and --mobile-vv-top on pinch zoom"
  );
  assert.match(
    viewportKbdSrc,
    /if \(wasKbdOpen && !kbdOpen && !pinchZoomed\)\s*\{\s*scheduleRaf\(\(\) => \{\s*if \(!doc\?\.body\?\.classList\?\.contains\("mobile-kbd-open"\)\) \{\s*try \{\s*win\.scrollTo\(0, 0\);/,
    "handleMobileViewportResize must reset window scroll cleanly via rAF when mobile keyboard closes"
  );
  assert.ok(
    viewportKbdSrc.includes('win?.visualViewport?.addEventListener("resize", handleMobileViewportResize);') &&
      viewportKbdSrc.includes('win?.visualViewport?.addEventListener("scroll", handleMobileViewportResize);'),
    "mobile_viewport_kbd.js must listen to both visualViewport resize and scroll"
  );

  // 4. app.css fixed viewport pinning, hidden SQL sidebar during mobile-kbd-open, and compact split-v SQL stage
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s*\{\s*position:\s*fixed;\s*top:\s*var\(--mobile-vv-top,\s*0px\);\s*left:\s*0;\s*right:\s*0;\s*width:\s*100%;\s*height:\s*var\(--mobile-vh,\s*100dvh\);\s*\}/,
    "app.css must pin body.mobile-mode.mobile-kbd-open to --mobile-vv-top and --mobile-vh"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode\.mobile-kbd-open\s+\.dbv-root\[data-mode="sql"\]\s+\.dbv-sidebar\s*\{\s*display:\s*none;\s*\}/,
    "app.css must hide SQL sidebar while mobile keyboard is open"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\.mobile-kbd-open\s+\.dbv-sql-code-stage\s*\{\s*height:\s*64px;\s*min-height:\s*56px;\s*max-height:\s*76px;\s*\}/,
    "app.css must compact split-v SQL stage to fit above the virtual keyboard"
  );
  assert.match(
    cssSrc,
    /body\.mobile-mode-split-v\.mobile-kbd-open\s+\.dbv-sql-toolbar\s*\{\s*padding:\s*3px 8px;\s*\}/,
    "app.css must compact split-v SQL toolbar padding while mobile keyboard is open"
  );

  // 5. dock_layout.js syncPortals stays relative to hostRect (no window.scrollY dependency)
  assert.equal(/window\.scrollY|scrollY/.test(dockSrc), false, "dock_layout.js must not rely on window.scrollY in syncPortals");

  // 6. Hygiene guards across all touched files
  for (const [name, src] of [
    ["viewer_polling.js", viewerPollingSrc],
    ["viewer_dom.js", viewerDomSrc],
    ["viewer_ui.js", viewerUiSrc],
    ["ide_context.js", ideCtxSrc],
    ["mobile_viewport_kbd.js", viewportKbdSrc],
    ["app.js", appSrc],
  ]) {
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${name} must contain zero XSS sinks`);
    assert.equal(BANNED_PUNCT_RE.test(src), false, `${name} must contain zero banned punctuation`);
  }
  assert.equal(BANNED_PUNCT_RE.test(cssSrc), false, "app.css must contain zero banned punctuation");
  assertBalancedBraces(cssSrc, "app.css");
});
