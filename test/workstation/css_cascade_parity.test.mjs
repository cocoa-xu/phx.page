import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  IDE_ALL_STYLE_FILES,
  IDE_STYLE_FILES,
  readIdeStyleSlice,
  readIdeStylesCss,
} from "../helpers/ide_styles.mjs";
import { createTrustStore } from "../../public/__phx/ide/core/trust_store.js";
import { createTrustControlsUi } from "../../public/__phx/ide/import/trust_controls_ui.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

const EXPECTED_CLEANED_PRE_SPLIT_SHA256 =
  "0593bad0e1f8902b7949f72f9c62495455f85efd0fb8749e820cf6da040a9452";

const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;
const FORBIDDEN_SINK_RE =
  /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b|\beval\s*\(|\bnew\s+Function\s*\(/;

function assertBalancedCssBraces(cssSrc, label) {
  let depth = 0;
  let inComment = false;
  for (let i = 0; i < cssSrc.length; i += 1) {
    if (!inComment && cssSrc[i] === "/" && cssSrc[i + 1] === "*") {
      inComment = true;
      i += 1;
      continue;
    }
    if (inComment && cssSrc[i] === "*" && cssSrc[i + 1] === "/") {
      inComment = false;
      i += 1;
      continue;
    }
    if (inComment) continue;
    if (cssSrc[i] === "{") depth += 1;
    else if (cssSrc[i] === "}") depth -= 1;
    assert.ok(depth >= 0, `${label} must never have an unmatched closing brace`);
  }
  assert.equal(inComment, false, `${label} must not leave an unclosed comment`);
  assert.equal(depth, 0, `${label} braces must be balanced`);
}

function createMockTrustDom() {
  const byId = new Map();
  function makeEl(tag) {
    const attrs = new Map();
    const classes = new Set();
    const listeners = new Map();
    const children = [];
    let idVal = "";
    let classNameVal = "";
    const node = {
      tagName: String(tag).toUpperCase(),
      children,
      textContent: "",
      checked: false,
      disabled: false,
      inert: false,
      type: "",
      name: "",
      value: "",
      htmlFor: "",
      get id() {
        return idVal;
      },
      set id(v) {
        idVal = String(v || "");
        if (idVal) byId.set(idVal, node);
      },
      get className() {
        return classNameVal;
      },
      set className(v) {
        classNameVal = String(v || "");
        classes.clear();
        for (const tok of classNameVal.split(/\s+/).filter(Boolean)) classes.add(tok);
      },
      classList: {
        add: (...cs) => cs.forEach((c) => classes.add(c)),
        remove: (...cs) => cs.forEach((c) => classes.delete(c)),
        contains: (c) => classes.has(c),
        toggle: (c, force) => {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
      },
      setAttribute(k, v) {
        const val = String(v);
        attrs.set(k, val);
        if (k === "id") node.id = val;
        if (k === "class") node.className = val;
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      hasAttribute(k) {
        return attrs.has(k);
      },
      addEventListener(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      dispatch(ev) {
        for (const fn of listeners.get(ev) || []) fn({ target: node });
      },
      appendChild(child) {
        children.push(child);
        return child;
      },
      replaceChildren(...items) {
        children.length = 0;
        children.push(...items);
      },
      querySelector(sel) {
        const m = sel.match(/^\[data-trust-card="([^"]+)"\]$/);
        if (!m) return null;
        const queue = [...children];
        while (queue.length > 0) {
          const cur = queue.shift();
          if (cur.getAttribute?.("data-trust-card") === m[1]) return cur;
          if (Array.isArray(cur.children)) queue.push(...cur.children);
        }
        return null;
      },
    };
    return node;
  }

  const doc = {
    createElement: makeEl,
    getElementById: (id) => byId.get(id) || null,
  };

  for (const [modalId, prefix, confirmId] of [
    ["import-modal", "import", "btn-import-confirm"],
    ["untrusted-import-modal", "untrusted", "btn-untrusted-import-confirm"],
  ]) {
    const modal = makeEl("div");
    modal.id = modalId;
    const slot = makeEl("div");
    slot.id = `${prefix}-trust-controls-slot`;
    slot.setAttribute("data-trust-controls", prefix);
    const btn = makeEl("button");
    btn.id = confirmId;
    modal.appendChild(slot);
    modal.appendChild(btn);
  }

  return { doc, byId };
}

function serializeTreeNormalized(node, prefix) {
  const normPrefixed = (val) => {
    const s = String(val);
    return s.startsWith(`${prefix}-`) ? `PREFIX-${s.slice(prefix.length + 1)}` : s;
  };
  const attrs = {};
  for (const key of [
    "id",
    "class",
    "role",
    "aria-label",
    "aria-expanded",
    "aria-controls",
    "aria-hidden",
    "data-trust-card",
    "type",
    "name",
    "value",
    "checked",
    "for",
    "inert",
  ]) {
    if (node.hasAttribute(key)) attrs[key] = normPrefixed(node.getAttribute(key));
  }
  return {
    tag: node.tagName,
    attrs,
    text: node.textContent || "",
    checked: Boolean(node.checked),
    inert: Boolean(node.inert),
    children: node.children.map((c) => serializeTreeNormalized(c, prefix)),
  };
}

test("ide.html loads 00a, 00b, and 01..06 stylesheets in exact cascade order and public/app.css is removed", () => {
  const ideHtml = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  assert.equal(
    fs.existsSync(path.join(ROOT, "public", "app.css")),
    false,
    "public/app.css must be deleted after Phase A split"
  );
  assert.equal(ideHtml.includes('href="/app.css"'), false, "ide.html must not link /app.css");

  const stylesheetHrefs = [
    ...ideHtml.matchAll(/<link\s+rel="stylesheet"\s+href="([^"]+)"\s*\/>/g),
  ].map((m) => m[1]);

  assert.deepEqual(
    stylesheetHrefs,
    IDE_ALL_STYLE_FILES.map((name) => `/__phx/styles/${name}`),
    "ide.html must load 00a, 00b, and 01..06 in exact cascade order"
  );
});

test("each stylesheet 00a, 00b, and 01..06 has balanced braces and zero banned punctuation", () => {
  for (const fileName of IDE_ALL_STYLE_FILES) {
    const src = readIdeStyleSlice(ROOT, fileName);
    assert.ok(src.length > 0, `${fileName} must be non-empty`);
    assertBalancedCssBraces(src, fileName);
    assert.equal(BANNED_PUNCT_RE.test(src), false, `${fileName} must contain zero banned punctuation`);
  }
});

test("concat(01..06) matches cleaned pre-split SHA-256 and preserves @media order and cascade invariants", () => {
  const combined = readIdeStylesCss(ROOT);
  const digest = crypto.createHash("sha256").update(combined, "utf8").digest("hex");
  assert.equal(
    digest,
    EXPECTED_CLEANED_PRE_SPLIT_SHA256,
    "concat(01..06) must be byte-for-byte identical to the cleaned pre-split app.css"
  );

  // Exact @media block ordering preserved across contiguous slices
  const mediaQueries = [...combined.matchAll(/^@media\s+([^{]+)\{/gm)].map((m) => m[1].trim());
  assert.deepEqual(mediaQueries, [
    "(prefers-reduced-motion: reduce)",
    "(prefers-reduced-motion: reduce)",
    "(pointer: coarse)",
    "(prefers-reduced-motion: reduce)",
    "(max-width: 600px)",
    "(max-width: 600px)",
    "(max-width: 600px)",
    "(max-width: 600px)",
    "(max-width: 600px)",
    "(max-width: 560px)",
    "(max-width: 520px)",
    "(max-width: 1024px)",
    "(max-width: 768px)",
    "(max-width: 768px), (pointer: coarse)",
    "(max-width: 768px), (pointer: coarse) and (max-height: 500px)",
    "(hover: none) and (pointer: coarse)",
  ]);

  // Key cascade invariants
  const qrMatch = combined.match(/\.live-qr-hover-popover\s*\{[^}]*z-index:\s*(\d+);/);
  const modalMatch = combined.match(/\.modal\s*\{[^}]*z-index:\s*(\d+);/);
  assert.ok(qrMatch && modalMatch, "Both .live-qr-hover-popover and .modal z-index rules must exist");
  const qrZ = Number(qrMatch[1]);
  const modalZ = Number(modalMatch[1]);
  assert.equal(qrZ, 190);
  assert.ok(qrZ < modalZ, `.live-qr-hover-popover z-index (${qrZ}) must remain below .modal (${modalZ})`);

  assert.match(combined, /:root\s*\{[^}]*--code-font-size:\s*12\.5px;/);
  assert.ok(combined.includes("100dvh"), "Styles must preserve 100dvh viewport rules");
  assert.ok(combined.includes("overscroll-behavior-x: none;"), "Styles must preserve overscroll-behavior-x none");
  assert.ok(combined.includes(".tree-file.has-conflict"), "Styles must preserve .tree-file.has-conflict");
  assert.ok(combined.includes(".dock-tab.has-conflict"), "Styles must preserve .dock-tab.has-conflict");
  assert.ok(combined.includes(".ed-sync-conflict-banner"), "Styles must preserve .ed-sync-conflict-banner");

  // Verified dead rules remain absent
  for (const deadToken of [
    ".cdd-ghost",
    ".fly-footer-sep",
    ".cc-bg-row",
    ".cc-slot-summary",
    ".cc-slot-kicker",
    ".cc-slot-name",
    ".cc-drain-tag",
    ".env-form-row",
    ".editor-zone",
    ".editor-groups",
    ".ed-tabbar",
    ".tree-split-btn",
  ]) {
    assert.equal(combined.includes(deadToken), false, `Dead selector ${deadToken} must remain deleted`);
  }
});

test("deduplicated Trust Controls in ide.html mount identically for import and untrusted with zero XSS sinks", () => {
  const ideHtml = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  const trustUiSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "import", "trust_controls_ui.js"),
    "utf8"
  );

  assert.equal(FORBIDDEN_SINK_RE.test(trustUiSrc), false, "trust_controls_ui.js must contain zero XSS sinks");
  assert.equal(BANNED_PUNCT_RE.test(trustUiSrc), false, "trust_controls_ui.js must contain zero banned punctuation");
  assert.ok(
    trustUiSrc.split("\n").length <= 650,
    "trust_controls_ui.js must stay within the 650-LOC ceiling"
  );

  assert.ok(ideHtml.includes('<div id="import-trust-controls-slot" data-trust-controls="import"></div>'));
  assert.ok(ideHtml.includes('<div id="untrusted-trust-controls-slot" data-trust-controls="untrusted"></div>'));
  assert.equal(ideHtml.includes('class="trust-mode-group"'), false, "ide.html must not contain duplicated trust-mode-group markup");

  const { doc, byId } = createMockTrustDom();
  const trustStore = createTrustStore({
    isDedicatedSandboxOrigin: false,
    configuredPrimaryOrigin: "https://phx.page",
  });
  const ctx = {
    doc,
    win: null,
    $: (id) => byId.get(id) || null,
    stores: {
      runtimeEnv: {
        IS_DEDICATED_SANDBOX_ORIGIN: false,
        CONFIGURED_PRIMARY_ORIGIN: "https://phx.page",
        CURRENT_HOST: "phx.page",
        getCrossOriginSandboxBase: () => "https://sandbox.phx.page",
      },
      trustStore,
    },
    actions: {},
  };

  const ui = createTrustControlsUi(ctx);
  ui.bindTrustControls("import");
  // Idempotent second call must not duplicate DOM children
  ui.bindTrustControls("import");
  // getTrustControlRefs auto-mounts if bindTrustControls was not yet called
  const untrustedRefs = ui.getTrustControlRefs("untrusted");
  ui.bindTrustControls("untrusted");

  const importSlot = byId.get("import-trust-controls-slot");
  const untrustedSlot = byId.get("untrusted-trust-controls-slot");
  assert.equal(importSlot.children.length, 2, "import slot must contain mode group and perms panel");
  assert.equal(untrustedSlot.children.length, 2, "untrusted slot must contain mode group and perms panel");

  const importTree = importSlot.children.map((c) => serializeTreeNormalized(c, "import"));
  const untrustedTree = untrustedSlot.children.map((c) => serializeTreeNormalized(c, "untrusted"));
  assert.deepEqual(
    importTree,
    untrustedTree,
    "import and untrusted Trust Controls trees must be structurally identical modulo prefix"
  );

  // Interactive toggle check expands permissions panel and flips ARIA/inert/CTA
  untrustedRefs.sandboxRadio.checked = false;
  untrustedRefs.trustRadio.checked = true;
  untrustedRefs.trustRadio.dispatch("change");
  assert.equal(untrustedRefs.trustRadio.getAttribute("aria-expanded"), "true");
  assert.equal(untrustedRefs.permsPanel.classList.contains("is-collapsed"), false);
  assert.equal(untrustedRefs.permsPanel.getAttribute("aria-hidden"), "false");
  assert.equal(untrustedRefs.permsPanel.inert, false);
  assert.equal(untrustedRefs.confirmBtn.textContent, "Trust and import");
});

test("21.1 OG image PNG 1200x630 integrity, OpenGraph meta tags, sw.js allowlist, and CORP header", () => {
  const ogPath = path.join(ROOT, "public/og-image.png");
  assert.ok(fs.existsSync(ogPath), "public/og-image.png must exist");
  const ogBuf = fs.readFileSync(ogPath);
  assert.equal(ogBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "public/og-image.png must be a valid PNG");
  assert.equal(ogBuf.readUInt32BE(16), 1200, "og-image.png width must be 1200");
  assert.equal(ogBuf.readUInt32BE(20), 630, "og-image.png height must be 630");

  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  const shareHtml = fs.readFileSync(path.join(ROOT, "public/share.html"), "utf8");
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  const buildDistSrc = fs.readFileSync(path.join(ROOT, "infra/site/build_dist.mjs"), "utf8");

  assert.ok(ideHtml.includes('property="og:image" content="https://phx.page/og-image.png"'));
  assert.ok(ideHtml.includes('name="twitter:card" content="summary_large_image"'));
  assert.ok(shareHtml.includes('property="og:image" content="https://live.phx.page/og-image.png"'));
  assert.ok(shareHtml.includes('name="twitter:card" content="summary_large_image"'));
  assert.ok(swSrc.includes('pathname === "/og-image.png"'));
  assert.ok(buildDistSrc.includes('"og-image.png"'));
  assert.ok(buildDistSrc.includes("Cross-Origin-Resource-Policy: cross-origin"));
});

test("24.2 ide.html has viewport-fit=cover, mobile sheets and tabbar, zero banned punctuation, and zero XSS sinks", () => {
  const htmlSrc = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");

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
  assert.equal(FORBIDDEN_SINK_RE.test(appSrc), false, "app.js must contain zero XSS sinks");
});

test("24.3 split IDE styles preserve 100dvh, safe-area-inset-bottom, unified SQL parity inputs, and bottom-sheet modals", () => {
  const cssSrc = readIdeStylesCss(ROOT);

  assert.ok(cssSrc.includes("100dvh"), "styles must use 100dvh root heights");
  assert.ok(
    cssSrc.includes("calc(52px + env(safe-area-inset-bottom))"),
    "styles must size #mobile-tabbar with safe-area-inset-bottom"
  );
  assert.ok(
    cssSrc.includes("width: min(300px, 84vw)"),
    "styles must style mobile slide-over Explorer drawer width"
  );
  assert.ok(cssSrc.includes("touch-action: pan-x"), "styles must keep horizontally scrollable dock tabs on mobile");

  assert.match(
    cssSrc,
    /\.dbv-sql-input,\s*\.dbv-sql-highlight\s*\{[\s\S]{0,120}font-size:\s*var\(--code-font-size,\s*12\.5px\);[\s\S]{0,60}line-height:\s*1\.5;/,
    "styles must pair BOTH .dbv-sql-input and .dbv-sql-highlight identically on var(--code-font-size, 12.5px) on mobile"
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
    ".cc-form-row",
    ".p2p-knock-toast",
    ".cdd-menu.cdd-menu-portaled",
  ]) {
    assert.ok(cssSrc.includes(selector), `styles must include mobile rules for ${selector}`);
  }
});
