import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  OBSIDIAN_TERMINAL_THEME,
  DEFAULT_TERMINAL_ENV,
  DEFAULT_TERMINAL_ARGS,
  createTerminalSession,
} from "../../public/terminal_panel.js";
import { createPreviewAnnotator } from "../../public/annotator.js";
import {
  KEY_PLACEHOLDER_SAVED,
  KEY_PLACEHOLDER_STAGED,
  createAiSettingsModalView,
} from "../../public/__phx/ide/ai/ai_settings_modal_view.js";
import { readIdeStylesCss } from "../helpers/ide_styles.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;
const DOM_SINK_RE = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;

// ============================================================================
// 1. terminal_panel.js PTY Session Lifecycle & Security
// ============================================================================

test("createTerminalSession manages PTY streaming, resize, exit/restart, rebindVm, and destroy", async () => {
  assert.equal(OBSIDIAN_TERMINAL_THEME.background, "#08080b");
  assert.equal(DEFAULT_TERMINAL_ENV.TERM, "xterm-256color");
  assert.equal(DEFAULT_TERMINAL_ENV.HEX_MIRROR, "http://127.0.0.1:4098/hex");
  assert.equal(DEFAULT_TERMINAL_ENV.HEX_HOME, "/data/hex");
  assert.equal(DEFAULT_TERMINAL_ENV.MIX_HOME, "/data/mix");
  assert.equal(DEFAULT_TERMINAL_ENV.ELIXIR_ERL_OPTIONS, "+fnu");
  assert.equal(
    DEFAULT_TERMINAL_ENV.ERL_COMPILER_OPTIONS,
    "[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]"
  );

  const termOutput = [];
  let dataHandler = null;
  let termDisposed = false;
  let observerDisconnected = false;

  class MockTerminal {
    constructor(opts) {
      this.opts = opts;
      this.cols = 100;
      this.rows = 30;
    }
    loadAddon() {}
    open() {}
    onData(fn) {
      dataHandler = fn;
    }
    write(text) {
      termOutput.push(text);
    }
    clear() {}
    focus() {}
    dispose() {
      termDisposed = true;
    }
  }

  class MockFitAddon {
    fit() {}
  }

  class MockResizeObserver {
    constructor(cb) {
      this.cb = cb;
    }
    observe() {}
    disconnect() {
      observerDisconnected = true;
    }
  }

  const makeEl = () => ({
    style: {},
    className: "",
    clientWidth: 800,
    clientHeight: 400,
    children: [],
    replaceChildren(...nodes) {
      this.children = nodes;
    },
    appendChild(node) {
      this.children.push(node);
    },
    setAttribute() {},
    getAttribute() {
      return null;
    },
    addEventListener() {},
    remove() {},
  });

  const mockWin = {
    Terminal: MockTerminal,
    FitAddon: { FitAddon: MockFitAddon },
    ResizeObserver: MockResizeObserver,
    requestAnimationFrame: (cb) => {
      cb();
      return 1;
    },
    cancelAnimationFrame: () => {},
  };

  const mockDoc = {
    defaultView: mockWin,
    head: makeEl(),
    documentElement: makeEl(),
    createElement: () => makeEl(),
    querySelector: () => ({ getAttribute: () => "/vendor/xterm.min.css" }),
    querySelectorAll: () => [],
  };

  const mountEl = makeEl();
  mountEl.ownerDocument = mockDoc;

  const spawnCalls = [];
  const writtenInputs = [];
  const resizes = [];
  let closedCount = 0;

  let streamCtrl = null;
  let resolveEnded = null;

  const makeMockVm = () => ({
    async spawn(cmd, args, opts) {
      spawnCalls.push({ cmd, args, opts });
      const output = new ReadableStream({
        start(c) {
          streamCtrl = c;
        },
      });
      const ended = new Promise((r) => {
        resolveEnded = r;
      });
      return {
        pid: 42,
        output,
        ended,
        exitCode: null,
        async write(data) {
          writtenInputs.push(data);
        },
        resize(cols, rows) {
          resizes.push({ cols, rows });
        },
        kill() {},
        async close() {
          closedCount += 1;
        },
      };
    },
  });

  let activeVm = makeMockVm();
  const statuses = [];
  const exits = [];

  const session = createTerminalSession(mountEl, {
    id: "term-1",
    getVm: () => activeVm,
    onStatus: (s) => statuses.push(s),
    onExit: (e) => exits.push(e),
    cwd: "/workspace/app",
  });

  const ok = await session.ready;
  assert.equal(ok, true);
  assert.equal(spawnCalls.length, 1);
  assert.equal(spawnCalls[0].cmd, "/bin/bash");
  assert.deepEqual(spawnCalls[0].args, [...DEFAULT_TERMINAL_ARGS]);
  assert.equal(spawnCalls[0].args[0], "-c");
  assert.ok(spawnCalls[0].args[1].includes("/tmp/phx_env.sh"));
  assert.ok(spawnCalls[0].args[1].includes("/opt/phx/hex_home"));
  assert.ok(spawnCalls[0].args[1].includes("exec /bin/bash --norc -i"));
  assert.equal(spawnCalls[0].opts.pty, true);
  assert.equal(spawnCalls[0].opts.user, "root");
  assert.equal(spawnCalls[0].opts.cwd, "/workspace/app");
  assert.equal(spawnCalls[0].opts.env.HEX_MIRROR, "http://127.0.0.1:4098/hex");
  assert.equal(spawnCalls[0].opts.env.PHX_PS1, DEFAULT_TERMINAL_ENV.PS1);

  // Stream split multi-byte UTF-8 character (rocket = F0 9F 9A 80) across two chunks
  streamCtrl.enqueue(new Uint8Array([0xf0, 0x9f]));
  streamCtrl.enqueue(new Uint8Array([0x9a, 0x80]));
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(termOutput.join(""), "\u{1F680}");

  // User input flows to PTY
  dataHandler("ls\r");
  assert.deepEqual(writtenInputs, ["ls\r"]);

  // Rebind with SAME VM should be a no-op (no duplicate spawn)
  await session.rebindVm();
  assert.equal(spawnCalls.length, 1);

  // Shell exits cleanly -> prints restart prompt
  streamCtrl.close();
  resolveEnded({ type: "exit", code: 0 });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(exits.length, 1);
  assert.ok(termOutput.join("").includes("Press Enter to restart shell"));

  // Pressing Enter restarts shell
  dataHandler("\r");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(spawnCalls.length, 2);

  // Rebind with NEW VM instance reconnects cleanly
  activeVm = makeMockVm();
  await session.rebindVm();
  assert.equal(spawnCalls.length, 3);

  // Destroy cleans up all resources
  session.destroy();
  assert.equal(termDisposed, true);
  assert.equal(observerDisconnected, true);
  assert.ok(closedCount >= 1);
  assert.equal(session.getStatus(), "destroyed");
});

test("18.8 terminal_panel.js strips ESC/control chars from spawn errors and supports rebindVm(vm, { forceRespawn: true })", async () => {
  const termOutput = [];
  class MockTerminal {
    constructor() {
      this.cols = 80;
      this.rows = 24;
    }
    loadAddon() {}
    open() {}
    onData() {}
    write(t) {
      termOutput.push(t);
    }
    clear() {}
    focus() {}
    dispose() {}
  }
  class MockFitAddon {
    fit() {}
  }
  const makeEl = () => ({
    style: {},
    className: "",
    clientWidth: 640,
    clientHeight: 320,
    replaceChildren() {},
    setAttribute() {},
    getAttribute: () => null,
    addEventListener() {},
  });
  const mockWin = {
    Terminal: MockTerminal,
    FitAddon: { FitAddon: MockFitAddon },
    requestAnimationFrame: (cb) => {
      cb();
      return 1;
    },
    cancelAnimationFrame() {},
  };
  const mockDoc = {
    defaultView: mockWin,
    head: makeEl(),
    documentElement: makeEl(),
    createElement: () => makeEl(),
    querySelector: () => ({ getAttribute: () => "/vendor/xterm.min.css" }),
    querySelectorAll: () => [],
  };
  const mountEl = makeEl();
  mountEl.ownerDocument = mockDoc;

  // 1. Spawn error with ANSI ESC/OSC/BEL/CRLF must be stripped before term.write
  let failSpawn = true;
  let spawnCount = 0;
  let closeCount = 0;
  let killCount = 0;
  const mockVm = {
    async spawn() {
      spawnCount += 1;
      if (failSpawn) {
        throw new Error("boom\x1b]0;pwned\x07\x1b[31mred\r\n\x9b2Jend");
      }
      return {
        pid: spawnCount,
        output: new ReadableStream({ start() {} }),
        ended: new Promise(() => {}),
        write() {},
        resize() {},
        kill() {
          killCount += 1;
        },
        async close() {
          closeCount += 1;
        },
      };
    },
  };

  const statuses = [];
  const session = createTerminalSession(mountEl, {
    id: "term-sec",
    getVm: () => mockVm,
    onStatus: (s, d) => statuses.push({ s, d }),
  });
  await session.ready;
  const errLine = termOutput.find((line) => line.includes("Failed to start shell"));
  assert.ok(errLine, "Expected spawn failure line in terminal output");
  const innerMatch = /\[Failed to start shell \(([^)]*)\)\]/.exec(errLine);
  assert.ok(innerMatch, `Could not parse inner error message from: ${errLine}`);
  assert.equal(/[\u0000-\u001f\u007f-\u009f]/.test(innerMatch[1]), false, "Spawn error written to terminal must strip all ESC and control chars");
  assert.equal(innerMatch[1], "boom]0;pwned[31mred2Jend");
  assert.equal(statuses.at(-1).d, "boom]0;pwned[31mred2Jend");

  // 2. Connect cleanly, then rebindVm(sameVm, { forceRespawn: true }) closes old PTY and respawns
  failSpawn = false;
  await session.restart();
  assert.equal(spawnCount, 2);

  // Normal rebindVm() on same VM is still a no-op
  await session.rebindVm();
  assert.equal(spawnCount, 2);
  assert.equal(closeCount, 0);

  // rebindVm(mockVm, { forceRespawn: true }) MUST close old PTY and respawn
  await session.rebindVm(mockVm, { forceRespawn: true });
  assert.equal(spawnCount, 3, "rebindVm(vm, { forceRespawn: true }) must respawn shell even on same VM");
  assert.equal(killCount, 1, "rebindVm(vm, { forceRespawn: true }) must kill old PTY");
  assert.equal(closeCount, 1, "rebindVm(vm, { forceRespawn: true }) must close old PTY");

  // rebindVm({ forceRespawn: true }) shorthand also respawns cleanly
  await session.rebindVm({ forceRespawn: true });
  assert.equal(spawnCount, 4, "rebindVm({ forceRespawn: true }) must also force respawn");
  assert.equal(closeCount, 2);

  session.destroy();
});

test("18.9 Zero banned UI punctuation and zero forbidden DOM sinks in hardened workspace_db.js and terminal_panel.js", () => {
  const workspaceDir = path.join(ROOT, "public", "__phx", "ide", "workspace");
  const workspaceMods = fs
    .readdirSync(workspaceDir)
    .filter((f) => f.endsWith(".js"))
    .map((f) => path.join("public", "__phx", "ide", "workspace", f));

  for (const rel of ["public/workspace_db.js", "public/terminal_panel.js", ...workspaceMods]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const sink = DOM_SINK_RE.exec(src);
    assert.equal(sink, null, `Forbidden DOM/eval sink "${sink?.[0]}" in ${rel}`);
    const punct = BANNED_PUNCT_RE.exec(src);
    assert.equal(punct, null, `Banned UI punctuation "${punct?.[0]}" found in ${rel}`);
  }
});

// ============================================================================
// 2. Preview Annotator UX, Clamping, Dismissal & Multi-Touch Hardening
// ============================================================================

test("Annotator UX Polish: zero crooked Unicode glyphs, two-line desktop hoverTip, Source/Caller tags, and touch auto-expand chip", () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const cssSrc = readIdeStylesCss(ROOT);

  // Zero crooked Unicode glyphs anywhere in annotator.js
  assert.equal(/[\u2197\u2191\u2318\u2726]/.test(annotSrc), false, "annotator.js must contain zero crooked arrow/command/sparkle glyphs");
  assert.equal(annotSrc.includes("Jump to caller: "), false, "Prose colon must be removed from callerTitle");

  // Two-line hoverTip structure & clean Source/Caller pill tags
  assert.ok(annotSrc.includes('const MOD_CMD = isMac ? "Cmd" : "Ctrl";'));
  assert.ok(annotSrc.includes('const MOD_OPT = isMac ? "Opt" : "Alt";'));
  assert.ok(annotSrc.includes('tagSpan.className = "ht-tag ht-tag-source"'));
  assert.ok(annotSrc.includes('tagSpan.textContent = "Source"'));
  assert.ok(annotSrc.includes('tagSpan.className = "ht-tag ht-tag-caller"'));
  assert.ok(annotSrc.includes('tagSpan.textContent = "Caller"'));
  assert.ok(annotSrc.includes("${MOD_CMD} Click open source, ${MOD_OPT} Click open caller"));
  assert.ok(annotSrc.includes("hoverTip.offsetHeight"), "hoverTip positioning must account for actual offsetHeight");

  // Picked chip crisp text pills & touch auto-expand/pin
  assert.ok(annotSrc.includes('jumpBtn.textContent = "Source"'));
  assert.ok(annotSrc.includes('callerBtn.textContent = "Caller"'));
  assert.ok(annotSrc.includes('askBtn.textContent = "Ask AI"'));
  assert.match(
    annotSrc,
    /if \(ev\.pointerType === "touch"\) \{[\s\S]{0,200}focusedPickId = item\.id;\s*openHoverId = item\.id;/
  );

  // CSS rules for .hover-tip, .ht-tag, and @media (pointer: coarse)
  assert.ok(cssSrc.includes(".hover-tip .ht-tag-source"));
  assert.ok(cssSrc.includes(".hover-tip .ht-tag-caller"));
  assert.ok(cssSrc.includes("@media (pointer: coarse)"));
  assert.match(cssSrc, /@media \(pointer: coarse\)[\s\S]{0,400}\.hover-tip \.ht-hint\s*\{\s*display: none;\s*\}/);
  assert.match(cssSrc, /@media \(pointer: coarse\)[\s\S]{0,600}\.picked-chip-act\s*\{[\s\S]{0,120}min-height: 32px;/);

  // Live behavioral verification of hoverTip (2-line normal, Source/Caller tags, offsetHeight) & touch auto-expand
  const makeEl = (tag) => {
    const classes = new Set();
    const listeners = new Map();
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      attributes: [],
      children: [],
      textContent: "",
      title: "",
      isConnected: true,
      clientWidth: 800,
      clientHeight: 600,
      offsetWidth: 240,
      offsetHeight: 38,
      width: 0,
      height: 0,
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) {
          return classes.has(c);
        },
      },
      appendChild(child) {
        el.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        el.children = nodes;
      },
      remove() {
        el.isConnected = false;
      },
      getAttribute(name) {
        return el.attributes.find((a) => a.name === name)?.value ?? null;
      },
      getBoundingClientRect() {
        return { x: 0, y: 0, left: 0, top: 0, width: 800, height: 600, right: 800, bottom: 600 };
      },
      getContext() {
        return {
          setTransform() {},
          clearRect() {},
          save() {},
          restore() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
        };
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = listeners.get(type);
        if (arr) listeners.set(type, arr.filter((f) => f !== fn));
      },
      dispatch(type, ev = {}) {
        for (const fn of listeners.get(type) || []) fn(ev);
      },
    };
    return el;
  };

  const prevGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    Node: globalThis.Node,
    NodeFilter: globalThis.NodeFilter,
    ResizeObserver: globalThis.ResizeObserver,
  };

  const winListeners = new Map();
  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener(t, fn) {
      if (!winListeners.has(t)) winListeners.set(t, []);
      winListeners.get(t).push(fn);
    },
    removeEventListener(t, fn) {
      const arr = winListeners.get(t);
      if (arr) winListeners.set(t, arr.filter((f) => f !== fn));
    },
    dispatch(t, ev = {}) {
      for (const fn of winListeners.get(t) || []) fn(ev);
    },
  };
  globalThis.document = {
    createElement: (tag) => makeEl(tag),
    addEventListener() {},
    removeEventListener() {},
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "MacIntel", userAgent: "Mac" },
  });
  globalThis.Node = { ELEMENT_NODE: 1, COMMENT_NODE: 8 };
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_COMMENT: 128 };
  globalThis.ResizeObserver = class {
    observe() {}
    disconnect() {}
  };

  try {
    const targetEl = makeEl("button");
    targetEl.attributes = [{ name: "data-phx-loc", value: "22" }];
    targetEl.textContent = "Complete";
    targetEl.getBoundingClientRect = () => ({ x: 100, y: 120, left: 100, top: 120, width: 90, height: 32, right: 190, bottom: 152 });

    const fakeDoc = {
      documentElement: makeEl("html"),
      elementsFromPoint: () => [targetEl],
      createTreeWalker() {
        const nodes = [
          { nodeType: 8, nodeValue: " @caller lib/demo_web/live/home_live.ex:48 (demo) " },
          { nodeType: 8, nodeValue: " <DemoWeb.TaskCardComponent.card> lib/demo_web/components/task_card_component.ex:10 (demo) " },
          targetEl,
        ];
        let i = 0;
        return { nextNode: () => nodes[i++] || null };
      },
    };
    targetEl.ownerDocument = fakeDoc;

    const iframe = makeEl("iframe");
    iframe.contentDocument = fakeDoc;
    iframe.contentWindow = { addEventListener() {}, removeEventListener() {} };
    const canvas = makeEl("canvas");
    const overlayLayer = makeEl("div");
    const hoverBox = makeEl("div");
    const hoverTip = makeEl("div");
    const jumps = [];

    const annot = createPreviewAnnotator({
      iframe,
      canvas,
      overlayLayer,
      hoverBox,
      hoverTip,
      onJumpToSource: (loc) => jumps.push(loc),
    });

    annot.setMode("pick");

    // 1. Desktop normal hover -> 2-line flex tooltip, offsetHeight-aware top (120 - 38 - 6 = 76px)
    canvas.dispatch("pointermove", { clientX: 110, clientY: 130, pointerType: "mouse" });
    assert.equal(hoverTip.style.display, "flex");
    assert.equal(hoverTip.style.top, "76px");
    assert.equal(hoverTip.children.length, 2);
    assert.equal(hoverTip.children[0].className, "ht-loc");
    assert.equal(hoverTip.children[0].textContent, "task_card_component.ex:22");
    assert.equal(hoverTip.children[1].className, "ht-hint");
    assert.equal(hoverTip.children[1].textContent, "Cmd Click open source, Opt Click open caller");

    // 2. Holding Cmd -> crisp inline-flex Source pill tag
    globalThis.window.dispatch("keydown", { metaKey: true, key: "Meta" });
    assert.equal(hoverTip.style.display, "inline-flex");
    assert.equal(hoverTip.children[0].className, "ht-tag ht-tag-source");
    assert.equal(hoverTip.children[0].textContent, "Source");
    assert.equal(hoverTip.children[1].textContent, "task_card_component.ex:22");

    // 3. Holding Option/Alt -> crisp inline-flex Caller pill tag
    globalThis.window.dispatch("keydown", { altKey: true, key: "Alt" });
    assert.equal(hoverTip.style.display, "inline-flex");
    assert.equal(hoverTip.children[0].className, "ht-tag ht-tag-caller");
    assert.equal(hoverTip.children[0].textContent, "Caller");
    assert.equal(hoverTip.children[1].textContent, "home_live.ex:48");
    globalThis.window.dispatch("keyup", { key: "Alt" });

    // 4. Touch tap in Pick mode -> chip auto-opens & pins with Source, Caller, Ask AI, x buttons
    canvas.dispatch("pointerdown", { button: 0, clientX: 110, clientY: 130, pointerType: "touch" });
    const chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.ok(chip, "Expected picked chip to render");
    assert.equal(chip.classList.contains("open"), true, "Touch pick must auto-open chip");
    assert.equal(chip.classList.contains("pinned"), true, "Touch pick must pin chip");
    const extra = chip.children[1];
    const actLabels = extra.children.slice(1).map((b) => b.textContent);
    assert.deepEqual(actLabels, ["Source", "Caller", "Ask AI", "\u00d7"]);

    // Tapping Source and Caller invokes onJumpToSource with exact locations
    extra.children[1].dispatch("click", { stopPropagation() {} });
    extra.children[2].dispatch("click", { stopPropagation() {} });
    assert.deepEqual(jumps, [
      { file: "lib/demo_web/components/task_card_component.ex", line: 22 },
      { file: "lib/demo_web/live/home_live.ex", line: 48 },
    ]);

    annot.destroy();
  } finally {
    globalThis.window = prevGlobals.window;
    globalThis.document = prevGlobals.document;
    if (prevGlobals.navigator) {
      Object.defineProperty(globalThis, "navigator", prevGlobals.navigator);
    }
    globalThis.Node = prevGlobals.Node;
    globalThis.NodeFilter = prevGlobals.NodeFilter;
    globalThis.ResizeObserver = prevGlobals.ResizeObserver;
  }
});

test("R5 Context M-1 + Cold M-4: picked-chip clamping (375px/500px), top-edge below placement, and touch/desktop close-open lifecycle", () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const cssSrc = readIdeStylesCss(ROOT);

  // CSS rules for Context M-1
  assert.match(cssSrc, /\.picked-chip\s*\{[\s\S]{0,400}max-width:\s*calc\(100% - 8px\);[\s\S]{0,120}box-sizing:\s*border-box;/);
  assert.match(cssSrc, /\.picked-chip-extra\s*\{[\s\S]{0,200}min-width:\s*0;[\s\S]{0,80}overflow:\s*hidden;/);
  assert.match(cssSrc, /\.picked-chip-loc\s*\{[\s\S]{0,200}flex:\s*0 1 auto;[\s\S]{0,80}min-width:\s*0;/);
  assert.match(cssSrc, /\.picked-chip-num\s*\{[\s\S]{0,200}flex:\s*0 0 auto;/);
  assert.match(cssSrc, /\.picked-chip-act\s*\{[\s\S]{0,200}flex:\s*0 0 auto;/);
  assert.match(cssSrc, /@media \(pointer: coarse\)[\s\S]{0,500}\.picked-chip-loc\s*\{[\s\S]{0,120}max-width:\s*96px;/);

  // Source guards for Cold M-4
  assert.ok(annotSrc.includes("function positionChipElement(chip, r)"));
  assert.ok(annotSrc.includes('if (ev.pointerType === "touch") return;'));

  const makeEl = (tag) => {
    const classes = new Set();
    const listeners = new Map();
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      attributes: [],
      children: [],
      textContent: "",
      title: "",
      isConnected: true,
      clientWidth: 375,
      clientHeight: 500,
      _closedW: 32,
      _openW: 300,
      _chipH: 32,
      _parent: null,
      get offsetWidth() {
        const stageW = el._parent?.clientWidth || 375;
        const leftPx = Number.parseFloat(el.style.left) || 0;
        const availW = Math.max(0, stageW - leftPx);
        if (classes.has("picked-chip")) {
          const naturalW = Math.min(classes.has("open") ? el._openW : el._closedW, Math.max(0, stageW - 8));
          return Math.min(naturalW, availW);
        }
        return Math.min(200, availW);
      },
      get offsetHeight() {
        if (classes.has("picked-chip")) return el._chipH;
        return 32;
      },
      width: 0,
      height: 0,
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) {
          return classes.has(c);
        },
      },
      appendChild(child) {
        child._parent = el;
        el.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        el.children = nodes;
      },
      remove() {
        el.isConnected = false;
      },
      getAttribute(name) {
        return el.attributes.find((a) => a.name === name)?.value ?? null;
      },
      getBoundingClientRect() {
        return { x: 0, y: 0, left: 0, top: 0, width: el.clientWidth, height: el.clientHeight, right: el.clientWidth, bottom: el.clientHeight };
      },
      getContext() {
        return {
          setTransform() {},
          clearRect() {},
          save() {},
          restore() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
        };
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = listeners.get(type);
        if (arr) listeners.set(type, arr.filter((f) => f !== fn));
      },
      dispatch(type, ev = {}) {
        for (const fn of listeners.get(type) || []) fn(ev);
      },
    };
    return el;
  };

  const prevGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    Node: globalThis.Node,
    NodeFilter: globalThis.NodeFilter,
    ResizeObserver: globalThis.ResizeObserver,
  };

  globalThis.window = { devicePixelRatio: 1, addEventListener() {}, removeEventListener() {} };
  globalThis.document = {
    createElement: (tag) => makeEl(tag),
    addEventListener() {},
    removeEventListener() {},
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "iPhone", userAgent: "iPhone" },
  });
  globalThis.Node = { ELEMENT_NODE: 1, COMMENT_NODE: 8 };
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_COMMENT: 128 };
  globalThis.ResizeObserver = class {
    observe() {}
    disconnect() {}
  };

  try {
    let hitTarget = null;
    const rightEdgeEl = makeEl("button");
    rightEdgeEl.attributes = [{ name: "data-phx-loc", value: "18" }];
    rightEdgeEl.textContent = "Save";
    rightEdgeEl.getBoundingClientRect = () => ({ x: 310, y: 120, left: 310, top: 120, width: 55, height: 32, right: 365, bottom: 152 });

    const topEdgeEl = makeEl("button");
    topEdgeEl.attributes = [{ name: "data-phx-loc", value: "6" }];
    topEdgeEl.textContent = "Header";
    topEdgeEl.getBoundingClientRect = () => ({ x: 20, y: 10, left: 20, top: 10, width: 80, height: 32, right: 100, bottom: 42 });

    const fakeDoc = {
      documentElement: makeEl("html"),
      elementsFromPoint: () => (hitTarget ? [hitTarget] : []),
      createTreeWalker() {
        const nodes = [
          { nodeType: 8, nodeValue: " <DemoWeb.HomeLive> lib/demo_web/live/home_live.ex:1 (demo) " },
          rightEdgeEl,
          topEdgeEl,
        ];
        let i = 0;
        return { nextNode: () => nodes[i++] || null };
      },
    };
    rightEdgeEl.ownerDocument = fakeDoc;
    topEdgeEl.ownerDocument = fakeDoc;

    const iframe = makeEl("iframe");
    iframe.clientWidth = 375;
    iframe.clientHeight = 500;
    iframe.contentDocument = fakeDoc;
    iframe.contentWindow = { addEventListener() {}, removeEventListener() {} };
    const canvas = makeEl("canvas");
    canvas.clientWidth = 375;
    canvas.clientHeight = 500;
    const overlayLayer = makeEl("div");
    overlayLayer.clientWidth = 375;
    overlayLayer.clientHeight = 500;
    const hoverBox = makeEl("div");
    const hoverTip = makeEl("div");
    hoverTip._parent = overlayLayer;

    const annot = createPreviewAnnotator({ iframe, canvas, overlayLayer, hoverBox, hoverTip });
    annot.setMode("pick");

    // 1. Touch pointermove in Pick mode MUST be ignored (no hoverBox / hoverTip)
    hitTarget = rightEdgeEl;
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
    canvas.dispatch("pointermove", { clientX: 320, clientY: 130, pointerType: "touch" });
    assert.equal(hoverBox.style.display, "none", "Touch pointermove in Pick mode must not show hoverBox");
    assert.equal(hoverTip.style.display, "none", "Touch pointermove in Pick mode must not show hoverTip");

    // 2. Touch pick on 375px narrow stage near right edge -> clamped left = 375 - 300 - 4 = 71px, top = 120 - 32 - 4 = 84px, right = ""
    canvas.dispatch("pointerdown", { button: 0, clientX: 320, clientY: 130, pointerType: "touch" });
    let chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.ok(chip);
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(chip.classList.contains("pinned"), true);
    assert.equal(chip.style.right, "");
    assert.equal(chip.style.left, "71px", "Open chip on 375px stage must clamp left inside viewport");
    assert.equal(chip.style.top, "84px", "Open 32px chip must sit cleanly above element with 4px gap");

    // 3. Clicking #1 numBtn to unpin MUST also clear openHoverId so chip immediately collapses
    chip.children[0].dispatch("click", { stopPropagation() {} });
    chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.equal(chip.classList.contains("pinned"), false, "Unpinning must clear pinned");
    assert.equal(chip.classList.contains("open"), false, "Unpinning must clear openHoverId and collapse chip");

    // 4. Touch pointerenter on collapsed chip MUST be ignored (does NOT re-open)
    chip.dispatch("pointerenter", { pointerType: "touch" });
    assert.equal(chip.classList.contains("open"), false, "Touch pointerenter must NOT re-open collapsed chip");

    // 5. Desktop hover open on 500px stage near right edge (r.x = 450) resets left="0px" before measuring IMCB width and clamps to 196px
    overlayLayer.clientWidth = 500;
    overlayLayer.clientHeight = 400;
    rightEdgeEl.getBoundingClientRect = () => ({ x: 450, y: 120, left: 450, top: 120, width: 44, height: 32, right: 494, bottom: 152 });
    annot.setMode("pick");
    chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.equal(chip.style.left, "450px", "Closed chip stays near right-edge element on 500px stage");
    chip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(chip.style.left, "196px", "Opening right-edge chip on 500px stage must reset left before measuring IMCB width and clamp to 500 - 300 - 4 = 196px");

    // 6. Empty-space Pick tap MUST clear both focusedPickId and openHoverId
    hitTarget = null;
    canvas.dispatch("pointerdown", { button: 0, clientX: 5, clientY: 5, pointerType: "mouse" });
    chip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    assert.equal(chip.classList.contains("open"), false, "Empty-space Pick tap must close hovered chip");

    // 7. Top-edge element (y=10, h=32) with 32px chip -> placed BELOW at y=10+32+4 = 46px (zero overlap)
    hitTarget = topEdgeEl;
    canvas.dispatch("pointerdown", { button: 0, clientX: 40, clientY: 20, pointerType: "touch" });
    const chips = overlayLayer.children.filter((c) => c.classList.contains("picked-chip"));
    const topChip = chips[1];
    assert.ok(topChip);
    assert.equal(topChip.style.top, "46px", "Top-edge 32px chip must place below element without overlapping it");

    // 8. Draw start MUST clear focusedPickId and openHoverId and re-render collapsed
    annot.setMode("draw");
    canvas.dispatch("pointerdown", { button: 0, clientX: 200, clientY: 200, pointerId: 1, pointerType: "touch" });
    const chipsAfterDraw = overlayLayer.children.filter((c) => c.classList.contains("picked-chip"));
    assert.equal(chipsAfterDraw.some((c) => c.classList.contains("open")), false, "Draw start must close open chips");
    canvas.dispatch("pointerup", { pointerId: 1 });

    // 9. setMode("interact") MUST clear both openHoverId and focusedPickId
    annot.setMode("pick");
    const hoverChip = overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    hoverChip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(hoverChip.classList.contains("open"), true);
    annot.setMode("interact");
    const chipsAfterInteract = overlayLayer.children.filter((c) => c.classList.contains("picked-chip"));
    assert.equal(chipsAfterInteract.some((c) => c.classList.contains("open")), false, "setMode('interact') must close openHoverId");

    annot.destroy();
  } finally {
    globalThis.window = prevGlobals.window;
    globalThis.document = prevGlobals.document;
    if (prevGlobals.navigator) {
      Object.defineProperty(globalThis, "navigator", prevGlobals.navigator);
    }
    globalThis.Node = prevGlobals.Node;
    globalThis.NodeFilter = prevGlobals.NodeFilter;
    globalThis.ResizeObserver = prevGlobals.ResizeObserver;
  }
});

test("R6 MEDIUM-1 + MEDIUM-2: hoverTip IMCB & CSS clamping, outside-click/iframe/Escape/action/blur dismissal, iframe pointerleave grace close, and mobile draw touch-action", async () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const cssSrc = readIdeStylesCss(ROOT);

  // CSS rules for R6 MEDIUM-1 (.hover-tip clamping and truncation)
  assert.match(
    cssSrc,
    /\.hover-tip\s*\{[\s\S]{0,400}max-width:\s*calc\(100% - 8px\);[\s\S]{0,80}box-sizing:\s*border-box;[\s\S]{0,80}overflow:\s*hidden;/
  );
  assert.match(
    cssSrc,
    /\.hover-tip \.ht-loc\s*\{[\s\S]{0,200}max-width:\s*100%;[\s\S]{0,80}overflow:\s*hidden;[\s\S]{0,60}text-overflow:\s*ellipsis;/
  );
  assert.match(
    cssSrc,
    /\.hover-tip \.ht-hint\s*\{[\s\S]{0,200}max-width:\s*100%;[\s\S]{0,80}overflow:\s*hidden;[\s\S]{0,60}text-overflow:\s*ellipsis;/
  );

  // Source guards for R6 MEDIUM-1 & MEDIUM-2
  assert.ok(annotSrc.includes("function dismissAllChipOverlays()"));
  assert.ok(annotSrc.includes('document.addEventListener("pointerdown", onDocPointerDown)'));
  assert.ok(annotSrc.includes('document.removeEventListener("pointerdown", onDocPointerDown)'));
  assert.ok(annotSrc.includes('iw.addEventListener("pointerdown", onIframePointerDown'));
  assert.ok(annotSrc.includes('boundIframeWin.removeEventListener("pointerdown", onIframePointerDown)'));
  assert.ok(annotSrc.includes('canvas.style.touchAction = mode === "draw" ? "none" : ""'));

  const makeDispatcher = () => {
    const map = new Map();
    return {
      _listeners: map,
      addEventListener(type, fn) {
        if (!map.has(type)) map.set(type, []);
        map.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = map.get(type);
        if (arr) map.set(type, arr.filter((f) => f !== fn));
      },
      dispatch(type, ev = {}) {
        for (const fn of [...(map.get(type) || [])]) fn(ev);
      },
    };
  };

  const makeEl = (tag) => {
    const classes = new Set();
    const disp = makeDispatcher();
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      attributes: [],
      children: [],
      textContent: "",
      title: "",
      isConnected: true,
      clientWidth: 500,
      clientHeight: 400,
      _closedW: 32,
      _openW: 300,
      _chipH: 28,
      _tipNaturalW: 220,
      _parent: null,
      get offsetWidth() {
        const stageW = el._parent?.clientWidth || 500;
        const leftPx = Number.parseFloat(el.style.left) || 0;
        const availW = Math.max(0, stageW - leftPx);
        if (classes.has("picked-chip")) {
          const naturalW = Math.min(classes.has("open") ? el._openW : el._closedW, Math.max(0, stageW - 8));
          return Math.min(naturalW, availW);
        }
        const naturalTipW = Math.min(el._tipNaturalW, Math.max(0, stageW - 8));
        return Math.min(naturalTipW, availW);
      },
      get offsetHeight() {
        return classes.has("picked-chip") ? el._chipH : 32;
      },
      width: 0,
      height: 0,
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) {
          return classes.has(c);
        },
      },
      closest(sel) {
        let cur = el;
        while (cur) {
          if (sel === ".picked-chip" && cur.classList?.contains("picked-chip")) return cur;
          cur = cur._parent;
        }
        return null;
      },
      appendChild(child) {
        child._parent = el;
        el.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        for (const n of nodes) n._parent = el;
        el.children = nodes;
      },
      remove() {
        el.isConnected = false;
      },
      getAttribute(name) {
        return el.attributes.find((a) => a.name === name)?.value ?? null;
      },
      getBoundingClientRect() {
        const x = Number.parseFloat(el.style.left) || 0;
        const y = Number.parseFloat(el.style.top) || 0;
        const w = el.tagName === "CANVAS" || el.tagName === "IFRAME" ? el.clientWidth : el.offsetWidth;
        const h = el.tagName === "CANVAS" || el.tagName === "IFRAME" ? el.clientHeight : el.offsetHeight;
        return { x, y, left: x, top: y, width: w, height: h, right: x + w, bottom: y + h };
      },
      getContext() {
        return {
          setTransform() {},
          clearRect() {},
          save() {},
          restore() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
        };
      },
      addEventListener: disp.addEventListener,
      removeEventListener: disp.removeEventListener,
      dispatch: disp.dispatch,
      _listeners: disp._listeners,
    };
    return el;
  };

  const prevGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    Node: globalThis.Node,
    NodeFilter: globalThis.NodeFilter,
    ResizeObserver: globalThis.ResizeObserver,
  };

  const winDisp = makeDispatcher();
  const docDisp = makeDispatcher();
  const iframeWinDisp = makeDispatcher();

  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener: winDisp.addEventListener,
    removeEventListener: winDisp.removeEventListener,
    dispatch: winDisp.dispatch,
  };
  globalThis.document = {
    createElement: (tag) => makeEl(tag),
    addEventListener: docDisp.addEventListener,
    removeEventListener: docDisp.removeEventListener,
    dispatch: docDisp.dispatch,
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { platform: "MacIntel", userAgent: "Mac" },
  });
  globalThis.Node = { ELEMENT_NODE: 1, COMMENT_NODE: 8 };
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_COMMENT: 128 };
  globalThis.ResizeObserver = class {
    observe() {}
    disconnect() {}
  };

  try {
    const targetEl = makeEl("button");
    targetEl.attributes = [{ name: "data-phx-loc", value: "22" }];
    targetEl.textContent = "Save";
    targetEl.getBoundingClientRect = () => ({
      x: 450,
      y: 120,
      left: 450,
      top: 120,
      width: 44,
      height: 32,
      right: 494,
      bottom: 152,
    });

    const fakeDoc = {
      documentElement: makeEl("html"),
      elementsFromPoint: () => [targetEl],
      createTreeWalker() {
        const nodes = [
          { nodeType: 8, nodeValue: " @caller lib/demo_web/live/home_live.ex:48 (demo) " },
          { nodeType: 8, nodeValue: " <DemoWeb.TaskCardComponent.card> lib/demo_web/components/task_card_component.ex:10 (demo) " },
          targetEl,
        ];
        let i = 0;
        return { nextNode: () => nodes[i++] || null };
      },
    };
    targetEl.ownerDocument = fakeDoc;

    const iframe = makeEl("iframe");
    iframe.contentDocument = fakeDoc;
    iframe.contentWindow = iframeWinDisp;
    const canvas = makeEl("canvas");
    const overlayLayer = makeEl("div");
    const hoverBox = makeEl("div");
    const hoverTip = makeEl("div");
    hoverTip._parent = overlayLayer;
    const jumps = [];
    const asked = [];

    const annot = createPreviewAnnotator({
      iframe,
      canvas,
      overlayLayer,
      hoverBox,
      hoverTip,
      onJumpToSource: (loc) => jumps.push(loc),
      onAskAi: (info) => asked.push(info),
    });

    // 1. hoverTip IMCB reset: pre-set stale left=460px, hover right-edge element (r.x=450, stageW=500, tipW=220) -> lands cleanly at 500-220-4 = 276px
    annot.setMode("pick");
    hoverTip.style.left = "460px";
    canvas.dispatch("pointermove", { clientX: 460, clientY: 130, pointerType: "mouse" });
    assert.equal(hoverTip.style.left, "276px", "hoverTip must reset left before reading offsetWidth under IMCB shrink-to-fit");

    // Pick element (touch -> auto-opens & pins)
    canvas.dispatch("pointerdown", { button: 0, clientX: 460, clientY: 130, pointerType: "touch" });
    const getChip = () => overlayLayer.children.find((c) => c.classList.contains("picked-chip"));
    let chip = getChip();
    assert.equal(chip.classList.contains("pinned"), true);
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(chip.style.left, "196px");

    // 2. Outside-click on document dismisses pinned chip, while pointerdown inside chip does NOT
    const chipBtn = chip.children[0];
    docDisp.dispatch("pointerdown", { target: chipBtn });
    assert.equal(chip.classList.contains("pinned"), true, "pointerdown inside .picked-chip must not dismiss chip");
    docDisp.dispatch("pointerdown", { target: canvas });
    assert.equal(chip.classList.contains("pinned"), true, "pointerdown on canvas must be handled by canvas, not doc outside-click");
    const outsideEl = makeEl("div");
    docDisp.dispatch("pointerdown", { target: outsideEl });
    assert.equal(chip.classList.contains("pinned"), false, "Document outside pointerdown must unpin chip");
    assert.equal(chip.classList.contains("open"), false, "Document outside pointerdown must collapse chip");

    // 3. Iframe pointerdown dismisses pinned/hovered chip in interact mode
    annot.setMode("interact");
    chip = getChip();
    chip.children[0].dispatch("click", { stopPropagation() {} });
    chip = getChip();
    assert.equal(chip.classList.contains("pinned"), true);
    iframeWinDisp.dispatch("pointerdown", { clientX: 10, clientY: 10 });
    assert.equal(chip.classList.contains("pinned"), false, "Iframe pointerdown must unpin chip");
    assert.equal(chip.classList.contains("open"), false, "Iframe pointerdown must collapse chip");

    // 4. Escape dismisses pinned/hovered chip, stroke hover, hoverBox & hoverTip
    annot.setMode("pick");
    chip = getChip();
    canvas.dispatch("pointermove", { clientX: 460, clientY: 130, pointerType: "mouse" });
    assert.equal(hoverBox.style.display, "block");
    chip.children[0].dispatch("click", { stopPropagation() {} });
    chip = getChip();
    assert.equal(chip.classList.contains("pinned"), true);
    winDisp.dispatch("keydown", { key: "Escape" });
    assert.equal(chip.classList.contains("pinned"), false, "Escape must unpin chip");
    assert.equal(chip.classList.contains("open"), false, "Escape must collapse chip");
    assert.equal(hoverBox.style.display, "none", "Escape must hide hoverBox");
    assert.equal(hoverTip.style.display, "none", "Escape must hide hoverTip");

    // 5. Action buttons (locBtn, jumpBtn, callerBtn, askBtn) unpin/collapse after firing
    const pinAndGetExtra = () => {
      const c = getChip();
      c.children[0].dispatch("click", { stopPropagation() {} });
      const pinnedChip = getChip();
      assert.equal(pinnedChip.classList.contains("pinned"), true);
      return { pinnedChip, extra: pinnedChip.children[1] };
    };
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[0].dispatch("click", { stopPropagation() {} });
      assert.equal(pinnedChip.classList.contains("pinned"), false, "locBtn click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "locBtn click must collapse chip");
    }
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[1].dispatch("click", { stopPropagation() {} });
      assert.equal(pinnedChip.classList.contains("pinned"), false, "Source click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "Source click must collapse chip");
    }
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[2].dispatch("click", { stopPropagation() {} });
      assert.equal(pinnedChip.classList.contains("pinned"), false, "Caller click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "Caller click must collapse chip");
    }
    {
      const { pinnedChip, extra } = pinAndGetExtra();
      extra.children[3].dispatch("click", { stopPropagation() {} });
      assert.equal(pinnedChip.classList.contains("pinned"), false, "Ask AI click must unpin chip");
      assert.equal(pinnedChip.classList.contains("open"), false, "Ask AI click must collapse chip");
    }
    assert.equal(jumps.length, 3);
    assert.equal(asked.length, 1);

    // 6. Window blur clears unpinned hover chip, hoverBox & hoverTip
    annot.setMode("pick");
    chip = getChip();
    canvas.dispatch("pointermove", { clientX: 460, clientY: 130, pointerType: "mouse" });
    chip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(chip.classList.contains("open"), true);
    assert.equal(hoverBox.style.display, "block");
    winDisp.dispatch("blur");
    assert.equal(chip.classList.contains("open"), false, "Window blur must close unpinned openHoverId");
    assert.equal(hoverBox.style.display, "none", "Window blur must hide hoverBox");
    assert.equal(hoverTip.style.display, "none", "Window blur must hide hoverTip");

    // 7. chip pointerleave inside safe zone while unpinned arms fallback close timer (iframe crossover safety)
    chip.dispatch("pointerenter", { pointerType: "mouse" });
    assert.equal(chip.classList.contains("open"), true);
    const cr = chip.getBoundingClientRect();
    chip.dispatch("pointerleave", { pointerType: "mouse", clientX: cr.right + 4, clientY: cr.top + 4 });
    await new Promise((r) => setTimeout(r, 340));
    assert.equal(chip.classList.contains("open"), false, "Leaving unpinned chip into safe zone (e.g. iframe) must auto-close after grace delay");

    // 8. Mobile touch draw mode sets canvas.style.touchAction = "none", resets in pick/interact/destroy
    annot.setMode("draw");
    assert.equal(canvas.style.touchAction, "none", "Draw mode must set canvas.style.touchAction = 'none'");
    annot.setMode("pick");
    assert.equal(canvas.style.touchAction, "", "Pick mode must clear canvas.style.touchAction");
    annot.setMode("draw");
    assert.equal(canvas.style.touchAction, "none");
    annot.setMode("interact");
    assert.equal(canvas.style.touchAction, "", "Interact mode must clear canvas.style.touchAction");
    annot.setMode("draw");
    annot.destroy();
    assert.equal(canvas.style.touchAction, "", "destroy() must clear canvas.style.touchAction");
    assert.equal((docDisp._listeners.get("pointerdown") || []).length, 0, "destroy() must remove document pointerdown listener");
    assert.equal((iframeWinDisp._listeners.get("pointerdown") || []).length, 0, "destroy() must remove iframe pointerdown listener");
  } finally {
    globalThis.window = prevGlobals.window;
    globalThis.document = prevGlobals.document;
    if (prevGlobals.navigator) {
      Object.defineProperty(globalThis, "navigator", prevGlobals.navigator);
    }
    globalThis.Node = prevGlobals.Node;
    globalThis.NodeFilter = prevGlobals.NodeFilter;
    globalThis.ResizeObserver = prevGlobals.ResizeObserver;
  }
});

test("Round 7 MEDIUM-2: annotator #N chip click updates classes in place without detaching numBtn so dblclick jumps to source", () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  const numClickStart = annotSrc.indexOf('numBtn.addEventListener("click"');
  const numDblIdx = annotSrc.indexOf('numBtn.addEventListener("dblclick"');
  assert.ok(numClickStart > 0 && numDblIdx > numClickStart, "numBtn click & dblclick handlers must exist");
  const numClickSlice = annotSrc.slice(numClickStart, numDblIdx);
  assert.ok(numClickSlice.includes("applyChipOpenClasses()"), "numBtn click must call applyChipOpenClasses() in place");
  assert.ok(!numClickSlice.includes("renderOverlay()"), "numBtn click must NOT call renderOverlay() and detach numBtn");

  // Also verify dblclick handler jumps to source and dismisses chip
  const clickIdx = annotSrc.indexOf("jumpToSourceSafe(src.file, src.line);", numDblIdx);
  const dismissIdx = annotSrc.indexOf("dismissAllChipOverlays();", clickIdx);
  assert.ok(clickIdx > numDblIdx && dismissIdx > clickIdx && dismissIdx - clickIdx < 120, "numBtn dblclick must jump to source and dismiss chip");
});

test("Round 8 LOW-1/2/3: annotator multi-touch pointerId guard, staged vs saved API key state, and zero colons in cdp/opfs_snap_cache logs", () => {
  const annotSrc = fs.readFileSync(path.join(ROOT, "public", "annotator.js"), "utf8");
  assert.ok(annotSrc.includes("if (ev.pointerId !== activePointerId) return;"), "annotator draw must filter by activePointerId");
  assert.ok(annotSrc.includes("if (drawing) return;"), "annotator draw pointerdown must ignore secondary touch while drawing");
  assert.ok(annotSrc.includes("finishStroke(false);"), "annotator pointercancel must discard cancelled stroke");

  // Extracted ai_settings_modal_view.js staged vs saved API key state (static + live behavioral)
  assert.equal(KEY_PLACEHOLDER_STAGED, "Staged in RAM (click Save)");
  const aiViewSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "ai", "ai_settings_modal_view.js"),
    "utf8"
  );
  assert.ok(
    aiViewSrc.includes('export const KEY_PLACEHOLDER_STAGED = "Staged in RAM (click Save)";'),
    "ai_settings_modal_view.js must distinguish staged key placeholder"
  );
  assert.ok(
    aiViewSrc.includes("const showSavedBadge = hasStoredKey && !stagedKey && isInputEmpty;"),
    "ai_settings_modal_view.js green saved badge must only show for committed keys"
  );

  const mkToggleEl = () => {
    const cls = new Set();
    return {
      value: "",
      placeholder: "",
      disabled: false,
      classList: {
        toggle(c, force) {
          const on = force === undefined ? !cls.has(c) : Boolean(force);
          if (on) cls.add(c);
          else cls.delete(c);
          return on;
        },
        contains(c) {
          return cls.has(c);
        },
      },
    };
  };
  const els = {
    "llm-key": mkToggleEl(),
    "ai-key-input-wrap": mkToggleEl(),
    "ai-key-saved-badge": mkToggleEl(),
    "btn-key-clear": mkToggleEl(),
  };
  const apiKeys = new Map([["openai", "sk-committed-12345"]]);
  const aiView = createAiSettingsModalView({
    doc: null,
    $: (id) => els[id] || null,
    isApiKeysLocked: () => false,
    stores: { runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: false } },
    state: { apiKeysByProvider: apiKeys, aiConfigsByProvider: new Map() },
    actions: {},
  });

  // Committed key without draft -> saved badge visible, saved placeholder
  aiView.syncModalKeyField({ isLoopback: false, modalEditingProvider: "openai", hasDraftKey: false });
  assert.equal(els["ai-key-input-wrap"].classList.contains("has-saved-key"), true);
  assert.equal(els["ai-key-saved-badge"].classList.contains("hidden"), false);
  assert.equal(els["llm-key"].placeholder, KEY_PLACEHOLDER_SAVED);

  // Staged draft key -> saved badge hidden, staged placeholder
  aiView.syncModalKeyField({ isLoopback: false, modalEditingProvider: "openai", hasDraftKey: true });
  assert.equal(els["ai-key-input-wrap"].classList.contains("has-saved-key"), false);
  assert.equal(els["ai-key-saved-badge"].classList.contains("hidden"), true);
  assert.equal(els["llm-key"].placeholder, KEY_PLACEHOLDER_STAGED);
  assert.equal(els["btn-key-clear"].classList.contains("hidden"), false);

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(!cdpSrc.includes("[cdp] Start failed:"), "cdp_client.js must not have prose colon in start failure log");

  for (const rel of [
    "public/opfs_snap_cache.js",
    "public/__phx/ide/vm/snap_cache_io.js",
    "public/__phx/ide/vm/snap_cache_resilience.js",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(!src.includes("write skipped:"), `${rel} must not have prose colon in cache write logs`);
    assert.ok(!src.includes("skipping cache write:"), `${rel} must not have prose colon in lock error logs`);
  }
});
