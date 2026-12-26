// ============================================================================
// phx.page - Multi-Tab Real Linux Bash PTY Terminal Panel (xterm.js + FitAddon)
//
// Features:
//   - On-demand lazy-loading of vendored /vendor/xterm.min.css, xterm.min.js,
//     and addon-fit.min.js (0ms / 0KB cost during initial IDE boot)
//   - 2027 Obsidian theme palette matching phx.page IDE chrome
//   - Smooth rAF-throttled ResizeObserver + FitAddon syncing both xterm & PTY
//   - Real Linux interactive shell over unkernel vm.spawn({ pty: true })
//   - Streaming UTF-8 decoder (TextDecoder({ stream: true }))
//   - Graceful exit/reconnect ("Press Enter to restart shell...") + rebindVm()
//   - Complete teardown on destroy() (no leaked observers, streams, or PTYs)
// ============================================================================

export const OBSIDIAN_TERMINAL_THEME = Object.freeze({
  background: "#08080b",
  foreground: "#ededf0",
  cursor: "#52a8ff",
  cursorAccent: "#08080b",
  selectionBackground: "rgba(82, 168, 255, 0.25)",
  selectionForeground: "#ffffff",
  black: "#18181f",
  red: "#f87171",
  green: "#4ade80",
  yellow: "#fbbf24",
  blue: "#52a8ff",
  magenta: "#c084fc",
  cyan: "#38bdf8",
  white: "#d4d4dc",
  brightBlack: "#636374",
  brightRed: "#fca5a5",
  brightGreen: "#86efac",
  brightYellow: "#fde68a",
  brightBlue: "#7cc4ff",
  brightMagenta: "#d8b4fe",
  brightCyan: "#7dd3fc",
  brightWhite: "#ffffff",
});

export const DEFAULT_TERMINAL_ENV = Object.freeze({
  TERM: "xterm-256color",
  PATH: "/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
  LD_LIBRARY_PATH: "/opt/phx/lib",
  MIX_ENV: "dev",
  HEX_MIRROR: "http://127.0.0.1:4098/hex",
  HEX_HOME: "/data/hex",
  MIX_HOME: "/data/mix",
  ELIXIR_ERL_OPTIONS: "+fnu",
  ERL_COMPILER_OPTIONS:
    "[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]",
  HOME: "/root",
  LANG: "C.UTF-8",
  PS1: "\\[\\e[38;5;244m\\]phx.page\\[\\e[0m\\]:\\[\\e[38;5;75m\\]\\w\\[\\e[0m\\]\\$ ",
});

export const DEFAULT_TERMINAL_BOOTSTRAP_CMD =
  'if [ -r /tmp/phx_env.sh ]; then unset PHX_DB_PATH DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB; . /tmp/phx_env.sh; fi; ' +
  'if ! mountpoint -q /data 2>/dev/null || [ ! -f /data/hex/.phx_seed_ok ]; then ' +
  'export HEX_HOME=/tmp/phx_hex_home; if [ ! -d /tmp/phx_hex_home ]; then mkdir -p /tmp/phx_hex_home 2>/dev/null || true; [ -d /opt/phx/hex_home ] && cp -a /opt/phx/hex_home/. /tmp/phx_hex_home/ 2>/dev/null || true; fi; ' +
  'fi; ' +
  'if ! mountpoint -q /data 2>/dev/null || [ ! -f /data/mix/.phx_seed_ok ]; then ' +
  '[ -d /opt/phx/mix_home ] && export MIX_HOME=/opt/phx/mix_home; ' +
  'fi; ' +
  'if [ -n "${PHX_PS1:-}" ]; then export PS1="$PHX_PS1"; fi; unset PHX_PS1; ' +
  'exec /bin/bash --norc -i';

export const DEFAULT_TERMINAL_ARGS = Object.freeze(["-c", DEFAULT_TERMINAL_BOOTSTRAP_CMD]);

const XTERM_CSS_HREF = "/vendor/xterm.min.css";
const XTERM_JS_SRC = "/vendor/xterm.min.js";
const XTERM_FIT_SRC = "/vendor/addon-fit.min.js";

const OSC52_MAX_B64_LEN = 87384; // base64 of 64 KiB
const OSC52_MAX_BYTES = 65536;
const OSC52_SELECTION_RE = /^[cp]*$/;
const OSC52_BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

// Write-only OSC 52 clipboard handler: blocks "?" read queries unconditionally,
// enforces 64 KiB cap before and after base64 decode, and requires active focus.
export function handleOsc52Clipboard(
  data,
  {
    doc = typeof document !== "undefined" ? document : null,
    nav = typeof navigator !== "undefined" ? navigator : null,
    isTerminalActive = null,
    atobFn = typeof globalThis.atob === "function" ? globalThis.atob : null,
  } = {}
) {
  if (typeof data !== "string") return true;
  const sep = data.indexOf(";");
  if (sep === -1) return true;
  const selection = data.slice(0, sep);
  const payload = data.slice(sep + 1);
  if (!payload || payload === "?") return true;
  if (!OSC52_SELECTION_RE.test(selection)) return true;
  if (payload.length > OSC52_MAX_B64_LEN || !OSC52_BASE64_RE.test(payload)) return true;
  if (!doc || doc.visibilityState === "hidden" || typeof doc.hasFocus !== "function" || !doc.hasFocus()) {
    return true;
  }
  if (typeof isTerminalActive === "function" && !isTerminalActive()) return true;
  if (typeof atobFn !== "function") return true;
  try {
    const bin = atobFn(payload);
    if (bin.length > OSC52_MAX_BYTES) return true;
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    Promise.resolve(nav?.clipboard?.writeText?.(text)).catch(() => {});
  } catch {}
  return true;
}

let xtermLoadPromise = null;

function ensureStylesheet(doc, href, attrName) {
  const existing = doc.querySelector(`link[${attrName}="1"]`) ||
    Array.from(doc.querySelectorAll('link[rel="stylesheet"]')).find(
      (el) => el.getAttribute("href") === href
    );
  if (existing) return Promise.resolve();

  return new Promise((resolve) => {
    const link = doc.createElement("link");
    link.rel = "stylesheet";
    link.href = href;
    link.setAttribute(attrName, "1");
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    link.addEventListener("load", done, { once: true });
    link.addEventListener("error", done, { once: true });
    (doc.head || doc.documentElement).appendChild(link);
    // Fallback in case browser already cached stylesheet without firing load
    setTimeout(done, 1500);
  });
}

function loadClassicScript(doc, src, attrName) {
  const existing = doc.querySelector(`script[${attrName}="1"]`);
  if (existing) {
    if (existing.dataset.loaded === "1") return Promise.resolve();
    return new Promise((resolve, reject) => {
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener(
        "error",
        () => reject(new Error(`Failed to load ${src}`)),
        { once: true }
      );
    });
  }

  return new Promise((resolve, reject) => {
    const script = doc.createElement("script");
    script.src = src;
    script.async = false;
    script.setAttribute(attrName, "1");
    script.addEventListener(
      "load",
      () => {
        script.dataset.loaded = "1";
        resolve();
      },
      { once: true }
    );
    script.addEventListener(
      "error",
      () => {
        script.remove();
        reject(new Error(`Failed to load ${src}`));
      },
      { once: true }
    );
    (doc.head || doc.documentElement).appendChild(script);
  });
}

function resolveXtermGlobals(win = globalThis.window) {
  const TerminalCtor = win?.Terminal || null;
  const FitAddonCtor =
    win?.FitAddon?.FitAddon ||
    (typeof win?.FitAddon === "function" ? win.FitAddon : null);
  return { Terminal: TerminalCtor, FitAddon: FitAddonCtor };
}

/**
 * Lazily loads vendored xterm.js + FitAddon + xterm.min.css once on demand.
 * @returns {Promise<{ Terminal: Function, FitAddon: Function }>}
 */
export function ensureXtermLoaded({
  win = typeof window !== "undefined" ? window : null,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!win || !doc) {
    return Promise.reject(new Error("xterm.js requires a browser document environment"));
  }

  const already = resolveXtermGlobals(win);
  if (typeof already.Terminal === "function" && typeof already.FitAddon === "function") {
    return ensureStylesheet(doc, XTERM_CSS_HREF, "data-phx-xterm-css").then(() => already);
  }

  if (xtermLoadPromise) return xtermLoadPromise;

  xtermLoadPromise = (async () => {
    await ensureStylesheet(doc, XTERM_CSS_HREF, "data-phx-xterm-css");
    if (typeof resolveXtermGlobals(win).Terminal !== "function") {
      await loadClassicScript(doc, XTERM_JS_SRC, "data-phx-xterm-js");
    }
    if (typeof resolveXtermGlobals(win).FitAddon !== "function") {
      await loadClassicScript(doc, XTERM_FIT_SRC, "data-phx-xterm-fit");
    }
    const loaded = resolveXtermGlobals(win);
    if (typeof loaded.Terminal !== "function" || typeof loaded.FitAddon !== "function") {
      throw new Error("Vendored xterm.js or FitAddon did not initialize properly");
    }
    return loaded;
  })().catch((err) => {
    xtermLoadPromise = null;
    throw err;
  });

  return xtermLoadPromise;
}

function sanitizeTerminalText(text) {
  return String(text ?? "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "");
}

function formatPtyEndReason(endInfo, fallbackCode = null) {
  if (!endInfo || typeof endInfo !== "object") {
    return fallbackCode === null ? "ended" : `exit code ${fallbackCode}`;
  }
  switch (endInfo.type) {
    case "exit":
      return `exit code ${endInfo.code ?? 0}`;
    case "signal":
      return `signal ${endInfo.signal}`;
    case "lost":
      return "VM connection lost";
    case "closed":
      return "session closed";
    default:
      return "ended";
  }
}

/**
 * Creates a real interactive Linux PTY terminal session mounted inside `mountEl`.
 *
 * @param {HTMLElement} mountEl
 * @param {{
 *   id?: string,
 *   getVm: () => any,
 *   onStatus?: (status: string, detail: string) => void,
 *   onExit?: (info: { type: string, code?: number | null, signal?: number }) => void,
 *   cwd?: string,
 *   shell?: string,
 *   args?: string[],
 *   env?: Record<string, string>,
 *   fontSize?: number,
 *   theme?: Record<string, string>,
 * }} options
 */
export function createTerminalSession(
  mountEl,
  {
    id = "",
    getVm,
    onStatus = null,
    onExit = null,
    cwd = "/workspace/app",
    shell = "/bin/bash",
    args = DEFAULT_TERMINAL_ARGS,
    env = null,
    fontSize = 12.5,
    theme = OBSIDIAN_TERMINAL_THEME,
  } = {}
) {
  if (!mountEl) {
    throw new Error("createTerminalSession requires a valid mountEl");
  }

  const doc = mountEl.ownerDocument || globalThis.document;
  const win = doc?.defaultView || globalThis.window;

  let destroyed = false;
  let status = "loading";
  let term = null;
  let fitAddon = null;
  let resizeObserver = null;
  let rafId = 0;
  let lastCols = 0;
  let lastRows = 0;

  let pty = null;
  let lastBoundVm = null;
  let explicitVm = null;
  let outputReader = null;
  let stdinWriter = null;
  let spawnGen = 0;
  let spawning = false;
  let awaitingRestart = false;
  let waitingNoticeShown = false;
  let hasConnectedOnce = false;

  const textEncoder = new TextEncoder();

  // Dedicated inner container so xterm layout & Obsidian background stay crisp
  const containerEl = doc.createElement("div");
  containerEl.className = "phx-xterm-container";
  containerEl.style.width = "100%";
  containerEl.style.height = "100%";
  containerEl.style.minHeight = "0";
  containerEl.style.minWidth = "0";
  containerEl.style.overflow = "hidden";
  containerEl.style.background = theme?.background || OBSIDIAN_TERMINAL_THEME.background;
  mountEl.replaceChildren(containerEl);

  function setStatus(nextStatus, detail = "") {
    status = nextStatus;
    if (typeof onStatus === "function") {
      try {
        onStatus(nextStatus, detail);
      } catch {}
    }
  }

  function writeToActivePty(data) {
    if (!pty || destroyed) return Promise.resolve(false);
    const active = pty;
    if (typeof active.write === "function") {
      return Promise.resolve(active.write(data))
        .then(() => true)
        .catch(() => false);
    }
    if (active.stdin && typeof active.stdin.getWriter === "function") {
      try {
        if (!stdinWriter) stdinWriter = active.stdin.getWriter();
        const payload = typeof data === "string" ? textEncoder.encode(data) : data;
        return stdinWriter
          .write(payload)
          .then(() => true)
          .catch(() => false);
      } catch {
        return Promise.resolve(false);
      }
    }
    return Promise.resolve(false);
  }

  function teardownActivePty() {
    const proc = pty;
    const reader = outputReader;
    const writer = stdinWriter;
    pty = null;
    lastBoundVm = null;
    outputReader = null;
    stdinWriter = null;

    if (reader) {
      try {
        Promise.resolve(reader.cancel()).catch(() => {});
      } catch {}
      try {
        reader.releaseLock();
      } catch {}
    }
    if (writer) {
      try {
        Promise.resolve(writer.close()).catch(() => {});
      } catch {}
      try {
        writer.releaseLock();
      } catch {}
    }
    if (proc) {
      try {
        proc.kill?.("SIGHUP");
      } catch {}
      try {
        Promise.resolve(proc.close?.()).catch(() => {});
      } catch {}
    }
  }

  function fitNow() {
    if (destroyed || !fitAddon || !term) return;
    if (containerEl.clientWidth <= 0 || containerEl.clientHeight <= 0) return;
    try {
      fitAddon.fit();
    } catch {
      return;
    }
    const cols = Math.max(2, term.cols || 80);
    const rows = Math.max(2, term.rows || 24);
    if (pty && typeof pty.resize === "function" && (cols !== lastCols || rows !== lastRows)) {
      lastCols = cols;
      lastRows = rows;
      try {
        pty.resize(cols, rows);
      } catch {}
    }
  }

  function scheduleFit() {
    if (destroyed || !fitAddon || !term) return;
    if (rafId) return;
    const rAF = win?.requestAnimationFrame || globalThis.requestAnimationFrame;
    if (typeof rAF === "function") {
      rafId = rAF(() => {
        rafId = 0;
        fitNow();
      });
    } else {
      fitNow();
    }
  }

  async function pumpOutput(proc, myGen) {
    const stream = proc?.output || proc?.stdout || null;
    const decoder = new TextDecoder("utf-8", { fatal: false });
    let reader = null;

    try {
      if (stream && typeof stream.getReader === "function") {
        reader = stream.getReader();
        outputReader = reader;
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (destroyed || myGen !== spawnGen) break;
          if (value !== undefined && value !== null) {
            const text =
              typeof value === "string"
                ? value
                : decoder.decode(value, { stream: true });
            if (text && term) {
              term.write(text);
            }
          }
        }
        const tail = decoder.decode();
        if (tail && term && !destroyed && myGen === spawnGen) {
          term.write(tail);
        }
      }
    } catch {
      // Stream closed or connection dropped; handled below via proc.ended
    } finally {
      if (reader) {
        try {
          reader.releaseLock();
        } catch {}
        if (outputReader === reader) outputReader = null;
      }
    }

    let endInfo = null;
    if (proc?.ended && typeof proc.ended.then === "function") {
      try {
        endInfo = await proc.ended;
      } catch (err) {
        endInfo = { type: "lost", error: err?.message || String(err) };
      }
    }

    if (destroyed || myGen !== spawnGen) return;

    if (pty === proc) {
      pty = null;
      stdinWriter = null;
    }
    spawning = false;
    awaitingRestart = true;

    const reason = sanitizeTerminalText(formatPtyEndReason(endInfo, proc?.exitCode ?? null));
    if (term) {
      term.write(
        `\r\n\x1b[38;5;244m[Shell exited (${reason}). Press Enter to restart shell...]\x1b[0m\r\n`
      );
    }
    setStatus("exited", reason);
    if (typeof onExit === "function") {
      try {
        onExit(endInfo || { type: "exit", code: proc?.exitCode ?? 0 });
      } catch {}
    }
  }

  async function spawnShell({ isRestart = false } = {}) {
    if (destroyed || !term) return false;
    const myGen = ++spawnGen;
    teardownActivePty();
    awaitingRestart = false;

    const vm = explicitVm || (typeof getVm === "function" ? getVm() : null);
    if (!vm || typeof vm.spawn !== "function") {
      spawning = false;
      setStatus("waiting", "Waiting for Linux VM...");
      if (!waitingNoticeShown && term) {
        waitingNoticeShown = true;
        term.write("\x1b[38;5;244m[Waiting for Linux VM to finish booting...]\x1b[0m\r\n");
      }
      return false;
    }

    spawning = true;
    waitingNoticeShown = false;
    setStatus("connecting", "Starting bash...");

    fitNow();
    const cols = Math.max(2, term.cols || 80);
    const rows = Math.max(2, term.rows || 24);

    const spawnEnv = {
      ...DEFAULT_TERMINAL_ENV,
      ...(env && typeof env === "object" ? env : {}),
    };
    if (spawnEnv.PS1 && !spawnEnv.PHX_PS1) {
      spawnEnv.PHX_PS1 = spawnEnv.PS1;
    }

    try {
      const spawnArgs = Array.isArray(args) ? [...args] : [...DEFAULT_TERMINAL_ARGS];
      const proc = await vm.spawn(shell, spawnArgs, {
        pty: true,
        cols,
        rows,
        user: "root",
        cwd,
        term: spawnEnv.TERM || "xterm-256color",
        env: spawnEnv,
      });

      if (destroyed || myGen !== spawnGen) {
        try {
          proc.kill?.("SIGHUP");
        } catch {}
        try {
          Promise.resolve(proc.close?.()).catch(() => {});
        } catch {}
        return false;
      }

      pty = proc;
      lastBoundVm = vm;
      lastCols = cols;
      lastRows = rows;
      spawning = false;
      hasConnectedOnce = true;

      setStatus("connected", isRestart ? "Reconnected" : "Connected");
      // Start streaming output without blocking caller
      pumpOutput(proc, myGen);
      // Sync size in case container resized while spawn was in flight
      scheduleFit();
      return true;
    } catch (err) {
      if (destroyed || myGen !== spawnGen) return false;
      spawning = false;
      awaitingRestart = true;
      const msg = sanitizeTerminalText(err?.message || String(err));
      if (term) {
        term.write(
          `\r\n\x1b[38;5;203m[Failed to start shell (${msg})]\x1b[0m\r\n` +
            `\x1b[38;5;244m[Press Enter to restart shell...]\x1b[0m\r\n`
        );
      }
      setStatus("error", msg);
      return false;
    }
  }

  const ready = (async () => {
    try {
      setStatus("loading", "Loading terminal...");
      const { Terminal, FitAddon } = await ensureXtermLoaded({ win, doc });
      if (destroyed) return false;

      term = new Terminal({
        fontFamily:
          '"SF Mono", "JetBrains Mono", ui-monospace, Menlo, Monaco, Consolas, monospace',
        fontSize,
        lineHeight: 1.28,
        cursorBlink: true,
        cursorStyle: "bar",
        scrollback: 4000,
        allowTransparency: false,
        convertEol: false,
        theme: { ...OBSIDIAN_TERMINAL_THEME, ...(theme || {}) },
      });

      fitAddon = new FitAddon();
      term.loadAddon(fitAddon);
      term.open(containerEl);

      if (typeof term.parser?.registerOscHandler === "function") {
        const isTerminalActiveAndFocused = () => {
          if (destroyed || !term) return false;
          if (containerEl.clientWidth <= 0 || containerEl.clientHeight <= 0) return false;
          const activeEl = doc?.activeElement || null;
          if (!activeEl) return false;
          if (term.textarea && activeEl === term.textarea) return true;
          return typeof containerEl.contains === "function" && containerEl.contains(activeEl);
        };
        term.parser.registerOscHandler(52, (data) =>
          handleOsc52Clipboard(data, {
            doc,
            nav: win?.navigator || globalThis.navigator,
            isTerminalActive: isTerminalActiveAndFocused,
            atobFn: win?.atob || globalThis.atob,
          })
        );
      }

      term.onData((data) => {
        if (destroyed) return;
        if (awaitingRestart) {
          if (data.includes("\r") || data.includes("\n")) {
            spawnShell({ isRestart: true }).catch(() => {});
          }
          return;
        }
        if (pty) {
          writeToActivePty(data);
        } else if (!spawning && (data.includes("\r") || data.includes("\n"))) {
          spawnShell({ isRestart: false }).catch(() => {});
        }
      });

      if (typeof win?.ResizeObserver === "function") {
        resizeObserver = new win.ResizeObserver(() => {
          scheduleFit();
        });
        resizeObserver.observe(mountEl);
        resizeObserver.observe(containerEl);
      }

      scheduleFit();
      return await spawnShell({ isRestart: false });
    } catch (err) {
      if (destroyed) return false;
      const msg = sanitizeTerminalText(err?.message || String(err));
      setStatus("error", msg);
      const fallback = doc.createElement("div");
      fallback.style.padding = "12px 14px";
      fallback.style.color = "#f87171";
      fallback.style.fontFamily = "ui-monospace, Menlo, monospace";
      fallback.style.fontSize = "12px";
      fallback.textContent = `Terminal failed to initialize (${msg})`;
      containerEl.replaceChildren(fallback);
      return false;
    }
  })();

  async function restart() {
    if (destroyed) return false;
    await ready.catch(() => false);
    if (destroyed) return false;
    return spawnShell({ isRestart: true });
  }

  async function rebindVm(nextVm, options = {}) {
    if (destroyed) return false;
    await ready.catch(() => false);
    if (destroyed) return false;

    let forceRespawn = Boolean(options?.forceRespawn);
    if (
      nextVm &&
      typeof nextVm === "object" &&
      typeof nextVm.spawn !== "function" &&
      "forceRespawn" in nextVm
    ) {
      forceRespawn = Boolean(nextVm.forceRespawn);
      explicitVm = null;
    } else if (nextVm && typeof nextVm.spawn === "function") {
      explicitVm = nextVm;
    } else if (nextVm === undefined || nextVm === null) {
      explicitVm = null;
    }

    const currentVm = explicitVm || (typeof getVm === "function" ? getVm() : null);
    if (!forceRespawn && pty && currentVm && lastBoundVm === currentVm) {
      return true;
    }
    if (term && hasConnectedOnce) {
      term.write("\r\n\x1b[38;5;75m[Reconnecting terminal to Linux VM...]\x1b[0m\r\n");
    }
    return spawnShell({ isRestart: hasConnectedOnce });
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    explicitVm = null;
    spawnGen += 1;
    awaitingRestart = false;
    spawning = false;

    if (rafId) {
      const cAF = win?.cancelAnimationFrame || globalThis.cancelAnimationFrame;
      try {
        cAF?.(rafId);
      } catch {}
      rafId = 0;
    }

    if (resizeObserver) {
      try {
        resizeObserver.disconnect();
      } catch {}
      resizeObserver = null;
    }

    teardownActivePty();

    if (term) {
      try {
        term.dispose();
      } catch {}
      term = null;
    }
    fitAddon = null;

    try {
      mountEl.replaceChildren();
    } catch {}

    setStatus("destroyed", "");
  }

  return {
    id,
    ready,
    fit: scheduleFit,
    fitNow,
    focus() {
      if (!destroyed && term) {
        try {
          term.focus();
        } catch {}
      }
    },
    write(data) {
      return writeToActivePty(data);
    },
    clear() {
      if (!destroyed && term) {
        try {
          term.clear();
        } catch {}
      }
    },
    restart,
    rebindVm,
    getStatus() {
      return status;
    },
    getColsRows() {
      return {
        cols: term?.cols || lastCols || 80,
        rows: term?.rows || lastRows || 24,
      };
    },
    destroy,
  };
}
