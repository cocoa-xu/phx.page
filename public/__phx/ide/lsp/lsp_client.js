// Direct Expert LSP VM process lifecycle, OPFS cache overlay mounts,
// and CodeMirror 6 Compartment extension factory.

import { renderMarkdownToDom } from "../shared/markdown_dom.js";
import {
  encodeLspFrame,
  pathToUri,
  uriToRelPath,
  isLspPath,
  offsetToPos,
  formatHoverContent,
  findWarmupHoverPos,
  lspDiagnosticsToCm,
  extractDefinitionTarget,
  lspFormattingEditsToChanges,
  mapCompletionItems,
  createHoverLruCache,
  createLspRpcSession,
  createLspDocTracker,
  pumpLspStdout,
  pumpLspStderr,
  buildInitializeParams,
  buildDidChangeConfigParams,
} from "./lsp_protocol.js";

function buildExpertOverlayMountScript(resetBuild) {
  const resetCmd = resetBuild
    ? "if mountpoint -q /workspace/app/.expert; then rm -rf /workspace/app/.expert/build || true; else rm -rf /data/expert_ws/upper/build /tmp/expert_ws/upper/build || true; fi"
    : "";
  return `
      set -e
      mkdir -p /workspace/app/.expert /opt/expert_cache
      if mountpoint -q /data; then
        BASE=/data
        if grep -qE ' /workspace/app/\\.expert overlay .*upperdir=/tmp/' /proc/mounts 2>/dev/null; then
          umount /workspace/app/.expert || umount -l /workspace/app/.expert || true
        fi
        if grep -qE ' /opt/expert_cache overlay .*upperdir=/tmp/' /proc/mounts 2>/dev/null; then
          umount /opt/expert_cache || umount -l /opt/expert_cache || true
        fi
      else
        BASE=/tmp
      fi
      ${resetCmd}
      mkdir -p "$BASE/expert_ws/upper" "$BASE/expert_ws/work" "$BASE/expert_cache/upper" "$BASE/expert_cache/work"
      if ! mountpoint -q /workspace/app/.expert && [ -d /opt/phx/expert_workspace ]; then
        mount -t overlay overlay -o "lowerdir=/opt/phx/expert_workspace,upperdir=$BASE/expert_ws/upper,workdir=$BASE/expert_ws/work" /workspace/app/.expert
      fi
      if ! mountpoint -q /opt/expert_cache && [ -d /opt/phx/expert_cache ]; then
        mount -t overlay overlay -o "lowerdir=/opt/phx/expert_cache,upperdir=$BASE/expert_cache/upper,workdir=$BASE/expert_cache/work" /opt/expert_cache
      fi
      [ ! -e /root/.mix ] && [ -d /opt/phx/mix_home ] && ln -s /opt/phx/mix_home /root/.mix || true
      [ ! -e /root/.hex ] && [ -d /opt/phx/hex_home ] && ln -s /opt/phx/hex_home /root/.hex || true
    `;
}

const EXPERT_KILL_SWEEP_SCRIPT = `
          if [ -f /run/expert.pgid ]; then
            PGID=$(cat /run/expert.pgid 2>/dev/null | tr -dc '0-9' || true)
            if [ -n "$PGID" ] && [ "$PGID" -gt 1 ] 2>/dev/null; then
              kill -TERM -"$PGID" 2>/dev/null || true
              sleep 0.2
              kill -KILL -"$PGID" 2>/dev/null || true
            fi
            rm -f /run/expert.pgid
          fi
          pkill -9 -f "[e]xpert-project-" 2>/dev/null || true
          pkill -9 -f "[s]tart_expert" 2>/dev/null || true
          pkill -9 -f "[x]p_expert" 2>/dev/null || true
          pkill -9 -f "/opt/phx/[e]xpert/" 2>/dev/null || true
        `;

export function createExpertLspManager({
  getVm,
  execInVm,
  getPresetKey,
  getOpenDocs,
  getViewsForPath,
  onStateChange = () => {},
  onJumpToLocation = () => {},
  onLog = () => {},
  cm = null,
  highlightCode = null,
  ensureTmHighlighter = null,
}) {
  let state = "off"; // "off" | "starting" | "indexing" | "ready" | "error"
  let statusMsg = "";
  let gen = 0;
  let startToken = 0;
  let activeStopPromise = null;
  let proc = null;
  let stdinWriter = null;
  let warmupSucceeded = false;
  let stderrLines = [];
  let startupWatchdog = null;

  const activeProgress = new Map();
  const diagnosticsByUri = new Map();
  const hoverCache = createHoverLruCache();

  const rpc = createLspRpcSession({ getWriter: () => stdinWriter });
  const docTracker = createLspDocTracker({
    isActive: () => state !== "off" && Boolean(stdinWriter),
    sendNotification: rpc.sendNotification,
    invalidateHoverCache: (uri) => hoverCache.invalidate(uri),
    getPresetKey,
  });

  function countDiags() {
    let errors = 0;
    let warnings = 0;
    for (const list of diagnosticsByUri.values()) {
      for (const d of list) {
        if (d.severity === 1) errors++;
        else if (d.severity === 2) warnings++;
      }
    }
    return { errors, warnings };
  }

  function emitState(nextState, msg = statusMsg) {
    state = nextState;
    statusMsg = msg;
    const { errors, warnings } = countDiags();
    onStateChange({
      state,
      message: statusMsg,
      errors,
      warnings,
      stderrTail: stderrLines.slice(-20).join("\n"),
    });
  }

  function clearStartupWatchdog() {
    if (startupWatchdog) {
      clearTimeout(startupWatchdog);
      startupWatchdog = null;
    }
  }

  function fireSilentHoverWarmup(myGen) {
    if (myGen !== gen || !stdinWriter || warmupSucceeded) return;
    const first = docTracker.getFirstOpenDoc();
    if (!first) return;
    const [uri, entry] = first;
    const pos = findWarmupHoverPos(entry.text);
    const cacheKey = `${uri}@${entry.version}:${pos.line}:${pos.character}`;
    rpc
      .sendRequest("textDocument/hover", { textDocument: { uri }, position: pos }, 5000)
      .then((res) => {
        if (myGen !== gen) return;
        const text = formatHoverContent(res?.contents).trim();
        if (text) {
          warmupSucceeded = true;
          hoverCache.set(cacheKey, text);
        }
      })
      .catch(() => {});
  }

  function applyDiagnosticsToViews(uri, lspDiags) {
    if (!cm || typeof cm.setDiagnostics !== "function") return;
    const relPath = uriToRelPath(uri);
    const views = getViewsForPath(relPath) || [];
    for (const view of views) {
      const cmDiags = lspDiagnosticsToCm(view.state.doc, lspDiags);
      view.dispatch(cm.setDiagnostics(view.state, cmDiags));
    }
  }

  function markReadyWithWarmup() {
    clearStartupWatchdog();
    emitState("ready", "Expert LSP ready");
    if (!warmupSucceeded) {
      const curGen = gen;
      setTimeout(() => fireSilentHoverWarmup(curGen), 40);
    }
  }

  function handleMessage(msg) {
    if (msg.method && msg.id !== undefined) {
      if (msg.method === "workspace/configuration") {
        const items = msg.params?.items || [];
        rpc.sendRaw({ jsonrpc: "2.0", id: msg.id, result: items.map(() => ({})) });
      } else {
        rpc.sendRaw({ jsonrpc: "2.0", id: msg.id, result: null });
      }
      return;
    }

    if (rpc.handleResponse(msg)) return;

    if (msg.method === "textDocument/publishDiagnostics") {
      const uri = msg.params?.uri;
      const list = msg.params?.diagnostics || [];
      if (uri) {
        diagnosticsByUri.set(uri, list);
        applyDiagnosticsToViews(uri, list);
        emitState(state, statusMsg);
      }
      return;
    }

    if (msg.method === "$/progress") {
      const tok = String(msg.params?.token ?? "");
      const val = msg.params?.value || {};
      if (val.kind === "begin") {
        const title = val.title || "Indexing";
        activeProgress.set(tok, title);
        if (state === "starting" || state === "indexing") {
          emitState("indexing", val.message ? `${title} (${val.message})` : title);
        }
      } else if (val.kind === "report") {
        const title = activeProgress.get(tok) || "Indexing";
        if (state === "starting" || state === "indexing") {
          emitState("indexing", val.message ? `${title} (${val.message})` : title);
        }
      } else if (val.kind === "end") {
        activeProgress.delete(tok);
        if (activeProgress.size === 0 && (state === "starting" || state === "indexing")) {
          markReadyWithWarmup();
        }
      }
      return;
    }

    if (msg.method === "window/logMessage" || msg.method === "window/showMessage") {
      const text = msg.params?.message || "";
      if (text) onLog(`[expert] ${text}`);
      if (text.toLowerCase().includes("reindexed") && state === "indexing") {
        markReadyWithWarmup();
      }
    }
  }

  async function mountExpertOverlays(resetBuild = false) {
    const r = await execInVm(buildExpertOverlayMountScript(resetBuild));
    if (r.code !== 0) {
      throw new Error(r.stderr.trim() || `Failed to mount Expert overlays (exit=${r.code})`);
    }
  }

  async function start({ resetBuild = false } = {}) {
    const vm = getVm();
    if (!vm) throw new Error("VM is not running");
    const myStartToken = ++startToken;
    const prevState = state;
    const hadActiveHandle = Boolean(proc || stdinWriter);
    stderrLines = [];
    activeProgress.clear();
    hoverCache.clear();
    warmupSucceeded = false;
    if (typeof ensureTmHighlighter === "function") {
      ensureTmHighlighter().catch(() => {});
    }
    emitState("starting", "Mounting OPFS overlays...");

    await stop({
      preserveState: true,
      fromStart: true,
      forceSweep: Boolean(resetBuild),
      prevState,
      hadActiveHandle,
    });
    if (myStartToken !== startToken) return;
    const myGen = ++gen;
    docTracker.clear();
    diagnosticsByUri.clear();

    const presetKey = getPresetKey();
    const isLowRam = presetKey === "4c-1g" || presetKey === "1c-1g";
    const timeoutMs = isLowRam ? 90000 : 60000;
    startupWatchdog = setTimeout(() => {
      if (myGen === gen && (state === "starting" || state === "indexing")) {
        onLog(`[expert] Startup watchdog fired after ${timeoutMs}ms`);
        const stopTask = stop({ preserveError: true, fromStart: true, forceSweep: true });
        const afterStopGen = gen;
        stopTask
          .then(() => {
            if (afterStopGen === gen && myStartToken === startToken) {
              emitState("error", "Expert LSP startup timed out");
            }
          })
          .catch(() => {});
      }
    }, timeoutMs);

    try {
      const hasExpert = await execInVm(
        "[ -x /opt/phx/bin/start-expert-ide ] && [ -x /opt/phx/expert/bin/start_expert ] && echo YES || echo NO"
      );
      if (myGen !== gen) return;
      if (!hasExpert.stdout.includes("YES")) {
        throw new Error(
          "Expert LSP binaries (/opt/phx/bin/start-expert-ide or /opt/phx/expert/bin/start_expert) not present in phx-poc.erofs"
        );
      }

      await mountExpertOverlays(resetBuild);
      if (myGen !== gen) return;

      emitState("starting", "Starting Expert LSP...");
      const sched = isLowRam ? "1:1" : "2:2";
      const spawned = await vm.spawn(
        "nice",
        ["-n", "10", "/opt/phx/bin/start-expert-ide"],
        {
          pty: false,
          cwd: "/workspace/app",
          user: "root",
          env: {
            HOME: "/root",
            XDG_CACHE_HOME: "/opt/expert_cache",
            EXPERT_ENGINE_SCHEDULERS: sched,
            LANG: "C.UTF-8",
          },
        }
      );

      if (myGen !== gen) {
        try { await spawned.kill?.("SIGKILL"); } catch {}
        try { await spawned.close?.(); } catch {}
        return;
      }

      proc = spawned;
      stdinWriter = proc.stdin.getWriter();
      pumpLspStdout({
        reader: proc.stdout.getReader(),
        isCurrentGen: () => myGen === gen,
        onMessage: handleMessage,
        onLog,
        onExit: () => {
          if (myGen === gen && state !== "off") {
            emitState("error", "Expert LSP exited unexpectedly");
          }
        },
      });
      pumpLspStderr({
        reader: proc.stderr.getReader(),
        isCurrentGen: () => myGen === gen,
        pushLine: (l) => {
          const t = l.trim();
          if (!t) return;
          stderrLines.push(t);
          if (stderrLines.length > 60) stderrLines.shift();
        },
      });

      const tInit = performance.now();
      await rpc.sendRequest("initialize", buildInitializeParams(), 30000);

      if (myGen !== gen) return;
      onLog(`[expert] initialize OK in ${Math.round(performance.now() - tInit)} ms`);
      rpc.sendNotification("initialized", {});
      rpc.sendNotification("workspace/didChangeConfiguration", buildDidChangeConfigParams(isLowRam));

      emitState("indexing", "Warming Expert engine...");
      for (const d of getOpenDocs() || []) {
        docTracker.ensureDocOpened(d.path, d.content);
      }

      setTimeout(() => fireSilentHoverWarmup(myGen), 80);

      setTimeout(() => {
        if (myGen === gen && state === "indexing" && activeProgress.size === 0) {
          clearStartupWatchdog();
          emitState("ready", "Expert LSP ready");
          if (!warmupSucceeded) fireSilentHoverWarmup(myGen);
        }
      }, 6000);
    } catch (err) {
      if (myGen !== gen) return;
      clearStartupWatchdog();
      onLog(`[expert] Start failed (${err.message})`);
      const stopTask = stop({ preserveError: true, fromStart: true, forceSweep: true });
      const afterStopGen = gen;
      await stopTask;
      if (afterStopGen === gen && myStartToken === startToken) {
        emitState("error", err.message);
      }
    }
  }

  async function stop({
    preserveError = false,
    preserveState = false,
    forceSweep = false,
    fromStart = false,
    prevState = state,
    hadActiveHandle = Boolean(proc || stdinWriter),
  } = {}) {
    if (!fromStart) startToken++;
    const myStopGen = ++gen;
    const shouldSweep = Boolean(
      forceSweep || prevState !== "off" || hadActiveHandle || proc || stdinWriter
    );
    clearStartupWatchdog();
    docTracker.clear();
    activeProgress.clear();
    hoverCache.clear();
    warmupSucceeded = false;
    rpc.rejectAll("Expert LSP stopped");

    for (const uri of diagnosticsByUri.keys()) {
      applyDiagnosticsToViews(uri, []);
    }
    diagnosticsByUri.clear();

    const runStop = async () => {
      const curWriter = stdinWriter;
      stdinWriter = null;
      if (curWriter) {
        try {
          const shutdownFrame = encodeLspFrame({
            jsonrpc: "2.0",
            id: rpc.nextId(),
            method: "shutdown",
            params: null,
          });
          await curWriter.write(shutdownFrame).catch(() => {});
          await new Promise((r) => setTimeout(r, 250));
          const exitFrame = encodeLspFrame({
            jsonrpc: "2.0",
            method: "exit",
            params: null,
          });
          await curWriter.write(exitFrame).catch(() => {});
        } catch {}
        try { curWriter.releaseLock(); } catch {}
      }

      const curProc = proc;
      proc = null;
      if (curProc) {
        try { await curProc.kill?.("SIGTERM"); } catch {}
        try { await curProc.close?.(); } catch {}
      }

      const vm = getVm();
      if (vm && shouldSweep) {
        await execInVm(EXPERT_KILL_SWEEP_SCRIPT).catch(() => {});
      }

      if (!preserveError && !preserveState && myStopGen === gen) {
        emitState("off", "Off");
      }
    };

    const prev = activeStopPromise || Promise.resolve();
    const next = prev.then(runStop, runStop);
    activeStopPromise = next.finally(() => {
      if (activeStopPromise === next) activeStopPromise = null;
    });
    return next;
  }

  function createCmExtensions(relPath) {
    if (!isLspPath(relPath) || !cm) return [];
    const { EditorView, keymap, hoverTooltip, autocompletion } = cm;
    const uri = pathToUri(relPath);

    const doDefinition = async (view, offset) => {
      if (state !== "ready" && state !== "indexing") return false;
      docTracker.flushPendingChange(relPath);
      const pos = offsetToPos(view.state.doc, offset);
      try {
        const res = await rpc.sendRequest(
          "textDocument/definition",
          { textDocument: { uri }, position: pos },
          12000
        );
        const target = extractDefinitionTarget(res);
        if (!target) return false;
        onJumpToLocation(target);
        return true;
      } catch (err) {
        onLog(`[expert] definition error (${err.message})`);
        return false;
      }
    };

    const doFormat = async (view) => {
      if (state !== "ready") return false;
      docTracker.flushPendingChange(relPath);
      const startDoc = view.state.doc;
      try {
        const edits = await rpc.sendRequest(
          "textDocument/formatting",
          { textDocument: { uri }, options: { tabSize: 2, insertSpaces: true } },
          15000
        );
        if (!Array.isArray(edits) || edits.length === 0) return true;
        if (view.state.doc !== startDoc) {
          onLog("[expert] Formatting aborted (document changed during LSP request)");
          return false;
        }
        view.dispatch({ changes: lspFormattingEditsToChanges(startDoc, edits) });
        return true;
      } catch (err) {
        onLog(`[expert] formatting error (${err.message})`);
        return false;
      }
    };

    const hoverExt = hoverTooltip(
      async (view, pos) => {
        if (state !== "ready" && state !== "indexing") return null;
        docTracker.flushPendingChange(relPath);
        const lspPos = offsetToPos(view.state.doc, pos);
        const docVersion = docTracker.getDocVersion(uri);
        const cacheKey = `${uri}@${docVersion}:${lspPos.line}:${lspPos.character}`;

        let text = hoverCache.get(cacheKey);
        if (text === undefined) {
          try {
            const res = await rpc.sendRequest(
              "textDocument/hover",
              { textDocument: { uri }, position: lspPos },
              6000
            );
            const formatted = formatHoverContent(res?.contents).trim();
            text = formatted || null;
            if (text) {
              warmupSucceeded = true;
              hoverCache.set(cacheKey, text);
            } else if (state === "ready") {
              hoverCache.set(cacheKey, null);
            }
          } catch {
            return null;
          }
        }

        if (!text) return null;
        const renderedText = text;
        return {
          pos,
          above: true,
          create() {
            const dom = document.createElement("div");
            dom.className = "lsp-hover-tip";
            dom.appendChild(renderMarkdownToDom(renderedText, { highlightCode }));
            return { dom };
          },
        };
      },
      { hoverTime: 180 }
    );

    const completionExt = autocompletion({
      override: [
        async (ctx) => {
          if (state !== "ready") return null;
          if (!ctx.explicit && !ctx.matchBefore(/[A-Za-z0-9_@.:%<]+$/)) return null;
          docTracker.flushPendingChange(relPath);
          const startDoc = ctx.state.doc;
          const startPos = ctx.pos;
          try {
            const res = await rpc.sendRequest(
              "textDocument/completion",
              { textDocument: { uri }, position: offsetToPos(startDoc, startPos) },
              8000
            );
            const items = Array.isArray(res) ? res : res?.items || [];
            if (!items.length) return null;
            const word = ctx.matchBefore(/[A-Za-z0-9_?!]+$/);
            const from = word ? word.from : startPos;
            return {
              from,
              options: mapCompletionItems(items, startDoc, startPos),
            };
          } catch {
            return null;
          }
        },
      ],
    });

    const cmdClickExt = EditorView.domEventHandlers({
      mousedown(ev, view) {
        if ((ev.metaKey || ev.ctrlKey) && ev.button === 0) {
          const offset = view.posAtCoords({ x: ev.clientX, y: ev.clientY });
          if (offset != null) {
            ev.preventDefault();
            doDefinition(view, offset);
            return true;
          }
        }
        return false;
      },
    });

    const keysExt = keymap.of([
      {
        key: "F12",
        run: (view) => {
          doDefinition(view, view.state.selection.main.head);
          return true;
        },
      },
      {
        key: "Shift-Alt-f",
        run: (view) => {
          doFormat(view);
          return true;
        },
      },
    ]);

    const docSyncExt = EditorView.updateListener.of((update) => {
      if (update.docChanged) {
        docTracker.scheduleDocChange(relPath, update.state.doc.toString());
      }
    });

    if (diagnosticsByUri.has(uri)) {
      const snapGen = gen;
      queueMicrotask(() => {
        if (state !== "off" && snapGen === gen) {
          applyDiagnosticsToViews(uri, diagnosticsByUri.get(uri) || []);
        }
      });
    }

    return [hoverExt, completionExt, cmdClickExt, keysExt, docSyncExt];
  }

  return {
    start,
    stop,
    getState: () => state,
    isRunning: () => state !== "off" && state !== "error",
    ensureDocOpened: docTracker.ensureDocOpened,
    notifyDidSave: docTracker.notifyDidSave,
    syncExternalWrites: docTracker.syncExternalWrites,
    createCmExtensions,
  };
}
