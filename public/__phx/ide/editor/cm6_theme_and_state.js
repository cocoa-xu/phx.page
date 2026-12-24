// Lazy CodeMirror 6 theme, jump-highlight decorations, EditorState builder
// with dirty fast-path and sibling sync, and A-/A+/reset code font controller.
// Zero top-level DOM or storage I/O.

import {
  CODE_FONT_SIZE_STORAGE_KEY,
  CODE_FONT_SIZE_STEPS,
  DEFAULT_CODE_FONT_SIZE,
  normalizeCodeFontSize,
  stepCodeFontSize,
} from "./editor_helpers.js";
import {
  createHistoryCompartment,
  createSoloHistoryExtensions,
  isRemoteYjsTransaction,
} from "./cm6_yjs_binding.js";
import { REMOTE_CURSOR_PALETTE } from "./cm6_cursor_overlay.js";
import { createAgentPresenceSupport } from "./cm6_agent_presence.js";

const cmPrimitivesCache = new WeakMap();

export function getCmPrimitives(cm) {
  if (!cm || !cm.EditorView) return null;
  const cacheKey = cm.EditorView;
  let cached = cmPrimitivesCache.get(cacheKey);
  if (cached) return cached;

  const { EditorView, StateField, StateEffect, Annotation, Decoration } = cm;
  const syncAnnotation = Annotation.define();
  const flashLineEffect = StateEffect.define();
  const agentPresence = cm.WidgetType ? createAgentPresenceSupport(cm) : null;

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
          return Decoration.set([
            Decoration.line({ class: "cm-jump-highlight" }).range(line.from),
          ]);
        }
      }
      return deco;
    },
    provide: (f) => EditorView.decorations.from(f),
  });

  const peerColorRules = Object.fromEntries(
    REMOTE_CURSOR_PALETTE.map((entry) => [
      `.cm-phx-peer-c${entry.index}`,
      { "--phx-peer-color": entry.color, "--phx-peer-bg": entry.bg },
    ])
  );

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
      ".cm-phx-remote-caret": {
        position: "relative",
        display: "inline-block",
        width: "0px",
        height: "1.18em",
        marginLeft: "-1px",
        marginRight: "-1px",
        borderLeft: "2px solid var(--phx-peer-color, #38bdf8)",
        verticalAlign: "text-bottom",
        pointerEvents: "none",
        userSelect: "none",
        zIndex: "15",
      },
      ".cm-phx-remote-label": {
        position: "absolute",
        left: "-2px",
        bottom: "calc(100% + 1px)",
        backgroundColor: "var(--phx-peer-color, #38bdf8)",
        color: "#090c12",
        fontFamily: "inherit",
        fontSize: "10px",
        fontWeight: "600",
        lineHeight: "1.2",
        letterSpacing: "0.01em",
        padding: "1px 5px",
        borderRadius: "3px 3px 3px 0",
        whiteSpace: "nowrap",
        pointerEvents: "none",
        userSelect: "none",
        zIndex: "20",
        boxShadow: "0 2px 6px rgba(0, 0, 0, 0.45)",
      },
      ".cm-phx-remote-caret.is-first-line .cm-phx-remote-label": {
        bottom: "auto",
        top: "calc(100% + 1px)",
        borderRadius: "0 3px 3px 3px",
      },
      ".cm-phx-remote-sel": {
        backgroundColor: "var(--phx-peer-bg, rgba(56, 189, 248, 0.22))",
        borderRadius: "2px",
      },
      ".cm-phx-agent-caret": {
        position: "relative",
        display: "inline-block",
        width: "0px",
        height: "1.18em",
        marginLeft: "-1px",
        marginRight: "-1px",
        borderLeft: "2px solid var(--phx-peer-color, #38bdf8)",
        verticalAlign: "text-bottom",
        pointerEvents: "none",
        userSelect: "none",
        zIndex: "16",
      },
      ".cm-phx-agent-pill": {
        position: "absolute",
        left: "-2px",
        bottom: "calc(100% + 2px)",
        backgroundColor: "var(--phx-peer-color, #38bdf8)",
        color: "#090c12",
        fontFamily: "var(--sans, ui-sans-serif, system-ui, sans-serif)",
        fontSize: "10px",
        fontWeight: "600",
        lineHeight: "1.2",
        letterSpacing: "0.01em",
        padding: "1px 6px",
        borderRadius: "4px 4px 4px 0",
        whiteSpace: "nowrap",
        pointerEvents: "none",
        userSelect: "none",
        zIndex: "22",
        boxShadow: "0 2px 8px rgba(0, 0, 0, 0.5)",
      },
      ".cm-phx-agent-caret.is-first-line .cm-phx-agent-pill": {
        bottom: "auto",
        top: "calc(100% + 2px)",
        borderRadius: "0 4px 4px 4px",
      },
      ".cm-phx-agent-line": {
        transition: "background-color 0.25s ease",
      },
      ".cm-phx-agent-reading": {
        backgroundColor: "color-mix(in srgb, var(--phx-peer-color, #38bdf8) 13%, transparent)",
        boxShadow: "inset 2px 0 0 var(--phx-peer-color, #38bdf8)",
      },
      ".cm-phx-agent-added": {
        backgroundColor: "rgba(52, 211, 153, 0.14)",
        boxShadow: "inset 2px 0 0 rgba(52, 211, 153, 0.85)",
      },
      ".cm-phx-agent-modified": {
        backgroundColor: "rgba(245, 158, 11, 0.13)",
        boxShadow: "inset 2px 0 0 rgba(245, 158, 11, 0.85)",
      },
      ".cm-phx-agent-deleted-mark": {
        boxShadow: "inset 3px 0 0 rgba(248, 113, 113, 0.85)",
      },
      ...peerColorRules,
    },
    { dark: true }
  );

  cached = { syncAnnotation, flashLineEffect, flashLineField, agentPresence, ideDarkTheme };
  cmPrimitivesCache.set(cacheKey, cached);
  return cached;
}

export function makeLanguageExtensions(relPath, cm, tm) {
  const isElixir = relPath.endsWith(".ex") || relPath.endsWith(".exs");
  const out = [];
  if (isElixir && typeof cm?.elixir === "function") {
    out.push(cm.elixir());
  }
  if (typeof tm?.createTextMateHighlightExtension === "function") {
    out.push(tm.createTextMateHighlightExtension(relPath));
  }
  return out;
}

export function updateCursorStatus(ref, state) {
  if (!ref?.statusPos || !state) return;
  const head = state.selection.main.head;
  const line = state.doc.lineAt(head);
  ref.statusPos.textContent = `Ln ${line.number}, Col ${head - line.from + 1}`;
}

export function scrollViewToLocation(view, lineNumber, colNumber, cm, primitives) {
  if (!view || !cm?.EditorView || !primitives) return;
  const clampedLine = Math.max(1, Math.min(view.state.doc.lines, Math.floor(lineNumber || 1)));
  const line = view.state.doc.line(clampedLine);
  const col = typeof colNumber === "number" && colNumber > 1 ? Math.floor(colNumber) : null;
  const selection = col
    ? { anchor: Math.min(line.to, line.from + col - 1) }
    : { anchor: line.from, head: line.to };
  view.dispatch({
    selection,
    effects: [
      cm.EditorView.scrollIntoView(line.from, { y: "center" }),
      primitives.flashLineEffect.of(clampedLine),
    ],
  });
  view.focus();
}

export function scrollViewToLineNonIntrusive(view, lineNumber, cm) {
  if (!view || !cm?.EditorView) return;
  const clampedLine = Math.max(1, Math.min(view.state.doc.lines, Math.floor(lineNumber || 1)));
  const line = view.state.doc.line(clampedLine);
  view.dispatch({
    effects: [cm.EditorView.scrollIntoView(line.from, { y: "center" })],
  });
}

export function createCodeFontController({ docObj, winObj, getFontCtrls, onMeasure }) {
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
    for (const ctrl of getFontCtrls()) {
      syncFontCtrlVisual(ctrl);
    }
    if (measure) {
      onMeasure();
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

  return {
    getCodeFontSize: () => codeFontSize,
    setCodeFontSize: (size) => applyCodeFontSize(size),
    stepCodeFontSize: (delta) => applyCodeFontSize(stepCodeFontSize(codeFontSize, delta)),
    resetCodeFontSize: () => applyCodeFontSize(DEFAULT_CODE_FONT_SIZE),
    createFontSizeControl,
  };
}

export function createCmState({
  cm,
  tm,
  primitives,
  paneRef,
  content,
  langComp,
  lspComp,
  historyComp = null,
  getLspFactory,
  docs,
  localEditedPaths = null,
  onSave,
  onDirtyChange,
  forEachPane,
}) {
  const {
    EditorView,
    EditorState,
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
  } = cm;
  const { syncAnnotation, flashLineField, agentPresence, ideDarkTheme } = primitives;
  const initialPath = paneRef.path;
  const lspFactory = getLspFactory();
  const resolvedHistoryComp =
    historyComp ||
    (cm?.Compartment && history && keymap && historyKeymap ? createHistoryCompartment(cm) : null);
  const historyExtension =
    resolvedHistoryComp && typeof resolvedHistoryComp.of === "function"
      ? resolvedHistoryComp.of(createSoloHistoryExtensions(cm))
      : [history(), keymap.of(historyKeymap)];

  const extensions = [
    ideDarkTheme,
    lineNumbers(),
    highlightActiveLineGutter(),
    highlightSpecialChars(),
    historyExtension,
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
    ...(agentPresence ? [agentPresence.extension] : []),
    langComp.of(makeLanguageExtensions(initialPath, cm, tm)),
    lspComp.of(lspFactory ? lspFactory(initialPath) : []),
    keymap.of([
      {
        key: "Mod-s",
        run: () => {
          const p = paneRef.path;
          if (p) onSave(p);
          return true;
        },
      },
      ...closeBracketsKeymap,
      ...defaultKeymap,
      ...searchKeymap,
      ...foldKeymap,
      ...completionKeymap,
      indentWithTab,
    ]),
    EditorView.updateListener.of((update) => {
      const curPath = paneRef.path;
      if (update.selectionSet || update.docChanged) {
        updateCursorStatus(paneRef, update.state);
      }
      if (update.docChanged) {
        const isExternalSync = update.transactions.some((tr) => tr.annotation(syncAnnotation));
        if (isExternalSync) return;
        const isRemoteYjs = update.transactions.some((tr) => isRemoteYjsTransaction(tr, cm));
        const d = docs.get(curPath);
        if (isRemoteYjs) {
          if (d) d.contentStale = true;
          return;
        }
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
          if (localEditedPaths) {
            if (nextDirty) localEditedPaths.add(curPath);
            else localEditedPaths.delete(curPath);
          }
          if (nextDirty !== prevDirty) {
            onDirtyChange(curPath);
          }
        }
        // Mirror exact changes to any solo sibling dock panes displaying the same file
        forEachPane((oRef) => {
          if (oRef !== paneRef && oRef.path === curPath && oRef.view && !oRef.yjsBinding) {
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
