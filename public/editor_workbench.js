// Thin top-level facade for the Unified Free-Docking File Explorer and
// CodeMirror 6 Editor Workbench. Preserves 100% export parity while keeping
// modular IDE submodules free of top-level DOM or storage I/O.

import {
  EditorView, EditorState, StateField, StateEffect, Compartment, Annotation,
  Decoration, WidgetType, keymap, lineNumbers, highlightActiveLine, highlightActiveLineGutter,
  highlightSpecialChars, drawSelection, dropCursor, rectangularSelection,
  crosshairCursor, indentUnit, indentOnInput, bracketMatching, foldGutter,
  foldKeymap, defaultKeymap, history, historyKeymap, indentWithTab, searchKeymap,
  highlightSelectionMatches, closeBrackets, closeBracketsKeymap, autocompletion,
  completionKeymap, lintGutter, elixir,
} from "./vendor/cm6.min.mjs";
import { createTextMateHighlightExtension, ensureTmHighlighter } from "./tm_highlight.js";
import { createEditorWorkbench as createEditorWorkbenchCore } from "./__phx/ide/editor/workbench_core.js";

export {
  CODE_FONT_SIZE_STORAGE_KEY,
  CODE_FONT_SIZE_STEPS,
  DEFAULT_CODE_FONT_SIZE,
  normalizeCodeFontSize,
  stepCodeFontSize,
  fileMeta,
  isExternalFileDrag,
  computeRenameSelectionEnd,
} from "./__phx/ide/editor/editor_helpers.js";

const CM6_API = {
  EditorView, EditorState, StateField, StateEffect, Compartment, Annotation,
  Decoration, WidgetType, keymap, lineNumbers, highlightActiveLine, highlightActiveLineGutter,
  highlightSpecialChars, drawSelection, dropCursor, rectangularSelection,
  crosshairCursor, indentUnit, indentOnInput, bracketMatching, foldGutter,
  foldKeymap, defaultKeymap, history, historyKeymap, indentWithTab, searchKeymap,
  highlightSelectionMatches, closeBrackets, closeBracketsKeymap, autocompletion,
  completionKeymap, lintGutter, elixir,
};

const TM_API = { createTextMateHighlightExtension, ensureTmHighlighter };

export function createEditorWorkbench(opts = {}) {
  return createEditorWorkbenchCore({ cm: CM6_API, tm: TM_API, ...opts });
}
