// Thin top-level facade for the Direct Expert LSP Client and safe Markdown DOM renderer.
// Preserves 100% export parity while keeping IDE submodules free of top-level DOM I/O.

import {
  EditorView,
  keymap,
  hoverTooltip,
  autocompletion,
  setDiagnostics,
} from "./vendor/cm6.min.mjs";
import { highlightCodeToNodes, ensureTmHighlighter } from "./tm_highlight.js";
import { uriToRelPath } from "./__phx/ide/lsp/lsp_protocol.js";
import { renderMarkdownToDom as renderMarkdownToDomBase } from "./__phx/ide/shared/markdown_dom.js";
import { createExpertLspManager as createExpertLspManagerBase } from "./__phx/ide/lsp/lsp_client.js";

export { uriToRelPath };

export function renderMarkdownToDom(
  md,
  { doc = globalThis.document, highlightCode = highlightCodeToNodes } = {}
) {
  return renderMarkdownToDomBase(md, { doc, highlightCode });
}

export function createExpertLspManager(opts = {}) {
  return createExpertLspManagerBase({
    cm: { EditorView, keymap, hoverTooltip, autocompletion, setDiagnostics },
    highlightCode: highlightCodeToNodes,
    ensureTmHighlighter,
    ...opts,
  });
}
