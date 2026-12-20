#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const VENDOR = path.join(ROOT, "public/vendor");
fs.mkdirSync(VENDOR, { recursive: true });

// 1. Bundle CodeMirror 6 + Elixir structural support into one clean offline ESM
await build({
  stdin: {
    contents: `
      export {
        EditorView, keymap, lineNumbers, highlightActiveLine, highlightActiveLineGutter,
        highlightSpecialChars, drawSelection, dropCursor, rectangularSelection,
        crosshairCursor, Decoration, ViewPlugin, WidgetType, hoverTooltip
      } from "@codemirror/view";
      export {
        EditorState, StateField, StateEffect, Compartment, Annotation, RangeSetBuilder
      } from "@codemirror/state";
      export {
        indentUnit, indentOnInput, bracketMatching, foldGutter, foldKeymap,
        foldService, syntaxHighlighting, defaultHighlightStyle
      } from "@codemirror/language";
      export {
        defaultKeymap, history, historyKeymap, indentWithTab
      } from "@codemirror/commands";
      export {
        searchKeymap, highlightSelectionMatches, openSearchPanel
      } from "@codemirror/search";
      export {
        autocompletion, completionKeymap, closeBrackets, closeBracketsKeymap
      } from "@codemirror/autocomplete";
      export {
        linter, lintGutter, setDiagnostics
      } from "@codemirror/lint";
      export { elixir, elixirLanguage } from "codemirror-lang-elixir";
    `,
    resolveDir: ROOT,
    loader: "js",
  },
  bundle: true,
  minify: true,
  format: "esm",
  outfile: path.join(VENDOR, "cm6.min.mjs"),
});

// 2. Bundle Shiki Core + Pure-JS RegEx Engine (zero Oniguruma WASM!) + web langs + theme
await build({
  stdin: {
    contents: `
      export { createHighlighterCore } from "@shikijs/core";
      export { createJavaScriptRegexEngine } from "@shikijs/engine-javascript";
      export { default as langHtml } from "@shikijs/langs/html";
      export { default as langCss } from "@shikijs/langs/css";
      export { default as langJs } from "@shikijs/langs/javascript";
      export { default as langJson } from "@shikijs/langs/json";
      export { default as themeGithubDark } from "@shikijs/themes/github-dark-default";
    `,
    resolveDir: ROOT,
    loader: "js",
  },
  bundle: true,
  minify: true,
  format: "esm",
  outfile: path.join(VENDOR, "shiki-tm.min.mjs"),
});

for (const name of ["cm6.min.mjs", "shiki-tm.min.mjs"]) {
  const p = path.join(VENDOR, name);
  const raw = fs.readFileSync(p);
  const gz = zlib.gzipSync(raw, { level: 9 });
  console.log(`${name}: ${(raw.length / 1024).toFixed(1)} KB min / ${(gz.length / 1024).toFixed(1)} KB gzip`);
}
