#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const VENDOR = path.join(ROOT, "public/vendor");
fs.mkdirSync(VENDOR, { recursive: true });

// Rewrite bare "yjs" imports inside cm6.min.mjs to "./yjs.min.mjs" so every
// browser/Node module importing yjs.min.mjs and cm6.min.mjs shares one Yjs runtime.
const externalizeYjsPlugin = {
  name: "externalize-yjs",
  setup(buildApi) {
    buildApi.onResolve({ filter: /^yjs$/ }, () => ({
      path: "./yjs.min.mjs",
      external: true,
    }));
  },
};

// 1. Bundle Yjs CRDT runtime into one clean offline ESM
await build({
  stdin: {
    contents: `export * from "yjs";`,
    resolveDir: ROOT,
    loader: "js",
  },
  bundle: true,
  minify: true,
  format: "esm",
  target: ["es2022"],
  outfile: path.join(VENDOR, "yjs.min.mjs"),
});

// 2. Bundle CodeMirror 6 + Elixir structural support + y-codemirror.next into one clean offline ESM
const cm6Result = await build({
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
      export {
        yCollab, yUndoManagerKeymap, ySyncAnnotation, ySyncFacet,
        YSyncConfig, ySync, YRange, yRemoteSelections, yRemoteSelectionsTheme
      } from "y-codemirror.next";
    `,
    resolveDir: ROOT,
    loader: "js",
  },
  bundle: true,
  minify: true,
  format: "esm",
  target: ["es2022"],
  metafile: true,
  plugins: [externalizeYjsPlugin],
  outfile: path.join(VENDOR, "cm6.min.mjs"),
});

// Guard against duplicate @codemirror/state or @codemirror/view or bundled yjs copies
const cm6Inputs = Object.keys(cm6Result.metafile.inputs);
const bundledYjs = cm6Inputs.filter((p) => /(?:^|\/)node_modules\/yjs\//.test(p));
if (bundledYjs.length > 0) {
  throw new Error(`cm6.min.mjs unexpectedly bundled yjs (${bundledYjs.join(", ")})`);
}
for (const pkg of ["@codemirror/state", "@codemirror/view"]) {
  const pkgRoots = new Set(
    cm6Inputs
      .map((p) => {
        const idx = p.lastIndexOf(`node_modules/${pkg}/`);
        return idx >= 0 ? p.slice(0, idx + `node_modules/${pkg}/`.length) : null;
      })
      .filter(Boolean)
  );
  if (pkgRoots.size !== 1) {
    throw new Error(`Expected exactly 1 bundled instance of ${pkg}, found ${pkgRoots.size} (${[...pkgRoots].join(", ")})`);
  }
}

// 3. Bundle Shiki Core + Pure-JS RegEx Engine (zero Oniguruma WASM!) + web langs + theme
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

for (const name of ["yjs.min.mjs", "cm6.min.mjs", "shiki-tm.min.mjs"]) {
  const p = path.join(VENDOR, name);
  const raw = fs.readFileSync(p);
  const gz = zlib.gzipSync(raw, { level: 9 });
  console.log(
    `${name}: ${(raw.length / 1024).toFixed(1)} KB (${raw.length} B) min / ${(gz.length / 1024).toFixed(1)} KB (${gz.length} B) gzip`
  );
}
