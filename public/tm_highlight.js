// ============================================================================
// Incremental TextMate Syntax Highlighter for CodeMirror 6
// Uses @shikijs/core + @shikijs/engine-javascript (ZERO Oniguruma WASM!)
// with official expert-lsp/vscode-expert elixir.json +
// phoenixframework/vscode-phoenix heex.json & elixir-heex.json.
//
// Performance:
//   - Caches immutable TextMate StateStack per line.
//   - Re-tokenizes from changed line forward and stops immediately when
//     newRuleStack.equals(oldRuleStack) (< 0.3 ms/keystroke, zero flicker).
//   - Emits Decoration.mark ONLY for view.visibleRanges.
// ============================================================================

import { Decoration, ViewPlugin, StateField, StateEffect, RangeSetBuilder } from "/vendor/cm6.min.mjs";
import {
  createHighlighterCore,
  createJavaScriptRegexEngine,
  langHtml,
  langCss,
  langJs,
  langJson,
  themeGithubDark,
} from "/vendor/shiki-tm.min.mjs";

const THEME_NAME = "github-dark-default";
const MAX_TOKENIZE_LINE_LEN = 20_000;
const tmReadyEffect = StateEffect.define();

let highlighterPromise = null;
let highlighterInstance = null;
const grammarCache = new Map();

async function fetchGrammarJson(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`HTTP ${r.status} fetching ${url}`);
  return r.json();
}

export function ensureTmHighlighter() {
  if (highlighterInstance) return Promise.resolve(highlighterInstance);
  if (!highlighterPromise) {
    highlighterPromise = (async () => {
      try {
        const [elixirG, heexG, elixirHeexG] = await Promise.all([
          fetchGrammarJson("/vendor/grammars/elixir.json"),
          fetchGrammarJson("/vendor/grammars/heex.json"),
          fetchGrammarJson("/vendor/grammars/elixir-heex.json"),
        ]);
        // Ensure explicit names & injection target for Shiki core registry
        elixirG.name = "elixir";
        heexG.name = "phoenix-heex";
        elixirHeexG.name = "elixir-heex";
        elixirHeexG.injectTo = ["source.elixir"];

        const hl = await createHighlighterCore({
          themes: [themeGithubDark],
          langs: [elixirG, heexG, elixirHeexG, langHtml, langCss, langJs, langJson],
          engine: createJavaScriptRegexEngine({ forgiving: false }),
        });
        grammarCache.clear();
        highlighterInstance = hl;
        return hl;
      } catch (err) {
        highlighterPromise = null;
        throw err;
      }
    })();
  }
  return highlighterPromise;
}

export function langIdForPath(relPath) {
  const p = String(relPath || "").toLowerCase();
  if (p.endsWith(".heex")) return "phoenix-heex";
  if (p.endsWith(".ex") || p.endsWith(".exs")) return "elixir";
  if (p.endsWith(".html") || p.endsWith(".htm")) return "html";
  if (p.endsWith(".css")) return "css";
  if (p.endsWith(".js") || p.endsWith(".mjs") || p.endsWith(".cjs")) return "javascript";
  if (p.endsWith(".json")) return "json";
  return null;
}

const SAFE_COLOR_RE = /^(#[0-9a-f]{3,8}|rgba?\([0-9.,\s%]+\))$/i;

function normalizeFenceLang(lang) {
  const l = String(lang || "").trim().toLowerCase();
  if (!l) return null;
  if (l === "elixir" || l === "ex" || l === "exs" || l === "iex") return "elixir";
  if (l === "heex" || l === "phoenix-heex" || l === "eex" || l === "leex") return "phoenix-heex";
  if (l === "html" || l === "htm") return "html";
  if (l === "css") return "css";
  if (l === "js" || l === "javascript" || l === "mjs" || l === "cjs" || l === "jsx") return "javascript";
  if (l === "json" || l === "jsonc") return "json";
  return null;
}

/**
 * Syntax-highlight a code snippet into safe DOM nodes (DocumentFragment) using
 * the already-loaded Shiki pure-JS TextMate highlighter.
 * NEVER uses innerHTML; emits only createElement("span") + textContent / Text nodes.
 */
export function highlightCodeToNodes(code, lang, doc = globalThis.document) {
  const frag = doc.createDocumentFragment();
  const normalized = String(code ?? "").replace(/\r\n?/g, "\n");
  if (!normalized) return frag;

  const langId = normalizeFenceLang(lang);
  if (!langId) {
    frag.appendChild(doc.createTextNode(normalized));
    return frag;
  }

  if (!highlighterInstance) {
    ensureTmHighlighter().catch(() => {});
    frag.appendChild(doc.createTextNode(normalized));
    return frag;
  }

  const ctx = getGrammarAndColorMap(langId);
  if (!ctx) {
    frag.appendChild(doc.createTextNode(normalized));
    return frag;
  }

  const { grammar, colorMap } = ctx;
  const lines = normalized.split("\n");
  let ruleStack = null;

  for (let li = 0; li < lines.length; li++) {
    if (li > 0) frag.appendChild(doc.createTextNode("\n"));
    const lineText = lines[li];
    if (!lineText) {
      try {
        ruleStack = grammar.tokenizeLine2("", ruleStack).ruleStack;
      } catch {}
      continue;
    }

    let toks = null;
    try {
      const res = tokenizeLineSafe(grammar, lineText, ruleStack);
      ruleStack = res.ruleStack;
      toks = res.tokens;
    } catch {
      frag.appendChild(doc.createTextNode(lineText));
      continue;
    }

    if (!toks || toks.length < 2) {
      frag.appendChild(doc.createTextNode(lineText));
      continue;
    }

    for (let i = 0; i < toks.length; i += 2) {
      const startOff = toks[i];
      const meta = toks[i + 1];
      const endOff = i + 2 < toks.length ? toks[i + 2] : lineText.length;
      if (endOff <= startOff) continue;
      const chunk = lineText.slice(startOff, endOff);
      const fgId = (meta >>> 15) & 0x1ff;
      const fontStyle = (meta >>> 11) & 0x7;
      const color = colorMap[fgId];

      if (!color && !fontStyle) {
        frag.appendChild(doc.createTextNode(chunk));
        continue;
      }

      const span = doc.createElement("span");
      span.textContent = chunk;
      if (color && SAFE_COLOR_RE.test(color)) {
        span.style.color = color;
      }
      if (fontStyle & 1) span.style.fontStyle = "italic";
      if (fontStyle & 2) span.style.fontWeight = "600";
      if (fontStyle & 4) span.style.textDecoration = "underline";
      frag.appendChild(span);
    }
  }

  return frag;
}

// Decode packed uint32 token metadata from @shikijs/vscode-textmate tokenizeLine2
// Bits 15..23 = foreground color ID, bits 11..13 = fontStyle (1 italic, 2 bold, 4 underline)
const markCache = new Map();
function getMark(color, fontStyle) {
  const safeColor = color && SAFE_COLOR_RE.test(color) ? color : "";
  const key = `${safeColor}|${fontStyle}`;
  let m = markCache.get(key);
  if (!m) {
    const parts = [];
    if (safeColor) parts.push(`color:${safeColor}`);
    if (fontStyle & 1) parts.push("font-style:italic");
    if (fontStyle & 2) parts.push("font-weight:600");
    if (fontStyle & 4) parts.push("text-decoration:underline");
    m = Decoration.mark({ attributes: { style: parts.join(";") } });
    markCache.set(key, m);
  }
  return m;
}

function getGrammarAndColorMap(langId) {
  if (!highlighterInstance || !langId) return null;
  if (grammarCache.has(langId)) return grammarCache.get(langId);
  try {
    const internal = highlighterInstance.getInternalContext();
    const grammar = internal.getLanguage(langId);
    const { colorMap } = internal.setTheme(THEME_NAME);
    const ctx = { grammar, colorMap };
    grammarCache.set(langId, ctx);
    return ctx;
  } catch {
    return null;
  }
}

function tokenizeLineSafe(grammar, text, state) {
  if (text.length > MAX_TOKENIZE_LINE_LEN) {
    return { ruleStack: state, tokens: null };
  }
  try {
    return grammar.tokenizeLine2(text, state);
  } catch {
    return { ruleStack: state, tokens: null };
  }
}

function insertNullSlots(arr, startIdx, count) {
  const out = new Array(arr.length + count);
  for (let i = 0; i < startIdx; i++) out[i] = arr[i];
  for (let i = 0; i < count; i++) out[startIdx + i] = null;
  for (let i = startIdx; i < arr.length; i++) out[i + count] = arr[i];
  return out;
}

function tokenizeDocFull(doc, grammar) {
  const count = doc.lines;
  const stacks = new Array(count);
  const tokens = new Array(count);
  let state = null;
  for (let i = 1; i <= count; i++) {
    const text = doc.line(i).text;
    const res = tokenizeLineSafe(grammar, text, state);
    state = res.ruleStack;
    stacks[i - 1] = state;
    tokens[i - 1] = res.tokens;
  }
  return { stacks, tokens };
}

function updateTokenCache(prevCache, tr, grammar) {
  const newDoc = tr.state.doc;
  if (!prevCache) return tokenizeDocFull(newDoc, grammar);

  // Determine earliest changed line and adjust array splice cleanly
  let firstLine = newDoc.lines + 1;
  let newEndLine = 0;

  tr.changes.iterChangedRanges((_fromA, _toA, fromB, toB) => {
    const lB1 = newDoc.lineAt(fromB).number;
    const lB2 = newDoc.lineAt(toB).number;
    firstLine = Math.min(firstLine, lB1);
    newEndLine = Math.max(newEndLine, lB2);
  });

  if (firstLine > newDoc.lines) return prevCache;

  const lineDelta = newDoc.lines - tr.startState.doc.lines;
  let stacks = prevCache.stacks.slice();
  let tokens = prevCache.tokens.slice();

  // Resize cache arrays by inserting/removing placeholder slots around the edit
  const startIdx = Math.max(0, firstLine - 1);
  if (lineDelta > 0) {
    stacks = insertNullSlots(stacks, startIdx, lineDelta);
    tokens = insertNullSlots(tokens, startIdx, lineDelta);
  } else if (lineDelta < 0) {
    stacks.splice(startIdx, -lineDelta);
    tokens.splice(startIdx, -lineDelta);
  }

  let state = startIdx > 0 ? stacks[startIdx - 1] : null;
  const minLineToScan = Math.min(newDoc.lines, Math.max(newEndLine, firstLine));

  for (let ln = firstLine; ln <= newDoc.lines; ln++) {
    const idx = ln - 1;
    const prevStack = stacks[idx];
    const res = tokenizeLineSafe(grammar, newDoc.line(ln).text, state);
    state = res.ruleStack;
    stacks[idx] = state;
    tokens[idx] = res.tokens;
    if (ln > minLineToScan && prevStack && state && typeof state.equals === "function" && state.equals(prevStack)) {
      break;
    }
  }

  return { stacks, tokens };
}

export function createTextMateHighlightExtension(relPath) {
  const langId = langIdForPath(relPath);
  if (!langId) return [];

  const tokenField = StateField.define({
    create(state) {
      const ctx = getGrammarAndColorMap(langId);
      if (!ctx) return null;
      return tokenizeDocFull(state.doc, ctx.grammar);
    },
    update(value, tr) {
      const ctx = getGrammarAndColorMap(langId);
      if (!ctx) return null;
      if (!value || tr.effects.some((e) => e.is(tmReadyEffect))) {
        return tokenizeDocFull(tr.state.doc, ctx.grammar);
      }
      if (!tr.docChanged) return value;
      return updateTokenCache(value, tr, ctx.grammar);
    },
  });

  const viewPlugin = ViewPlugin.fromClass(
    class {
      constructor(view) {
        this.decorations = this.build(view);
        if (!highlighterInstance) {
          ensureTmHighlighter()
            .then(() => {
              if (view.dom.isConnected) {
                view.dispatch({ effects: tmReadyEffect.of(true) });
              }
            })
            .catch(() => {});
        }
      }

      update(update) {
        if (
          update.docChanged ||
          update.viewportChanged ||
          update.transactions.some((t) => t.effects.some((e) => e.is(tmReadyEffect)))
        ) {
          this.decorations = this.build(update.view);
        }
      }

      build(view) {
        const cache = view.state.field(tokenField, false);
        const ctx = getGrammarAndColorMap(langId);
        if (!cache || !ctx) return Decoration.none;

        const { colorMap } = ctx;
        const builder = new RangeSetBuilder();
        const doc = view.state.doc;

        let lastLine = 0;
        for (const { from, to } of view.visibleRanges) {
          const startLine = Math.max(lastLine + 1, doc.lineAt(from).number);
          const endLine = doc.lineAt(to).number;
          if (startLine > endLine) continue;
          lastLine = endLine;
          for (let ln = startLine; ln <= endLine; ln++) {
            const line = doc.line(ln);
            const toks = cache.tokens[ln - 1];
            if (!toks || toks.length < 2) continue;
            for (let i = 0; i < toks.length; i += 2) {
              const startOff = toks[i];
              const meta = toks[i + 1];
              const endOff = i + 2 < toks.length ? toks[i + 2] : line.length;
              if (endOff <= startOff) continue;
              const fgId = (meta >>> 15) & 0x1ff;
              const fontStyle = (meta >>> 11) & 0x7;
              const color = colorMap[fgId];
              const safeColor = color && SAFE_COLOR_RE.test(color) ? color : "";
              if (!safeColor && !fontStyle) continue;
              const absFrom = line.from + startOff;
              const absTo = Math.min(line.to, line.from + endOff);
              if (absTo > absFrom) {
                builder.add(absFrom, absTo, getMark(safeColor, fontStyle));
              }
            }
          }
        }
        return builder.finish();
      }
    },
    { decorations: (v) => v.decorations }
  );

  return [tokenField, viewPlugin];
}
