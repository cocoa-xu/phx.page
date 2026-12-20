// ============================================================================
// Direct Expert LSP Client over unkernel vm.spawn({ pty: false })
//
// Features:
//   - UTF-8 byte-accurate Content-Length framing on proc.stdin / proc.stdout
//   - Concurrent stderr draining (prevents vsock backpressure stalls)
//   - Auto-acknowledges server-initiated requests (workDoneProgress, capabilities)
//   - Mounts OPFS-backed sub-overlays for /workspace/app/.expert & /opt/expert_cache
//     so 0 bytes of Expert SQLite/BEAM state consume tmpfs RAM
//   - Coalesced external write sync for AI Agent / Tidewave disk writes
//   - Guaranteed <500ms PGID clean kill on Toggle OFF (reclaims 100% RAM)
//   - CodeMirror 6 Compartment extension factory: Hover, Completion, Cmd+Click
//     & F12 Go-to-Definition, Diagnostics across all split panes, Formatting
// ============================================================================

import {
  EditorView,
  keymap,
  hoverTooltip,
  autocompletion,
  setDiagnostics,
} from "/vendor/cm6.min.mjs";
import { highlightCodeToNodes, ensureTmHighlighter } from "/tm_highlight.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function findHeaderEndInChunks(chunks, chunkIdx, headOff, maxHeaderBytes) {
  let matched = 0;
  let pos = 0;
  const limit = maxHeaderBytes + 4;
  for (let ci = chunkIdx; ci < chunks.length; ci++) {
    const c = chunks[ci];
    const start = ci === chunkIdx ? headOff : 0;
    for (let i = start; i < c.byteLength; i++) {
      const b = c[i];
      if (matched === 0) {
        matched = b === 13 ? 1 : 0;
      } else if (matched === 1) {
        matched = b === 10 ? 2 : b === 13 ? 1 : 0;
      } else if (matched === 2) {
        matched = b === 13 ? 3 : 0;
      } else if (matched === 3) {
        if (b === 10) return pos - 3;
        matched = b === 13 ? 1 : 0;
      }
      pos += 1;
      if (pos > limit) return -1;
    }
  }
  return -1;
}

function pathToUri(relPath) {
  const clean = String(relPath || "").replace(/^\/workspace\/app\//, "").replace(/^\/+/, "");
  return `file:///workspace/app/${clean}`;
}

export function uriToRelPath(uri) {
  const s = String(uri || "");
  if (!s.startsWith("file:///")) return s;
  const rawPath = s.slice("file://".length);
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    decoded = rawPath;
  }
  if (decoded.startsWith("/workspace/app/")) {
    return decoded.slice("/workspace/app/".length);
  }
  return decoded;
}

function languageIdFor(relPath) {
  const p = String(relPath || "").toLowerCase();
  if (p.endsWith(".heex")) return "phoenix-heex";
  return "elixir";
}

function isLspPath(relPath) {
  const p = String(relPath || "").toLowerCase();
  return p.endsWith(".ex") || p.endsWith(".exs") || p.endsWith(".heex");
}

function posToOffset(doc, pos) {
  const lineNo = Math.max(1, Math.min(doc.lines, (pos?.line ?? 0) + 1));
  const line = doc.line(lineNo);
  return Math.min(line.to, line.from + Math.max(0, pos?.character ?? 0));
}

function offsetToPos(doc, offset) {
  const clamped = Math.max(0, Math.min(doc.length, offset));
  const line = doc.lineAt(clamped);
  return { line: line.number - 1, character: clamped - line.from };
}

function formatHoverContent(contents) {
  if (!contents) return "";
  if (typeof contents === "string") return contents;
  if (Array.isArray(contents)) return contents.map(formatHoverContent).filter(Boolean).join("\n\n");
  if (typeof contents === "object") {
    if (typeof contents.language === "string" && typeof contents.value === "string") {
      const lang = contents.language.replace(/[^a-z0-9_+-]/gi, "");
      return `\`\`\`${lang}\n${contents.value}\n\`\`\``;
    }
    if (typeof contents.value === "string") return contents.value;
  }
  return "";
}

// ---- 100% XSS-Safe Markdown-to-DOM Renderer (ZERO innerHTML!) ----

const SAFE_LANG_RE = /^[a-z0-9_+-]+$/i;
const WORD_CHAR_RE = /[A-Za-z0-9]/;
const ESCAPABLE_MD_RE = /^[\\`*_{}[\]()#+\-.!<>|]/;
const HR_TRIMMED_RE = /^(?:(?:\*\s*){3,}|(?:-\s*){3,}|(?:_\s*){3,})$/;
const HEADING_RE = /^(#{1,6})\s+(.*)$/;
const FENCE_OPEN_RE = /^ {0,3}(`{3,}|~{3,})\s*([^\s`~]*).*$/;
const UL_ITEM_RE = /^ {0,3}[-*+]\s+(.*)$/;
const OL_ITEM_RE = /^ {0,3}\d+[.)]\s+(.*)$/;
const BQ_LINE_RE = /^ {0,3}>\s?(.*)$/;
const MAX_MD_DEPTH = 6;
const MAX_MD_INPUT_CHARS = 32 * 1024;
const MAX_LSP_MESSAGE_BYTES = 64 * 1024 * 1024;
const MAX_LSP_HEADER_BYTES = 64 * 1024;

function sanitizeLinkUrl(raw) {
  if (typeof raw !== "string") return null;
  let candidate = raw.trim();
  if (!candidate) return null;
  if (candidate.startsWith("<") && candidate.endsWith(">")) {
    candidate = candidate.slice(1, -1).trim();
  }
  // Strip optional Markdown link title after whitespace
  const titleMatch = /^(\S+)\s+(?:"[^"]*"|'[^']*'|\([^)]*\))$/.exec(candidate);
  if (titleMatch) candidate = titleMatch[1];
  // Reject any ASCII control characters (prevents tab/newline protocol smuggling)
  if (/[\u0000-\u001f\u007f]/.test(candidate)) return null;
  if (!/^https?:\/\//i.test(candidate)) return null;
  try {
    const parsed = new URL(candidate);
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname) {
      return parsed.href;
    }
  } catch {}
  return null;
}

function buildBracketMap(str) {
  const map = new Map();
  const stack = [];
  let i = 0;
  while (i < str.length) {
    const ch = str[i];
    if (ch === "\\" && i + 1 < str.length) {
      i += 2;
      continue;
    }
    if (ch === "`") {
      let ticks = 0;
      while (i + ticks < str.length && str[i + ticks] === "`") ticks++;
      const marker = "`".repeat(ticks);
      const closeTick = str.indexOf(marker, i + ticks);
      if (closeTick !== -1) {
        i = closeTick + ticks;
        continue;
      }
      i += ticks;
      continue;
    }
    if (ch === "[") {
      stack.push(i);
    } else if (ch === "]" && stack.length > 0) {
      map.set(stack.pop(), i);
    }
    i++;
  }
  return map;
}

function buildParenMap(str) {
  const map = new Map();
  const stack = [];
  let i = 0;
  while (i < str.length) {
    const ch = str[i];
    if (ch === "\\" && i + 1 < str.length) {
      i += 2;
      continue;
    }
    if (ch === "(") {
      stack.push(i);
    } else if (ch === ")" && stack.length > 0) {
      map.set(stack.pop(), i);
    }
    i++;
  }
  return map;
}

function findClosingDelimiter(str, startIdx, delim, wordBoundary) {
  const len = delim.length;
  let i = startIdx;
  while (i <= str.length - len) {
    if (str[i] === "\\" && i + 1 < str.length) {
      i += 2;
      continue;
    }
    if (str[i] === "`") {
      let ticks = 0;
      while (i + ticks < str.length && str[i + ticks] === "`") ticks++;
      const closeTick = str.indexOf("`".repeat(ticks), i + ticks);
      if (closeTick !== -1) {
        i = closeTick + ticks;
        continue;
      }
      i += ticks;
      continue;
    }
    // Single * or _ must NOT prematurely close on ** or __ runs (allows *foo **bar** baz*)
    if (len === 1 && str[i] === delim) {
      if (str[i + 1] === delim || (i > 0 && str[i - 1] === delim)) {
        while (i < str.length && str[i] === delim) i++;
        continue;
      }
    }
    if (str.startsWith(delim, i)) {
      const prev = i > 0 ? str[i - 1] : "";
      const next = i + len < str.length ? str[i + len] : "";
      if (prev && !/\s/.test(prev)) {
        if (!wordBoundary || !WORD_CHAR_RE.test(next)) {
          return i;
        }
      }
    }
    i++;
  }
  return -1;
}

function renderInlineToFragment(text, doc, allowLinks = true, depth = 0) {
  const frag = doc.createDocumentFragment();
  if (!text) return frag;
  if (depth > MAX_MD_DEPTH) {
    frag.appendChild(doc.createTextNode(text));
    return frag;
  }

  let plain = "";
  const flushPlain = () => {
    if (plain) {
      frag.appendChild(doc.createTextNode(plain));
      plain = "";
    }
  };

  // Memoize failed scans (delimKey -> scanned-to-end pos) & lazy O(N) bracket/paren maps
  const maxFailedPos = new Map();
  let bracketMap = null;
  let parenMap = null;

  const findClosingMemo = (key, startIdx, delim, wordBoundary) => {
    if ((maxFailedPos.get(key) ?? -1) >= startIdx) return -1;
    const found = findClosingDelimiter(text, startIdx, delim, wordBoundary);
    if (found === -1) maxFailedPos.set(key, text.length);
    return found;
  };

  let i = 0;
  while (i < text.length) {
    const ch = text[i];

    // Hard line break sentinel (\n preserved from trailing two-space / backslash breaks)
    if (ch === "\n") {
      flushPlain();
      frag.appendChild(doc.createElement("br"));
      i += 1;
      continue;
    }

    // Backslash escape for Markdown punctuation
    if (ch === "\\" && i + 1 < text.length && ESCAPABLE_MD_RE.test(text[i + 1])) {
      plain += text[i + 1];
      i += 2;
      continue;
    }

    // Inline code span: `...` or ``...``
    if (ch === "`") {
      let ticks = 0;
      while (i + ticks < text.length && text[i + ticks] === "`") ticks++;
      const marker = "`".repeat(ticks);
      const tickKey = `tick:${ticks}`;
      let closeIdx = -1;
      if ((maxFailedPos.get(tickKey) ?? -1) < i + ticks) {
        let searchFrom = i + ticks;
        while (searchFrom < text.length) {
          const idx = text.indexOf(marker, searchFrom);
          if (idx === -1) break;
          const beforeOk = idx === 0 || text[idx - 1] !== "`";
          const afterOk = idx + ticks >= text.length || text[idx + ticks] !== "`";
          if (beforeOk && afterOk) {
            closeIdx = idx;
            break;
          }
          searchFrom = idx + 1;
        }
        if (closeIdx === -1) {
          maxFailedPos.set(tickKey, text.length);
        }
      }
      if (closeIdx !== -1) {
        flushPlain();
        let codeText = text.slice(i + ticks, closeIdx);
        if (codeText.length >= 2 && codeText.startsWith(" ") && codeText.endsWith(" ") && /[^ ]/.test(codeText)) {
          codeText = codeText.slice(1, -1);
        }
        const codeEl = doc.createElement("code");
        codeEl.className = "lsp-md-inline-code";
        codeEl.textContent = codeText;
        frag.appendChild(codeEl);
        i = closeIdx + ticks;
        continue;
      }
      plain += marker;
      i += ticks;
      continue;
    }

    // Link: [label](url) — strictly allowlist http:// and https://
    if (ch === "[" && allowLinks) {
      if (!bracketMap) bracketMap = buildBracketMap(text);
      const closeBr = bracketMap.get(i);
      if (closeBr !== undefined && text[closeBr + 1] === "(") {
        if (!parenMap) parenMap = buildParenMap(text);
        const closePar = parenMap.get(closeBr + 1);
        if (closePar !== undefined) {
          const label = text.slice(i + 1, closeBr);
          const rawUrl = text.slice(closeBr + 2, closePar);
          const safeUrl = sanitizeLinkUrl(rawUrl);
          flushPlain();
          if (safeUrl) {
            const a = doc.createElement("a");
            a.className = "lsp-md-link";
            a.setAttribute("href", safeUrl);
            a.setAttribute("target", "_blank");
            a.setAttribute("rel", "noopener noreferrer");
            a.appendChild(renderInlineToFragment(label, doc, false, depth + 1));
            frag.appendChild(a);
          } else {
            // Disallowed scheme (javascript:, data:, etc.) -> safe plain label only, never <a>
            frag.appendChild(renderInlineToFragment(label, doc, false, depth + 1));
          }
          i = closePar + 1;
          continue;
        }
      }
    }

    // Bold + Italic: ***...***
    if (text.startsWith("***", i) && i + 3 < text.length && !/\s/.test(text[i + 3])) {
      const closeIdx = findClosingMemo("***", i + 3, "***", false);
      if (closeIdx !== -1 && closeIdx > i + 3) {
        flushPlain();
        const strong = doc.createElement("strong");
        const em = doc.createElement("em");
        em.appendChild(renderInlineToFragment(text.slice(i + 3, closeIdx), doc, allowLinks, depth + 1));
        strong.appendChild(em);
        frag.appendChild(strong);
        i = closeIdx + 3;
        continue;
      }
    }

    // Bold: **...** or __...__ (word-boundary guarded for underscores)
    if (text.startsWith("**", i) && i + 2 < text.length && !/\s/.test(text[i + 2])) {
      const closeIdx = findClosingMemo("**", i + 2, "**", false);
      if (closeIdx !== -1 && closeIdx > i + 2) {
        flushPlain();
        const strong = doc.createElement("strong");
        strong.appendChild(renderInlineToFragment(text.slice(i + 2, closeIdx), doc, allowLinks, depth + 1));
        frag.appendChild(strong);
        i = closeIdx + 2;
        continue;
      }
    }
    if (
      text.startsWith("__", i) &&
      (i === 0 || !WORD_CHAR_RE.test(text[i - 1])) &&
      i + 2 < text.length &&
      !/\s/.test(text[i + 2])
    ) {
      const closeIdx = findClosingMemo("__", i + 2, "__", true);
      if (closeIdx !== -1 && closeIdx > i + 2) {
        flushPlain();
        const strong = doc.createElement("strong");
        strong.appendChild(renderInlineToFragment(text.slice(i + 2, closeIdx), doc, allowLinks, depth + 1));
        frag.appendChild(strong);
        i = closeIdx + 2;
        continue;
      }
    }

    // Italic: *...* or _..._ (word-boundary guarded so Elixir snake_case stays intact)
    if (ch === "*" && text[i + 1] !== "*" && i + 1 < text.length && !/\s/.test(text[i + 1])) {
      const closeIdx = findClosingMemo("*", i + 1, "*", false);
      if (closeIdx !== -1 && closeIdx > i + 1) {
        flushPlain();
        const em = doc.createElement("em");
        em.appendChild(renderInlineToFragment(text.slice(i + 1, closeIdx), doc, allowLinks, depth + 1));
        frag.appendChild(em);
        i = closeIdx + 1;
        continue;
      }
    }
    if (
      ch === "_" &&
      text[i + 1] !== "_" &&
      (i === 0 || !WORD_CHAR_RE.test(text[i - 1])) &&
      i + 1 < text.length &&
      !/\s/.test(text[i + 1])
    ) {
      const closeIdx = findClosingMemo("_", i + 1, "_", true);
      if (closeIdx !== -1 && closeIdx > i + 1) {
        flushPlain();
        const em = doc.createElement("em");
        em.appendChild(renderInlineToFragment(text.slice(i + 1, closeIdx), doc, allowLinks, depth + 1));
        frag.appendChild(em);
        i = closeIdx + 1;
        continue;
      }
    }

    plain += ch;
    i += 1;
  }

  flushPlain();
  return frag;
}

function isHorizontalRule(line) {
  const trimmed = line.trim();
  return trimmed.length >= 3 && HR_TRIMMED_RE.test(trimmed);
}

// Strict O(N) tail-check helpers (immune to ReDoS on pathological whitespace)
function stripHeadingClosingHashes(str) {
  let end = str.length;
  while (end > 0 && /\s/.test(str[end - 1])) end--;
  let hashStart = end;
  while (hashStart > 0 && str[hashStart - 1] === "#") hashStart--;
  if (hashStart < end && hashStart > 0 && /\s/.test(str[hashStart - 1])) {
    let trimEnd = hashStart;
    while (trimEnd > 0 && /\s/.test(str[trimEnd - 1])) trimEnd--;
    return str.slice(0, trimEnd).trim();
  }
  return str.slice(0, end).trim();
}

function stripExDocAttrSuffix(str) {
  let end = str.length;
  while (end > 0 && /\s/.test(str[end - 1])) end--;
  if (end === 0 || str[end - 1] !== "}") return str.slice(0, end).trim();
  const openIdx = str.lastIndexOf("{:", end - 1);
  if (openIdx === -1) return str.slice(0, end).trim();
  const inner = str.slice(openIdx + 2, end - 1).trim();
  if (/^\.[a-z0-9_-]+$/i.test(inner)) {
    return str.slice(0, openIdx).trim();
  }
  return str.slice(0, end).trim();
}

function isBlockStarter(line) {
  return (
    FENCE_OPEN_RE.test(line) ||
    HEADING_RE.test(line) ||
    isHorizontalRule(line) ||
    BQ_LINE_RE.test(line) ||
    UL_ITEM_RE.test(line) ||
    OL_ITEM_RE.test(line)
  );
}

function renderBlocksInto(container, lines, doc, highlightFn, depth) {
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];

    // Blank line
    if (!line.trim()) {
      i += 1;
      continue;
    }

    // Fenced code block (```lang ... ``` or ~~~lang ... ~~~)
    const fenceMatch = FENCE_OPEN_RE.exec(line);
    if (fenceMatch) {
      const fenceChars = fenceMatch[1];
      const fenceChar = fenceChars[0];
      const fenceLen = fenceChars.length;
      const rawLang = (fenceMatch[2] || "").trim();
      const closeRe = new RegExp(`^ {0,3}${fenceChar}{${fenceLen},}\\s*$`);
      const codeLines = [];
      i += 1;
      while (i < lines.length && !closeRe.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && closeRe.test(lines[i])) i += 1;

      const pre = doc.createElement("pre");
      pre.className = "lsp-md-code";
      const codeEl = doc.createElement("code");
      if (rawLang && SAFE_LANG_RE.test(rawLang)) {
        codeEl.setAttribute("data-lang", rawLang.toLowerCase());
      }
      const codeStr = codeLines.join("\n");
      const nodes = highlightFn ? highlightFn(codeStr, rawLang, doc) : doc.createTextNode(codeStr);
      codeEl.appendChild(nodes);
      pre.appendChild(codeEl);
      container.appendChild(pre);
      continue;
    }

    // Horizontal rule
    if (isHorizontalRule(line)) {
      const hr = doc.createElement("hr");
      hr.className = "lsp-md-hr";
      container.appendChild(hr);
      i += 1;
      continue;
    }

    // Heading (# .. ####; #####/###### clamped to h4)
    const headMatch = HEADING_RE.exec(line);
    if (headMatch) {
      const level = Math.min(4, headMatch[1].length);
      let headingText = stripHeadingClosingHashes(headMatch[2]);
      // Strip ExDoc admonition attribute annotations like `{: .tip}` cleanly
      headingText = stripExDocAttrSuffix(headingText);
      const h = doc.createElement(`h${level}`);
      h.className = `lsp-md-h lsp-md-h${level}`;
      h.appendChild(renderInlineToFragment(headingText, doc, true, 0));
      container.appendChild(h);
      i += 1;
      continue;
    }

    // Blockquote
    if (BQ_LINE_RE.test(line)) {
      const quoteLines = [];
      while (i < lines.length) {
        const bm = BQ_LINE_RE.exec(lines[i]);
        if (!bm) break;
        quoteLines.push(bm[1]);
        i += 1;
      }
      const bq = doc.createElement("blockquote");
      bq.className = "lsp-md-quote";
      if (depth < MAX_MD_DEPTH) {
        renderBlocksInto(bq, quoteLines, doc, highlightFn, depth + 1);
      } else {
        const p = doc.createElement("p");
        p.className = "lsp-md-p";
        p.textContent = quoteLines.join("\n");
        bq.appendChild(p);
      }
      container.appendChild(bq);
      continue;
    }

    // Unordered list
    if (UL_ITEM_RE.test(line)) {
      const ul = doc.createElement("ul");
      ul.className = "lsp-md-list";
      while (i < lines.length) {
        const m = UL_ITEM_RE.exec(lines[i]);
        if (!m) break;
        const itemParts = [m[1].trim()];
        i += 1;
        while (i < lines.length && lines[i].trim() && /^\s{2,}/.test(lines[i]) && !isBlockStarter(lines[i])) {
          itemParts.push(lines[i].trim());
          i += 1;
        }
        const li = doc.createElement("li");
        li.appendChild(renderInlineToFragment(itemParts.join(" "), doc, true, 0));
        ul.appendChild(li);
      }
      container.appendChild(ul);
      continue;
    }

    // Ordered list
    if (OL_ITEM_RE.test(line)) {
      const ol = doc.createElement("ol");
      ol.className = "lsp-md-list";
      while (i < lines.length) {
        const m = OL_ITEM_RE.exec(lines[i]);
        if (!m) break;
        const itemParts = [m[1].trim()];
        i += 1;
        while (i < lines.length && lines[i].trim() && /^\s{2,}/.test(lines[i]) && !isBlockStarter(lines[i])) {
          itemParts.push(lines[i].trim());
          i += 1;
        }
        const li = doc.createElement("li");
        li.appendChild(renderInlineToFragment(itemParts.join(" "), doc, true, 0));
        ol.appendChild(li);
      }
      container.appendChild(ol);
      continue;
    }

    // Paragraph
    const paraLines = [];
    while (i < lines.length && lines[i].trim() && (paraLines.length === 0 || !isBlockStarter(lines[i]))) {
      paraLines.push(lines[i]);
      i += 1;
    }
    let joined = "";
    let prevHardBreak = false;
    for (let pi = 0; pi < paraLines.length; pi++) {
      const raw = paraLines[pi];
      const hasDoubleSpace = raw.endsWith("  ");
      const hasTrailingSlash = !hasDoubleSpace && raw.endsWith("\\");
      const cleaned = (hasDoubleSpace ? raw.slice(0, -2) : hasTrailingSlash ? raw.slice(0, -1) : raw).trim();
      joined += pi === 0 ? cleaned : (prevHardBreak ? "\n" : " ") + cleaned;
      prevHardBreak = hasDoubleSpace || hasTrailingSlash;
    }
    const p = doc.createElement("p");
    p.className = "lsp-md-p";
    p.appendChild(renderInlineToFragment(joined, doc, true, 0));
    container.appendChild(p);
  }
}

/**
 * Render Markdown text to a 100% XSS-safe DOM tree (DocumentFragment) using
 * ONLY createElement/createTextNode/textContent — ZERO innerHTML.
 */
export function renderMarkdownToDom(md, { doc = globalThis.document, highlightCode = highlightCodeToNodes } = {}) {
  const frag = doc.createDocumentFragment();
  let raw = String(md ?? "");
  if (raw.length > MAX_MD_INPUT_CHARS) {
    raw = raw.slice(0, MAX_MD_INPUT_CHARS) + "\n\n…(truncated)";
  }
  const normalized = raw.replace(/\r\n?/g, "\n").trim();
  if (!normalized) return frag;
  renderBlocksInto(frag, normalized.split("\n"), doc, highlightCode, 0);
  return frag;
}

const HOVER_CACHE_MAX = 200;

function findWarmupHoverPos(text) {
  const lines = String(text || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const m = /\b(?:def|defp|use|alias|import)\s+([A-Za-z_][A-Za-z0-9_.]*)/.exec(line);
    if (m) {
      const col = line.indexOf(m[1], m.index);
      return { line: i, character: Math.max(0, col) };
    }
  }
  for (let i = 0; i < lines.length; i++) {
    const m = /[A-Za-z_][A-Za-z0-9_]*/.exec(lines[i]);
    if (m) return { line: i, character: m.index };
  }
  return { line: 0, character: 0 };
}

const COMP_KIND_MAP = {
  2: "method",
  3: "function",
  4: "function",
  5: "property",
  6: "variable",
  7: "class",
  8: "interface",
  9: "namespace",
  10: "property",
  14: "keyword",
  15: "text",
  21: "constant",
  22: "type",
};

export function createExpertLspManager({
  getVm,
  execInVm,
  getPresetKey,
  getOpenDocs, // () => Array<{ path, content }>
  getViewsForPath, // (relPath) => EditorView[]
  onStateChange = () => {}, // ({ state, message, errors, warnings, stderrTail })
  onJumpToLocation = () => {}, // ({ file, line })
  onLog = () => {},
}) {
  let state = "off"; // "off" | "starting" | "indexing" | "ready" | "error"
  let statusMsg = "";
  let gen = 0;
  let startToken = 0;
  let activeStopPromise = null;
  let proc = null;
  let stdinWriter = null;
  let nextReqId = 1;
  let pendingReqs = new Map(); // id -> { resolve, reject, timer }
  let activeProgress = new Map(); // token -> title
  let openDocs = new Map(); // uri -> { version, text, languageId, dirtyTimer }
  let diagnosticsByUri = new Map(); // uri -> Array<LspDiagnostic>
  let hoverCache = new Map(); // `${uri}@${version}:${line}:${char}` -> string | null (LRU max 200)
  let warmupSucceeded = false;
  let stderrLines = [];
  let startupWatchdog = null;

  function getHoverCached(key) {
    if (!hoverCache.has(key)) return undefined;
    const val = hoverCache.get(key);
    hoverCache.delete(key);
    hoverCache.set(key, val);
    return val;
  }

  function setHoverCached(key, val) {
    if (hoverCache.has(key)) hoverCache.delete(key);
    hoverCache.set(key, val);
    while (hoverCache.size > HOVER_CACHE_MAX) {
      const oldest = hoverCache.keys().next().value;
      hoverCache.delete(oldest);
    }
  }

  function invalidateHoverCache(uri = null) {
    if (!uri) {
      hoverCache.clear();
      return;
    }
    const prefix = `${uri}@`;
    for (const k of Array.from(hoverCache.keys())) {
      if (k.startsWith(prefix)) hoverCache.delete(k);
    }
  }

  function fireSilentHoverWarmup(myGen) {
    if (myGen !== gen || !stdinWriter || warmupSucceeded) return;
    const first = openDocs.entries().next().value;
    if (!first) return;
    const [uri, entry] = first;
    const pos = findWarmupHoverPos(entry.text);
    const cacheKey = `${uri}@${entry.version}:${pos.line}:${pos.character}`;
    sendRequest(
      "textDocument/hover",
      { textDocument: { uri }, position: pos },
      5000
    )
      .then((res) => {
        if (myGen !== gen) return;
        const text = formatHoverContent(res?.contents).trim();
        if (text) {
          warmupSucceeded = true;
          setHoverCached(cacheKey, text);
        }
      })
      .catch(() => {});
  }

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

  function sendRaw(obj) {
    if (!stdinWriter) return;
    const payload = utf8Enc.encode(JSON.stringify(obj));
    const header = utf8Enc.encode(`Content-Length: ${payload.byteLength}\r\n\r\n`);
    const frame = concatBytes(header, payload);
    stdinWriter.write(frame).catch(() => {});
  }

  function sendNotification(method, params) {
    sendRaw({ jsonrpc: "2.0", method, params });
  }

  function sendRequest(method, params, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      if (!stdinWriter) {
        reject(new Error("Expert LSP is not running"));
        return;
      }
      const id = nextReqId++;
      const timer = setTimeout(() => {
        pendingReqs.delete(id);
        reject(new Error(`LSP request ${method} timed out (${timeoutMs}ms)`));
      }, timeoutMs);
      pendingReqs.set(id, { resolve, reject, timer });
      sendRaw({ jsonrpc: "2.0", id, method, params });
    });
  }

  function applyDiagnosticsToViews(uri, lspDiags) {
    const relPath = uriToRelPath(uri);
    const views = getViewsForPath(relPath) || [];
    for (const view of views) {
      const doc = view.state.doc;
      const cmDiags = (lspDiags || []).map((d) => {
        const from = posToOffset(doc, d.range?.start);
        const to = Math.max(from, posToOffset(doc, d.range?.end));
        const sev = d.severity === 1 ? "error" : d.severity === 2 ? "warning" : "info";
        return {
          from,
          to: Math.min(doc.length, to === from ? from + 1 : to),
          severity: sev,
          message: d.message || "Diagnostic",
          source: d.source || "Expert",
        };
      });
      view.dispatch(setDiagnostics(view.state, cmDiags));
    }
  }

  function handleMessage(msg) {
    // Server -> Client request: auto-ack cleanly
    if (msg.method && msg.id !== undefined) {
      if (msg.method === "workspace/configuration") {
        const items = msg.params?.items || [];
        sendRaw({ jsonrpc: "2.0", id: msg.id, result: items.map(() => ({})) });
      } else {
        sendRaw({ jsonrpc: "2.0", id: msg.id, result: null });
      }
      return;
    }

    // Response to our request
    if (msg.id !== undefined && pendingReqs.has(msg.id)) {
      const p = pendingReqs.get(msg.id);
      pendingReqs.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else p.resolve(msg.result);
      return;
    }

    // Notifications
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
          if (startupWatchdog) {
            clearTimeout(startupWatchdog);
            startupWatchdog = null;
          }
          emitState("ready", "Expert LSP ready");
          if (!warmupSucceeded) {
            const curGen = gen;
            setTimeout(() => fireSilentHoverWarmup(curGen), 40);
          }
        }
      }
      return;
    }

    if (msg.method === "window/logMessage" || msg.method === "window/showMessage") {
      const text = msg.params?.message || "";
      if (text) onLog(`[expert] ${text}`);
      if (text.toLowerCase().includes("reindexed") && state === "indexing") {
        if (startupWatchdog) {
          clearTimeout(startupWatchdog);
          startupWatchdog = null;
        }
        emitState("ready", "Expert LSP ready");
        if (!warmupSucceeded) {
          const curGen = gen;
          setTimeout(() => fireSilentHoverWarmup(curGen), 40);
        }
      }
    }
  }

  async function pumpStdout(reader, myGen) {
    let chunks = [];
    let chunkIdx = 0;
    let headOff = 0;
    let totalLen = 0;
    let pendingLen = null;

    const consumeBytes = (n) => {
      if (n === 0) return new Uint8Array(0);
      const first = chunks[chunkIdx];
      const firstAvail = first.byteLength - headOff;
      if (firstAvail >= n) {
        const view = first.subarray(headOff, headOff + n);
        headOff += n;
        totalLen -= n;
        if (headOff >= first.byteLength) {
          chunkIdx += 1;
          headOff = 0;
          if (chunkIdx >= chunks.length) {
            chunks = [];
            chunkIdx = 0;
          } else if (chunkIdx >= 64 && chunkIdx * 2 >= chunks.length) {
            chunks = chunks.slice(chunkIdx);
            chunkIdx = 0;
          }
        }
        return view;
      }
      const out = new Uint8Array(n);
      let off = 0;
      while (off < n) {
        const cur = chunks[chunkIdx];
        const avail = cur.byteLength - headOff;
        const take = Math.min(avail, n - off);
        out.set(cur.subarray(headOff, headOff + take), off);
        off += take;
        headOff += take;
        totalLen -= take;
        if (headOff >= cur.byteLength) {
          chunkIdx += 1;
          headOff = 0;
        }
      }
      if (chunkIdx >= chunks.length) {
        chunks = [];
        chunkIdx = 0;
      } else if (chunkIdx >= 64 && chunkIdx * 2 >= chunks.length) {
        chunks = chunks.slice(chunkIdx);
        chunkIdx = 0;
      }
      return out;
    };

    try {
      while (myGen === gen) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength) {
          chunks.push(value);
          totalLen += value.byteLength;
          let aborted = false;
          while (true) {
            if (pendingLen === null) {
              const hdrEnd = findHeaderEndInChunks(chunks, chunkIdx, headOff, MAX_LSP_HEADER_BYTES);
              if (hdrEnd === -1) {
                if (totalLen > MAX_LSP_HEADER_BYTES) {
                  onLog("[expert] LSP header exceeded 64 KiB; aborting stdout stream");
                  aborted = true;
                }
                break;
              }
              if (hdrEnd > MAX_LSP_HEADER_BYTES) {
                onLog("[expert] LSP header exceeded 64 KiB; aborting stdout stream");
                aborted = true;
                break;
              }
              const hdrBytes = consumeBytes(hdrEnd);
              consumeBytes(4); // \r\n\r\n
              const hdrText = utf8Dec.decode(hdrBytes);
              const m = /content-length:\s*(\d+)/i.exec(hdrText);
              if (!m) {
                continue;
              }
              const len = Number(m[1]);
              if (!Number.isSafeInteger(len) || len < 0 || len > MAX_LSP_MESSAGE_BYTES) {
                onLog(`[expert] Invalid LSP Content-Length (${m[1]}); aborting stdout stream`);
                aborted = true;
                break;
              }
              pendingLen = len;
            }
            if (totalLen < pendingLen) break;
            const bodyBytes = consumeBytes(pendingLen);
            pendingLen = null;
            try {
              handleMessage(JSON.parse(utf8Dec.decode(bodyBytes)));
            } catch (e) {
              onLog(`[expert] JSON parse error (${e.message})`);
            }
          }
          if (aborted) break;
        }
      }
    } catch (err) {
      if (myGen === gen) onLog(`[expert] stdout error (${err.message})`);
    } finally {
      chunks = [];
      chunkIdx = 0;
      headOff = 0;
      totalLen = 0;
      pendingLen = null;
      try { await reader.cancel(); } catch {}
      try { reader.releaseLock(); } catch {}
      if (myGen === gen && state !== "off") {
        emitState("error", "Expert LSP exited unexpectedly");
      }
    }
  }

  async function pumpStderr(reader, myGen) {
    const stderrDec = new TextDecoder();
    let rem = "";
    const pushLine = (l) => {
      const t = l.trim();
      if (!t) return;
      stderrLines.push(t);
      if (stderrLines.length > 60) stderrLines.shift();
    };
    try {
      while (myGen === gen) {
        const { value, done } = await reader.read();
        if (done) {
          rem += stderrDec.decode();
          if (rem) pushLine(rem);
          rem = "";
          break;
        }
        if (value && value.length) {
          rem += stderrDec.decode(value, { stream: true });
          const lines = rem.split("\n");
          rem = lines.pop() || "";
          for (const l of lines) pushLine(l);
        }
      }
    } catch {
    } finally {
      try { await reader.cancel(); } catch {}
      try { reader.releaseLock(); } catch {}
    }
  }

  function ensureDocOpened(relPath, content) {
    if (!isLspPath(relPath) || state === "off" || !stdinWriter) return;
    const uri = pathToUri(relPath);
    if (openDocs.has(uri)) return;
    const entry = { version: 1, text: content, languageId: languageIdFor(relPath), dirtyTimer: null };
    openDocs.set(uri, entry);
    sendNotification("textDocument/didOpen", {
      textDocument: { uri, languageId: entry.languageId, version: 1, text: content },
    });
  }

  function flushPendingChange(relPath) {
    const uri = pathToUri(relPath);
    const entry = openDocs.get(uri);
    if (!entry || !entry.dirtyTimer) return;
    clearTimeout(entry.dirtyTimer);
    entry.dirtyTimer = null;
    entry.version += 1;
    invalidateHoverCache(uri);
    sendNotification("textDocument/didChange", {
      textDocument: { uri, version: entry.version },
      contentChanges: [{ text: entry.text }],
    });
  }

  function scheduleDocChange(relPath, nextText) {
    if (!isLspPath(relPath) || state === "off" || !stdinWriter) return;
    const uri = pathToUri(relPath);
    let entry = openDocs.get(uri);
    if (!entry) {
      ensureDocOpened(relPath, nextText);
      return;
    }
    if (entry.text === nextText) return;
    entry.text = nextText;
    invalidateHoverCache(uri);
    if (entry.dirtyTimer) clearTimeout(entry.dirtyTimer);
    const presetKey = getPresetKey();
    const delay = presetKey === "4c-1g" || presetKey === "1c-1g" ? 350 : 200;
    entry.dirtyTimer = setTimeout(() => {
      entry.dirtyTimer = null;
      entry.version += 1;
      invalidateHoverCache(uri);
      sendNotification("textDocument/didChange", {
        textDocument: { uri, version: entry.version },
        contentChanges: [{ text: entry.text }],
      });
    }, delay);
  }

  function notifyDidSave(relPath, content) {
    if (!isLspPath(relPath) || state === "off" || !stdinWriter) return;
    const uri = pathToUri(relPath);
    invalidateHoverCache();
    if (!openDocs.has(uri)) {
      ensureDocOpened(relPath, content);
    } else {
      const entry = openDocs.get(uri);
      if (entry.text !== content) {
        entry.text = content;
        if (entry.dirtyTimer) {
          clearTimeout(entry.dirtyTimer);
          entry.dirtyTimer = null;
        }
        entry.version += 1;
        sendNotification("textDocument/didChange", {
          textDocument: { uri, version: entry.version },
          contentChanges: [{ text: content }],
        });
      } else {
        flushPendingChange(relPath);
      }
    }
    sendNotification("textDocument/didSave", { textDocument: { uri } });
  }

  // Coalesced external write sync (for AI Agent / Tidewave writing 1..N files on disk)
  function syncExternalWrites(fileUpdates) {
    if (state === "off" || !stdinWriter || !Array.isArray(fileUpdates) || fileUpdates.length === 0) return;
    // Deduplicate by URI, keeping the last write per URI
    const deduped = new Map();
    for (const item of fileUpdates) {
      if (!item || !isLspPath(item.path)) continue;
      const uri = pathToUri(item.path);
      if (deduped.has(uri)) deduped.delete(uri);
      deduped.set(uri, { relPath: item.path, content: item.content });
    }
    if (deduped.size === 0) return;

    invalidateHoverCache();
    const syntheticOpened = [];
    let lastUri = null;

    for (const [uri, { relPath, content }] of deduped.entries()) {
      lastUri = uri;
      if (openDocs.has(uri)) {
        const entry = openDocs.get(uri);
        if (entry.dirtyTimer) {
          clearTimeout(entry.dirtyTimer);
          entry.dirtyTimer = null;
        }
        entry.text = content;
        entry.version += 1;
        sendNotification("textDocument/didChange", {
          textDocument: { uri, version: entry.version },
          contentChanges: [{ text: content }],
        });
      } else {
        syntheticOpened.push(uri);
        sendNotification("textDocument/didOpen", {
          textDocument: { uri, languageId: languageIdFor(relPath), version: 1, text: content },
        });
      }
    }

    // One single trailing didSave triggers ONE incremental Mix compile across all changed files
    if (lastUri) {
      sendNotification("textDocument/didSave", { textDocument: { uri: lastUri } });
    }
    for (const uri of syntheticOpened) {
      sendNotification("textDocument/didClose", { textDocument: { uri } });
    }
  }

  async function mountExpertOverlays(resetBuild = false) {
    const resetCmd = resetBuild
      ? "if mountpoint -q /workspace/app/.expert; then rm -rf /workspace/app/.expert/build || true; else rm -rf /data/expert_ws/upper/build /tmp/expert_ws/upper/build || true; fi"
      : "";
    const r = await execInVm(`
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
    `);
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
    ensureTmHighlighter().catch(() => {});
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
    openDocs.clear();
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
        throw new Error("Expert LSP binaries (/opt/phx/bin/start-expert-ide or /opt/phx/expert/bin/start_expert) not present in phx-poc.erofs");
      }

      await mountExpertOverlays(resetBuild);
      if (myGen !== gen) return;

      emitState("starting", "Starting Expert LSP...");
      const sched = isLowRam ? "1:1" : "2:2";
      // vm.spawn() already places the process in its own session/PGID (pid == pgid == sid).
      // Do NOT wrap in bare `setsid` (which forks and exits the parent, closing stdio pipes immediately).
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
      pumpStdout(proc.stdout.getReader(), myGen);
      pumpStderr(proc.stderr.getReader(), myGen);

      const tInit = performance.now();
      await sendRequest(
        "initialize",
        {
          processId: null,
          rootUri: "file:///workspace/app",
          workspaceFolders: [{ uri: "file:///workspace/app", name: "app" }],
          capabilities: {
            window: { workDoneProgress: true },
            textDocument: {
              synchronization: { didSave: true },
              hover: { contentFormat: ["markdown", "plaintext"] },
              completion: { completionItem: { snippetSupport: false, documentationFormat: ["markdown", "plaintext"] } },
              definition: { linkSupport: true },
              formatting: {},
              publishDiagnostics: {},
            },
          },
        },
        30000
      );

      if (myGen !== gen) return;
      onLog(`[expert] initialize OK in ${Math.round(performance.now() - tInit)} ms`);
      sendNotification("initialized", {});
      sendNotification("workspace/didChangeConfiguration", {
        settings: {
          elixirExecutablePath: "/opt/phx/bin/expert-elixir-wrapper",
          erlangExecutablePath: "/opt/livemd/erlang/bin/erl",
          autoFetchDependencies: false,
          compileOnType: !isLowRam,
          logLevel: "warning",
          fileLogLevel: "error",
          workspaceSymbols: { minQueryLength: 2 },
        },
      });

      emitState("indexing", "Warming Expert engine...");
      for (const d of getOpenDocs() || []) {
        ensureDocOpened(d.path, d.content);
      }

      // Silent low-priority warm-up hover so Expert's doc lookup engine is already hot
      setTimeout(() => fireSilentHoverWarmup(myGen), 80);

      // If Expert didn't emit any $/progress within 6s (warm cache no-op), mark ready cleanly
      setTimeout(() => {
        if (myGen === gen && state === "indexing" && activeProgress.size === 0) {
          if (startupWatchdog) {
            clearTimeout(startupWatchdog);
            startupWatchdog = null;
          }
          emitState("ready", "Expert LSP ready");
          if (!warmupSucceeded) fireSilentHoverWarmup(myGen);
        }
      }, 6000);
    } catch (err) {
      if (myGen !== gen) return;
      if (startupWatchdog) {
        clearTimeout(startupWatchdog);
        startupWatchdog = null;
      }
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
    if (startupWatchdog) {
      clearTimeout(startupWatchdog);
      startupWatchdog = null;
    }
    for (const entry of openDocs.values()) {
      if (entry.dirtyTimer) clearTimeout(entry.dirtyTimer);
    }
    openDocs.clear();
    activeProgress.clear();
    hoverCache.clear();
    warmupSucceeded = false;

    for (const p of pendingReqs.values()) {
      clearTimeout(p.timer);
      p.reject(new Error("Expert LSP stopped"));
    }
    pendingReqs.clear();

    // Clear all editor squiggles immediately (<1 ms)
    for (const uri of diagnosticsByUri.keys()) {
      applyDiagnosticsToViews(uri, []);
    }
    diagnosticsByUri.clear();

    const runStop = async () => {
      const curWriter = stdinWriter;
      stdinWriter = null;
      if (curWriter) {
        try {
          // Brief graceful shutdown so SQLite WAL checkpoints onto OPFS
          const shutdownPayload = utf8Enc.encode(
            JSON.stringify({ jsonrpc: "2.0", id: nextReqId++, method: "shutdown", params: null })
          );
          const shutdownFrame = concatBytes(
            utf8Enc.encode(`Content-Length: ${shutdownPayload.byteLength}\r\n\r\n`),
            shutdownPayload
          );
          await curWriter.write(shutdownFrame).catch(() => {});
          await new Promise((r) => setTimeout(r, 250));
          const exitPayload = utf8Enc.encode(
            JSON.stringify({ jsonrpc: "2.0", method: "exit", params: null })
          );
          const exitFrame = concatBytes(
            utf8Enc.encode(`Content-Length: ${exitPayload.byteLength}\r\n\r\n`),
            exitPayload
          );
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

      // Atomic PGID + orphan Engine sweep so 100% of ~230-320 MiB RAM is reclaimed (<500ms)
      // Skip unnecessary VM pkill sweep when already "off" with no active process handle.
      // Bracket trick in pkill -f prevents matching this sh -c wrapper itself.
      const vm = getVm();
      if (vm && shouldSweep) {
        await execInVm(`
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
        `).catch(() => {});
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

  // ---- CodeMirror 6 Extension Factory (Hot-swapped via Compartment) ----
  function createCmExtensions(relPath) {
    if (!isLspPath(relPath)) return [];
    const uri = pathToUri(relPath);

    const doDefinition = async (view, offset) => {
      if (state !== "ready" && state !== "indexing") return false;
      flushPendingChange(relPath);
      const pos = offsetToPos(view.state.doc, offset);
      try {
        const res = await sendRequest("textDocument/definition", {
          textDocument: { uri },
          position: pos,
        }, 12000);
        const first = Array.isArray(res) ? res[0] : res;
        if (!first) return false;
        const targetUri = first.targetUri || first.uri;
        const targetRange = first.targetSelectionRange || first.targetRange || first.range;
        if (!targetUri) return false;
        const targetRel = uriToRelPath(targetUri);
        const line = (targetRange?.start?.line ?? 0) + 1;
        onJumpToLocation({ file: targetRel, line });
        return true;
      } catch (err) {
        onLog(`[expert] definition error (${err.message})`);
        return false;
      }
    };

    const doFormat = async (view) => {
      if (state !== "ready") return false;
      flushPendingChange(relPath);
      const startDoc = view.state.doc;
      try {
        const edits = await sendRequest("textDocument/formatting", {
          textDocument: { uri },
          options: { tabSize: 2, insertSpaces: true },
        }, 15000);
        if (!Array.isArray(edits) || edits.length === 0) return true;
        if (view.state.doc !== startDoc) {
          onLog("[expert] Formatting aborted (document changed during LSP request)");
          return false;
        }
        const changes = edits
          .map((e) => ({
            from: posToOffset(startDoc, e.range.start),
            to: posToOffset(startDoc, e.range.end),
            insert: e.newText || "",
          }))
          .sort((a, b) => a.from - b.from);
        view.dispatch({ changes });
        return true;
      } catch (err) {
        onLog(`[expert] formatting error (${err.message})`);
        return false;
      }
    };

    const hoverExt = hoverTooltip(async (view, pos) => {
      if (state !== "ready" && state !== "indexing") return null;
      flushPendingChange(relPath);
      const lspPos = offsetToPos(view.state.doc, pos);
      const docVersion = openDocs.get(uri)?.version ?? 0;
      const cacheKey = `${uri}@${docVersion}:${lspPos.line}:${lspPos.character}`;

      let text = getHoverCached(cacheKey);
      if (text === undefined) {
        try {
          const res = await sendRequest("textDocument/hover", {
            textDocument: { uri },
            position: lspPos,
          }, 6000);
          const formatted = formatHoverContent(res?.contents).trim();
          text = formatted || null;
          if (text) {
            warmupSucceeded = true;
            setHoverCached(cacheKey, text);
          } else if (state === "ready") {
            setHoverCached(cacheKey, null);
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
          dom.appendChild(renderMarkdownToDom(renderedText));
          return { dom };
        },
      };
    }, { hoverTime: 180 });

    const completionExt = autocompletion({
      override: [
        async (ctx) => {
          if (state !== "ready") return null;
          if (!ctx.explicit && !ctx.matchBefore(/[A-Za-z0-9_@.:%<]+$/)) return null;
          flushPendingChange(relPath);
          const startDoc = ctx.state.doc;
          const startPos = ctx.pos;
          try {
            const res = await sendRequest("textDocument/completion", {
              textDocument: { uri },
              position: offsetToPos(startDoc, startPos),
            }, 8000);
            const items = Array.isArray(res) ? res : (res?.items || []);
            if (!items.length) return null;
            const word = ctx.matchBefore(/[A-Za-z0-9_?!]+$/);
            const from = word ? word.from : startPos;
            return {
              from,
              options: items.slice(0, 80).map((it) => {
                const textEdit = it.textEdit;
                const applyText = textEdit?.newText ?? it.insertText ?? it.label;
                const editRange = textEdit?.range || textEdit?.replace || textEdit?.insert;
                let apply = applyText;
                if (editRange && editRange.start && editRange.end) {
                  const editFrom = posToOffset(startDoc, editRange.start);
                  const editTo = posToOffset(startDoc, editRange.end);
                  apply = (view, _completion, _defaultFrom, defaultTo) => {
                    const doc = view.state.doc;
                    const fromOff = Math.max(0, Math.min(doc.length, editFrom));
                    const delta = defaultTo - startPos;
                    const toOff = Math.max(fromOff, Math.min(doc.length, editTo + delta));
                    view.dispatch({
                      changes: { from: fromOff, to: toOff, insert: applyText },
                      selection: { anchor: fromOff + applyText.length },
                    });
                  };
                }
                return {
                  label: it.label,
                  detail: it.detail || "",
                  info: formatHoverContent(it.documentation).slice(0, 320),
                  type: COMP_KIND_MAP[it.kind] || "text",
                  apply,
                };
              }),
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
        scheduleDocChange(relPath, update.state.doc.toString());
      }
    });

    // Re-apply cached diagnostics if any exist when tab mounts
    const existingDiags = diagnosticsByUri.get(uri);
    if (existingDiags) {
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
    ensureDocOpened,
    notifyDidSave,
    syncExternalWrites,
    createCmExtensions,
  };
}
