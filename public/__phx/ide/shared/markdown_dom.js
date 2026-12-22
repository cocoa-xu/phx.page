// XSS-safe Markdown-to-DOM renderer (DocumentFragment) built strictly via
// createElement, createTextNode, and textContent with zero raw HTML string sinks.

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

function sanitizeLinkUrl(raw) {
  if (typeof raw !== "string") return null;
  let candidate = raw.trim();
  if (!candidate) return null;
  if (candidate.startsWith("<") && candidate.endsWith(">")) {
    candidate = candidate.slice(1, -1).trim();
  }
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

    // Link: [label](url) - strictly allowlist http:// and https://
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
      headingText = stripExDocAttrSuffix(headingText);
      const h = doc.createElement(`h${level}`);
      h.className = `lsp-md-h lsp-md-h${level}`;
      h.appendChild(renderInlineToFragment(headingText, doc, true, 0));
      container.appendChild(h);
      i += 1;
      continue;
    }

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
 * Render Markdown text to an XSS-safe DOM DocumentFragment using only
 * createElement, createTextNode, and textContent (zero raw HTML string sinks).
 */
export function renderMarkdownToDom(md, { doc = globalThis.document, highlightCode = null } = {}) {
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
