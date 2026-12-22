// Canonical linear-time Elixir lexer utilities shared by mix.exs parser,
// Hex.pm picker, and Ecto/Phoenix config patcher.
// Handles comments, character literals, strings/charlists, heredocs,
// nested #{...} interpolation (depth-bounded), lowercase/uppercase/multi-letter
// sigils (including triple-quoted sigils), and delimiter/call-argument scanning.

export const MAX_ELIXIR_INTERP_DEPTH = 64;

export const ELIXIR_SIGIL_PAIRS = Object.freeze({
  "(": ")",
  "[": "]",
  "{": "}",
  "<": ">",
  "/": "/",
  "|": "|",
  '"': '"',
  "'": "'",
});

const LINE_END_CONT_TOKENS = new Set([
  ",",
  "||",
  "&&",
  "|>",
  "++",
  "--",
  "<>",
  "+",
  "-",
  "*",
  "/",
  "=",
  "==",
  "!=",
  "===",
  "!==",
  "<=",
  ">=",
  "<",
  ">",
  "or",
  "and",
  "in",
  "->",
  "=>",
  "\\\\",
  "|",
]);

const LEADING_CONT_TWO_CHAR = new Set(["|>", "||", "&&", "++", "--", "<>"]);

const TWO_CHAR_OPS = new Set([
  "||",
  "&&",
  "|>",
  "++",
  "--",
  "<>",
  "==",
  "!=",
  "<=",
  ">=",
  "->",
  "=>",
  "\\\\",
  "::",
]);

export function isElixirIdentChar(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    (ch >= "0" && ch <= "9") ||
    ch === "_" ||
    ch === "?" ||
    ch === "!"
  );
}

export function matchElixirKeywordAt(src, pos, word) {
  if (!src.startsWith(word, pos)) return false;
  if (pos > 0 && isElixirIdentChar(src[pos - 1])) return false;
  const after = pos + word.length;
  if (after < src.length && isElixirIdentChar(src[after])) return false;
  return true;
}

export function skipElixirInterpolation(src, pos, depth = 0) {
  const len = src.length;
  if (depth >= MAX_ELIXIR_INTERP_DEPTH) {
    return len;
  }
  let i = pos + 2;
  let braceDepth = 1;
  while (i < len && braceDepth > 0) {
    const skipped = skipElixirNonCode(src, i, depth + 1);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }
    const ch = src[i];
    if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth -= 1;
    i += 1;
  }
  return i;
}

function scanQuotedLiteral(src, pos, quote, depth) {
  const len = src.length;
  const triple = quote + quote + quote;
  if (src.startsWith(triple, pos)) {
    let i = pos + 3;
    while (i < len) {
      if (src[i] === "\\") {
        i += 2;
        continue;
      }
      if (src[i] === "#" && src[i + 1] === "{") {
        i = skipElixirInterpolation(src, i, depth);
        continue;
      }
      if (src.startsWith(triple, i)) return i + 3;
      i += 1;
    }
    return len;
  }
  let i = pos + 1;
  while (i < len) {
    if (src[i] === "\\") {
      i += 2;
      continue;
    }
    if (src[i] === "#" && src[i + 1] === "{") {
      i = skipElixirInterpolation(src, i, depth);
      continue;
    }
    if (src[i] === quote) return i + 1;
    i += 1;
  }
  return len;
}

/**
 * Advances past comments, strings, charlists, heredocs, sigils, and character
 * literals starting at `pos`. Returns the index immediately after the token,
 * or `-1` if `pos` does not start a non-code literal/comment.
 */
export function skipElixirNonCode(src, pos, depth = 0) {
  const len = src.length;
  const ch = src[pos];

  // Line comment (# ... \n)
  if (ch === "#") {
    let i = pos + 1;
    while (i < len && src[i] !== "\n") i += 1;
    return i;
  }

  // Character literal (?a, ?", ?#, ?\n, ?\\) when not a trailing identifier char
  if (
    ch === "?" &&
    !(pos > 0 && isElixirIdentChar(src[pos - 1])) &&
    pos + 1 < len &&
    !/\s/.test(src[pos + 1])
  ) {
    if (src[pos + 1] === "\\") {
      return Math.min(len, pos + 3);
    }
    return pos + 2;
  }

  // Double-quoted or single-quoted string/charlist/heredoc (with #{...} interpolation)
  if (ch === '"' || ch === "'") {
    return scanQuotedLiteral(src, pos, ch, depth);
  }

  // Sigils (~r"...", ~s(...), ~S[...], ~H"""...""", ~SQL"...", etc.)
  if (ch === "~" && pos + 2 < len) {
    const first = src[pos + 1];
    let nameEnd = -1;
    let allowsInterpolation = false;
    let allowsEscapes = false;
    if (first >= "a" && first <= "z") {
      nameEnd = pos + 2;
      allowsInterpolation = true;
      allowsEscapes = true;
    } else if (first >= "A" && first <= "Z") {
      nameEnd = pos + 2;
      while (
        nameEnd < len &&
        ((src[nameEnd] >= "A" && src[nameEnd] <= "Z") ||
          (src[nameEnd] >= "0" && src[nameEnd] <= "9"))
      ) {
        nameEnd += 1;
      }
    }
    if (nameEnd !== -1 && nameEnd < len) {
      const open = src[nameEnd];
      if (
        (open === '"' && src.startsWith('"""', nameEnd)) ||
        (open === "'" && src.startsWith("'''", nameEnd))
      ) {
        const delim = open === '"' ? '"""' : "'''";
        let i = nameEnd + 3;
        while (i < len) {
          if (allowsEscapes && src[i] === "\\") {
            i += 2;
            continue;
          }
          if (allowsInterpolation && src[i] === "#" && src[i + 1] === "{") {
            i = skipElixirInterpolation(src, i, depth);
            continue;
          }
          if (src.startsWith(delim, i)) {
            i += 3;
            while (i < len && /[A-Za-z0-9]/.test(src[i])) i += 1;
            return i;
          }
          i += 1;
        }
        return len;
      }
      const close = ELIXIR_SIGIL_PAIRS[open];
      if (close) {
        let i = nameEnd + 1;
        while (i < len) {
          if (allowsEscapes && src[i] === "\\") {
            i += 2;
            continue;
          }
          if (allowsInterpolation && src[i] === "#" && src[i + 1] === "{") {
            i = skipElixirInterpolation(src, i, depth);
            continue;
          }
          if (src[i] === close) {
            i += 1;
            while (i < len && /[A-Za-z0-9]/.test(src[i])) i += 1;
            return i;
          }
          i += 1;
        }
        return len;
      }
    }
  }

  return -1;
}

export function skipElixirWsAndComments(src, pos) {
  const len = src.length;
  let i = pos;
  while (i < len) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      i += 1;
      continue;
    }
    if (ch === "#") {
      i = skipElixirNonCode(src, i);
      continue;
    }
    break;
  }
  return i;
}

export function skipElixirHorizontalWs(src, pos) {
  let i = pos;
  while (i < src.length && (src[i] === " " || src[i] === "\t")) {
    i += 1;
  }
  return i;
}

export function parseStaticElixirStringAt(src, pos) {
  if (src[pos] !== '"' || src.startsWith('"""', pos)) return null;
  let i = pos + 1;
  let out = "";
  while (i < src.length) {
    const ch = src[i];
    if (ch === "\\") {
      if (i + 1 >= src.length) return null;
      const esc = src[i + 1];
      if (esc === '"' || esc === "\\" || esc === "#") out += esc;
      else if (esc === "n") out += "\n";
      else if (esc === "t") out += "\t";
      else if (esc === "r") out += "\r";
      else out += esc;
      i += 2;
      continue;
    }
    if (ch === "#" && src[i + 1] === "{") {
      return null;
    }
    if (ch === '"') {
      return { value: out, end: i + 1 };
    }
    out += ch;
    i += 1;
  }
  return null;
}

export function hasCommaOutsideComments(src, start, end) {
  let i = start;
  while (i < end) {
    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }
    if (src[i] === ",") return true;
    i += 1;
  }
  return false;
}

export function getLineIndentAt(src, pos) {
  const lineStart = src.lastIndexOf("\n", Math.max(0, pos - 1)) + 1;
  let i = lineStart;
  while (i < src.length && (src[i] === " " || src[i] === "\t")) i += 1;
  return src.slice(lineStart, i);
}

export function isLineEndContinuationToken(token) {
  if (!token) return false;
  if (token.endsWith(":")) return true;
  return LINE_END_CONT_TOKENS.has(token);
}

export function peekLeadingLineContinuation(src, pos) {
  const next = skipElixirWsAndComments(src, pos);
  if (next >= src.length) return -1;
  if (LEADING_CONT_TWO_CHAR.has(src.slice(next, next + 2))) {
    return next;
  }
  if (matchElixirKeywordAt(src, next, "or") || matchElixirKeywordAt(src, next, "and")) {
    return next;
  }
  return -1;
}

/**
 * Scans an Elixir unparenthesized call argument list (e.g. keyword list after
 * `config :app, Repo,` or `use Ecto.Repo,`) starting at `argStart` and returns
 * the exact end offset right after the final code token, or `-1` if unbalanced.
 */
export function scanUnparenthesizedCallArgsEnd(src, argStart) {
  const len = src.length;
  let i = skipElixirWsAndComments(src, argStart);
  if (i >= len) return -1;

  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let blockDepth = 0;
  let lastCodeEnd = -1;
  let lastToken = "";

  while (i < len) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\r") {
      i += 1;
      continue;
    }
    if (ch === "#") {
      i = skipElixirNonCode(src, i);
      continue;
    }
    if (ch === "\n") {
      if (paren === 0 && bracket === 0 && brace === 0 && blockDepth === 0) {
        if (lastCodeEnd !== -1 && !isLineEndContinuationToken(lastToken)) {
          const contIdx = peekLeadingLineContinuation(src, i + 1);
          if (contIdx === -1) return lastCodeEnd;
          i = contIdx;
          continue;
        }
      }
      i += 1;
      continue;
    }
    if (ch === ";" && paren === 0 && bracket === 0 && brace === 0 && blockDepth === 0) {
      return lastCodeEnd;
    }

    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      lastCodeEnd = skipped;
      lastToken = "LITERAL";
      i = skipped;
      continue;
    }

    if (ch === "(") { paren += 1; lastCodeEnd = i + 1; lastToken = "("; i += 1; continue; }
    if (ch === ")") {
      if (paren === 0) return lastCodeEnd;
      paren -= 1; lastCodeEnd = i + 1; lastToken = ")"; i += 1; continue;
    }
    if (ch === "[") { bracket += 1; lastCodeEnd = i + 1; lastToken = "["; i += 1; continue; }
    if (ch === "]") {
      if (bracket === 0) return lastCodeEnd;
      bracket -= 1; lastCodeEnd = i + 1; lastToken = "]"; i += 1; continue;
    }
    if (ch === "{") { brace += 1; lastCodeEnd = i + 1; lastToken = "{"; i += 1; continue; }
    if (ch === "}") {
      if (brace === 0) return lastCodeEnd;
      brace -= 1; lastCodeEnd = i + 1; lastToken = "}"; i += 1; continue;
    }

    const three = src.slice(i, i + 3);
    if (three === "===" || three === "!==") {
      lastCodeEnd = i + 3; lastToken = three; i += 3; continue;
    }
    const two = src.slice(i, i + 2);
    if (TWO_CHAR_OPS.has(two)) {
      lastCodeEnd = i + 2; lastToken = two; i += 2; continue;
    }

    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const prevCh = i > 0 ? src[i - 1] : "";
      let j = i + 1;
      while (j < len && isElixirIdentChar(src[j])) j += 1;
      const word = src.slice(i, j);
      const isKeywordKey = j < len && src[j] === ":" && src[j + 1] !== ":";

      if (!isKeywordKey && prevCh !== "." && prevCh !== ":") {
        if (
          (word === "end" ||
            word === "else" ||
            word === "rescue" ||
            word === "catch" ||
            word === "after") &&
          paren === 0 &&
          bracket === 0 &&
          brace === 0 &&
          blockDepth === 0
        ) {
          return lastCodeEnd;
        }
        if (word === "do" || word === "fn") {
          blockDepth += 1;
        } else if (word === "end" && blockDepth > 0) {
          blockDepth -= 1;
        }
      }

      if (isKeywordKey) {
        lastCodeEnd = j + 1; lastToken = `${word}:`; i = j + 1;
      } else {
        lastCodeEnd = j; lastToken = word; i = j;
      }
      continue;
    }

    lastCodeEnd = i + 1;
    lastToken = ch;
    i += 1;
  }

  if (paren !== 0 || bracket !== 0 || brace !== 0 || blockDepth !== 0) {
    return -1;
  }
  return lastCodeEnd;
}

/**
 * Scans either a parenthesized call (starting just after `(` or `,` inside `(...)`)
 * or an unparenthesized call argument list. Returns the end index (just after `)`
 * when `includeCloseParen` is true, or just before `)` when false), or `-1` if unbalanced.
 */
export function scanCallArgsEnd(src, argsStart, isParen, { includeCloseParen = false } = {}) {
  if (!isParen) return scanUnparenthesizedCallArgsEnd(src, argsStart);
  const len = src.length;
  let p = argsStart;
  let depth = 1;
  while (p < len && depth > 0) {
    const sk = skipElixirNonCode(src, p);
    if (sk !== -1) {
      p = sk;
      continue;
    }
    if (src[p] === "(") depth += 1;
    else if (src[p] === ")") depth -= 1;
    p += 1;
  }
  if (depth !== 0) return -1;
  return includeCloseParen ? p : p - 1;
}

/**
 * Extracts top-level keyword entries (`key: value`) from an Elixir keyword list
 * slice (either bare `a: 1, b: 2` or wrapped in `[...]`).
 */
export function parseTopLevelKeywordEntries(src, start, end) {
  let s = skipElixirWsAndComments(src, start);
  let e = end;
  while (e > s && (src[e - 1] === " " || src[e - 1] === "\t" || src[e - 1] === "\r" || src[e - 1] === "\n")) {
    e -= 1;
  }
  if (s < e && src[s] === "[" && src[e - 1] === "]") {
    s += 1;
    e -= 1;
  }

  const entries = [];
  let i = s;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let blockDepth = 0;

  while (i < e) {
    i = skipElixirWsAndComments(src, i);
    if (i >= e) break;

    const ch = src[i];
    if (!((ch >= "a" && ch <= "z") || ch === "_")) {
      while (i < e) {
        const skipped = skipElixirNonCode(src, i);
        if (skipped !== -1) {
          i = Math.min(skipped, e);
          continue;
        }
        const c = src[i];
        if (c === "(") paren += 1;
        else if (c === ")") paren = Math.max(0, paren - 1);
        else if (c === "[") bracket += 1;
        else if (c === "]") bracket = Math.max(0, bracket - 1);
        else if (c === "{") brace += 1;
        else if (c === "}") brace = Math.max(0, brace - 1);
        else if (c === "," && paren === 0 && bracket === 0 && brace === 0) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    let keyEnd = i + 1;
    while (keyEnd < e && isElixirIdentChar(src[keyEnd])) keyEnd += 1;
    if (keyEnd >= e || src[keyEnd] !== ":" || src[keyEnd + 1] === ":") {
      i = keyEnd + 1;
      continue;
    }

    const key = src.slice(i, keyEnd);
    const valStart = skipElixirWsAndComments(src, keyEnd + 1);
    let j = valStart;
    paren = 0;
    bracket = 0;
    brace = 0;
    blockDepth = 0;
    let valEnd = valStart;

    while (j < e) {
      const c = src[j];
      if (c === " " || c === "\t" || c === "\r" || c === "\n") { j += 1; continue; }
      if (c === "#") { j = Math.min(skipElixirNonCode(src, j), e); continue; }
      const skipped = skipElixirNonCode(src, j);
      if (skipped !== -1) { j = Math.min(skipped, e); valEnd = j; continue; }
      if (c === "," && paren === 0 && bracket === 0 && brace === 0 && blockDepth === 0) {
        j += 1;
        break;
      }
      if (c === "(") paren += 1;
      else if (c === ")") paren = Math.max(0, paren - 1);
      else if (c === "[") bracket += 1;
      else if (c === "]") bracket = Math.max(0, bracket - 1);
      else if (c === "{") brace += 1;
      else if (c === "}") brace = Math.max(0, brace - 1);
      else if ((c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c === "_") {
        const prevCh = j > 0 ? src[j - 1] : "";
        let wEnd = j + 1;
        while (wEnd < e && isElixirIdentChar(src[wEnd])) wEnd += 1;
        const word = src.slice(j, wEnd);
        const isKwKey = wEnd < e && src[wEnd] === ":" && src[wEnd + 1] !== ":";
        if (!isKwKey && prevCh !== "." && prevCh !== ":") {
          if (word === "do" || word === "fn") blockDepth += 1;
          else if (word === "end" && blockDepth > 0) blockDepth -= 1;
        }
        j = wEnd;
        valEnd = j;
        continue;
      }
      j += 1;
      valEnd = j;
    }

    entries.push({ key, valStart, valEnd, valueText: src.slice(valStart, valEnd) });
    i = j;
  }

  return entries;
}
