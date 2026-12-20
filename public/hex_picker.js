// ============================================================================
// phx.page — Live Hex.pm Package Search + Safe mix.exs Dependency Parser
//
// Features:
//   - Direct browser queries to Hex.pm API (https://hex.pm/api/packages)
//   - Native NIF heuristic badge detection (known NIF packages & descriptions)
//   - Comment/string/sigil-aware Elixir lexer for `defp deps do [ ... ] end`
//   - Injection-safe `addDepToMixExs` preserving indentation, trailing comments,
//     nested keyword lists (e.g. `only: [:dev, :test]`), and line endings
// ============================================================================

const HEX_API_BASE = "https://hex.pm/api/packages";
const MAX_SEARCH_RESULTS = 20;

const PKG_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;

// Safe Elixir Version requirement grammar (e.g. "~> 1.4", ">= 0.1.0 and < 2.0.0", "~> 2.0.0-rc.1")
const VERSION_SPEC_RE =
  /^(?:~>|>=|<=|==|!=|>|<)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:\s+(?:and|or)\s+(?:~>|>=|<=|==|!=|>|<)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)*$/;

export const KNOWN_NIF_PACKAGES = Object.freeze(
  new Set([
    "adbc",
    "argon2_elixir",
    "autumn",
    "axon",
    "bcrypt_elixir",
    "blake3",
    "brotli",
    "bumblebee",
    "bundlex",
    "cc_precompiler",
    "crc32cer",
    "duckdbex",
    "earmark_nif",
    "elixir_make",
    "emlx",
    "enacl",
    "erlport",
    "esqlite",
    "evision",
    "exla",
    "explorer",
    "exqlite",
    "ezstd",
    "fast_html",
    "fine",
    "html5ever",
    "image",
    "jiffy",
    "kcl",
    "libsodium",
    "lumis",
    "mdex",
    "nif",
    "nx",
    "orion",
    "pdf_generator",
    "polars",
    "pythonx",
    "quickbeam",
    "quickjs_ex",
    "rambo",
    "resvg",
    "rustler",
    "rustler_precompiled",
    "scryer",
    "snappyer",
    "sqlite3",
    "tokenizers",
    "torchx",
    "typst",
    "unifex",
    "v8",
    "vix",
    "wasmex",
    "zigler",
    "zstd",
  ])
);

const KNOWN_NIF_PREFIXES = ["membrane_", "rustler_", "exla_", "evision_"];

const NIF_DESC_RE = /\b(?:nifs?|rustler|c\s+bindings?|c\+\+\s+bindings?|rust\s+bindings?|elixir_make|zigler|native)\b/i;
const PURE_ELIXIR_NATIVE_RE = /\b(?:native\s+elixir|elixir[\s-]native|pure\s+elixir)\b/i;

/**
 * Returns true if a Hex package is likely to require a native C/C++/Rust NIF compiler.
 * @param {string} name
 * @param {string} [description]
 * @returns {boolean}
 */
export function isLikelyNifPackage(name, description = "") {
  const cleanName = String(name || "").trim().toLowerCase();
  if (!cleanName) return false;
  if (KNOWN_NIF_PACKAGES.has(cleanName)) return true;
  for (const prefix of KNOWN_NIF_PREFIXES) {
    if (cleanName.startsWith(prefix)) return true;
  }
  const desc = String(description || "");
  if (!desc) return false;
  // Strip "native elixir" / "elixir-native" phrases so pure Elixir libs aren't misflagged
  const scrubbed = desc.replace(PURE_ELIXIR_NATIVE_RE, "");
  return NIF_DESC_RE.test(scrubbed);
}

/**
 * Converts a concrete Hex package version string into an idiomatic Elixir ~> requirement.
 * Examples:
 *   "1.4.4"      -> "~> 1.4"
 *   "0.12.3"     -> "~> 0.12"
 *   "0.0.5"      -> "~> 0.0.5"
 *   "2.0.0-rc.1" -> "~> 2.0.0-rc.1"
 * @param {string} version
 * @returns {string}
 */
export function computeRequirement(version) {
  const raw = String(version ?? "").trim().replace(/^v/i, "");
  if (!raw || /[\u0000-\u001f\u007f"'\\]/.test(raw) || raw.includes("#{")) {
    throw new Error(`Invalid package version (${String(version)})`);
  }

  // Strip build metadata (+...) for requirement calculation
  const withoutBuild = raw.split("+")[0];

  // Pre-release versions keep full version string
  if (withoutBuild.includes("-")) {
    const req = `~> ${withoutBuild}`;
    if (!VERSION_SPEC_RE.test(req)) {
      throw new Error(`Unsupported pre-release version format (${raw})`);
    }
    return req;
  }

  const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(withoutBuild);
  if (!m) {
    throw new Error(`Unsupported version format (${raw})`);
  }

  const major = Number(m[1]);
  const minor = m[2] !== undefined ? Number(m[2]) : 0;
  const patch = m[3] !== undefined ? Number(m[3]) : null;

  if (major === 0 && minor === 0 && patch !== null) {
    return `~> 0.0.${patch}`;
  }
  return `~> ${major}.${minor}`;
}

/**
 * Queries Hex.pm directly from the browser and returns normalized package entries.
 *
 * @param {string} query
 * @param {{ signal?: AbortSignal, fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<Array<{
 *   name: string,
 *   version: string,
 *   description: string,
 *   downloads: number,
 *   htmlUrl: string,
 *   docsUrl: string,
 *   isLikelyNif: boolean,
 * }>>}
 */
export async function searchHexPackages(
  query,
  { signal, fetchImpl = globalThis.fetch } = {}
) {
  const q = String(query ?? "").trim();
  if (!q) return [];
  if (typeof fetchImpl !== "function") {
    throw new Error("fetch is not available in this environment");
  }

  const url = `${HEX_API_BASE}?search=${encodeURIComponent(q)}&sort=downloads&page=1`;
  const resp = await fetchImpl(url, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });

  if (!resp.ok) {
    throw new Error(`Hex.pm search failed (HTTP ${resp.status})`);
  }

  const data = await resp.json();
  if (!Array.isArray(data)) return [];

  const results = [];
  for (const item of data) {
    if (results.length >= MAX_SEARCH_RESULTS) break;
    if (!item || typeof item !== "object") continue;

    const name = String(item.name || "").trim();
    if (!PKG_NAME_RE.test(name)) continue;

    const version = String(
      item.latest_stable_version ||
        item.latest_version ||
        item.releases?.[0]?.version ||
        ""
    ).trim();
    const description = String(item.meta?.description || "").trim();
    const downloads =
      Number(item.downloads?.all ?? item.downloads?.recent ?? 0) || 0;
    const htmlUrl =
      typeof item.html_url === "string" && /^https:\/\/hex\.pm\//.test(item.html_url)
        ? item.html_url
        : `https://hex.pm/packages/${encodeURIComponent(name)}`;
    const docsUrl =
      typeof item.docs_html_url === "string" &&
      /^https:\/\/hexdocs\.pm\//.test(item.docs_html_url)
        ? item.docs_html_url
        : `https://hexdocs.pm/${encodeURIComponent(name)}`;

    results.push({
      name,
      version,
      description,
      downloads,
      htmlUrl,
      docsUrl,
      isLikelyNif: isLikelyNifPackage(name, description),
    });
  }

  return results;
}

// ============================================================================
// Elixir Lexer Helpers for Safe `defp deps do [ ... ] end` Parsing
// ============================================================================

function isIdentChar(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    (ch >= "0" && ch <= "9") ||
    ch === "_" ||
    ch === "?" ||
    ch === "!"
  );
}

const SIGIL_PAIRS = {
  "(": ")",
  "[": "]",
  "{": "}",
  "<": ">",
  "/": "/",
  "|": "|",
  '"': '"',
  "'": "'",
};

/**
 * Advances past a comment, string/heredoc, charlist/heredoc, or sigil starting at `pos`.
 * Returns the next index after the skipped token, or `-1` if `pos` is not one of these.
 */
function skipElixirNonCode(src, pos) {
  const len = src.length;
  const ch = src[pos];

  // Line comment (# ... \n)
  if (ch === "#") {
    let i = pos + 1;
    while (i < len && src[i] !== "\n") i += 1;
    return i;
  }

  // Double-quoted heredoc or string
  if (ch === '"') {
    if (src.startsWith('"""', pos)) {
      let i = pos + 3;
      while (i < len) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src.startsWith('"""', i)) return i + 3;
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
      if (src[i] === '"') return i + 1;
      i += 1;
    }
    return len;
  }

  // Single-quoted heredoc or charlist
  if (ch === "'") {
    if (src.startsWith("'''", pos)) {
      let i = pos + 3;
      while (i < len) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src.startsWith("'''", i)) return i + 3;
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
      if (src[i] === "'") return i + 1;
      i += 1;
    }
    return len;
  }

  // Sigils (~r/foo/, ~s[bar], ~H"""...""", etc.)
  if (ch === "~" && pos + 2 < len) {
    const letter = src[pos + 1];
    if ((letter >= "a" && letter <= "z") || (letter >= "A" && letter <= "Z")) {
      const open = src[pos + 2];
      if (open === '"' && src.startsWith('"""', pos + 2)) {
        let i = pos + 5;
        while (i < len) {
          if (src[i] === "\\") {
            i += 2;
            continue;
          }
          if (src.startsWith('"""', i)) {
            i += 3;
            while (i < len && /[a-zA-Z]/.test(src[i])) i += 1;
            return i;
          }
          i += 1;
        }
        return len;
      }
      const close = SIGIL_PAIRS[open];
      if (close) {
        let i = pos + 3;
        while (i < len) {
          if (src[i] === "\\") {
            i += 2;
            continue;
          }
          if (src[i] === close) {
            i += 1;
            while (i < len && /[a-zA-Z]/.test(src[i])) i += 1;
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

function skipWhitespaceAndComments(src, pos) {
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

function matchKeywordAt(src, pos, word) {
  if (!src.startsWith(word, pos)) return false;
  if (pos > 0 && isIdentChar(src[pos - 1])) return false;
  const after = pos + word.length;
  if (after < src.length && isIdentChar(src[after])) return false;
  return true;
}

/**
 * Unescapes a simple double-quoted Elixir string literal (without interpolation).
 */
function parseDoubleQuotedStringAt(src, pos) {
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
    if (ch === '"') {
      return { value: out, end: i + 1 };
    }
    out += ch;
    i += 1;
  }
  return null;
}

/**
 * Locates the `defp deps do [ ... ] end` (or `def deps ...`) list span and
 * parses every top-level tuple entry inside it.
 *
 * @param {string} src
 * @returns {{
 *   defStart: number,
 *   openBracket: number,
 *   closeBracket: number,
 *   items: Array<{ start: number, end: number, name: string | null, spec: string }>,
 * } | null}
 */
function findDepsList(src) {
  if (typeof src !== "string" || !src) return null;
  const len = src.length;
  let i = 0;

  while (i < len) {
    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }

    let kwLen = 0;
    if (matchKeywordAt(src, i, "defp")) kwLen = 4;
    else if (matchKeywordAt(src, i, "def")) kwLen = 3;

    if (kwLen > 0) {
      const defStart = i;
      let j = skipWhitespaceAndComments(src, i + kwLen);
      if (matchKeywordAt(src, j, "deps")) {
        j += 4;
        j = skipWhitespaceAndComments(src, j);

        // Optional empty parameter list `()`
        if (src[j] === "(") {
          let k = skipWhitespaceAndComments(src, j + 1);
          if (src[k] !== ")") {
            // deps with arguments (e.g. deps(:test)) — not the 0-arity deps list
            i += kwLen;
            continue;
          }
          j = skipWhitespaceAndComments(src, k + 1);
        }

        // Expect either `do` or `, do:`
        let matchedDo = false;
        if (src[j] === ",") {
          j = skipWhitespaceAndComments(src, j + 1);
          if (src.startsWith("do:", j)) {
            j += 3;
            matchedDo = true;
          }
        } else if (matchKeywordAt(src, j, "do")) {
          j += 2;
          matchedDo = true;
        }

        if (matchedDo) {
          j = skipWhitespaceAndComments(src, j);
          if (src[j] === "[") {
            const openBracket = j;
            const parsed = scanDepsBracketList(src, openBracket);
            if (parsed) {
              return {
                defStart,
                openBracket,
                closeBracket: parsed.closeBracket,
                items: parsed.items,
              };
            }
          }
        }
      }
      i += kwLen;
      continue;
    }

    i += 1;
  }

  return null;
}

function scanDepsBracketList(src, openBracket) {
  const len = src.length;
  let i = openBracket + 1;
  let bracketDepth = 1;
  let braceDepth = 0;
  let parenDepth = 0;

  const items = [];
  let currentTupleStart = -1;

  while (i < len) {
    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }

    const ch = src[i];
    if (ch === "[") {
      bracketDepth += 1;
    } else if (ch === "]") {
      bracketDepth -= 1;
      if (bracketDepth === 0) {
        return { closeBracket: i, items };
      }
    } else if (ch === "(") {
      parenDepth += 1;
    } else if (ch === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (ch === "{") {
      if (bracketDepth === 1 && braceDepth === 0 && parenDepth === 0) {
        currentTupleStart = i;
      }
      braceDepth += 1;
    } else if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      if (
        bracketDepth === 1 &&
        braceDepth === 0 &&
        parenDepth === 0 &&
        currentTupleStart !== -1
      ) {
        const tupleEnd = i + 1;
        const parsedTuple = parseDepTuple(src, currentTupleStart, tupleEnd);
        items.push({
          start: currentTupleStart,
          end: tupleEnd,
          name: parsedTuple.name,
          spec: parsedTuple.spec,
        });
        currentTupleStart = -1;
      }
    }

    i += 1;
  }

  return null;
}

function parseDepTuple(src, start, end) {
  let i = skipWhitespaceAndComments(src, start + 1);
  if (src[i] !== ":") {
    return { name: null, spec: "" };
  }
  i += 1;

  // Read atom name (`:phoenix`, `:req_llm`, etc.)
  const nameStart = i;
  while (i < end && /[a-zA-Z0-9_]/.test(src[i])) i += 1;
  const name = src.slice(nameStart, i);
  if (!name) return { name: null, spec: "" };

  i = skipWhitespaceAndComments(src, i);
  if (src[i] !== ",") {
    return { name, spec: "" };
  }
  i = skipWhitespaceAndComments(src, i + 1);

  // If second element is a quoted version requirement string, decode it
  const strRes = parseDoubleQuotedStringAt(src, i);
  if (strRes && strRes.end <= end) {
    return { name, spec: strRes.value };
  }

  // Otherwise capture remaining tuple options (e.g. `path: "../foo"` or `github: "..."`)
  const rest = src.slice(i, end - 1).trim();
  return { name, spec: rest };
}

/**
 * Extracts all dependency atom names and their version specs from `defp deps do [ ... ] end`.
 *
 * @param {string} mixExsSource
 * @returns {Map<string, string>}
 */
export function parseMixDeps(mixExsSource) {
  const deps = new Map();
  const list = findDepsList(mixExsSource);
  if (!list) return deps;
  for (const item of list.items) {
    if (item.name) {
      deps.set(item.name, item.spec);
    }
  }
  return deps;
}

function hasCommaOutsideComments(src, start, end) {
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

function getLineIndentAt(src, pos) {
  const lineStart = src.lastIndexOf("\n", Math.max(0, pos - 1)) + 1;
  let i = lineStart;
  while (i < src.length && (src[i] === " " || src[i] === "\t")) i += 1;
  return src.slice(lineStart, i);
}

/**
 * Safely validates and inserts `{:<pkgName>, "<versionSpec>"}` into `defp deps do [ ... ] end`.
 *
 * @param {string} mixExsSource
 * @param {string} pkgName
 * @param {string} versionSpec
 * @returns {{ changed: boolean, alreadyPresent: boolean, content: string }}
 */
export function addDepToMixExs(mixExsSource, pkgName, versionSpec) {
  if (typeof mixExsSource !== "string") {
    throw new Error("mixExsSource must be a string");
  }
  if (typeof pkgName !== "string" || !PKG_NAME_RE.test(pkgName)) {
    throw new Error(
      `Invalid Hex package name "${String(pkgName)}" must match /^[a-z][a-z0-9_]{0,63}$/`
    );
  }
  if (typeof versionSpec !== "string") {
    throw new Error("versionSpec must be a string");
  }
  // Reject control characters, newlines, quotes, backslashes, or Elixir interpolation before trimming
  if (
    /[\u0000-\u001f\u007f"'\\]/.test(versionSpec) ||
    versionSpec.includes("#{")
  ) {
    throw new Error(`Unsafe version requirement "${versionSpec}"`);
  }
  const cleanSpec = versionSpec.trim();
  if (!cleanSpec || cleanSpec.length > 64 || !VERSION_SPEC_RE.test(cleanSpec)) {
    throw new Error(`Invalid Hex version requirement "${versionSpec}"`);
  }

  const list = findDepsList(mixExsSource);
  if (!list) {
    throw new Error("Could not find `defp deps do [ ... ] end` list in mix.exs");
  }

  for (const item of list.items) {
    if (item.name === pkgName) {
      return {
        changed: false,
        alreadyPresent: true,
        content: mixExsSource,
      };
    }
  }

  const eol = mixExsSource.includes("\r\n") ? "\r\n" : "\n";
  const newEntry = `{:${pkgName}, "${cleanSpec}"}`;
  const { openBracket, closeBracket, items } = list;
  const listInner = mixExsSource.slice(openBracket + 1, closeBracket);
  const isMultiline = listInner.includes("\n");

  let nextSource;

  if (items.length === 0) {
    // Empty deps list: `[]` or `[\n  ]`
    if (isMultiline) {
      const closeLineStart = mixExsSource.lastIndexOf("\n", closeBracket) + 1;
      const closeIndent = getLineIndentAt(mixExsSource, closeBracket);
      const itemIndent = closeIndent + "  ";
      nextSource =
        mixExsSource.slice(0, closeLineStart) +
        itemIndent +
        newEntry +
        eol +
        mixExsSource.slice(closeLineStart);
    } else {
      const defLineHasOpen = !mixExsSource
        .slice(list.defStart, openBracket)
        .includes("\n");
      if (defLineHasOpen) {
        // Inline form: `defp deps, do: []` -> `defp deps, do: [{:foo, "~> 1.0"}]`
        nextSource =
          mixExsSource.slice(0, openBracket + 1) +
          newEntry +
          mixExsSource.slice(closeBracket);
      } else {
        const bracketIndent = getLineIndentAt(mixExsSource, openBracket);
        const itemIndent = bracketIndent + "  ";
        nextSource =
          mixExsSource.slice(0, openBracket + 1) +
          eol +
          itemIndent +
          newEntry +
          eol +
          bracketIndent +
          mixExsSource.slice(closeBracket);
      }
    }
  } else {
    const lastItem = items[items.length - 1];
    const hasTrailingComma = hasCommaOutsideComments(
      mixExsSource,
      lastItem.end,
      closeBracket
    );

    if (!isMultiline) {
      // Single-line non-empty list: `[{:phoenix, "~> 1.8"}]`
      const sep = hasTrailingComma ? " " : ", ";
      nextSource =
        mixExsSource.slice(0, closeBracket).replace(/\s+$/, "") +
        sep +
        newEntry +
        mixExsSource.slice(closeBracket);
    } else {
      // Multi-line list: insert comma right after lastItem (before any inline # comment!)
      // and place new entry on its own indented line right before the closing `]` line.
      const itemIndent = getLineIndentAt(mixExsSource, lastItem.start);
      const closeLineStart = mixExsSource.lastIndexOf("\n", closeBracket) + 1;

      const beforeLastEnd = mixExsSource.slice(0, lastItem.end);
      const betweenLastAndCloseLine = mixExsSource.slice(
        lastItem.end,
        closeLineStart
      );
      const fromCloseLine = mixExsSource.slice(closeLineStart);

      const comma = hasTrailingComma ? "" : ",";

      // Handle rare case where `]` is on the same line as lastItem (no newline between them)
      if (closeLineStart <= lastItem.end) {
        const tailBeforeClose = mixExsSource.slice(lastItem.end, closeBracket);
        const closeIndent = getLineIndentAt(mixExsSource, openBracket);
        nextSource =
          beforeLastEnd +
          comma +
          tailBeforeClose.trimEnd() +
          eol +
          itemIndent +
          newEntry +
          eol +
          closeIndent +
          mixExsSource.slice(closeBracket);
      } else {
        // Ensure a trailing newline exists before inserting the new dep line
        const prefix = beforeLastEnd + comma + betweenLastAndCloseLine;
        const needsNewline = prefix.length > 0 && !prefix.endsWith("\n");
        nextSource =
          prefix +
          (needsNewline ? eol : "") +
          itemIndent +
          newEntry +
          eol +
          fromCloseLine;
      }
    }
  }

  return {
    changed: true,
    alreadyPresent: false,
    content: nextSource,
  };
}
