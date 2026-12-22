// Unified mix.exs AST-lite parser & dependency patcher shared by
// workspace_db and hex_picker.js. Built on the canonical elixir_lexer.js so
// #{...} interpolation, triple-quoted strings/sigils, charlists, and comments
// are handled identically everywhere.

import {
  getLineIndentAt,
  hasCommaOutsideComments,
  matchElixirKeywordAt,
  parseStaticElixirStringAt,
  parseTopLevelKeywordEntries,
  skipElixirHorizontalWs,
  skipElixirNonCode,
  skipElixirWsAndComments,
} from "./elixir_lexer.js";

export const OTP_APP_RE = /^[a-z][a-z0-9_]{0,62}$/;
export const MIX_DEP_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
export const MIX_VERSION_REQ_RE =
  /^(?:~>|>=|<=|==|!=|>|<)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:\s+(?:and|or)\s+(?:~>|>=|<=|==|!=|>|<)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)*$/;

/**
 * Extracts `app: :<otp_app>` strictly from `def project` in `mix.exs`, validated
 * against `/^[a-z][a-z0-9_]{0,62}$/`. Returns string or `null`.
 * @param {string} mixExsContent
 * @returns {string | null}
 */
export function parseMixAppName(mixExsContent) {
  if (typeof mixExsContent !== "string" || !mixExsContent) return null;
  const src = mixExsContent;
  const len = src.length;

  let i = 0;
  while (i < len) {
    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }
    if (
      matchElixirKeywordAt(src, i, "def") &&
      !(i > 0 && (src[i - 1] === "." || src[i - 1] === ":" || src[i - 1] === "@" || src[i - 1] === "&")) &&
      src[i + 3] !== ":"
    ) {
      let j = skipElixirWsAndComments(src, i + 3);
      if (matchElixirKeywordAt(src, j, "project")) {
        j = skipElixirWsAndComments(src, j + 7);
        if (src[j] === "(") {
          const close = skipElixirWsAndComments(src, j + 1);
          if (src[close] !== ")") {
            i += 3;
            continue;
          }
          j = skipElixirWsAndComments(src, close + 1);
        }
        let matched = false;
        if (src[j] === ",") {
          j = skipElixirWsAndComments(src, j + 1);
          if (src.startsWith("do:", j)) {
            j = skipElixirWsAndComments(src, j + 3);
            matched = true;
          }
        } else if (matchElixirKeywordAt(src, j, "do") && src[j + 2] !== ":") {
          j = skipElixirWsAndComments(src, j + 2);
          matched = true;
        }
        if (matched && src[j] === "[") {
          let k = j + 1;
          let depth = 1;
          while (k < len && depth > 0) {
            const sk = skipElixirNonCode(src, k);
            if (sk !== -1) {
              k = sk;
              continue;
            }
            if (src[k] === "[") depth += 1;
            else if (src[k] === "]") depth -= 1;
            k += 1;
          }
          if (depth !== 0) {
            return null;
          }
          const entries = parseTopLevelKeywordEntries(src, j, k);
          const appEntry = entries.find((e) => e.key === "app");
          if (appEntry) {
            const raw = appEntry.valueText.trim();
            if (raw.startsWith(":") && !raw.startsWith("::")) {
              const name = raw.slice(1);
              return OTP_APP_RE.test(name) ? name : null;
            }
            return null;
          }
          i = k;
          continue;
        }
      }
      i += 3;
      continue;
    }
    i += 1;
  }

  return null;
}

function parseDepTuple(src, start, end) {
  let i = skipElixirWsAndComments(src, start + 1);
  if (src[i] !== ":" || src[i + 1] === ":") {
    return { name: null, spec: "" };
  }
  i += 1;
  const nameStart = i;
  while (i < end && /[A-Za-z0-9_?!-]/.test(src[i])) i += 1;
  const cand = src.slice(nameStart, i);
  if (!cand || !MIX_DEP_NAME_RE.test(cand)) {
    return { name: null, spec: "" };
  }

  i = skipElixirWsAndComments(src, i);
  if (src[i] !== ",") {
    return { name: cand, spec: "" };
  }
  i = skipElixirWsAndComments(src, i + 1);

  const strRes = parseStaticElixirStringAt(src, i);
  if (strRes && strRes.end <= end) {
    return { name: cand, spec: strRes.value };
  }

  const rest = src.slice(i, end - 1).trim();
  return { name: cand, spec: rest };
}

/**
 * Locates the 0-arity `defp deps do [ ... ] end` (or `def deps ...`) list span
 * and parses every top-level dependency tuple inside it.
 * Fails fast on unbalanced brackets to guarantee linear-time execution.
 *
 * @param {string} src
 * @returns {{
 *   defStart: number,
 *   openBracket: number,
 *   closeBracket: number,
 *   items: Array<{ start: number, end: number, name: string | null, spec: string }>,
 * } | null}
 */
export function findMixDepsList(src) {
  if (typeof src !== "string" || !src) return null;
  const len = src.length;
  let i = 0;

  while (i < len) {
    const sk = skipElixirNonCode(src, i);
    if (sk !== -1) {
      i = sk;
      continue;
    }

    let kwLen = 0;
    if (matchElixirKeywordAt(src, i, "defp")) kwLen = 4;
    else if (matchElixirKeywordAt(src, i, "def")) kwLen = 3;

    if (
      kwLen > 0 &&
      !(i > 0 && (src[i - 1] === "." || src[i - 1] === ":" || src[i - 1] === "@" || src[i - 1] === "&")) &&
      src[i + kwLen] !== ":"
    ) {
      const defStart = i;
      let j = skipElixirWsAndComments(src, i + kwLen);
      if (matchElixirKeywordAt(src, j, "deps")) {
        j = skipElixirWsAndComments(src, j + 4);
        if (src[j] === "(") {
          const close = skipElixirWsAndComments(src, j + 1);
          if (src[close] !== ")") {
            i += kwLen;
            continue;
          }
          j = skipElixirWsAndComments(src, close + 1);
        }
        let matchedDo = false;
        if (src[j] === ",") {
          j = skipElixirWsAndComments(src, j + 1);
          if (src.startsWith("do:", j)) {
            j = skipElixirWsAndComments(src, j + 3);
            matchedDo = true;
          }
        } else if (matchElixirKeywordAt(src, j, "do") && src[j + 2] !== ":") {
          j = skipElixirWsAndComments(src, j + 2);
          matchedDo = true;
        }

        if (matchedDo && src[j] === "[") {
          const openBracket = j;
          let k = openBracket + 1;
          let bDepth = 1;
          let pDepth = 0;
          let cDepth = 0;
          const items = [];
          let tupleStart = -1;

          while (k < len) {
            const innerSk = skipElixirNonCode(src, k);
            if (innerSk !== -1) {
              k = innerSk;
              continue;
            }
            const ch = src[k];
            if (ch === "[") {
              bDepth += 1;
            } else if (ch === "]") {
              bDepth -= 1;
              if (bDepth === 0) {
                return { defStart, openBracket, closeBracket: k, items };
              }
            } else if (ch === "(") {
              pDepth += 1;
            } else if (ch === ")") {
              pDepth = Math.max(0, pDepth - 1);
            } else if (ch === "{") {
              if (bDepth === 1 && pDepth === 0 && cDepth === 0) tupleStart = k;
              cDepth += 1;
            } else if (ch === "}") {
              cDepth = Math.max(0, cDepth - 1);
              if (bDepth === 1 && pDepth === 0 && cDepth === 0 && tupleStart !== -1) {
                const tupleEnd = k + 1;
                const parsedTuple = parseDepTuple(src, tupleStart, tupleEnd);
                items.push({
                  start: tupleStart,
                  end: tupleEnd,
                  name: parsedTuple.name,
                  spec: parsedTuple.spec,
                });
                tupleStart = -1;
              }
            }
            k += 1;
          }
          return null;
        }
      }
      i += kwLen;
      continue;
    }
    i += 1;
  }

  return null;
}

/**
 * Extracts all dependency atom names and their version specs from `defp deps do [ ... ] end`.
 * @param {string} mixExsSource
 * @returns {Map<string, string>}
 */
export function parseMixDeps(mixExsSource) {
  const deps = new Map();
  const list = findMixDepsList(mixExsSource);
  if (!list) return deps;
  for (const item of list.items) {
    if (item.name) {
      deps.set(item.name, item.spec);
    }
  }
  return deps;
}

/**
 * Ensures `{:<depName>, "<requirement>"}` exists inside `defp deps` in `mix.exs`.
 * Inserts right after `{:ecto_sql, ...}` when present, or at the top of `deps`,
 * matching indentation and avoiding invalid trailing commas.
 *
 * @param {string} mixExsContent
 * @param {string} depName
 * @param {string} requirement
 * @returns {{ ok: true, content: string, changed: boolean } | { ok: false, reason: string }}
 */
export function ensureMixDep(mixExsContent, depName, requirement) {
  if (typeof mixExsContent !== "string" || !mixExsContent) {
    return { ok: false, reason: "mix.exs content is empty" };
  }
  if (typeof depName !== "string" || !MIX_DEP_NAME_RE.test(depName)) {
    return { ok: false, reason: "Invalid dependency name" };
  }
  const cleanReq = String(requirement ?? "").trim();
  if (
    !cleanReq ||
    cleanReq.length > 64 ||
    /[\u0000-\u001f\u007f"'\\]/.test(cleanReq) ||
    cleanReq.includes("#{") ||
    !MIX_VERSION_REQ_RE.test(cleanReq)
  ) {
    return { ok: false, reason: "Invalid dependency version requirement" };
  }

  const list = findMixDepsList(mixExsContent);
  if (!list) {
    return { ok: false, reason: "Could not locate deps list in mix.exs" };
  }

  if (list.items.some((it) => it.name === depName)) {
    return { ok: true, content: mixExsContent, changed: false };
  }

  const eol = mixExsContent.includes("\r\n") ? "\r\n" : "\n";
  const listInner = mixExsContent.slice(list.openBracket, list.closeBracket + 1);
  const isSingleLine = !listInner.includes("\n");
  const newTuple = `{:${depName}, "${cleanReq}"}`;

  const ectoIdx = list.items.findIndex((it) => it.name === "ecto_sql");
  if (ectoIdx !== -1) {
    const ectoItem = list.items[ectoIdx];
    const hasFollowing = ectoIdx < list.items.length - 1;
    const nextItem = hasFollowing ? list.items[ectoIdx + 1] : null;

    if (isSingleLine) {
      const content =
        mixExsContent.slice(0, ectoItem.end) + `, ${newTuple}` + mixExsContent.slice(ectoItem.end);
      return { ok: true, content, changed: true };
    }

    const lineStart = mixExsContent.lastIndexOf("\n", ectoItem.start - 1) + 1;
    const indentMatch = /^[ \t]*/.exec(mixExsContent.slice(lineStart, ectoItem.start));
    const indent = indentMatch ? indentMatch[0] : "      ";

    if (hasFollowing) {
      const betweenNext = mixExsContent.slice(ectoItem.end, nextItem.start);
      if (!betweenNext.includes("\n")) {
        const content =
          mixExsContent.slice(0, ectoItem.end) +
          `, ${newTuple}` +
          mixExsContent.slice(ectoItem.end);
        return { ok: true, content, changed: true };
      }

      const rawLineEnd = mixExsContent.indexOf("\n", ectoItem.end);
      const boundedLineEnd =
        rawLineEnd !== -1 && rawLineEnd < nextItem.start && rawLineEnd < list.closeBracket
          ? rawLineEnd
          : -1;
      if (boundedLineEnd === -1) {
        const content =
          mixExsContent.slice(0, ectoItem.end) +
          `, ${newTuple}` +
          mixExsContent.slice(ectoItem.end);
        return { ok: true, content, changed: true };
      }
      const insertPos =
        boundedLineEnd > 0 && mixExsContent[boundedLineEnd - 1] === "\r"
          ? boundedLineEnd - 1
          : boundedLineEnd;
      const afterTuple = skipElixirHorizontalWs(mixExsContent, ectoItem.end);
      if (afterTuple < insertPos && mixExsContent[afterTuple] === ",") {
        const content =
          mixExsContent.slice(0, insertPos) +
          `${eol}${indent}${newTuple},` +
          mixExsContent.slice(insertPos);
        return { ok: true, content, changed: true };
      }
      const content =
        mixExsContent.slice(0, ectoItem.end) +
        `, ${newTuple}` +
        mixExsContent.slice(ectoItem.end);
      return { ok: true, content, changed: true };
    }

    const afterTuple = skipElixirHorizontalWs(mixExsContent, ectoItem.end);
    const rawLineEnd = mixExsContent.indexOf("\n", ectoItem.end);

    if (rawLineEnd === -1 || rawLineEnd > list.closeBracket) {
      const alreadyComma = afterTuple < list.closeBracket && mixExsContent[afterTuple] === ",";
      if (alreadyComma) {
        const commaEnd = afterTuple + 1;
        const content =
          mixExsContent.slice(0, commaEnd) +
          `${eol}${indent}${newTuple}` +
          mixExsContent.slice(commaEnd);
        return { ok: true, content, changed: true };
      }
      const content =
        mixExsContent.slice(0, ectoItem.end) +
        `,${eol}${indent}${newTuple}` +
        mixExsContent.slice(ectoItem.end);
      return { ok: true, content, changed: true };
    }

    const insertLinePos =
      rawLineEnd > 0 && mixExsContent[rawLineEnd - 1] === "\r" ? rawLineEnd - 1 : rawLineEnd;
    const alreadyComma = afterTuple < insertLinePos && mixExsContent[afterTuple] === ",";

    const content = alreadyComma
      ? mixExsContent.slice(0, insertLinePos) +
        `${eol}${indent}${newTuple}` +
        mixExsContent.slice(insertLinePos)
      : mixExsContent.slice(0, ectoItem.end) +
        "," +
        mixExsContent.slice(ectoItem.end, insertLinePos) +
        `${eol}${indent}${newTuple}` +
        mixExsContent.slice(insertLinePos);
    return { ok: true, content, changed: true };
  }

  if (list.items.length === 0) {
    if (isSingleLine) {
      const content =
        mixExsContent.slice(0, list.openBracket + 1) +
        newTuple +
        mixExsContent.slice(list.closeBracket);
      return { ok: true, content, changed: true };
    }
    const openLineStart = mixExsContent.lastIndexOf("\n", list.openBracket - 1) + 1;
    const bracketIndentMatch = /^[ \t]*/.exec(mixExsContent.slice(openLineStart, list.openBracket));
    const itemIndent = `${bracketIndentMatch ? bracketIndentMatch[0] : "    "}  `;
    const content =
      mixExsContent.slice(0, list.openBracket + 1) +
      `${eol}${itemIndent}${newTuple}` +
      mixExsContent.slice(list.openBracket + 1);
    return { ok: true, content, changed: true };
  }

  if (isSingleLine) {
    const content =
      mixExsContent.slice(0, list.openBracket + 1) +
      `${newTuple}, ` +
      mixExsContent.slice(list.openBracket + 1);
    return { ok: true, content, changed: true };
  }

  const firstItem = list.items[0];
  if (!mixExsContent.slice(list.openBracket + 1, firstItem.start).includes("\n")) {
    const content =
      mixExsContent.slice(0, list.openBracket + 1) +
      `${newTuple}, ` +
      mixExsContent.slice(list.openBracket + 1);
    return { ok: true, content, changed: true };
  }
  const firstLineStart = mixExsContent.lastIndexOf("\n", firstItem.start - 1) + 1;
  const firstIndentMatch = /^[ \t]*/.exec(mixExsContent.slice(firstLineStart, firstItem.start));
  const itemIndent = firstIndentMatch ? firstIndentMatch[0] : "      ";
  const content =
    mixExsContent.slice(0, list.openBracket + 1) +
    `${eol}${itemIndent}${newTuple},` +
    mixExsContent.slice(list.openBracket + 1);
  return { ok: true, content, changed: true };
}

/**
 * Safely validates and appends `{:<pkgName>, "<versionSpec>"}` into `defp deps do [ ... ] end`.
 * Throws on invalid package names, unsafe version specs, or missing deps list.
 *
 * @param {string} mixExsSource
 * @param {string} pkgName
 * @param {string} versionSpec
 * @returns {{ changed: boolean, alreadyPresent: boolean, content: string }}
 */
export function insertMixDep(mixExsSource, pkgName, versionSpec) {
  if (typeof mixExsSource !== "string") {
    throw new Error("mixExsSource must be a string");
  }
  if (typeof pkgName !== "string" || !MIX_DEP_NAME_RE.test(pkgName)) {
    throw new Error(
      `Invalid Hex package name "${String(pkgName)}" must match /^[a-z][a-z0-9_]{0,63}$/`
    );
  }
  if (typeof versionSpec !== "string") {
    throw new Error("versionSpec must be a string");
  }
  if (/[\u0000-\u001f\u007f"'\\]/.test(versionSpec) || versionSpec.includes("#{")) {
    throw new Error(`Unsafe version requirement "${versionSpec}"`);
  }
  const cleanSpec = versionSpec.trim();
  if (!cleanSpec || cleanSpec.length > 64 || !MIX_VERSION_REQ_RE.test(cleanSpec)) {
    throw new Error(`Invalid Hex version requirement "${versionSpec}"`);
  }

  const list = findMixDepsList(mixExsSource);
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
      const defLineHasOpen = !mixExsSource.slice(list.defStart, openBracket).includes("\n");
      if (defLineHasOpen) {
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
    const hasTrailingComma = hasCommaOutsideComments(mixExsSource, lastItem.end, closeBracket);

    if (!isMultiline) {
      const sep = hasTrailingComma ? " " : ", ";
      nextSource =
        mixExsSource.slice(0, closeBracket).replace(/\s+$/, "") +
        sep +
        newEntry +
        mixExsSource.slice(closeBracket);
    } else {
      const itemIndent = getLineIndentAt(mixExsSource, lastItem.start);
      const closeLineStart = mixExsSource.lastIndexOf("\n", closeBracket) + 1;
      const beforeLastEnd = mixExsSource.slice(0, lastItem.end);
      const betweenLastAndCloseLine = mixExsSource.slice(lastItem.end, closeLineStart);
      const fromCloseLine = mixExsSource.slice(closeLineStart);
      const comma = hasTrailingComma ? "" : ",";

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

/**
 * Removes `{:<depName>, ...}` from `defp deps` in `mix.exs`, cleaning up
 * adjacent comma separators safely.
 *
 * @param {string} mixExsContent
 * @param {string} depName
 * @returns {{ ok: true, content: string, changed: boolean } | { ok: false, reason: string }}
 */
export function removeMixDep(mixExsContent, depName) {
  if (typeof mixExsContent !== "string" || !mixExsContent) {
    return { ok: false, reason: "mix.exs content is empty" };
  }
  if (typeof depName !== "string" || !MIX_DEP_NAME_RE.test(depName)) {
    return { ok: false, reason: "Invalid dependency name" };
  }
  const list = findMixDepsList(mixExsContent);
  if (!list) {
    return { ok: false, reason: "Could not locate deps list in mix.exs" };
  }
  const idx = list.items.findIndex((it) => it.name === depName);
  if (idx === -1) {
    return { ok: true, content: mixExsContent, changed: false };
  }
  const item = list.items[idx];
  const lineStart = mixExsContent.lastIndexOf("\n", item.start - 1) + 1;
  const beforeOnLine = mixExsContent.slice(lineStart, item.start);
  const rawLineEnd = mixExsContent.indexOf("\n", item.end);
  const lineEnd = rawLineEnd === -1 ? mixExsContent.length : rawLineEnd + 1;
  const afterOnLine = mixExsContent.slice(item.end, rawLineEnd === -1 ? mixExsContent.length : rawLineEnd);

  // Full standalone line `{:dep, "..."},` (optional comment)
  if (/^[ \t]*$/.test(beforeOnLine) && /^[ \t]*,?[ \t]*(?:#.*)?\r?$/.test(afterOnLine)) {
    const isLast = idx === list.items.length - 1;
    let next = mixExsContent.slice(0, lineStart) + mixExsContent.slice(lineEnd);
    if (isLast && idx > 0) {
      const prev = list.items[idx - 1];
      const commaPos = skipElixirHorizontalWs(next, prev.end);
      if (next[commaPos] === ",") {
        next = next.slice(0, commaPos) + next.slice(commaPos + 1);
      }
    }
    return { ok: true, content: next, changed: true };
  }

  // Inline removal
  let cutStart = item.start;
  let cutEnd = item.end;
  const afterWs = skipElixirHorizontalWs(mixExsContent, cutEnd);
  if (afterWs < list.closeBracket && mixExsContent[afterWs] === ",") {
    cutEnd = skipElixirHorizontalWs(mixExsContent, afterWs + 1);
  } else if (idx > 0) {
    const prevEnd = list.items[idx - 1].end;
    const prevComma = mixExsContent.indexOf(",", prevEnd);
    if (prevComma !== -1 && prevComma < cutStart) {
      cutStart = prevComma;
    }
  }
  const next = mixExsContent.slice(0, cutStart) + mixExsContent.slice(cutEnd);
  return { ok: true, content: next, changed: true };
}
