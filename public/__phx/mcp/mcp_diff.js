// ============================================================================
// Pure Content Revisions, Line Diffs, Exact-Match Patching & Elixir Compile
// Diagnostic Parser (Zero VM/DOM/Network I/O)
// ============================================================================

import { stripBidiAndControl } from "./mcp_policy.js";

const MAX_PATCH_EDITS = 64;
const MAX_LCS_CELLS = 160_000;
const MAX_REMOVED_BLOCK_CHARS = 4096;
const utf8Enc = new TextEncoder();

export async function computeContentRevision(text) {
  const bytes = utf8Enc.encode(String(text ?? ""));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < 8; i += 1) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return `rev_${hex}`;
}

export function splitLinesPreserve(text) {
  if (!text) return [];
  return String(text).split("\n");
}

function mergeLineRanges(items) {
  if (!items.length) return [];
  const sorted = items.slice().sort((a, b) => a.fromLine - b.fromLine || a.toLine - b.toLine);
  const out = [sorted[0]];
  for (let i = 1; i < sorted.length; i += 1) {
    const cur = sorted[i];
    const prev = out[out.length - 1];
    if (cur.kind === prev.kind && cur.fromLine <= prev.toLine + 1) {
      prev.toLine = Math.max(prev.toLine, cur.toLine);
    } else {
      out.push({ ...cur });
    }
  }
  return out;
}

function diffLinesDetailed(beforeText, afterText) {
  const beforeStr = String(beforeText ?? "");
  const afterStr = String(afterText ?? "");
  if (beforeStr === afterStr) {
    return { changedRanges: [], lineDelta: 0, addedLines: 0, deletedLines: 0, removedBlocks: [], nonRebasable: false };
  }

  const a = splitLinesPreserve(beforeStr);
  const b = splitLinesPreserve(afterStr);
  const lineDelta = b.length - a.length;
  if (a.length === 0 && b.length > 0) {
    return {
      changedRanges: [{ fromLine: 1, toLine: b.length, kind: "added" }],
      lineDelta, addedLines: b.length, deletedLines: 0, removedBlocks: [], nonRebasable: false,
    };
  }
  if (b.length === 0) {
    const joined = a.join("\n");
    return {
      changedRanges: [{ fromLine: 1, toLine: 1, kind: "deleted" }],
      lineDelta, addedLines: 0, deletedLines: a.length,
      removedBlocks: joined.length <= MAX_REMOVED_BLOCK_CHARS ? [joined] : [],
      nonRebasable: joined.length > MAX_REMOVED_BLOCK_CHARS,
    };
  }

  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) prefix += 1;

  let suffix = 0;
  while (suffix < minLen - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) suffix += 1;

  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);

  if (aMid.length === 0 && bMid.length === 0) {
    return { changedRanges: [], lineDelta, addedLines: 0, deletedLines: 0, removedBlocks: [], nonRebasable: false };
  }
  if (aMid.length === 0) {
    return {
      changedRanges: [{ fromLine: prefix + 1, toLine: prefix + bMid.length, kind: "added" }],
      lineDelta, addedLines: bMid.length, deletedLines: 0, removedBlocks: [], nonRebasable: false,
    };
  }
  if (bMid.length === 0) {
    const markLine = Math.max(1, Math.min(b.length, prefix + 1));
    const joined = aMid.join("\n");
    return {
      changedRanges: [{ fromLine: markLine, toLine: markLine, kind: "deleted" }],
      lineDelta, addedLines: 0, deletedLines: aMid.length,
      removedBlocks: joined.length <= MAX_REMOVED_BLOCK_CHARS ? [joined] : [],
      nonRebasable: joined.length > MAX_REMOVED_BLOCK_CHARS,
    };
  }

  if (aMid.length * bMid.length > MAX_LCS_CELLS) {
    return {
      changedRanges: [{ fromLine: prefix + 1, toLine: prefix + bMid.length, kind: "modified" }],
      lineDelta, addedLines: bMid.length, deletedLines: aMid.length, removedBlocks: [], nonRebasable: true,
    };
  }

  const m = aMid.length;
  const n = bMid.length;
  const dp = new Uint32Array((m + 1) * (n + 1));
  const stride = n + 1;
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (aMid[i] === bMid[j]) {
        dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)] + 1;
      } else {
        const down = dp[(i + 1) * stride + j];
        const right = dp[i * stride + (j + 1)];
        dp[i * stride + j] = down >= right ? down : right;
      }
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (aMid[i] === bMid[j]) {
      ops.push({ type: "eq", bLine: prefix + j + 1 });
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
      ops.push({ type: "del", aText: aMid[i], bLine: Math.max(1, Math.min(b.length, prefix + j + 1)) });
      i += 1;
    } else {
      ops.push({ type: "ins", bLine: prefix + j + 1 });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ type: "del", aText: aMid[i], bLine: Math.max(1, Math.min(b.length, prefix + j + 1)) });
    i += 1;
  }
  while (j < n) {
    ops.push({ type: "ins", bLine: prefix + j + 1 });
    j += 1;
  }

  const rawRanges = [];
  const removedBlocks = [];
  let removedChars = 0;
  let nonRebasable = false;
  let addedLines = 0;
  let deletedLines = 0;
  let k = 0;
  while (k < ops.length) {
    if (ops[k].type === "eq") {
      k += 1;
      continue;
    }
    let delCount = 0;
    const delLines = [];
    const insLines = [];
    let firstDelLine = null;
    while (k < ops.length && ops[k].type !== "eq") {
      if (ops[k].type === "del") {
        delCount += 1;
        deletedLines += 1;
        delLines.push(ops[k].aText);
        if (firstDelLine === null) firstDelLine = ops[k].bLine;
      } else {
        addedLines += 1;
        insLines.push(ops[k].bLine);
      }
      k += 1;
    }
    if (delLines.length > 0 && !nonRebasable) {
      const block = delLines.join("\n");
      removedChars += block.length;
      if (removedChars > MAX_REMOVED_BLOCK_CHARS) {
        nonRebasable = true;
        removedBlocks.length = 0;
      } else {
        removedBlocks.push(block);
      }
    }
    if (delCount > 0 && insLines.length > 0) {
      const modCount = Math.min(delCount, insLines.length);
      rawRanges.push({ fromLine: insLines[0], toLine: insLines[modCount - 1], kind: "modified" });
      if (insLines.length > modCount) {
        rawRanges.push({ fromLine: insLines[modCount], toLine: insLines[insLines.length - 1], kind: "added" });
      }
    } else if (insLines.length > 0) {
      rawRanges.push({ fromLine: insLines[0], toLine: insLines[insLines.length - 1], kind: "added" });
    } else if (firstDelLine !== null) {
      rawRanges.push({ fromLine: firstDelLine, toLine: firstDelLine, kind: "deleted" });
    }
  }
  return {
    changedRanges: mergeLineRanges(rawRanges),
    lineDelta, addedLines, deletedLines, removedBlocks, nonRebasable,
  };
}

export function computeLineDiffRanges(beforeText, afterText) {
  return diffLinesDetailed(beforeText, afterText).changedRanges;
}

export function extractCommitRebaseMeta(beforeText, afterText) {
  return diffLinesDetailed(beforeText, afterText);
}

export function applyPatchEdits(originalText, edits, pathLabel = "file") {
  if (!Array.isArray(edits) || edits.length === 0) {
    throw new Error(`edits must be a non-empty array for "${pathLabel}"`);
  }
  if (edits.length > MAX_PATCH_EDITS) {
    throw new Error(`Too many edits (${edits.length}) for "${pathLabel}" (max ${MAX_PATCH_EDITS})`);
  }
  const src = String(originalText ?? "");
  const matches = [];

  for (let idx = 0; idx < edits.length; idx += 1) {
    const edit = edits[idx];
    if (!edit || typeof edit !== "object") {
      throw new Error(`Edit #${idx + 1} for "${pathLabel}" must be an object`);
    }
    if (typeof edit.old_text !== "string" || edit.old_text.length === 0) {
      throw new Error(`Edit #${idx + 1} for "${pathLabel}" requires a non-empty old_text string`);
    }
    if (typeof edit.new_text !== "string") {
      throw new Error(`Edit #${idx + 1} for "${pathLabel}" requires a string new_text`);
    }
    const first = src.indexOf(edit.old_text);
    if (first === -1) {
      throw new Error(`Edit #${idx + 1} old_text was not found in "${pathLabel}"`);
    }
    const second = src.indexOf(edit.old_text, first + 1);
    if (second !== -1) {
      let count = 2;
      let pos = second;
      while ((pos = src.indexOf(edit.old_text, pos + 1)) !== -1 && count < 10) count += 1;
      throw new Error(
        `Edit #${idx + 1} old_text matched ${count >= 10 ? "10+" : count} locations in "${pathLabel}"; provide more surrounding context for an exact unique match`
      );
    }
    matches.push({
      idx,
      start: first,
      end: first + edit.old_text.length,
      oldText: edit.old_text,
      newText: edit.new_text,
    });
  }

  matches.sort((a, b) => a.start - b.start);
  for (let i = 1; i < matches.length; i += 1) {
    if (matches[i].start < matches[i - 1].end) {
      throw new Error(
        `Edits #${matches[i - 1].idx + 1} and #${matches[i].idx + 1} overlap in "${pathLabel}"`
      );
    }
  }

  let out = "";
  let cursor = 0;
  for (const m of matches) {
    out += src.slice(cursor, m.start) + m.newText;
    cursor = m.end;
  }
  out += src.slice(cursor);

  return {
    content: out,
    changedRanges: computeLineDiffRanges(src, out),
  };
}

function countNewlines(str, endIdx) {
  let n = 0;
  for (let i = 0; i < endIdx; i += 1) {
    if (str.charCodeAt(i) === 10) n += 1;
  }
  return n;
}

export function locatePatchLineRanges(text, edits, pathLabel = "file") {
  if (!Array.isArray(edits) || edits.length === 0) {
    throw new Error(`edits must be a non-empty array for "${pathLabel}"`);
  }
  if (edits.length > MAX_PATCH_EDITS) {
    throw new Error(`Too many edits (${edits.length}, max ${MAX_PATCH_EDITS}) for "${pathLabel}"`);
  }
  const src = String(text ?? "");
  const ranges = [];
  for (let idx = 0; idx < edits.length; idx += 1) {
    const edit = edits[idx];
    if (!edit || typeof edit !== "object" || typeof edit.old_text !== "string" || !edit.old_text.length) {
      throw new Error(`Edit #${idx + 1} for "${pathLabel}" requires a non-empty old_text string`);
    }
    const first = src.indexOf(edit.old_text);
    if (first === -1) return null;
    if (src.indexOf(edit.old_text, first + 1) !== -1) return null;
    const fromLine = countNewlines(src, first) + 1;
    const extraLines = countNewlines(edit.old_text, edit.old_text.length);
    ranges.push({ fromLine, toLine: fromLine + extraLines });
  }
  return ranges;
}

export function rangesDisjointWithMargin(rangesA, rangesB, margin = 2) {
  if (!Array.isArray(rangesA) || !Array.isArray(rangesB)) return false;
  if (rangesA.length === 0 || rangesB.length === 0) return true;
  const pad = Math.max(0, Math.trunc(Number(margin) || 0));
  for (const a of rangesA) {
    const aStart = Math.max(1, Math.trunc(a.fromLine || 1));
    const aEnd = Math.max(aStart, Math.trunc(a.toLine || aStart));
    for (const b of rangesB) {
      const bStart = Math.max(1, Math.trunc(b.fromLine || 1));
      const bEnd = Math.max(bStart, Math.trunc(b.toLine || bStart));
      if (aStart <= bEnd + pad && bStart <= aEnd + pad) return false;
    }
  }
  return true;
}

// Evaluate whether a stale expected_revision can be safely rebased onto current live disk text.
// Enforces contiguous tail-matched commit history, rejects large/ambiguous intervening rewrites,
// and projects earlier ranges using exact commit hulls (safe under mixed-sign +/- line shifts).
export function evaluateSafePatchRebase({
  historyEntries,
  expectedRevision,
  currentRevision,
  currentContent,
  edits,
  pathLabel,
  marginLines = 2,
}) {
  if (!Array.isArray(historyEntries) || historyEntries.length === 0) {
    return { canRebase: false, reason: "no_tracked_history" };
  }
  // Require latest tracked commit to match current disk revision (prevents tail-skipping past external reverts)
  if (historyEntries[historyEntries.length - 1]?.toRevision !== currentRevision) {
    return { canRebase: false, reason: "untracked_or_external_edit" };
  }
  const chain = [];
  let cursor = currentRevision;
  for (let i = historyEntries.length - 1; i >= 0; i -= 1) {
    const h = historyEntries[i];
    if (!h || h.toRevision !== cursor) {
      return { canRebase: false, reason: "untracked_or_external_edit" };
    }
    chain.push(h);
    cursor = h.fromRevision;
    if (cursor === expectedRevision) break;
  }
  if (cursor !== expectedRevision || chain.length === 0) {
    return { canRebase: false, reason: "untracked_or_external_edit" };
  }

  const targetRanges = locatePatchLineRanges(currentContent, edits, pathLabel);
  if (!targetRanges) {
    return { canRebase: false, reason: "target_text_changed", concurrentEditors: [], interveningRanges: [] };
  }

  chain.reverse();
  const interveningRanges = [];
  const editors = new Set();
  for (const h of chain) {
    if (h.agentName) editors.add(h.agentName);
    if (h.nonRebasable) {
      return { canRebase: false, reason: "commit_too_large_to_rebase", concurrentEditors: Array.from(editors) };
    }
    // Reject if any intervening commit modified/deleted text matching edit.old_text (prevents ambiguity-to-unique misapplication)
    if (Array.isArray(h.removedBlocks) && h.removedBlocks.length > 0) {
      for (const edit of edits) {
        if (h.removedBlocks.some((blk) => blk.includes(edit.old_text))) {
          return { canRebase: false, reason: "ambiguous_text_touched", concurrentEditors: Array.from(editors) };
        }
      }
    }
    const delta = Number.isFinite(h.lineDelta) ? Math.trunc(h.lineDelta) : 0;
    const addedLines = Number.isFinite(h.addedLines) ? Math.max(0, Math.trunc(h.addedLines)) : Math.max(0, delta);
    const hr = (h.changedRanges || []).map((r) => {
      const fromLine = Math.max(1, Math.trunc(r.fromLine || 1));
      return { fromLine, toLine: Math.max(fromLine, Math.trunc(r.toLine || fromLine)) };
    });
    if (hr.length > 0) {
      const hullFrom = Math.min(...hr.map((r) => r.fromLine));
      const hullToAfter = Math.max(...hr.map((r) => r.toLine));
      const hullToBefore = Math.max(hullFrom, hullToAfter - delta);
      for (const r of interveningRanges) {
        if (r.toLine < hullFrom) continue; // Strictly above hull: invariant
        if (r.fromLine > hullToBefore) {
          r.fromLine = Math.max(1, r.fromLine + delta);
          r.toLine = Math.max(r.fromLine, r.toLine + delta);
          continue; // Strictly below hull: exact net shift
        }
        // Inside or touching hull (including mixed-sign multi-hunk commits): conservatively absorb hull
        r.fromLine = Math.min(r.fromLine, hullFrom);
        r.toLine = Math.max(hullToAfter, r.toLine + Math.max(0, delta, addedLines));
      }
      interveningRanges.push(...hr);
    }
  }

  if (!rangesDisjointWithMargin(targetRanges, interveningRanges, marginLines)) {
    return {
      canRebase: false,
      reason: "overlapping_lines",
      concurrentEditors: Array.from(editors),
      interveningRanges,
    };
  }
  return {
    canRebase: true,
    concurrentEditors: Array.from(editors),
    interveningRanges,
  };
}

function decodeHtmlEntities(s) {
  return String(s || "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#x27;/gi, "'")
    .replace(/&amp;/g, "&");
}

const MAX_DIAG_BODY_CHARS = 131_072;
const COMPILE_ERROR_SIGNAL_RE =
  /(?:Phoenix\.CodeReloader|==\s*Compilation error in file|\*\*\s*\((?:CompileError|SyntaxError|TokenMissingError|Mix\.Error)\)|error:\s*[^\n]+[\s\S]{0,600}?└─\s*[^\s:()]+:\d+)/;

function stripHtmlIfNeeded(body) {
  const raw = String(body || "").slice(0, MAX_DIAG_BODY_CHARS);
  if (!/^\s*<(?:!doctype|html)\b/i.test(raw)) return raw;
  const cleaned = raw
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "\n")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|h[1-6]|pre|tr)>/gi, "\n")
    .replace(/<[^>]+>/g, "");
  return decodeHtmlEntities(cleaned);
}

export function classifyPhoenixReloadFailure(status, rawBody) {
  const text = stripHtmlIfNeeded(rawBody).replace(/\r\n?/g, "\n");
  const isCompileError = status >= 500 && COMPILE_ERROR_SIGNAL_RE.test(text);
  const diags = [];
  const seen = new Set();

  const pushDiag = (file, line, column, message) => {
    const cleanMsg = stripBidiAndControl(String(message || "").trim(), 400);
    if (!cleanMsg) return;
    const cleanFile = file ? stripBidiAndControl(String(file).trim(), 180) : null;
    const cleanLine = Number.isInteger(line) && line > 0 ? line : null;
    const cleanCol = Number.isInteger(column) && column > 0 ? column : null;
    const key = `${cleanFile || ""}:${cleanLine || 0}:${cleanMsg}`;
    if (seen.has(key)) return;
    seen.add(key);
    diags.push({
      severity: "error",
      file: cleanFile,
      line: cleanLine,
      column: cleanCol,
      message: cleanMsg,
    });
  };

  const exRe = /\*\*\s*\(([^)]+)\)\s+([^\s:()]+):(\d+)(?::(\d+))?:\s*(.+)/g;
  let m;
  while ((m = exRe.exec(text)) !== null) {
    pushDiag(m[2], Number(m[3]), m[4] ? Number(m[4]) : null, `${m[1]}: ${m[5]}`);
  }

  const boxRe = /error:\s*([^\n]+)(?:[\s\S]{0,600}?)└─\s*([^\s:()]+):(\d+)(?::(\d+))?/g;
  while ((m = boxRe.exec(text)) !== null) {
    pushDiag(m[2], Number(m[3]), m[4] ? Number(m[4]) : null, m[1]);
  }

  const compRe = /==\s*Compilation error in file\s+([^\s=]+)\s*==\n+([^\n]+)/g;
  while ((m = compRe.exec(text)) !== null) {
    pushDiag(m[1], null, null, m[2]);
  }

  if (diags.length === 0 && (status === 0 || status >= 500)) {
    const compact = text
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 12)
      .join("\n")
      .slice(0, 1200);
    pushDiag(null, null, null, compact || `Phoenix reload failed with HTTP status ${status || "network_error"}`);
  }

  return { diagnostics: diags.slice(0, 20), isCompileError };
}

export function parsePhoenixCompileDiagnostics(status, rawBody) {
  return classifyPhoenixReloadFailure(status, rawBody).diagnostics;
}
