// ============================================================================
// Jailed Workspace Search Tool (vm_search_files)
// ============================================================================
// Pure zero-DOM helper shared by Browser-Tab MCP and the in-browser AI agent.
// Reuses the exact /workspace/app path jail and secret-file filter from
// mcp_policy.js, plus single-exec realpath/stat containment inside the VM.

import { assertJailedMcpWorkspacePath, filterMcpListedFiles } from "../../mcp/mcp_policy.js";

export const MAX_SEARCH_QUERY_CHARS = 200;
export const DEFAULT_SEARCH_RESULTS = 50;
export const MAX_SEARCH_RESULTS = 100;
export const MAX_SEARCH_LINE_CHARS = 240;
const SEARCH_CHUNK_SIZE = 250;

const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const SAFE_GLOB_RE = /^[A-Za-z0-9._*?/{},-]+$/;
const BACKREF_RE = /\\[1-9]/;

// Fixed shell body for vm_search_files; zero user string interpolation.
// Positional args: $1=mode(fixed|regex) $2=case(sensitive|insensitive) $3=limit $4=query $5..=pre-filtered relative paths.
export const VM_SEARCH_SH = [
  "set -u",
  '_mode="$1"; _case="$2"; _limit="$3"; _query="$4"; shift 4',
  '_root=$(realpath -e -- /workspace/app 2>/dev/null) || { echo "Workspace root error" >&2; exit 2; }',
  'cd "$_root" || exit 2',
  `_list=$(stat -c '%h\t%s\t%F\t%n' -- "$@" 2>/dev/null | awk -F '\t' '$1 == 1 && $2 > 0 && $2 <= 2097152 && $3 == "regular file" { print $4 }')`,
  '[ -n "$_list" ] || exit 0',
  "IFS='\n'",
  "set -f",
  "set -- $_list",
  `_verified=$({ printf -- '%s\\n' "$@"; printf '__PHX_SEARCH_SEP__\\n'; realpath -m -- "$@"; } | awk -v root="$_root/" '`,
  '  $0 == "__PHX_SEARCH_SEP__" { sep = 1; next }',
  "  !sep { orig[++n] = $0; next }",
  "  { real[++m] = $0 }",
  "  END {",
  "    if (m == n) {",
  "      for (i = 1; i <= n; i++) {",
  "        if (real[i] == root orig[i]) print orig[i]",
  "      }",
  "    }",
  "  }",
  "')",
  '[ -n "$_verified" ] || exit 0',
  "set -- $_verified",
  '_gflags="-nHI"',
  'if [ "$_mode" = "regex" ]; then _gflags="${_gflags}E"; else _gflags="${_gflags}F"; fi',
  'if [ "$_case" = "insensitive" ]; then _gflags="${_gflags}i"; fi',
  '_errfile="/tmp/.phx_search_err.$$"',
  'rm -f "$_errfile"',
  "(",
  "  if command -v timeout >/dev/null 2>&1; then",
  '    timeout 5 grep "$_gflags" -m "$_limit" -e "$_query" -- "$@" 2>"$_errfile"',
  "  else",
  '    grep "$_gflags" -m "$_limit" -e "$_query" -- "$@" 2>"$_errfile"',
  "  fi",
  "  _grc=$?",
  '  if [ "$_grc" -eq 2 ] || [ "$_grc" -eq 124 ]; then',
  '    printf "__PHX_GREP_ERR__:%d\\n" "$_grc" >>"$_errfile"',
  "  fi",
  `) | awk -v lim="$_limit" -v maxc="${MAX_SEARCH_LINE_CHARS}" '`,
  "  {",
  "    n++",
  "    if (n > lim) exit 0",
  '    c1 = index($0, ":")',
  "    if (c1 > 0) {",
  "      rest1 = substr($0, c1 + 1)",
  '      c2 = index(rest1, ":")',
  "      if (c2 > 0) {",
  "        prefix = substr($0, 1, c1 + c2)",
  "        body = substr(rest1, c2 + 1)",
  '        if (length(body) > maxc) body = substr(body, 1, maxc) "..."',
  "        print prefix body",
  "        next",
  "      }",
  "    }",
  '    if (length($0) > maxc + 80) print substr($0, 1, maxc + 80) "..."',
  "    else print $0",
  "  }",
  "'",
  'if [ -s "$_errfile" ] && grep -q "^__PHX_GREP_ERR__:" "$_errfile" 2>/dev/null; then',
  `  _code=$(awk -F: '/^__PHX_GREP_ERR__:/ { print $2; exit }' "$_errfile")`,
  '  grep -v "^__PHX_GREP_ERR__:" "$_errfile" >&2 || true',
  '  rm -f "$_errfile"',
  '  exit "${_code:-2}"',
  "fi",
  'rm -f "$_errfile"',
  "exit 0",
].join("\n");

function assertNotAborted(signal) {
  if (signal?.aborted) {
    const err = new Error("Operation cancelled");
    err.name = "AbortError";
    throw err;
  }
}

function compileGlobToRegExp(glob) {
  let re = "^";
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i];
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        while (glob[i + 1] === "*") i += 1;
        if (glob[i + 1] === "/") {
          re += "(?:.*/)?";
          i += 2;
          continue;
        }
        re += ".*";
      } else {
        re += "[^/]*";
      }
      i += 1;
      continue;
    }
    if (ch === "?") {
      re += "[^/]";
      i += 1;
      continue;
    }
    if (ch === "{") {
      const close = glob.indexOf("}", i + 1);
      if (close === -1) throw new Error(`Invalid glob pattern "${glob}"`);
      const inner = glob.slice(i + 1, close);
      if (!inner || inner.includes("{") || inner.includes("*")) {
        throw new Error(`Unsupported glob brace expression in "${glob}"`);
      }
      const parts = inner
        .split(",")
        .map((p) => p.replace(/[.+^$|()[\]\\]/g, "\\$&"))
        .filter(Boolean);
      if (parts.length === 0) throw new Error(`Invalid glob pattern "${glob}"`);
      re += `(?:${parts.join("|")})`;
      i = close + 1;
      continue;
    }
    if (ch === "}") throw new Error(`Invalid glob pattern "${glob}"`);
    re += ch.replace(/[.+^$|()[\]\\]/g, "\\$&");
    i += 1;
  }
  re += "$";
  return new RegExp(re);
}

export function matchesSearchGlob(relPath, glob) {
  if (!glob) return true;
  const rx = compileGlobToRegExp(glob);
  const target = glob.includes("/") ? relPath : relPath.slice(relPath.lastIndexOf("/") + 1);
  return rx.test(target);
}

export function validateSearchFilesArgs(rawArgs) {
  const a = rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {};
  if (typeof a.query !== "string" || a.query.length === 0) {
    throw new Error("query must be a non-empty string");
  }
  if (a.query.length > MAX_SEARCH_QUERY_CHARS) {
    throw new Error(`query exceeds max length (${MAX_SEARCH_QUERY_CHARS} chars)`);
  }
  if (CONTROL_CHAR_RE.test(a.query)) {
    throw new Error("query must not contain control characters or newlines");
  }

  const isRegex = Boolean(a.is_regex);
  if (isRegex && BACKREF_RE.test(a.query)) {
    throw new Error("Regex backreferences are not allowed in vm_search_files");
  }

  const caseSensitive = Boolean(a.case_sensitive);

  let cleanPath = null;
  if (a.path !== undefined && a.path !== null) {
    if (typeof a.path !== "string") throw new Error("path must be a string");
    const trimmed = a.path.trim();
    if (
      trimmed &&
      trimmed !== "." &&
      trimmed !== "./" &&
      trimmed !== "/" &&
      trimmed !== "/workspace/app" &&
      trimmed !== "/workspace/app/"
    ) {
      cleanPath = assertJailedMcpWorkspacePath(trimmed);
    }
  }

  let cleanGlob = null;
  if (a.glob !== undefined && a.glob !== null) {
    if (typeof a.glob !== "string") throw new Error("glob must be a string");
    const trimmed = a.glob.trim();
    if (trimmed) {
      if (trimmed.length > 80 || CONTROL_CHAR_RE.test(trimmed) || trimmed.includes("..") || !SAFE_GLOB_RE.test(trimmed)) {
        throw new Error(`Invalid glob pattern "${trimmed.slice(0, 40)}"`);
      }
      compileGlobToRegExp(trimmed);
      cleanGlob = trimmed;
    }
  }

  let maxResults = DEFAULT_SEARCH_RESULTS;
  if (a.max_results !== undefined && a.max_results !== null) {
    const n = Number(a.max_results);
    if (!Number.isFinite(n)) throw new Error("max_results must be an integer");
    maxResults = Math.max(1, Math.min(MAX_SEARCH_RESULTS, Math.trunc(n)));
  }

  return {
    query: a.query,
    is_regex: isRegex,
    case_sensitive: caseSensitive,
    path: cleanPath,
    glob: cleanGlob,
    max_results: maxResults,
  };
}

export function parseSearchOutputLines(stdout, candidateSet, maxResults) {
  const matches = [];
  let truncated = false;
  const rawLines = String(stdout || "").split("\n");
  for (const rawLine of rawLines) {
    if (!rawLine) continue;
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    const firstColon = line.indexOf(":");
    if (firstColon <= 0) continue;
    const secondColon = line.indexOf(":", firstColon + 1);
    if (secondColon <= firstColon + 1) continue;
    const relPath = line.slice(0, firstColon);
    if (!candidateSet.has(relPath)) continue;
    const lineNum = Number.parseInt(line.slice(firstColon + 1, secondColon), 10);
    if (!Number.isInteger(lineNum) || lineNum < 1) continue;
    const text = line.slice(secondColon + 1);
    if (matches.length >= maxResults) {
      truncated = true;
      break;
    }
    matches.push({ path: relPath, line: lineNum, text });
  }
  return { matches, truncated };
}

export async function runVmSearchFiles({ vm = null, execArgv = null, vmFileOps, args, signal = null } = {}) {
  assertNotAborted(signal);
  const runArgv =
    typeof execArgv === "function"
      ? execArgv
      : vm && typeof vm.exec === "function"
        ? (cmd, argv, opts) => vm.exec(cmd, argv, opts)
        : null;
  if (!runArgv) throw new Error("VM is not running");
  if (!vmFileOps || typeof vmFileOps.listFiles !== "function") {
    throw new Error("Workspace file ops are not available");
  }

  const opts = validateSearchFilesArgs(args);
  const rawFiles = await vmFileOps.listFiles({ includeLocalMount: false });
  assertNotAborted(signal);

  const jailedFiles = filterMcpListedFiles(rawFiles);
  const candidates = [];
  for (const rel of jailedFiles) {
    if (opts.path && rel !== opts.path && !rel.startsWith(`${opts.path}/`)) continue;
    if (opts.glob && !matchesSearchGlob(rel, opts.glob)) continue;
    candidates.push(rel);
  }

  if (candidates.length === 0) {
    return {
      query: opts.query,
      is_regex: opts.is_regex,
      case_sensitive: opts.case_sensitive,
      path: opts.path,
      glob: opts.glob,
      files_searched: 0,
      total_matches: 0,
      truncated: false,
      matches: [],
    };
  }

  const candidateSet = new Set(candidates);
  const allMatches = [];
  let truncated = false;
  let filesSearched = 0;

  for (let i = 0; i < candidates.length; i += SEARCH_CHUNK_SIZE) {
    assertNotAborted(signal);
    const chunk = candidates.slice(i, i + SEARCH_CHUNK_SIZE);
    const remainingPlusOne = opts.max_results - allMatches.length + 1;
    const argv = [
      "-c",
      VM_SEARCH_SH,
      "--",
      opts.is_regex ? "regex" : "fixed",
      opts.case_sensitive ? "sensitive" : "insensitive",
      String(remainingPlusOne),
      opts.query,
      ...chunk,
    ];
    const r = await runArgv("sh", argv, { user: "root", cwd: "/workspace/app", timeout: 15_000 });
    assertNotAborted(signal);
    const exitCode = r?.exitCode ?? r?.code ?? 0;
    if (exitCode === 124) throw new Error("vm_search_files timed out");
    if (exitCode !== 0) {
      throw new Error((r?.stderr || `vm_search_files failed (exit ${exitCode})`).trim());
    }
    filesSearched += chunk.length;
    const parsed = parseSearchOutputLines(r?.stdout || "", candidateSet, opts.max_results - allMatches.length);
    for (const m of parsed.matches) allMatches.push(m);
    if (parsed.truncated) {
      truncated = true;
      break;
    }
  }

  return {
    query: opts.query,
    is_regex: opts.is_regex,
    case_sensitive: opts.case_sensitive,
    path: opts.path,
    glob: opts.glob,
    files_searched: filesSearched,
    total_matches: allMatches.length,
    truncated,
    matches: allMatches,
  };
}
