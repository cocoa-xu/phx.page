// ============================================================================
// phx.page - OPFS Persistent Workspace Sync, SQLite + PostgreSQL 17 Lifecycle,
//            Templates, Phoenix Server Restart / mix deps.get, & Drag-and-Drop
//
// Zero forbidden DOM sinks (no unsafe markup injection anywhere).
// ============================================================================

export const DEFAULT_PROJECT = Object.freeze({
  slug: "example_task_board",
  name: "Task Board",
  template: "example-sqlite",
  dbEngine: "sqlite",
});

const WORKSPACE_APP_DIR = "/workspace/app";
const OPFS_DATA_DIR = "/data";
const PROJECTS_ROOT = "/data/projects";
const SQLITE_DIR = "/data/databases/sqlite";
const POSTGRES_DATA_DIR = "/data/databases/postgres/17/main";
const POSTGRES_MOUNT_DIR = "/opt/postgres";
const POSTGRES_DEVICE = "/dev/wdf";
const ACTIVE_PROJECT_JSON = "/data/active_project.json";
const PHX_RESTART_FLAG = "/tmp/phx_restarting";
const PHX_PID_FILE = "/tmp/phx_server.pid";
const PHX_SUPERVISOR_PID_FILE = "/tmp/phx_supervisor.pid";
const PHX_ENV_FILE = "/tmp/phx_env.sh";
const PHX_NEED_COMPILE_FLAG = "/tmp/phx_need_compile";
const PHX_SERVER_LOOP_BIN = "/opt/phx/bin/phx-server-loop";
const DEFAULT_MCP_ENDPOINT = "/__vm/4000/tidewave/mcp";
const MCP_REQUEST_TIMEOUT_MS = 4000;

const SLUG_RE = /^[a-z][a-z0-9_-]{0,40}$/;
const PG_DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;
const RESERVED_PG_DBS = new Set(["postgres", "template0", "template1"]);
const VALID_CLUSTER_SLOTS = new Set(["blue", "green", "canary"]);

function sanitizePreferredClusterId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return CLUSTER_ID_RE.test(trimmed) ? trimmed : null;
}
export const RESERVED_RUNTIME_ENV_PREFIXES = Object.freeze([
  "LD_",
  "ERL_",
  "ELIXIR_",
  "MIX_",
  "HEX_",
  "REBAR_",
  "POSTGRES_",
  "OPENSSL_",
  "BASH_",
  "SSL_",
  "PHX_",
  "RELEASE_",
  "PG",
]);
export const RESERVED_RUNTIME_ENV_EXACT = Object.freeze(
  new Set([
    "PATH",
    "HOME",
    "SHELL",
    "USER",
    "IFS",
    "ENV",
    "PROMPT_COMMAND",
    "DATABASE_URL",
    "CLUSTER_SLOT",
    "NODE_OPTIONS",
    "BINDIR",
    "ROOTDIR",
    "EMU",
    "PROGNAME",
    "GCONV_PATH",
    "HOSTALIASES",
    "TMPDIR",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "ZDOTDIR",
    "FPATH",
    "MAIL",
    "MAILPATH",
    "TERM",
    "GLIBC_TUNABLES",
    "SSLKEYLOGFILE",
    "HEART_COMMAND",
  ])
);
export function isReservedRuntimeEnvKey(key) {
  if (typeof key !== "string") return true;
  const upper = key.trim().toUpperCase();
  if (!upper) return true;
  if (RESERVED_RUNTIME_ENV_EXACT.has(upper)) return true;
  for (const prefix of RESERVED_RUNTIME_ENV_PREFIXES) {
    if (upper.startsWith(prefix)) return true;
  }
  return false;
}
const OTP_APP_RE = /^[a-z][a-z0-9_]{0,62}$/;
const REPO_MODULE_RE = /^[A-Z][A-Za-z0-9_]*(\.[A-Z][A-Za-z0-9_]*)*$/;
const MIX_DEP_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const MIX_VERSION_REQ_RE =
  /^(?:~>|>=|<=|==|!=|>|<)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:\s+(?:and|or)\s+(?:~>|>=|<=|==|!=|>|<)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)*$/;
const SQLITE_DB_FILE_RE = /^[A-Za-z0-9._-]{1,120}$/;
const MAX_INSPECT_FILE_BYTES = 512 * 1024;
const MAX_REPO_CANDIDATES = 20;
const MAX_ELIXIR_INTERP_DEPTH = 64;

const IGNORED_UPLOAD_DIRS = new Set([
  ".git",
  "_build",
  "deps",
  "node_modules",
  ".elixir_ls",
  ".expert",
  ".opfs_deps",
  ".opfs_build",
]);

const SYNC_EXCLUDED_DIRS = new Set([
  "_build",
  "deps",
  ".git",
  ".expert",
  ".elixir_ls",
  "node_modules",
  "mnt",
  ".opfs_deps",
  ".opfs_build",
]);

const DEFAULT_PATH =
  "/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const BEAM_ERL_OPTS =
  "+fnu +MBas aobf +MHas aobf +MBlmbcs 512 +MHlmbcs 512 +MBsmbcs 128 +MHsmbcs 128";

// ============================================================================
// Pure Validators & Sanitizers
// ============================================================================

/**
 * Sanitizes an arbitrary project name into a strict slug matching `^[a-z][a-z0-9_-]{0,40}$`.
 * @param {string} name
 * @returns {string}
 */
export function sanitizeSlug(name) {
  let s = String(name ?? "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^[^a-z]+/, "")
    .replace(/[_-]+$/, "");

  if (!s) {
    // Check if input had digits/alphanumerics we can safely prefix with `p_`
    const alnum = String(name ?? "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/^[_-]+|[_-]+$/g, "");
    s = alnum ? `p_${alnum}` : "project";
  }

  if (s.length > 41) {
    s = s.slice(0, 41).replace(/[_-]+$/, "") || "project";
  }

  if (!SLUG_RE.test(s)) {
    return "project";
  }
  return s;
}

/**
 * Maps a sanitized slug to a SQL/filename-safe database identifier (hyphens -> underscores).
 * Strictly matches `^[a-z][a-z0-9_]{0,40}$`.
 * @param {string} slug
 * @returns {string}
 */
export function slugToDbName(slug) {
  const clean = sanitizeSlug(slug).replace(/-/g, "_");
  return /^[a-z][a-z0-9_]{0,40}$/.test(clean) ? clean : "project";
}

function isAllowedPostgresDbName(dbName) {
  return typeof dbName === "string" && PG_DB_NAME_RE.test(dbName) && !RESERVED_PG_DBS.has(dbName);
}

/**
 * Strictly validates a PostgreSQL database identifier against `^[a-z][a-z0-9_]{0,62}$`
 * and rejects reserved PostgreSQL system databases (`postgres`, `template0`, `template1`).
 * Throws an Error on any invalid, reserved, or hostile input.
 * @param {string} dbName
 * @returns {string}
 */
export function validatePostgresDbName(dbName) {
  if (typeof dbName !== "string" || !PG_DB_NAME_RE.test(dbName)) {
    throw new Error(
      `Invalid PostgreSQL database name (must match ${PG_DB_NAME_RE.source})`
    );
  }
  if (RESERVED_PG_DBS.has(dbName)) {
    throw new Error(`Reserved PostgreSQL system database name "${dbName}" is not allowed`);
  }
  return dbName;
}

/**
 * Strictly validates a relative workspace upload path.
 * Rejects empty strings, NUL/control chars, backslashes, `..`, `.`, leading `/`,
 * `.git/`, `_build/`, `deps/`, `node_modules/`, `.elixir_ls/`, `.DS_Store`,
 * managed SQLite live database paths (`demo_dev.db*`), and SQLite sidecar files
 * (`*.db-wal`, `*.db-shm`, `*.db-journal`).
 *
 * @param {string} relPath
 * @returns {{ ok: true, path: string } | { ok: false, reason: string }}
 */
export function validateRelativeUploadPath(relPath) {
  if (typeof relPath !== "string" || relPath.length === 0) {
    return { ok: false, reason: "Path is empty" };
  }
  if (relPath.length > 512) {
    return { ok: false, reason: "Path exceeds 512 character limit" };
  }
  if (/[\u0000-\u001f\u007f]/.test(relPath)) {
    return { ok: false, reason: "Path contains NUL or control characters" };
  }
  if (relPath.includes("\\")) {
    return { ok: false, reason: "Path must not contain backslashes" };
  }
  if (relPath.startsWith("/") || relPath.endsWith("/")) {
    return { ok: false, reason: "Path must be relative without leading or trailing slash" };
  }
  if (/^[a-zA-Z]:/.test(relPath)) {
    return { ok: false, reason: "Drive-prefixed paths are not allowed" };
  }

  const segments = relPath.split("/");
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (!seg) {
      return { ok: false, reason: "Path contains an empty segment" };
    }
    if (seg === "." || seg === "..") {
      return { ok: false, reason: "Path traversal segments ('.' or '..') are not allowed" };
    }
    if (IGNORED_UPLOAD_DIRS.has(seg)) {
      return { ok: false, reason: `Ignored directory '${seg}' is not allowed` };
    }
    if (seg === ".DS_Store") {
      return { ok: false, reason: "macOS .DS_Store metadata files are ignored" };
    }
  }

  const firstSegLower = segments[0].toLowerCase();
  const leaf = segments[segments.length - 1];
  const lowerLeaf = leaf.toLowerCase();
  if (
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(firstSegLower) ||
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(lowerLeaf) ||
    /\.(?:db-wal|db-shm|db-journal)$/.test(lowerLeaf)
  ) {
    return { ok: false, reason: "Managed SQLite database and sidecar files are not allowed" };
  }

  return { ok: true, path: segments.join("/") };
}

/**
 * Inspects `mix deps.get` / `mix compile` output for common native NIF compiler failures.
 * @param {string} output
 * @returns {string | null}
 */
export function detectNifCompilerError(output) {
  const text = String(output || "");
  if (!text) return null;

  if (/\b(?:cargo|rustc)\b[^\n]*(?:not found|No such file|is not installed)/i.test(text) ||
      /rustler[^\n]*(?:could not compile|failed|missing)/i.test(text)) {
    return (
      "This package requires the Rust toolchain (cargo/rustc) to compile a native NIF. " +
      "Try a pure-Elixir alternative, or install a build toolchain in the terminal."
    );
  }

  if (/\b(?:gcc|g\+\+|cc|clang|cmake|make)\b[^\n]*(?:not found|No such file|command not found)/i.test(text) ||
      /\b(?:elixir_make|cc_precompiler)\b[^\n]*(?:failed|error|exit status)/i.test(text) ||
      /could not compile dependency\b[\s\S]{0,200}\b(?:make|gcc|cc|cargo|nif|c_src)\b/i.test(text)) {
    return (
      "This package appears to require a native C/C++ compiler (gcc/make) to build a NIF. " +
      "You can pick a pure-Elixir alternative from Hex, or check the build output in the terminal."
    );
  }

  if (/could not compile dependency\s+:([a-z0-9_]+)/i.test(text)) {
    const dep = /could not compile dependency\s+:([a-z0-9_]+)/i.exec(text)?.[1] || "package";
    return (
      `Dependency :${dep} failed to compile. If it uses a native NIF or C/Rust binding, ` +
      `a compiler may be required; check the logs for details.`
    );
  }

  return null;
}

// ============================================================================
// Pure Elixir Repo & Config Lexical Parsing / Patching Utilities
// ============================================================================

const ELIXIR_SIGIL_PAIRS = Object.freeze({
  "(": ")",
  "[": "]",
  "{": "}",
  "<": ">",
  "/": "/",
  "|": "|",
  '"': '"',
  "'": "'",
});

function isElixirIdentChar(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    (ch >= "0" && ch <= "9") ||
    ch === "_" ||
    ch === "?" ||
    ch === "!"
  );
}

function matchElixirKeywordAt(src, pos, word) {
  if (!src.startsWith(word, pos)) return false;
  if (pos > 0 && isElixirIdentChar(src[pos - 1])) return false;
  const after = pos + word.length;
  if (after < src.length && isElixirIdentChar(src[after])) return false;
  return true;
}

function skipElixirInterpolation(src, pos, depth = 0) {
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

/**
 * Advances past comments, strings, charlists, heredocs, sigils, and character
 * literals starting at `pos`. Returns the index immediately after the token,
 * or `-1` if `pos` does not start a non-code literal/comment.
 */
function skipElixirNonCode(src, pos, depth = 0) {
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

  // Double-quoted heredoc or string (with #{...} interpolation awareness)
  if (ch === '"') {
    if (src.startsWith('"""', pos)) {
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
      if (src[i] === "#" && src[i + 1] === "{") {
        i = skipElixirInterpolation(src, i, depth);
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
        if (src[i] === "#" && src[i + 1] === "{") {
          i = skipElixirInterpolation(src, i, depth);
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
      if (src[i] === "#" && src[i + 1] === "{") {
        i = skipElixirInterpolation(src, i, depth);
        continue;
      }
      if (src[i] === "'") return i + 1;
      i += 1;
    }
    return len;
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

function skipElixirWsAndComments(src, pos) {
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

function skipElixirHorizontalWs(src, pos) {
  let i = pos;
  while (i < src.length && (src[i] === " " || src[i] === "\t")) {
    i += 1;
  }
  return i;
}

function parseStaticElixirStringAt(src, pos) {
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
      // Dynamic interpolation present, not a static string literal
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

function isLineEndContinuationToken(token) {
  if (!token) return false;
  if (token.endsWith(":")) return true;
  switch (token) {
    case ",":
    case "||":
    case "&&":
    case "|>":
    case "++":
    case "--":
    case "<>":
    case "+":
    case "-":
    case "*":
    case "/":
    case "=":
    case "==":
    case "!=":
    case "===":
    case "!==":
    case "<=":
    case ">=":
    case "<":
    case ">":
    case "or":
    case "and":
    case "in":
    case "->":
    case "=>":
    case "\\\\":
    case "|":
      return true;
    default:
      return false;
  }
}

function peekLeadingLineContinuation(src, pos) {
  const next = skipElixirWsAndComments(src, pos);
  if (next >= src.length) return -1;
  const two = src.slice(next, next + 2);
  if (
    two === "|>" ||
    two === "||" ||
    two === "&&" ||
    two === "++" ||
    two === "--" ||
    two === "<>"
  ) {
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
function scanUnparenthesizedCallArgsEnd(src, argStart) {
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
          if (contIdx === -1) {
            return lastCodeEnd;
          }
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

    if (ch === "(") {
      paren += 1;
      lastCodeEnd = i + 1;
      lastToken = "(";
      i += 1;
      continue;
    }
    if (ch === ")") {
      if (paren === 0) {
        return lastCodeEnd;
      }
      paren -= 1;
      lastCodeEnd = i + 1;
      lastToken = ")";
      i += 1;
      continue;
    }
    if (ch === "[") {
      bracket += 1;
      lastCodeEnd = i + 1;
      lastToken = "[";
      i += 1;
      continue;
    }
    if (ch === "]") {
      if (bracket === 0) {
        return lastCodeEnd;
      }
      bracket -= 1;
      lastCodeEnd = i + 1;
      lastToken = "]";
      i += 1;
      continue;
    }
    if (ch === "{") {
      brace += 1;
      lastCodeEnd = i + 1;
      lastToken = "{";
      i += 1;
      continue;
    }
    if (ch === "}") {
      if (brace === 0) {
        return lastCodeEnd;
      }
      brace -= 1;
      lastCodeEnd = i + 1;
      lastToken = "}";
      i += 1;
      continue;
    }

    // Multi-character operators
    const three = src.slice(i, i + 3);
    if (three === "===" || three === "!==") {
      lastCodeEnd = i + 3;
      lastToken = three;
      i += 3;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (
      two === "||" ||
      two === "&&" ||
      two === "|>" ||
      two === "++" ||
      two === "--" ||
      two === "<>" ||
      two === "==" ||
      two === "!=" ||
      two === "<=" ||
      two === ">=" ||
      two === "->" ||
      two === "=>" ||
      two === "\\\\" ||
      two === "::"
    ) {
      lastCodeEnd = i + 2;
      lastToken = two;
      i += 2;
      continue;
    }

    // Identifiers, keywords, and keyword keys (foo:)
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
        lastCodeEnd = j + 1;
        lastToken = `${word}:`;
        i = j + 1;
      } else {
        lastCodeEnd = j;
        lastToken = word;
        i = j;
      }
      continue;
    }

    // Numbers or single-char punctuation/operators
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
 * Extracts top-level keyword entries (`key: value`) from an Elixir keyword list
 * slice (either bare `a: 1, b: 2` or wrapped in `[...]` / `(...)`).
 */
function parseTopLevelKeywordEntries(src, start, end) {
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

    // Expect a keyword key `ident:`
    const ch = src[i];
    if (!((ch >= "a" && ch <= "z") || ch === "_")) {
      // Skip until next top-level comma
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
      if (c === " " || c === "\t" || c === "\r" || c === "\n") {
        j += 1;
        continue;
      }
      if (c === "#") {
        j = Math.min(skipElixirNonCode(src, j), e);
        continue;
      }
      const skipped = skipElixirNonCode(src, j);
      if (skipped !== -1) {
        j = Math.min(skipped, e);
        valEnd = j;
        continue;
      }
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

const MAX_MODULE_NESTING = 64;

function parseRepoModuleDetailed(repoExContent) {
  if (typeof repoExContent !== "string" || !repoExContent) return null;
  const src = repoExContent;
  const len = src.length;
  const moduleStack = [];
  let blockDepth = 0;
  const found = [];

  let i = 0;
  while (i < len) {
    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }

    const ch = src[i];
    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const prevCh = i > 0 ? src[i - 1] : "";
      let j = i + 1;
      while (j < len && isElixirIdentChar(src[j])) j += 1;
      const word = src.slice(i, j);
      const isKwKey = j < len && src[j] === ":" && src[j + 1] !== ":";

      if (!isKwKey && prevCh !== "." && prevCh !== ":") {
        if (word === "defmodule") {
          const modStart = skipElixirWsAndComments(src, j);
          let modEnd = modStart;
          while (modEnd < len && /[A-Za-z0-9_.]/.test(src[modEnd])) modEnd += 1;
          const modName = src.slice(modStart, modEnd);
          const afterMod = skipElixirWsAndComments(src, modEnd);
          if (matchElixirKeywordAt(src, afterMod, "do") && src[afterMod + 2] !== ":") {
            blockDepth += 1;
            if (moduleStack.length >= MAX_MODULE_NESTING) {
              return null;
            }
            moduleStack.push({ name: modName, depth: blockDepth });
            i = afterMod + 2;
            continue;
          }
        } else if (word === "use") {
          let k = j;
          let isParen = false;
          if (src[k] === "(") {
            isParen = true;
            k = skipElixirWsAndComments(src, k + 1);
          } else {
            k = skipElixirWsAndComments(src, k);
          }
          if (
            src.startsWith("Ecto.Repo", k) &&
            !(k + 9 < len && (isElixirIdentChar(src[k + 9]) || src[k + 9] === "."))
          ) {
            let afterRepo = skipElixirWsAndComments(src, k + 9);
            if (src[afterRepo] === ",") {
              if (found.length >= 1) return null;
              const argsStart = afterRepo + 1;
              let argsEnd = -1;
              if (isParen) {
                let p = argsStart;
                let pDepth = 1;
                while (p < len && pDepth > 0) {
                  const sk = skipElixirNonCode(src, p);
                  if (sk !== -1) {
                    p = sk;
                    continue;
                  }
                  if (src[p] === "(") pDepth += 1;
                  else if (src[p] === ")") pDepth -= 1;
                  p += 1;
                }
                if (pDepth !== 0) return null;
                argsEnd = p - 1;
              } else {
                argsEnd = scanUnparenthesizedCallArgsEnd(src, argsStart);
                if (argsEnd === -1) return null;
              }
              if (argsEnd !== -1) {
                const fullModuleName = moduleStack.map((m) => m.name).join(".");
                const entries = parseTopLevelKeywordEntries(src, argsStart, argsEnd);
                const otpEntry = entries.find((e) => e.key === "otp_app");
                const adapterEntry = entries.find((e) => e.key === "adapter");

                let otpApp = null;
                if (otpEntry) {
                  const rawOtp = otpEntry.valueText.trim();
                  if (rawOtp.startsWith(":") && !rawOtp.startsWith("::")) {
                    const candidate = rawOtp.slice(1);
                    if (OTP_APP_RE.test(candidate)) otpApp = candidate;
                  }
                }

                let adapter = null;
                let adapterStart = -1;
                let adapterEnd = -1;
                if (adapterEntry) {
                  const rawAdapter = adapterEntry.valueText.trim();
                  if (rawAdapter === "Ecto.Adapters.SQLite3") {
                    adapter = "sqlite";
                    adapterStart = adapterEntry.valStart;
                    adapterEnd = adapterEntry.valStart + rawAdapter.length;
                  } else if (rawAdapter === "Ecto.Adapters.Postgres") {
                    adapter = "postgres";
                    adapterStart = adapterEntry.valStart;
                    adapterEnd = adapterEntry.valStart + rawAdapter.length;
                  }
                }

                found.push({
                  moduleName: fullModuleName,
                  otpApp,
                  adapter,
                  adapterStart,
                  adapterEnd,
                });
                if (found.length > 1) return null;
                i = argsEnd;
                continue;
              }
            }
          }
        } else if (word === "do" || word === "fn") {
          blockDepth += 1;
        } else if (word === "end" && blockDepth > 0) {
          if (moduleStack.length > 0 && moduleStack[moduleStack.length - 1].depth === blockDepth) {
            moduleStack.pop();
          }
          blockDepth -= 1;
        }
      }
      i = j;
      continue;
    }

    i += 1;
  }

  if (found.length !== 1) return null;
  const item = found[0];
  if (!REPO_MODULE_RE.test(item.moduleName)) return null;
  if (!item.otpApp || !OTP_APP_RE.test(item.otpApp)) return null;
  return item;
}

/**
 * Parses an Elixir `repo.ex` module containing `defmodule <Mod> do` +
 * `use Ecto.Repo, ...`. Validates `moduleName` and `otpApp`.
 * @param {string} repoExContent
 * @returns {{ moduleName: string, otpApp: string, adapter: "sqlite" | "postgres" | null } | null}
 */
export function parseRepoModule(repoExContent) {
  const detailed = parseRepoModuleDetailed(repoExContent);
  if (!detailed) return null;
  return {
    moduleName: detailed.moduleName,
    otpApp: detailed.otpApp,
    adapter: detailed.adapter,
  };
}

/**
 * Lexically locates the single unambiguous `config :<otpApp>, <repoModule>, ...`
 * stanza in a Phoenix config file. Handles comments, strings, charlists,
 * heredocs, sigils, and nested `(...)`, `[...]`, `{...}` expressions.
 * Returns `null` if not found or if >1 matching stanza exists.
 *
 * @param {string} configContent
 * @param {string} otpApp
 * @param {string} repoModule
 * @returns {{ start: number, end: number, text: string } | null}
 */
export function findConfigRepoStanza(configContent, otpApp, repoModule) {
  if (typeof configContent !== "string" || !configContent) return null;
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) return null;
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) return null;

  const src = configContent;
  const len = src.length;
  const matches = [];
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let blockDepth = 0;
  let prevCodeToken = "";

  let i = 0;
  while (i < len) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      i += 1;
      continue;
    }

    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      if (ch !== "#") prevCodeToken = "LITERAL";
      i = skipped;
      continue;
    }

    if (ch === "(") {
      paren += 1;
      prevCodeToken = "(";
      i += 1;
      continue;
    }
    if (ch === ")") {
      paren = Math.max(0, paren - 1);
      prevCodeToken = ")";
      i += 1;
      continue;
    }
    if (ch === "[") {
      bracket += 1;
      prevCodeToken = "[";
      i += 1;
      continue;
    }
    if (ch === "]") {
      bracket = Math.max(0, bracket - 1);
      prevCodeToken = "]";
      i += 1;
      continue;
    }
    if (ch === "{") {
      brace += 1;
      prevCodeToken = "{";
      i += 1;
      continue;
    }
    if (ch === "}") {
      brace = Math.max(0, brace - 1);
      prevCodeToken = "}";
      i += 1;
      continue;
    }

    if (src.startsWith("->", i)) {
      prevCodeToken = "->";
      i += 2;
      continue;
    }

    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const prevCh = i > 0 ? src[i - 1] : "";
      let j = i + 1;
      while (j < len && isElixirIdentChar(src[j])) j += 1;
      const word = src.slice(i, j);
      const isKwKey = j < len && src[j] === ":" && src[j + 1] !== ":";

      if (!isKwKey && prevCh !== "." && prevCh !== ":" && prevCh !== "@" && prevCh !== "&") {
        if (word === "do" || word === "fn") {
          blockDepth += 1;
          prevCodeToken = word;
          i = j;
          continue;
        }
        if (word === "end") {
          blockDepth = Math.max(0, blockDepth - 1);
          prevCodeToken = word;
          i = j;
          continue;
        }
        if (
          word === "config" &&
          paren === 0 &&
          bracket === 0 &&
          brace === 0 &&
          blockDepth === 0 &&
          prevCodeToken !== "do:" &&
          prevCodeToken !== "else:" &&
          prevCodeToken !== "->"
        ) {
          const stanzaStart = i;
          let k = j;
          let isParenCall = false;
          if (src[k] === "(") {
            isParenCall = true;
            k = skipElixirWsAndComments(src, k + 1);
          } else {
            k = skipElixirWsAndComments(src, k);
          }

          const appAtom = `:${otpApp}`;
          if (
            src.startsWith(appAtom, k) &&
            !(k + appAtom.length < len && isElixirIdentChar(src[k + appAtom.length]))
          ) {
            k = skipElixirWsAndComments(src, k + appAtom.length);
            if (src[k] === ",") {
              k = skipElixirWsAndComments(src, k + 1);
              if (
                src.startsWith(repoModule, k) &&
                !(
                  k + repoModule.length < len &&
                  (isElixirIdentChar(src[k + repoModule.length]) || src[k + repoModule.length] === ".")
                )
              ) {
                k = skipElixirWsAndComments(src, k + repoModule.length);
                if (src[k] === ",") {
                  if (matches.length >= 1) return null;
                  const argsStart = k + 1;
                  let stanzaEnd = -1;
                  if (isParenCall) {
                    let p = argsStart;
                    let pDepth = 1;
                    while (p < len && pDepth > 0) {
                      const sk = skipElixirNonCode(src, p);
                      if (sk !== -1) {
                        p = sk;
                        continue;
                      }
                      if (src[p] === "(") pDepth += 1;
                      else if (src[p] === ")") pDepth -= 1;
                      p += 1;
                    }
                    if (pDepth === 0) stanzaEnd = p;
                  } else {
                    stanzaEnd = scanUnparenthesizedCallArgsEnd(src, argsStart);
                  }

                  if (stanzaEnd === -1) {
                    return null;
                  }
                  matches.push({
                    start: stanzaStart,
                    end: stanzaEnd,
                    text: src.slice(stanzaStart, stanzaEnd),
                  });
                  prevCodeToken = "STANZA";
                  i = stanzaEnd;
                  continue;
                }
              }
            }
          }
        }
      }

      if (isKwKey) {
        prevCodeToken = `${word}:`;
        i = j + 1;
      } else {
        prevCodeToken = word;
        i = j;
      }
      continue;
    }

    prevCodeToken = ch;
    i += 1;
  }

  if (matches.length !== 1) return null;
  return matches[0];
}

function getStanzaKeywordEntries(stanzaText, otpApp, repoModule) {
  let i = 0;
  // Advance past `config`, optional `(`, `:otpApp`, `,`, `repoModule`, `,`
  if (matchElixirKeywordAt(stanzaText, i, "config")) i += 6;
  let isParen = false;
  if (stanzaText[i] === "(") {
    isParen = true;
    i = skipElixirWsAndComments(stanzaText, i + 1);
  } else {
    i = skipElixirWsAndComments(stanzaText, i);
  }
  const appAtom = `:${otpApp}`;
  if (stanzaText.startsWith(appAtom, i)) i = skipElixirWsAndComments(stanzaText, i + appAtom.length);
  if (stanzaText[i] === ",") i = skipElixirWsAndComments(stanzaText, i + 1);
  if (stanzaText.startsWith(repoModule, i)) i = skipElixirWsAndComments(stanzaText, i + repoModule.length);
  if (stanzaText[i] === ",") i += 1;
  const end = isParen && stanzaText.endsWith(")") ? stanzaText.length - 1 : stanzaText.length;
  return parseTopLevelKeywordEntries(stanzaText, i, end);
}

function isSimpleSystemGetEnvOneArg(exprSrc) {
  const s = String(exprSrc || "").trim();
  const m = /^System\.get_env\s*\(/.exec(s);
  if (!m) return false;
  let pos = skipElixirWsAndComments(s, m[0].length);
  const arg = parseStaticElixirStringAt(s, pos);
  if (!arg) return false;
  pos = skipElixirWsAndComments(s, arg.end);
  if (s[pos] !== ")") return false;
  const rest = skipElixirWsAndComments(s, pos + 1);
  return rest >= s.length;
}

function extractStaticFallbackStringFromExpr(expr) {
  const src = String(expr || "").trim();
  if (!src) return null;

  // Case 1: direct static string literal `"..."`
  if (src[0] === '"') {
    const parsed = parseStaticElixirStringAt(src, 0);
    if (parsed) {
      const rest = skipElixirWsAndComments(src, parsed.end);
      if (rest >= src.length) return parsed.value;
    }
    return null;
  }

  // Case 2: `System.get_env("VAR") || "fallback"` at top-level depth
  let i = 0;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  while (i < src.length) {
    const sk = skipElixirNonCode(src, i);
    if (sk !== -1) {
      i = sk;
      continue;
    }
    const ch = src[i];
    if (ch === "(") paren += 1;
    else if (ch === ")") paren = Math.max(0, paren - 1);
    else if (ch === "[") bracket += 1;
    else if (ch === "]") bracket = Math.max(0, bracket - 1);
    else if (ch === "{") brace += 1;
    else if (ch === "}") brace = Math.max(0, brace - 1);
    else if (paren === 0 && bracket === 0 && brace === 0 && src.startsWith("||", i)) {
      const lhs = src.slice(0, i).trim();
      if (!isSimpleSystemGetEnvOneArg(lhs)) {
        return null;
      }
      const rhsStart = skipElixirWsAndComments(src, i + 2);
      const parsed = parseStaticElixirStringAt(src, rhsStart);
      if (parsed) {
        const rest = skipElixirWsAndComments(src, parsed.end);
        if (rest >= src.length) return parsed.value;
      }
      return null;
    }
    i += 1;
  }

  // Case 3: `System.get_env("VAR", "fallback")`
  const envCallMatch = /^System\.get_env\s*\(/.exec(src);
  if (envCallMatch) {
    let pos = skipElixirWsAndComments(src, envCallMatch[0].length);
    const firstArg = parseStaticElixirStringAt(src, pos);
    if (firstArg) {
      pos = skipElixirWsAndComments(src, firstArg.end);
      if (src[pos] === ",") {
        pos = skipElixirWsAndComments(src, pos + 1);
        const secondArg = parseStaticElixirStringAt(src, pos);
        if (secondArg) {
          pos = skipElixirWsAndComments(src, secondArg.end);
          if (src[pos] === ")") {
            const rest = skipElixirWsAndComments(src, pos + 1);
            if (rest >= src.length) return secondArg.value;
          }
        }
      }
    }
  }

  return null;
}

function stanzaReferencesDbEnvVar(stanzaText) {
  if (typeof stanzaText !== "string" || !stanzaText) return false;
  const len = stanzaText.length;
  let i = 0;
  while (i < len) {
    if (stanzaText[i] === "#") {
      i = skipElixirNonCode(stanzaText, i);
      continue;
    }
    if (stanzaText[i] === '"') {
      const parsed = parseStaticElixirStringAt(stanzaText, i);
      if (parsed) {
        if (parsed.value === "DATABASE_URL" || parsed.value === "PGDATABASE") {
          return true;
        }
        i = parsed.end;
        continue;
      }
      const sk = skipElixirNonCode(stanzaText, i);
      i = sk !== -1 ? sk : i + 1;
      continue;
    }
    const sk = skipElixirNonCode(stanzaText, i);
    if (sk !== -1) {
      i = sk;
      continue;
    }
    if (
      matchElixirKeywordAt(stanzaText, i, "System") &&
      !(i > 0 && (stanzaText[i - 1] === "." || stanzaText[i - 1] === ":"))
    ) {
      let j = skipElixirWsAndComments(stanzaText, i + 6);
      if (stanzaText[j] === ".") {
        j = skipElixirWsAndComments(stanzaText, j + 1);
        if (
          matchElixirKeywordAt(stanzaText, j, "get_env") ||
          matchElixirKeywordAt(stanzaText, j, "fetch_env") ||
          matchElixirKeywordAt(stanzaText, j, "fetch_env!")
        ) {
          return true;
        }
      }
      i += 6;
      continue;
    }
    i += 1;
  }
  return false;
}

/**
 * Inspects a Phoenix config file's Repo stanza for an explicit PostgreSQL
 * `database: "<name>"` or `url: ".../<name>"` (including static `System.get_env`
 * fallbacks, while rejecting non-static expressions and reserved PG system DBs).
 * Returns a validated non-reserved DB name or `null`.
 *
 * @param {string} configContent
 * @param {string} otpApp
 * @param {string} repoModule
 * @returns {string | null}
 */
export function extractPostgresDbNameFromConfig(configContent, otpApp, repoModule) {
  const stanza = findConfigRepoStanza(configContent, otpApp, repoModule);
  if (!stanza) return null;

  const entries = getStanzaKeywordEntries(stanza.text, otpApp, repoModule);

  const dbEntry = entries.find((e) => e.key === "database");
  if (dbEntry) {
    const literal = extractStaticFallbackStringFromExpr(dbEntry.valueText);
    if (isAllowedPostgresDbName(literal)) {
      return validatePostgresDbName(literal);
    }
    return null;
  }

  const urlEntry = entries.find((e) => e.key === "url");
  if (urlEntry) {
    const literalUrl = extractStaticFallbackStringFromExpr(urlEntry.valueText);
    if (literalUrl && /^(?:postgres(?:ql)?|ecto):\/\//i.test(literalUrl)) {
      try {
        const normalized = literalUrl.replace(/^(?:postgres(?:ql)?|ecto):\/\//i, "http://");
        const parsed = new URL(normalized);
        const rawPath = parsed.pathname.replace(/^\/+/, "");
        if (!rawPath || rawPath.includes("/")) return null;
        if (isAllowedPostgresDbName(rawPath)) {
          return validatePostgresDbName(rawPath);
        }
        return null;
      } catch {
        return null;
      }
    }
    return null;
  }

  return null;
}

/**
 * Builds an idiomatic PostgreSQL `config/dev.exs` Repo stanza snippet.
 * Strictly validates `otpApp`, `repoModule`, and `dbName`.
 */
export function buildPostgresDevExsSnippet({
  otpApp = "demo",
  repoModule = "Demo.Repo",
  dbName = "demo_dev",
} = {}) {
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
    throw new Error("Invalid OTP application name");
  }
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) {
    throw new Error("Invalid Ecto Repo module name");
  }
  const safeDbName = validatePostgresDbName(dbName);
  return (
    `config :${otpApp}, ${repoModule},\n` +
    `  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/${safeDbName}",\n` +
    `  pool_size: 5,\n` +
    `  stacktrace: true,\n` +
    `  show_sensitive_data_on_connection_error: true`
  );
}

/**
 * Builds an idiomatic SQLite3 `config/dev.exs` Repo stanza snippet.
 * Strictly validates `otpApp`, `repoModule`, and `defaultDbFile`.
 */
export function buildSqliteDevExsSnippet({
  otpApp = "demo",
  repoModule = "Demo.Repo",
  defaultDbFile = "demo_dev.db",
} = {}) {
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
    throw new Error("Invalid OTP application name");
  }
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) {
    throw new Error("Invalid Ecto Repo module name");
  }
  const safeFile = String(defaultDbFile || "");
  if (
    !SQLITE_DB_FILE_RE.test(safeFile) ||
    safeFile === "." ||
    safeFile === ".." ||
    safeFile.includes("..")
  ) {
    throw new Error("Invalid SQLite database filename");
  }
  return (
    `config :${otpApp}, ${repoModule},\n` +
    `  database: System.get_env("PHX_DB_PATH") || Path.expand("../${safeFile}", __DIR__),\n` +
    `  pool_size: 5,\n` +
    `  stacktrace: true,\n` +
    `  show_sensitive_data_on_connection_error: true`
  );
}

/**
 * Patches `Ecto.Adapters.SQLite3` <-> `Ecto.Adapters.Postgres` inside
 * `use Ecto.Repo` in `repo.ex`.
 *
 * @param {string} repoExContent
 * @param {"postgres" | "sqlite"} targetEngine
 * @returns {{ ok: true, content: string, changed: boolean } | { ok: false, reason: string }}
 */
export function patchRepoExAdapter(repoExContent, targetEngine) {
  if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
    return { ok: false, reason: "Unsupported target database engine" };
  }
  const parsed = parseRepoModuleDetailed(repoExContent);
  if (!parsed) {
    return { ok: false, reason: "Could not locate a valid Ecto.Repo module" };
  }
  if (parsed.adapter !== "sqlite" && parsed.adapter !== "postgres") {
    return { ok: false, reason: "Repo adapter is not SQLite3 or Postgres" };
  }
  if (parsed.adapter === targetEngine) {
    return { ok: true, content: repoExContent, changed: false };
  }
  const nextAdapter =
    targetEngine === "postgres" ? "Ecto.Adapters.Postgres" : "Ecto.Adapters.SQLite3";
  const content =
    repoExContent.slice(0, parsed.adapterStart) +
    nextAdapter +
    repoExContent.slice(parsed.adapterEnd);
  return { ok: true, content, changed: content !== repoExContent };
}

function applyStanzaReplacement(originalContent, stanza, snippet) {
  const eol = originalContent.includes("\r\n") ? "\r\n" : "\n";
  const lineStart = originalContent.lastIndexOf("\n", stanza.start - 1) + 1;
  const linePrefix = originalContent.slice(lineStart, stanza.start);
  const indent = /^[ \t]*$/.test(linePrefix) ? linePrefix : "";
  const indented = snippet
    .split("\n")
    .map((line, idx) => (idx === 0 ? line : `${indent}${line}`))
    .join(eol);
  return originalContent.slice(0, stanza.start) + indented + originalContent.slice(stanza.end);
}

/**
 * Replaces ONLY the matching Repo stanza in `config/dev.exs`, preserving all
 * surrounding lines, comments, and Endpoint/LiveDebugger config untouched.
 */
export function patchDevExsRepoConfig(
  devExsContent,
  { otpApp, repoModule, targetEngine, dbName = "demo_dev", defaultDbFile = null } = {}
) {
  if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
    return { ok: false, reason: "Unsupported target database engine" };
  }
  if (typeof devExsContent !== "string" || !devExsContent) {
    return { ok: false, reason: "config/dev.exs content is empty" };
  }
  const stanza = findConfigRepoStanza(devExsContent, otpApp, repoModule);
  if (!stanza) {
    return { ok: false, reason: "Could not locate an unambiguous Repo stanza in config/dev.exs" };
  }
  let snippet;
  try {
    snippet =
      targetEngine === "postgres"
        ? buildPostgresDevExsSnippet({ otpApp, repoModule, dbName })
        : buildSqliteDevExsSnippet({
            otpApp,
            repoModule,
            defaultDbFile: defaultDbFile || `${otpApp}_dev.db`,
          });
  } catch (err) {
    return { ok: false, reason: err?.message || "Invalid Repo config parameters" };
  }
  const content = applyStanzaReplacement(devExsContent, stanza, snippet);
  return { ok: true, content, changed: content !== devExsContent };
}

function deriveTestDbName(dbName) {
  const valid = validatePostgresDbName(dbName || "demo_dev");
  let base = valid.endsWith("_dev") ? valid.slice(0, -4) : valid;
  if (!base || !/^[a-z]/.test(base)) base = "demo";
  if (base.length + 5 > 63) {
    base = base.slice(0, 58).replace(/_+$/, "") || "demo";
  }
  return validatePostgresDbName(`${base}_test`);
}

function stanzaHasSandboxPool(stanzaText, otpApp, repoModule) {
  const entries = getStanzaKeywordEntries(stanzaText, otpApp, repoModule);
  const poolEntry = entries.find((e) => e.key === "pool");
  return Boolean(poolEntry && poolEntry.valueText.trim() === "Ecto.Adapters.SQL.Sandbox");
}

/**
 * Updates the Repo stanza in `config/test.exs` if present, preserving
 * `pool: Ecto.Adapters.SQL.Sandbox` when configured. If no matching stanza
 * exists, returns `{ ok: true, content: testExsContent, changed: false }`.
 */
export function patchTestExsRepoConfig(
  testExsContent,
  { otpApp, repoModule, targetEngine, dbName = "demo_dev" } = {}
) {
  if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
    return { ok: false, reason: "Unsupported target database engine" };
  }
  if (typeof testExsContent !== "string" || !testExsContent) {
    return { ok: true, content: testExsContent || "", changed: false };
  }
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
    return { ok: false, reason: "Invalid OTP application name" };
  }
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) {
    return { ok: false, reason: "Invalid Ecto Repo module name" };
  }

  const stanza = findConfigRepoStanza(testExsContent, otpApp, repoModule);
  if (!stanza) {
    return { ok: true, content: testExsContent, changed: false };
  }

  const keepSandbox = stanzaHasSandboxPool(stanza.text, otpApp, repoModule);
  let snippet;
  try {
    if (targetEngine === "postgres") {
      const testDbName = deriveTestDbName(dbName);
      const lines = [
        `config :${otpApp}, ${repoModule},`,
        `  url: "postgres://postgres:postgres@127.0.0.1:5432/${testDbName}",`,
        `  pool_size: 5${keepSandbox ? "," : ""}`,
      ];
      if (keepSandbox) lines.push("  pool: Ecto.Adapters.SQL.Sandbox");
      snippet = lines.join("\n");
    } else {
      const lines = [
        `config :${otpApp}, ${repoModule},`,
        `  database: Path.expand("../${otpApp}_test.db", __DIR__),`,
        `  pool_size: 5${keepSandbox ? "," : ""}`,
      ];
      if (keepSandbox) lines.push("  pool: Ecto.Adapters.SQL.Sandbox");
      snippet = lines.join("\n");
    }
  } catch (err) {
    return { ok: false, reason: err?.message || "Invalid test Repo config parameters" };
  }

  const content = applyStanzaReplacement(testExsContent, stanza, snippet);
  return { ok: true, content, changed: content !== testExsContent };
}

function findMixDepsList(src) {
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

    if (kwLen > 0) {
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
        } else if (matchElixirKeywordAt(src, j, "do")) {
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
            if (ch === "[") bDepth += 1;
            else if (ch === "]") {
              bDepth -= 1;
              if (bDepth === 0) {
                return { openBracket, closeBracket: k, items };
              }
            } else if (ch === "(") pDepth += 1;
            else if (ch === ")") pDepth = Math.max(0, pDepth - 1);
            else if (ch === "{") {
              if (bDepth === 1 && pDepth === 0 && cDepth === 0) tupleStart = k;
              cDepth += 1;
            } else if (ch === "}") {
              cDepth = Math.max(0, cDepth - 1);
              if (bDepth === 1 && pDepth === 0 && cDepth === 0 && tupleStart !== -1) {
                const tupleEnd = k + 1;
                let namePos = skipElixirWsAndComments(src, tupleStart + 1);
                let name = null;
                if (src[namePos] === ":" && src[namePos + 1] !== ":") {
                  let nameEnd = namePos + 1;
                  while (nameEnd < tupleEnd && /[A-Za-z0-9_?!-]/.test(src[nameEnd])) nameEnd += 1;
                  const cand = src.slice(namePos + 1, nameEnd);
                  if (MIX_DEP_NAME_RE.test(cand)) name = cand;
                }
                items.push({ start: tupleStart, end: tupleEnd, name });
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
      const insert = `, ${newTuple}`;
      const content =
        mixExsContent.slice(0, ectoItem.end) + insert + mixExsContent.slice(ectoItem.end);
      return { ok: true, content, changed: true };
    }

    const lineStart = mixExsContent.lastIndexOf("\n", ectoItem.start - 1) + 1;
    const indentMatch = /^[ \t]*/.exec(mixExsContent.slice(lineStart, ectoItem.start));
    const indent = indentMatch ? indentMatch[0] : "      ";

    if (hasFollowing) {
      const betweenNext = mixExsContent.slice(ectoItem.end, nextItem.start);
      if (!betweenNext.includes("\n")) {
        // Two or more tuples on the same line: insert inline right after ecto_sql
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

    // ecto_sql is the last entry in deps: stay strictly inside [list.openBracket + 1, list.closeBracket]
    const afterTuple = skipElixirHorizontalWs(mixExsContent, ectoItem.end);
    const rawLineEnd = mixExsContent.indexOf("\n", ectoItem.end);

    // Closing `]` is on the same line as ecto_sql (e.g. `[\n  {:ecto_sql, "~> 3.12"}]`)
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

    let content;
    if (alreadyComma) {
      content =
        mixExsContent.slice(0, insertLinePos) +
        `${eol}${indent}${newTuple}` +
        mixExsContent.slice(insertLinePos);
    } else {
      content =
        mixExsContent.slice(0, ectoItem.end) +
        "," +
        mixExsContent.slice(ectoItem.end, insertLinePos) +
        `${eol}${indent}${newTuple}` +
        mixExsContent.slice(insertLinePos);
    }
    return { ok: true, content, changed: true };
  }

  // No :ecto_sql found: insert right after `[`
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

function patchLegacyBlankHomeLive(content) {
  if (typeof content !== "string" || !content) {
    return { changed: false, content: content || "" };
  }
  const legacyMountRe =
    /def mount\(_params, _session, socket\) do\r?\n([ \t]+)db_status =\r?\n\1  case Ecto\.Adapters\.SQL\.query\(Demo\.Repo, "(?:SELECT sqlite_version\(\)|SELECT version\(\))", \[\]\) do\r?\n\1    \{:ok, %\{rows: \[\[ver \| _\] \| _\]\}\} -> String\.slice\(to_string\(ver\), 0, 48\)\r?\n\1    \{:error, reason\} -> "Error \(" <> inspect\(reason\) <> "\)"\r?\n\1  end\r?\n\r?\n\1\{:ok,\r?\n\1 socket\r?\n\1 \|> assign\(:count, 0\)\r?\n\1 \|> assign\(:db_label, "(?:SQLite3|PostgreSQL 17)"\)\r?\n\1 \|> assign\(:db_status, db_status\)\}\r?\n([ \t]+)end/;

  const match = legacyMountRe.exec(content);
  if (!match) {
    return { changed: false, content };
  }
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const bodyIndent = match[1];
  const endIndent = match[2];
  const replacement = [
    `def mount(_params, _session, socket) do`,
    `${bodyIndent}{db_label, db_probe_query} =`,
    `${bodyIndent}  case Demo.Repo.__adapter__() do`,
    `${bodyIndent}    Ecto.Adapters.Postgres -> {"PostgreSQL 17", "SELECT version()"}`,
    `${bodyIndent}    _ -> {"SQLite3", "SELECT sqlite_version()"}`,
    `${bodyIndent}  end`,
    ``,
    `${bodyIndent}db_status =`,
    `${bodyIndent}  case Ecto.Adapters.SQL.query(Demo.Repo, db_probe_query, []) do`,
    `${bodyIndent}    {:ok, %{rows: [[ver | _] | _]}} -> String.slice(to_string(ver), 0, 48)`,
    `${bodyIndent}    {:error, reason} -> "Error (" <> inspect(reason) <> ")"`,
    `${bodyIndent}  end`,
    ``,
    `${bodyIndent}{:ok,`,
    `${bodyIndent} socket`,
    `${bodyIndent} |> assign(:count, 0)`,
    `${bodyIndent} |> assign(:db_label, db_label)`,
    `${bodyIndent} |> assign(:db_status, db_status)}`,
    `${endIndent}end`,
  ].join(eol);

  const nextContent =
    content.slice(0, match.index) + replacement + content.slice(match.index + match[0].length);
  return { changed: nextContent !== content, content: nextContent };
}

// ============================================================================
// Recursive Safe Drag & Drop File/Folder Collector
// ============================================================================

function readAllDirectoryEntries(dirEntry) {
  return new Promise((resolve, reject) => {
    const reader = dirEntry.createReader();
    const collected = [];
    const readBatch = () => {
      reader.readEntries(
        (batch) => {
          if (!batch || batch.length === 0) {
            resolve(collected);
            return;
          }
          for (const entry of batch) collected.push(entry);
          readBatch();
        },
        (err) => reject(err)
      );
    };
    readBatch();
  });
}

function readEntryFile(fileEntry) {
  return new Promise((resolve, reject) => {
    fileEntry.file(resolve, reject);
  });
}

/**
 * Recursively collects dropped files AND folders from either a raw DragEvent
 * `DataTransfer` OR a pre-captured snapshot `{ rootEntries, fallbackFiles }`
 * extracted synchronously during the `drop` event before any `await`.
 * Skips junk directories (`.git`, `_build`, `deps`, `node_modules`, `.elixir_ls`)
 * and enforces file count & total byte caps.
 *
 * @param {DataTransfer | { rootEntries?: Array<any>, fallbackFiles?: Array<File> }} input
 * @param {{ maxFiles?: number, maxTotalBytes?: number }} [options]
 * @returns {Promise<{
 *   files: Array<{ relPath: string, bytes: Uint8Array, size: number }>,
 *   skipped: number,
 *   totalBytes: number,
 * }>}
 */
export async function collectDroppedEntries(
  input,
  { maxFiles = 250, maxTotalBytes = 32 * 1024 * 1024 } = {}
) {
  const files = [];
  let skipped = 0;
  let totalBytes = 0;

  if (!input) {
    return { files, skipped, totalBytes };
  }

  // IMPORTANT: Support both a pre-captured snapshot `{ rootEntries, fallbackFiles }`
  // AND raw `DataTransfer` (captured synchronously before any `await`, because
  // browsers clear DataTransfer items after event dispatch!).
  const rootEntries = [];
  const fallbackFiles = [];
  const isPreCaptured =
    typeof input === "object" &&
    (Array.isArray(input.rootEntries) || Array.isArray(input.fallbackFiles));

  if (isPreCaptured) {
    if (Array.isArray(input.rootEntries)) {
      for (const entry of input.rootEntries) {
        if (entry) rootEntries.push(entry);
      }
    }
    if (Array.isArray(input.fallbackFiles)) {
      for (const f of input.fallbackFiles) {
        if (f) fallbackFiles.push(f);
      }
    }
  } else if (input.items && input.items.length > 0) {
    for (let i = 0; i < input.items.length; i += 1) {
      const item = input.items[i];
      if (!item || (item.kind && item.kind !== "file")) continue;
      if (typeof item.webkitGetAsEntry === "function") {
        const entry = item.webkitGetAsEntry();
        if (entry) {
          rootEntries.push(entry);
          continue;
        }
      }
      if (typeof item.getAsFile === "function") {
        const f = item.getAsFile();
        if (f) fallbackFiles.push(f);
      }
    }
  } else if (input.files && input.files.length > 0) {
    for (let i = 0; i < input.files.length; i += 1) {
      const f = input.files[i];
      if (f) fallbackFiles.push(f);
    }
  }

  async function addFile(rawRelPath, fileObj) {
    const check = validateRelativeUploadPath(rawRelPath);
    if (!check.ok) {
      skipped += 1;
      return;
    }

    if (files.length + 1 > maxFiles) {
      throw new Error(`Upload limit exceeded (maximum ${maxFiles} files allowed per drop)`);
    }

    const declaredSize = Number(fileObj?.size || 0);
    if (totalBytes + declaredSize > maxTotalBytes) {
      const mb = Math.round((maxTotalBytes / (1024 * 1024)) * 10) / 10;
      throw new Error(`Upload size limit exceeded (maximum ${mb} MiB allowed per drop)`);
    }

    const buf = await fileObj.arrayBuffer();
    const bytes = new Uint8Array(buf);
    if (totalBytes + bytes.byteLength > maxTotalBytes) {
      const mb = Math.round((maxTotalBytes / (1024 * 1024)) * 10) / 10;
      throw new Error(`Upload size limit exceeded (maximum ${mb} MiB allowed per drop)`);
    }

    totalBytes += bytes.byteLength;
    files.push({
      relPath: check.path,
      bytes,
      size: bytes.byteLength,
    });
  }

  async function walkEntry(entry, prefix) {
    if (!entry) return;
    const name = String(entry.name || "");
    if (!name || name === "." || name === "..") {
      skipped += 1;
      return;
    }

    if (entry.isDirectory) {
      if (IGNORED_UPLOAD_DIRS.has(name)) {
        skipped += 1;
        return;
      }
      const nextPrefix = prefix ? `${prefix}/${name}` : name;
      const children = await readAllDirectoryEntries(entry);
      for (const child of children) {
        await walkEntry(child, nextPrefix);
      }
      return;
    }

    if (entry.isFile) {
      const relPath = prefix ? `${prefix}/${name}` : name;
      const lowerName = name.toLowerCase();
      if (
        name === ".DS_Store" ||
        /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(lowerName) ||
        /\.(?:db-wal|db-shm|db-journal)$/.test(lowerName)
      ) {
        skipped += 1;
        return;
      }
      const fileObj = await readEntryFile(entry);
      await addFile(relPath, fileObj);
    }
  }

  for (const entry of rootEntries) {
    await walkEntry(entry, "");
  }

  for (const fileObj of fallbackFiles) {
    const rawPath = String(fileObj.webkitRelativePath || fileObj.name || "");
    await addFile(rawPath, fileObj);
  }

  files.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return { files, skipped, totalBytes };
}

// ============================================================================
// Shell & Encoding Utilities
// ============================================================================

function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

function isSyncExcludedRelPath(relPath) {
  const clean = String(relPath || "").replace(/^\/+/, "");
  if (!clean) return true;
  const segments = clean.split("/");
  for (const seg of segments) {
    if (SYNC_EXCLUDED_DIRS.has(seg)) return true;
  }
  const leaf = segments[segments.length - 1];
  if (leaf === ".phx_project.json" || leaf === ".seed_complete" || leaf === ".DS_Store") return true;
  if (/\.(?:db|db-wal|db-shm|db-journal)$/i.test(leaf)) return true;
  if (leaf.includes(".phx_tmp.")) return true;
  return false;
}

function escapeElixirString(value) {
  const str = String(value ?? "");
  let out = '"';
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += str[i] + str[i + 1];
        i += 1;
      } else {
        out += "\\u{FFFD}";
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      out += "\\u{FFFD}";
      continue;
    }
    if (code === 0x5c) out += "\\\\";
    else if (code === 0x22) out += '\\"';
    else if (code === 0x23) out += "\\#";
    else if (code === 0x0a) out += "\\n";
    else if (code === 0x0d) out += "\\r";
    else if (code === 0x09) out += "\\t";
    else if (code < 0x20 || code === 0x7f) {
      out += `\\u{${code.toString(16).toUpperCase().padStart(4, "0")}}`;
    } else {
      out += str[i];
    }
  }
  out += '"';
  return out;
}

function parseMcpHttpBodyLite(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    const json = JSON.parse(trimmed);
    if (json.error) {
      const msg =
        typeof json.error === "object" && json.error.message
          ? json.error.message
          : JSON.stringify(json.error);
      const err = new Error(msg);
      err.rpcError = json.error;
      throw err;
    }
    return json.result;
  }
  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("data:"));
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const payload = lines[i].slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    try {
      const json = JSON.parse(payload);
      if (json.error) {
        const msg =
          typeof json.error === "object" && json.error.message
            ? json.error.message
            : JSON.stringify(json.error);
        const err = new Error(msg);
        err.rpcError = json.error;
        throw err;
      }
      return "result" in json ? json.result : json;
    } catch (e) {
      if (e && e.rpcError) throw e;
    }
  }
  return null;
}

function tryParseJsonLoose(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  try {
    const first = JSON.parse(trimmed);
    if (typeof first === "string") {
      try {
        return JSON.parse(first);
      } catch {
        return first;
      }
    }
    return first;
  } catch {
    const match = /\{[\s\S]*\}/.exec(trimmed);
    if (match) {
      try {
        return JSON.parse(match[0]);
      } catch {
        return null;
      }
    }
    return null;
  }
}

function parseMcpEvalResultLite(toolRes) {
  if (toolRes === null || toolRes === undefined) return null;
  const res =
    typeof toolRes === "object" && "jsonrpc" in toolRes && "result" in toolRes
      ? toolRes.result
      : toolRes;
  let rawText;
  if (typeof res === "string") {
    rawText = res;
  } else if (Array.isArray(res?.content)) {
    rawText = res.content
      .filter((p) => p && typeof p.text === "string")
      .map((p) => p.text)
      .join("\n");
  } else if (res && typeof res === "object" && "ok" in res) {
    return res;
  } else {
    rawText = JSON.stringify(res);
  }
  const parsed = tryParseJsonLoose(rawText);
  if (parsed && typeof parsed === "object") {
    if (parsed.success === false) {
      return { ok: false, error: parsed.error || parsed.stderr || "Elixir execution failed" };
    }
    if ("result" in parsed) {
      let inner = parsed.result;
      if (typeof inner === "string") {
        const decoded = tryParseJsonLoose(inner);
        if (decoded && typeof decoded === "object") inner = decoded;
      }
      if (res?.isError) {
        return { ok: false, error: typeof inner === "string" ? inner : inner?.error || rawText };
      }
      return inner;
    }
    if (res?.isError && parsed.ok !== false) {
      return { ok: false, error: parsed.error || rawText };
    }
    return parsed;
  }
  if (res?.isError) return { ok: false, error: rawText || "Elixir execution failed" };
  return null;
}

// Shared POSIX-sh exclusion filter + cached-root realpath containment + symlink rejection
// + safe file-to-directory replacement under `set -e` + deterministic Mix SHA helper.
export const WORKSPACE_SYNC_HELPERS_SH = `
is_excluded_rel() {
  _ex_rel="$1"
  case "$_ex_rel" in
    ""|"."|"/"*|*"/"|*"/.."|"../"*|*"/../"*|".."|*"/."|"./"*|*"/./"*|*"//"*|*"\\\\"* ) return 0 ;;
  esac
  case "/$_ex_rel/" in
    *"/_build/"*|*"/deps/"*|*"/.git/"*|*"/.expert/"*|*"/.elixir_ls/"*|*"/node_modules/"*|*"/mnt/"*|*"/.opfs_deps/"*|*"/.opfs_build/"*) return 0 ;;
  esac
  _ex_leaf="\${_ex_rel##*/}"
  case "$_ex_leaf" in
    *.db|*.db-wal|*.db-shm|*.db-journal|.phx_project.json|.seed_complete|.DS_Store|*.phx_tmp.*) return 0 ;;
  esac
  return 1
}

_SC_CACHE_K1=""
_SC_CACHE_V1=""
_SC_CACHE_K2=""
_SC_CACHE_V2=""
_SC_CACHE_K3=""
_SC_CACHE_V3=""

resolve_root_realpath() {
  _rr_root="\${1%/}"
  [ -n "$_rr_root" ] || return 1
  if [ -n "$_SC_CACHE_K1" ] && [ "$_rr_root" = "$_SC_CACHE_K1" ]; then
    _SC_REAL_ROOT="$_SC_CACHE_V1"
    return 0
  fi
  if [ -n "$_SC_CACHE_K2" ] && [ "$_rr_root" = "$_SC_CACHE_K2" ]; then
    _SC_REAL_ROOT="$_SC_CACHE_V2"
    return 0
  fi
  if [ -n "$_SC_CACHE_K3" ] && [ "$_rr_root" = "$_SC_CACHE_K3" ]; then
    _SC_REAL_ROOT="$_SC_CACHE_V3"
    return 0
  fi
  _SC_REAL_ROOT="$(realpath -m -- "$_rr_root" 2>/dev/null)" || return 1
  [ -n "$_SC_REAL_ROOT" ] || return 1
  if [ -z "$_SC_CACHE_K1" ]; then
    _SC_CACHE_K1="$_rr_root"
    _SC_CACHE_V1="$_SC_REAL_ROOT"
  elif [ -z "$_SC_CACHE_K2" ]; then
    _SC_CACHE_K2="$_rr_root"
    _SC_CACHE_V2="$_SC_REAL_ROOT"
  else
    _SC_CACHE_K3="$_rr_root"
    _SC_CACHE_V3="$_SC_REAL_ROOT"
  fi
  return 0
}

is_safe_contained_path() {
  _sc_root="\${1%/}"
  _sc_rel="$2"
  [ -n "$_sc_root" ] || return 1
  if [ -L "$_sc_root" ]; then return 1; fi
  case "$_sc_rel" in
    ""|"."|"/"*|*"/"|*"/.."|"../"*|*"/../"*|".."|*"/."|"./"*|*"/./"*|*"//"*|*"\\\\"* ) return 1 ;;
  esac
  resolve_root_realpath "$_sc_root" || return 1
  _sc_cur="$_sc_root"
  _sc_rem="$_sc_rel"
  while [ -n "$_sc_rem" ]; do
    case "$_sc_rem" in
      */*)
        _sc_seg="\${_sc_rem%%/*}"
        _sc_rem="\${_sc_rem#*/}"
        ;;
      *)
        _sc_seg="$_sc_rem"
        _sc_rem=""
        ;;
    esac
    [ -n "$_sc_seg" ] || return 1
    [ "$_sc_seg" != "." ] && [ "$_sc_seg" != ".." ] || return 1
    _sc_cur="$_sc_cur/$_sc_seg"
    if [ -L "$_sc_cur" ]; then
      return 1
    fi
  done
  case "$_SC_REAL_ROOT/$_sc_rel" in
    "$_SC_REAL_ROOT"/*) return 0 ;;
    *) return 1 ;;
  esac
}

ensure_dir_replacing_files() {
  _ed_root="\${1%/}"
  _ed_rel="$2"
  if [ -z "$_ed_rel" ] || [ "$_ed_rel" = "." ]; then
    return 0
  fi
  if is_excluded_rel "$_ed_rel"; then return 1; fi
  if ! is_safe_contained_path "$_ed_root" "$_ed_rel"; then return 1; fi
  if [ -d "$_ed_root/$_ed_rel" ] && [ ! -L "$_ed_root/$_ed_rel" ]; then
    return 0
  fi
  _ed_cur="$_ed_root"
  _ed_rem="$_ed_rel"
  while [ -n "$_ed_rem" ]; do
    case "$_ed_rem" in
      */*)
        _ed_seg="\${_ed_rem%%/*}"
        _ed_rem="\${_ed_rem#*/}"
        ;;
      *)
        _ed_seg="$_ed_rem"
        _ed_rem=""
        ;;
    esac
    [ -n "$_ed_seg" ] || return 1
    [ "$_ed_seg" != "." ] && [ "$_ed_seg" != ".." ] || return 1
    _ed_cur="$_ed_cur/$_ed_seg"
    if [ -e "$_ed_cur" ] || [ -L "$_ed_cur" ]; then
      if [ ! -d "$_ed_cur" ] || [ -L "$_ed_cur" ]; then
        rm -f -- "$_ed_cur"
      fi
    fi
    if [ ! -d "$_ed_cur" ]; then
      mkdir -p -- "$_ed_cur"
    fi
  done
  return 0
}

list_project_files() {
  _lf_base="$1"
  (
    cd "$_lf_base" || exit 1
    find -P . \\
      \\( -name "_build" -o -name "deps" -o -name ".git" -o -name ".expert" -o -name ".elixir_ls" -o -name "node_modules" -o -name "mnt" -o -name ".opfs_deps" -o -name ".opfs_build" \\) -prune \\
      -o \\( -type f ! -name "*.db" ! -name "*.db-wal" ! -name "*.db-shm" ! -name "*.db-journal" ! -name ".phx_project.json" ! -name ".seed_complete" ! -name ".DS_Store" ! -name "*.phx_tmp.*" -print \\)
  )
}

list_project_dirs() {
  _ld_base="$1"
  (
    cd "$_ld_base" || exit 1
    find -P . -mindepth 1 \\
      \\( -name "_build" -o -name "deps" -o -name ".git" -o -name ".expert" -o -name ".elixir_ls" -o -name "node_modules" -o -name "mnt" -o -name ".opfs_deps" -o -name ".opfs_build" \\) -prune \\
      -o \\( -type d -print \\)
  )
}

list_project_dirs_depth() {
  list_project_dirs "$1" | LC_ALL=C sort -r
}

copy_file_atomic_safe() {
  _cp_src_root="$1"
  _cp_dst_root="$2"
  _cp_rel="$3"
  if is_excluded_rel "$_cp_rel"; then return 1; fi
  if ! is_safe_contained_path "$_cp_src_root" "$_cp_rel"; then return 1; fi
  if ! is_safe_contained_path "$_cp_dst_root" "$_cp_rel"; then return 1; fi
  _cp_src="$_cp_src_root/$_cp_rel"
  _cp_dst="$_cp_dst_root/$_cp_rel"
  if [ ! -e "$_cp_src" ] && [ ! -L "$_cp_src" ]; then return 0; fi
  [ -f "$_cp_src" ] && [ ! -L "$_cp_src" ] || return 1
  if [ -L "$_cp_dst" ]; then return 1; fi
  if [ -d "$_cp_dst" ]; then rm -rf -- "$_cp_dst"; fi
  case "$_cp_rel" in
    */*)
      ensure_dir_replacing_files "$_cp_dst_root" "\${_cp_rel%/*}" || return 1
      ;;
  esac
  _cp_tmp="$_cp_dst.phx_tmp.$$"
  if [ -L "$_cp_tmp" ] || [ ! -d "$_cp_tmp" ]; then
    rm -f -- "$_cp_tmp" || return 1
  else
    return 1
  fi
  if ! cp -- "$_cp_src" "$_cp_tmp"; then
    rm -f -- "$_cp_tmp"
    if [ ! -e "$_cp_src" ] && [ ! -L "$_cp_src" ]; then return 0; fi
    return 1
  fi
  if ! mv -f -- "$_cp_tmp" "$_cp_dst"; then
    rm -f -- "$_cp_tmp"
    return 1
  fi
}

compute_mix_sha() {
  _cms_dir="$1"
  [ -f "$_cms_dir/mix.exs" ] && [ ! -L "$_cms_dir/mix.exs" ] || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    (
      cd "$_cms_dir" || exit 1
      if [ -f mix.lock ] && [ ! -L mix.lock ]; then
        sha256sum -- mix.exs mix.lock
      else
        sha256sum -- mix.exs
      fi
    ) | sha256sum | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    (
      cd "$_cms_dir" || exit 1
      if [ -f mix.lock ] && [ ! -L mix.lock ]; then
        shasum -a 256 -- mix.exs mix.lock
      else
        shasum -a 256 -- mix.exs
      fi
    ) | shasum -a 256 | cut -d' ' -f1
  else
    return 1
  fi
}

compute_app_src_sha() {
  _cas_dir="$1"
  _cas_engine="\${2:-sqlite}"
  [ -d "$_cas_dir" ] && [ ! -L "$_cas_dir" ] || return 1
  [ -f "$_cas_dir/mix.exs" ] && [ ! -L "$_cas_dir/mix.exs" ] || return 1
  _cas_hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -- "$1"
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 -- "$1"
    else
      return 1
    fi
  }
  _cas_tmp="$(umask 077 && mktemp /tmp/phx_app_sha.XXXXXX)" || return 1
  _cas_has_z=0
  if printf '' | LC_ALL=C sort -z >/dev/null 2>&1; then
    _cas_has_z=1
  fi
  _cas_rc=0
  (
    set -e
    cd "$_cas_dir"
    printf 'engine=%s\\n' "$_cas_engine"
    for _rt_f in /opt/livemd/elixir/lib/elixir/ebin/elixir.app /opt/livemd/erlang/releases/start_erl.data; do
      if [ -f "$_rt_f" ] && [ ! -L "$_rt_f" ]; then
        _cas_hash_file "$_rt_f"
      fi
    done
    if [ -f /opt/phx/app/mix.lock ] && [ ! -L /opt/phx/app/mix.lock ]; then
      _cas_hash_file /opt/phx/app/mix.lock
    elif [ -f /opt/phx/app/mix.exs ] && [ ! -L /opt/phx/app/mix.exs ]; then
      _cas_hash_file /opt/phx/app/mix.exs
    fi
    for _f in mix.exs mix.lock; do
      if [ -f "$_f" ] && [ ! -L "$_f" ]; then
        _cas_hash_file "$_f"
      fi
    done
    for _root in config lib; do
      if [ -d "$_root" ] && [ ! -L "$_root" ]; then
        if [ "$_cas_has_z" = "1" ]; then
          if command -v sha256sum >/dev/null 2>&1; then
            find -P "$_root" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" -o -name "*.eex" -o -name "*.leex" -o -name "*.erl" -o -name "*.hrl" \\) -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --
          else
            find -P "$_root" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" -o -name "*.eex" -o -name "*.leex" -o -name "*.erl" -o -name "*.hrl" \\) -print0 | LC_ALL=C sort -z | xargs -0 -r shasum -a 256 --
          fi
        else
          find -P "$_root" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" -o -name "*.eex" -o -name "*.leex" -o -name "*.erl" -o -name "*.hrl" \\) | LC_ALL=C sort | while IFS= read -r _p; do
            [ -f "$_p" ] && [ ! -L "$_p" ] && _cas_hash_file "$_p"
          done
        fi
      fi
    done
  ) > "$_cas_tmp" || _cas_rc=$?
  if [ "$_cas_rc" -ne 0 ] || [ ! -s "$_cas_tmp" ]; then
    rm -f -- "$_cas_tmp"
    return 1
  fi
  _cas_out="$(_cas_hash_file "$_cas_tmp" | cut -d' ' -f1)" || { rm -f -- "$_cas_tmp"; return 1; }
  rm -f -- "$_cas_tmp"
  [ -n "$_cas_out" ] || return 1
  printf '%s\\n' "$_cas_out"
}
`;

function encodeBytesBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < arr.length; i += CHUNK) {
    bin += String.fromCharCode(...arr.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

function encodeUtf8Base64(text) {
  return encodeBytesBase64(new TextEncoder().encode(String(text)));
}

function decodeBase64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  if (!clean) return new Uint8Array(0);
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function drainReadableBytes(stream) {
  if (!stream || typeof stream.getReader !== "function") return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        const copy = value instanceof Uint8Array ? value.slice() : new Uint8Array(value);
        chunks.push(copy);
        total += copy.byteLength;
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

async function drainReadableText(stream, onChunk) {
  if (!stream || typeof stream.getReader !== "function") return "";
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let full = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value !== undefined && value !== null) {
        const chunk =
          typeof value === "string" ? value : decoder.decode(value, { stream: true });
        if (chunk) {
          full += chunk;
          if (typeof onChunk === "function") {
            try {
              onChunk(chunk);
            } catch {}
          }
        }
      }
    }
    const tail = decoder.decode();
    if (tail) {
      full += tail;
      if (typeof onChunk === "function") {
        try {
          onChunk(tail);
        } catch {}
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
  return full;
}

// ============================================================================
// Inline Blank Phoenix LiveView Template Generators (SQLite & PostgreSQL 17)
// ============================================================================

function buildBlankMixExs({ dbEngine }) {
  const dbDep =
    dbEngine === "postgres"
      ? `      {:postgrex, ">= 0.0.0"},`
      : `      {:ecto_sqlite3, "~> 0.27.0"},`;

  return `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [
      app: :demo,
      version: "0.1.0",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      aliases: aliases(),
      deps: deps(),
      listeners: [Phoenix.CodeReloader]
    ]
  end

  def application do
    [
      mod: {Demo.Application, []},
      extra_applications: [:logger, :runtime_tools]
    ]
  end

  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:phoenix_ecto, "~> 4.5"},
      {:ecto_sql, "~> 3.12"},
${dbDep}
      {:phoenix_html, "~> 4.2"},
      {:phoenix_live_reload, "~> 1.5", only: :dev},
      {:phoenix_live_view, "~> 1.2.0"},
      {:bandit, "~> 1.5"},
      {:jason, "~> 1.4"},
      {:live_debugger, "~> 1.0", only: :dev},
      {:tidewave, "~> 0.9", only: :dev},
      {:req_llm, "~> 1.33"}
    ]
  end

  defp aliases do
    [
      setup: ["deps.get", "ecto.setup"],
      "ecto.setup": ["ecto.create", "ecto.migrate"],
      "ecto.reset": ["ecto.drop", "ecto.setup"]
    ]
  end
end
`;
}

export function buildBlankDevExs({ dbEngine, dbName }) {
  const safeDbName = dbEngine === "postgres" ? validatePostgresDbName(dbName) : dbName;
  const repoBlock =
    dbEngine === "postgres"
      ? buildPostgresDevExsSnippet({ otpApp: "demo", repoModule: "Demo.Repo", dbName: safeDbName })
      : buildSqliteDevExsSnippet({ otpApp: "demo", repoModule: "Demo.Repo", defaultDbFile: "demo_dev.db" });

  return `import Config

${repoBlock}

config :demo, DemoWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4000],
  check_origin: false,
  code_reloader: true,
  debug_errors: true,
  secret_key_base:
    System.get_env("PHX_SECRET_KEY_BASE") ||
      "phx_browser_poc_dev_secret_key_base_0123456789abcdef0123456789abcdef",
  watchers: [],
  live_reload: [
    dirs: ["lib", "priv/static"],
    patterns: [
      ~r"priv/static/(?!uploads/).*(js|css|png|jpeg|jpg|gif|svg)$",
      ~r"lib/demo_web/(?:controllers|live|components|router)/?.*\\.(ex|heex)$"
    ]
  ]

config :phoenix, :stacktrace_depth, 20
config :phoenix, :plug_init_mode, :runtime

config :phoenix_live_view,
  debug_heex_annotations: true,
  debug_attributes: true,
  enable_expensive_runtime_checks: true

config :live_debugger,
  ip: {127, 0, 0, 1},
  port: 4007,
  secret_key_base: "live_debugger_browser_poc_secret_key_base_0123456789abcdef0123456789",
  signing_salt: "ld_poc_salt",
  browser_features?: false,
  update_checks?: false,
  api_module: Demo.FastLiveDebuggerModuleAPI,
  tracer_max_heap_size: 0.25,
  trace_handler_max_heap_size: 0.25
`;
}

function buildBlankRepoEx({ dbEngine }) {
  const adapter =
    dbEngine === "postgres" ? "Ecto.Adapters.Postgres" : "Ecto.Adapters.SQLite3";
  return `defmodule Demo.Repo do
  use Ecto.Repo,
    otp_app: :demo,
    adapter: ${adapter}
end
`;
}

function buildBlankApplicationEx() {
  return `defmodule Demo.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children = [
      Demo.Repo,
      {Phoenix.PubSub, name: Demo.PubSub},
      DemoWeb.Endpoint
    ]

    opts = [strategy: :one_for_one, name: Demo.Supervisor]
    Supervisor.start_link(children, opts)
  end

  @impl true
  def config_change(changed, _new, removed) do
    DemoWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
`;
}

export function buildBlankRootHeex(projectName) {
  const safeTitle = String(projectName || "phx.page App").replace(/[<>&"{}]/g, "");
  return `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="csrf-token" content={get_csrf_token()} />
    <title>${safeTitle}</title>
    <script src="/assets/tailwind.js"></script>
    <script defer src="/assets/phoenix.min.js"></script>
    <script defer src="/assets/phoenix_live_view.min.js"></script>
    <script defer src="/assets/app.js"></script>
  </head>
  <body class="bg-[#08080b] text-zinc-100 antialiased min-h-screen selection:bg-sky-500/25 selection:text-sky-100">
    {@inner_content}
  </body>
</html>
`;
}

export function buildBlankHomeLiveEx({ dbEngine, projectName } = {}) {
  const safeTitle = String(projectName || "Blank LiveView App").replace(/["\\#{}<>]/g, "");
  void dbEngine;

  return `defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  @impl true
  def mount(_params, _session, socket) do
    {db_label, db_probe_query} =
      case Demo.Repo.__adapter__() do
        Ecto.Adapters.Postgres -> {"PostgreSQL 17", "SELECT version()"}
        _ -> {"SQLite3", "SELECT sqlite_version()"}
      end

    db_status =
      case Ecto.Adapters.SQL.query(Demo.Repo, db_probe_query, []) do
        {:ok, %{rows: [[ver | _] | _]}} -> String.slice(to_string(ver), 0, 48)
        {:error, reason} -> "Error (" <> inspect(reason) <> ")"
      end

    {:ok,
     socket
     |> assign(:count, 0)
     |> assign(:db_label, db_label)
     |> assign(:db_status, db_status)}
  end

  @impl true
  def handle_event("inc", _params, socket) do
    {:noreply, update(socket, :count, &(&1 + 1))}
  end

  @impl true
  def handle_event("reset", _params, socket) do
    {:noreply, assign(socket, :count, 0)}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <header class="flex items-center justify-between border-b border-white/[0.08] pb-5">
        <div>
          <h1 class="text-2xl font-semibold tracking-tight text-zinc-100">${safeTitle}</h1>
          <p class="mt-1 text-sm text-zinc-400">
            Edit <code class="text-sky-400">lib/demo_web/live/home_live.ex</code> and save to live-reload.
          </p>
        </div>
        <span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
          {@db_label}
        </span>
      </header>

      <section class="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6 space-y-4">
        <div class="flex items-center justify-between">
          <div>
            <div class="text-xs uppercase tracking-wider text-zinc-500">LiveView Counter</div>
            <div class="mt-1 text-3xl font-semibold tabular-nums text-zinc-100">{@count}</div>
          </div>
          <div class="flex items-center gap-2">
            <button
              phx-click="inc"
              class="rounded-lg bg-sky-500 px-4 py-2 text-sm font-medium text-zinc-950 hover:bg-sky-400 transition"
            >
              Increment
            </button>
            <button
              phx-click="reset"
              class="rounded-lg border border-white/[0.1] px-3 py-2 text-sm text-zinc-300 hover:bg-white/[0.05] transition"
            >
              Reset
            </button>
          </div>
        </div>
        <div class="border-t border-white/[0.06] pt-3 text-xs text-zinc-500 font-mono truncate">
          DB {@db_status}
        </div>
      </section>
    </div>
    """
  end
end
`;
}

// ============================================================================
// Main Controller Factory
// ============================================================================

/**
 * Creates the OPFS workspace persistence, database lifecycle, template switching,
 * and Phoenix server restart controller.
 *
 * @param {{
 *   execInVm: (cmd: string) => Promise<{ code: number, stdout: string, stderr: string }>,
 *   spawnInVm?: (file: string, args: string[], opts?: any) => Promise<any>,
 *   readFileBytes?: (relPath: string, opts?: any) => Promise<Uint8Array>,
 *   fetchInVm?: (url: string, init?: any) => Promise<any>,
 *   fetchImpl?: typeof fetch | null,
 *   isStale?: (() => boolean) | null,
 *   isDataDiskPersistent?: (() => boolean) | boolean,
 *   mcpEndpoint?: string,
 *   logVm?: (msg: string) => void,
 *   onDbChange?: (info: any) => void,
 *   onServerState?: (state: string, detail?: string) => void,
 * }} options
 */
export function createWorkspaceDbController({
  execInVm,
  spawnInVm = null,
  readFileBytes = null,
  fetchInVm = null,
  fetchImpl = null,
  isStale = null,
  isDataDiskPersistent = () => true,
  mcpEndpoint = DEFAULT_MCP_ENDPOINT,
  sessionSecretKeyBase = "",
  prebootDbEngine = "sqlite",
  logVm = null,
  onDbChange = null,
  onServerState = null,
} = {}) {
  if (typeof execInVm !== "function") {
    throw new Error("createWorkspaceDbController requires execInVm");
  }

  const bootedEngine = prebootDbEngine === "postgres" ? "postgres" : "sqlite";

  const DEFAULT_SNAPSHOT_SECRET_KEY_BASE =
    "phx_browser_poc_dev_secret_key_base_0123456789abcdef0123456789abcdef";
  const SAFE_SESSION_SECRET_RE = /^[A-Za-z0-9_-]{64,256}$/;
  const SAFE_ENTROPY_B64_RE = /^[A-Za-z0-9+/=]{32,256}$/;
  let activeSessionSecretKeyBase =
    typeof sessionSecretKeyBase === "string" && SAFE_SESSION_SECRET_RE.test(sessionSecretKeyBase)
      ? sessionSecretKeyBase
      : "";

  function checkDataDiskPersistent() {
    if (typeof isDataDiskPersistent === "function") {
      try {
        return Boolean(isDataDiskPersistent());
      } catch {
        return false;
      }
    }
    return Boolean(isDataDiskPersistent);
  }

  let activeProject = {
    ...DEFAULT_PROJECT,
    dbDeleted: false,
    customDbName: null,
    savedPgDbName: null,
    preferredClusterId: null,
  };
  let workspaceInitOk = false;
  let opfsMounted = checkDataDiskPersistent();
  let manualPostgresMode = false;
  let remoteClusterPg = null; // In-memory only: { host: "127.0.0.1", port: 15432, dbName, providerNodeId, providerRole }
  let clusterCustomEnv = {}; // Strictly sanitized per-slot app env vars from control plane
  let clusterEffectiveSlot = ""; // Trusted runtime deployment slot ("blue" | "green" | "canary" | "")
  let preRemotePgBackup = null; // Original local workspace files/meta before attaching remote cluster PG
  let pendingSyncTimer = null;
  let pendingSyncPaths = new Set();
  let pendingFullSync = false;
  let inFlightSync = null;
  let syncRetryCount = 0;
  let opQueue = Promise.resolve();
  let disposed = false;
  let mcpReqSeq = 1;
  let mcpSessionId = null;
  let mcpInitialized = false;

  function trackInFlightSync(promise) {
    inFlightSync = promise;
    const clear = () => {
      if (inFlightSync === promise) {
        inFlightSync = null;
      }
    };
    promise.then(clear, clear);
    return promise;
  }

  function hasPendingSync() {
    return Boolean(
      pendingSyncTimer !== null ||
        pendingFullSync ||
        pendingSyncPaths.size > 0 ||
        inFlightSync !== null
    );
  }

  function isWorkspaceInitOk() {
    return workspaceInitOk;
  }

  function isOpfsMounted() {
    return opfsMounted;
  }

  function isControllerDisposed() {
    if (disposed) return true;
    if (typeof isStale === "function") {
      try {
        if (isStale()) return true;
      } catch {
        return true;
      }
    }
    return false;
  }

  function assertNotDisposed(opName = "operation") {
    if (isControllerDisposed()) {
      const err = new Error(`Workspace controller disposed during ${opName}`);
      err.code = "WORKSPACE_DISPOSED";
      throw err;
    }
  }

  function runExclusive(opName, fn) {
    const task = async () => {
      assertNotDisposed(opName);
      return fn();
    };
    const next = opQueue.then(task, task);
    opQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  async function runExec(cmd, opName = "execInVm") {
    assertNotDisposed(opName);
    const res = await execInVm(cmd);
    assertNotDisposed(opName);
    return res;
  }

  async function runSpawn(file, args, opts, opName = "spawnInVm") {
    assertNotDisposed(opName);
    if (typeof spawnInVm !== "function") {
      throw new Error("spawnInVm is not configured");
    }
    const proc = await spawnInVm(file, args, opts);
    assertNotDisposed(opName);
    return proc;
  }

  async function runFetchInVm(url, init, opName = "fetchInVm") {
    assertNotDisposed(opName);
    if (typeof fetchInVm !== "function") {
      throw new Error("fetchInVm is not configured");
    }
    const res = init !== undefined ? await fetchInVm(url, init) : await fetchInVm(url);
    assertNotDisposed(opName);
    return res;
  }

  function log(msg) {
    if (typeof logVm === "function") {
      try {
        logVm(msg);
      } catch {}
    }
  }

  function emitServerState(state, detail = "", meta = null) {
    if (isControllerDisposed()) return;
    if (typeof onServerState === "function") {
      try {
        if (meta && typeof meta === "object") {
          onServerState(state, detail, meta);
        } else {
          onServerState(state, detail);
        }
      } catch {}
    }
  }

  function emitDbChange(info) {
    if (isControllerDisposed()) return;
    if (typeof onDbChange === "function") {
      try {
        onDbChange(info);
      } catch {}
    }
  }

  function getDbName(project = activeProject) {
    if (
      project?.dbEngine === "postgres" &&
      isAllowedPostgresDbName(project.customDbName)
    ) {
      return validatePostgresDbName(project.customDbName);
    }
    return validatePostgresDbName(`${slugToDbName(project.slug)}_dev`);
  }

  function isCustomPgDbNamePermitted(dbName, otherClaimed) {
    if (!isAllowedPostgresDbName(dbName)) return false;
    if (otherClaimed === null) return false;
    return !otherClaimed.has(dbName);
  }

  async function getOtherProjectClaimedDbNames(excludeSlug) {
    if (!opfsMounted) return new Set();
    const MAX_PROJECT_META_BYTES = 16384;
    let res;
    try {
      res = await runExec(
        `
        set -e
        ROOT=${shellQuote(PROJECTS_ROOT)}
        if [ -L "$ROOT" ]; then
          echo "Projects root is a symlink" >&2
          exit 1
        fi
        if [ -d "$ROOT" ]; then
          for _p in "$ROOT"/*; do
            if [ ! -d "$_p" ] || [ -L "$_p" ]; then
              continue
            fi
            _slug="$(basename -- "$_p")"
            printf 'PROJ_SLUG=%s\\n' "$_slug"
            _meta="$_p/.phx_project.json"
            if [ -f "$_meta" ] && [ ! -L "$_meta" ]; then
              _sz="$(stat -c "%s" "$_meta" 2>/dev/null || stat -f "%z" "$_meta" 2>/dev/null || wc -c < "$_meta" 2>/dev/null | tr -d " \\t\\r\\n")"
              case "$_sz" in
                ""|*[!0-9]*) continue ;;
              esac
              if [ "$_sz" -le ${MAX_PROJECT_META_BYTES} ]; then
                printf 'PROJ_META=%s:' "$_slug"
                base64 < "$_meta" | tr -d '\\n\\r'
                printf '\\n'
              fi
            fi
          done
        fi
      `,
        "listProjectClaimedDbNames"
      );
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      return null;
    }
    if (!res || res.code !== 0) {
      return null;
    }
    const out = new Set();
    const cleanExclude = sanitizeSlug(excludeSlug);
    const decoder = new TextDecoder("utf-8", { fatal: false });
    for (const rawLine of String(res.stdout || "").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith("PROJ_SLUG=")) {
        const s = line.slice("PROJ_SLUG=".length).trim();
        if (!s || !SLUG_RE.test(s) || s === cleanExclude) continue;
        out.add(`${slugToDbName(s)}_dev`);
      } else if (line.startsWith("PROJ_META=")) {
        const rest = line.slice("PROJ_META=".length);
        const sepIdx = rest.indexOf(":");
        if (sepIdx <= 0) continue;
        const s = rest.slice(0, sepIdx).trim();
        const b64 = rest.slice(sepIdx + 1).trim();
        if (!s || !SLUG_RE.test(s) || s === cleanExclude || !b64) continue;
        try {
          const bytes = decodeBase64ToBytes(b64);
          if (bytes.byteLength > MAX_PROJECT_META_BYTES) continue;
          const parsed = JSON.parse(decoder.decode(bytes));
          if (parsed && typeof parsed === "object") {
            if (isAllowedPostgresDbName(parsed.customDbName)) {
              out.add(validatePostgresDbName(parsed.customDbName));
            }
            if (isAllowedPostgresDbName(parsed.savedPgDbName)) {
              out.add(validatePostgresDbName(parsed.savedPgDbName));
            }
          }
        } catch {}
      }
    }
    return out;
  }

  function buildSafeSqliteLinkScript(targetSqlitePath) {
    return `
      set -e
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      SQLITE_DB=${shellQuote(targetSqlitePath)}
      mkdir -p ${shellQuote(SQLITE_DIR)}
      if [ -d "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
        echo "Refusing to replace directory demo_dev.db with SQLite symlink" >&2
        exit 1
      fi
      if [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
        if [ ! -f "$SQLITE_DB" ]; then
          if command -v sqlite3 >/dev/null 2>&1; then
            sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
          fi
          cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
        fi
        rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
      fi
      ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
    `;
  }

  function buildSafeClearAppBuildSh(otpApp, { touchSources = false } = {}) {
    if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
      throw new Error("Invalid OTP application name");
    }
    const buildRel = `_build/dev/lib/${otpApp}`;
    const buildAbs = `${WORKSPACE_APP_DIR}/${buildRel}`;
    const touchCmd = touchSources
      ? `\n      find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" -type f \\( -name "*.ex" -o -name "*.exs" \\) -exec touch {} + 2>/dev/null || true`
      : "";
    return `
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if is_safe_contained_path "$WORKSPACE_APP" ${shellQuote(buildRel)} && [ ! -L ${shellQuote(buildAbs)} ]; then
        rm -rf ${otpApp === "demo" ? `${WORKSPACE_APP_DIR}/_build/dev/lib/demo` : shellQuote(buildAbs)}
      fi${touchCmd}
    `;
  }

  function buildSafeClearConsolidatedSh() {
    return `
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if is_safe_contained_path "$WORKSPACE_APP" "_build/dev/consolidated" && [ ! -L "$WORKSPACE_APP/_build/dev/consolidated" ]; then
        rm -rf -- "$WORKSPACE_APP/_build/dev/consolidated"
      fi
    `;
  }

  function buildResetDriftedBaseDepsSh() {
    return `
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ] && [ -d /opt/phx/app/deps ] && [ ! -L /opt/phx/app/deps ]; then
        _deps_reset=0
        for _cur_dep in "$WORKSPACE_APP"/deps/*; do
          [ -d "$_cur_dep" ] && [ ! -L "$_cur_dep" ] || continue
          _dname="$(basename -- "$_cur_dep")"
          _base_dep="/opt/phx/app/deps/$_dname"
          [ -d "$_base_dep" ] && [ ! -L "$_base_dep" ] || continue
          _drifted=0
          if [ -f "$_base_dep/.hex" ] && [ ! -L "$_base_dep/.hex" ]; then
            if [ ! -f "$_cur_dep/.hex" ] || [ -L "$_cur_dep/.hex" ] || ! cmp -s "$_cur_dep/.hex" "$_base_dep/.hex"; then
              _drifted=1
            fi
          elif [ -f "$_cur_dep/.hex" ]; then
            _drifted=1
          fi
          if [ "$_drifted" = "1" ]; then
            rm -rf -- "$_cur_dep"
            cp -a -- "$_base_dep" "$_cur_dep"
            if [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib/$_dname" ]; then
              rm -rf -- "$WORKSPACE_APP/_build/dev/lib/$_dname"
              if [ -d "/opt/phx/app/_build/dev/lib/$_dname" ] && [ ! -L "/opt/phx/app/_build/dev/lib/$_dname" ]; then
                cp -a -- "/opt/phx/app/_build/dev/lib/$_dname" "$WORKSPACE_APP/_build/dev/lib/$_dname"
              fi
            fi
            _deps_reset=1
          fi
        done
        if [ "$_deps_reset" = "1" ] && [ ! -L "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev/consolidated" ]; then
          rm -rf -- "$WORKSPACE_APP/_build/dev/consolidated"
        fi
      fi
    `;
  }

  function getSqlitePath(project = activeProject) {
    return `${SQLITE_DIR}/${getDbName(project)}.db`;
  }

  function getProjectDir(project = activeProject) {
    return `${PROJECTS_ROOT}/${sanitizeSlug(project.slug)}`;
  }

  const CLUSTER_APP_ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

  function normalizeClusterSlot(rawSlot) {
    if (typeof rawSlot !== "string") return "";
    const s = rawSlot.trim().toLowerCase();
    return VALID_CLUSTER_SLOTS.has(s) ? s : "";
  }

  function sanitizeClusterAppEnv(rawEnv) {
    const out = {};
    if (!rawEnv || typeof rawEnv !== "object" || Array.isArray(rawEnv)) return out;
    let count = 0;
    for (const [k, v] of Object.entries(rawEnv)) {
      if (count >= 16) break;
      if (typeof k !== "string" || !CLUSTER_APP_ENV_KEY_RE.test(k)) continue;
      if (isReservedRuntimeEnvKey(k)) continue;
      if (typeof v !== "string" || v.length > 512 || /[\u0000-\u001f\u007f]/.test(v)) continue;
      out[k] = v;
      count += 1;
    }
    return out;
  }

  function buildDbEnvExports(project = activeProject, opts = undefined) {
    const useRemotePg =
      Boolean(remoteClusterPg) &&
      project?.slug === activeProject.slug &&
      opts?.ignoreRemoteClusterPg !== true;
    const dbName = useRemotePg ? remoteClusterPg.dbName : getDbName(project);
    const pgHost = useRemotePg && remoteClusterPg.host === "127.0.0.1" ? "127.0.0.1" : "127.0.0.1";
    const pgPort =
      useRemotePg && Number.isInteger(remoteClusterPg.port) && remoteClusterPg.port === 15432
        ? "15432"
        : "5432";
    const dbUrl = `postgres://postgres:postgres@${pgHost}:${pgPort}/${dbName}`;
    const pgExports = [
      `export DATABASE_URL=${shellQuote(dbUrl)}`,
      `export PGHOST="${pgHost}"`,
      `export PGPORT="${pgPort}"`,
      `export PGUSER="postgres"`,
      `export PGPASSWORD="postgres"`,
      `export PGDATABASE=${shellQuote(dbName)}`,
      `export PHX_PG_DATABASE=${shellQuote(dbName)}`,
      `export POSTGRES_HOST="${pgHost}"`,
      `export POSTGRES_PORT="${pgPort}"`,
      `export POSTGRES_USER="postgres"`,
      `export POSTGRES_PASSWORD="postgres"`,
      `export POSTGRES_DB=${shellQuote(dbName)}`,
    ];
    if (useRemotePg || project.dbEngine === "postgres") {
      return [`unset PHX_DB_PATH`, ...pgExports].join("\n");
    }
    const includePostgres =
      opts && opts.includePostgres !== undefined
        ? Boolean(opts.includePostgres)
        : Boolean(manualPostgresMode && project?.slug === activeProject.slug);
    const sqlitePath = getSqlitePath(project);
    if (includePostgres) {
      return [`export PHX_DB_PATH=${shellQuote(sqlitePath)}`, ...pgExports].join("\n");
    }
    return [
      `unset DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB`,
      `export PHX_DB_PATH=${shellQuote(sqlitePath)}`,
    ].join("\n");
  }

  function buildClusterCustomEnvExports() {
    const clean = sanitizeClusterAppEnv(clusterCustomEnv);
    const lines = [];
    for (const [k, v] of Object.entries(clean)) {
      lines.push(`export ${k}=${shellQuote(v)}`);
    }
    return lines;
  }

  function buildHexMixHomeExports() {
    return [
      `if mountpoint -q ${OPFS_DATA_DIR} 2>/dev/null || [ ! -d /opt/phx/hex_home ]; then`,
      `  export HEX_HOME="/data/hex"`,
      `else`,
      `  export HEX_HOME="/opt/phx/hex_home"`,
      `fi`,
      `if mountpoint -q ${OPFS_DATA_DIR} 2>/dev/null || [ ! -d /opt/phx/mix_home ]; then`,
      `  export MIX_HOME="/data/mix"`,
      `else`,
      `  export MIX_HOME="/opt/phx/mix_home"`,
      `fi`,
    ].join("\n");
  }

  function buildPhxEnvScript(project = activeProject, opts = undefined) {
    const lines = [
      "# Generated by phx.page workspace controller",
      `export HEX_MIRROR="http://127.0.0.1:4098/hex"`,
      buildHexMixHomeExports(),
      buildDbEnvExports(project, opts),
    ];
    if (activeSessionSecretKeyBase && SAFE_SESSION_SECRET_RE.test(activeSessionSecretKeyBase)) {
      lines.push(`export PHX_SECRET_KEY_BASE=${shellQuote(activeSessionSecretKeyBase)}`);
    }
    if (clusterEffectiveSlot && VALID_CLUSTER_SLOTS.has(clusterEffectiveSlot)) {
      lines.push(`export CLUSTER_SLOT=${shellQuote(clusterEffectiveSlot)}`);
    } else {
      lines.push("unset CLUSTER_SLOT");
    }
    for (const envLine of buildClusterCustomEnvExports()) {
      lines.push(envLine);
    }
    lines.push("");
    return lines.join("\n");
  }

  async function writePhxEnvFile(project = activeProject, opts = undefined) {
    await writeGuestTextFile(PHX_ENV_FILE, buildPhxEnvScript(project, opts), { mode: "600" });
  }

  function buildMixEnvHeader(project = activeProject, opts = undefined) {
    return [
      `export PATH=${shellQuote(DEFAULT_PATH)}`,
      `export LD_LIBRARY_PATH="/opt/phx/lib"`,
      `export MIX_ENV="dev"`,
      `export ELIXIR_EDITOR="true"`,
      `export HEX_MIRROR="http://127.0.0.1:4098/hex"`,
      buildHexMixHomeExports(),
      `export ELIXIR_ERL_OPTIONS="+fnu"`,
      buildDbEnvExports(project, opts),
    ].join("\n");
  }

  // --------------------------------------------------------------------------
  // Lightweight Tidewave MCP `project_eval` Client (offline/mock tolerant)
  // --------------------------------------------------------------------------

  function resetMcpSession() {
    mcpSessionId = null;
    mcpInitialized = false;
  }

  async function postMcpRpc(method, params = {}, { timeoutMs = MCP_REQUEST_TIMEOUT_MS } = {}) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (mcpSessionId) {
      headers["Mcp-Session-Id"] = mcpSessionId;
    }

    const ac = typeof AbortController === "function" ? new AbortController() : null;
    let timer = null;
    if (ac && timeoutMs > 0) {
      timer = setTimeout(() => ac.abort(), timeoutMs);
      timer.unref?.();
    }

    const init = {
      method: "POST",
      headers,
      redirect: "error",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: mcpReqSeq++,
        method,
        params,
      }),
      ...(ac ? { signal: ac.signal } : {}),
    };

    try {
      assertNotDisposed("postMcpRpc");
      let res = null;
      if (typeof fetchImpl === "function") {
        res = await fetchImpl(mcpEndpoint, init);
      } else if (typeof fetchInVm === "function") {
        res = await runFetchInVm("http://127.0.0.1:4000/tidewave/mcp", init, "postMcpRpc");
      } else if (
        typeof globalThis.fetch === "function" &&
        typeof globalThis.location?.origin === "string" &&
        globalThis.location.origin !== "null"
      ) {
        res = await globalThis.fetch(mcpEndpoint, init);
      } else {
        return { unavailable: true };
      }

      assertNotDisposed("postMcpRpc");
      if (!res) return { unavailable: true };
      const sid = res.headers?.get?.("mcp-session-id");
      if (sid) mcpSessionId = sid;

      const text = typeof res.text === "function" ? await res.text() : "";
      assertNotDisposed("postMcpRpc");
      if (!res.ok) {
        const err = new Error(`Tidewave MCP HTTP ${res.status}`);
        err.httpStatus = res.status;
        throw err;
      }
      return { unavailable: false, result: parseMcpHttpBodyLite(text) };
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async function evalViaTidewave(code, { timeoutMs = MCP_REQUEST_TIMEOUT_MS } = {}) {
    const runOnce = async () => {
      if (!mcpInitialized) {
        const initRes = await postMcpRpc(
          "initialize",
          {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "phx-page-workspace-db", version: "0.1.0" },
          },
          { timeoutMs }
        );
        if (initRes.unavailable) return { ok: false, unavailable: true };
        mcpInitialized = true;
      }
      const callRes = await postMcpRpc(
        "tools/call",
        {
          name: "project_eval",
          arguments: { code, json: true },
        },
        { timeoutMs }
      );
      if (callRes.unavailable) return { ok: false, unavailable: true };
      const parsed = parseMcpEvalResultLite(callRes.result);
      if (parsed && typeof parsed === "object") {
        return parsed;
      }
      return { ok: false, error: "Unparseable Tidewave project_eval response" };
    };

    const hadSession = mcpInitialized || Boolean(mcpSessionId);
    try {
      return await runOnce();
    } catch (err) {
      const status = err?.httpStatus;
      const msg = String(err?.message || "").toLowerCase();
      if (
        hadSession &&
        (status === 400 ||
          status === 404 ||
          status === 410 ||
          msg.includes("session") ||
          msg.includes("not initialized"))
      ) {
        resetMcpSession();
        try {
          return await runOnce();
        } catch (retryErr) {
          resetMcpSession();
          return { ok: false, error: retryErr?.message || String(retryErr) };
        }
      }
      resetMcpSession();
      return { ok: false, error: err?.message || String(err) };
    }
  }

  async function pauseDemoRepo() {
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
payload =
  if is_nil(Process.whereis(Demo.Supervisor)) do
    %{ok: false, reason: "no_supervisor"}
  else
    if Code.ensure_loaded?(Demo.Repo) and not is_nil(Process.whereis(Demo.Repo)) do
      adapter = try do Demo.Repo.__adapter__() rescue _ -> nil end
      if adapter == Ecto.Adapters.SQLite3 do
        try do
          Ecto.Adapters.SQL.query(Demo.Repo, "PRAGMA wal_checkpoint(TRUNCATE)", [])
        rescue
          _ -> :ok
        catch
          _, _ -> :ok
        end
      end
    end
    case Supervisor.terminate_child(Demo.Supervisor, Demo.Repo) do
      :ok -> %{ok: true, status: "terminated"}
      {:error, reason} -> %{ok: false, reason: inspect(reason)}
    end
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function resumeDemoRepo(sqlitePath = null) {
    const hasPath = typeof sqlitePath === "string" && sqlitePath.length > 0;
    const pathLiteral = hasPath ? escapeElixirString(sqlitePath) : "nil";
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
sqlite_path = ${pathLiteral}
payload =
  if is_nil(Process.whereis(Demo.Supervisor)) do
    %{ok: false, reason: "no_supervisor"}
  else
    if is_binary(sqlite_path) and sqlite_path != "" do
      cfg = Application.get_env(:demo, Demo.Repo, [])
      Application.put_env(:demo, Demo.Repo, Keyword.put(cfg, :database, sqlite_path))
    end
    case Supervisor.restart_child(Demo.Supervisor, Demo.Repo) do
      {:ok, _pid} -> %{ok: true, status: "restarted", database: sqlite_path}
      {:ok, _pid, _info} -> %{ok: true, status: "restarted", database: sqlite_path}
      {:error, :running} ->
        _ = Supervisor.terminate_child(Demo.Supervisor, Demo.Repo)
        case Supervisor.restart_child(Demo.Supervisor, Demo.Repo) do
          {:ok, _pid} -> %{ok: true, status: "restarted", database: sqlite_path}
          {:ok, _pid, _info} -> %{ok: true, status: "restarted", database: sqlite_path}
          other -> %{ok: false, reason: inspect(other)}
        end
      other -> %{ok: false, reason: inspect(other)}
    end
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function resumeDemoRepoPg(dbName) {
    const safeDb = validatePostgresDbName(dbName);
    const pgUrl = `postgres://postgres:postgres@127.0.0.1:5432/${safeDb}`;
    const urlLiteral = escapeElixirString(pgUrl);
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
pg_url = ${urlLiteral}
payload =
  if is_nil(Process.whereis(Demo.Supervisor)) or not Code.ensure_loaded?(Demo.Repo) do
    %{ok: false, reason: "no_supervisor"}
  else
    adapter = try do Demo.Repo.__adapter__() rescue _ -> nil end
    if adapter != Ecto.Adapters.Postgres do
      %{ok: false, reason: "wrong_adapter"}
    else
      cfg = Application.get_env(:demo, Demo.Repo, [])
      next_cfg =
        cfg
        |> Keyword.delete(:database)
        |> Keyword.delete(:hostname)
        |> Keyword.delete(:port)
        |> Keyword.delete(:username)
        |> Keyword.delete(:password)
        |> Keyword.put(:url, pg_url)
      Application.put_env(:demo, Demo.Repo, next_cfg)
      _ = Supervisor.terminate_child(Demo.Supervisor, Demo.Repo)
      case Supervisor.restart_child(Demo.Supervisor, Demo.Repo) do
        {:ok, _pid} ->
          migrations_dir = Path.join(to_string(:code.priv_dir(:demo)), "repo/migrations")
          if File.dir?(migrations_dir) do
            try do
              Ecto.Migrator.run(Demo.Repo, migrations_dir, :up, all: true)
            rescue
              _ -> :ok
            end
          end
          %{ok: true, status: "restarted", url: pg_url}
        {:ok, _pid, _info} ->
          migrations_dir = Path.join(to_string(:code.priv_dir(:demo)), "repo/migrations")
          if File.dir?(migrations_dir) do
            try do
              Ecto.Migrator.run(Demo.Repo, migrations_dir, :up, all: true)
            rescue
              _ -> :ok
            end
          end
          %{ok: true, status: "restarted", url: pg_url}
        {:error, reason} -> %{ok: false, reason: inspect(reason)}
      end
    end
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function checkpointSqliteViaRepo() {
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
payload =
  if Code.ensure_loaded?(Demo.Repo) and not is_nil(Process.whereis(Demo.Repo)) do
    adapter = try do Demo.Repo.__adapter__() rescue _ -> nil end
    if adapter == Ecto.Adapters.SQLite3 do
      case Ecto.Adapters.SQL.query(Demo.Repo, "PRAGMA wal_checkpoint(TRUNCATE)", []) do
        {:ok, _} -> %{ok: true}
        {:error, err} -> %{ok: false, reason: inspect(err)}
      end
    else
      %{ok: false, reason: "not_sqlite"}
    end
  else
    %{ok: false, reason: "repo_not_running"}
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function writeGuestTextFile(absPath, content, { mode = null } = {}) {
    const b64 = encodeUtf8Base64(content);
    const parent = absPath.slice(0, absPath.lastIndexOf("/")) || "/";
    const randSuffix =
      typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function"
        ? Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("")
        : `${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
    const tmpPath = `${absPath}.phx_tmp.${randSuffix}`;
    const safeMode = mode === "600" || mode === "644" ? mode : null;
    const umaskPrefix = safeMode === "600" ? "umask 077; " : "";
    const chmodCmd = safeMode ? ` && chmod ${safeMode} -- ${shellQuote(tmpPath)}` : "";
    const res = await runExec(
      `set -e; ${umaskPrefix}mkdir -p ${shellQuote(parent)}; if [ -L ${shellQuote(parent)} ]; then echo "Refusing symlinked parent directory" >&2; exit 1; fi; if [ -L ${shellQuote(absPath)} ] || [ -d ${shellQuote(absPath)} ]; then echo "Refusing to overwrite symlink or directory" >&2; exit 1; fi; rm -f -- ${shellQuote(tmpPath)}; (set -C; printf '%s' ${shellQuote(b64)} | base64 -d > ${shellQuote(tmpPath)})${chmodCmd} && mv -f -- ${shellQuote(tmpPath)} ${shellQuote(absPath)} || { rm -f -- ${shellQuote(tmpPath)}; exit 1; }`,
      "writeGuestTextFile"
    );
    if (res.code !== 0) {
      throw new Error(res.stderr || `Failed to write ${absPath}`);
    }
  }

  async function rotateBeamEntropyAndSecret({ secretKeyBase = "", seedWords = null } = {}) {
    const effectiveSecret =
      typeof secretKeyBase === "string" && SAFE_SESSION_SECRET_RE.test(secretKeyBase)
        ? secretKeyBase
        : activeSessionSecretKeyBase;
    let w = null;
    if (
      Array.isArray(seedWords) &&
      seedWords.length === 3 &&
      seedWords.every((n) => Number.isInteger(n) && n >= 1 && n <= 0x7fffffff)
    ) {
      w = seedWords;
    } else if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      const u32 = new Uint32Array(3);
      crypto.getRandomValues(u32);
      w = [
        Math.max(1, u32[0] & 0x7fffffff),
        Math.max(1, u32[1] & 0x7fffffff),
        Math.max(1, u32[2] & 0x7fffffff),
      ];
    } else {
      w = [1, 2, 3];
    }
    const secretExpr = effectiveSecret ? `"${effectiveSecret}"` : "nil";
    const code = `
<<k1::unsigned-32, k2::unsigned-32, k3::unsigned-32, _::binary>> = :crypto.strong_rand_bytes(64)
:rand.seed(:exsss, {Bitwise.bxor(k1, ${w[0]}) + 1, Bitwise.bxor(k2, ${w[1]}) + 1, Bitwise.bxor(k3, ${w[2]}) + 1})
secret = ${secretExpr}
rotated =
  if is_binary(secret) and byte_size(secret) >= 64 do
    cfg = Application.get_env(:demo, DemoWeb.Endpoint, [])
    cur_secret = if is_list(cfg), do: Keyword.get(cfg, :secret_key_base), else: nil
    cond do
      cur_secret == secret ->
        true
      is_list(cfg) and cur_secret in [nil, "${DEFAULT_SNAPSHOT_SECRET_KEY_BASE}"] ->
        new_cfg = Keyword.put(cfg, :secret_key_base, secret)
        Application.put_env(:demo, DemoWeb.Endpoint, new_cfg)
        if Code.ensure_loaded?(DemoWeb.Endpoint) and function_exported?(DemoWeb.Endpoint, :config_change, 2) do
          DemoWeb.Endpoint.config_change([{DemoWeb.Endpoint, new_cfg}], [])
        end
        true
      true ->
        false
    end
  else
    false
  end
~s({"ok":true,"rotated":) <> (if rotated, do: "true", else: "false") <> "}"
`;
    const res = await evalViaTidewave(code, { timeoutMs: 2500 }).catch(() => ({ ok: false }));
    return { ok: Boolean(res?.ok), rotated: Boolean(res?.rotated) };
  }

  async function _reseedSessionEntropyInternal({
    entropyB64 = "",
    secretKeyBase = "",
    seedWords = null,
    skipBeam = false,
  } = {}) {
    assertNotDisposed("reseedSessionEntropy");
    if (typeof secretKeyBase === "string" && SAFE_SESSION_SECRET_RE.test(secretKeyBase)) {
      activeSessionSecretKeyBase = secretKeyBase;
    }
    let kernelMixed = false;
    if (typeof entropyB64 === "string" && SAFE_ENTROPY_B64_RE.test(entropyB64)) {
      const mixRes = await runExec(
        `if [ -w /dev/urandom ] && printf '%s' ${shellQuote(entropyB64)} | base64 -d > /dev/urandom 2>/dev/null; then echo KERNEL_MIXED=1; fi`,
        "reseedSessionEntropy"
      ).catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        return { code: 1, stdout: "" };
      });
      kernelMixed = mixRes?.code === 0 && String(mixRes?.stdout || "").includes("KERNEL_MIXED=1");
    }
    let beamRes = { ok: false, rotated: false };
    if (!skipBeam) {
      beamRes = await rotateBeamEntropyAndSecret({
        secretKeyBase: activeSessionSecretKeyBase,
        seedWords,
      });
    }
    return { ok: kernelMixed || beamRes.ok, kernelMixed, beamReseeded: beamRes.ok, secretRotated: beamRes.rotated };
  }

  async function writeWorkspaceTextFileAtomic(
    relPath,
    content,
    opName = "writeWorkspaceTextFileAtomic"
  ) {
    const check = validateRelativeUploadPath(relPath);
    if (!check.ok) {
      throw new Error(`Invalid workspace write path (${check.reason || relPath})`);
    }
    const cleanRel = check.path;
    const absPath = `${WORKSPACE_APP_DIR}/${cleanRel}`;
    const b64 = encodeUtf8Base64(content);
    const parent = absPath.slice(0, absPath.lastIndexOf("/")) || WORKSPACE_APP_DIR;
    const tmpPath = `${absPath}.phx_tmp.${Date.now()}_${Math.floor(Math.random() * 100000)}`;
    const res = await runExec(
      `set -e
WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
${WORKSPACE_SYNC_HELPERS_SH}
if ! is_safe_contained_path "$WORKSPACE_APP" ${shellQuote(cleanRel)}; then
  echo "Refusing unsafe or symlinked workspace write path" >&2
  exit 1
fi
if [ -L ${shellQuote(absPath)} ] || [ -d ${shellQuote(absPath)} ]; then
  echo "Refusing to overwrite symlink or directory in workspace" >&2
  exit 1
fi
mkdir -p ${shellQuote(parent)}
printf '%s' ${shellQuote(b64)} | base64 -d > ${shellQuote(tmpPath)} && mv -f -- ${shellQuote(tmpPath)} ${shellQuote(absPath)} || { rm -f -- ${shellQuote(tmpPath)}; exit 1; }`,
      opName
    );
    if (res.code !== 0) {
      throw new Error(res.stderr || `Failed to write ${cleanRel}`);
    }
  }

  async function readGuestFileBytes(absPath) {
    assertNotDisposed("readGuestFileBytes");
    if (typeof spawnInVm === "function") {
      const proc = await runSpawn("cat", [absPath], { pty: false, user: "root" }, "readGuestFileBytes");
      const [bytes, stderrText, endInfo] = await Promise.all([
        drainReadableBytes(proc.stdout),
        drainReadableText(proc.stderr),
        proc.ended ? proc.ended.catch(() => null) : Promise.resolve(null),
      ]);
      assertNotDisposed("readGuestFileBytes");
      const exitCode =
        endInfo?.type === "exit" ? endInfo.code : proc.exitCode ?? 0;
      if (exitCode !== 0) {
        throw new Error(stderrText.trim() || `Failed to read ${absPath} (exit ${exitCode})`);
      }
      return bytes;
    }

    if (typeof readFileBytes === "function" && absPath.startsWith(`${WORKSPACE_APP_DIR}/`)) {
      return readFileBytes(absPath.slice(WORKSPACE_APP_DIR.length + 1), {
        allowLocalMount: false,
      });
    }

    const res = await runExec(`base64 ${shellQuote(absPath)} | tr -d '\\n'`, "readGuestFileBytes");
    if (res.code !== 0) {
      throw new Error(res.stderr || `Failed to read ${absPath}`);
    }
    return decodeBase64ToBytes(res.stdout);
  }

  async function runStreamingShell(script, { cwd = WORKSPACE_APP_DIR, onOutput = null } = {}) {
    assertNotDisposed("runStreamingShell");
    if (typeof spawnInVm === "function") {
      const proc = await runSpawn(
        "sh",
        ["-c", script],
        {
          pty: false,
          user: "root",
          cwd,
        },
        "runStreamingShell"
      );
      const emit = (streamName) => (chunk) => {
        if (typeof onOutput === "function" && !isControllerDisposed()) {
          onOutput(chunk, streamName);
        }
      };
      const [stdout, stderr, endInfo] = await Promise.all([
        drainReadableText(proc.stdout, emit("stdout")),
        drainReadableText(proc.stderr, emit("stderr")),
        proc.ended ? proc.ended.catch(() => null) : Promise.resolve(null),
      ]);
      assertNotDisposed("runStreamingShell");
      const code =
        endInfo?.type === "exit"
          ? endInfo.code
          : proc.exitCode !== null && proc.exitCode !== undefined
            ? proc.exitCode
            : 1;
      return { code, stdout, stderr };
    }

    const res = await runExec(`cd ${shellQuote(cwd)} && ${script}`, "runStreamingShell");
    if (typeof onOutput === "function" && !isControllerDisposed()) {
      if (res.stdout) onOutput(res.stdout, "stdout");
      if (res.stderr) onOutput(res.stderr, "stderr");
    }
    return res;
  }

  async function persistActiveProjectMeta(project = activeProject) {
    assertNotDisposed("persistActiveProjectMeta");
    const nextSlug = sanitizeSlug(project.slug);
    const dbEngine = project.dbEngine === "postgres" ? "postgres" : "sqlite";
    const customDbName =
      dbEngine === "postgres" && isAllowedPostgresDbName(project.customDbName)
        ? project.customDbName
        : null;
    const savedPgDbName = isAllowedPostgresDbName(project.savedPgDbName)
      ? project.savedPgDbName
      : null;
    const hasExplicitPreferredClusterId = Object.prototype.hasOwnProperty.call(
      project,
      "preferredClusterId"
    );
    const preferredClusterId = sanitizePreferredClusterId(
      hasExplicitPreferredClusterId
        ? project.preferredClusterId
        : nextSlug === activeProject.slug
          ? activeProject.preferredClusterId
          : null
    );
    const clean = {
      slug: nextSlug,
      name: String(project.name || project.slug || "Project").slice(0, 80),
      template: String(project.template || "example-sqlite"),
      dbEngine,
      dbDeleted: Boolean(project.dbDeleted),
      ...(customDbName ? { customDbName } : {}),
      ...(savedPgDbName ? { savedPgDbName } : {}),
      ...(preferredClusterId ? { preferredClusterId } : {}),
    };
    if (
      remoteClusterPg &&
      preRemotePgBackup?.prevProject &&
      clean.slug === sanitizeSlug(preRemotePgBackup.prevProject.slug) &&
      clean.dbEngine === "postgres" &&
      preRemotePgBackup.prevProject.dbEngine !== "postgres"
    ) {
      log("Skipping OPFS active_project.json write for ephemeral remote cluster PostgreSQL 17 state");
      return activeProject;
    }
    if (!opfsMounted) {
      activeProject = { ...clean, customDbName, savedPgDbName, preferredClusterId };
      return activeProject;
    }
    const serialized = JSON.stringify(clean, null, 2) + "\n";
    await writeGuestTextFile(ACTIVE_PROJECT_JSON, serialized);
    assertNotDisposed("persistActiveProjectMeta");
    activeProject = { ...clean, customDbName, savedPgDbName, preferredClusterId };
    await writeGuestTextFile(`${getProjectDir(clean)}/.phx_project.json`, serialized).catch(
      () => {}
    );
    await runExec("sync 2>/dev/null || true", "syncProjectMeta").catch(() => {});
    return activeProject;
  }

  async function _setPreferredClusterIdInternal(clusterId) {
    assertNotDisposed("setPreferredClusterId");
    let normalized = null;
    if (clusterId !== null && clusterId !== undefined && clusterId !== "") {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId.trim())) {
        return {
          ok: false,
          persisted: false,
          reason: "invalid_cluster_id",
          preferredClusterId: sanitizePreferredClusterId(activeProject.preferredClusterId),
        };
      }
      normalized = clusterId.trim();
    }

    const isRemotePgWriteSkipped = Boolean(
      remoteClusterPg &&
        preRemotePgBackup?.prevProject &&
        sanitizeSlug(activeProject.slug) === sanitizeSlug(preRemotePgBackup.prevProject.slug) &&
        activeProject.dbEngine === "postgres" &&
        preRemotePgBackup.prevProject.dbEngine !== "postgres"
    );
    if (isRemotePgWriteSkipped) {
      activeProject = {
        ...activeProject,
        preferredClusterId: normalized,
      };
      if (preRemotePgBackup?.prevProject) {
        preRemotePgBackup.prevProject = {
          ...preRemotePgBackup.prevProject,
          preferredClusterId: normalized,
        };
      }
      return {
        ok: true,
        persisted: false,
        reason: "remote_cluster_pg",
        preferredClusterId: normalized,
      };
    }

    if (!opfsMounted) {
      activeProject = {
        ...activeProject,
        preferredClusterId: normalized,
      };
      return {
        ok: true,
        persisted: false,
        reason: "opfs_unmounted",
        preferredClusterId: normalized,
      };
    }

    try {
      await persistActiveProjectMeta({
        ...activeProject,
        preferredClusterId: normalized,
      });
      return {
        ok: true,
        persisted: true,
        reason: null,
        preferredClusterId: normalized,
      };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      return {
        ok: false,
        persisted: false,
        reason: err?.message || "Failed to persist project cluster binding",
        preferredClusterId: sanitizePreferredClusterId(activeProject.preferredClusterId),
      };
    }
  }

  async function stopPhoenixProcess() {
    assertNotDisposed("stopPhoenixProcess");
    emitServerState("restarting", "Stopping Phoenix server");
    resetMcpSession();
    await runExec(
      `
      touch ${shellQuote(PHX_RESTART_FLAG)}
      if [ -f ${shellQuote(PHX_SUPERVISOR_PID_FILE)} ]; then
        SUP_PID="$(cat ${shellQuote(PHX_SUPERVISOR_PID_FILE)} 2>/dev/null || true)"
        [ -n "$SUP_PID" ] && kill -TERM "$SUP_PID" 2>/dev/null || true
      fi
      if [ -f ${shellQuote(PHX_PID_FILE)} ]; then
        PHX_PID="$(cat ${shellQuote(PHX_PID_FILE)} 2>/dev/null || true)"
        [ -n "$PHX_PID" ] && kill -TERM "$PHX_PID" 2>/dev/null || true
      fi
      pkill -TERM -f "[p]hx-server-loop" 2>/dev/null || true
      pkill -TERM -f "[w]hile true.*phx\\.server" 2>/dev/null || true
      pkill -TERM -f "[p]hx\\.server" 2>/dev/null || true
      for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if ! pgrep -f "[p]hx-server-loop" >/dev/null 2>&1 && ! pgrep -f "[w]hile true.*phx\\.server" >/dev/null 2>&1 && ! pgrep -f "[p]hx\\.server" >/dev/null 2>&1; then
          break
        fi
        sleep 0.25
      done
      if pgrep -f "[p]hx-server-loop" >/dev/null 2>&1 || pgrep -f "[w]hile true.*phx\\.server" >/dev/null 2>&1 || pgrep -f "[p]hx\\.server" >/dev/null 2>&1; then
        pkill -KILL -f "[p]hx-server-loop" 2>/dev/null || true
        pkill -KILL -f "[w]hile true.*phx\\.server" 2>/dev/null || true
        pkill -KILL -f "[p]hx\\.server" 2>/dev/null || true
        sleep 0.2
      fi
      rm -f ${shellQuote(PHX_PID_FILE)} ${shellQuote(PHX_SUPERVISOR_PID_FILE)}
    `,
      "stopPhoenixProcess"
    );
  }

  async function startPhoenixSupervisor({ needCompile = false } = {}) {
    assertNotDisposed("startPhoenixSupervisor");
    await writePhxEnvFile(activeProject);
    const compileFlagCmd = needCompile
      ? `touch ${shellQuote(PHX_NEED_COMPILE_FLAG)}`
      : `rm -f ${shellQuote(PHX_NEED_COMPILE_FLAG)}`;
    const launchScript = `
      set -e
      ${compileFlagCmd}
      rm -f ${shellQuote(PHX_RESTART_FLAG)}
      if [ -x ${shellQuote(PHX_SERVER_LOOP_BIN)} ]; then
        setsid ${shellQuote(PHX_SERVER_LOOP_BIN)} </dev/null >/tmp/phoenix.log 2>&1 &
      else
        export PATH=${shellQuote(DEFAULT_PATH)}
        export LD_LIBRARY_PATH="/opt/phx/lib"
        export ELIXIR_ERL_OPTIONS=${shellQuote(BEAM_ERL_OPTS)}
        export MIX_ENV="dev"
        export ELIXIR_EDITOR="true"
        export HEX_MIRROR="http://127.0.0.1:4098/hex"
        cd ${shellQuote(WORKSPACE_APP_DIR)}
        setsid sh -c '
          echo $$ > ${PHX_SUPERVISOR_PID_FILE}
          CHILD_PID=""
          cleanup() {
            if [ -n "$CHILD_PID" ]; then
              kill -TERM "$CHILD_PID" 2>/dev/null || true
            fi
            rm -f ${PHX_PID_FILE} ${PHX_SUPERVISOR_PID_FILE}
            exit 0
          }
          trap cleanup TERM INT
          while true; do
            if [ -f ${PHX_RESTART_FLAG} ]; then
              sleep 0.2
              continue
            fi
            if [ -r ${PHX_ENV_FILE} ]; then
              unset PHX_DB_PATH DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB
              . ${PHX_ENV_FILE}
            fi
            cd ${WORKSPACE_APP_DIR} || { sleep 0.5; continue; }
            if [ -f ${PHX_NEED_COMPILE_FLAG} ]; then
              rm -f ${PHX_NEED_COMPILE_FLAG}
              mix phx.server &
            else
              mix phx.server --no-compile &
            fi
            CHILD_PID=$!
            echo "$CHILD_PID" > ${PHX_PID_FILE}
            wait "$CHILD_PID" || true
            CHILD_PID=""
            rm -f ${PHX_PID_FILE}
            if [ ! -f ${PHX_RESTART_FLAG} ]; then
              sleep 1
            fi
          done
        ' </dev/null >/tmp/phoenix.log 2>&1 &
      fi
    `;
    const res = await runExec(launchScript, "startPhoenixSupervisor");
    if (res.code !== 0) {
      throw new Error(res.stderr || "Failed to launch Phoenix server");
    }
  }

  async function pollPhoenixReady(timeoutMs = 30000) {
    const start = Date.now();
    const deadline = start + timeoutMs;

    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      assertNotDisposed("pollPhoenixReady");
      if (typeof fetchInVm === "function") {
        const ac = typeof AbortController === "function" ? new AbortController() : null;
        const attemptTimeoutMs = Math.max(1, Math.min(remaining, 5000));
        let attemptTimer = null;
        let abortListener = null;
        if (ac) {
          attemptTimer = setTimeout(() => ac.abort(), attemptTimeoutMs);
        }
        try {
          const fetchPromise = runFetchInVm(
            "http://127.0.0.1:4000/",
            ac ? { method: "GET", signal: ac.signal } : { method: "GET" },
            "pollPhoenixReady"
          );
          let r;
          if (ac) {
            r = await new Promise((resolve, reject) => {
              abortListener = () => {
                const abortErr = new Error("Phoenix readiness probe timed out");
                abortErr.name = "AbortError";
                reject(abortErr);
              };
              if (ac.signal.aborted) {
                abortListener();
                return;
              }
              ac.signal.addEventListener("abort", abortListener, { once: true });
              fetchPromise.then(resolve, reject);
            });
          } else {
            r = await fetchPromise;
          }
          if (r && r.status >= 100 && r.status < 600) {
            return { ok: true, status: r.status, ms: Date.now() - start };
          }
        } catch (err) {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        } finally {
          if (attemptTimer !== null) clearTimeout(attemptTimer);
          if (ac && abortListener) {
            ac.signal.removeEventListener("abort", abortListener);
          }
        }
      } else {
        const probeSec = Math.max(1, Math.min(5, Math.ceil(remaining / 1000)));
        const probe = await runExec(
          `if command -v timeout >/dev/null 2>&1; then timeout ${probeSec} bash -c 'exec 3<>/dev/tcp/127.0.0.1/4000 && printf "GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n" >&3 && head -n 1 <&3'; else bash -c 'exec 3<>/dev/tcp/127.0.0.1/4000 && printf "GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n" >&3 && head -n 1 <&3'; fi 2>/dev/null || true`,
          "pollPhoenixReady"
        );
        if (probe.stdout && /^HTTP\/1\.[01]\s+\d{3}/.test(probe.stdout.trim())) {
          return { ok: true, ms: Date.now() - start };
        }
      }
      assertNotDisposed("pollPhoenixReady");
      const sleepMs = Math.min(250, deadline - Date.now());
      if (sleepMs <= 0) break;
      await new Promise((r) => setTimeout(r, sleepMs));
    }

    assertNotDisposed("pollPhoenixReady");
    const tail = await runExec("tail -n 30 /tmp/phoenix.log 2>/dev/null || true", "pollPhoenixReady");
    return {
      ok: false,
      ms: Date.now() - start,
      error: `Timed out waiting for Phoenix on 127.0.0.1:4000 after ${timeoutMs}ms`,
      logTail: tail.stdout || "",
    };
  }

  async function pauseAndUnlinkDeletedSqlite(project, label = "deletedDbPostCleanup") {
    if (isControllerDisposed() || !project || project.dbEngine !== "sqlite" || !project.dbDeleted) {
      return;
    }
    const postPause = await pauseDemoRepo().catch(() => ({ ok: false }));
    if (postPause?.ok && !isControllerDisposed()) {
      const sqlitePath = getSqlitePath(project);
      await runExec(
        `
        rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
        rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
      `,
        label
      ).catch(() => {});
    }
  }

  async function enforceDeletedSqliteAfterBoot(
    project,
    timeoutMs = 25000,
    label = "deletedDbPostCleanup"
  ) {
    if (isControllerDisposed() || !project || project.dbEngine !== "sqlite" || !project.dbDeleted) {
      return true;
    }
    const ready = await pollPhoenixReady(timeoutMs).catch(() => ({ ok: false }));
    if (ready?.ok && !isControllerDisposed()) {
      await pauseAndUnlinkDeletedSqlite(project, label);
    }
    return Boolean(ready?.ok);
  }

  // --------------------------------------------------------------------------
  // 1. OPFS Persistence Bootstrap
  // --------------------------------------------------------------------------

  async function _initOpfsWorkspaceInternal(options = {}) {
    assertNotDisposed("initOpfsWorkspace");
    const { callerManagesRollback = false, targetProjectOverride = null } = options || {};
    if (!callerManagesRollback) {
      workspaceInitOk = false;
    }
    log("Initializing OPFS persistent workspace on /data...");

    // Ensure /data mount, directories, hex/mix cache seed, and read active_project.json
    const prep = await runExec(
      `
      set -e
      if [ -L ${OPFS_DATA_DIR} ] || [ -L ${PROJECTS_ROOT} ] || [ -L /data/databases ] || [ -L ${SQLITE_DIR} ]; then
        echo "Refusing symlinked OPFS data directory" >&2
        exit 1
      fi
      mkdir -p ${OPFS_DATA_DIR} ${PROJECTS_ROOT} ${SQLITE_DIR} /data/databases/postgres /data/hex /data/mix /data/apt/archives
      if [ -b /dev/wdd ] && ! mountpoint -q ${OPFS_DATA_DIR}; then
        mount -t ext4 -o noatime,nodelalloc,commit=1 /dev/wdd ${OPFS_DATA_DIR} 2>/dev/null || mount -t ext4 -o noatime,commit=1 /dev/wdd ${OPFS_DATA_DIR} 2>/dev/null || mount /dev/wdd ${OPFS_DATA_DIR} 2>/dev/null || true
        if [ -L ${PROJECTS_ROOT} ] || [ -L /data/databases ] || [ -L ${SQLITE_DIR} ]; then
          echo "Refusing symlinked OPFS project or database directory" >&2
          exit 1
        fi
        mkdir -p ${PROJECTS_ROOT} ${SQLITE_DIR} /data/databases/postgres /data/hex /data/mix /data/apt/archives
      fi
      OPFS_MOUNTED=0
      if mountpoint -q ${OPFS_DATA_DIR} 2>/dev/null; then
        OPFS_MOUNTED=1
      fi
      if [ "$OPFS_MOUNTED" = "1" ]; then
        _SEEDED_TOOL_CACHE=0
        if [ -d /opt/phx/hex_home ] && [ -z "$(ls -A /data/hex 2>/dev/null)" ]; then
          cp -a /opt/phx/hex_home/. /data/hex/ 2>/dev/null || true
          _SEEDED_TOOL_CACHE=1
        fi
        if [ -d /opt/phx/mix_home ] && [ -z "$(ls -A /data/mix 2>/dev/null)" ]; then
          cp -a /opt/phx/mix_home/. /data/mix/ 2>/dev/null || true
          _SEEDED_TOOL_CACHE=1
        fi
        if [ "$_SEEDED_TOOL_CACHE" = "1" ]; then
          sync 2>/dev/null || true
        fi
        if [ -n "$(ls -A /data/hex 2>/dev/null)" ]; then
          rm -rf /root/.hex 2>/dev/null || true
          ln -sfn /data/hex /root/.hex
        fi
        if [ -n "$(ls -A /data/mix 2>/dev/null)" ]; then
          rm -rf /root/.mix 2>/dev/null || true
          ln -sfn /data/mix /root/.mix
        fi
      fi
      echo "OPFS_MOUNTED=$OPFS_MOUNTED"
      if [ "$OPFS_MOUNTED" = "1" ] && [ -f ${shellQuote(ACTIVE_PROJECT_JSON)} ]; then
        cat ${shellQuote(ACTIVE_PROJECT_JSON)}
      fi
    `,
      "initOpfsWorkspace"
    );

    if (prep.code !== 0) {
      throw new Error(prep.stderr || "Failed to initialize /data OPFS directories");
    }

    let prepStdout = String(prep.stdout || "");
    let rawMounted = true;
    const opfsMountMatch = /^OPFS_MOUNTED=([01])\s*$/m.exec(prepStdout);
    if (opfsMountMatch) {
      rawMounted = opfsMountMatch[1] === "1";
      prepStdout = prepStdout.replace(/^OPFS_MOUNTED=[01]\r?\n?/m, "");
    }
    opfsMounted = Boolean(rawMounted && checkDataDiskPersistent());

    let parsedMeta = null;
    if (opfsMounted && prepStdout && prepStdout.trim()) {
      try {
        parsedMeta = JSON.parse(prepStdout.trim());
      } catch {
        parsedMeta = null;
      }
    }

    const sourceMeta =
      targetProjectOverride && typeof targetProjectOverride === "object"
        ? targetProjectOverride
        : parsedMeta;

    const initialSlug = sanitizeSlug(sourceMeta?.slug || DEFAULT_PROJECT.slug);
    const initialEngine = sourceMeta?.dbEngine === "postgres" ? "postgres" : "sqlite";
    let initialCustomDbName =
      initialEngine === "postgres" && isAllowedPostgresDbName(sourceMeta?.customDbName)
        ? sourceMeta.customDbName
        : null;
    let initialSavedPgDbName = isAllowedPostgresDbName(sourceMeta?.savedPgDbName)
      ? sourceMeta.savedPgDbName
      : null;
    const initialPreferredClusterId = sanitizePreferredClusterId(sourceMeta?.preferredClusterId);

    let cachedOtherClaimedDbs;
    let hasCachedOtherClaimedDbs = false;
    const loadOtherClaimedDbs = async (slug) => {
      if (hasCachedOtherClaimedDbs) return cachedOtherClaimedDbs;
      cachedOtherClaimedDbs = await getOtherProjectClaimedDbNames(slug);
      hasCachedOtherClaimedDbs = true;
      return cachedOtherClaimedDbs;
    };

    let claimedLookupFailed = false;
    if (opfsMounted && (initialCustomDbName || initialSavedPgDbName)) {
      const otherClaimed = await loadOtherClaimedDbs(initialSlug);
      if (otherClaimed === null) {
        claimedLookupFailed = true;
        log("Project DB claim lookup failed during init, keeping custom DB names cleared in memory without overwriting metadata");
      }
      if (initialCustomDbName && !isCustomPgDbNamePermitted(initialCustomDbName, otherClaimed)) {
        initialCustomDbName = null;
      }
      if (initialSavedPgDbName && !isCustomPgDbNamePermitted(initialSavedPgDbName, otherClaimed)) {
        initialSavedPgDbName = null;
      }
    }

    manualPostgresMode = false;
    activeProject = {
      slug: initialSlug,
      name: String(sourceMeta?.name || DEFAULT_PROJECT.name).slice(0, 80),
      template: String(sourceMeta?.template || DEFAULT_PROJECT.template),
      dbEngine: initialEngine,
      dbDeleted: Boolean(sourceMeta?.dbDeleted),
      customDbName: initialCustomDbName,
      savedPgDbName: initialSavedPgDbName,
      preferredClusterId: initialPreferredClusterId,
    };

    if (!opfsMounted) {
      log("Running in temporary memory mode without mounted OPFS on /data");
    }

    const projDir = getProjectDir(activeProject);
    const sqlitePath = getSqlitePath(activeProject);
    const dbDeletedFlag = activeProject.dbDeleted ? "1" : "0";
    const isNonPhoenixRepo = activeProject.template === "git-repo";
    const isNonDefaultTemplate = activeProject.template !== DEFAULT_PROJECT.template;
    const shouldStopBeforeRestore =
      activeProject.dbEngine !== bootedEngine || isNonDefaultTemplate;

    // Write /tmp/phx_env.sh immediately so phx-server-loop and terminals see active DB/Mix/Hex env
    await writePhxEnvFile(activeProject);

    // CRITICAL (SQLite open-FD & structural supervision safety):
    // 1. If switching into Postgres or any non-default template, stop Phoenix BEFORE overwriting
    //    /workspace/app so live Phoenix.CodeReloader never observes half-restored files or crashes
    //    Demo.Supervisor.
    // 2. Otherwise for SQLite, pause Demo.Repo cleanly BEFORE touching demo_dev.db* so Exqlite
    //    closes all open FDs on the tmpfs inode (zero lost writes, zero WAL corruption, zero ghost DB).
    //    If pauseDemoRepo() fails, stop Phoenix completely BEFORE any copy/unlink/symlink!
    let repoPaused = false;
    let stoppedPhoenixForSqlite = false;
    let stoppedPhoenixBeforeRestore = false;
    let wipedDemoBuild = false;
    let dbRebound = false;
    let syncRes;
    let restoredExisting = false;
    let mixExsChanged = false;
    let mixFilesChanged = false;
    let configChanged = false;
    let codeChanged = false;
    let supervisionChanged = false;
    let appBuildCached = false;
    let detectedPostgresRepo = false;
    let reconciledToSqlite = false;

    try {
      if (callerManagesRollback) {
        stoppedPhoenixBeforeRestore = true;
      } else if (shouldStopBeforeRestore) {
        log(
          `Stopping Phoenix before workspace restore (engine=${activeProject.dbEngine}, template=${activeProject.template})...`
        );
        if (isNonPhoenixRepo) {
          emitServerState("restarting", "Stopping snapshot server", {
            title: "Restoring repository workspace",
            steps: ["Stop snapshot server", "Restore repository files"],
            activeIndex: 0,
          });
        } else if (activeProject.dbEngine === "postgres") {
          emitServerState("restarting", "Stopping snapshot server", {
            title: "Restoring PostgreSQL 17 workspace",
            steps: ["Stop snapshot server", "Start PostgreSQL 17", "Start Phoenix server"],
            activeIndex: 0,
          });
        } else {
          emitServerState("restarting", "Stopping snapshot server", {
            title: "Restoring workspace",
            steps: ["Stop snapshot server", "Restore workspace files", "Start Phoenix server"],
            activeIndex: 0,
          });
        }
        stoppedPhoenixBeforeRestore = true;
        await stopPhoenixProcess();
      } else if (activeProject.dbEngine === "sqlite") {
        const pauseRes = await pauseDemoRepo().catch(() => ({ ok: false }));
        assertNotDisposed("initOpfsWorkspace");
        repoPaused = Boolean(pauseRes?.ok);
        if (!repoPaused) {
          log("Demo.Repo pause unavailable, stopping Phoenix before SQLite workspace swap...");
          stoppedPhoenixForSqlite = true;
          await stopPhoenixProcess();
        }
      }

      if (!opfsMounted) {
        if (activeProject.dbEngine === "sqlite") {
          const tempSqliteRes = await runExec(
            `
            set -e
            WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
            SQLITE_DB=${shellQuote(sqlitePath)}
            BOOTED_ENGINE=${shellQuote(bootedEngine)}
            DB_DELETED=${dbDeletedFlag}
            if [ "$BOOTED_ENGINE" = "postgres" ] && [ -d /opt/phx/app ]; then
              for _base_rel in mix.exs lib/demo/repo.ex config/dev.exs config/test.exs; do
                if [ -f "/opt/phx/app/$_base_rel" ]; then
                  _dst_dir="$(dirname "$WORKSPACE_APP/$_base_rel")"
                  if [ ! -L "$_dst_dir" ]; then
                    mkdir -p -- "$_dst_dir"
                    rm -f -- "$WORKSPACE_APP/$_base_rel"
                    cp -a -- "/opt/phx/app/$_base_rel" "$WORKSPACE_APP/$_base_rel"
                  fi
                fi
              done
              rm -rf -- "$WORKSPACE_APP/_build/dev/lib/demo"
              if [ "$DB_DELETED" != "1" ] && [ -f /opt/phx/app/demo_dev.db ] && [ ! -d "$WORKSPACE_APP/demo_dev.db" ]; then
                rm -f -- "$WORKSPACE_APP/demo_dev.db"
                cp -a -- /opt/phx/app/demo_dev.db "$WORKSPACE_APP/demo_dev.db"
              fi
            fi
            if [ "$DB_DELETED" = "1" ]; then
              rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
              if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
                rm -f "$WORKSPACE_APP/demo_dev.db"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            else
              mkdir -p ${shellQuote(SQLITE_DIR)}
              if [ -d "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                echo "Refusing directory at demo_dev.db" >&2
                exit 1
              fi
              if [ ! -f "$SQLITE_DB" ] && [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                if command -v sqlite3 >/dev/null 2>&1; then
                  sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                fi
                cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
              ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
            fi
          `,
            "initOpfsWorkspaceTemporarySqlite"
          );
          if (tempSqliteRes.code !== 0) {
            throw new Error(tempSqliteRes.stderr || "Failed to initialize temporary SQLite path");
          }
        }
        restoredExisting = false;
      } else {
        // Check first visit vs return visit and seed or restore cleanly
        syncRes = await runExec(
        `
        set -e
        WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
        PROJ_DIR=${shellQuote(projDir)}
        SQLITE_DB=${shellQuote(sqlitePath)}
        ENGINE=${shellQuote(activeProject.dbEngine)}
        BOOTED_ENGINE=${shellQuote(bootedEngine)}
        STOPPED_BEFORE=${stoppedPhoenixBeforeRestore ? "1" : "0"}
        DB_DELETED=${dbDeletedFlag}
        NON_DEFAULT_TPL=${isNonDefaultTemplate ? "1" : "0"}
        IS_NON_PHOENIX_REPO=${isNonPhoenixRepo ? "1" : "0"}
        ${WORKSPACE_SYNC_HELPERS_SH}

        resolve_root_realpath "$WORKSPACE_APP" || true
        rm -rf -- "\${PROJ_DIR}.seed."* 2>/dev/null || true

        # Recover cleanly if a broken partial directory exists without .seed_complete or mix.exs
        if [ -L "$PROJ_DIR" ]; then
          echo "Refusing symlinked project directory ($PROJ_DIR)" >&2
          exit 1
        fi
        if [ -d "$PROJ_DIR" ] && [ ! -f "$PROJ_DIR/.seed_complete" ] && [ ! -f "$PROJ_DIR/mix.exs" ]; then
          rm -rf -- "$PROJ_DIR"
        fi

        if [ ! -d "$PROJ_DIR" ]; then
          # Self-heal stale localStorage "postgres" hint on empty OPFS: restore clean SQLite files from /opt/phx/app
          if [ "$BOOTED_ENGINE" = "postgres" ] && [ "$ENGINE" = "sqlite" ] && [ -d /opt/phx/app ]; then
            for _base_rel in mix.exs lib/demo/repo.ex config/dev.exs config/test.exs; do
              if [ -f "/opt/phx/app/$_base_rel" ]; then
                _dst_dir="$(dirname "$WORKSPACE_APP/$_base_rel")"
                if [ ! -L "$_dst_dir" ]; then
                  mkdir -p -- "$_dst_dir"
                  rm -f -- "$WORKSPACE_APP/$_base_rel"
                  cp -a -- "/opt/phx/app/$_base_rel" "$WORKSPACE_APP/$_base_rel"
                fi
              fi
            done
            rm -rf -- "$WORKSPACE_APP/_build/dev/lib/demo"
            if [ "$DB_DELETED" != "1" ] && [ -f /opt/phx/app/demo_dev.db ] && [ ! -d "$WORKSPACE_APP/demo_dev.db" ]; then
              rm -f -- "$WORKSPACE_APP/demo_dev.db"
              cp -a -- /opt/phx/app/demo_dev.db "$WORKSPACE_APP/demo_dev.db"
            fi
          fi
          # First visit: atomically seed OPFS project into temp dir so partial seeds never persist
          _SEED_TMP="\${PROJ_DIR}.seed.$$"
          _list_file="$(umask 077 && mktemp /tmp/phx_seed_list.XXXXXX)"
          trap 'rm -rf -- "$_SEED_TMP" "$_list_file"' EXIT
          rm -rf -- "$_SEED_TMP" && mkdir -p -- "$_SEED_TMP"
          resolve_root_realpath "$_SEED_TMP"
          list_project_dirs "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if is_safe_contained_path "$WORKSPACE_APP" "$_rel" && is_safe_contained_path "$_SEED_TMP" "$_rel"; then
              ensure_dir_replacing_files "$_SEED_TMP" "$_rel"
            fi
          done < "$_list_file"

          list_project_files "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$_SEED_TMP" "$_rel"; then
              continue
            fi
            copy_file_atomic_safe "$WORKSPACE_APP" "$_SEED_TMP" "$_rel"
          done < "$_list_file"

          sync 2>/dev/null || true
          : > "$_SEED_TMP/.seed_complete"
          mv -- "$_SEED_TMP" "$PROJ_DIR"
          sync 2>/dev/null || true
          rm -f -- "$_list_file"
          trap - EXIT

          if [ "$IS_NON_PHOENIX_REPO" = "1" ]; then
            if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
              rm -f "$WORKSPACE_APP/demo_dev.db"
            fi
            rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
          elif [ "$ENGINE" = "sqlite" ]; then
            if [ "$DB_DELETED" = "1" ]; then
              rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            else
              mkdir -p ${shellQuote(SQLITE_DIR)}
              if [ ! -f "$SQLITE_DB" ] && [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                if command -v sqlite3 >/dev/null 2>&1; then
                  sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                fi
                cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
              ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
            fi
          fi
          echo "MODE=SEEDED"
          echo "MIX_CHANGED=0"
          echo "MIX_FILES_CHANGED=0"
          echo "CONFIG_CHANGED=0"
          echo "CODE_CHANGED=0"
          echo "SUPERVISION_CHANGED=$NON_DEFAULT_TPL"
        else
          # Return visit: non-destructively restore persisted user files
          resolve_root_realpath "$PROJ_DIR"
          _PRE_RESTORE_MIX_DIFF=0
          MIX_FILES_CHANGED=0
          if [ -f "$PROJ_DIR/mix.exs" ] && [ ! -L "$PROJ_DIR/mix.exs" ] && [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ]; then
            if ! cmp -s "$PROJ_DIR/mix.exs" "$WORKSPACE_APP/mix.exs"; then
              _PRE_RESTORE_MIX_DIFF=1
              MIX_FILES_CHANGED=1
            fi
          elif [ -f "$PROJ_DIR/mix.exs" ] || [ -f "$WORKSPACE_APP/mix.exs" ]; then
            MIX_FILES_CHANGED=1
          fi
          if [ -f "$PROJ_DIR/mix.lock" ] && [ ! -L "$PROJ_DIR/mix.lock" ] && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ]; then
            if ! cmp -s "$PROJ_DIR/mix.lock" "$WORKSPACE_APP/mix.lock"; then
              MIX_FILES_CHANGED=1
            fi
          elif [ -f "$PROJ_DIR/mix.lock" ] || [ -f "$WORKSPACE_APP/mix.lock" ]; then
            MIX_FILES_CHANGED=1
          fi

          CODE_CHANGED=0
          CONFIG_CHANGED=0
          SUPERVISION_CHANGED="$NON_DEFAULT_TPL"
          _list_file="$(umask 077 && mktemp /tmp/phx_restore_list.XXXXXX)"
          trap 'rm -f -- "$_list_file"' EXIT

          # 1. Ensure persisted directories exist (safe file-to-dir replacement, symlink-safe)
          list_project_dirs "$PROJ_DIR" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if is_safe_contained_path "$PROJ_DIR" "$_rel" && is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
              if [ -e "$WORKSPACE_APP/$_rel" ] && [ ! -d "$WORKSPACE_APP/$_rel" ]; then
                CODE_CHANGED=1
                case "$_rel" in
                  config/*) CONFIG_CHANGED=1 ;;
                  lib/demo/application.ex) SUPERVISION_CHANGED=1 ;;
                esac
              fi
              ensure_dir_replacing_files "$WORKSPACE_APP" "$_rel"
            fi
          done < "$_list_file"

          # 2. Atomically copy only added or modified files into place (preserves live serving)
          list_project_files "$PROJ_DIR" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
              continue
            fi
            if [ ! -f "$WORKSPACE_APP/$_rel" ] || [ -L "$WORKSPACE_APP/$_rel" ] || ! cmp -s "$PROJ_DIR/$_rel" "$WORKSPACE_APP/$_rel"; then
              if copy_file_atomic_safe "$PROJ_DIR" "$WORKSPACE_APP" "$_rel"; then
                CODE_CHANGED=1
                case "$_rel" in
                  mix.exs|mix.lock) MIX_FILES_CHANGED=1 ;;
                  config/*) CONFIG_CHANGED=1 ;;
                  lib/demo/application.ex) SUPERVISION_CHANGED=1 ;;
                esac
              fi
            fi
          done < "$_list_file"

          # 3. Prune files present in /workspace/app that were removed from OPFS project
          list_project_files "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
              continue
            fi
            if [ ! -f "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ]; then
              rm -f -- "$WORKSPACE_APP/$_rel"
              CODE_CHANGED=1
              case "$_rel" in
                mix.exs|mix.lock) MIX_FILES_CHANGED=1 ;;
                config/*) CONFIG_CHANGED=1 ;;
                lib/demo/application.ex) SUPERVISION_CHANGED=1 ;;
                lib/*.ex) SUPERVISION_CHANGED=1 ;;
              esac
            fi
          done < "$_list_file"

          # 4. Prune empty directories removed from OPFS project (deepest first)
          list_project_dirs_depth "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
              continue
            fi
            if [ ! -d "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ]; then
              rmdir -- "$WORKSPACE_APP/$_rel" 2>/dev/null || true
            fi
          done < "$_list_file"

          if [ -L "$PROJ_DIR/.seed_complete" ]; then
            rm -f -- "$PROJ_DIR/.seed_complete"
          fi
          if [ ! -f "$PROJ_DIR/.seed_complete" ]; then
            (set -C; : > "$PROJ_DIR/.seed_complete")
          fi
          rm -f -- "$_list_file"
          trap - EXIT

          # Check cached .mix_sha fingerprint first to avoid redundant dependency fetches on reload
          MIX_CHANGED=0
          _MIX_SHA_FILE="$PROJ_DIR/.opfs_deps/.mix_sha"
          if [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ -f "$_MIX_SHA_FILE" ] && [ ! -L "$_MIX_SHA_FILE" ] && [ -f "$WORKSPACE_APP/mix.exs" ]; then
            _cur_mix_sha="$(compute_mix_sha "$WORKSPACE_APP" 2>/dev/null || true)"
            _saved_mix_sha="$(tr -d '[:space:]' < "$_MIX_SHA_FILE" 2>/dev/null || true)"
            if [ -n "$_cur_mix_sha" ] && [ "$_cur_mix_sha" = "$_saved_mix_sha" ]; then
              MIX_CHANGED=0
            else
              MIX_CHANGED=1
            fi
          elif [ ${shellQuote(bootedEngine)} = "postgres" ] && [ "$_PRE_RESTORE_MIX_DIFF" = "0" ] && [ "$MIX_FILES_CHANGED" = "0" ]; then
            MIX_CHANGED=0
          elif [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ] && [ -f /opt/phx/app/mix.exs ]; then
            if ! cmp -s "$WORKSPACE_APP/mix.exs" /opt/phx/app/mix.exs; then
              MIX_CHANGED=1
            fi
          elif [ "$_PRE_RESTORE_MIX_DIFF" = "1" ]; then
            MIX_CHANGED=1
          fi

          # Keep prebooted BEAM alive with zero restart when snapshot engine/mix/config/supervision match.
          # When KEEP_LIVE_BEAM=1, never overwrite live _build from .opfs_build (which would mark Phoenix
          # CodeReloader manifest up-to-date while BEAM memory still holds original snapshot modules); instead
          # touch edited sources so Phoenix.CodeReloader recompiles and hot-loads only the changed modules.
          KEEP_LIVE_BEAM=0
          if [ "$STOPPED_BEFORE" = "0" ] && [ "$ENGINE" = "$BOOTED_ENGINE" ] && [ "$MIX_CHANGED" = "0" ] && [ "$MIX_FILES_CHANGED" = "0" ] && [ "$CONFIG_CHANGED" = "0" ] && [ "$SUPERVISION_CHANGED" = "0" ]; then
            KEEP_LIVE_BEAM=1
          fi

          # Verify OPFS-cached compiled app BEAMs BEFORE restoring .opfs_build/<app> (only when restarting BEAM)
          APP_BUILD_HIT=0
          _CACHED_APP_NAME=""
          _APP_SHA_FILE="$PROJ_DIR/.opfs_build/.app_src_sha"
          _APP_NAME_FILE="$PROJ_DIR/.opfs_build/.app_name"
          if [ "$KEEP_LIVE_BEAM" = "0" ] \
            && [ "$MIX_CHANGED" = "0" ] \
            && [ ! -L "$PROJ_DIR/.opfs_build" ] \
            && [ -f "$_APP_SHA_FILE" ] && [ ! -L "$_APP_SHA_FILE" ] \
            && [ -f "$_APP_NAME_FILE" ] && [ ! -L "$_APP_NAME_FILE" ]; then
            _saved_app_name="$(tr -d '[:space:]' < "$_APP_NAME_FILE" 2>/dev/null || true)"
            _saved_app_sha="$(tr -d '[:space:]' < "$_APP_SHA_FILE" 2>/dev/null || true)"
            case "$_saved_app_name" in
              ""|*[!a-z0-9_]*|[0-9_]*) _saved_app_name="" ;;
            esac
            _CACHED_APP_NAME="$_saved_app_name"
            if [ -n "$_saved_app_name" ] && [ -n "$_saved_app_sha" ] \
              && [ -d "$PROJ_DIR/.opfs_build/$_saved_app_name/ebin" ] \
              && [ ! -L "$PROJ_DIR/.opfs_build/$_saved_app_name" ] \
              && [ -z "$(find -P "$PROJ_DIR/.opfs_build/$_saved_app_name" -type l 2>/dev/null | head -n 1)" ]; then
              _cur_app_sha="$(compute_app_src_sha "$WORKSPACE_APP" "$ENGINE" 2>/dev/null || true)"
              if [ -n "$_cur_app_sha" ] && [ "$_cur_app_sha" = "$_saved_app_sha" ]; then
                APP_BUILD_HIT=1
              fi
            fi
          fi

          # Restore any OPFS-persisted extra deps & compiled _build libs (symlink-contained, only when BEAM restarts)
          if [ "$KEEP_LIVE_BEAM" = "0" ] && [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
            mkdir -p "$WORKSPACE_APP/deps"
            if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
              for _dep_entry in "$PROJ_DIR/.opfs_deps"/*; do
                if [ ! -e "$_dep_entry" ] && [ ! -L "$_dep_entry" ]; then continue; fi
                if [ -L "$_dep_entry" ]; then continue; fi
                if [ -n "$(find -P "$_dep_entry" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
                _dep_name="$(basename -- "$_dep_entry")"
                if [ "$_dep_name" = ".mix_sha" ]; then continue; fi
                if [ -L "$WORKSPACE_APP/deps/$_dep_name" ]; then continue; fi
                if [ -e "$WORKSPACE_APP/deps/$_dep_name" ]; then
                  rm -rf -- "$WORKSPACE_APP/deps/$_dep_name" || continue
                fi
                cp -a -- "$_dep_entry" "$WORKSPACE_APP/deps/$_dep_name" 2>/dev/null || true
              done
              rm -f "$WORKSPACE_APP/deps/.mix_sha"
            fi
          fi
          APP_BUILD_RESTORED=0
          if [ "$KEEP_LIVE_BEAM" = "0" ] && [ "$MIX_CHANGED" = "0" ] && [ -d "$PROJ_DIR/.opfs_build" ] && [ ! -L "$PROJ_DIR/.opfs_build" ] \
            && [ ! -L "$WORKSPACE_APP/_build" ] \
            && [ ! -L "$WORKSPACE_APP/_build/dev" ] \
            && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ]; then
            mkdir -p "$WORKSPACE_APP/_build/dev/lib"
            if [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ]; then
              for _bld_entry in "$PROJ_DIR/.opfs_build"/*; do
                if [ ! -e "$_bld_entry" ] && [ ! -L "$_bld_entry" ]; then continue; fi
                if [ -L "$_bld_entry" ]; then continue; fi
                if [ ! -d "$_bld_entry" ]; then continue; fi
                if [ -n "$(find -P "$_bld_entry" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
                _bld_name="$(basename -- "$_bld_entry")"
                _is_verified_app=0
                # Fail closed: only restore verified app dir (APP_BUILD_HIT=1 && matching _CACHED_APP_NAME)
                # OR compiled extra deps whose non-symlink source dir exists inside non-symlink .opfs_deps/<name> (excluding demo app).
                if [ "$APP_BUILD_HIT" = "1" ] && [ -n "$_CACHED_APP_NAME" ] && [ "$_bld_name" = "$_CACHED_APP_NAME" ]; then
                  _is_verified_app=1
                elif [ "$_bld_name" != "demo" ] \
                  && [ "$_bld_name" != "$_CACHED_APP_NAME" ] \
                  && [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] \
                  && [ -d "$PROJ_DIR/.opfs_deps/$_bld_name" ] && [ ! -L "$PROJ_DIR/.opfs_deps/$_bld_name" ] \
                  && [ -z "$(find -P "$PROJ_DIR/.opfs_deps/$_bld_name" -type l 2>/dev/null | head -n 1)" ]; then
                  :
                else
                  continue
                fi
                if [ -L "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then continue; fi
                if [ -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then
                  rm -rf -- "$WORKSPACE_APP/_build/dev/lib/$_bld_name" || continue
                fi
                if cp -a -- "$_bld_entry" "$WORKSPACE_APP/_build/dev/lib/$_bld_name" 2>/dev/null; then
                  if [ "$_is_verified_app" = "1" ]; then
                    if [ -d "$WORKSPACE_APP/priv" ] && [ ! -L "$WORKSPACE_APP/priv" ] && [ ! -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv" ]; then
                      ln -sfn ../../../../priv "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv"
                    fi
                    APP_BUILD_RESTORED=1
                  elif [ -d "$WORKSPACE_APP/deps/$_bld_name/priv" ] && [ ! -L "$WORKSPACE_APP/deps/$_bld_name/priv" ] && [ ! -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv" ]; then
                    ln -sfn "../../../../deps/$_bld_name/priv" "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv"
                  fi
                fi
              done
            fi
          fi
          if [ "$APP_BUILD_RESTORED" != "1" ]; then
            APP_BUILD_HIT=0
          fi

          # Touch restored Elixir source files so Phoenix CodeReloader detects edits when build cache was not applied
          if [ "$CODE_CHANGED" = "1" ] && [ "$APP_BUILD_HIT" = "0" ]; then
            find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" \\) -exec touch {} + 2>/dev/null || true
          fi

          if [ "$IS_NON_PHOENIX_REPO" = "1" ]; then
            if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
              rm -f "$WORKSPACE_APP/demo_dev.db"
            fi
            rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
          elif [ "$ENGINE" = "sqlite" ]; then
            if [ "$DB_DELETED" = "1" ]; then
              rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
              if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
                rm -f "$WORKSPACE_APP/demo_dev.db"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            else
              mkdir -p ${shellQuote(SQLITE_DIR)}
              if [ -d "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                echo "Refusing directory at demo_dev.db" >&2
                exit 1
              fi
              if [ ! -f "$SQLITE_DB" ] && [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                if command -v sqlite3 >/dev/null 2>&1; then
                  sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                fi
                cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
              ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
            fi
          fi

          echo "MODE=RESTORED"
          echo "MIX_CHANGED=$MIX_CHANGED"
          echo "MIX_FILES_CHANGED=$MIX_FILES_CHANGED"
          echo "CONFIG_CHANGED=$CONFIG_CHANGED"
          echo "CODE_CHANGED=$CODE_CHANGED"
          echo "SUPERVISION_CHANGED=$SUPERVISION_CHANGED"
          echo "APP_BUILD_HIT=$APP_BUILD_HIT"
        fi
      `,
        "initOpfsWorkspace"
      );

        if (syncRes.code !== 0) {
          throw new Error(syncRes.stderr || "Failed to initialize or restore OPFS project");
        }

        restoredExisting = syncRes.stdout.includes("MODE=RESTORED");
        mixExsChanged = syncRes.stdout.includes("MIX_CHANGED=1");
        mixFilesChanged = syncRes.stdout.includes("MIX_FILES_CHANGED=1");
        configChanged = syncRes.stdout.includes("CONFIG_CHANGED=1");
        codeChanged = syncRes.stdout.includes("CODE_CHANGED=1");
        supervisionChanged =
          syncRes.stdout.includes("SUPERVISION_CHANGED=1") || isNonDefaultTemplate;
        appBuildCached =
          restoredExisting &&
          syncRes.stdout.includes("APP_BUILD_HIT=1") &&
          !mixExsChanged;
      }

      // If supervision tree / template structure changed, ensure Phoenix is stopped BEFORE wiping
      // stale compiled app BEAMs (unless an exact SHA-256-verified app build was just restored).
      if (supervisionChanged || stoppedPhoenixBeforeRestore) {
        if (!stoppedPhoenixBeforeRestore && !stoppedPhoenixForSqlite) {
          log("Supervision tree or module structure changed, stopping Phoenix before clean rebuild...");
          stoppedPhoenixBeforeRestore = true;
          await stopPhoenixProcess();
        }
        if (!appBuildCached) {
          wipedDemoBuild = true;
          await runExec(
            buildSafeClearAppBuildSh("demo"),
            "initOpfsWorkspaceCleanBuild"
          ).catch((err) => {
            if (err?.code === "WORKSPACE_DISPOSED") throw err;
          });
        }
      }

      // Inspect workspace Ecto.Repo BEFORE resuming SQLite Demo.Repo so we never briefly bind
      // SQLite on a detected Postgres workspace, and also reconcile stale Postgres metadata back
      // to SQLite when the workspace repo uses Ecto.Adapters.SQLite3.
      const detectedRepo = await _inspectProjectRepoInternal().catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        return null;
      });
      if (
        wipedDemoBuild &&
        detectedRepo?.mixOtpApp &&
        detectedRepo.mixOtpApp !== "demo" &&
        OTP_APP_RE.test(detectedRepo.mixOtpApp)
      ) {
        await runExec(
          buildSafeClearAppBuildSh(detectedRepo.mixOtpApp),
          "initOpfsWorkspaceCleanCustomAppBuild"
        ).catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });
      }
      if (detectedRepo && detectedRepo.adapter === "postgres") {
        detectedPostgresRepo = true;
        const otpAppMatches = Boolean(
          detectedRepo.mixOtpApp &&
            detectedRepo.otpApp &&
            detectedRepo.repoOtpApp &&
            detectedRepo.mixOtpApp === detectedRepo.otpApp &&
            detectedRepo.mixOtpApp === detectedRepo.repoOtpApp
        );
        let nextCustomDbName = isAllowedPostgresDbName(activeProject.customDbName)
          ? activeProject.customDbName
          : null;
        if (detectedRepo.hasDevRepoStanza) {
          if (
            !detectedRepo.devConfigUsesEnv &&
            otpAppMatches &&
            isAllowedPostgresDbName(detectedRepo.devConfigDbName)
          ) {
            const otherClaimed = await loadOtherClaimedDbs(activeProject.slug);
            nextCustomDbName = isCustomPgDbNamePermitted(
              detectedRepo.devConfigDbName,
              otherClaimed
            )
              ? detectedRepo.devConfigDbName
              : null;
          } else if (
            detectedRepo.devConfigUsesEnv &&
            nextCustomDbName &&
            isAllowedPostgresDbName(detectedRepo.devConfigDbName) &&
            nextCustomDbName === detectedRepo.devConfigDbName
          ) {
            const otherClaimed = await loadOtherClaimedDbs(activeProject.slug);
            nextCustomDbName = isCustomPgDbNamePermitted(nextCustomDbName, otherClaimed)
              ? nextCustomDbName
              : null;
          } else {
            nextCustomDbName = null;
          }
        } else if (nextCustomDbName && opfsMounted) {
          const otherClaimed = await loadOtherClaimedDbs(activeProject.slug);
          if (!isCustomPgDbNamePermitted(nextCustomDbName, otherClaimed)) {
            nextCustomDbName = null;
          }
        }
        const engineChanged = activeProject.dbEngine !== "postgres";
        const customDbChanged = (activeProject.customDbName || null) !== (nextCustomDbName || null);
        if (engineChanged) {
          appBuildCached = false;
        }
        if (engineChanged || customDbChanged) {
          activeProject = {
            ...activeProject,
            dbEngine: "postgres",
            customDbName: nextCustomDbName,
            preferredClusterId: sanitizePreferredClusterId(activeProject.preferredClusterId),
          };
          if (engineChanged) {
            log(`Detected PostgreSQL Ecto Repo in workspace (${detectedRepo.repoModule || "Repo"})`);
          }
          await writePhxEnvFile(activeProject, { includePostgres: false }).catch(() => {});
        }
      } else if (
        detectedRepo &&
        detectedRepo.adapter === "sqlite" &&
        activeProject.dbEngine === "postgres"
      ) {
        reconciledToSqlite = true;
        appBuildCached = false;
        activeProject = {
          ...activeProject,
          dbEngine: "sqlite",
          customDbName: null,
          preferredClusterId: sanitizePreferredClusterId(activeProject.preferredClusterId),
        };
        log(`Detected SQLite Ecto Repo in workspace (${detectedRepo.repoModule || "Repo"})`);
        const reconciledSqlitePath = getSqlitePath(activeProject);
        if (activeProject.dbDeleted) {
          await runExec(
            `
            rm -f ${shellQuote(reconciledSqlitePath)} ${shellQuote(reconciledSqlitePath + "-wal")} ${shellQuote(reconciledSqlitePath + "-shm")} ${shellQuote(reconciledSqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          `,
            "initOpfsWorkspaceReconcileSqliteDeleted"
          );
        } else {
          const linkRes = await runExec(
            buildSafeSqliteLinkScript(reconciledSqlitePath),
            "initOpfsWorkspaceReconcileSqliteLink"
          );
          if (linkRes.code !== 0) {
            throw new Error(linkRes.stderr || "Failed to link reconciled SQLite database");
          }
        }
        await writePhxEnvFile(activeProject, { includePostgres: false });
      }

      // Resume Demo.Repo bound directly to the OPFS SQLite path (~10ms, zero BEAM restart!)
      // When dbDeleted === true and Demo.Repo was paused, keep Demo.Repo terminated so Exqlite
      // does not recreate a blank file.
      if (
        activeProject.dbEngine === "sqlite" &&
        !activeProject.dbDeleted &&
        !stoppedPhoenixBeforeRestore &&
        !stoppedPhoenixForSqlite
      ) {
        if (repoPaused) {
          const resumeRes = await resumeDemoRepo(getSqlitePath(activeProject));
          assertNotDisposed("initOpfsWorkspace");
          dbRebound = Boolean(resumeRes.ok);
        } else {
          dbRebound = false;
        }
      }

      if (!callerManagesRollback && opfsMounted && !claimedLookupFailed) {
        await persistActiveProjectMeta(activeProject);
      }
    } catch (err) {
      if (!callerManagesRollback && !isControllerDisposed()) {
        if (stoppedPhoenixForSqlite || stoppedPhoenixBeforeRestore) {
          await stopPhoenixProcess().catch(() => {});
          let recoveredSup = false;
          try {
            await startPhoenixSupervisor({ needCompile: wipedDemoBuild });
            recoveredSup = true;
          } catch {
            await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "initOpfsWorkspaceCleanup").catch(
              () => {}
            );
          }
          if (
            recoveredSup &&
            activeProject.dbEngine === "sqlite" &&
            activeProject.dbDeleted &&
            !isControllerDisposed()
          ) {
            await enforceDeletedSqliteAfterBoot(
              activeProject,
              25000,
              "initOpfsWorkspaceRecoveryDeletedDbCleanup"
            );
          }
          emitServerState(
            recoveredSup ? "ready" : "error",
            recoveredSup ? "Running" : err?.message || "Workspace initialization failed"
          );
        } else if (
          repoPaused &&
          !dbRebound &&
          activeProject.dbEngine === "sqlite" &&
          !activeProject.dbDeleted
        ) {
          await resumeDemoRepo(getSqlitePath(activeProject)).catch(() => {});
        }
      }
      throw err;
    }

    const canHotRebindPg =
      !isNonPhoenixRepo &&
      bootedEngine === "postgres" &&
      activeProject.dbEngine === "postgres" &&
      !stoppedPhoenixBeforeRestore &&
      !mixExsChanged &&
      !mixFilesChanged &&
      !configChanged &&
      !supervisionChanged &&
      !reconciledToSqlite;

    if (
      !isNonPhoenixRepo &&
      (restoredExisting || detectedPostgresRepo || !opfsMounted) &&
      activeProject.dbEngine === "postgres"
    ) {
      if (!callerManagesRollback) {
        if (canHotRebindPg) {
          emitServerState("starting", "Starting PostgreSQL 17", {
            title: "Restoring PostgreSQL 17 workspace",
            steps: ["Start PostgreSQL 17", "Connect PostgreSQL 17"],
            activeIndex: 0,
          });
        } else {
          emitServerState("starting", "Starting PostgreSQL 17", {
            title: "Restoring PostgreSQL 17 workspace",
            steps: ["Stop snapshot server", "Start PostgreSQL 17", "Start Phoenix server"],
            activeIndex: 1,
          });
        }
      }
      try {
        await _startPostgresInternal({
          dbName: getDbName(activeProject),
          ensureDb: !activeProject.dbDeleted,
        });
        if (canHotRebindPg) {
          if (activeProject.dbDeleted) {
            dbRebound = true;
            if (!callerManagesRollback) {
              emitServerState("ready", "PostgreSQL 17 ready");
            }
          } else {
            if (!callerManagesRollback) {
              emitServerState("starting", "Connecting PostgreSQL 17", {
                title: "Restoring PostgreSQL 17 workspace",
                steps: ["Start PostgreSQL 17", "Connect PostgreSQL 17"],
                activeIndex: 1,
              });
            }
            const pgResume = await resumeDemoRepoPg(getDbName(activeProject)).catch(() => ({ ok: false }));
            assertNotDisposed("initOpfsWorkspace");
            dbRebound = Boolean(pgResume?.ok);
            if (dbRebound && !callerManagesRollback) {
              emitServerState("ready", "PostgreSQL 17 ready");
            }
          }
        }
      } catch (err) {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        log(`PostgreSQL auto-start warning (${err.message})`);
      }
    }

    const pgPrebootHotReady = canHotRebindPg && dbRebound;
    const needsRecompile = isNonPhoenixRepo
      ? false
      : pgPrebootHotReady || appBuildCached
        ? false
        : mixExsChanged ||
          mixFilesChanged ||
          activeProject.dbEngine !== bootedEngine ||
          reconciledToSqlite ||
          supervisionChanged ||
          stoppedPhoenixBeforeRestore;
    const needsRestart = isNonPhoenixRepo
      ? false
      : pgPrebootHotReady
        ? false
        : needsRecompile ||
          activeProject.dbEngine !== bootedEngine ||
          reconciledToSqlite ||
          mixFilesChanged ||
          configChanged ||
          stoppedPhoenixForSqlite ||
          stoppedPhoenixBeforeRestore ||
          supervisionChanged ||
          (activeProject.dbEngine === "sqlite" && !activeProject.dbDeleted && !dbRebound) ||
          (activeProject.dbEngine === "postgres" && !activeProject.dbDeleted && !dbRebound);

    if (isNonPhoenixRepo && !callerManagesRollback) {
      emitServerState("ready", "Non-Phoenix repository restored");
    }

    const dbInfo = await _inspectDatabaseInternal().catch(() => null);
    workspaceInitOk = true;
    log(
      `Workspace ready project=${activeProject.slug} booted=${bootedEngine} opfs=${opfsMounted} restored=${restoredExisting} mixChanged=${mixExsChanged} mixFilesChanged=${mixFilesChanged} configChanged=${configChanged} codeChanged=${codeChanged} supervisionChanged=${supervisionChanged} appBuildCached=${appBuildCached} dbRebound=${dbRebound} isNonPhoenixRepo=${isNonPhoenixRepo} needsRestart=${needsRestart}`
    );

    return {
      restoredExisting,
      opfsMounted,
      detectedPostgresRepo,
      isNonPhoenixRepo,
      needsRecompile,
      needsRestart,
      appBuildCached,
      bootedEngine,
      mixExsChanged,
      mixFilesChanged,
      configChanged,
      codeChanged,
      supervisionChanged,
      stoppedPhoenixBeforeRestore,
      dbRebound,
      project: { ...activeProject },
      db: dbInfo,
    };
  }

  // --------------------------------------------------------------------------
  // 2. Workspace -> OPFS Sync (Incremental & Full + Debounced + Flush/Cancel)
  // --------------------------------------------------------------------------

  async function _syncWorkspaceToOpfsInternal(
    relPaths = null,
    { throwOnNotReady = false, forceFullSync = false } = {}
  ) {
    assertNotDisposed("syncWorkspaceToOpfs");
    if (!opfsMounted) {
      return { ok: true, skipped: "temporary", synced: 0 };
    }
    const isIncremental = Array.isArray(relPaths) && relPaths.length > 0;
    if (!workspaceInitOk && !(forceFullSync && !isIncremental)) {
      const reason = "Workspace OPFS init has not completed";
      if (throwOnNotReady) {
        throw new Error(reason);
      }
      log(`Skipping ${isIncremental ? "incremental" : "full"} OPFS sync (${reason})`);
      return { ok: false, skipped: true, synced: 0, reason };
    }

    const projDir = getProjectDir(activeProject);
    const ephemeralRemotePgPaths =
      remoteClusterPg && Array.isArray(preRemotePgBackup?.files) && preRemotePgBackup.files.length > 0
        ? new Set(
            preRemotePgBackup.files
              .map((f) => String(f?.relPath || "").replace(/^\/+/, ""))
              .filter(Boolean)
          )
        : null;

    if (isIncremental) {
      const validPaths = [];
      for (const raw of relPaths) {
        const clean = String(raw || "").replace(/^\/+/, "");
        const check = validateRelativeUploadPath(clean);
        if (!check.ok) continue;
        if (isSyncExcludedRelPath(check.path)) continue;
        if (ephemeralRemotePgPaths && ephemeralRemotePgPaths.has(check.path)) continue;
        validPaths.push(check.path);
      }
      if (validPaths.length === 0) return { synced: 0 };

      const cmds = [
        `set -e`,
        `WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}`,
        `PROJ_DIR=${shellQuote(projDir)}`,
        `if [ ! -d "$PROJ_DIR" ]; then echo "Project OPFS directory missing ($PROJ_DIR)" >&2; exit 1; fi`,
        WORKSPACE_SYNC_HELPERS_SH,
        `resolve_root_realpath "$WORKSPACE_APP" || true`,
        `resolve_root_realpath "$PROJ_DIR"`,
      ];
      for (const rel of validPaths) {
        const qRel = shellQuote(rel);
        cmds.push(`
          _rel=${qRel}
          if ! is_excluded_rel "$_rel" && is_safe_contained_path "$WORKSPACE_APP" "$_rel" && is_safe_contained_path "$PROJ_DIR" "$_rel"; then
            _src="$WORKSPACE_APP/$_rel"
            _dst="$PROJ_DIR/$_rel"
            if [ -L "$_src" ] || [ -L "$_dst" ]; then
              true
            elif [ -d "$_src" ]; then
              ensure_dir_replacing_files "$PROJ_DIR" "$_rel"
            elif [ -f "$_src" ]; then
              copy_file_atomic_safe "$WORKSPACE_APP" "$PROJ_DIR" "$_rel"
            elif [ ! -e "$_src" ]; then
              rm -rf -- "$_dst"
            fi
          fi
        `);
      }
      const res = await runExec(cmds.join("\n"), "syncWorkspaceToOpfs");
      if (res.code !== 0) {
        throw new Error(res.stderr || "Incremental OPFS sync failed");
      }
      return { synced: validPaths.length };
    }

    // Full source mirror via shared exclusion filter (non-destructive, symlink-safe)
    const ephemeralRemotePgGuardSh = ephemeralRemotePgPaths
      ? [
          `is_ephemeral_remote_pg_rel() {`,
          `  case "$1" in`,
          ...Array.from(ephemeralRemotePgPaths).map((p) => `    ${shellQuote(p)}) return 0 ;;`),
          `    *) return 1 ;;`,
          `  esac`,
          `}`,
        ].join("\n")
      : `is_ephemeral_remote_pg_rel() { return 1; }`;
    const fullRes = await runExec(
      `
      set -e
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      PROJ_DIR=${shellQuote(projDir)}
      if [ -L "$PROJ_DIR" ]; then
        echo "Refusing symlinked project directory ($PROJ_DIR)" >&2
        exit 1
      fi
      mkdir -p "$PROJ_DIR"
      ${WORKSPACE_SYNC_HELPERS_SH}
      ${ephemeralRemotePgGuardSh}
      resolve_root_realpath "$WORKSPACE_APP" || true
      resolve_root_realpath "$PROJ_DIR"
      _list_file="$(umask 077 && mktemp /tmp/phx_fullsync_list.XXXXXX)"
      trap 'rm -f -- "$_list_file"' EXIT

      # 1. Ensure all non-excluded directories exist in OPFS (safe file-to-dir replacement)
      list_project_dirs "$WORKSPACE_APP" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_safe_contained_path "$WORKSPACE_APP" "$_rel" && is_safe_contained_path "$PROJ_DIR" "$_rel"; then
          ensure_dir_replacing_files "$PROJ_DIR" "$_rel"
        fi
      done < "$_list_file"

      # 2. Copy added/modified regular files atomically
      list_project_files "$WORKSPACE_APP" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_ephemeral_remote_pg_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
          continue
        fi
        if [ ! -f "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ] || ! cmp -s "$WORKSPACE_APP/$_rel" "$PROJ_DIR/$_rel"; then
          copy_file_atomic_safe "$WORKSPACE_APP" "$PROJ_DIR" "$_rel"
        fi
      done < "$_list_file"

      # 3. Prune files removed from /workspace/app
      list_project_files "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_ephemeral_remote_pg_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          continue
        fi
        if [ ! -f "$WORKSPACE_APP/$_rel" ] || [ -L "$WORKSPACE_APP/$_rel" ]; then
          rm -f -- "$PROJ_DIR/$_rel"
        fi
      done < "$_list_file"

      # 4. Prune removed empty directories (deepest first)
      list_project_dirs_depth "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          continue
        fi
        if [ ! -d "$WORKSPACE_APP/$_rel" ] || [ -L "$WORKSPACE_APP/$_rel" ]; then
          rmdir -- "$PROJ_DIR/$_rel" 2>/dev/null || true
        fi
      done < "$_list_file"

      if [ -L "$PROJ_DIR/.seed_complete" ]; then
        rm -f -- "$PROJ_DIR/.seed_complete"
      fi
      if [ ! -f "$PROJ_DIR/.seed_complete" ]; then
        (set -C; : > "$PROJ_DIR/.seed_complete")
      fi
      rm -f -- "$_list_file"
      trap - EXIT
    `,
      "syncWorkspaceToOpfs"
    );
    if (fullRes.code !== 0) {
      throw new Error(fullRes.stderr || "Full OPFS workspace sync failed");
    }
    return { synced: -1 };
  }

  function cancelPendingSync() {
    if (pendingSyncTimer !== null) {
      clearTimeout(pendingSyncTimer);
      pendingSyncTimer = null;
    }
    pendingSyncPaths.clear();
    pendingFullSync = false;
    syncRetryCount = 0;
  }

  function armBackgroundSyncTimer(delayMs) {
    if (isControllerDisposed()) return;
    const rawDelay = typeof delayMs === "object" && delayMs !== null ? delayMs.delayMs : delayMs;
    const safeDelayMs = Number.isFinite(Number(rawDelay)) ? Math.max(0, Number(rawDelay)) : 800;
    if (pendingSyncTimer !== null) {
      clearTimeout(pendingSyncTimer);
      pendingSyncTimer = null;
    }
    pendingSyncTimer = setTimeout(() => {
      pendingSyncTimer = null;
      if (isControllerDisposed()) return;
      flushSync().catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED" || isControllerDisposed()) return;
        log(`Background OPFS sync warning (${err.message})`);
        if (
          workspaceInitOk &&
          syncRetryCount < 4 &&
          (pendingFullSync || pendingSyncPaths.size > 0)
        ) {
          syncRetryCount += 1;
          const backoffMs = Math.min(15000, 1500 * 2 ** (syncRetryCount - 1));
          if (pendingSyncTimer === null) {
            armBackgroundSyncTimer(backoffMs);
          }
        }
      });
    }, safeDelayMs);
  }

  async function _flushSyncInternal() {
    assertNotDisposed("flushSync");
    if (pendingSyncTimer !== null) {
      clearTimeout(pendingSyncTimer);
      pendingSyncTimer = null;
    }
    if (!opfsMounted) {
      pendingFullSync = false;
      pendingSyncPaths.clear();
      return { ok: true, skipped: "temporary", synced: 0, flushed: false };
    }
    const doFull = pendingFullSync;
    const paths = Array.from(pendingSyncPaths);
    pendingFullSync = false;
    pendingSyncPaths.clear();

    if (!doFull && paths.length === 0) {
      return { synced: 0, flushed: false };
    }

    try {
      const res = await _syncWorkspaceToOpfsInternal(doFull ? null : paths);
      if (res?.skipped) {
        if (!isControllerDisposed()) {
          if (doFull) pendingFullSync = true;
          for (const p of paths) pendingSyncPaths.add(p);
        }
        return { ...res, flushed: false };
      }
      syncRetryCount = 0;
      return { ...res, flushed: true };
    } catch (err) {
      if (!isControllerDisposed()) {
        if (doFull) pendingFullSync = true;
        for (const p of paths) pendingSyncPaths.add(p);
      }
      throw err;
    }
  }

  function scheduleSyncToOpfs(relPaths = null, delayMs = 800) {
    if (isControllerDisposed() || !opfsMounted) return;
    const isIncremental = Array.isArray(relPaths) && relPaths.length > 0;
    if (!isIncremental && !workspaceInitOk) {
      log("Skipping scheduled full OPFS sync because workspace init has not completed");
      return;
    }
    if (isIncremental) {
      for (const p of relPaths) pendingSyncPaths.add(p);
    } else {
      pendingFullSync = true;
    }
    syncRetryCount = 0;
    armBackgroundSyncTimer(delayMs);
  }

  // --------------------------------------------------------------------------
  // 3. PostgreSQL 17 Lifecycle (Mount /dev/wdf + Start / Stop)
  // --------------------------------------------------------------------------

  async function _startPostgresInternal({ dbName = null, ensureDb } = {}) {
    assertNotDisposed("startPostgres");
    const rawDbName = dbName !== null && dbName !== undefined ? dbName : getDbName(activeProject);
    const targetDbName = validatePostgresDbName(rawDbName);
    const shouldEnsureDb = ensureDb !== undefined ? Boolean(ensureDb) : !activeProject.dbDeleted;
    log("Starting PostgreSQL 17...");

    const ensureDbBlock = shouldEnsureDb
      ? `
      TARGET_DB=${shellQuote(targetDbName)}
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
      else
        printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | grep -q 1 || \\
          ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
      fi`
      : "";

    const mountRes = await runExec(
      `
      set -e
      mkdir -p ${shellQuote(POSTGRES_MOUNT_DIR)} /data/databases/postgres
      if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ] && [ ! -x ${POSTGRES_MOUNT_DIR}/usr/lib/postgresql/17/bin/postgres ]; then
        if [ -b ${POSTGRES_DEVICE} ] && ! mountpoint -q ${shellQuote(POSTGRES_MOUNT_DIR)}; then
          mount -t erofs -o ro ${POSTGRES_DEVICE} ${shellQuote(POSTGRES_MOUNT_DIR)} 2>/dev/null || mount -o ro ${POSTGRES_DEVICE} ${shellQuote(POSTGRES_MOUNT_DIR)}
        fi
      fi
      if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ] && [ ! -x ${POSTGRES_MOUNT_DIR}/usr/lib/postgresql/17/bin/postgres ]; then
        echo "PG_MISSING"
        exit 0
      fi
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-start ${shellQuote(POSTGRES_DATA_DIR)}
      else
        if ! ${POSTGRES_MOUNT_DIR}/bin/pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
          mkdir -p ${shellQuote(POSTGRES_DATA_DIR)}
          chown -R postgres:postgres /data/databases/postgres 2>/dev/null || true
          if [ ! -f ${shellQuote(POSTGRES_DATA_DIR)}/PG_VERSION ]; then
            su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/initdb -D ${POSTGRES_DATA_DIR} --username=postgres --auth=trust"
          fi
          su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/pg_ctl -D ${POSTGRES_DATA_DIR} -l /tmp/postgres.log -o '-h 127.0.0.1 -p 5432' start"
        fi
      fi
      ${ensureDbBlock}
      echo "PG_OK"
    `,
      "startPostgres"
    );

    if (mountRes.stdout.includes("PG_MISSING")) {
      throw new Error(
        "PostgreSQL 17 disk (/dev/wdf) is not attached or /opt/postgres is unavailable."
      );
    }
    if (mountRes.code !== 0 || !mountRes.stdout.includes("PG_OK")) {
      throw new Error(mountRes.stderr || mountRes.stdout || "Failed to start PostgreSQL 17");
    }

    const db = await _inspectDatabaseInternal();
    return { ok: true, db };
  }

  async function _stopPostgresInternal() {
    assertNotDisposed("stopPostgres");
    log("Stopping PostgreSQL 17...");
    await runExec(
      `
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-stop ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-stop ${shellQuote(POSTGRES_DATA_DIR)} || true
      elif [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_ctl ] && [ -d ${shellQuote(POSTGRES_DATA_DIR)} ]; then
        su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/pg_ctl -D ${POSTGRES_DATA_DIR} -m fast stop" 2>/dev/null || true
      else
        pkill -TERM postgres 2>/dev/null || true
      fi
    `,
      "stopPostgres"
    );
    const db = await _inspectDatabaseInternal();
    return { ok: true, db };
  }

  // --------------------------------------------------------------------------
  // 4. Database Introspection, Download, Reset, Delete
  // --------------------------------------------------------------------------

  async function _inspectDatabaseInternal() {
    assertNotDisposed("inspectDatabase");
    const engine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(getDbName(activeProject));
    const sqlitePath = getSqlitePath(activeProject);

    const res = await runExec(
      `
      OPFS_MOUNTED=0
      if mountpoint -q ${OPFS_DATA_DIR} 2>/dev/null; then
        OPFS_MOUNTED=1
      fi
      PG_AVAIL=0
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ] || [ -x ${POSTGRES_MOUNT_DIR}/usr/lib/postgresql/17/bin/postgres ] || [ -b ${POSTGRES_DEVICE} ]; then
        PG_AVAIL=1
      fi
      PG_RUN=0
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_isready ] && ${POSTGRES_MOUNT_DIR}/bin/pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
        PG_RUN=1
      fi
      EXISTS=0
      SIZE=0
      if [ ${shellQuote(engine)} = "sqlite" ]; then
        TARGET=${shellQuote(sqlitePath)}
        if [ -f "$TARGET" ]; then
          EXISTS=1
          SIZE="$(stat -c '%s' "$TARGET" 2>/dev/null || echo 0)"
        elif [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
          EXISTS=1
          SIZE="$(stat -L -c '%s' ${WORKSPACE_APP_DIR}/demo_dev.db 2>/dev/null || echo 0)"
        fi
      else
        TARGET_DB=${shellQuote(dbName)}
        if [ "$PG_RUN" = "1" ] && [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
          HAS="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" -tA 2>/dev/null | tr -d '[:space:]')"
          if [ "$HAS" = "1" ]; then
            EXISTS=1
            SIZE="$(${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -d "$TARGET_DB" -tAc "SELECT pg_database_size(current_database())" 2>/dev/null | tr -d '[:space:]')"
            [ -z "$SIZE" ] && SIZE=0
          fi
        fi
      fi
      echo "OPFS_MOUNTED=$OPFS_MOUNTED"
      echo "PG_AVAIL=$PG_AVAIL"
      echo "PG_RUN=$PG_RUN"
      echo "EXISTS=$EXISTS"
      echo "SIZE=$SIZE"
    `,
      "inspectDatabase"
    );

    const out = res.stdout || "";
    const pick = (k) => {
      const m = new RegExp(`^${k}=(.*)$`, "m").exec(out);
      return m ? m[1].trim() : "";
    };

    const rawOpfsMounted = pick("OPFS_MOUNTED");
    if (rawOpfsMounted === "1" || rawOpfsMounted === "0") {
      opfsMounted = Boolean(rawOpfsMounted === "1" && checkDataDiskPersistent());
    } else if (!checkDataDiskPersistent()) {
      opfsMounted = false;
    }
    const postgresRunning = pick("PG_RUN") === "1";
    if (manualPostgresMode && !postgresRunning) {
      manualPostgresMode = false;
    }

    if (remoteClusterPg) {
      const info = {
        engine: "postgres",
        dbName: remoteClusterPg.dbName,
        pathOrHost: `postgres://postgres@${remoteClusterPg.host}:${remoteClusterPg.port}/${remoteClusterPg.dbName}`,
        sizeBytes: 0,
        exists: true,
        postgresRunning: true,
        postgresAvailable: pick("PG_AVAIL") === "1",
        opfsMounted,
        manualPostgresMode: false,
        remoteClusterPg: { ...remoteClusterPg },
      };
      emitDbChange(info);
      return info;
    }

    const info = {
      engine,
      dbName,
      pathOrHost:
        engine === "postgres"
          ? `postgres://postgres@127.0.0.1:5432/${dbName}`
          : sqlitePath,
      sizeBytes: Number(pick("SIZE")) || 0,
      exists: pick("EXISTS") === "1",
      postgresRunning,
      postgresAvailable: pick("PG_AVAIL") === "1",
      opfsMounted,
      manualPostgresMode,
      remoteClusterPg: null,
    };

    emitDbChange(info);
    return info;
  }

  async function _inspectProjectRepoInternal() {
    assertNotDisposed("inspectProjectRepo");
    const res = await runExec(
      `
      MAX_BYTES=${MAX_INSPECT_FILE_BYTES}
      MAX_REPOS=${MAX_REPO_CANDIDATES}
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      get_file_size_bytes() {
        _gsz="$(stat -c '%s' "$1" 2>/dev/null || stat -f '%z' "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null | tr -d '[:space:]')"
        case "$_gsz" in
          ''|*[!0-9]*) return 1 ;;
        esac
        printf '%s' "$_gsz"
      }
      emit_ws_file_b64() {
        _ew_key="$1"
        _ew_rel="$2"
        is_safe_contained_path "$WORKSPACE_APP" "$_ew_rel" || return 0
        _ew_abs="$WORKSPACE_APP/$_ew_rel"
        [ -f "$_ew_abs" ] && [ ! -L "$_ew_abs" ] || return 0
        _ew_sz="$(get_file_size_bytes "$_ew_abs")" || return 0
        [ "$_ew_sz" -le "$MAX_BYTES" ] || return 0
        printf '%s=' "$_ew_key"
        base64 < "$_ew_abs" | tr -d '\\n\\r'
        printf '\\n'
      }
      cd "$WORKSPACE_APP" 2>/dev/null || exit 0
      [ ! -L "$WORKSPACE_APP" ] || exit 0
      resolve_root_realpath "$WORKSPACE_APP" || exit 0
      emit_ws_file_b64 "MIX_EXS_B64" "mix.exs"
      if [ -d "$WORKSPACE_APP/config" ] && [ ! -L "$WORKSPACE_APP/config" ]; then
        emit_ws_file_b64 "DEV_EXS_B64" "config/dev.exs"
        emit_ws_file_b64 "TEST_EXS_B64" "config/test.exs"
      fi
      if [ -d "$WORKSPACE_APP/lib" ] && [ ! -L "$WORKSPACE_APP/lib" ]; then
        _cnt_file="/tmp/phx_repo_scan_cnt.$$"
        trap 'rm -f -- "$_cnt_file"' EXIT
        : > "$_cnt_file"
        find -P lib \\( -name deps -o -name _build -o -name .git -o -name node_modules -o -name .elixir_ls -o -name .expert -o -name .opfs_deps -o -name .opfs_build \\) -prune -o -type f -name '*.ex' -exec sh -c '
          _ws="$1"; _real_ws="$2"; _cnt_file="$3"; _max_bytes="$4"; _max_repos="$5"; shift 5
          _nl="$(printf "\\nX")"; _nl="\${_nl%X}"
          _cr="$(printf "\\r")"
          for _raw in "$@"; do
            _n="$(wc -l < "$_cnt_file" 2>/dev/null | tr -d " \\t\\r\\n")"
            [ -n "$_n" ] || _n=0
            [ "$_n" -lt "$_max_repos" ] || exit 0
            _rf="\${_raw#./}"
            case "$_rf" in
              *"$_nl"*|*"$_cr"*|*"\\\\"*|""|"."|"/"*|*"/"|*"/.."|"../"*|*"/../"*|".."|*"/."|"./"*|*"/./"*|*"//"*) continue ;;
            esac
            case "$_rf" in
              lib/*.ex) ;;
              *) continue ;;
            esac
            _cur="$_ws"
            _rem="$_rf"
            _ok=1
            while [ -n "$_rem" ]; do
              case "$_rem" in
                */*) _seg="\${_rem%%/*}"; _rem="\${_rem#*/}" ;;
                *) _seg="$_rem"; _rem="" ;;
              esac
              [ -n "$_seg" ] && [ "$_seg" != "." ] && [ "$_seg" != ".." ] || { _ok=0; break; }
              _cur="$_cur/$_seg"
              if [ -L "$_cur" ]; then _ok=0; break; fi
            done
            [ "$_ok" = "1" ] || continue
            case "$_real_ws/$_rf" in
              "$_real_ws"/*) ;;
              *) continue ;;
            esac
            _abs="$_ws/$_rf"
            [ -f "$_abs" ] && [ ! -L "$_abs" ] || continue
            _sz="$(stat -c "%s" "$_abs" 2>/dev/null || stat -f "%z" "$_abs" 2>/dev/null || wc -c < "$_abs" 2>/dev/null | tr -d " \\t\\r\\n")"
            case "$_sz" in ""|*[!0-9]*) continue ;; esac
            [ "$_sz" -le "$_max_bytes" ] || continue
            grep -qE "(^|[^A-Za-z0-9_])use([[:space:]]*\\([[:space:]]*|[[:space:]]+)Ecto\\.Repo([^A-Za-z0-9_.]|$)" "$_abs" 2>/dev/null || continue
            printf "x\\n" >> "$_cnt_file"
            printf "REPO_FILE_B64="
            printf "%s" "$_rf" | base64 | tr -d "\\n\\r"
            printf "\\n"
            printf "REPO_CONTENT_B64="
            base64 < "$_abs" | tr -d "\\n\\r"
            printf "\\n"
          done
        ' _ "$WORKSPACE_APP" "$_SC_REAL_ROOT" "$_cnt_file" "$MAX_BYTES" "$MAX_REPOS" {} + 2>/dev/null || true
        rm -f -- "$_cnt_file"
        trap - EXIT
      fi
    `,
      "inspectProjectRepo"
    );

    const lines = String(res.stdout || "").split(/\r?\n/);
    const decoder = new TextDecoder("utf-8", { fatal: false });
    const decodeB64TextCapped = (b64, maxBytes = MAX_INSPECT_FILE_BYTES) => {
      try {
        const bytes = decodeBase64ToBytes(b64);
        if (bytes.byteLength > maxBytes) return null;
        return decoder.decode(bytes);
      } catch {
        return null;
      }
    };

    let mixExsContent = "";
    let devExsContent = "";
    let testExsContent = "";
    let hasMixExs = false;
    let hasDevExs = false;
    let hasTestExs = false;
    const rawRepoCandidates = [];
    let currentRepoPath = null;

    for (const line of lines) {
      if (line.startsWith("MIX_EXS_B64=")) {
        const text = decodeB64TextCapped(line.slice("MIX_EXS_B64=".length));
        if (text !== null) {
          hasMixExs = true;
          mixExsContent = text;
        }
      } else if (line.startsWith("DEV_EXS_B64=")) {
        const text = decodeB64TextCapped(line.slice("DEV_EXS_B64=".length));
        if (text !== null) {
          hasDevExs = true;
          devExsContent = text;
        }
      } else if (line.startsWith("TEST_EXS_B64=")) {
        const text = decodeB64TextCapped(line.slice("TEST_EXS_B64=".length));
        if (text !== null) {
          hasTestExs = true;
          testExsContent = text;
        }
      } else if (line.startsWith("REPO_FILE_B64=")) {
        currentRepoPath = null;
        if (rawRepoCandidates.length >= MAX_REPO_CANDIDATES) continue;
        const decodedPath = decodeB64TextCapped(line.slice("REPO_FILE_B64=".length), 1024);
        if (
          typeof decodedPath === "string" &&
          decodedPath.length > 0 &&
          !/^\s|\s$/.test(decodedPath) &&
          !/[\u0000-\u001f\u007f]/.test(decodedPath)
        ) {
          const checkPath = validateRelativeUploadPath(decodedPath);
          if (
            checkPath.ok &&
            checkPath.path === decodedPath &&
            checkPath.path.startsWith("lib/") &&
            checkPath.path.endsWith(".ex")
          ) {
            currentRepoPath = checkPath.path;
          }
        }
      } else if (line.startsWith("REPO_CONTENT_B64=") && currentRepoPath) {
        if (rawRepoCandidates.length < MAX_REPO_CANDIDATES) {
          const content = decodeB64TextCapped(line.slice("REPO_CONTENT_B64=".length));
          if (content !== null) {
            rawRepoCandidates.push({
              relPath: currentRepoPath,
              content,
            });
          }
        }
        currentRepoPath = null;
      }
    }

    rawRepoCandidates.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));

    const mixOtpApp = hasMixExs ? parseMixAppName(mixExsContent) : null;
    const parsedRepos = [];
    for (const cand of rawRepoCandidates) {
      const checkPath = validateRelativeUploadPath(cand.relPath);
      if (
        !checkPath.ok ||
        checkPath.path !== cand.relPath ||
        !checkPath.path.startsWith("lib/") ||
        !checkPath.path.endsWith(".ex")
      ) {
        continue;
      }
      const parsed = parseRepoModule(cand.content);
      if (parsed) {
        parsedRepos.push({
          relPath: checkPath.path,
          content: cand.content,
          ...parsed,
        });
      }
    }

    const soleRepo = parsedRepos.length === 1 ? parsedRepos[0] : null;
    const otpApp = mixOtpApp || soleRepo?.otpApp || null;
    const repoOtpApp = soleRepo?.otpApp || null;
    const repoModule = soleRepo?.moduleName || null;
    const adapter = soleRepo?.adapter || null;
    const devStanza =
      hasDevExs && otpApp && repoModule
        ? findConfigRepoStanza(devExsContent, otpApp, repoModule)
        : null;
    const devConfigDbName =
      devStanza && otpApp && repoModule
        ? extractPostgresDbNameFromConfig(devExsContent, otpApp, repoModule)
        : null;
    const devConfigUsesEnv = devStanza ? stanzaReferencesDbEnvVar(devStanza.text) : false;

    let canAutoSwitch = false;
    let reason = null;
    if (!hasMixExs || !mixOtpApp) {
      reason = "Could not detect OTP application name in mix.exs";
    } else if (parsedRepos.length === 0) {
      reason = "Could not locate an Ecto.Repo module under lib";
    } else if (parsedRepos.length > 1) {
      reason = "Multiple Ecto.Repo modules detected under lib";
    } else if (soleRepo.otpApp !== mixOtpApp) {
      reason = "Repo otp_app does not match mix.exs application name";
    } else if (soleRepo.adapter !== "sqlite" && soleRepo.adapter !== "postgres") {
      reason = "Repo uses an unsupported or dynamic Ecto adapter";
    } else if (!hasDevExs) {
      reason = "config/dev.exs was not found in workspace";
    } else if (!devStanza) {
      reason = "Could not locate an unambiguous Repo configuration stanza in config/dev.exs";
    } else {
      canAutoSwitch = true;
    }

    return {
      otpApp,
      mixOtpApp,
      repoOtpApp,
      repoFile: soleRepo?.relPath || null,
      repoFiles: parsedRepos.map((r) => r.relPath),
      repoModule,
      adapter,
      hasMixExs,
      hasDevExs,
      hasTestExs,
      hasDevRepoStanza: Boolean(devStanza),
      devConfigDbName,
      devConfigUsesEnv,
      canAutoSwitch,
      reason,
      mixExsContent,
      repoExContent: soleRepo?.content || "",
      devExsContent,
      testExsContent,
    };
  }

  async function _getDatabaseConfigSnippetInternal(opts = {}) {
    assertNotDisposed("getDatabaseConfigSnippet");
    const targetEngine =
      typeof opts === "string"
        ? opts
        : opts?.targetEngine === "sqlite"
          ? "sqlite"
          : "postgres";
    const repoInfo = await _inspectProjectRepoInternal();
    const otpApp = repoInfo.otpApp || "demo";
    const repoModule = repoInfo.repoModule || "Demo.Repo";
    let pgProjectForDb = activeProject;
    if (targetEngine === "postgres") {
      const candidateCustom =
        activeProject.dbEngine === "postgres" && isAllowedPostgresDbName(activeProject.customDbName)
          ? activeProject.customDbName
          : activeProject.dbEngine === "sqlite" && isAllowedPostgresDbName(activeProject.savedPgDbName)
            ? activeProject.savedPgDbName
            : null;
      let safeCandidateCustom = null;
      if (candidateCustom) {
        const otherClaimed = await getOtherProjectClaimedDbNames(activeProject.slug);
        if (isCustomPgDbNamePermitted(candidateCustom, otherClaimed)) {
          safeCandidateCustom = candidateCustom;
        }
      }
      pgProjectForDb = {
        ...activeProject,
        dbEngine: "postgres",
        customDbName: safeCandidateCustom,
      };
    }
    const dbName = getDbName(pgProjectForDb);
    const snippet =
      targetEngine === "sqlite"
        ? buildSqliteDevExsSnippet({
            otpApp,
            repoModule,
            defaultDbFile: `${otpApp}_dev.db`,
          })
        : buildPostgresDevExsSnippet({ otpApp, repoModule, dbName });

    return {
      snippet,
      otpApp,
      repoModule,
      dbName,
      adapter: repoInfo.adapter,
      canAutoSwitch: repoInfo.canAutoSwitch,
      reason: repoInfo.reason,
    };
  }

  async function readOptionalWorkspaceText(relPath) {
    const check = validateRelativeUploadPath(relPath);
    if (!check.ok) return null;
    const cleanRel = check.path;
    const absPath = `${WORKSPACE_APP_DIR}/${cleanRel}`;
    const res = await runExec(
      `
      MAX_BYTES=${MAX_INSPECT_FILE_BYTES}
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if is_safe_contained_path "$WORKSPACE_APP" ${shellQuote(cleanRel)} && [ -f ${shellQuote(absPath)} ] && [ ! -L ${shellQuote(absPath)} ]; then
        _sz="$(stat -c '%s' ${shellQuote(absPath)} 2>/dev/null || stat -f '%z' ${shellQuote(absPath)} 2>/dev/null || wc -c < ${shellQuote(absPath)} 2>/dev/null | tr -d '[:space:]')"
        case "$_sz" in
          ''|*[!0-9]*) exit 0 ;;
        esac
        if [ "$_sz" -le "$MAX_BYTES" ]; then
          printf 'FILE_B64='
          base64 < ${shellQuote(absPath)} | tr -d '\\n\\r'
          printf '\\n'
        fi
      fi
    `,
      "readOptionalWorkspaceText"
    );
    const line = String(res.stdout || "")
      .split(/\r?\n/)
      .find((l) => l.startsWith("FILE_B64="));
    if (!line) return null;
    try {
      const bytes = decodeBase64ToBytes(line.slice("FILE_B64=".length));
      if (bytes.byteLength > MAX_INSPECT_FILE_BYTES) return null;
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      return null;
    }
  }

  async function _switchDatabaseEngineInternal(
    targetEngine,
    { onOutput = null, onStep = null, rollbackTimeoutMs = 25000 } = {}
  ) {
    assertNotDisposed("switchDatabaseEngine");
    if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
      throw new Error("Target database engine must be postgres or sqlite");
    }
    const wasRemotePg = Boolean(remoteClusterPg);
    const prevRemote = remoteClusterPg;
    const prevBackup = preRemotePgBackup;
    const emitStep = (msg) => {
      if (typeof onStep === "function" && !isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };

    emitStep("Inspecting project configuration");
    const repoInfo = await _inspectProjectRepoInternal();
    const snippetOtpApp = repoInfo.otpApp || "demo";
    const snippetRepoModule = repoInfo.repoModule || "Demo.Repo";
    const defaultProjectPgDbName = validatePostgresDbName(`${slugToDbName(activeProject.slug)}_dev`);
    let targetPgDbName = defaultProjectPgDbName;
    let nextPostgresCustomDbName = null;
    if (targetEngine === "postgres") {
      const candidateCustom =
        activeProject.dbEngine === "postgres" && isAllowedPostgresDbName(activeProject.customDbName)
          ? activeProject.customDbName
          : activeProject.dbEngine === "sqlite" && isAllowedPostgresDbName(activeProject.savedPgDbName)
            ? activeProject.savedPgDbName
            : null;
      if (candidateCustom) {
        const otherClaimed = await getOtherProjectClaimedDbNames(activeProject.slug);
        if (isCustomPgDbNamePermitted(candidateCustom, otherClaimed)) {
          targetPgDbName = validatePostgresDbName(candidateCustom);
          if (targetPgDbName !== defaultProjectPgDbName) {
            nextPostgresCustomDbName = targetPgDbName;
          }
        }
      }
    }

    const configSnippet =
      targetEngine === "postgres"
        ? buildPostgresDevExsSnippet({
            otpApp: snippetOtpApp,
            repoModule: snippetRepoModule,
            dbName: targetPgDbName,
          })
        : buildSqliteDevExsSnippet({
            otpApp: snippetOtpApp,
            repoModule: snippetRepoModule,
            defaultDbFile: `${snippetOtpApp}_dev.db`,
          });

    const backupMixLock = async (backupPath) => {
      const bakRes = await runExec(
        `
        set -e
        WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
        BAK=${shellQuote(backupPath)}
        ${WORKSPACE_SYNC_HELPERS_SH}
        rm -f -- "$BAK"
        if is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ]; then
          cp -p -- "$WORKSPACE_APP/mix.lock" "$BAK"
          echo "MIX_LOCK_BACKED_UP=1"
        else
          echo "MIX_LOCK_BACKED_UP=0"
        fi
      `,
        "switchDatabaseEngineBackupMixLock"
      );
      return {
        backedUp: bakRes.stdout.includes("MIX_LOCK_BACKED_UP=1"),
        absentBefore: bakRes.stdout.includes("MIX_LOCK_BACKED_UP=0"),
      };
    };

    const restoreMixLock = async (backupPath, { backedUp, absentBefore }) => {
      if (backedUp) {
        const tmpLock = `${WORKSPACE_APP_DIR}/mix.lock.phx_tmp.${Date.now()}_${Math.floor(Math.random() * 100000)}`;
        await runExec(
          `
          set -e
          WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
          BAK=${shellQuote(backupPath)}
          TMP=${shellQuote(tmpLock)}
          ${WORKSPACE_SYNC_HELPERS_SH}
          if [ -f "$BAK" ] && is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ ! -L "$WORKSPACE_APP/mix.lock" ] && [ ! -d "$WORKSPACE_APP/mix.lock" ]; then
            cp -p -- "$BAK" "$TMP" && mv -f -- "$TMP" "$WORKSPACE_APP/mix.lock" || { rm -f -- "$TMP"; exit 1; }
          fi
        `,
          "switchDatabaseEngineRestoreMixLock"
        ).catch(() => {});
      } else if (absentBefore) {
        await runExec(
          `
          WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
          ${WORKSPACE_SYNC_HELPERS_SH}
          if is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ]; then
            rm -f -- "$WORKSPACE_APP/mix.lock"
          fi
        `,
          "switchDatabaseEngineCleanupNewMixLock"
        ).catch(() => {});
      }
    };

    if (targetEngine === "postgres") {
      const pgSwitchSteps = [
        "Start PostgreSQL 17",
        "Stop Phoenix server",
        "Compile and migrate database",
        "Start Phoenix server",
      ];
      // Start Postgres with ensureDb: false first so we can check DB_EXISTED accurately
      // before ecto.create and avoid running seeds.exs on an existing Postgres database.
      emitStep("Mounting and starting PostgreSQL 17");
      await _startPostgresInternal({ dbName: targetPgDbName, ensureDb: false });

      if (!wasRemotePg && activeProject.dbEngine === "postgres" && repoInfo.adapter === "postgres") {
        if (!activeProject.dbDeleted) {
          await _startPostgresInternal({ dbName: targetPgDbName, ensureDb: true });
        }
        manualPostgresMode = false;
        await writePhxEnvFile(activeProject, { includePostgres: false });
        const db = await _inspectDatabaseInternal();
        return {
          ok: true,
          switched: false,
          alreadyActive: true,
          changedFiles: [],
          configSnippet,
          db,
        };
      }

      if (!repoInfo.canAutoSwitch) {
        await _startPostgresInternal({ dbName: targetPgDbName, ensureDb: true });
        remoteClusterPg = null;
        preRemotePgBackup = null;
        manualPostgresMode = true;
        await writePhxEnvFile(activeProject, { includePostgres: true });
        const db = await _inspectDatabaseInternal();
        return {
          ok: true,
          switched: false,
          manualRequired: true,
          reason: repoInfo.reason,
          changedFiles: [],
          configSnippet,
          db,
        };
      }

      const repoPatch = patchRepoExAdapter(repoInfo.repoExContent, "postgres");
      const devPatch = patchDevExsRepoConfig(repoInfo.devExsContent, {
        otpApp: repoInfo.otpApp,
        repoModule: repoInfo.repoModule,
        targetEngine: "postgres",
        dbName: targetPgDbName,
      });
      const testPatch = repoInfo.hasTestExs
        ? patchTestExsRepoConfig(repoInfo.testExsContent, {
            otpApp: repoInfo.otpApp,
            repoModule: repoInfo.repoModule,
            targetEngine: "postgres",
            dbName: targetPgDbName,
          })
        : { ok: true, content: "", changed: false };
      const mixPatch = ensureMixDep(repoInfo.mixExsContent, "postgrex", ">= 0.0.0");

      if (!repoPatch.ok || !devPatch.ok || !testPatch.ok || !mixPatch.ok) {
        const reason =
          (!repoPatch.ok && repoPatch.reason) ||
          (!devPatch.ok && devPatch.reason) ||
          (!testPatch.ok && testPatch.reason) ||
          (!mixPatch.ok && mixPatch.reason) ||
          "Automatic PostgreSQL configuration patching is unavailable";
        await _startPostgresInternal({ dbName: targetPgDbName, ensureDb: true });
        remoteClusterPg = null;
        preRemotePgBackup = null;
        manualPostgresMode = true;
        await writePhxEnvFile(activeProject, { includePostgres: true });
        const db = await _inspectDatabaseInternal();
        return {
          ok: true,
          switched: false,
          manualRequired: true,
          reason,
          changedFiles: [],
          configSnippet,
          db,
        };
      }

      const patchPlan = [];
      if (repoPatch.changed) {
        patchPlan.push({
          relPath: repoInfo.repoFile,
          absPath: `${WORKSPACE_APP_DIR}/${repoInfo.repoFile}`,
          original: repoInfo.repoExContent,
          next: repoPatch.content,
        });
      }
      if (devPatch.changed) {
        patchPlan.push({
          relPath: "config/dev.exs",
          absPath: `${WORKSPACE_APP_DIR}/config/dev.exs`,
          original: repoInfo.devExsContent,
          next: devPatch.content,
        });
      }
      if (repoInfo.hasTestExs && testPatch.changed) {
        patchPlan.push({
          relPath: "config/test.exs",
          absPath: `${WORKSPACE_APP_DIR}/config/test.exs`,
          original: repoInfo.testExsContent,
          next: testPatch.content,
        });
      }
      if (mixPatch.changed) {
        patchPlan.push({
          relPath: "mix.exs",
          absPath: `${WORKSPACE_APP_DIR}/mix.exs`,
          original: repoInfo.mixExsContent,
          next: mixPatch.content,
        });
      }
      if (repoInfo.otpApp === "demo") {
        const homeLiveOrig = await readOptionalWorkspaceText("lib/demo_web/live/home_live.ex");
        if (homeLiveOrig) {
          const homePatch = patchLegacyBlankHomeLive(homeLiveOrig);
          if (homePatch.changed) {
            patchPlan.push({
              relPath: "lib/demo_web/live/home_live.ex",
              absPath: `${WORKSPACE_APP_DIR}/lib/demo_web/live/home_live.ex`,
              original: homeLiveOrig,
              next: homePatch.content,
            });
          }
        }
      }

      const changedPaths = patchPlan.map((p) => p.relPath);
      const changedFiles = patchPlan.map((p) => ({ path: p.relPath, content: p.next }));
      const prevProject = { ...activeProject };
      const prevManual = manualPostgresMode;
      const mixLockBackupPath = `/tmp/phx_mix_lock_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}`;
      let mixLockBackupState = { backedUp: false, absentBefore: false };
      let stoppedPhoenix = false;
      let restarted = false;
      let committed = false;

      log(`Switching project "${activeProject.slug}" to PostgreSQL 17 (${targetPgDbName})...`);

      try {
        emitServerState("restarting", "Switching project to PostgreSQL 17", {
          title: "Switching to PostgreSQL 17",
          steps: pgSwitchSteps,
          activeIndex: 1,
        });
        emitStep("Stopping Phoenix server");
        stoppedPhoenix = true;
        await stopPhoenixProcess();
        await runExec(
          buildSafeClearAppBuildSh(repoInfo.otpApp),
          "switchDatabaseEngineClearBuild"
        ).catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });

        emitStep("Updating repo.ex and dev.exs");
        mixLockBackupState = await backupMixLock(mixLockBackupPath);

        for (const item of patchPlan) {
          await writeWorkspaceTextFileAtomic(item.relPath, item.next, "switchDatabaseEnginePatch");
        }

        // Keep activeProject updated in memory only; defer active_project.json commit until verified!
        remoteClusterPg = null;
        preRemotePgBackup = null;
        manualPostgresMode = false;
        const nextProject = {
          ...activeProject,
          dbEngine: "postgres",
          dbDeleted: false,
          customDbName: nextPostgresCustomDbName,
          savedPgDbName: null,
        };
        activeProject = nextProject;
        await writePhxEnvFile(nextProject, { includePostgres: false });

        const depsGetLines = mixPatch.changed
          ? ["mix deps.get", 'echo "PHX_RAN_DEPS_GET=1"']
          : [
              "if [ ! -d deps/postgrex ]; then",
              "  mix deps.get",
              '  echo "PHX_RAN_DEPS_GET=1"',
              "fi",
            ];

        emitServerState("compiling", "Compiling and migrating database", {
          title: "Switching to PostgreSQL 17",
          steps: pgSwitchSteps,
          activeIndex: 2,
        });
        emitStep(
          mixPatch.changed
            ? "Installing deps, compiling and migrating"
            : "Compiling and migrating database"
        );
        // Run compile, ecto.create, ecto.migrate, and seeds in ONE BEAM VM via `mix do`
        // to avoid paying 3-4 separate BEAM cold-start penalties in the browser VM.
        const mixScript = [
          "set -e",
          buildMixEnvHeader(nextProject, { includePostgres: false }),
          `TARGET_DB=${shellQuote(targetPgDbName)}`,
          "DB_EXISTED=0",
          `if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then`,
          `  _has_pg_db="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" -tA 2>/dev/null | tr -d '[:space:]')"`,
          '  if [ "$_has_pg_db" = "1" ]; then',
          "    DB_EXISTED=1",
          "  fi",
          "fi",
          ...depsGetLines,
          'if [ "$DB_EXISTED" = "0" ] && [ -f priv/repo/seeds.exs ]; then',
          "  mix do compile, ecto.create, ecto.migrate, run priv/repo/seeds.exs",
          "else",
          "  mix do compile, ecto.create, ecto.migrate",
          "fi",
        ].join("\n");

        const migRes = await runStreamingShell(mixScript, { cwd: WORKSPACE_APP_DIR, onOutput });
        if (migRes.code !== 0) {
          const nifHint = detectNifCompilerError(migRes.stderr || migRes.stdout);
          throw new Error(
            nifHint ||
              migRes.stderr?.trim() ||
              migRes.stdout?.trim() ||
              "PostgreSQL compile or migration failed during engine switch"
          );
        }
        const ranDepsGet =
          mixPatch.changed || String(migRes.stdout || "").includes("PHX_RAN_DEPS_GET=1");

        emitServerState("starting", "Restarting Phoenix server", {
          title: "Switching to PostgreSQL 17",
          steps: pgSwitchSteps,
          activeIndex: 3,
        });
        emitStep("Restarting Phoenix server");
        const restartRes = await _restartPhoenixInternal({
          fetchDeps: false,
          needCompile: false,
          skipStop: true,
          callerManagesRollback: true,
          onOutput,
        });
        if (!restartRes?.ok) {
          const restartErr = new Error(
            restartRes?.nifHint ||
              restartRes?.error ||
              "Failed to restart Phoenix after switching to PostgreSQL 17"
          );
          restartErr.restart = restartRes;
          throw restartErr;
        }

        restarted = true;
        committed = true;

        const ephemeralPaths =
          wasRemotePg && Array.isArray(prevBackup?.files)
            ? prevBackup.files.map((f) => f.relPath).filter(Boolean)
            : [];
        const syncPaths = Array.from(
          new Set([...changedPaths, ...ephemeralPaths, ...(ranDepsGet ? ["mix.lock"] : [])])
        );
        if (opfsMounted) {
          try {
            if (workspaceInitOk && syncPaths.length > 0) {
              await _syncWorkspaceToOpfsInternal(syncPaths);
            }
          } catch (syncErr) {
            if (syncErr?.code === "WORKSPACE_DISPOSED") throw syncErr;
            log(`Post-switch OPFS sync warning (${syncErr?.message || syncErr})`);
            if (syncPaths.length > 0) {
              scheduleSyncToOpfs(syncPaths);
            }
          }
          try {
            await persistActiveProjectMeta(nextProject);
          } catch (metaErr) {
            if (metaErr?.code === "WORKSPACE_DISPOSED") throw metaErr;
            log(`Post-switch metadata persist warning (${metaErr?.message || metaErr})`);
          }
          if (workspaceInitOk) {
            await persistExtraDepsToOpfs({
              copyDeps: ranDepsGet,
              includeAppBuild: true,
              appName: repoInfo.otpApp || "demo",
            }).catch((depErr) => {
              if (depErr?.code === "WORKSPACE_DISPOSED") throw depErr;
            });
          }
        }

        let db = null;
        try {
          db = await _inspectDatabaseInternal();
        } catch (inspectErr) {
          if (inspectErr?.code === "WORKSPACE_DISPOSED") throw inspectErr;
          log(`Post-switch DB inspect warning (${inspectErr?.message || inspectErr})`);
        }
        return {
          ok: true,
          switched: true,
          changedFiles,
          configSnippet,
          db,
          restart: restartRes,
        };
      } catch (err) {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        let rollbackReady = { ok: false };
        if (!committed && !isControllerDisposed()) {
          log("Rolling back failed PostgreSQL engine switch...");
          for (const item of patchPlan) {
            await writeWorkspaceTextFileAtomic(
              item.relPath,
              item.original,
              "switchDatabaseEngineRollback"
            ).catch(() => {});
          }
          await restoreMixLock(mixLockBackupPath, mixLockBackupState);
          await runExec(
            buildSafeClearAppBuildSh(repoInfo.otpApp, { touchSources: true }),
            "switchDatabaseEngineRollbackBuild"
          ).catch(() => {});
          remoteClusterPg = prevRemote;
          preRemotePgBackup = prevBackup;
          activeProject = prevProject;
          manualPostgresMode = prevManual;
          await writePhxEnvFile(prevProject, { includePostgres: prevManual }).catch(() => {});
          if (
            (!prevRemote && prevProject.dbEngine === "sqlite" && !prevManual) ||
            (prevRemote && prevBackup?.prevProject?.dbEngine === "sqlite")
          ) {
            await _stopPostgresInternal().catch(() => {});
          }
          if (stoppedPhoenix) {
            await stopPhoenixProcess().catch(() => {});
            let startedRollbackSup = false;
            try {
              await startPhoenixSupervisor({ needCompile: true });
              startedRollbackSup = true;
              restarted = true;
            } catch {
              await runExec(
                `rm -f ${shellQuote(PHX_RESTART_FLAG)}`,
                "switchDatabaseEngineRollbackCleanup"
              ).catch(() => {});
            }
            if (startedRollbackSup && !isControllerDisposed()) {
              rollbackReady = await pollPhoenixReady(rollbackTimeoutMs).catch(() => ({
                ok: false,
              }));
            }
          }
          await _inspectDatabaseInternal().catch(() => {});
        }
        emitServerState(
          rollbackReady?.ok ? "ready" : "error",
          rollbackReady?.ok
            ? "Phoenix recovered after engine switch failure"
            : err?.message || "Failed to switch database engine to PostgreSQL 17"
        );
        throw err;
      } finally {
        if (!isControllerDisposed()) {
          await runExec(`rm -f -- ${shellQuote(mixLockBackupPath)}`, "switchDatabaseEngineMixLockCleanup").catch(
            () => {}
          );
          if (!restarted && stoppedPhoenix) {
            await runExec(
              `rm -f ${shellQuote(PHX_RESTART_FLAG)}`,
              "switchDatabaseEngineCleanup"
            ).catch(() => {});
          }
        }
      }
    }

    // Target "sqlite"
    if (!wasRemotePg && activeProject.dbEngine === "sqlite" && repoInfo.adapter !== "postgres") {
      const preDb = await _inspectDatabaseInternal();
      const wasManualOrRunning = Boolean(manualPostgresMode || preDb.postgresRunning);
      manualPostgresMode = false;
      if (preDb.postgresRunning) {
        await _stopPostgresInternal();
      }
      await writePhxEnvFile(activeProject, { includePostgres: false });
      const db = await _inspectDatabaseInternal();
      return {
        ok: true,
        switched: false,
        alreadyActive: !wasManualOrRunning,
        changedFiles: [],
        configSnippet,
        db,
      };
    }

    if (!repoInfo.canAutoSwitch) {
      remoteClusterPg = null;
      preRemotePgBackup = null;
      manualPostgresMode = false;
      await _stopPostgresInternal().catch(() => {});
      await writePhxEnvFile(activeProject, { includePostgres: false });
      const db = await _inspectDatabaseInternal();
      return {
        ok: true,
        switched: false,
        manualRequired: true,
        reason: repoInfo.reason,
        changedFiles: [],
        configSnippet,
        db,
      };
    }

    const defaultDbFile = `${repoInfo.otpApp}_dev.db`;
    const repoPatch = patchRepoExAdapter(repoInfo.repoExContent, "sqlite");
    const devPatch = patchDevExsRepoConfig(repoInfo.devExsContent, {
      otpApp: repoInfo.otpApp,
      repoModule: repoInfo.repoModule,
      targetEngine: "sqlite",
      defaultDbFile,
    });
    const testPatch = repoInfo.hasTestExs
      ? patchTestExsRepoConfig(repoInfo.testExsContent, {
          otpApp: repoInfo.otpApp,
          repoModule: repoInfo.repoModule,
          targetEngine: "sqlite",
          dbName: targetPgDbName,
        })
      : { ok: true, content: "", changed: false };
    const mixPatch = ensureMixDep(repoInfo.mixExsContent, "ecto_sqlite3", "~> 0.27.0");

    if (!repoPatch.ok || !devPatch.ok || !testPatch.ok || !mixPatch.ok) {
      const reason =
        (!repoPatch.ok && repoPatch.reason) ||
        (!devPatch.ok && devPatch.reason) ||
        (!testPatch.ok && testPatch.reason) ||
        (!mixPatch.ok && mixPatch.reason) ||
        "Automatic SQLite configuration patching is unavailable";
      remoteClusterPg = null;
      preRemotePgBackup = null;
      manualPostgresMode = false;
      await _stopPostgresInternal().catch(() => {});
      await writePhxEnvFile(activeProject, { includePostgres: false });
      const db = await _inspectDatabaseInternal();
      return {
        ok: true,
        switched: false,
        manualRequired: true,
        reason,
        changedFiles: [],
        configSnippet,
        db,
      };
    }

    const patchPlan = [];
    if (repoPatch.changed) {
      patchPlan.push({
        relPath: repoInfo.repoFile,
        absPath: `${WORKSPACE_APP_DIR}/${repoInfo.repoFile}`,
        original: repoInfo.repoExContent,
        next: repoPatch.content,
      });
    }
    if (devPatch.changed) {
      patchPlan.push({
        relPath: "config/dev.exs",
        absPath: `${WORKSPACE_APP_DIR}/config/dev.exs`,
        original: repoInfo.devExsContent,
        next: devPatch.content,
      });
    }
    if (repoInfo.hasTestExs && testPatch.changed) {
      patchPlan.push({
        relPath: "config/test.exs",
        absPath: `${WORKSPACE_APP_DIR}/config/test.exs`,
        original: repoInfo.testExsContent,
        next: testPatch.content,
      });
    }
    if (mixPatch.changed) {
      patchPlan.push({
        relPath: "mix.exs",
        absPath: `${WORKSPACE_APP_DIR}/mix.exs`,
        original: repoInfo.mixExsContent,
        next: mixPatch.content,
      });
    }
    if (repoInfo.otpApp === "demo") {
      const homeLiveOrig = await readOptionalWorkspaceText("lib/demo_web/live/home_live.ex");
      if (homeLiveOrig) {
        const homePatch = patchLegacyBlankHomeLive(homeLiveOrig);
        if (homePatch.changed) {
          patchPlan.push({
            relPath: "lib/demo_web/live/home_live.ex",
            absPath: `${WORKSPACE_APP_DIR}/lib/demo_web/live/home_live.ex`,
            original: homeLiveOrig,
            next: homePatch.content,
          });
        }
      }
    }

    const changedPaths = patchPlan.map((p) => p.relPath);
    const changedFiles = patchPlan.map((p) => ({ path: p.relPath, content: p.next }));
    const prevProject = { ...activeProject };
    const prevManual = manualPostgresMode;
    let preservedPgDbName = null;
    const candidatePrevPg =
      prevProject.dbEngine === "postgres" && isAllowedPostgresDbName(prevProject.customDbName)
        ? prevProject.customDbName
        : isAllowedPostgresDbName(prevProject.savedPgDbName)
          ? prevProject.savedPgDbName
          : null;
    if (candidatePrevPg) {
      const otherClaimed = await getOtherProjectClaimedDbNames(prevProject.slug);
      if (isCustomPgDbNamePermitted(candidatePrevPg, otherClaimed)) {
        preservedPgDbName = candidatePrevPg;
      }
    }
    const nextProject = {
      ...activeProject,
      dbEngine: "sqlite",
      dbDeleted: false,
      customDbName: null,
      savedPgDbName: preservedPgDbName,
    };
    const nextSqlitePath = getSqlitePath(nextProject);
    const mixLockBackupPath = `/tmp/phx_mix_lock_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}`;
    let mixLockBackupState = { backedUp: false, absentBefore: false };
    let stoppedPhoenix = false;
    let restarted = false;
    let committed = false;

    log(`Switching project "${activeProject.slug}" to SQLite...`);

    const sqliteSwitchSteps = [
      "Stop Phoenix server",
      "Compile and migrate database",
      "Start Phoenix server",
    ];
    try {
      emitServerState("restarting", "Switching project to SQLite", {
        title: "Switching to SQLite",
        steps: sqliteSwitchSteps,
        activeIndex: 0,
      });
      emitStep("Stopping Phoenix server");
      stoppedPhoenix = true;
      await stopPhoenixProcess();
      await runExec(
        buildSafeClearAppBuildSh(repoInfo.otpApp),
        "switchDatabaseEngineClearBuild"
      ).catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });

      emitStep("Updating repo.ex and dev.exs");
      mixLockBackupState = await backupMixLock(mixLockBackupPath);

      for (const item of patchPlan) {
        await writeWorkspaceTextFileAtomic(item.relPath, item.next, "switchDatabaseEnginePatch");
      }

      // Keep activeProject updated in memory only; defer active_project.json commit until verified!
      remoteClusterPg = null;
      preRemotePgBackup = null;
      manualPostgresMode = false;
      activeProject = nextProject;
      await writePhxEnvFile(nextProject, { includePostgres: false });

      const linkRes = await runExec(
        buildSafeSqliteLinkScript(nextSqlitePath),
        "switchDatabaseEngineSqliteLink"
      );
      if (linkRes.code !== 0) {
        throw new Error(linkRes.stderr || "Failed to prepare SQLite database symlink");
      }

      const depsGetLines = mixPatch.changed
        ? ["mix deps.get", 'echo "PHX_RAN_DEPS_GET=1"']
        : [
            "if [ ! -d deps/ecto_sqlite3 ]; then",
            "  mix deps.get",
            '  echo "PHX_RAN_DEPS_GET=1"',
            "fi",
          ];

      emitServerState("compiling", "Compiling and migrating database", {
        title: "Switching to SQLite",
        steps: sqliteSwitchSteps,
        activeIndex: 1,
      });
      emitStep(
        mixPatch.changed
          ? "Installing deps, compiling and migrating"
          : "Compiling and migrating database"
      );
      const mixScript = [
        "set -e",
        buildMixEnvHeader(nextProject, { includePostgres: false }),
        "DB_EXISTED=0",
        `if [ -s ${shellQuote(nextSqlitePath)} ]; then`,
        "  DB_EXISTED=1",
        "fi",
        ...depsGetLines,
        'if [ "$DB_EXISTED" = "0" ] && [ -f priv/repo/seeds.exs ]; then',
        "  mix do compile, ecto.create, ecto.migrate, run priv/repo/seeds.exs",
        "else",
        "  mix do compile, ecto.create, ecto.migrate",
        "fi",
      ].join("\n");

      const migRes = await runStreamingShell(mixScript, { cwd: WORKSPACE_APP_DIR, onOutput });
      if (migRes.code !== 0) {
        const nifHint = detectNifCompilerError(migRes.stderr || migRes.stdout);
        throw new Error(
          nifHint ||
            migRes.stderr?.trim() ||
            migRes.stdout?.trim() ||
            "SQLite compile or migration failed during engine switch"
        );
      }
      const ranDepsGet =
        mixPatch.changed || String(migRes.stdout || "").includes("PHX_RAN_DEPS_GET=1");

      emitStep("Stopping PostgreSQL 17");
      await _stopPostgresInternal();

      emitServerState("starting", "Restarting Phoenix server", {
        title: "Switching to SQLite",
        steps: sqliteSwitchSteps,
        activeIndex: 2,
      });
      emitStep("Restarting Phoenix server");
      const restartRes = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        skipStop: true,
        callerManagesRollback: true,
        onOutput,
      });
      if (!restartRes?.ok) {
        const restartErr = new Error(
          restartRes?.nifHint ||
            restartRes?.error ||
            "Failed to restart Phoenix after switching to SQLite"
        );
        restartErr.restart = restartRes;
        throw restartErr;
      }

      restarted = true;
      committed = true;

      const syncPaths = ranDepsGet
        ? Array.from(new Set([...changedPaths, "mix.lock"]))
        : changedPaths;
      if (opfsMounted) {
        try {
          if (workspaceInitOk && syncPaths.length > 0) {
            await _syncWorkspaceToOpfsInternal(syncPaths);
          }
        } catch (syncErr) {
          if (syncErr?.code === "WORKSPACE_DISPOSED") throw syncErr;
          log(`Post-switch OPFS sync warning (${syncErr?.message || syncErr})`);
          if (syncPaths.length > 0) {
            scheduleSyncToOpfs(syncPaths);
          }
        }
        try {
          await persistActiveProjectMeta(nextProject);
        } catch (metaErr) {
          if (metaErr?.code === "WORKSPACE_DISPOSED") throw metaErr;
          log(`Post-switch metadata persist warning (${metaErr?.message || metaErr})`);
        }
        if (workspaceInitOk) {
          await persistExtraDepsToOpfs({
            copyDeps: ranDepsGet,
            includeAppBuild: true,
            appName: repoInfo.otpApp || "demo",
          }).catch((depErr) => {
            if (depErr?.code === "WORKSPACE_DISPOSED") throw depErr;
          });
        }
      }

      let db = null;
      try {
        db = await _inspectDatabaseInternal();
      } catch (inspectErr) {
        if (inspectErr?.code === "WORKSPACE_DISPOSED") throw inspectErr;
        log(`Post-switch DB inspect warning (${inspectErr?.message || inspectErr})`);
      }
      return {
        ok: true,
        switched: true,
        changedFiles,
        configSnippet,
        db,
        restart: restartRes,
      };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      let rollbackReady = { ok: false };
      if (!committed && !isControllerDisposed()) {
        log("Rolling back failed SQLite engine switch...");
        for (const item of patchPlan) {
          await writeWorkspaceTextFileAtomic(
            item.relPath,
            item.original,
            "switchDatabaseEngineRollback"
          ).catch(() => {});
        }
        await restoreMixLock(mixLockBackupPath, mixLockBackupState);
        await runExec(
          buildSafeClearAppBuildSh(repoInfo.otpApp, { touchSources: true }),
          "switchDatabaseEngineRollbackBuild"
        ).catch(() => {});
        remoteClusterPg = prevRemote;
        preRemotePgBackup = prevBackup;
        activeProject = prevProject;
        manualPostgresMode = prevManual;
        await writePhxEnvFile(prevProject, { includePostgres: prevManual }).catch(() => {});
        if (prevProject.dbEngine === "postgres" && !prevRemote) {
          await _startPostgresInternal({
            dbName: getDbName(prevProject),
            ensureDb: !prevProject.dbDeleted,
          }).catch(() => {});
        }
        if (stoppedPhoenix) {
          await stopPhoenixProcess().catch(() => {});
          let startedRollbackSup = false;
          try {
            await startPhoenixSupervisor({ needCompile: true });
            startedRollbackSup = true;
            restarted = true;
          } catch {
            await runExec(
              `rm -f ${shellQuote(PHX_RESTART_FLAG)}`,
              "switchDatabaseEngineRollbackCleanup"
            ).catch(() => {});
          }
          if (startedRollbackSup && !isControllerDisposed()) {
            rollbackReady = await pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          }
        }
        await _inspectDatabaseInternal().catch(() => {});
      }
      emitServerState(
        rollbackReady?.ok ? "ready" : "error",
        rollbackReady?.ok
          ? "Phoenix recovered after engine switch failure"
          : err?.message || "Failed to switch database engine to SQLite"
      );
      throw err;
    } finally {
      if (!isControllerDisposed()) {
        await runExec(`rm -f -- ${shellQuote(mixLockBackupPath)}`, "switchDatabaseEngineMixLockCleanup").catch(
          () => {}
        );
        if (!restarted && stoppedPhoenix) {
          await runExec(
            `rm -f ${shellQuote(PHX_RESTART_FLAG)}`,
            "switchDatabaseEngineCleanup"
          ).catch(() => {});
        }
      }
    }
  }

  async function _downloadDatabaseInternal() {
    assertNotDisposed("downloadDatabase");
    if (remoteClusterPg) {
      throw new Error("Cannot modify local database while connected to shared cluster PostgreSQL 17");
    }
    const engine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(getDbName(activeProject));
    const slug = activeProject.slug;

    if (engine === "postgres") {
      if (activeProject.dbDeleted) {
        throw new Error("Database has been deleted");
      }
      const info = await _inspectDatabaseInternal();
      if (!info.postgresRunning) {
        await _startPostgresInternal({ ensureDb: false });
      }
      if (typeof spawnInVm === "function") {
        const proc = await runSpawn(
          `${POSTGRES_MOUNT_DIR}/bin/pg_dump`,
          ["-h", "127.0.0.1", "-U", "postgres", dbName],
          { pty: false, user: "root" },
          "downloadDatabase"
        );
        const [bytes, stderrText, endInfo] = await Promise.all([
          drainReadableBytes(proc.stdout),
          drainReadableText(proc.stderr),
          proc.ended ? proc.ended.catch(() => null) : Promise.resolve(null),
        ]);
        assertNotDisposed("downloadDatabase");
        const exitCode =
          endInfo?.type === "exit" ? endInfo.code : proc.exitCode ?? 0;
        if (exitCode !== 0) {
          throw new Error(stderrText.trim() || `pg_dump failed (exit ${exitCode})`);
        }
        return {
          bytes,
          filename: `${slug}_dev.sql`,
          mime: "application/sql",
        };
      }

      const dumpPath = `/tmp/phx_export_${Date.now()}.sql`;
      try {
        const res = await runExec(
          `${POSTGRES_MOUNT_DIR}/bin/pg_dump -h 127.0.0.1 -U postgres ${shellQuote(dbName)} > ${shellQuote(dumpPath)}`,
          "downloadDatabase"
        );
        if (res.code !== 0) {
          throw new Error(res.stderr || "pg_dump failed");
        }
        const bytes = await readGuestFileBytes(dumpPath);
        return {
          bytes,
          filename: `${slug}_dev.sql`,
          mime: "application/sql",
        };
      } finally {
        if (!isControllerDisposed()) {
          await runExec(`rm -f ${shellQuote(dumpPath)}`, "downloadDatabaseCleanup").catch(() => {});
        }
      }
    }

    // SQLite: checkpoint live WAL via Demo.Repo (and sqlite3 CLI fallback) BEFORE reading bytes
    const sqlitePath = getSqlitePath(activeProject);
    const tmpBackup = `/tmp/phx_sqlite_export_${Date.now()}.db`;
    try {
      await checkpointSqliteViaRepo().catch(() => ({ ok: false }));
      assertNotDisposed("downloadDatabase");
      const prep = await runExec(
        `
        set -e
        SRC=${shellQuote(sqlitePath)}
        if [ ! -f "$SRC" ] && [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
          SRC=${WORKSPACE_APP_DIR}/demo_dev.db
        fi
        if [ ! -f "$SRC" ]; then
          echo "DB_NOT_FOUND"
          exit 0
        fi
        rm -f ${shellQuote(tmpBackup)}
        if command -v sqlite3 >/dev/null 2>&1; then
          sqlite3 "$SRC" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
          sqlite3 "$SRC" ".backup '${tmpBackup}'"
        else
          cp -f "$SRC" ${shellQuote(tmpBackup)}
        fi
        echo "OK"
      `,
        "downloadDatabase"
      );
      if (prep.stdout.includes("DB_NOT_FOUND")) {
        throw new Error("SQLite database file does not exist yet.");
      }
      if (prep.code !== 0 || !prep.stdout.includes("OK")) {
        throw new Error(prep.stderr || "Failed to snapshot SQLite database for download");
      }
      const bytes = await readGuestFileBytes(tmpBackup);
      return {
        bytes,
        filename: `${slug}_dev.db`,
        mime: "application/x-sqlite3",
      };
    } finally {
      if (!isControllerDisposed()) {
        await runExec(`rm -f ${shellQuote(tmpBackup)}`, "downloadDatabaseCleanup").catch(() => {});
      }
    }
  }

  async function _resetDatabaseInternal({
    mode = "migrate",
    onOutput = null,
    onStep = null,
    rollbackTimeoutMs = 25000,
  } = {}) {
    assertNotDisposed("resetDatabase");
    if (remoteClusterPg) {
      throw new Error("Cannot modify local database while connected to shared cluster PostgreSQL 17");
    }
    if (mode !== "migrate" && mode !== "empty") {
      throw new Error(`Invalid database reset mode (${String(mode)})`);
    }
    const emitStep = (msg) => {
      if (typeof onStep === "function" && !isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };
    const prevProject = { ...activeProject };
    const engine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(getDbName(activeProject));
    const sqlitePath = getSqlitePath(activeProject);
    const sqliteBackupPath = `/tmp/phx_reset_sqlite_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}.db`;
    const pgBackupPath = `/tmp/phx_reset_pg_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}.sql`;
    let sqliteResetStarted = false;
    let droppedPg = false;
    let committed = false;
    let stoppedPhoenix = false;
    let restarted = false;

    log(`Resetting ${engine} database (${dbName}, mode ${mode})...`);

    const engineTitle = engine === "postgres" ? "PostgreSQL 17" : "SQLite";
    const resetSteps = [
      "Stop Phoenix server",
      mode === "empty" ? "Recreate empty database" : "Recreate and migrate database",
      "Start Phoenix server",
    ];
    try {
      if (engine === "postgres") {
        emitStep("Starting PostgreSQL 17");
        await _startPostgresInternal({ dbName, ensureDb: false });
      } else if (!prevProject.dbDeleted) {
        await checkpointSqliteViaRepo().catch(() => {});
      }

      emitServerState("restarting", `Resetting ${engineTitle} database`, {
        title: `Resetting ${engineTitle} database`,
        steps: resetSteps,
        activeIndex: 0,
      });
      emitStep("Stopping Phoenix server");
      stoppedPhoenix = true;
      await stopPhoenixProcess();
      emitServerState("compiling", resetSteps[1], {
        title: `Resetting ${engineTitle} database`,
        steps: resetSteps,
        activeIndex: 1,
      });

      if (engine === "postgres") {
        if (mode === "migrate" && !prevProject.dbDeleted) {
          emitStep("Backing up database");
          const pgBakRes = await runExec(
            `
            set -e
            TARGET_DB=${shellQuote(dbName)}
            BACKUP=${shellQuote(pgBackupPath)}
            rm -f -- "$BACKUP"
            if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ] && [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_dump ]; then
              HAS="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | tr -d '[:space:]')"
              if [ "$HAS" = "1" ]; then
                if ! ${POSTGRES_MOUNT_DIR}/bin/pg_dump -h 127.0.0.1 -U postgres "$TARGET_DB" > "$BACKUP"; then
                  rm -f -- "$BACKUP"
                  echo "pg_dump failed while backing up PostgreSQL database before reset" >&2
                  exit 1
                fi
              fi
            fi
          `,
            "resetDatabaseBackupPg"
          );
          if (pgBakRes.code !== 0) {
            throw new Error(
              pgBakRes.stderr?.trim() ||
                pgBakRes.stdout?.trim() ||
                "Failed to back up PostgreSQL database before reset"
            );
          }
        }

        emitStep("Recreating database");
        const dropCreate = await runExec(
          `
          set -e
          TARGET_DB=${shellQuote(dbName)}
          if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
            ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
          else
            printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
            ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
          fi
          echo "PG_DROPPED=1"
          if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
            ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
          else
            ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
          fi
        `,
          "resetDatabase"
        );
        if (dropCreate.code === 0 || String(dropCreate.stdout || "").includes("PG_DROPPED=1")) {
          droppedPg = true;
        }
        if (dropCreate.code !== 0) {
          throw new Error(dropCreate.stderr || "Failed to drop/recreate PostgreSQL database");
        }

        if (mode === "migrate") {
          emitStep("Running migrations and seeds");
          const mig = await runStreamingShell(
            `
              set -e
              ${buildMixEnvHeader(activeProject)}
              if [ -f priv/repo/seeds.exs ]; then
                mix do ecto.migrate, run priv/repo/seeds.exs
              else
                mix ecto.migrate
              fi
            `,
            { onOutput }
          );
          if (mig.code !== 0) {
            throw new Error(mig.stderr || mig.stdout || "mix ecto.migrate failed");
          }
        }
      } else {
        if (!prevProject.dbDeleted) {
          emitStep("Backing up database");
          const sqBakRes = await runExec(
            `
            set -e
            SRC=${shellQuote(sqlitePath)}
            BAK=${shellQuote(sqliteBackupPath)}
            rm -f -- "$BAK"
            if [ ! -f "$SRC" ] && [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
              SRC=${WORKSPACE_APP_DIR}/demo_dev.db
            fi
            if [ -f "$SRC" ]; then
              if command -v sqlite3 >/dev/null 2>&1; then
                sqlite3 "$SRC" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                sqlite3 "$SRC" ".backup '$BAK'" 2>/dev/null || cp -a "$SRC" "$BAK"
              else
                cp -a "$SRC" "$BAK"
              fi
            fi
          `,
            "resetDatabaseBackupSqlite"
          );
          if (sqBakRes.code !== 0) {
            throw new Error(
              sqBakRes.stderr?.trim() || "Failed to back up SQLite database before reset"
            );
          }
        }

        sqliteResetStarted = true;
        emitStep("Recreating database");
        if (mode === "empty") {
          const emptyRes = await runExec(
            `
            set -e
            mkdir -p ${shellQuote(SQLITE_DIR)}
            TARGET=${shellQuote(sqlitePath)}
            rm -f "$TARGET" "$TARGET-wal" "$TARGET-shm" "$TARGET-journal"
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            if command -v sqlite3 >/dev/null 2>&1; then
              sqlite3 "$TARGET" "VACUUM;"
            else
              : > "$TARGET"
            fi
            ln -sfn "$TARGET" ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "resetDatabase"
          );
          if (emptyRes.code !== 0) {
            throw new Error(emptyRes.stderr || "Failed to recreate empty SQLite database");
          }
        } else {
          const cleanRes = await runExec(
            `
            set -e
            mkdir -p ${shellQuote(SQLITE_DIR)}
            rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn ${shellQuote(sqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "resetDatabase"
          );
          if (cleanRes.code !== 0) {
            throw new Error(cleanRes.stderr || "Failed to reset SQLite database files");
          }

          emitStep("Running migrations and seeds");
          const mig = await runStreamingShell(
            `
              set -e
              ${buildMixEnvHeader(activeProject)}
              if [ -f priv/repo/seeds.exs ]; then
                mix do ecto.create, ecto.migrate, run priv/repo/seeds.exs
              else
                mix do ecto.create, ecto.migrate
              fi
            `,
            { onOutput }
          );
          if (mig.code !== 0) {
            throw new Error(mig.stderr || mig.stdout || "SQLite reset/migrate failed");
          }
        }
      }

      await persistActiveProjectMeta({ ...activeProject, dbDeleted: false });
      await writePhxEnvFile(activeProject);
      committed = true;
      await runExec(
        `rm -f -- ${shellQuote(sqliteBackupPath)} ${shellQuote(pgBackupPath)}`,
        "resetDatabaseBackupCleanup"
      ).catch(() => {});

      emitServerState("starting", "Restarting Phoenix server", {
        title: `Resetting ${engineTitle} database`,
        steps: resetSteps,
        activeIndex: 2,
      });
      emitStep("Restarting Phoenix server");
      const restartRes = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        skipStop: true,
        onOutput,
      });
      restarted = true;
      const db = await _inspectDatabaseInternal();
      return { ok: restartRes.ok, mode, db, restart: restartRes };
    } catch (err) {
      if (!committed) {
        activeProject = prevProject;
      }
      let rollbackReady = { ok: false };
      if (!isControllerDisposed() && stoppedPhoenix && !restarted) {
        await stopPhoenixProcess().catch(() => {});
        if (!committed && prevProject.dbEngine === "sqlite" && prevProject.dbDeleted) {
          await runExec(
            `
            rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          `,
            "resetDatabaseRollbackDeletedDbPreClean"
          ).catch(() => {});
        } else if (
          !committed &&
          prevProject.dbEngine === "sqlite" &&
          !prevProject.dbDeleted &&
          sqliteResetStarted
        ) {
          await runExec(
            `
            set -e
            BAK=${shellQuote(sqliteBackupPath)}
            TARGET=${shellQuote(sqlitePath)}
            if [ -f "$BAK" ]; then
              mkdir -p ${shellQuote(SQLITE_DIR)}
              rm -f "$TARGET-wal" "$TARGET-shm" "$TARGET-journal"
              rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
              mv -f -- "$BAK" "$TARGET"
              ln -sfn "$TARGET" ${WORKSPACE_APP_DIR}/demo_dev.db
            fi
          `,
            "resetDatabaseRollbackRestoreSqlite"
          ).catch(() => {});
        } else if (!committed && prevProject.dbEngine === "postgres" && prevProject.dbDeleted) {
          await runExec(
            `
            TARGET_DB=${shellQuote(dbName)}
            if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
              ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
            elif [ -x ${POSTGRES_MOUNT_DIR}/bin/dropdb ]; then
              if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
                printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
              fi
              ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
            fi
          `,
            "resetDatabaseRollbackDeletedPgClean"
          ).catch(() => {});
        } else if (
          !committed &&
          prevProject.dbEngine === "postgres" &&
          !prevProject.dbDeleted &&
          mode === "migrate" &&
          droppedPg
        ) {
          await runExec(
            `
            set -e
            BACKUP=${shellQuote(pgBackupPath)}
            TARGET_DB=${shellQuote(dbName)}
            if [ -f "$BACKUP" ]; then
              if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
                echo "PostgreSQL psql unavailable for reset rollback restore" >&2
                exit 1
              fi
              if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
                ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
              elif [ -x ${POSTGRES_MOUNT_DIR}/bin/dropdb ]; then
                printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
                ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
              fi
              if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
                ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
              elif [ -x ${POSTGRES_MOUNT_DIR}/bin/createdb ]; then
                ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
              fi
              ${POSTGRES_MOUNT_DIR}/bin/psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$TARGET_DB" -f "$BACKUP"
            fi
          `,
            "resetDatabaseRollbackRestorePg"
          ).catch(() => {});
        }
        await writePhxEnvFile(activeProject).catch(() => {});
        let startedRollbackSup = false;
        try {
          await startPhoenixSupervisor({ needCompile: false });
          startedRollbackSup = true;
          restarted = true;
        } catch {
          await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "resetDatabaseCleanup").catch(() => {});
        }
        if (startedRollbackSup && !isControllerDisposed()) {
          rollbackReady = await pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          if (
            rollbackReady?.ok &&
            !committed &&
            prevProject.dbEngine === "sqlite" &&
            prevProject.dbDeleted &&
            !isControllerDisposed()
          ) {
            await pauseAndUnlinkDeletedSqlite(prevProject, "resetDatabaseRollbackDeletedDbCleanup");
          }
        }
      }
      if (!stoppedPhoenix) {
        emitServerState("ready", "Running");
      } else {
        emitServerState(
          rollbackReady?.ok ? "ready" : "error",
          rollbackReady?.ok ? "Phoenix recovered" : err?.message || "Database reset failed"
        );
      }
      throw err;
    } finally {
      if (!isControllerDisposed()) {
        await runExec(
          `rm -f -- ${shellQuote(sqliteBackupPath)} ${shellQuote(pgBackupPath)}`,
          "resetDatabaseBackupCleanup"
        ).catch(() => {});
        if (!restarted) {
          await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "resetDatabaseCleanup").catch(() => {});
        }
      }
    }
  }

  async function _deleteDatabaseInternal({ timeoutMs = 30000 } = {}) {
    assertNotDisposed("deleteDatabase");
    if (remoteClusterPg) {
      throw new Error("Cannot modify local database while connected to shared cluster PostgreSQL 17");
    }
    const engine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(getDbName(activeProject));
    const sqlitePath = getSqlitePath(activeProject);

    log(`Deleting ${engine} database (${dbName})...`);

    if (engine === "postgres") {
      const pauseRes = await pauseDemoRepo().catch(() => ({ ok: false }));
      assertNotDisposed("deleteDatabase");
      try {
        const res = await runExec(
          `
          set -e
          TARGET_DB=${shellQuote(dbName)}
          if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
            ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
          elif [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
            printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
            ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
          else
            echo "PostgreSQL client unavailable" >&2
            exit 1
          fi
        `,
          "deleteDatabase"
        );
        if (res.code !== 0) {
          throw new Error(res.stderr || "Failed to drop PostgreSQL database");
        }
        await persistActiveProjectMeta({ ...activeProject, dbDeleted: true });
      } catch (err) {
        if (pauseRes?.ok && !isControllerDisposed()) {
          await resumeDemoRepo(null).catch(() => ({ ok: false }));
        }
        throw err;
      }
    } else {
      // Pause Demo.Repo FIRST so Exqlite closes all FDs on the SQLite inode (prevents ghost DB).
      // If pauseDemoRepo() fails, stop Phoenix completely BEFORE unlinking SQLite files!
      const pauseRes = await pauseDemoRepo().catch(() => ({ ok: false }));
      assertNotDisposed("deleteDatabase");
      let stoppedPhoenix = false;
      if (!pauseRes?.ok) {
        log("Demo.Repo pause unavailable, stopping Phoenix before deleting SQLite database...");
        await stopPhoenixProcess();
        stoppedPhoenix = true;
      }
      let deleteErrMsg = "";
      try {
        const rmRes = await runExec(
          `
          rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
          rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          sync
        `,
          "deleteDatabase"
        );
        if (rmRes.code !== 0) {
          throw new Error(rmRes.stderr || "Failed to delete SQLite database files");
        }
        await persistActiveProjectMeta({ ...activeProject, dbDeleted: true });
      } catch (err) {
        deleteErrMsg = err?.message || "Failed to delete SQLite database files";
        if (pauseRes?.ok && !stoppedPhoenix && !isControllerDisposed()) {
          await resumeDemoRepo(sqlitePath).catch(() => ({ ok: false }));
        }
        throw err;
      } finally {
        if (stoppedPhoenix && !isControllerDisposed()) {
          await startPhoenixSupervisor({ needCompile: false }).catch(async () => {
            await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "deleteDatabaseCleanup").catch(() => {});
          });
          if (deleteErrMsg) {
            emitServerState("error", deleteErrMsg);
          }
        }
      }
      if (stoppedPhoenix && !isControllerDisposed()) {
        const ready = await pollPhoenixReady(timeoutMs).catch(() => ({ ok: false }));
        if (ready.ok && !isControllerDisposed()) {
          const postPause = await pauseDemoRepo().catch(() => ({ ok: false }));
          if (postPause?.ok && !isControllerDisposed()) {
            await runExec(
              `
              rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
              rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            `,
              "deleteDatabasePostCleanup"
            ).catch(() => {});
          }
          emitServerState("ready", "Running");
        } else {
          emitServerState("error", ready?.error || "Phoenix restart failed");
        }
      }
    }

    const db = await _inspectDatabaseInternal();
    return { ok: true, db };
  }

  // --------------------------------------------------------------------------
  // 5. Templates & Multi-Project Helpers
  // --------------------------------------------------------------------------

  async function restoreWorkspaceFromProjectOpfs(project, prevDbBackupPath = null) {
    assertNotDisposed("restoreWorkspaceFromProjectOpfs");
    if (!opfsMounted) {
      if (prevDbBackupPath && project?.dbEngine === "sqlite" && !project?.dbDeleted) {
        const sqlitePath = getSqlitePath(project);
        await runExec(
          `
          set -e
          SQLITE_DB=${shellQuote(sqlitePath)}
          DB_BACKUP=${shellQuote(prevDbBackupPath)}
          if [ -f "$DB_BACKUP" ]; then
            mkdir -p ${shellQuote(SQLITE_DIR)}
            rm -f "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
            cp -a "$DB_BACKUP" "$SQLITE_DB"
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn "$SQLITE_DB" ${WORKSPACE_APP_DIR}/demo_dev.db
          fi
        `,
          "restoreTemporarySqliteBackup"
        ).catch(() => {});
      }
      return;
    }
    const projDir = getProjectDir(project);
    const sqlitePath = getSqlitePath(project);
    const engine = project.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbDeletedFlag = project.dbDeleted ? "1" : "0";
    const backupPathArg = prevDbBackupPath || "";

    const res = await runExec(
      `
      set -e
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      PROJ_DIR=${shellQuote(projDir)}
      SQLITE_DB=${shellQuote(sqlitePath)}
      ENGINE=${shellQuote(engine)}
      DB_DELETED=${dbDeletedFlag}
      DB_BACKUP=${shellQuote(backupPathArg)}
      ${WORKSPACE_SYNC_HELPERS_SH}

      if [ ! -d "$PROJ_DIR" ] || [ -L "$PROJ_DIR" ]; then
        echo "OPFS backup directory missing or symlinked" >&2
        exit 1
      fi

      resolve_root_realpath "$WORKSPACE_APP" || true
      resolve_root_realpath "$PROJ_DIR"

      _list_file="$(umask 077 && mktemp /tmp/phx_rollback_list.XXXXXX)"
      trap 'rm -f -- "$_list_file"' EXIT

      list_project_dirs "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_safe_contained_path "$PROJ_DIR" "$_rel" && is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          ensure_dir_replacing_files "$WORKSPACE_APP" "$_rel"
        fi
      done < "$_list_file"

      list_project_files "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          continue
        fi
        copy_file_atomic_safe "$PROJ_DIR" "$WORKSPACE_APP" "$_rel"
      done < "$_list_file"

      list_project_files "$WORKSPACE_APP" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
          continue
        fi
        if [ ! -f "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ]; then
          rm -f -- "$WORKSPACE_APP/$_rel"
        fi
      done < "$_list_file"

      list_project_dirs_depth "$WORKSPACE_APP" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
          continue
        fi
        if [ ! -d "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ]; then
          rmdir -- "$WORKSPACE_APP/$_rel" 2>/dev/null || true
        fi
      done < "$_list_file"

      rm -f "$_list_file"
      trap - EXIT

      if [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
        mkdir -p "$WORKSPACE_APP/deps"
        if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
          for _dep_entry in "$PROJ_DIR/.opfs_deps"/*; do
            if [ ! -e "$_dep_entry" ] && [ ! -L "$_dep_entry" ]; then continue; fi
            if [ -L "$_dep_entry" ]; then continue; fi
            if [ -n "$(find -P "$_dep_entry" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
            _dep_name="$(basename -- "$_dep_entry")"
            if [ "$_dep_name" = ".mix_sha" ]; then continue; fi
            if [ -L "$WORKSPACE_APP/deps/$_dep_name" ]; then continue; fi
            if [ -e "$WORKSPACE_APP/deps/$_dep_name" ]; then
              rm -rf -- "$WORKSPACE_APP/deps/$_dep_name" || continue
            fi
            cp -a -- "$_dep_entry" "$WORKSPACE_APP/deps/$_dep_name" 2>/dev/null || true
          done
          rm -f "$WORKSPACE_APP/deps/.mix_sha"
        fi
      fi
      if [ -d "$PROJ_DIR/.opfs_build" ] && [ ! -L "$PROJ_DIR/.opfs_build" ] \
        && [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] \
        && [ ! -L "$WORKSPACE_APP/_build" ] \
        && [ ! -L "$WORKSPACE_APP/_build/dev" ] \
        && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ]; then
        mkdir -p "$WORKSPACE_APP/_build/dev/lib"
        if [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ]; then
          for _bld_entry in "$PROJ_DIR/.opfs_build"/*; do
            if [ ! -e "$_bld_entry" ] && [ ! -L "$_bld_entry" ]; then continue; fi
            if [ -L "$_bld_entry" ]; then continue; fi
            if [ ! -d "$_bld_entry" ]; then continue; fi
            if [ -n "$(find -P "$_bld_entry" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
            _bld_name="$(basename -- "$_bld_entry")"
            if [ "$_bld_name" = "demo" ]; then continue; fi
            if [ ! -d "$PROJ_DIR/.opfs_deps/$_bld_name" ] || [ -L "$PROJ_DIR/.opfs_deps/$_bld_name" ]; then continue; fi
            if [ -n "$(find -P "$PROJ_DIR/.opfs_deps/$_bld_name" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
            if [ -L "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then continue; fi
            if [ -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then
              rm -rf -- "$WORKSPACE_APP/_build/dev/lib/$_bld_name" || continue
            fi
            cp -a -- "$_bld_entry" "$WORKSPACE_APP/_build/dev/lib/$_bld_name" 2>/dev/null || true
          done
        fi
      fi

      if is_safe_contained_path "$WORKSPACE_APP" "_build/dev/lib/demo" && [ ! -L "$WORKSPACE_APP/_build/dev/lib/demo" ]; then
        rm -rf "$WORKSPACE_APP/_build/dev/lib/demo"
      fi
      find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" \\) -exec touch {} + 2>/dev/null || true

      if [ "$ENGINE" = "sqlite" ]; then
        if [ "$DB_DELETED" = "1" ]; then
          rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
          rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
        else
          mkdir -p ${shellQuote(SQLITE_DIR)}
          if [ -n "$DB_BACKUP" ] && [ -f "$DB_BACKUP" ]; then
            rm -f "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
            cp -a "$DB_BACKUP" "$SQLITE_DB"
          fi
          if [ -f "$SQLITE_DB" ]; then
            rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
          else
            rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
          fi
        fi
      else
        rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
      fi
    `,
      "restoreWorkspaceFromProjectOpfs"
    );
    if (res.code !== 0) {
      throw new Error(
        res.stderr?.trim() || res.stdout?.trim() || "Failed to restore workspace from OPFS"
      );
    }
  }

  async function _applyTemplateInternal(
    templateId,
    { projectName = null, slug = null, onOutput = null, rollbackTimeoutMs = 45000 } = {}
  ) {
    assertNotDisposed("applyTemplate");
    if (remoteClusterPg) {
      throw new Error(
        "Cannot switch or replace workspace project while connected to shared cluster PostgreSQL 17. Disconnect from the cluster first."
      );
    }
    const validTemplates = new Set(["example-sqlite", "blank-sqlite", "blank-postgres"]);
    if (!validTemplates.has(templateId)) {
      throw new Error(
        `Unknown template "${templateId}". Expected example-sqlite, blank-sqlite, or blank-postgres.`
      );
    }

    const prevProject = { ...activeProject };
    const dbEngine = templateId === "blank-postgres" ? "postgres" : "sqlite";
    const nextSlug = slug ? sanitizeSlug(slug) : activeProject.slug;
    const nextName =
      projectName ||
      (templateId === "example-sqlite"
        ? "Task Board"
        : templateId === "blank-postgres"
          ? "Blank Postgres App"
          : "Blank LiveView App");

    const nextProject = {
      slug: nextSlug,
      name: String(nextName).slice(0, 80),
      template: templateId,
      dbEngine,
      dbDeleted: false,
      customDbName: null,
      savedPgDbName: null,
      preferredClusterId: null,
    };

    const dbName = validatePostgresDbName(getDbName(nextProject));
    const prevDbName = validatePostgresDbName(getDbName(prevProject));
    const sqlitePath = getSqlitePath(nextProject);
    const prevSqlitePath = getSqlitePath(prevProject);
    const prevDbBackupPath = `/tmp/phx_tpl_prev_db_${Date.now()}.db`;
    const prevPgBackupPath = "/tmp/phx_prev_pg_backup.sql";
    const willOverwritePrevPgDb =
      prevProject.dbEngine === "postgres" &&
      !prevProject.dbDeleted &&
      dbEngine === "postgres" &&
      dbName === prevDbName;
    let didDropPrevPgDb = false;
    let fetchDeps = false;
    let committed = false;
    let stoppedPhoenix = false;
    let restarted = false;

    log(`Applying template "${templateId}" to project "${nextSlug}"...`);

    try {
      // Transactional preflight: start PostgreSQL BEFORE stopping Phoenix, wiping _build, or mutating activeProject!
      // Use ensureDb: false so we do not create/mutate databases before taking a backup or stopping Phoenix.
      if (dbEngine === "postgres") {
        await _startPostgresInternal({ dbName, ensureDb: false });
      }

      // Snapshot prevProject to its OPFS directory BEFORE cancelling pending sync or touching /workspace/app
      if (opfsMounted && workspaceInitOk) {
        const snapRes = await _syncWorkspaceToOpfsInternal(null, { throwOnNotReady: true });
        if (snapRes?.skipped) {
          throw new Error(
            snapRes.reason || "Failed to snapshot current project before applying template"
          );
        }
      }
      cancelPendingSync();

      // Checkpoint live SQLite WAL via Demo.Repo BEFORE stopping Phoenix so zero WAL transactions are lost on backup
      if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
        await checkpointSqliteViaRepo().catch(() => {});
      }

      emitServerState("restarting", `Applying ${templateId} template...`);
      stoppedPhoenix = true;
      await stopPhoenixProcess();

      // Preserve prevProject's SQLite file in /tmp via WAL-safe .backup for atomic rollback
      if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
        await runExec(
          `
          SRC=${shellQuote(prevSqlitePath)}
          if [ ! -f "$SRC" ] && [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
            SRC=${WORKSPACE_APP_DIR}/demo_dev.db
          fi
          if [ -f "$SRC" ]; then
            if command -v sqlite3 >/dev/null 2>&1; then
              sqlite3 "$SRC" ".backup '${prevDbBackupPath}'" 2>/dev/null || {
                sqlite3 "$SRC" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                cp -a "$SRC" ${shellQuote(prevDbBackupPath)}
              }
            else
              cp -a "$SRC" ${shellQuote(prevDbBackupPath)}
            fi
          fi
        `,
          "applyTemplateBackupPrevDb"
        ).catch(() => {});
      }

      // When replacing the SAME live Postgres database, require a verified pg_dump backup BEFORE dropping it
      if (willOverwritePrevPgDb) {
        const pgBackupRes = await runExec(
          `
          set -e
          rm -f ${shellQuote(prevPgBackupPath)}
          TARGET_DB=${shellQuote(prevDbName)}
          BACKUP=${shellQuote(prevPgBackupPath)}
          if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/psql ] || [ ! -x ${POSTGRES_MOUNT_DIR}/bin/pg_dump ]; then
            echo "PostgreSQL backup tools unavailable" >&2
            exit 1
          fi
          HAS="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | tr -d '[:space:]')"
          if [ "$HAS" = "1" ]; then
            if ! ${POSTGRES_MOUNT_DIR}/bin/pg_dump -h 127.0.0.1 -U postgres "$TARGET_DB" > "$BACKUP"; then
              rm -f "$BACKUP"
              echo "pg_dump failed while backing up PostgreSQL database" >&2
              exit 1
            fi
            if [ ! -s "$BACKUP" ]; then
              rm -f "$BACKUP"
              echo "pg_dump produced an empty backup file" >&2
              exit 1
            fi
          fi
        `,
          "applyTemplateBackupPrevPg"
        );
        if (pgBackupRes.code !== 0) {
          throw new Error(
            pgBackupRes.stderr?.trim() ||
              pgBackupRes.stdout?.trim() ||
              "Failed to back up existing PostgreSQL database before template switch"
          );
        }
      }

      // Clear only the app's own compiled BEAMs (preserving all precompiled deps!)
      // and reset any base deps whose .hex drifted from /opt/phx/app/deps.
      await runExec(buildSafeClearAppBuildSh("demo"), "applyTemplate").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });
      await runExec(buildResetDriftedBaseDepsSh(), "applyTemplateResetDriftedDeps").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });

      if (templateId === "example-sqlite") {
        const res = await runExec(
          `
          set -e
          WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
          for _chk in "$WORKSPACE_APP" "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" "$WORKSPACE_APP/priv" "$WORKSPACE_APP/priv/repo" "$WORKSPACE_APP/priv/static"; do
            if [ -L "$_chk" ]; then
              echo "Refusing to traverse symlink during template apply: $_chk" >&2
              exit 1
            fi
          done
          for dir in lib config priv/repo priv/static; do
            if [ -d "/opt/phx/app/$dir" ] && [ ! -L "/opt/phx/app/$dir" ]; then
              if [ -L "$WORKSPACE_APP/$dir" ]; then
                echo "Refusing to overwrite symlink directory: $WORKSPACE_APP/$dir" >&2
                exit 1
              fi
              rm -rf -- "$WORKSPACE_APP/$dir"
              mkdir -p -- "$(dirname "$WORKSPACE_APP/$dir")"
              cp -a -- "/opt/phx/app/$dir" "$WORKSPACE_APP/$dir"
            fi
          done
          for f in mix.exs mix.lock AGENTS.md README.md; do
            if [ -f "/opt/phx/app/$f" ] && [ ! -L "/opt/phx/app/$f" ]; then
              if [ -L "$WORKSPACE_APP/$f" ] || [ -d "$WORKSPACE_APP/$f" ]; then
                echo "Refusing to overwrite symlink or directory: $WORKSPACE_APP/$f" >&2
                exit 1
              fi
              cp -a -- "/opt/phx/app/$f" "$WORKSPACE_APP/$f"
            fi
          done
          mkdir -p ${shellQuote(SQLITE_DIR)}
          rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
          rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          if [ -f /opt/phx/app/demo_dev.db ]; then
            cp -a /opt/phx/app/demo_dev.db ${shellQuote(sqlitePath)}
          fi
          ln -sfn ${shellQuote(sqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
        `,
          "applyTemplate"
        );
        if (res.code !== 0) {
          throw new Error(res.stderr || "Failed to apply example-sqlite template");
        }

        // If no pre-seeded db existed in /opt/phx/app, run ecto setup
        const hasSeeded = await runExec(
          `[ -f ${shellQuote(sqlitePath)} ] && echo YES || echo NO`,
          "applyTemplate"
        );
        if (!hasSeeded.stdout.includes("YES")) {
          const seedRes = await runStreamingShell(
            `${buildMixEnvHeader(nextProject)}\nmix ecto.create && mix ecto.migrate && mix run priv/repo/seeds.exs`,
            { onOutput }
          );
          if (seedRes.code !== 0) {
            throw new Error(seedRes.stderr || seedRes.stdout || "Failed to initialize SQLite template database");
          }
        }
      } else {
        // Check if guest image ships a pre-built template directory
        const tplDir = `/opt/phx/templates/${templateId}`;
        const tplCheck = await runExec(
          `[ -d ${shellQuote(tplDir)} ] && echo YES || echo NO`,
          "applyTemplate"
        );

        if (tplCheck.stdout.includes("YES")) {
          const copyRes = await runExec(
            `
            set -e
            WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
            TPL_DIR=${shellQuote(tplDir)}
            for _chk in "$WORKSPACE_APP" "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" "$WORKSPACE_APP/priv" "$WORKSPACE_APP/priv/repo" "$WORKSPACE_APP/priv/static"; do
              if [ -L "$_chk" ]; then
                echo "Refusing to traverse symlink during template apply: $_chk" >&2
                exit 1
              fi
            done
            for dir in lib config priv/repo priv/static; do
              if [ -d "$TPL_DIR/$dir" ] && [ ! -L "$TPL_DIR/$dir" ]; then
                if [ -L "$WORKSPACE_APP/$dir" ]; then
                  echo "Refusing to overwrite symlink directory: $WORKSPACE_APP/$dir" >&2
                  exit 1
                fi
                rm -rf -- "$WORKSPACE_APP/$dir"
                mkdir -p -- "$(dirname "$WORKSPACE_APP/$dir")"
                cp -a -- "$TPL_DIR/$dir" "$WORKSPACE_APP/$dir"
              fi
            done
            for f in mix.exs mix.lock AGENTS.md README.md; do
              if [ -f "$TPL_DIR/$f" ] && [ ! -L "$TPL_DIR/$f" ]; then
                if [ -L "$WORKSPACE_APP/$f" ] || [ -d "$WORKSPACE_APP/$f" ]; then
                  echo "Refusing to overwrite symlink or directory: $WORKSPACE_APP/$f" >&2
                  exit 1
                fi
                cp -a -- "$TPL_DIR/$f" "$WORKSPACE_APP/$f"
              fi
            done
          `,
            "applyTemplate"
          );
          if (copyRes.code !== 0) {
            throw new Error(copyRes.stderr || `Failed to copy ${templateId} template`);
          }
        } else {
          // Cleanly wipe ALL stale modules under lib/ while retaining only core shared
          // endpoint/router/layouts boilerplate before writing the blank skeleton
          const prepRes = await runExec(
            `
            set -e
            WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
            for _chk in \
              "$WORKSPACE_APP" \
              "$WORKSPACE_APP/lib" \
              "$WORKSPACE_APP/lib/demo" \
              "$WORKSPACE_APP/lib/demo_web" \
              "$WORKSPACE_APP/lib/demo_web/controllers" \
              "$WORKSPACE_APP/lib/demo_web/components" \
              "$WORKSPACE_APP/lib/demo_web/components/layouts" \
              "$WORKSPACE_APP/priv" \
              "$WORKSPACE_APP/priv/repo" \
              "$WORKSPACE_APP/priv/static" \
              "$WORKSPACE_APP/priv/repo/migrations" \
              "$WORKSPACE_APP/priv/repo/seeds.exs" \
              "$WORKSPACE_APP/mix.exs" \
              "$WORKSPACE_APP/mix.lock" \
              "$WORKSPACE_APP/AGENTS.md" \
              "$WORKSPACE_APP/README.md"; do
              if [ -L "$_chk" ]; then
                echo "Refusing to traverse symlink during blank template apply: $_chk" >&2
                exit 1
              fi
            done
            _keep_tmp="/tmp/phx_blank_keep.$$"
            trap 'rm -rf "$_keep_tmp"' EXIT
            rm -rf "$_keep_tmp"
            mkdir -p "$_keep_tmp"
            for _core in \
              lib/demo/fast_live_debugger_module_api.ex \
              lib/demo_web.ex \
              lib/demo_web/endpoint.ex \
              lib/demo_web/router.ex \
              lib/demo_web/controllers/error_html.ex \
              lib/demo_web/controllers/error_json.ex \
              lib/demo_web/components/layouts.ex \
              lib/demo_web/components/layouts/app.html.heex; do
              if [ -f "/opt/phx/app/$_core" ] && [ ! -L "/opt/phx/app/$_core" ]; then
                mkdir -p "$_keep_tmp/$(dirname "$_core")"
                cp -a "/opt/phx/app/$_core" "$_keep_tmp/$_core"
              elif [ -f "$WORKSPACE_APP/$_core" ] && [ ! -L "$WORKSPACE_APP/$_core" ]; then
                mkdir -p "$_keep_tmp/$(dirname "$_core")"
                cp -a "$WORKSPACE_APP/$_core" "$_keep_tmp/$_core"
              fi
            done
            rm -rf -- "$WORKSPACE_APP/lib" \
                   "$WORKSPACE_APP/priv/repo/migrations" \
                   "$WORKSPACE_APP/priv/repo/seeds.exs"
            mkdir -p -- "$WORKSPACE_APP/lib/demo" \
                     "$WORKSPACE_APP/lib/demo_web/live" \
                     "$WORKSPACE_APP/lib/demo_web/controllers" \
                     "$WORKSPACE_APP/lib/demo_web/components/layouts" \
                     "$WORKSPACE_APP/priv/repo/migrations"
            if [ -d "$_keep_tmp/lib" ]; then
              cp -a "$_keep_tmp/lib/." "$WORKSPACE_APP/lib/"
            fi
            rm -rf "$_keep_tmp"
            trap - EXIT
          `,
            "applyTemplate"
          );
          if (prepRes.code !== 0) {
            throw new Error(prepRes.stderr || "Failed to prepare blank template workspace");
          }

          await writeWorkspaceTextFileAtomic("mix.exs", buildBlankMixExs({ dbEngine }), "applyTemplate");
          await writeWorkspaceTextFileAtomic(
            "config/dev.exs",
            buildBlankDevExs({ dbEngine, dbName }),
            "applyTemplate"
          );
          await writeWorkspaceTextFileAtomic(
            "lib/demo/repo.ex",
            buildBlankRepoEx({ dbEngine }),
            "applyTemplate"
          );
          await writeWorkspaceTextFileAtomic(
            "lib/demo/application.ex",
            buildBlankApplicationEx(),
            "applyTemplate"
          );
          await writeWorkspaceTextFileAtomic(
            "lib/demo_web/components/layouts/root.html.heex",
            buildBlankRootHeex(nextName),
            "applyTemplate"
          );
          await writeWorkspaceTextFileAtomic(
            "lib/demo_web/live/home_live.ex",
            buildBlankHomeLiveEx({ dbEngine, projectName: nextName }),
            "applyTemplate"
          );
        }

        if (dbEngine === "sqlite") {
          const linkRes = await runExec(
            `
            set -e
            mkdir -p ${shellQuote(SQLITE_DIR)}
            rm -f ${shellQuote(sqlitePath)} ${shellQuote(sqlitePath + "-wal")} ${shellQuote(sqlitePath + "-shm")} ${shellQuote(sqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn ${shellQuote(sqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "applyTemplate"
          );
          if (linkRes.code !== 0) {
            throw new Error(linkRes.stderr || "Failed to link SQLite template database");
          }
          const migRes = await runStreamingShell(
            `${buildMixEnvHeader(nextProject)}\nmix ecto.create && mix ecto.migrate`,
            { onOutput }
          );
          if (migRes.code !== 0) {
            throw new Error(migRes.stderr || migRes.stdout || "SQLite template migration failed");
          }
        } else {
          // Drop & recreate PostgreSQL database cleanly so re-applying blank-postgres gives a fresh DB
          if (dbEngine === "postgres" && dbName === prevDbName) {
            didDropPrevPgDb = true;
          }
          const pgRecreate = await runExec(
            `
            set -e
            TARGET_DB=${shellQuote(dbName)}
            if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
              ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
            elif [ -x ${POSTGRES_MOUNT_DIR}/bin/dropdb ]; then
              printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
              ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
            fi
            if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
              ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
            elif [ -x ${POSTGRES_MOUNT_DIR}/bin/createdb ]; then
              ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
            fi
          `,
            "applyTemplateRecreatePostgresDb"
          );
          if (pgRecreate.code !== 0) {
            throw new Error(pgRecreate.stderr || "Failed to drop/recreate PostgreSQL template database");
          }

          // Check if postgrex dep needs fetching
          const hasPostgrex = await runExec(
            `[ -d ${WORKSPACE_APP_DIR}/deps/postgrex ] && echo YES || echo NO`,
            "applyTemplate"
          );
          fetchDeps = !hasPostgrex.stdout.includes("YES");
          if (!fetchDeps) {
            const pgCompileRes = await runStreamingShell(
              `${buildMixEnvHeader(nextProject)}\nmix compile && mix ecto.migrate`,
              { onOutput }
            );
            if (pgCompileRes.code !== 0) {
              throw new Error(
                pgCompileRes.stderr || pgCompileRes.stdout || "PostgreSQL template compile/migrate failed"
              );
            }
          }
        }
      }

      // Verify compile/deps/migrations/Phoenix boot BEFORE committing active_project.json or overwriting OPFS!
      activeProject = nextProject;
      await writePhxEnvFile(nextProject);
      const restartRes = await _restartPhoenixInternal({
        fetchDeps,
        onOutput,
        runMigrations: dbEngine === "postgres" && fetchDeps,
        needCompile: true,
        skipStop: true,
        callerManagesRollback: true,
      });
      if (!restartRes?.ok) {
        const restartErr = new Error(
          restartRes?.nifHint || restartRes?.error || "Failed to compile or start template"
        );
        restartErr.restart = restartRes;
        throw restartErr;
      }

      restarted = true;
      manualPostgresMode = false;
      await persistActiveProjectMeta(nextProject);
      if (opfsMounted) {
        await _syncWorkspaceToOpfsInternal(null, { forceFullSync: true });
        const nextProjDir = getProjectDir(nextProject);
        await runExec(
          `rm -rf ${shellQuote(`${nextProjDir}/.opfs_deps`)} ${shellQuote(`${nextProjDir}/.opfs_build`)}`,
          "applyTemplateClearStaleOpfsDeps"
        );
        await persistExtraDepsToOpfs({ copyDeps: dbEngine === "postgres" || fetchDeps, force: true });
      }
      workspaceInitOk = true;
      committed = true;
      const db = await _inspectDatabaseInternal();

      return {
        ok: true,
        project: { ...activeProject },
        db,
        restart: restartRes,
      };
    } catch (err) {
      let rollbackReady = { ok: false };
      let rollbackFailed = false;
      let rollbackErrorMsg = "";
      if (!committed) {
        activeProject = prevProject;
        if (!isControllerDisposed()) {
          if (stoppedPhoenix) {
            log(`Rolling back failed template switch to "${prevProject.slug}"...`);
            await stopPhoenixProcess().catch(() => {});
            if (opfsMounted) {
              try {
                await restoreWorkspaceFromProjectOpfs(prevProject, prevDbBackupPath);
              } catch (rbErr) {
                if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
                workspaceInitOk = false;
                rollbackFailed = true;
                rollbackErrorMsg = rbErr?.message || String(rbErr);
                log(`Template rollback restore failed (${rollbackErrorMsg})`);
              }
            } else if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
              await runExec(
                `
                set -e
                SQLITE_DB=${shellQuote(prevSqlitePath)}
                DB_BACKUP=${shellQuote(prevDbBackupPath)}
                if [ -f "$DB_BACKUP" ]; then
                  mkdir -p ${shellQuote(SQLITE_DIR)}
                  rm -f "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
                  cp -a "$DB_BACKUP" "$SQLITE_DB"
                  rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
                  ln -sfn "$SQLITE_DB" ${WORKSPACE_APP_DIR}/demo_dev.db
                fi
              `,
                "applyTemplateRollbackTempSqlite"
              ).catch(() => {});
            }
            if (prevProject.dbEngine === "sqlite" && prevProject.dbDeleted) {
              await runExec(
                `
                rm -f ${shellQuote(prevSqlitePath)} ${shellQuote(prevSqlitePath + "-wal")} ${shellQuote(prevSqlitePath + "-shm")} ${shellQuote(prevSqlitePath + "-journal")}
                rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
              `,
                "applyTemplateRollbackDeletedDbPreClean"
              ).catch(() => {});
            }
            await persistActiveProjectMeta(prevProject).catch(() => {});
            await writePhxEnvFile(prevProject).catch(() => {});
            if (prevProject.dbEngine === "postgres") {
              await _startPostgresInternal({
                dbName: prevDbName,
                ensureDb: !prevProject.dbDeleted,
              }).catch(() => {});
              if (!prevProject.dbDeleted && didDropPrevPgDb) {
                const pgRestoreRes = await runExec(
                  `
                  set -e
                  BACKUP=${shellQuote(prevPgBackupPath)}
                  if [ -f "$BACKUP" ]; then
                    if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
                      echo "PostgreSQL psql unavailable for rollback restore" >&2
                      exit 1
                    fi
                    TARGET_DB=${shellQuote(prevDbName)}
                    if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
                      ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
                    elif [ -x ${POSTGRES_MOUNT_DIR}/bin/dropdb ]; then
                      printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
                      ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
                    fi
                    if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
                      ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
                    elif [ -x ${POSTGRES_MOUNT_DIR}/bin/createdb ]; then
                      ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
                    fi
                    ${POSTGRES_MOUNT_DIR}/bin/psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$TARGET_DB" -f ${shellQuote(prevPgBackupPath)}
                  fi
                `,
                  "applyTemplateRollbackPg"
                ).catch((rbErr) => {
                  if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
                  return {
                    code: 1,
                    stdout: "",
                    stderr: rbErr?.message || String(rbErr),
                  };
                });
                if (pgRestoreRes.code !== 0) {
                  rollbackFailed = true;
                  const pgErr =
                    pgRestoreRes.stderr?.trim() ||
                    pgRestoreRes.stdout?.trim() ||
                    `exit ${pgRestoreRes.code}`;
                  if (!rollbackErrorMsg) {
                    rollbackErrorMsg = `PostgreSQL rollback restore failed (${pgErr})`;
                  }
                  log(`PostgreSQL rollback restore failed (${pgErr})`);
                }
              } else if (prevProject.dbDeleted && didDropPrevPgDb) {
                await runExec(
                  `
                  TARGET_DB=${shellQuote(prevDbName)}
                  if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
                    ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
                  elif [ -x ${POSTGRES_MOUNT_DIR}/bin/dropdb ]; then
                    if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
                      printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
                    fi
                    ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
                  fi
                `,
                  "applyTemplateRollbackDeletedPgClean"
                ).catch(() => {});
              }
            }
            let startedRollbackSup = false;
            try {
              await startPhoenixSupervisor({ needCompile: true });
              startedRollbackSup = true;
              restarted = true;
            } catch {
              await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "applyTemplateCleanup").catch(
                () => {}
              );
            }
            if (startedRollbackSup && !isControllerDisposed()) {
              rollbackReady = await pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
              if (
                rollbackReady?.ok &&
                prevProject.dbEngine === "sqlite" &&
                prevProject.dbDeleted &&
                !isControllerDisposed()
              ) {
                await pauseAndUnlinkDeletedSqlite(
                  prevProject,
                  "applyTemplateRollbackDeletedDbCleanup"
                );
              }
            }
          } else {
            await writePhxEnvFile(prevProject).catch(() => {});
          }
        }
      } else if (!isControllerDisposed() && stoppedPhoenix && !restarted) {
        await writePhxEnvFile(activeProject).catch(() => {});
        await startPhoenixSupervisor({ needCompile: false }).catch(async () => {
          await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "applyTemplateCleanup").catch(
            () => {}
          );
        });
        restarted = true;
      }
      if (!stoppedPhoenix) {
        emitServerState("ready", "Running");
      } else if (rollbackFailed) {
        emitServerState(
          "error",
          rollbackErrorMsg || err?.message || "Failed to roll back template"
        );
      } else {
        emitServerState(
          rollbackReady?.ok ? "ready" : "error",
          rollbackReady?.ok ? "Phoenix recovered" : err?.message || "Failed to apply template"
        );
      }
      throw err;
    } finally {
      if (!isControllerDisposed()) {
        await runExec(
          `rm -f ${shellQuote(prevDbBackupPath)} ${shellQuote(prevPgBackupPath)}`,
          "applyTemplateBackupCleanup"
        ).catch(() => {});
        if (!restarted) {
          await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "applyTemplateCleanup").catch(
            () => {}
          );
        }
      }
    }
  }

  async function listProjects() {
    const res = await runExec(
      `
      mkdir -p ${shellQuote(PROJECTS_ROOT)}
      ls -1 ${shellQuote(PROJECTS_ROOT)} 2>/dev/null | sort
    `,
      "listProjects"
    );
    const slugs = (res.stdout || "")
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => SLUG_RE.test(s));
    return slugs.map((slug) => ({
      slug,
      active: slug === activeProject.slug,
    }));
  }

  async function _switchProjectInternal(
    slug,
    { restart = true, onOutput = null, rollbackTimeoutMs = 30000 } = {}
  ) {
    assertNotDisposed("switchProject");
    if (remoteClusterPg) {
      throw new Error(
        "Cannot switch or replace workspace project while connected to shared cluster PostgreSQL 17. Disconnect from the cluster first."
      );
    }
    const prevProject = { ...activeProject };
    const prevWorkspaceInitOk = workspaceInitOk;
    const targetSlug = sanitizeSlug(slug);
    if (opfsMounted && workspaceInitOk) {
      const snapRes = await _syncWorkspaceToOpfsInternal(null, { throwOnNotReady: true });
      if (snapRes?.skipped) {
        throw new Error(
          snapRes.reason || "Failed to snapshot current project before switching"
        );
      }
    }
    cancelPendingSync();

    // Read per-project metadata if it already exists on OPFS
    let targetMeta = {
      slug: targetSlug,
      name: targetSlug === DEFAULT_PROJECT.slug ? DEFAULT_PROJECT.name : targetSlug,
      template: "example-sqlite",
      dbEngine: "sqlite",
      dbDeleted: false,
      customDbName: null,
      savedPgDbName: null,
      preferredClusterId: null,
    };
    const targetMetaPath = `${PROJECTS_ROOT}/${targetSlug}/.phx_project.json`;
    const metaRead = await runExec(
      `if [ -f ${shellQuote(targetMetaPath)} ] && [ ! -L ${shellQuote(targetMetaPath)} ]; then cat ${shellQuote(targetMetaPath)} 2>/dev/null || true; fi`,
      "switchProject"
    );
    if (metaRead.stdout && metaRead.stdout.trim()) {
      try {
        const parsed = JSON.parse(metaRead.stdout.trim());
        const parsedEngine = parsed.dbEngine === "postgres" ? "postgres" : "sqlite";
        const parsedCustomDb =
          parsedEngine === "postgres" && isAllowedPostgresDbName(parsed.customDbName)
            ? parsed.customDbName
            : null;
        const parsedSavedPgDb = isAllowedPostgresDbName(parsed.savedPgDbName)
          ? parsed.savedPgDbName
          : null;
        const parsedPreferredClusterId = sanitizePreferredClusterId(parsed.preferredClusterId);
        targetMeta = {
          slug: targetSlug,
          name: String(parsed.name || targetMeta.name).slice(0, 80),
          template: String(parsed.template || targetMeta.template),
          dbEngine: parsedEngine,
          dbDeleted: Boolean(parsed.dbDeleted),
          customDbName: parsedCustomDb,
          savedPgDbName: parsedSavedPgDb,
          preferredClusterId: parsedPreferredClusterId,
        };
      } catch {}
    }

    let switched = false;
    let stoppedPhoenix = false;
    try {
      stoppedPhoenix = true;
      await stopPhoenixProcess();
      await runExec(buildSafeClearAppBuildSh("demo"), "switchProject").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });
      await runExec(buildResetDriftedBaseDepsSh(), "switchProjectResetDriftedDeps").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });
      const initRes = await _initOpfsWorkspaceInternal({
        callerManagesRollback: true,
        targetProjectOverride: targetMeta,
      });
      if (restart && !initRes.isNonPhoenixRepo) {
        const restartRes = await _restartPhoenixInternal({
          fetchDeps: initRes.mixExsChanged,
          needCompile: true,
          skipStop: true,
          callerManagesRollback: true,
          onOutput,
        });
        if (!restartRes?.ok) {
          const restartErr = new Error(
            restartRes?.nifHint || restartRes?.error || "Failed to start target project"
          );
          restartErr.restart = restartRes;
          throw restartErr;
        }
        await persistActiveProjectMeta(activeProject);
        if (initRes.mixExsChanged) {
          const swRepo = await _inspectProjectRepoInternal().catch(() => null);
          const swAppName =
            swRepo?.mixOtpApp && OTP_APP_RE.test(swRepo.mixOtpApp)
              ? swRepo.mixOtpApp
              : swRepo?.otpApp && OTP_APP_RE.test(swRepo.otpApp)
                ? swRepo.otpApp
                : "demo";
          await persistExtraDepsToOpfs({ appName: swAppName }).catch(() => {});
        }
        switched = true;
        return { ...initRes, project: { ...activeProject }, restart: restartRes };
      }
      if (initRes.isNonPhoenixRepo) {
        await persistActiveProjectMeta(activeProject);
        switched = true;
        emitServerState("ready", "Non-Phoenix repository restored");
        return { ...initRes, project: { ...activeProject } };
      }
      await startPhoenixSupervisor({ needCompile: true });
      if (activeProject.dbEngine === "sqlite" && activeProject.dbDeleted && !isControllerDisposed()) {
        await enforceDeletedSqliteAfterBoot(
          activeProject,
          Math.min(rollbackTimeoutMs, 25000),
          "switchProjectNoRestartDeletedDbCleanup"
        );
      }
      await persistActiveProjectMeta(activeProject);
      switched = true;
      emitServerState("ready", "Running");
      return { ...initRes, project: { ...activeProject } };
    } catch (err) {
      if (!switched && !isControllerDisposed()) {
        if (stoppedPhoenix) {
          await stopPhoenixProcess().catch(() => {});
        }
        activeProject = prevProject;
        let rollbackFailed = false;
        let rollbackErrorMsg = "";
        if (opfsMounted) {
          try {
            await restoreWorkspaceFromProjectOpfs(prevProject);
            workspaceInitOk = prevWorkspaceInitOk;
          } catch (rbErr) {
            if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
            workspaceInitOk = false;
            rollbackFailed = true;
            rollbackErrorMsg = rbErr?.message || String(rbErr);
            log(`Project switch rollback restore failed (${rollbackErrorMsg})`);
          }
        } else {
          workspaceInitOk = prevWorkspaceInitOk;
        }
        const prevSqlitePath = getSqlitePath(prevProject);
        if (prevProject.dbEngine === "sqlite" && prevProject.dbDeleted) {
          await runExec(
            `
            rm -f ${shellQuote(prevSqlitePath)} ${shellQuote(prevSqlitePath + "-wal")} ${shellQuote(prevSqlitePath + "-shm")} ${shellQuote(prevSqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          `,
            "switchProjectRollbackDeletedDbPreClean"
          ).catch(() => {});
        }
        await persistActiveProjectMeta(prevProject).catch(() => {});
        await writePhxEnvFile(prevProject).catch(() => {});
        if (prevProject.dbEngine === "postgres") {
          await _startPostgresInternal({
            dbName: getDbName(prevProject),
            ensureDb: !prevProject.dbDeleted,
          }).catch(() => {});
        }
        let rollbackReady = { ok: false };
        let startedRollbackSup = false;
        try {
          await startPhoenixSupervisor({ needCompile: true });
          startedRollbackSup = true;
        } catch {
          await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "switchProjectCleanup").catch(
            () => {}
          );
        }
        if (startedRollbackSup && !isControllerDisposed()) {
          rollbackReady = await pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          if (
            rollbackReady?.ok &&
            prevProject.dbEngine === "sqlite" &&
            prevProject.dbDeleted &&
            !isControllerDisposed()
          ) {
            await pauseAndUnlinkDeletedSqlite(prevProject, "switchProjectRollbackDeletedDbCleanup");
          }
        }
        if (rollbackFailed) {
          emitServerState(
            "error",
            rollbackErrorMsg || err?.message || "Failed to roll back project switch"
          );
        } else {
          emitServerState(
            rollbackReady?.ok ? "ready" : "error",
            rollbackReady?.ok ? "Phoenix recovered" : err?.message || "Failed to switch project"
          );
        }
      }
      throw err;
    }
  }

  async function writeImportedFileBytes(relPath, bytes) {
    const absPath = `${WORKSPACE_APP_DIR}/${relPath}`;
    if (typeof spawnInVm === "function") {
      const sh = `
        set -e
        WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
        REL=${shellQuote(relPath)}
        ${WORKSPACE_SYNC_HELPERS_SH}
        resolve_root_realpath "$WORKSPACE_APP"
        if is_excluded_rel "$REL" || ! is_safe_contained_path "$WORKSPACE_APP" "$REL"; then
          echo "Unsafe workspace target path ($REL)" >&2
          exit 1
        fi
        case "$REL" in
          */*) ensure_dir_replacing_files "$WORKSPACE_APP" "\${REL%/*}" ;;
        esac
        _dst="$WORKSPACE_APP/$REL"
        if [ -L "$_dst" ] || [ -d "$_dst" ]; then
          echo "Refusing to overwrite symlink or directory ($_dst)" >&2
          exit 1
        fi
        _tmp="\${_dst}.phx_tmp.$$"
        rm -f -- "$_tmp"
        cat > "$_tmp" && mv -f -- "$_tmp" "$_dst" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }
      `;
      const proc = await spawnInVm("sh", ["-c", sh], { pty: false, user: "root" });
      assertNotDisposed("importExternalProject");
      const feedStdin = async () => {
        if (!proc.stdin || typeof proc.stdin.getWriter !== "function") return;
        const writer = proc.stdin.getWriter();
        try {
          if (bytes.byteLength > 0) {
            await writer.write(bytes);
          }
          await writer.close();
        } finally {
          try {
            writer.releaseLock();
          } catch {}
        }
      };
      const [, errText] = await Promise.all([
        drainReadableText(proc.stdout),
        drainReadableText(proc.stderr),
        feedStdin(),
      ]);
      const end = await proc.ended;
      const code = end?.type === "exit" ? end.code : proc.exitCode ?? 1;
      if (code !== 0) {
        throw new Error(errText.trim() || `Failed to write ${absPath}`);
      }
      return;
    }

    const b64 = encodeBytesBase64(bytes);
    const res = await runExec(
      `
        set -e
        WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
        REL=${shellQuote(relPath)}
        ${WORKSPACE_SYNC_HELPERS_SH}
        resolve_root_realpath "$WORKSPACE_APP"
        if is_excluded_rel "$REL" || ! is_safe_contained_path "$WORKSPACE_APP" "$REL"; then
          echo "Unsafe workspace target path ($REL)" >&2
          exit 1
        fi
        case "$REL" in
          */*) ensure_dir_replacing_files "$WORKSPACE_APP" "\${REL%/*}" ;;
        esac
        _dst="$WORKSPACE_APP/$REL"
        if [ -L "$_dst" ] || [ -d "$_dst" ]; then
          echo "Refusing to overwrite symlink or directory ($_dst)" >&2
          exit 1
        fi
        _tmp="\${_dst}.phx_tmp.$$"
        rm -f -- "$_tmp"
        (set -C; printf '%s' ${shellQuote(b64)} | base64 -d > "$_tmp") && mv -f -- "$_tmp" "$_dst" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }
      `,
      "importExternalProjectWrite"
    );
    if (res.code !== 0) {
      throw new Error(res.stderr || `Failed to write ${absPath}`);
    }
  }

  async function writeImportedFilesBatch(batch) {
    if (!batch || batch.length === 0) return;
    const lines = [
      "set -e",
      `WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}`,
      WORKSPACE_SYNC_HELPERS_SH,
      `resolve_root_realpath "$WORKSPACE_APP"`,
    ];
    for (const item of batch) {
      const b64 = encodeBytesBase64(item.bytes);
      lines.push(`
        _rel=${shellQuote(item.relPath)}
        if is_excluded_rel "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          echo "Unsafe workspace target path ($_rel)" >&2
          exit 1
        fi
        case "$_rel" in
          */*) ensure_dir_replacing_files "$WORKSPACE_APP" "\${_rel%/*}" ;;
        esac
        _dst="$WORKSPACE_APP/$_rel"
        if [ -L "$_dst" ] || [ -d "$_dst" ]; then
          echo "Refusing to overwrite symlink or directory ($_dst)" >&2
          exit 1
        fi
        _tmp="\${_dst}.phx_tmp.$$"
        rm -f -- "$_tmp"
        (set -C; printf '%s' ${shellQuote(b64)} | base64 -d > "$_tmp") && mv -f -- "$_tmp" "$_dst" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }
      `);
    }
    const res = await runExec(lines.join("\n"), "importExternalProjectWriteBatch");
    if (res.code !== 0) {
      throw new Error(res.stderr || "Failed to write imported repository files");
    }
  }

  async function _importExternalProjectInternal({
    slug,
    name = null,
    template = "git-repo",
    files = [],
    isPhoenix = false,
    rollbackTimeoutMs = 30000,
  } = {}) {
    assertNotDisposed("importExternalProject");
    if (remoteClusterPg) {
      throw new Error(
        "Cannot switch or replace workspace project while connected to shared cluster PostgreSQL 17. Disconnect from the cluster first."
      );
    }
    if (!Array.isArray(files) || files.length === 0) {
      throw new Error("No files to import");
    }

    const validatedFiles = [];
    let importedMixExsText = null;
    for (const f of files) {
      const check = validateRelativeUploadPath(f?.relPath);
      if (!check.ok) {
        throw new Error(`Invalid imported file path (${check.reason})`);
      }
      if (isSyncExcludedRelPath(check.path)) {
        throw new Error(`Excluded workspace file path is not allowed (${check.path})`);
      }
      const bytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
      if (check.path === "mix.exs" && bytes.byteLength <= MAX_INSPECT_FILE_BYTES) {
        try {
          importedMixExsText = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
        } catch {}
      }
      validatedFiles.push({ relPath: check.path, bytes });
    }

    const prevProject = { ...activeProject };
    const prevWorkspaceInitOk = workspaceInitOk;
    const targetSlug = sanitizeSlug(slug || "git_repo");
    const targetName = String(name || targetSlug).slice(0, 80);
    const isSameSlugReimport = prevProject.slug === targetSlug;
    const backupNonce = `${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    const tempBackupDir = `/tmp/phx_import_backup_${backupNonce}`;
    const prevProjDir = getProjectDir(prevProject);
    const sameSlugOpfsBackupDir = `${prevProjDir}.import_bak_${backupNonce}`;

    let prevOtpApp = "demo";
    try {
      const prevInfo = await _inspectProjectRepoInternal();
      if (prevInfo?.otpApp && OTP_APP_RE.test(prevInfo.otpApp)) {
        prevOtpApp = prevInfo.otpApp;
      }
    } catch {}

    let committed = false;
    let stoppedPhoenix = false;
    let hasTempBackup = false;
    let hasSameSlugOpfsBackup = false;
    try {
      if (opfsMounted && workspaceInitOk) {
        const snapRes = await _syncWorkspaceToOpfsInternal(null, { throwOnNotReady: true });
        if (snapRes?.skipped) {
          throw new Error(
            snapRes.reason || "Failed to snapshot current project before importing repository"
          );
        }
      }
      cancelPendingSync();

      if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
        await checkpointSqliteViaRepo().catch(() => {});
      }

      emitServerState("restarting", `Importing ${targetName}...`);
      stoppedPhoenix = true;
      await stopPhoenixProcess();

      if (!opfsMounted) {
        const tmpBakRes = await runExec(
          `
          set -e
          WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
          BACKUP_DIR=${shellQuote(tempBackupDir)}
          if [ -L "$WORKSPACE_APP" ] || [ ! -d "$WORKSPACE_APP" ]; then
            echo "Invalid workspace directory ($WORKSPACE_APP)" >&2
            exit 1
          fi
          rm -rf -- "$BACKUP_DIR"
          mkdir -p -- "$BACKUP_DIR"
          for _entry in "$WORKSPACE_APP"/* "$WORKSPACE_APP"/.[!.]* "$WORKSPACE_APP"/..?*; do
            [ -e "$_entry" ] || [ -L "$_entry" ] || continue
            _base="$(basename -- "$_entry")"
            case "$_base" in
              _build|deps|mnt|.opfs_deps|.opfs_build) continue ;;
            esac
            cp -a -- "$_entry" "$BACKUP_DIR/$_base"
          done
        `,
          "importExternalProjectTempBackup"
        );
        if (tmpBakRes.code !== 0) {
          throw new Error(tmpBakRes.stderr || "Failed to back up workspace before repository import");
        }
        hasTempBackup = true;
      }

      await runExec(buildSafeClearAppBuildSh("demo"), "importExternalProjectClearBuild").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });
      if (prevOtpApp !== "demo") {
        await runExec(buildSafeClearAppBuildSh(prevOtpApp), "importExternalProjectClearBuild").catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });
      }

      // Safely clear source files in /workspace/app while preserving _build, deps, mnt, and leaving
      // previous project SQLite files under /data/databases/sqlite/ completely untouched.
      const clearRes = await runExec(
        `
        set -e
        WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
        if [ -L "$WORKSPACE_APP" ] || [ ! -d "$WORKSPACE_APP" ]; then
          echo "Invalid workspace directory ($WORKSPACE_APP)" >&2
          exit 1
        fi
        for _entry in "$WORKSPACE_APP"/* "$WORKSPACE_APP"/.[!.]* "$WORKSPACE_APP"/..?*; do
          [ -e "$_entry" ] || [ -L "$_entry" ] || continue
          _base="$(basename -- "$_entry")"
          case "$_base" in
            _build|deps|mnt|.opfs_deps|.opfs_build) continue ;;
          esac
          rm -rf -- "$_entry"
        done
      `,
        "importExternalProjectClearWorkspace"
      );
      if (clearRes.code !== 0) {
        throw new Error(clearRes.stderr || "Failed to clear workspace before repository import");
      }

      // Write all imported files in fast small-file batches plus streaming large-file writes
      const BATCH_MAX_FILES = 20;
      const BATCH_MAX_RAW_BYTES = 32 * 1024;
      let batch = [];
      let batchBytes = 0;

      for (const item of validatedFiles) {
        assertNotDisposed("importExternalProject");
        if (item.bytes.byteLength > BATCH_MAX_RAW_BYTES) {
          if (batch.length > 0) {
            await writeImportedFilesBatch(batch);
            batch = [];
            batchBytes = 0;
          }
          await writeImportedFileBytes(item.relPath, item.bytes);
        } else {
          if (
            batch.length >= BATCH_MAX_FILES ||
            batchBytes + item.bytes.byteLength > BATCH_MAX_RAW_BYTES
          ) {
            await writeImportedFilesBatch(batch);
            batch = [];
            batchBytes = 0;
          }
          batch.push(item);
          batchBytes += item.bytes.byteLength;
        }
      }
      if (batch.length > 0) {
        await writeImportedFilesBatch(batch);
      }

      const nextProject = {
        slug: targetSlug,
        name: targetName,
        template: String(template || (isPhoenix ? "git-phoenix" : "git-repo")).slice(0, 60),
        dbEngine: "sqlite",
        dbDeleted: false,
        customDbName: null,
        savedPgDbName: null,
        preferredClusterId: null,
      };

      let detectedRepo = null;
      if (isPhoenix) {
        detectedRepo = await _inspectProjectRepoInternal().catch(() => null);
        if (detectedRepo?.adapter === "postgres") {
          nextProject.dbEngine = "postgres";
          if (isAllowedPostgresDbName(detectedRepo.devConfigDbName)) {
            const otherClaimed = opfsMounted
              ? await getOtherProjectClaimedDbNames(targetSlug).catch(() => null)
              : new Set();
            if (isCustomPgDbNamePermitted(detectedRepo.devConfigDbName, otherClaimed)) {
              nextProject.customDbName = detectedRepo.devConfigDbName;
              nextProject.savedPgDbName = detectedRepo.devConfigDbName;
            }
          }
        } else if (detectedRepo?.adapter === "sqlite" || detectedRepo?.otpApp === "demo") {
          const nextSqlitePath = getSqlitePath(nextProject);
          await runExec(
            `
            set -e
            mkdir -p ${shellQuote(SQLITE_DIR)}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn ${shellQuote(nextSqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "importExternalProjectSqliteLink"
          ).catch(() => {});
        }
      }

      // Clear any stale compiled BEAMs for the target app name + consolidated protocol beams
      const parsedMixApp = importedMixExsText ? parseMixAppName(importedMixExsText) : null;
      const nextOtpApp = detectedRepo?.mixOtpApp || detectedRepo?.otpApp || parsedMixApp;
      if (
        nextOtpApp &&
        OTP_APP_RE.test(nextOtpApp) &&
        nextOtpApp !== "demo" &&
        nextOtpApp !== prevOtpApp
      ) {
        await runExec(
          buildSafeClearAppBuildSh(nextOtpApp),
          "importExternalProjectClearNextAppBuild"
        ).catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });
      }
      await runExec(
        buildSafeClearConsolidatedSh(),
        "importExternalProjectClearConsolidated"
      ).catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });

      activeProject = nextProject;
      manualPostgresMode = false;
      await writePhxEnvFile(nextProject);

      if (opfsMounted) {
        const nextProjDir = getProjectDir(nextProject);
        if (isSameSlugReimport) {
          // Move existing PROJ_DIR aside atomically so a mid-sync failure can still restore it verbatim
          const moveBakRes = await runExec(
            `
            set -e
            PROJ_DIR=${shellQuote(nextProjDir)}
            PROJ_BAK=${shellQuote(sameSlugOpfsBackupDir)}
            if [ -L "$PROJ_DIR" ] || [ -L "$PROJ_BAK" ]; then
              echo "Refusing symlinked project backup path" >&2
              exit 1
            fi
            rm -rf -- "$PROJ_BAK"
            if [ -d "$PROJ_DIR" ]; then
              mv -- "$PROJ_DIR" "$PROJ_BAK"
            fi
          `,
            "importExternalProjectSameSlugOpfsBackup"
          );
          if (moveBakRes.code !== 0) {
            throw new Error(
              moveBakRes.stderr || "Failed to preserve existing OPFS project before re-import"
            );
          }
          hasSameSlugOpfsBackup = true;
        } else {
          await runExec(
            `
            PROJ_DIR=${shellQuote(nextProjDir)}
            if [ -d "$PROJ_DIR" ] && [ ! -L "$PROJ_DIR" ]; then
              if [ ! -L "$PROJ_DIR/.opfs_deps" ]; then rm -rf -- "$PROJ_DIR/.opfs_deps"; fi
              if [ ! -L "$PROJ_DIR/.opfs_build" ]; then rm -rf -- "$PROJ_DIR/.opfs_build"; fi
            fi
          `,
            "importExternalProjectResetCache"
          ).catch(() => {});
        }

        await _syncWorkspaceToOpfsInternal(null, { forceFullSync: true });
        await persistActiveProjectMeta(nextProject);
      }

      let pgWarning = null;
      if (nextProject.dbEngine === "postgres") {
        try {
          await _startPostgresInternal({
            dbName: getDbName(nextProject),
            ensureDb: true,
          });
        } catch (pgErr) {
          if (pgErr?.code === "WORKSPACE_DISPOSED") throw pgErr;
          pgWarning = pgErr?.message || String(pgErr);
          log(`PostgreSQL auto-start after repository import skipped (${pgWarning})`);
        }
      }

      committed = true;
      workspaceInitOk = true;
      const db = await _inspectDatabaseInternal().catch(() => null);
      if (!isPhoenix) {
        emitServerState("ready", "Non-Phoenix repository imported");
      }
      return {
        ok: true,
        project: { ...activeProject },
        fileCount: validatedFiles.length,
        detectedRepo,
        db,
        pgWarning,
      };
    } catch (err) {
      if (!committed && !isControllerDisposed()) {
        if (stoppedPhoenix) {
          await stopPhoenixProcess().catch(() => {});
        }
        activeProject = prevProject;
        let rollbackFailed = false;
        let rollbackErrorMsg = "";
        if (opfsMounted) {
          try {
            if (hasSameSlugOpfsBackup) {
              const restoreBakRes = await runExec(
                `
                set -e
                PROJ_DIR=${shellQuote(prevProjDir)}
                PROJ_BAK=${shellQuote(sameSlugOpfsBackupDir)}
                if [ -d "$PROJ_BAK" ] && [ ! -L "$PROJ_BAK" ]; then
                  if [ -L "$PROJ_DIR" ]; then
                    echo "Refusing symlinked project directory during rollback" >&2
                    exit 1
                  fi
                  rm -rf -- "$PROJ_DIR"
                  mv -- "$PROJ_BAK" "$PROJ_DIR"
                fi
              `,
                "importExternalProjectRestoreSameSlugBackup"
              );
              if (restoreBakRes.code !== 0) {
                throw new Error(
                  restoreBakRes.stderr || "Failed to restore previous OPFS project directory"
                );
              }
              hasSameSlugOpfsBackup = false;
            }
            await restoreWorkspaceFromProjectOpfs(prevProject);
            workspaceInitOk = prevWorkspaceInitOk;
          } catch (rbErr) {
            if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
            workspaceInitOk = false;
            rollbackFailed = true;
            rollbackErrorMsg = rbErr?.message || String(rbErr);
            log(`Repository import rollback restore failed (${rollbackErrorMsg})`);
          }
        } else if (hasTempBackup) {
          try {
            const tmpRestoreRes = await runExec(
              `
              set -e
              WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
              BACKUP_DIR=${shellQuote(tempBackupDir)}
              if [ -L "$WORKSPACE_APP" ] || [ ! -d "$WORKSPACE_APP" ] || [ ! -d "$BACKUP_DIR" ] || [ -L "$BACKUP_DIR" ]; then
                echo "Invalid rollback backup directory" >&2
                exit 1
              fi
              for _entry in "$WORKSPACE_APP"/* "$WORKSPACE_APP"/.[!.]* "$WORKSPACE_APP"/..?*; do
                [ -e "$_entry" ] || [ -L "$_entry" ] || continue
                _base="$(basename -- "$_entry")"
                case "$_base" in
                  _build|deps|mnt|.opfs_deps|.opfs_build) continue ;;
                esac
                rm -rf -- "$_entry"
              done
              for _bak in "$BACKUP_DIR"/* "$BACKUP_DIR"/.[!.]* "$BACKUP_DIR"/..?*; do
                [ -e "$_bak" ] || [ -L "$_bak" ] || continue
                _base="$(basename -- "$_bak")"
                cp -a -- "$_bak" "$WORKSPACE_APP/$_base"
              done
            `,
              "importExternalProjectTempRollbackRestore"
            );
            if (tmpRestoreRes.code !== 0) {
              throw new Error(
                tmpRestoreRes.stderr || "Failed to restore temporary workspace backup"
              );
            }
            workspaceInitOk = prevWorkspaceInitOk;
          } catch (rbErr) {
            if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
            workspaceInitOk = false;
            rollbackFailed = true;
            rollbackErrorMsg = rbErr?.message || String(rbErr);
            log(`Repository import temporary rollback restore failed (${rollbackErrorMsg})`);
          }
        } else {
          workspaceInitOk = prevWorkspaceInitOk;
        }
        await persistActiveProjectMeta(prevProject).catch(() => {});
        await writePhxEnvFile(prevProject).catch(() => {});
        let startedRollbackSup = false;
        if (prevProject.template !== "git-repo") {
          try {
            await startPhoenixSupervisor({ needCompile: true });
            startedRollbackSup = true;
          } catch {
            await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "importExternalProjectRollbackCleanup").catch(
              () => {}
            );
          }
        }
        if (rollbackFailed) {
          emitServerState(
            "error",
            rollbackErrorMsg || err?.message || "Failed to roll back repository import"
          );
        } else if (startedRollbackSup && !isControllerDisposed()) {
          const rbReady = await pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          if (
            rbReady?.ok &&
            prevProject.dbEngine === "sqlite" &&
            prevProject.dbDeleted &&
            !isControllerDisposed()
          ) {
            await pauseAndUnlinkDeletedSqlite(prevProject, "importExternalProjectRollbackSqliteCleanup");
          }
          emitServerState(
            rbReady?.ok ? "ready" : "error",
            rbReady?.ok ? "Phoenix recovered" : err?.message || "Repository import failed"
          );
        } else if (prevProject.template === "git-repo") {
          emitServerState("ready", "Non-Phoenix repository recovered");
        } else {
          emitServerState("error", err?.message || "Repository import failed");
        }
      }
      throw err;
    } finally {
      if (hasTempBackup && !isControllerDisposed()) {
        await runExec(`rm -rf -- ${shellQuote(tempBackupDir)}`, "importExternalProjectCleanupTempBackup").catch(
          () => {}
        );
      }
      if (committed && hasSameSlugOpfsBackup && !isControllerDisposed()) {
        await runExec(
          `rm -rf -- ${shellQuote(sameSlugOpfsBackupDir)}`,
          "importExternalProjectCleanupSameSlugBackup"
        ).catch(() => {});
      }
    }
  }

  // --------------------------------------------------------------------------
  // 6. Phoenix Server Restart & mix deps.get Orchestration
  // --------------------------------------------------------------------------

  async function persistExtraDepsToOpfs({
    copyDeps = true,
    force = false,
    includeAppBuild = false,
    appName = "demo",
  } = {}) {
    assertNotDisposed("persistExtraDepsToOpfs");
    if (!opfsMounted) {
      return { ok: true, skipped: "temporary" };
    }
    if (!workspaceInitOk && !force) {
      log("Skipping persistExtraDepsToOpfs (Workspace OPFS init has not completed)");
      return { ok: false, skipped: true };
    }
    const projDir = getProjectDir(activeProject);
    const safeAppName =
      typeof appName === "string" && /^[a-z][a-z0-9_]{0,62}$/.test(appName) ? appName : "demo";
    const activeEngine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const copyDepsBlock = copyDeps
      ? `
      # Persist any newly fetched or version-drifted deps / compiled libs relative to /opt/phx/app
      if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ]; then
        mkdir -p "$PROJ_DIR/.opfs_deps"
        for d in "$WORKSPACE_APP"/deps/*; do
          [ -d "$d" ] && [ ! -L "$d" ] || continue
          name="$(basename "$d")"
          _needs_dep_persist=0
          if [ ! -d "/opt/phx/app/deps/$name" ]; then
            _needs_dep_persist=1
          elif [ ! -f "$d/.hex" ] || [ ! -f "/opt/phx/app/deps/$name/.hex" ] || ! cmp -s "$d/.hex" "/opt/phx/app/deps/$name/.hex"; then
            _needs_dep_persist=1
          fi
          if [ "$_needs_dep_persist" = "1" ] && [ ! -L "$PROJ_DIR/.opfs_deps/$name" ]; then
            rm -rf -- "$PROJ_DIR/.opfs_deps/$name"
            cp -a -- "$d" "$PROJ_DIR/.opfs_deps/$name"
          fi
        done
      fi
      if [ -d "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build" ] && [ -d "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] && [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$PROJ_DIR/.opfs_build" ]; then
        mkdir -p "$PROJ_DIR/.opfs_build"
        for d in "$WORKSPACE_APP"/_build/dev/lib/*; do
          [ -d "$d" ] && [ ! -L "$d" ] || continue
          name="$(basename "$d")"
          if [ "$name" = "demo" ] || [ "$name" = ${shellQuote(safeAppName)} ]; then continue; fi
          _needs_build_persist=0
          if [ ! -d "/opt/phx/app/_build/dev/lib/$name" ]; then
            _needs_build_persist=1
          elif [ -d "$PROJ_DIR/.opfs_deps/$name" ] && [ ! -L "$PROJ_DIR/.opfs_deps/$name" ]; then
            _needs_build_persist=1
          fi
          if [ "$_needs_build_persist" = "1" ] && [ ! -L "$PROJ_DIR/.opfs_build/$name" ] && [ -d "$d/ebin" ] && [ ! -L "$d/ebin" ]; then
            if [ -n "$(find -P "$d/ebin" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
            _dep_stage="$PROJ_DIR/.opfs_build/.stage_dep_\${name}.$$"
            rm -rf -- "$_dep_stage"
            mkdir -p -- "$_dep_stage"
            if cp -a -- "$d/ebin" "$_dep_stage/ebin"; then
              if [ -d "$d/.mix" ] && [ ! -L "$d/.mix" ] && [ -z "$(find -P "$d/.mix" -type l 2>/dev/null | head -n 1)" ]; then
                cp -a -- "$d/.mix" "$_dep_stage/.mix" || true
              fi
              if [ -d "$d/include" ] && [ ! -L "$d/include" ] && [ -z "$(find -P "$d/include" -type l 2>/dev/null | head -n 1)" ]; then
                cp -a -- "$d/include" "$_dep_stage/include" || true
              fi
              rm -rf -- "$PROJ_DIR/.opfs_build/$name"
              mv -f -- "$_dep_stage" "$PROJ_DIR/.opfs_build/$name"
            else
              rm -rf -- "$_dep_stage"
            fi
          fi
        done
      fi`
      : "";
    const copyAppBuildBlock = includeAppBuild
      ? `
      # Persist compiled OTP app ebin/.mix (excluding Mix's priv symlink) + exact source+engine SHA-256 atomically
      _APP_NAME=${shellQuote(safeAppName)}
      _APP_BUILD_DIR="$WORKSPACE_APP/_build/dev/lib/$_APP_NAME"
      if [ -d "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build" ] \
        && [ -d "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] \
        && [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ] \
        && [ -d "$_APP_BUILD_DIR/ebin" ] && [ ! -L "$_APP_BUILD_DIR" ] && [ ! -L "$_APP_BUILD_DIR/ebin" ] \
        && [ ! -L "$PROJ_DIR/.opfs_build" ] \
        && [ -z "$(find -P "$_APP_BUILD_DIR/ebin" -type l 2>/dev/null | head -n 1)" ]; then
        _pre_sha="$(compute_app_src_sha "$WORKSPACE_APP" ${shellQuote(activeEngine)} 2>/dev/null || true)"
        if [ -n "$_pre_sha" ]; then
          mkdir -p "$PROJ_DIR/.opfs_build"
          _stage_dir="$PROJ_DIR/.opfs_build/.stage_${safeAppName}.$$"
          rm -rf -- "$_stage_dir"
          mkdir -p -- "$_stage_dir"
          _copy_ok=0
          if cp -a -- "$_APP_BUILD_DIR/ebin" "$_stage_dir/ebin"; then
            _copy_ok=1
            if [ -d "$_APP_BUILD_DIR/.mix" ] && [ ! -L "$_APP_BUILD_DIR/.mix" ] && [ -z "$(find -P "$_APP_BUILD_DIR/.mix" -type l 2>/dev/null | head -n 1)" ]; then
              cp -a -- "$_APP_BUILD_DIR/.mix" "$_stage_dir/.mix" || _copy_ok=0
            fi
          fi
          if [ "$_copy_ok" = "1" ]; then
            _post_sha="$(compute_app_src_sha "$WORKSPACE_APP" ${shellQuote(activeEngine)} 2>/dev/null || true)"
            if [ "$_post_sha" = "$_pre_sha" ] && [ ! -L "$PROJ_DIR/.opfs_build/$_APP_NAME" ]; then
              rm -rf -- "$PROJ_DIR/.opfs_build/$_APP_NAME"
              mv -f -- "$_stage_dir" "$PROJ_DIR/.opfs_build/$_APP_NAME"
              if [ ! -L "$PROJ_DIR/.opfs_build/.app_src_sha" ] && [ ! -L "$PROJ_DIR/.opfs_build/.app_name" ]; then
                printf '%s\\n' "$_post_sha" > "$PROJ_DIR/.opfs_build/.app_src_sha.tmp.$$" && mv -f -- "$PROJ_DIR/.opfs_build/.app_src_sha.tmp.$$" "$PROJ_DIR/.opfs_build/.app_src_sha"
                printf '%s\\n' "$_APP_NAME" > "$PROJ_DIR/.opfs_build/.app_name.tmp.$$" && mv -f -- "$PROJ_DIR/.opfs_build/.app_name.tmp.$$" "$PROJ_DIR/.opfs_build/.app_name"
              fi
            else
              rm -rf -- "$_stage_dir"
            fi
          else
            rm -rf -- "$_stage_dir"
          fi
        fi
      fi`
      : "";
    const updateMixShaBlock = copyDeps
      ? `if [ ! -L "$PROJ_DIR/.opfs_deps/.mix_sha" ] && _mix_sha="$(compute_mix_sha "$WORKSPACE_APP" 2>/dev/null)" && [ -n "$_mix_sha" ]; then
        printf '%s\\n' "$_mix_sha" > "$PROJ_DIR/.opfs_deps/.mix_sha.tmp.$$" && mv -f -- "$PROJ_DIR/.opfs_deps/.mix_sha.tmp.$$" "$PROJ_DIR/.opfs_deps/.mix_sha"
      fi`
      : "";

    await runExec(
      `
      set -e
      WORKSPACE_APP=${shellQuote(WORKSPACE_APP_DIR)}
      PROJ_DIR=${shellQuote(projDir)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if [ ! -d "$PROJ_DIR" ] || [ -L "$PROJ_DIR" ]; then
        echo "Project OPFS directory missing ($PROJ_DIR)" >&2
        exit 1
      fi
      if [ -L "$PROJ_DIR/.opfs_deps" ]; then
        echo "Refusing symlinked .opfs_deps directory" >&2
        exit 1
      fi
      if [ -L "$PROJ_DIR/.opfs_build" ]; then
        echo "Refusing symlinked .opfs_build directory" >&2
        exit 1
      fi
      mkdir -p "$PROJ_DIR/.opfs_deps"
      if is_safe_contained_path "$WORKSPACE_APP" "mix.exs" && [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$PROJ_DIR/mix.exs" ]; then
        cp -a -- "$WORKSPACE_APP/mix.exs" "$PROJ_DIR/mix.exs"
      fi
      if is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$PROJ_DIR/mix.lock" ]; then
        cp -a -- "$WORKSPACE_APP/mix.lock" "$PROJ_DIR/mix.lock"
      fi
      ${copyDepsBlock}
      ${copyAppBuildBlock}
      ${updateMixShaBlock}
    `,
      "persistExtraDepsToOpfs"
    ).catch((err) => {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      log(`Persist extra deps warning (${err.message})`);
    });
  }

  async function _restartPhoenixInternal({
    fetchDeps = false,
    runMigrations = false,
    needCompile = false,
    skipStop = false,
    callerManagesRollback = false,
    onOutput = null,
    timeoutMs = 60000,
  } = {}) {
    assertNotDisposed("restartPhoenix");
    const t0 = Date.now();
    let combinedOutput = "";
    let startedSupervisor = false;

    const forwardOutput = (chunk, streamName) => {
      combinedOutput += chunk;
      if (typeof onOutput === "function" && !isControllerDisposed()) {
        try {
          onOutput(chunk, streamName);
        } catch {}
      }
    };

    const recoverSupervisorBestEffort = async () => {
      if (callerManagesRollback || startedSupervisor || isControllerDisposed()) return;
      await stopPhoenixProcess().catch(() => {});
      let recoveredSup = false;
      try {
        await startPhoenixSupervisor({ needCompile: false });
        recoveredSup = true;
      } catch {
        await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "restartPhoenixCleanup").catch(
          () => {}
        );
      }
      startedSupervisor = true;
      if (
        recoveredSup &&
        activeProject.dbEngine === "sqlite" &&
        activeProject.dbDeleted &&
        !isControllerDisposed()
      ) {
        await enforceDeletedSqliteAfterBoot(
          activeProject,
          Math.min(timeoutMs, 25000),
          "restartPhoenixRecoveryDeletedDbCleanup"
        );
      }
    };

    try {
      if (!skipStop) {
        emitServerState("restarting", "Stopping Phoenix server...");
        await stopPhoenixProcess();
      }
      await writePhxEnvFile(activeProject);

      let restartAppName = null;
      const resolveRestartAppName = async () => {
        if (restartAppName) return restartAppName;
        const info = await _inspectProjectRepoInternal().catch(() => null);
        restartAppName =
          info?.mixOtpApp && OTP_APP_RE.test(info.mixOtpApp)
            ? info.mixOtpApp
            : info?.otpApp && OTP_APP_RE.test(info.otpApp)
              ? info.otpApp
              : "demo";
        return restartAppName;
      };

      if (fetchDeps) {
        emitServerState("fetching_deps", "Running mix deps.get and mix compile...");
        log("Running mix deps.get && mix compile...");
        const depRes = await runStreamingShell(
          `
            set -e
            ${buildMixEnvHeader(activeProject)}
            mix deps.get
            mix compile
          `,
          { cwd: WORKSPACE_APP_DIR, onOutput: forwardOutput }
        );

        if (depRes.code !== 0) {
          const nifHint = detectNifCompilerError(combinedOutput || depRes.stderr || depRes.stdout);
          const errMsg = `mix deps.get / compile exited with code ${depRes.code}`;
          await recoverSupervisorBestEffort();
          emitServerState("error", nifHint || errMsg);
          return {
            ok: false,
            ms: Date.now() - t0,
            error: errMsg,
            nifHint,
            output: combinedOutput,
          };
        }

        if (!callerManagesRollback) {
          await persistExtraDepsToOpfs({ appName: await resolveRestartAppName() });
        }
      }

      if (runMigrations) {
        emitServerState("compiling", "Running mix ecto.migrate...");
        const migRes = await runStreamingShell(
          `
            set -e
            ${buildMixEnvHeader(activeProject)}
            mix ecto.migrate
          `,
          { cwd: WORKSPACE_APP_DIR, onOutput: forwardOutput }
        );
        if (migRes.code !== 0) {
          const errMsg = `mix ecto.migrate exited with code ${migRes.code}`;
          await recoverSupervisorBestEffort();
          emitServerState("error", errMsg);
          return {
            ok: false,
            ms: Date.now() - t0,
            error: errMsg,
            nifHint: null,
            output: combinedOutput,
          };
        }
      }

      emitServerState("starting", "Starting Phoenix server...");
      await startPhoenixSupervisor({ needCompile: Boolean(needCompile || fetchDeps) });
      startedSupervisor = true;

      const ready = await pollPhoenixReady(timeoutMs);
      const totalMs = Date.now() - t0;
      if (!ready.ok) {
        emitServerState("error", ready.error);
        return {
          ok: false,
          ms: totalMs,
          error: ready.error,
          logTail: ready.logTail || "",
          nifHint: detectNifCompilerError(ready.logTail || combinedOutput),
          output: combinedOutput,
        };
      }

      // If the active SQLite database is marked deleted, pause Demo.Repo and remove any
      // empty file Exqlite touched during boot so the deleted state stays consistent.
      if (activeProject.dbEngine === "sqlite" && activeProject.dbDeleted && !isControllerDisposed()) {
        await pauseAndUnlinkDeletedSqlite(activeProject, "restartPhoenixDeletedDbCleanup");
      }

      if (activeSessionSecretKeyBase && !isControllerDisposed()) {
        await rotateBeamEntropyAndSecret({ secretKeyBase: activeSessionSecretKeyBase }).catch(
          () => {}
        );
      }

      if (
        !callerManagesRollback &&
        opfsMounted &&
        workspaceInitOk &&
        (needCompile || fetchDeps) &&
        !isControllerDisposed()
      ) {
        await persistExtraDepsToOpfs({
          copyDeps: Boolean(fetchDeps),
          includeAppBuild: true,
          appName: await resolveRestartAppName(),
        }).catch((depErr) => {
          if (depErr?.code === "WORKSPACE_DISPOSED") throw depErr;
        });
      }

      emitServerState("ready", `Phoenix ready in ${totalMs} ms`);
      log(`Phoenix server ready in ${totalMs} ms`);
      return { ok: true, ms: totalMs, output: combinedOutput };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      const msg = err?.message || String(err);
      await recoverSupervisorBestEffort();
      emitServerState("error", msg);
      return {
        ok: false,
        ms: Date.now() - t0,
        error: msg,
        nifHint: detectNifCompilerError(combinedOutput || msg),
        output: combinedOutput,
      };
    } finally {
      if (!startedSupervisor && !callerManagesRollback && !isControllerDisposed()) {
        await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "restartPhoenixCleanup").catch(
          () => {}
        );
      }
    }
  }

  // Public mutex-serialized lifecycle and sync methods
  function initOpfsWorkspace() {
    return runExclusive("initOpfsWorkspace", () => _initOpfsWorkspaceInternal());
  }

  function syncWorkspaceToOpfs(relPaths = null, opts = {}) {
    return trackInFlightSync(
      runExclusive("syncWorkspaceToOpfs", () => _syncWorkspaceToOpfsInternal(relPaths, opts))
    );
  }

  function flushSync() {
    return trackInFlightSync(runExclusive("flushSync", () => _flushSyncInternal()));
  }

  function startPostgres(opts = {}) {
    return runExclusive("startPostgres", () => _startPostgresInternal(opts));
  }

  function stopPostgres() {
    return runExclusive("stopPostgres", () => _stopPostgresInternal());
  }

  function inspectDatabase() {
    return runExclusive("inspectDatabase", () => _inspectDatabaseInternal());
  }

  function inspectProjectRepo() {
    return runExclusive("inspectProjectRepo", async () => {
      const info = await _inspectProjectRepoInternal();
      return {
        otpApp: info.otpApp,
        repoFile: info.repoFile,
        repoFiles: info.repoFiles,
        repoModule: info.repoModule,
        adapter: info.adapter,
        hasMixExs: info.hasMixExs,
        hasDevExs: info.hasDevExs,
        hasTestExs: info.hasTestExs,
        hasDevRepoStanza: info.hasDevRepoStanza,
        devConfigDbName: info.devConfigDbName,
        devConfigUsesEnv: info.devConfigUsesEnv,
        canAutoSwitch: info.canAutoSwitch,
        reason: info.reason,
      };
    });
  }

  function getDatabaseConfigSnippet(opts = {}) {
    return runExclusive("getDatabaseConfigSnippet", () => _getDatabaseConfigSnippetInternal(opts));
  }

  function switchDatabaseEngine(targetEngine, opts = {}) {
    return runExclusive("switchDatabaseEngine", () =>
      _switchDatabaseEngineInternal(targetEngine, opts)
    );
  }

  function downloadDatabase() {
    return runExclusive("downloadDatabase", () => _downloadDatabaseInternal());
  }

  function resetDatabase(opts = {}) {
    return runExclusive("resetDatabase", () => _resetDatabaseInternal(opts));
  }

  function deleteDatabase(opts = {}) {
    return runExclusive("deleteDatabase", () => _deleteDatabaseInternal(opts));
  }

  async function _setClusterSlotInternal(
    rawSlot,
    { restartIfChanged = false, onOutput = null } = {}
  ) {
    assertNotDisposed("setClusterSlot");
    const nextSlot = normalizeClusterSlot(rawSlot);
    if (nextSlot === clusterEffectiveSlot) {
      return { ok: true, changed: false, slot: clusterEffectiveSlot };
    }
    clusterEffectiveSlot = nextSlot;
    await writePhxEnvFile(activeProject, { includePostgres: manualPostgresMode });
    let restart = null;
    if (restartIfChanged) {
      restart = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        onOutput,
      });
    }
    return { ok: true, changed: true, slot: clusterEffectiveSlot, restart };
  }

  async function _setClusterCustomEnvInternal(
    rawEnv,
    { slot = undefined, restartIfChanged = false, onOutput = null } = {}
  ) {
    assertNotDisposed("setClusterCustomEnv");
    const nextEnv = sanitizeClusterAppEnv(rawEnv);
    const nextSlot = slot !== undefined ? normalizeClusterSlot(slot) : clusterEffectiveSlot;
    const prevFp = JSON.stringify(clusterCustomEnv);
    const nextFp = JSON.stringify(nextEnv);
    if (prevFp === nextFp && nextSlot === clusterEffectiveSlot) {
      return { ok: true, changed: false, env: { ...clusterCustomEnv }, slot: clusterEffectiveSlot };
    }
    clusterCustomEnv = nextEnv;
    clusterEffectiveSlot = nextSlot;
    await writePhxEnvFile(activeProject, { includePostgres: manualPostgresMode });
    let restart = null;
    if (restartIfChanged) {
      restart = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        onOutput,
      });
    }
    return { ok: true, changed: true, env: { ...clusterCustomEnv }, slot: clusterEffectiveSlot, restart };
  }

  async function _attachRemoteClusterPostgresInternal(
    pgInfo,
    { onOutput = null, onStep = null, rollbackTimeoutMs = 25000 } = {}
  ) {
    assertNotDisposed("attachRemoteClusterPostgres");
    if (!pgInfo || typeof pgInfo !== "object") {
      throw new Error("Remote cluster PostgreSQL info is required");
    }
    const host = pgInfo.host === "127.0.0.1" ? "127.0.0.1" : "";
    const port = Number(pgInfo.port);
    if (!host || !Number.isInteger(port) || port !== 15432) {
      throw new Error("Remote cluster PostgreSQL must target loopback tunnel 127.0.0.1:15432");
    }
    const targetPgDbName = validatePostgresDbName(pgInfo.dbName);
    const nextCustomEnv =
      pgInfo.env !== undefined ? sanitizeClusterAppEnv(pgInfo.env) : clusterCustomEnv;
    const nextSlot =
      pgInfo.slot !== undefined ? normalizeClusterSlot(pgInfo.slot) : clusterEffectiveSlot;

    const emitStep = (msg) => {
      if (typeof onStep === "function" && !isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };

    const nextRemote = {
      host,
      port,
      dbName: targetPgDbName,
      providerNodeId: String(pgInfo.providerNodeId || ""),
      providerRole: String(pgInfo.providerRole || "control"),
    };

    if (
      remoteClusterPg &&
      remoteClusterPg.host === nextRemote.host &&
      remoteClusterPg.port === nextRemote.port &&
      remoteClusterPg.dbName === nextRemote.dbName &&
      remoteClusterPg.providerNodeId === nextRemote.providerNodeId &&
      JSON.stringify(clusterCustomEnv) === JSON.stringify(nextCustomEnv) &&
      clusterEffectiveSlot === nextSlot &&
      activeProject.dbEngine === "postgres"
    ) {
      const db = await _inspectDatabaseInternal();
      return { ok: true, switched: false, alreadyActive: true, changedFiles: [], db };
    }

    emitStep("Inspecting project for cluster PostgreSQL 17");
    const repoInfo = await _inspectProjectRepoInternal();

    // Fast path: already compiled for Ecto.Adapters.Postgres -> just update /tmp/phx_env.sh and restart Phoenix!
    if (repoInfo.adapter === "postgres") {
      const prevRemote = remoteClusterPg;
      const prevEnv = clusterCustomEnv;
      const prevSlot = clusterEffectiveSlot;
      const prevProject = { ...activeProject };
      remoteClusterPg = nextRemote;
      clusterCustomEnv = nextCustomEnv;
      clusterEffectiveSlot = nextSlot;
      activeProject = {
        ...activeProject,
        dbEngine: "postgres",
        dbDeleted: false,
        preferredClusterId: sanitizePreferredClusterId(activeProject.preferredClusterId),
      };
      try {
        emitStep("Updating DATABASE_URL to cluster PostgreSQL 17");
        await writePhxEnvFile(activeProject, { includePostgres: false });
        emitStep("Restarting Phoenix on shared PostgreSQL 17");
        const restartRes = await _restartPhoenixInternal({
          fetchDeps: false,
          needCompile: false,
          callerManagesRollback: true,
          onOutput,
        });
        if (!restartRes?.ok) {
          throw new Error(restartRes?.error || "Failed restarting Phoenix for cluster PostgreSQL 17");
        }
        const db = await _inspectDatabaseInternal();
        return {
          ok: true,
          switched: true,
          fastPath: true,
          changedFiles: [],
          db,
          restart: restartRes,
        };
      } catch (err) {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        remoteClusterPg = prevRemote;
        clusterCustomEnv = prevEnv;
        clusterEffectiveSlot = prevSlot;
        activeProject = prevProject;
        await writePhxEnvFile(prevProject, { includePostgres: manualPostgresMode }).catch(() => {});
        await _restartPhoenixInternal({
          fetchDeps: false,
          needCompile: false,
        }).catch(() => {});
        await _inspectDatabaseInternal().catch(() => {});
        throw err;
      }
    }

    if (!repoInfo.canAutoSwitch) {
      throw new Error(repoInfo.reason || "Project cannot auto-switch to cluster PostgreSQL 17");
    }

    const repoPatch = patchRepoExAdapter(repoInfo.repoExContent, "postgres");
    const devPatch = patchDevExsRepoConfig(repoInfo.devExsContent, {
      otpApp: repoInfo.otpApp,
      repoModule: repoInfo.repoModule,
      targetEngine: "postgres",
      dbName: targetPgDbName,
    });
    const testPatch = repoInfo.hasTestExs
      ? patchTestExsRepoConfig(repoInfo.testExsContent, {
          otpApp: repoInfo.otpApp,
          repoModule: repoInfo.repoModule,
          targetEngine: "postgres",
          dbName: targetPgDbName,
        })
      : { ok: true, content: "", changed: false };
    const mixPatch = ensureMixDep(repoInfo.mixExsContent, "postgrex", ">= 0.0.0");

    if (!repoPatch.ok || !devPatch.ok || !testPatch.ok || !mixPatch.ok) {
      throw new Error(
        (!repoPatch.ok && repoPatch.reason) ||
          (!devPatch.ok && devPatch.reason) ||
          (!testPatch.ok && testPatch.reason) ||
          (!mixPatch.ok && mixPatch.reason) ||
          "Automatic PostgreSQL configuration patching is unavailable"
      );
    }

    const patchPlan = [];
    if (repoPatch.changed) {
      patchPlan.push({
        relPath: repoInfo.repoFile,
        original: repoInfo.repoExContent,
        next: repoPatch.content,
      });
    }
    if (devPatch.changed) {
      patchPlan.push({
        relPath: "config/dev.exs",
        original: repoInfo.devExsContent,
        next: devPatch.content,
      });
    }
    if (repoInfo.hasTestExs && testPatch.changed) {
      patchPlan.push({
        relPath: "config/test.exs",
        original: repoInfo.testExsContent,
        next: testPatch.content,
      });
    }
    if (mixPatch.changed) {
      patchPlan.push({
        relPath: "mix.exs",
        original: repoInfo.mixExsContent,
        next: mixPatch.content,
      });
    }

    const prevRemote = remoteClusterPg;
    const prevEnv = clusterCustomEnv;
    const prevSlot = clusterEffectiveSlot;
    const prevProject = { ...activeProject };
    const prevManual = manualPostgresMode;
    const savedBackup = preRemotePgBackup || {
      files: patchPlan.map((p) => ({ relPath: p.relPath, original: p.original })),
      prevProject,
      otpApp: repoInfo.otpApp || "demo",
    };

    const pgSteps = [
      "Stop Phoenix server",
      "Configure Ecto for cluster PG 17",
      "Compile for PostgreSQL 17",
      "Start Phoenix on shared PG 17",
    ];
    let stoppedPhoenix = false;
    let restarted = false;

    try {
      emitServerState("restarting", "Connecting to cluster PostgreSQL 17", {
        title: "Connecting to Cluster PostgreSQL 17",
        steps: pgSteps,
        activeIndex: 0,
      });
      emitStep("Stopping Phoenix server");
      stoppedPhoenix = true;
      await stopPhoenixProcess();
      await runExec(
        buildSafeClearAppBuildSh(repoInfo.otpApp),
        "attachRemotePgClearBuild"
      ).catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });

      emitServerState("restarting", "Configuring Ecto for cluster PostgreSQL 17", {
        title: "Connecting to Cluster PostgreSQL 17",
        steps: pgSteps,
        activeIndex: 1,
      });
      emitStep("Updating repo.ex and dev.exs");
      for (const item of patchPlan) {
        await writeWorkspaceTextFileAtomic(item.relPath, item.next, "attachRemotePgPatch");
      }

      manualPostgresMode = false;
      remoteClusterPg = nextRemote;
      clusterCustomEnv = nextCustomEnv;
      clusterEffectiveSlot = nextSlot;
      activeProject = {
        ...activeProject,
        dbEngine: "postgres",
        dbDeleted: false,
        preferredClusterId: sanitizePreferredClusterId(activeProject.preferredClusterId),
      };
      await writePhxEnvFile(activeProject, { includePostgres: false });

      emitServerState("compiling", "Compiling for shared PostgreSQL 17", {
        title: "Connecting to Cluster PostgreSQL 17",
        steps: pgSteps,
        activeIndex: 2,
      });
      emitStep("Compiling for shared PostgreSQL 17");
      const depsGetLines = mixPatch.changed
        ? ["mix deps.get"]
        : ["if [ ! -d deps/postgrex ]; then", "  mix deps.get", "fi"];
      const mixScript = [
        "set -e",
        buildMixEnvHeader(activeProject, { includePostgres: false }),
        ...depsGetLines,
        "mix do compile, ecto.migrate",
      ].join("\n");
      const migRes = await runStreamingShell(mixScript, { cwd: WORKSPACE_APP_DIR, onOutput });
      if (migRes.code !== 0) {
        throw new Error(
          migRes.stderr?.trim() ||
            migRes.stdout?.trim() ||
            "Failed compiling or migrating against shared cluster PostgreSQL 17"
        );
      }

      emitServerState("starting", "Starting Phoenix on shared PostgreSQL 17", {
        title: "Connecting to Cluster PostgreSQL 17",
        steps: pgSteps,
        activeIndex: 3,
      });
      emitStep("Starting Phoenix on shared PostgreSQL 17");
      const restartRes = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        skipStop: true,
        callerManagesRollback: true,
        onOutput,
      });
      if (!restartRes?.ok) {
        throw new Error(restartRes?.error || "Failed restarting Phoenix on shared PostgreSQL 17");
      }

      restarted = true;
      preRemotePgBackup = savedBackup;
      const changedFiles = patchPlan.map((p) => ({ path: p.relPath, content: p.next }));
      const db = await _inspectDatabaseInternal();
      return {
        ok: true,
        switched: true,
        changedFiles,
        db,
        restart: restartRes,
      };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      log(`Rolling back failed remote cluster PG attach (${err?.message || err})...`);
      for (const item of patchPlan) {
        await writeWorkspaceTextFileAtomic(
          item.relPath,
          item.original,
          "attachRemotePgRollback"
        ).catch(() => {});
      }
      await runExec(
        buildSafeClearAppBuildSh(repoInfo.otpApp, { touchSources: true }),
        "attachRemotePgRollbackBuild"
      ).catch(() => {});
      remoteClusterPg = prevRemote;
      clusterCustomEnv = prevEnv;
      clusterEffectiveSlot = prevSlot;
      activeProject = prevProject;
      manualPostgresMode = prevManual;
      await writePhxEnvFile(prevProject, { includePostgres: prevManual }).catch(() => {});
      if (stoppedPhoenix) {
        await stopPhoenixProcess().catch(() => {});
        try {
          await startPhoenixSupervisor({ needCompile: true });
          restarted = true;
          await pollPhoenixReady(rollbackTimeoutMs).catch(() => {});
        } catch {
          await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "attachRemotePgCleanup").catch(() => {});
        }
      }
      await _inspectDatabaseInternal().catch(() => {});
      throw err;
    } finally {
      if (!isControllerDisposed() && !restarted && stoppedPhoenix) {
        await runExec(`rm -f ${shellQuote(PHX_RESTART_FLAG)}`, "attachRemotePgCleanup").catch(() => {});
      }
    }
  }

  async function _detachRemoteClusterPostgresInternal({
    revertToLocal = false,
    clearCustomEnv = false,
    clearSlot = false,
    onOutput = null,
    onStep = null,
  } = {}) {
    assertNotDisposed("detachRemoteClusterPostgres");
    const wasRemote = Boolean(remoteClusterPg);
    const backup = preRemotePgBackup;
    remoteClusterPg = null;
    if (clearCustomEnv === true) {
      clusterCustomEnv = {};
    }
    if (clearSlot === true) {
      clusterEffectiveSlot = "";
    }
    preRemotePgBackup = null;

    if (!wasRemote) {
      return { ok: true, detached: false, changedFiles: [] };
    }

    if (revertToLocal && backup && Array.isArray(backup.files) && backup.files.length > 0) {
      if (typeof onStep === "function") {
        try { onStep("Restoring local database configuration"); } catch {}
      }
      await stopPhoenixProcess().catch(() => {});
      for (const f of backup.files) {
        await writeWorkspaceTextFileAtomic(f.relPath, f.original, "detachRemotePgRestore").catch(() => {});
      }
      await runExec(
        buildSafeClearAppBuildSh(backup.otpApp || "demo", { touchSources: true }),
        "detachRemotePgClearBuild"
      ).catch(() => {});
      activeProject = {
        ...backup.prevProject,
        preferredClusterId: sanitizePreferredClusterId(backup.prevProject?.preferredClusterId),
      };
      await writePhxEnvFile(activeProject, { includePostgres: false }).catch(() => {});
      const restartRes = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: true,
        skipStop: true,
        onOutput,
      });
      const db = await _inspectDatabaseInternal().catch(() => null);
      return {
        ok: Boolean(restartRes?.ok),
        detached: true,
        changedFiles: backup.files.map((f) => ({ path: f.relPath, content: f.original })),
        db,
        restart: restartRes,
      };
    }

    await writePhxEnvFile(activeProject, { includePostgres: manualPostgresMode }).catch(() => {});
    let restartRes = null;
    if (revertToLocal) {
      if (typeof onStep === "function") {
        try { onStep("Restarting Phoenix on local database"); } catch {}
      }
      restartRes = await _restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        onOutput,
      });
    }
    const db = await _inspectDatabaseInternal().catch(() => null);
    return {
      ok: restartRes ? Boolean(restartRes.ok) : true,
      detached: true,
      changedFiles: [],
      db,
      ...(restartRes ? { restart: restartRes } : {}),
    };
  }

  function setPreferredClusterId(clusterId) {
    return runExclusive("setPreferredClusterId", () => _setPreferredClusterIdInternal(clusterId));
  }

  function setClusterSlot(rawSlot, opts = {}) {
    return runExclusive("setClusterSlot", () => _setClusterSlotInternal(rawSlot, opts));
  }

  function setClusterCustomEnv(rawEnv, opts = {}) {
    return runExclusive("setClusterCustomEnv", () => _setClusterCustomEnvInternal(rawEnv, opts));
  }

  function attachRemoteClusterPostgres(pgInfo, opts = {}) {
    return runExclusive("attachRemoteClusterPostgres", () =>
      _attachRemoteClusterPostgresInternal(pgInfo, opts)
    );
  }

  function detachRemoteClusterPostgres(opts = {}) {
    return runExclusive("detachRemoteClusterPostgres", () =>
      _detachRemoteClusterPostgresInternal(opts)
    );
  }

  function applyTemplate(templateId, opts = {}) {
    return runExclusive("applyTemplate", () => _applyTemplateInternal(templateId, opts));
  }

  function switchProject(slug, opts = {}) {
    return runExclusive("switchProject", () => _switchProjectInternal(slug, opts));
  }

  function importExternalProject(opts = {}) {
    return runExclusive("importExternalProject", () => _importExternalProjectInternal(opts));
  }

  async function _runMigrationsInternal({ onOutput = null } = {}) {
    assertNotDisposed("runMigrations");
    const outChunks = [];
    const forwardOutput = (chunk) => {
      if (typeof chunk === "string" && chunk) {
        outChunks.push(chunk);
        try {
          onOutput?.(chunk);
        } catch {}
      }
    };
    const migRes = await runStreamingShell(
      `
        set -e
        ${buildMixEnvHeader(activeProject)}
        mix ecto.migrate
      `,
      { cwd: WORKSPACE_APP_DIR, onOutput: forwardOutput }
    );
    const output = outChunks.join("") || [migRes.stdout, migRes.stderr].filter(Boolean).join("\n");
    return {
      ok: migRes.code === 0,
      exitCode: migRes.code,
      output,
    };
  }

  function runMigrations(opts = {}) {
    return runExclusive("runMigrations", () => _runMigrationsInternal(opts));
  }

  function restartPhoenix(opts = {}) {
    return runExclusive("restartPhoenix", () => _restartPhoenixInternal(opts));
  }

  function reseedSessionEntropy(opts = {}) {
    return runExclusive("reseedSessionEntropy", () => _reseedSessionEntropyInternal(opts));
  }

  function dispose() {
    disposed = true;
    cancelPendingSync();
    resetMcpSession();
  }

  function destroy() {
    dispose();
  }

  return {
    getActiveProject() {
      return { ...activeProject };
    },
    getPreferredClusterId() {
      return sanitizePreferredClusterId(activeProject.preferredClusterId);
    },
    setPreferredClusterId,
    isDisposed() {
      return isControllerDisposed();
    },
    hasPendingSync,
    isWorkspaceInitOk,
    isOpfsMounted,
    buildDbEnvExports,
    buildPhxEnvScript,
    initOpfsWorkspace,
    syncWorkspaceToOpfs,
    scheduleSyncToOpfs,
    flushSync,
    flushOpfsSync: flushSync,
    cancelPendingSync,
    pauseDemoRepo,
    resumeDemoRepo,
    resumeDemoRepoPg,
    reseedSessionEntropy,
    listProjects,
    switchProject,
    importExternalProject,
    applyTemplate,
    inspectDatabase,
    inspectProjectRepo,
    getDatabaseConfigSnippet,
    switchDatabaseEngine,
    attachRemoteClusterPostgres,
    detachRemoteClusterPostgres,
    setClusterSlot,
    getClusterSlot: () => clusterEffectiveSlot,
    setClusterCustomEnv,
    getClusterCustomEnv: () => ({ ...clusterCustomEnv }),
    getRemoteClusterPg: () => (remoteClusterPg ? { ...remoteClusterPg } : null),
    downloadDatabase,
    resetDatabase,
    deleteDatabase,
    startPostgres,
    stopPostgres,
    runMigrations,
    restartPhoenix,
    dispose,
    destroy,
  };
}
