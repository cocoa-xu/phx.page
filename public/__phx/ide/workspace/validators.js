// Pure workspace constants, validators, sanitizers, shell quoting, base64/stream
// utilities, and atomic guest file writer for phx.page.

import {
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  isReservedRuntimeEnvKey,
} from "../shared/runtime_env_policy.js";

export {
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  isReservedRuntimeEnvKey,
};

export const DEFAULT_PROJECT = Object.freeze({
  slug: "example_task_board",
  name: "Task Board",
  template: "example-sqlite",
  dbEngine: "sqlite",
});

export const WORKSPACE_APP_DIR = "/workspace/app";
export const OPFS_DATA_DIR = "/data";
export const PROJECTS_ROOT = "/data/projects";
export const SQLITE_DIR = "/data/databases/sqlite";
export const SUPPORTED_PG_MAJORS = Object.freeze([17, 18, 19]);
export const DEFAULT_PG_MAJOR = 19;
export const PG_DEVICE_BY_MAJOR = Object.freeze({
  17: "/dev/wdf",
  18: "/dev/wdg",
  19: "/dev/wdh",
});
export const POSTGRES_DATA_DIR = "/data/databases/postgres/17/main";
export const POSTGRES_MOUNT_DIR = "/opt/postgres";
export const POSTGRES_DEVICE = "/dev/wdf";
export const ACTIVE_PROJECT_JSON = "/data/active_project.json";
export const PHX_RESTART_FLAG = "/tmp/phx_restarting";
export const PHX_PID_FILE = "/tmp/phx_server.pid";
export const PHX_SUPERVISOR_PID_FILE = "/tmp/phx_supervisor.pid";
export const PHX_ENV_FILE = "/tmp/phx_env.sh";
export const PHX_NEED_COMPILE_FLAG = "/tmp/phx_need_compile";
export const PHX_SERVER_LOOP_BIN = "/opt/phx/bin/phx-server-loop";
export const DEFAULT_MCP_ENDPOINT = "/__vm/4000/tidewave/mcp";
export const MCP_REQUEST_TIMEOUT_MS = 4000;

export const SLUG_RE = /^[a-z][a-z0-9_-]{0,40}$/;
export const PG_DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
export const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;
export const OTP_APP_RE = /^[a-z][a-z0-9_]{0,62}$/;
export const CLUSTER_APP_ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
export const RESERVED_PG_DBS = new Set(["postgres", "template0", "template1"]);
export const VALID_CLUSTER_SLOTS = new Set(["blue", "green", "canary"]);
export const MAX_INSPECT_FILE_BYTES = 512 * 1024;
export const MAX_REPO_CANDIDATES = 20;

export const DEFAULT_PATH =
  "/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

export const BEAM_ERL_OPTS =
  "+fnu +MBas aobf +MHas aobf +MBlmbcs 512 +MHlmbcs 512 +MBsmbcs 128 +MHsmbcs 128";

export const DEV_ERL_COMPILER_OPTIONS =
  "[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]";

export const IGNORED_UPLOAD_DIRS = new Set([
  ".git",
  "_build",
  "deps",
  "node_modules",
  ".elixir_ls",
  ".expert",
  ".opfs_deps",
  ".opfs_build",
]);

export const SYNC_EXCLUDED_DIRS = new Set([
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

export function parsePgMajor(value) {
  if (value === null || value === undefined || value === "") return null;
  const raw = typeof value === "string" ? value.trim() : value;
  const n = typeof raw === "number" ? raw : /^\d+$/.test(String(raw)) ? Number(raw) : NaN;
  return Number.isInteger(n) && SUPPORTED_PG_MAJORS.includes(n) ? n : null;
}

export function normalizePgMajor(value, fallback = DEFAULT_PG_MAJOR) {
  return parsePgMajor(value) ?? parsePgMajor(fallback) ?? DEFAULT_PG_MAJOR;
}

export function getPostgresDeviceForMajor(major) {
  return PG_DEVICE_BY_MAJOR[normalizePgMajor(major)];
}

export function getPostgresMountDirForMajor(major) {
  return `/opt/postgres-${normalizePgMajor(major)}`;
}

export function getPostgresDataDirForMajor(major) {
  return `/data/databases/postgres/${normalizePgMajor(major)}/main`;
}

export function parseDbQueryParam(raw) {
  if (typeof raw !== "string") return { wantsPg: false, pgMajor: null };
  const clean = raw.trim().toLowerCase();
  if (clean === "pg") return { wantsPg: true, pgMajor: null };
  const m = /^pg(17|18|19)$/.exec(clean);
  if (m) return { wantsPg: true, pgMajor: Number(m[1]) };
  return { wantsPg: false, pgMajor: null };
}

export function sanitizePreferredClusterId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return CLUSTER_ID_RE.test(trimmed) ? trimmed : null;
}

export function normalizeClusterSlot(rawSlot) {
  if (typeof rawSlot !== "string") return "";
  const s = rawSlot.trim().toLowerCase();
  return VALID_CLUSTER_SLOTS.has(s) ? s : "";
}

export function sanitizeClusterAppEnv(rawEnv) {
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

export function isAllowedPostgresDbName(dbName) {
  return typeof dbName === "string" && PG_DB_NAME_RE.test(dbName) && !RESERVED_PG_DBS.has(dbName);
}

/**
 * Strictly validates a PostgreSQL database identifier against `^[a-z][a-z0-9_]{0,62}$`
 * and rejects reserved PostgreSQL system databases (`postgres`, `template0`, `template1`).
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

export function isSyncExcludedRelPath(relPath) {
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

/**
 * Inspects `mix deps.get` / `mix compile` output for common native NIF compiler failures.
 * @param {string} output
 * @returns {string | null}
 */
export function detectNifCompilerError(output) {
  const text = String(output || "");
  if (!text) return null;

  if (
    /\b(?:cargo|rustc)\b[^\n]*(?:not found|No such file|is not installed)/i.test(text) ||
    /rustler[^\n]*(?:could not compile|failed|missing)/i.test(text)
  ) {
    return (
      "This package requires the Rust toolchain (cargo/rustc) to compile a native NIF. " +
      "Try a pure-Elixir alternative, or install a build toolchain in the terminal."
    );
  }

  if (
    /\b(?:gcc|g\+\+|cc|clang|cmake|make)\b[^\n]*(?:not found|No such file|command not found)/i.test(text) ||
    /\b(?:elixir_make|cc_precompiler)\b[^\n]*(?:failed|error|exit status)/i.test(text) ||
    /could not compile dependency\b[\s\S]{0,200}\b(?:make|gcc|cc|cargo|nif|c_src)\b/i.test(text)
  ) {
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

export function shQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

export const shellQuote = shQuote;

export function escapeElixirString(value) {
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

export function encodeBytesBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < arr.length; i += CHUNK) {
    bin += String.fromCharCode(...arr.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

export function encodeUtf8Base64(text) {
  return encodeBytesBase64(new TextEncoder().encode(String(text)));
}

export function decodeBase64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  if (!clean) return new Uint8Array(0);
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export async function drainReadableBytes(stream) {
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

export async function drainReadableText(stream, onChunk) {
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

/**
 * Atomically writes UTF-8 text inside the guest VM with symlink guards,
 * `umask 077` for `mode: "600"`, and `set -C` noclobber temp creation.
 */
export async function writeGuestTextFile(runExec, absPath, content, { mode = null } = {}) {
  const b64 = encodeUtf8Base64(content);
  const parent = absPath.slice(0, absPath.lastIndexOf("/")) || "/";
  const randSuffix =
    typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function"
      ? Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("")
      : `${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
  const tmpPath = `${absPath}.phx_tmp.${randSuffix}`;
  const safeMode = mode === "600" || mode === "644" ? mode : null;
  const umaskPrefix = safeMode === "600" ? "umask 077; " : "";
  const chmodCmd = safeMode ? ` && chmod ${safeMode} -- ${shQuote(tmpPath)}` : "";
  const res = await runExec(
    `set -e; ${umaskPrefix}mkdir -p ${shQuote(parent)}; if [ -L ${shQuote(parent)} ]; then echo "Refusing symlinked parent directory" >&2; exit 1; fi; if [ -L ${shQuote(absPath)} ] || [ -d ${shQuote(absPath)} ]; then echo "Refusing to overwrite symlink or directory" >&2; exit 1; fi; rm -f -- ${shQuote(tmpPath)}; (set -C; printf '%s' ${shQuote(b64)} | base64 -d > ${shQuote(tmpPath)})${chmodCmd} && mv -f -- ${shQuote(tmpPath)} ${shQuote(absPath)} || { rm -f -- ${shQuote(tmpPath)}; exit 1; }`,
    "writeGuestTextFile"
  );
  if (res.code !== 0) {
    throw new Error(res.stderr || `Failed to write ${absPath}`);
  }
}
