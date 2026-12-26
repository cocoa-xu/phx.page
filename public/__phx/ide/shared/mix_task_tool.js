// ============================================================================
// Allowlisted Mix Task Runner (mix_task) and Local Agent Patch Helper
// ============================================================================
// Pure zero-DOM helpers shared by Browser-Tab MCP and the in-browser AI agent.
// Enforces a strict positive task + flag allowlist, argv-only execution (zero
// shell interpolation), bounded 32 KiB output, and jailed exact-match patches.

import { isMixConfigPath } from "./workspace_paths.js";
import { assertJailedMcpWorkspacePath } from "../../mcp/mcp_policy.js";
import { applyPatchEdits, computeContentRevision } from "../../mcp/mcp_diff.js";

export const ALLOWED_MIX_TASKS = Object.freeze([
  "test",
  "format",
  "compile",
  "ecto.migrate",
  "ecto.rollback",
  "ecto.reset",
  "phx.routes",
  "deps.tree",
]);

const ALLOWED_MIX_TASK_SET = new Set(ALLOWED_MIX_TASKS);

export const MAX_MIX_ARGS = 10;
export const MAX_MIX_OUTPUT_BYTES = 32 * 1024;
const MAX_PATCH_WRITE_BYTES = 2 * 1024 * 1024;

const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const SHELL_META_RE = /[\s;&|$`(){}[\]<>*?!~#'"\\]/;
const TAG_VALUE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const UINT_RE = /^\d{1,10}$/;
const POS_STEP_RE = /^[1-9]\d{0,4}$/;
const MIGRATION_VERSION_RE = /^\d{1,20}$/;
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const ENV_NAME_RE = /^(?:dev|test|prod)$/;
const DEPS_FORMAT_RE = /^(?:pretty|dot)$/;
const ROUTER_MODULE_RE = /^[A-Z][A-Za-z0-9_.]{0,119}$/;
const TEST_PATH_LINE_RE = /^(.+?):([1-9]\d{0,6})$/;

const MIX_TASK_SPECS = Object.freeze({
  test: Object.freeze({
    boolFlags: new Set([
      "--trace",
      "--stale",
      "--no-deps-check",
      "--no-compile",
      "--no-start",
      "--failed",
      "--warnings-as-errors",
      "--raise",
      "--color",
      "--no-color",
      "--force",
    ]),
    valueFlags: Object.freeze({
      "--only": TAG_VALUE_RE,
      "--exclude": TAG_VALUE_RE,
      "--include": TAG_VALUE_RE,
      "--max-failures": UINT_RE,
      "--seed": UINT_RE,
      "--max-cases": UINT_RE,
      "--timeout": UINT_RE,
    }),
    positional: "test_path",
  }),
  format: Object.freeze({
    boolFlags: new Set(["--check-formatted", "--dry-run", "--no-exit", "--migrate"]),
    valueFlags: Object.freeze({}),
    positional: "workspace_path",
  }),
  compile: Object.freeze({
    boolFlags: new Set([
      "--force",
      "--warnings-as-errors",
      "--no-deps-check",
      "--all-warnings",
      "--verbose",
      "--no-protocol-consolidation",
      "--return-errors",
    ]),
    valueFlags: Object.freeze({}),
    positional: null,
  }),
  "ecto.migrate": Object.freeze({
    boolFlags: new Set([
      "--quiet",
      "--log-sql",
      "--log-migrations-sql",
      "--strict-version-order",
      "--no-compile",
      "--no-deps-check",
      "--all",
    ]),
    valueFlags: Object.freeze({
      "--step": POS_STEP_RE,
      "-n": POS_STEP_RE,
      "--to": MIGRATION_VERSION_RE,
      "--prefix": IDENT_RE,
    }),
    positional: null,
  }),
  "ecto.rollback": Object.freeze({
    boolFlags: new Set([
      "--quiet",
      "--log-sql",
      "--log-migrations-sql",
      "--no-compile",
      "--no-deps-check",
      "--all",
    ]),
    valueFlags: Object.freeze({
      "--step": POS_STEP_RE,
      "-n": POS_STEP_RE,
      "--to": MIGRATION_VERSION_RE,
      "--prefix": IDENT_RE,
    }),
    positional: null,
  }),
  "ecto.reset": Object.freeze({
    boolFlags: new Set(["--quiet", "--no-compile", "--no-deps-check"]),
    valueFlags: Object.freeze({ "--prefix": IDENT_RE }),
    positional: null,
  }),
  "phx.routes": Object.freeze({
    boolFlags: new Set(["--no-compile", "--no-deps-check"]),
    valueFlags: Object.freeze({}),
    positional: "router_module",
  }),
  "deps.tree": Object.freeze({
    boolFlags: new Set(["--no-deps-check"]),
    valueFlags: Object.freeze({
      "--only": ENV_NAME_RE,
      "--exclude": ENV_NAME_RE,
      "--format": DEPS_FORMAT_RE,
    }),
    positional: null,
  }),
});

const utf8Enc = new TextEncoder();

// Fixed shell body for mix_task; zero user string interpolation.
// Positional args: $1=mix_env $2=task $3..=validated mix args.
export const MIX_TASK_SH = [
  "set -u",
  '_mix_env="$1"',
  "shift",
  'export PATH="/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
  'export LD_LIBRARY_PATH="/opt/phx/lib"',
  'export HOME="/root"',
  'export LANG="C.UTF-8"',
  'export ELIXIR_EDITOR="true"',
  'export HEX_MIRROR="http://127.0.0.1:4098/hex"',
  'export ELIXIR_ERL_OPTIONS="+fnu"',
  'export ERL_COMPILER_OPTIONS="${ERL_COMPILER_OPTIONS:-[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]}"',
  "if [ -r /tmp/phx_env.sh ]; then",
  "  unset PHX_DB_PATH DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB",
  "  . /tmp/phx_env.sh",
  "fi",
  'if [ -z "${HEX_HOME:-}" ]; then',
  "  if mountpoint -q /data 2>/dev/null && [ -f /data/hex/.phx_seed_ok ]; then",
  '    export HEX_HOME="/data/hex"',
  "  else",
  '    export HEX_HOME="/tmp/phx_hex_home"',
  "    if [ ! -d /tmp/phx_hex_home ]; then",
  "      mkdir -p /tmp/phx_hex_home 2>/dev/null || true",
  "      [ -d /opt/phx/hex_home ] && cp -a /opt/phx/hex_home/. /tmp/phx_hex_home/ 2>/dev/null || true",
  "    fi",
  "  fi",
  "fi",
  'if [ -z "${MIX_HOME:-}" ]; then',
  "  if mountpoint -q /data 2>/dev/null && [ -f /data/mix/.phx_seed_ok ]; then",
  '    export MIX_HOME="/data/mix"',
  "  elif [ -d /opt/phx/mix_home ]; then",
  '    export MIX_HOME="/opt/phx/mix_home"',
  "  else",
  '    export MIX_HOME="/data/mix"',
  "  fi",
  "fi",
  'export MIX_ENV="$_mix_env"',
  "cd /workspace/app || exit 2",
  'exec mix "$@"',
].join("\n");

function assertNotAborted(signal) {
  if (signal?.aborted) {
    const err = new Error("Operation cancelled");
    err.name = "AbortError";
    throw err;
  }
}

export function truncateUtf8Bytes(raw, maxBytes = MAX_MIX_OUTPUT_BYTES) {
  const str = String(raw ?? "");
  if (maxBytes <= 0) return { text: "", truncated: str.length > 0, byteLength: 0 };
  const totalBytes = utf8Enc.encode(str).byteLength;
  if (totalBytes <= maxBytes) return { text: str, truncated: false, byteLength: totalBytes };

  let lo = 0;
  let hi = str.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (utf8Enc.encode(str.slice(0, mid)).byteLength <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  let cut = lo;
  if (cut > 0) {
    const code = str.charCodeAt(cut - 1);
    if (code >= 0xd800 && code <= 0xdbff) cut -= 1;
  }
  const clipped = str.slice(0, cut);
  return { text: clipped, truncated: true, byteLength: utf8Enc.encode(clipped).byteLength };
}

function boundStdoutStderr(rawStdout, rawStderr, { preferStderr = false, maxBytes = MAX_MIX_OUTPUT_BYTES } = {}) {
  const outStr = String(rawStdout ?? "");
  const errStr = String(rawStderr ?? "");
  const outBytes = utf8Enc.encode(outStr).byteLength;
  const errBytes = utf8Enc.encode(errStr).byteLength;
  if (outBytes + errBytes <= maxBytes) return { stdout: outStr, stderr: errStr, truncated: false };

  const reserveSecondary = Math.min(8 * 1024, Math.floor(maxBytes / 4));
  if (preferStderr) {
    const secondaryBudget = Math.min(outBytes, reserveSecondary);
    const errClip = truncateUtf8Bytes(errStr, Math.max(0, maxBytes - secondaryBudget));
    const outClip = truncateUtf8Bytes(outStr, Math.max(0, maxBytes - errClip.byteLength));
    return { stdout: outClip.text, stderr: errClip.text, truncated: errClip.truncated || outClip.truncated };
  }
  const secondaryBudget = Math.min(errBytes, reserveSecondary);
  const outClip = truncateUtf8Bytes(outStr, Math.max(0, maxBytes - secondaryBudget));
  const errClip = truncateUtf8Bytes(errStr, Math.max(0, maxBytes - outClip.byteLength));
  return { stdout: outClip.text, stderr: errClip.text, truncated: outClip.truncated || errClip.truncated };
}

export function validateMixTaskArgs(rawArgs) {
  const a = rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {};
  const task = typeof a.task === "string" ? a.task.trim() : "";
  if (!task || !ALLOWED_MIX_TASK_SET.has(task)) {
    throw new Error(
      `Mix task "${task || "(empty)"}" is not allowed. Permitted tasks: ${ALLOWED_MIX_TASKS.join(", ")}`
    );
  }
  const spec = MIX_TASK_SPECS[task];

  let rawList = [];
  if (a.args !== undefined && a.args !== null) {
    if (!Array.isArray(a.args)) throw new Error("args must be an array of strings");
    if (a.args.length > MAX_MIX_ARGS) {
      throw new Error(`Too many mix_task arguments (${a.args.length}, max ${MAX_MIX_ARGS})`);
    }
    rawList = a.args;
  }

  const validated = [];
  let positionalCount = 0;

  for (let i = 0; i < rawList.length; i += 1) {
    const raw = rawList[i];
    if (typeof raw !== "string" || !raw.length || raw.length > 160) {
      throw new Error(`Invalid mix_task argument at index ${i}`);
    }
    if (CONTROL_CHAR_RE.test(raw) || SHELL_META_RE.test(raw) || raw.includes("..")) {
      throw new Error(`Rejected unsafe mix_task argument "${raw.slice(0, 40)}"`);
    }

    if (raw.startsWith("-")) {
      const eqIdx = raw.indexOf("=");
      if (eqIdx !== -1) {
        const flag = raw.slice(0, eqIdx);
        const val = raw.slice(eqIdx + 1);
        const valRe = Object.hasOwn(spec.valueFlags, flag) ? spec.valueFlags[flag] : null;
        if (!valRe || !valRe.test(val)) {
          throw new Error(`Disallowed flag or value "${raw}" for mix ${task}`);
        }
        validated.push(`${flag}=${val}`);
        continue;
      }
      if (spec.boolFlags.has(raw)) {
        validated.push(raw);
        continue;
      }
      if (Object.hasOwn(spec.valueFlags, raw)) {
        const valRe = spec.valueFlags[raw];
        if (i + 1 >= rawList.length) throw new Error(`Flag "${raw}" requires a value for mix ${task}`);
        const nextVal = rawList[i + 1];
        if (
          typeof nextVal !== "string" ||
          !nextVal.length ||
          nextVal.length > 160 ||
          CONTROL_CHAR_RE.test(nextVal) ||
          SHELL_META_RE.test(nextVal) ||
          nextVal.includes("..") ||
          !valRe.test(nextVal)
        ) {
          throw new Error(`Invalid value for flag "${raw}" in mix ${task}`);
        }
        validated.push(raw, nextVal);
        i += 1;
        continue;
      }
      throw new Error(`Disallowed flag "${raw}" for mix ${task}`);
    }

    if (spec.positional === "test_path") {
      const m = TEST_PATH_LINE_RE.exec(raw);
      const filePart = m ? m[1] : raw;
      const linePart = m ? m[2] : "";
      const cleanRel = assertJailedMcpWorkspacePath(filePart);
      if (cleanRel !== "test" && !cleanRel.startsWith("test/")) {
        throw new Error(`mix test path must be inside test/ (got "${cleanRel}")`);
      }
      validated.push(linePart ? `${cleanRel}:${linePart}` : cleanRel);
      positionalCount += 1;
      continue;
    }

    if (spec.positional === "workspace_path") {
      validated.push(assertJailedMcpWorkspacePath(raw));
      positionalCount += 1;
      continue;
    }

    if (spec.positional === "router_module") {
      if (positionalCount >= 1 || !ROUTER_MODULE_RE.test(raw)) {
        throw new Error(`Invalid router module argument "${raw}" for mix phx.routes`);
      }
      validated.push(raw);
      positionalCount += 1;
      continue;
    }

    throw new Error(`Positional argument "${raw}" is not allowed for mix ${task}`);
  }

  return { task, args: validated, mixEnv: task === "test" ? "test" : "dev" };
}

export async function runMixTask({
  vm = null,
  execArgv = null,
  args,
  runWorkspaceExclusive = null,
  onAfterFormat = null,
  signal = null,
} = {}) {
  assertNotAborted(signal);
  const runArgv =
    typeof execArgv === "function"
      ? execArgv
      : vm && typeof vm.exec === "function"
        ? (cmd, argv, opts) => vm.exec(cmd, argv, opts)
        : null;
  if (!runArgv) throw new Error("VM is not running");

  const { task, args: validatedArgs, mixEnv } = validateMixTaskArgs(args);

  const executeOnce = async () => {
    assertNotAborted(signal);
    const t0 = performance.now();
    const argv = ["-c", MIX_TASK_SH, "--", mixEnv, task, ...validatedArgs];
    const r = await runArgv("sh", argv, { user: "root", cwd: "/workspace/app", timeout: 90_000 });
    assertNotAborted(signal);
    const durationMs = Math.round(performance.now() - t0);
    const exitCode = r?.exitCode ?? r?.code ?? 0;
    const bounded = boundStdoutStderr(r?.stdout || "", r?.stderr || "", {
      preferStderr: exitCode !== 0,
      maxBytes: MAX_MIX_OUTPUT_BYTES,
    });

    const formattedDisk =
      task === "format" &&
      exitCode === 0 &&
      !validatedArgs.includes("--check-formatted") &&
      !validatedArgs.includes("--dry-run");
    if (formattedDisk && typeof onAfterFormat === "function") {
      try {
        await onAfterFormat();
      } catch {}
    }

    return {
      ok: exitCode === 0,
      task,
      args: validatedArgs,
      mix_env: mixEnv,
      exit_code: exitCode,
      duration_ms: durationMs,
      stdout: bounded.stdout,
      stderr: bounded.stderr,
      truncated: bounded.truncated,
    };
  };

  return typeof runWorkspaceExclusive === "function"
    ? runWorkspaceExclusive("mix-task", executeOnce)
    : executeOnce();
}

export async function runLocalApplyPatch({
  path,
  edits,
  expectedRevision = null,
  readFile,
  writeFile,
  signal = null,
} = {}) {
  assertNotAborted(signal);
  if (typeof readFile !== "function" || typeof writeFile !== "function") {
    throw new Error("Workspace file ops are not available");
  }
  const cleanRel = assertJailedMcpWorkspacePath(path);
  const beforeContent = String(await readFile(cleanRel, { allowLocalMount: false }));
  assertNotAborted(signal);

  if (beforeContent.includes("\0") || beforeContent.includes("\uFFFD")) {
    throw new Error(`Refusing to patch non-UTF-8 or binary file "${cleanRel}"`);
  }

  const previousRevision = await computeContentRevision(beforeContent);
  if (expectedRevision !== undefined && expectedRevision !== null) {
    if (typeof expectedRevision !== "string" || !expectedRevision.trim()) {
      throw new Error(`Invalid expected_revision for "${cleanRel}"`);
    }
    if (expectedRevision.trim() !== previousRevision) {
      throw new Error(
        `Revision conflict on "${cleanRel}" (expected ${expectedRevision.trim()}, actual ${previousRevision}; re-read file before retrying)`
      );
    }
  }

  const patched = applyPatchEdits(beforeContent, edits, cleanRel);
  const byteLen = utf8Enc.encode(patched.content).byteLength;
  if (byteLen > MAX_PATCH_WRITE_BYTES) {
    throw new Error(`File "${cleanRel}" exceeds 2 MiB write cap (${byteLen} bytes)`);
  }

  const triggerReload = !isMixConfigPath(cleanRel);
  await writeFile(cleanRel, patched.content, {
    allowLocalMount: false,
    syncWorkbench: true,
    triggerReload,
  });
  assertNotAborted(signal);

  const revision = await computeContentRevision(patched.content);
  return {
    ok: true,
    path: cleanRel,
    revision,
    previous_revision: previousRevision,
    bytes: byteLen,
    changed_ranges: patched.changedRanges,
    reloaded: triggerReload,
    content: patched.content,
  };
}
