// ============================================================================
// Shared AI Tool Call Summary Hint Formatter
// ============================================================================
// Tiny zero-dependency module shared between app.js (UI rendering) and the
// lazy-loaded AI agent step loop so both layers stay 100% consistent.

const PRIORITY_ARG_KEYS = Object.freeze([
  "path",
  "file",
  "reference",
  "module",
  "package",
  "pid",
  "url",
  "query",
  "sql",
  "code",
  "expression",
  "pattern",
  "name",
]);

function compactHint(val, maxLen = 64) {
  if (val === undefined || val === null) return "";
  const s = String(val).replace(/\s+/g, " ").trim();
  if (!s) return "";
  return s.length > maxLen ? `${s.slice(0, maxLen - 3)}...` : s;
}

export function formatToolArgsHint(name, args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return "";

  if (name === "live_debugger_get_trace_detail" && args.pid != null) {
    const pid = compactHint(args.pid, 24);
    const tid = args.trace_id != null ? ` #${args.trace_id}` : "";
    return compactHint(`${pid}${tid}`, 64);
  }

  if (name === "hexdocs_llms_txt" && args.package) {
    const pkg = compactHint(args.package, 32);
    const page = compactHint(args.page, 32);
    return page ? compactHint(`${pkg}/${page}`, 64) : pkg;
  }

  if (name === "vm_search_files" && args.query) {
    const q = compactHint(args.query, 36);
    const scope = args.path ? compactHint(args.path, 24) : args.glob ? compactHint(args.glob, 20) : "";
    return scope ? compactHint(`${q} (${scope})`, 64) : q;
  }

  if (name === "mix_task" && args.task) {
    const task = compactHint(args.task, 24);
    const rest = Array.isArray(args.args)
      ? args.args.slice(0, 2).map((x) => compactHint(x, 24)).filter(Boolean).join(" ")
      : "";
    return compactHint(`mix ${task}${rest ? ` ${rest}` : ""}`, 64);
  }

  if ((name === "hex_add_packages" || name === "hex_remove_packages") && Array.isArray(args.packages)) {
    const names = args.packages
      .map((p) => (typeof p === "string" ? p : p && typeof p === "object" ? p.name : ""))
      .filter(Boolean);
    if (names.length > 0) return compactHint(names.join(", "), 64);
  }

  for (const key of PRIORITY_ARG_KEYS) {
    if (typeof args[key] === "string" || typeof args[key] === "number") {
      const hit = compactHint(args[key], 64);
      if (hit) return hit;
    }
  }

  for (const val of Object.values(args)) {
    if (typeof val === "string" || typeof val === "number") {
      const hit = compactHint(val, 64);
      if (hit) return hit;
    }
  }

  return "";
}

export const formatToolSummaryHint = formatToolArgsHint;
