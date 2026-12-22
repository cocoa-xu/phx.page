// ============================================================================
// Canonical Ignored Workspace Directories & Path Normalizers
// ============================================================================
// Single source of truth for workspace directory exclusions, find prune rules,
// relative path normalization, and safe /workspace/app containment checks.

export const WORKSPACE_APP_DIR = "/workspace/app";

export const IGNORED_WORKSPACE_DIRS = Object.freeze([
  "_build",
  "deps",
  ".git",
  ".expert",
  ".elixir_ls",
  "node_modules",
  ".opfs_deps",
  ".opfs_build",
]);

export const EXCLUDED_WORKSPACE_SEGMENTS = Object.freeze(new Set(IGNORED_WORKSPACE_DIRS));

export const IGNORED_UPLOAD_DIRS = EXCLUDED_WORKSPACE_SEGMENTS;

export const SYNC_EXCLUDED_DIRS = Object.freeze(new Set([...IGNORED_WORKSPACE_DIRS, "mnt"]));

export const TAR_IGNORED_DIRS = SYNC_EXCLUDED_DIRS;

export const CRITICAL_ROOT_DIRS = Object.freeze(
  new Set(["lib", "config", "priv", "priv/repo", "priv/static"])
);

export const WORKSPACE_FIND_PRUNE =
  '\\( -path "./mnt" -o -name "_build" -o -name "deps" -o -name ".git" -o -name ".elixir_ls" -o -name ".expert" -o -name "node_modules" -o -name ".opfs_deps" -o -name ".opfs_build" \\) -prune';

export function normalizeWorkspaceRel(relPath) {
  const raw = String(relPath ?? "");
  if (/[\u0000-\u001f\u007f]/.test(raw)) return raw;
  return raw
    .trim()
    .replace(/^\/workspace\/app(?:\/+|$)/, "")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function normalizeRelPath(p) {
  return String(p || "")
    .trim()
    .replace(/^\/workspace\/app\//, "")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function isExcludedWorkspaceRel(rel) {
  if (!rel) return true;
  const clean = String(rel).replace(/^\.\//, "").replace(/^\/+/, "");
  if (!clean) return true;
  if (clean === "mnt" || clean.startsWith("mnt/")) return true;
  const segments = clean.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") return true;
    if (EXCLUDED_WORKSPACE_SEGMENTS.has(seg)) return true;
  }
  const leaf = segments[segments.length - 1];
  if (leaf === ".DS_Store" || leaf === ".phx_project.json") return true;
  if (/\.(?:db|db-shm|db-wal|db-journal)$/i.test(leaf)) return true;
  return false;
}

export function safeWorkspacePath(
  relPath,
  { allowLocalMount = true, allowMountRoot = false } = {}
) {
  const raw = String(relPath ?? "");
  if (!raw || /[\u0000-\u001f\u007f]/.test(raw) || raw.includes("\\")) {
    throw new Error("Invalid relative path");
  }
  const normalized = raw.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!normalized) throw new Error("Invalid relative path");
  const segments = normalized.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error("Invalid relative path");
    }
  }
  const clean = segments.join("/");
  if (clean === "mnt") {
    throw new Error("Protected mount root path is not allowed");
  }
  if (clean === "mnt/local") {
    if (!allowLocalMount || !allowMountRoot) {
      throw new Error("Protected mount root path is not allowed");
    }
    return "/mnt/local";
  }
  if (clean.startsWith("mnt/local/")) {
    if (!allowLocalMount) throw new Error("Local mount paths are not allowed");
    return "/" + clean;
  }
  return `${WORKSPACE_APP_DIR}/${clean}`;
}

export function isMixConfigPath(relPath) {
  const clean = normalizeWorkspaceRel(relPath);
  return clean === "mix.exs" || clean === "mix.lock";
}

export function isReloadableCodePath(relPath) {
  const clean = normalizeWorkspaceRel(relPath).toLowerCase();
  return (
    clean.endsWith(".ex") ||
    clean.endsWith(".heex") ||
    clean.endsWith(".css") ||
    clean.endsWith(".js")
  );
}
