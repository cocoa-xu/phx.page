// Static ES module graph analyzer and architecture verifier for phx.page.
// Enforces import-closure live bundles, relative specifiers, layer rules,
// zero circular dependencies, 650-LOC module ceiling, and worker vendor caps.
import fs from "node:fs";
import path from "node:path";

export const MAX_MODULE_LOC = 650;
export const WHITELISTED_APP_SPECIFIER = "/unkernel/dist/web.mjs";

const JS_EXT_RE = /\.(?:m?js)$/;

// Strip JS comments and template literal bodies (preserving newlines) so
// embedded code/HTML strings never look like real static import statements.
function stripCommentsAndTemplates(source) {
  let out = "";
  const n = source.length;
  let i = 0;
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      out += " ";
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = source[i];
        out += c;
        i++;
        if (c === "\\" && i < n) {
          out += source[i];
          i++;
          continue;
        }
        if (c === quote) break;
      }
      continue;
    }
    if (ch === "`") {
      out += '""';
      i++;
      let exprDepth = 0;
      while (i < n) {
        const c = source[i];
        if (c === "\\" && i + 1 < n) {
          if (source[i + 1] === "\n") out += "\n";
          i += 2;
          continue;
        }
        if (exprDepth === 0 && c === "$" && source[i + 1] === "{") {
          exprDepth = 1;
          i += 2;
          continue;
        }
        if (exprDepth > 0) {
          if (c === "{") exprDepth++;
          else if (c === "}") exprDepth--;
          else if (c === "\n") out += "\n";
          i++;
          continue;
        }
        if (c === "`") {
          i++;
          break;
        }
        if (c === "\n") out += "\n";
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

const STATIC_IMPORT_RE =
  /(?:^|[;\n])\s*import\s+(?:(?:type\s+)?[\s\S]*?\s+from\s+)?(["'])([^"'\n]+)\1/g;
const STATIC_EXPORT_FROM_RE =
  /(?:^|[;\n])\s*export\s+(?:\*(?:\s+as\s+[A-Za-z_$][\w$]*)?|\{[\s\S]*?\})\s+from\s+(["'])([^"'\n]+)\1/g;

export function parseStaticImports(source) {
  const cleaned = stripCommentsAndTemplates(String(source || ""));
  const specs = [];
  const seen = new Set();
  for (const re of [STATIC_IMPORT_RE, STATIC_EXPORT_FROM_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      const spec = m[2];
      if (!seen.has(spec)) {
        seen.add(spec);
        specs.push(spec);
      }
    }
  }
  return specs;
}

function toPosix(relPath) {
  return relPath.split(path.sep).join("/");
}

function walkJsFiles(rootDir, baseDir = rootDir, out = []) {
  if (!fs.existsSync(rootDir)) return out;
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      walkJsFiles(full, baseDir, out);
    } else if (entry.isFile() && JS_EXT_RE.test(entry.name)) {
      out.push(toPosix(path.relative(baseDir, full)));
    }
  }
  return out.sort();
}

const SHARED_LEAF_TOP_LEVEL = new Set([
  "p2p_protocol.js",
  "qr_svg.js",
  "ui_dropdown.js",
  "preview_nav.js",
]);

function classifyPublicLayer(relPath) {
  if (relPath.startsWith("__phx/shared/")) return "shared";
  if (relPath.startsWith("__phx/cluster/core/")) return "cluster-core";
  if (relPath.startsWith("__phx/cluster/")) return "cluster";
  if (relPath.startsWith("__phx/p2p/")) return "p2p";
  if (relPath.startsWith("__phx/share/")) return "share";
  if (relPath.startsWith("__phx/mcp/")) return "mcp";
  if (relPath.startsWith("__phx/ide/")) return "ide";
  if (relPath.startsWith("vendor/")) return "vendor";
  if (SHARED_LEAF_TOP_LEVEL.has(relPath)) return "shared-leaf";
  return "top-level";
}

function isLayerImportAllowed(fromLayer, toLayer) {
  if (fromLayer === "top-level" || fromLayer === "vendor") return true;
  if (fromLayer === "shared") return toLayer === "shared";
  if (fromLayer === "shared-leaf") {
    return toLayer === "shared-leaf" || toLayer === "shared" || toLayer === "vendor";
  }
  if (fromLayer === "cluster-core") {
    return toLayer === "cluster-core" || toLayer === "shared" || toLayer === "vendor";
  }
  if (fromLayer === "cluster") {
    return (
      toLayer === "cluster" ||
      toLayer === "cluster-core" ||
      toLayer === "p2p" ||
      toLayer === "shared" ||
      toLayer === "shared-leaf" ||
      toLayer === "vendor"
    );
  }
  if (fromLayer === "p2p") {
    return toLayer === "p2p" || toLayer === "shared" || toLayer === "shared-leaf";
  }
  if (fromLayer === "share") {
    return toLayer !== "ide" && toLayer !== "mcp";
  }
  if (fromLayer === "mcp") {
    return toLayer !== "share";
  }
  if (fromLayer === "ide") {
    return toLayer !== "share";
  }
  return true;
}

function resolvePublicSpec(publicDir, fromRel, spec) {
  if (spec.startsWith("/")) {
    const targetRel = spec.replace(/^\/+/, "");
    return { targetRel, absPath: path.join(publicDir, targetRel), isRootAbsolute: true };
  }
  if (spec.startsWith("./") || spec.startsWith("../")) {
    const absPath = path.resolve(path.dirname(path.join(publicDir, fromRel)), spec);
    const targetRel = toPosix(path.relative(publicDir, absPath));
    return { targetRel, absPath, isRootAbsolute: false };
  }
  return { targetRel: null, absPath: null, isRootAbsolute: false };
}

export function computeImportClosure(publicDir, entryRel, { allowRootAbsolute = false } = {}) {
  const visited = new Set();
  const ordered = [];
  const errors = [];

  function visit(rel) {
    if (visited.has(rel)) return;
    const abs = path.join(publicDir, rel);
    if (!fs.existsSync(abs)) {
      errors.push(`Missing module in import closure (${rel})`);
      return;
    }
    visited.add(rel);
    ordered.push(rel);
    if (rel.startsWith("vendor/")) return;

    const src = fs.readFileSync(abs, "utf8");
    for (const spec of parseStaticImports(src)) {
      if (rel === "app.js" && spec === WHITELISTED_APP_SPECIFIER) continue;
      const resolved = resolvePublicSpec(publicDir, rel, spec);
      if (!resolved.targetRel) continue;
      if (resolved.isRootAbsolute && !allowRootAbsolute) {
        errors.push(`Root-absolute specifier not allowed in closure (${rel} -> ${spec})`);
        continue;
      }
      if (resolved.targetRel.startsWith("..")) {
        errors.push(`Import escapes public directory (${rel} -> ${spec})`);
        continue;
      }
      visit(resolved.targetRel);
    }
  }

  visit(toPosix(entryRel));
  return { files: ordered, errors };
}

export function verifyModuleGraph(repoRoot, { maxLoc = MAX_MODULE_LOC } = {}) {
  const publicDir = path.join(repoRoot, "public");
  const phxDir = path.join(publicDir, "__phx");
  const infraSharedDir = path.join(repoRoot, "infra", "shared");
  const errors = [];

  const phxFiles = walkJsFiles(phxDir, publicDir);
  const topFiles = fs
    .readdirSync(publicDir, { withFileTypes: true })
    .filter((e) => e.isFile() && JS_EXT_RE.test(e.name))
    .map((e) => e.name)
    .sort();
  const strictRelativeSet = new Set([...phxFiles, "preview_nav.js", "share_viewer.js"]);

  // 1. Check 650-LOC ceiling under public/__phx/** and infra/shared/**
  for (const rel of phxFiles) {
    const lines = fs.readFileSync(path.join(publicDir, rel), "utf8").split("\n").length;
    if (lines > maxLoc) {
      errors.push(`Module exceeds ${maxLoc}-LOC ceiling (public/${rel} has ${lines} lines)`);
    }
  }
  for (const rel of walkJsFiles(infraSharedDir, infraSharedDir)) {
    const lines = fs.readFileSync(path.join(infraSharedDir, rel), "utf8").split("\n").length;
    if (lines > maxLoc) {
      errors.push(`Module exceeds ${maxLoc}-LOC ceiling (infra/shared/${rel} has ${lines} lines)`);
    }
  }

  // 2. Build graph, verify specifiers, missing targets, and layer directions
  const graph = new Map();
  const allPublicJs = [...topFiles, ...phxFiles];
  for (const rel of allPublicJs) {
    const abs = path.join(publicDir, rel);
    const src = fs.readFileSync(abs, "utf8");
    const fromLayer = classifyPublicLayer(rel);
    const deps = [];
    for (const spec of parseStaticImports(src)) {
      if (rel === "app.js" && spec === WHITELISTED_APP_SPECIFIER) continue;
      if (spec.startsWith("/")) {
        if (strictRelativeSet.has(rel)) {
          errors.push(`Root-absolute import forbidden in public/${rel} (${spec}); use relative specifier`);
          continue;
        }
        const resolved = resolvePublicSpec(publicDir, rel, spec);
        if (!fs.existsSync(resolved.absPath)) {
          errors.push(`Missing import target in public/${rel} (${spec})`);
          continue;
        }
        deps.push(resolved.targetRel);
        continue;
      }
      if (spec.startsWith("./") || spec.startsWith("../")) {
        const resolved = resolvePublicSpec(publicDir, rel, spec);
        if (resolved.targetRel.startsWith("..") || !fs.existsSync(resolved.absPath)) {
          errors.push(`Missing relative import target in public/${rel} (${spec})`);
          continue;
        }
        const toLayer = classifyPublicLayer(resolved.targetRel);
        if (!isLayerImportAllowed(fromLayer, toLayer)) {
          errors.push(
            `Forbidden layer import (${fromLayer} public/${rel} -> ${toLayer} public/${resolved.targetRel})`
          );
        }
        deps.push(resolved.targetRel);
      } else if (strictRelativeSet.has(rel)) {
        errors.push(`Bare specifier forbidden in browser ESM public/${rel} (${spec})`);
      }
    }
    graph.set(rel, deps);
  }

  // 3. Detect circular dependencies via 3-color DFS
  const color = new Map();
  const stack = [];
  function dfs(node) {
    color.set(node, 1);
    stack.push(node);
    for (const next of graph.get(node) || []) {
      const state = color.get(next) || 0;
      if (state === 1) {
        const idx = stack.indexOf(next);
        const cycle = [...stack.slice(idx), next].join(" -> ");
        errors.push(`Circular ES module import detected (${cycle})`);
      } else if (state === 0 && graph.has(next)) {
        dfs(next);
      }
    }
    stack.pop();
    color.set(node, 2);
  }
  for (const node of graph.keys()) {
    if (!color.get(node)) dfs(node);
  }

  // 4. Verify share_viewer.js closure never reaches public/__phx/ide/
  const shareClosure = computeImportClosure(publicDir, "share_viewer.js", {
    allowRootAbsolute: false,
  });
  for (const err of shareClosure.errors) errors.push(err);
  for (const rel of shareClosure.files) {
    if (rel.startsWith("__phx/ide/")) {
      errors.push(`Live Share bundle closure reached IDE module (public/${rel})`);
    }
  }

  return { ok: errors.length === 0, errors, shareClosureFiles: shareClosure.files };
}

export function verifySignalWorkerVendor(repoRoot) {
  const srcDir = path.join(repoRoot, "infra", "signal-worker", "src");
  const errors = [];
  for (const rel of walkJsFiles(srcDir, srcDir)) {
    if (rel.startsWith("vendor/")) continue;
    const src = fs.readFileSync(path.join(srcDir, rel), "utf8");
    for (const spec of parseStaticImports(src)) {
      if (spec.includes("pqc_core")) {
        errors.push(`Signal worker must import 24 KB pqc_verify.min.mjs, never pqc_core (infra/signal-worker/src/${rel})`);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

export function injectModulePreloads(html, moduleRelPaths) {
  const toInject = [];
  for (const rel of moduleRelPaths) {
    const href = `/${toPosix(rel).replace(/^\/+/, "")}`;
    if (html.includes(`href="${href}"`) || html.includes(`href='${href}'`)) continue;
    toInject.push(`  <link rel="modulepreload" href="${href}" />`);
  }
  if (toInject.length === 0) return html;
  const block = `${toInject.join("\n")}\n`;
  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, `${block}</head>`);
  }
  return `${block}${html}`;
}
