// ============================================================================
// Shared Hex Package Management Executors (Built-in AI Agent + Browser MCP)
// ============================================================================
// Pure orchestration layer over hex_picker.js and mix_exs_parser.js.
// Enforces strict Hex package name and version validation (no git:/path: code
// injection), protects core runtime deps unless forced, batches mix.exs edits
// so Mix fetches and compiles once, and surfaces structured diagnostics.

import {
  MIX_DEP_NAME_RE,
  MIX_VERSION_REQ_RE,
  insertMixDep,
  parseMixDeps,
  removeMixDep,
} from "../elixir/mix_exs_parser.js";

export const PROTECTED_CORE_DEPS = Object.freeze(new Set(["phoenix", "bandit"]));
export const MAX_HEX_BATCH = 16;
const MAX_OUTPUT_TAIL_CHARS = 4000;

function trimOutputTail(raw) {
  const str = String(raw || "").trim();
  if (!str) return "";
  return str.length > MAX_OUTPUT_TAIL_CHARS ? str.slice(-MAX_OUTPUT_TAIL_CHARS) : str;
}

function normalizeAddSpecList(rawPackages) {
  const list = Array.isArray(rawPackages) ? rawPackages : rawPackages ? [rawPackages] : [];
  if (list.length === 0) {
    throw new Error("packages must be a non-empty array of package names or { name, version } objects");
  }
  if (list.length > MAX_HEX_BATCH) {
    throw new Error(`Too many packages in one call (${list.length}, max ${MAX_HEX_BATCH})`);
  }
  const seen = new Set();
  const out = [];
  for (const entry of list) {
    const rawName = typeof entry === "string" ? entry : entry && typeof entry === "object" ? entry.name : "";
    const name = String(rawName ?? "").trim().toLowerCase();
    if (!MIX_DEP_NAME_RE.test(name)) {
      throw new Error(
        `Invalid Hex package name "${String(rawName)}" (must match /^[a-z][a-z0-9_]{0,63}$/)`
      );
    }
    if (seen.has(name)) continue;
    seen.add(name);
    const rawVer =
      entry && typeof entry === "object" && entry.version !== undefined && entry.version !== null
        ? String(entry.version).trim()
        : "";
    if (rawVer) {
      if (rawVer.length > 64 || /[\u0000-\u001f\u007f"'\\]/.test(rawVer) || rawVer.includes("#{")) {
        throw new Error(`Unsafe version requirement for "${name}"`);
      }
      if (!MIX_VERSION_REQ_RE.test(rawVer)) {
        throw new Error(
          `Invalid Hex version requirement "${rawVer}" for "${name}" (expected e.g. "~> 3.0" or ">= 1.2.0")`
        );
      }
    }
    out.push({ name, version: rawVer });
  }
  return out;
}

function normalizeRemoveNameList(rawPackages) {
  const list = Array.isArray(rawPackages) ? rawPackages : rawPackages ? [rawPackages] : [];
  if (list.length === 0) {
    throw new Error("packages must be a non-empty array of Hex package names");
  }
  if (list.length > MAX_HEX_BATCH) {
    throw new Error(`Too many packages in one call (${list.length}, max ${MAX_HEX_BATCH})`);
  }
  const seen = new Set();
  const out = [];
  for (const entry of list) {
    const rawName = typeof entry === "string" ? entry : entry && typeof entry === "object" ? entry.name : "";
    const name = String(rawName ?? "").trim().toLowerCase();
    if (!MIX_DEP_NAME_RE.test(name)) {
      throw new Error(
        `Invalid Hex package name "${String(rawName)}" (must match /^[a-z][a-z0-9_]{0,63}$/)`
      );
    }
    if (seen.has(name)) continue;
    seen.add(name);
    out.push(name);
  }
  return out;
}

export async function runHexSearchPackages({
  query,
  limit = 10,
  readMixExs,
  hexMod,
  signal,
  fetchImpl,
}) {
  const q = String(query ?? "").trim();
  if (!q || q.length > 100) {
    throw new Error("query must be a non-empty string (max 100 chars)");
  }
  const maxItems = Math.max(1, Math.min(20, Math.trunc(Number(limit) || 10)));
  const [results, mixSrc] = await Promise.all([
    hexMod.searchHexPackages(q, { signal, fetchImpl }),
    typeof readMixExs === "function" ? readMixExs().catch(() => "") : Promise.resolve(""),
  ]);
  const installed = parseMixDeps(mixSrc || "");
  const packages = results.slice(0, maxItems).map((pkg) => {
    let requirement = "";
    try {
      requirement = pkg.version ? hexMod.computeRequirement(pkg.version) : "";
    } catch {
      requirement = pkg.version ? `~> ${pkg.version}` : "";
    }
    return {
      name: pkg.name,
      version: pkg.version,
      requirement,
      description: pkg.description,
      downloads: pkg.downloads,
      docs_url: pkg.docsUrl,
      is_likely_nif: Boolean(pkg.isLikelyNif),
      already_installed: installed.has(pkg.name),
    };
  });
  return { query: q, count: packages.length, packages };
}

export async function runHexListDeps({ readMixExs }) {
  const mixSrc = await readMixExs();
  const depsMap = parseMixDeps(mixSrc || "");
  const deps = Array.from(depsMap.entries()).map(([name, spec]) => ({ name, spec }));
  return { count: deps.length, deps };
}

export async function runHexAddPackages({
  packages,
  install = true,
  overwriteDirty = false,
  readMixExs,
  writeMixExs,
  hexMod,
  restartPhoenixServer,
  onPendingMixBanner,
  onProgress = null,
  signal,
  fetchImpl,
}) {
  const emitProgress = (step, total, msg) => {
    if (typeof onProgress === "function") {
      try { onProgress(step, total, msg); } catch {}
    }
  };
  const specs = normalizeAddSpecList(packages);
  const currentMix = await readMixExs();
  const existing = parseMixDeps(currentMix || "");

  const added = [];
  const alreadyPresent = [];
  const nifWarnings = [];
  let nextMix = currentMix;

  for (let idx = 0; idx < specs.length; idx += 1) {
    const spec = specs[idx];
    if (existing.has(spec.name)) {
      alreadyPresent.push({ name: spec.name, spec: existing.get(spec.name) });
      continue;
    }
    let requirement = spec.version;
    let resolvedVersion = "";
    let isLikelyNif = hexMod.isLikelyNifPackage(spec.name);
    if (!requirement) {
      emitProgress(idx + 1, specs.length + 2, `Resolving ${spec.name} on hex.pm`);
      const info = await hexMod.fetchHexPackageInfo(spec.name, { signal, fetchImpl });
      if (!info.requirement) {
        throw new Error(`Could not determine a stable Hex version for "${spec.name}"`);
      }
      requirement = info.requirement;
      resolvedVersion = info.version;
      isLikelyNif = Boolean(info.isLikelyNif);
    }
    const patch = insertMixDep(nextMix, spec.name, requirement);
    if (patch.changed) {
      nextMix = patch.content;
      existing.set(spec.name, requirement);
      added.push({
        name: spec.name,
        requirement,
        ...(resolvedVersion ? { latest_version: resolvedVersion } : {}),
        is_likely_nif: isLikelyNif,
      });
      if (isLikelyNif) {
        nifWarnings.push(
          `${spec.name} may require a native C/C++/Rust NIF compiler unless precompiled binaries are available`
        );
      }
    } else if (patch.alreadyPresent) {
      alreadyPresent.push({ name: spec.name, spec: existing.get(spec.name) || requirement });
    }
  }

  let mixWrite = null;
  let installed = false;
  let restarted = false;
  let restartResult = null;

  if (added.length > 0) {
    emitProgress(specs.length + 1, specs.length + 2, "Updating mix.exs");
    mixWrite = await writeMixExs(nextMix, { overwriteDirty });
    const summaryNames = added.map((a) => a.name).join(", ");
    if (install) {
      restartResult = await restartPhoenixServer({
        fetchDeps: true,
        forceDepsGet: true,
        needCompile: true,
        openLogs: true,
        reason: `Installing Hex packages (${summaryNames})`,
        onProgress,
      });
      installed = Boolean(restartResult?.ok);
      restarted = Boolean(restartResult?.ok);
    } else {
      onPendingMixBanner?.(`Added ${summaryNames} to mix.exs`);
    }
  }

  const ok = added.length === 0 || !install || Boolean(restartResult?.ok);
  const outTail = !ok ? trimOutputTail(restartResult?.output) : "";
  return {
    ok,
    added,
    already_present: alreadyPresent,
    nif_warnings: nifWarnings,
    installed,
    restarted,
    ...(restartResult?.ms != null ? { ms: restartResult.ms } : {}),
    ...(!ok ? { error: restartResult?.nifHint || restartResult?.error || "mix deps.get / compile failed" } : {}),
    ...(restartResult?.nifHint ? { nif_hint: restartResult.nifHint } : {}),
    ...(outTail ? { output_tail: outTail } : {}),
    ...(mixWrite ? { mix_write: mixWrite } : {}),
  };
}

export async function runHexRemovePackages({
  packages,
  cleanAndRestart = true,
  force = false,
  overwriteDirty = false,
  readMixExs,
  writeMixExs,
  restartPhoenixServer,
  onPendingMixBanner,
  onProgress = null,
}) {
  const emitProgress = (step, total, msg) => {
    if (typeof onProgress === "function") {
      try { onProgress(step, total, msg); } catch {}
    }
  };
  const names = normalizeRemoveNameList(packages);
  if (!force) {
    const blocked = names.filter((n) => PROTECTED_CORE_DEPS.has(n));
    if (blocked.length > 0) {
      throw new Error(
        `Refusing to remove core runtime package(s) (${blocked.join(", ")}) without force: true`
      );
    }
  }

  const currentMix = await readMixExs();
  const removed = [];
  const notFound = [];
  let nextMix = currentMix;

  for (const name of names) {
    const patch = removeMixDep(nextMix, name);
    if (!patch.ok) {
      throw new Error(patch.reason || `Failed to remove "${name}" from mix.exs`);
    }
    if (patch.changed) {
      nextMix = patch.content;
      removed.push(name);
    } else {
      notFound.push(name);
    }
  }

  let mixWrite = null;
  let cleaned = false;
  let restarted = false;
  let restartResult = null;

  if (removed.length > 0) {
    emitProgress(1, 3, "Updating mix.exs");
    mixWrite = await writeMixExs(nextMix, { overwriteDirty });
    const summaryNames = removed.join(", ");
    if (cleanAndRestart) {
      restartResult = await restartPhoenixServer({
        fetchDeps: false,
        cleanUnusedDeps: true,
        needCompile: true,
        openLogs: true,
        reason: `Removing Hex packages (${summaryNames})`,
        onProgress,
      });
      cleaned = Boolean(restartResult?.ok);
      restarted = Boolean(restartResult?.ok);
    } else {
      onPendingMixBanner?.(`Removed ${summaryNames} from mix.exs`);
    }
  }

  const ok = removed.length === 0 || !cleanAndRestart || Boolean(restartResult?.ok);
  const outTail = !ok ? trimOutputTail(restartResult?.output) : "";
  return {
    ok,
    removed,
    not_found: notFound,
    cleaned,
    restarted,
    ...(restartResult?.ms != null ? { ms: restartResult.ms } : {}),
    ...(!ok ? { error: restartResult?.error || "mix deps.clean / compile failed" } : {}),
    ...(outTail ? { output_tail: outTail } : {}),
    ...(mixWrite ? { mix_write: mixWrite } : {}),
  };
}
