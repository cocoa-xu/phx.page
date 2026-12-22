// Shared VM path-guard helpers, upload target resolution, DataTransfer capture,
// and VM upload and download operations.

import {
  safeWorkspacePath,
  normalizeWorkspaceRel,
  isMixConfigPath,
  isReloadableCodePath,
} from "../shared/workspace_paths.js";

export const PROTECTED_MOUNT_ROOTS = Object.freeze(new Set(["mnt", "mnt/local"]));

export function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

export function isManagedSqliteWorkspacePath(absPath) {
  if (typeof absPath !== "string" || !absPath.startsWith("/workspace/app/")) {
    return false;
  }
  const rel = absPath.slice("/workspace/app/".length);
  const segments = rel.split("/");
  const firstSegLower = (segments[0] || "").toLowerCase();
  const leafLower = (segments[segments.length - 1] || "").toLowerCase();
  if (
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(firstSegLower) ||
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(leafLower) ||
    /\.(?:db-wal|db-shm|db-journal)$/.test(leafLower)
  ) {
    return true;
  }
  return false;
}

export function assertNotManagedSqlitePath(absPath) {
  if (isManagedSqliteWorkspacePath(absPath)) {
    throw new Error(
      "Managed SQLite database files cannot be modified through workspace file operations"
    );
  }
}

export function buildGuestPathGuardSh(targetExpr, absPath) {
  const root = absPath.startsWith("/mnt/local/") ? "/mnt/local" : "/workspace/app";
  const parts = [
    `if [ -L "${targetExpr}" ]; then echo "Symlink path blocked" >&2; exit 1; fi`,
    `_gp_parent="$(realpath -m -- "$(dirname -- "${targetExpr}")")" || exit 1`,
    `case "$_gp_parent" in ${root}|${root}/*) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac`,
    `_gp_target="$(realpath -m -- "${targetExpr}")" || exit 1`,
    `case "$_gp_target" in ${root}/*) ;; *) echo "Path escapes allowed root" >&2; exit 1 ;; esac`,
  ];
  return parts.join("; ") + "; ";
}

export function captureDataTransferSnapshot(dataTransferOrSnapshot) {
  if (!dataTransferOrSnapshot) {
    return { rootEntries: [], fallbackFiles: [], items: [], files: [] };
  }
  const hasPreCaptured =
    Array.isArray(dataTransferOrSnapshot.rootEntries) ||
    Array.isArray(dataTransferOrSnapshot.fallbackFiles);

  let rootEntries = [];
  let fallbackFiles = [];

  if (hasPreCaptured) {
    if (Array.isArray(dataTransferOrSnapshot.rootEntries)) {
      rootEntries = dataTransferOrSnapshot.rootEntries.filter(Boolean);
    }
    if (Array.isArray(dataTransferOrSnapshot.fallbackFiles)) {
      fallbackFiles = dataTransferOrSnapshot.fallbackFiles.filter(Boolean);
    }
  } else {
    const dt = dataTransferOrSnapshot;
    if (dt.items && dt.items.length > 0) {
      for (let i = 0; i < dt.items.length; i += 1) {
        const it = dt.items[i];
        if (!it || (it.kind && it.kind !== "file")) continue;
        if (typeof it.webkitGetAsEntry === "function") {
          const entry = it.webkitGetAsEntry();
          if (entry) {
            rootEntries.push(entry);
            continue;
          }
        }
        if (typeof it.getAsFile === "function") {
          const f = it.getAsFile();
          if (f) fallbackFiles.push(f);
        }
      }
    }
    if (rootEntries.length === 0 && fallbackFiles.length === 0 && dt.files && dt.files.length > 0) {
      for (let i = 0; i < dt.files.length; i += 1) {
        const f = dt.files[i];
        if (f) fallbackFiles.push(f);
      }
    }
  }

  const items = rootEntries.map((entry) => ({
    kind: "file",
    webkitGetAsEntry: () => entry,
  }));
  for (const f of fallbackFiles) {
    items.push({
      kind: "file",
      getAsFile: () => f,
    });
  }
  return {
    rootEntries,
    fallbackFiles,
    items,
    files: rootEntries.length === 0 ? fallbackFiles : [],
  };
}

export function splitDuplicateStem(name) {
  if (name.endsWith(".html.heex") && name.length > ".html.heex".length) {
    return { stem: name.slice(0, -".html.heex".length), ext: ".html.heex" };
  }
  const dot = name.lastIndexOf(".");
  if (dot > 0) {
    return { stem: name.slice(0, dot), ext: name.slice(dot) };
  }
  return { stem: name, ext: "" };
}

export function resolveUploadTarget(targetDir) {
  const cleanTarget = normalizeWorkspaceRel(targetDir || "");
  const targetIsLocalMount = cleanTarget === "mnt/local" || cleanTarget.startsWith("mnt/local/");
  return { cleanTarget, targetIsLocalMount };
}

export function resolveUploadDest(cleanTarget, relPath, targetIsLocalMount) {
  const rawRel = String(relPath ?? "");
  if (rawRel.includes("\\")) throw new Error("Invalid relative path");
  const cleanRel = normalizeWorkspaceRel(rawRel);
  const destRel = cleanTarget ? `${cleanTarget}/${cleanRel}` : cleanRel;
  if (!targetIsLocalMount && (destRel === "mnt" || destRel.startsWith("mnt/"))) {
    return null;
  }
  return destRel;
}

export function createVmUploadOps(ctx, { execInVm, readFileBytes, writeFileBytes }) {
  const uploadUtf8Decoder = new TextDecoder("utf-8", { fatal: true });

  function fetchWithEnv(url, init) {
    if (ctx.win && typeof ctx.win.fetch === "function") {
      return ctx.win.fetch(url, init);
    }
    return fetch(url, init);
  }

  async function downloadPath(relPath, isDir = false) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, { allowMountRoot: isDir });
    const base = cleanRel.split("/").pop() || "download";
    const exp = await ctx.modules.getExportImport();

    if (!isDir) {
      const bytes = await readFileBytes(cleanRel);
      exp.triggerDownload(new Blob([bytes], { type: "application/octet-stream" }), base);
      ctx.actions.setSaveMetric?.(`Downloaded ${base}`, "ok");
      return { ok: true, filename: base };
    }

    const MAX_ZIP_FILES = 500;
    const MAX_ZIP_BYTES = 64 * 1024 * 1024;
    const dirGuard = abs === "/mnt/local" ? "" : buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(
      `set -- ${shellQuote(abs)}; ${dirGuard} find "$1" \\( -name "_build" -o -name "deps" -o -name ".git" -o -name ".elixir_ls" -o -name ".expert" -o -name "node_modules" \\) -prune -o -type f -print 2>/dev/null | LC_ALL=C sort | head -n ${MAX_ZIP_FILES + 1}`
    );
    if (r.code !== 0) {
      throw new Error(r.stderr.trim() || `Blocked folder download (${cleanRel})`);
    }
    const absFiles = r.stdout
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    if (absFiles.length === 0) {
      ctx.actions.setSaveMetric?.(`Folder ${base} is empty`, "pending");
      return { ok: false, empty: true };
    }
    if (absFiles.length > MAX_ZIP_FILES) {
      const msg = `Folder ${base} exceeds the ${MAX_ZIP_FILES} file ZIP download limit`;
      ctx.actions.setSaveMetric?.(msg, "err");
      throw new Error(msg);
    }
    const sizeRes = await execInVm(
      `stat -c '%s' -- ${absFiles.map(shellQuote).join(" ")} 2>/dev/null || true`
    );
    const estBytes = sizeRes.stdout
      .split("\n")
      .map((s) => Number(s.trim()) || 0)
      .reduce((acc, n) => acc + n, 0);
    if (estBytes > MAX_ZIP_BYTES) {
      const msg = `Folder ${base} exceeds the 64 MiB ZIP download limit`;
      ctx.actions.setSaveMetric?.(msg, "err");
      throw new Error(msg);
    }

    const entries = [];
    let totalBytes = 0;
    for (const fileAbs of absFiles) {
      const subRel = fileAbs.startsWith(`${abs}/`)
        ? fileAbs.slice(abs.length + 1)
        : fileAbs.split("/").pop();
      const wsRel = fileAbs.startsWith("/workspace/app/")
        ? fileAbs.slice("/workspace/app/".length)
        : fileAbs.replace(/^\/+/, "");
      const bytes = await readFileBytes(wsRel);
      totalBytes += bytes.byteLength;
      if (totalBytes > MAX_ZIP_BYTES) {
        const msg = `Folder ${base} exceeds the 64 MiB ZIP download limit`;
        ctx.actions.setSaveMetric?.(msg, "err");
        throw new Error(msg);
      }
      entries.push({ name: `${base}/${subRel}`, content: bytes });
    }
    const blob = exp.createZipBlob(entries);
    const zipName = `${base}.zip`;
    exp.triggerDownload(blob, zipName);
    ctx.actions.setSaveMetric?.(`Downloaded ${zipName} (${entries.length} files)`, "ok");
    return { ok: true, filename: zipName, count: entries.length };
  }

  async function applyUploadedFiles(files, targetDir = "", skipped = 0) {
    const myGen = ctx.state.bootGen;
    await ctx.modules.waitForOpfsWorkspaceReady(myGen);
    const { cleanTarget, targetIsLocalMount } = resolveUploadTarget(targetDir);
    const writtenPaths = [];
    const lspWrites = [];
    let reloadCode = false;
    let touchedMix = false;

    for (const f of files) {
      const destRel = resolveUploadDest(cleanTarget, f.relPath, targetIsLocalMount);
      if (!destRel) {
        skipped += 1;
        continue;
      }
      assertNotManagedSqlitePath(
        safeWorkspacePath(destRel, { allowLocalMount: targetIsLocalMount })
      );
      const rawBytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
      await writeFileBytes(destRel, rawBytes, {
        allowLocalMount: targetIsLocalMount,
        syncOpfs: false,
      });
      writtenPaths.push(destRel);
      if (isMixConfigPath(destRel)) touchedMix = true;
      if (isReloadableCodePath(destRel)) reloadCode = true;

      if (rawBytes.byteLength <= 1024 * 1024 && !rawBytes.includes(0)) {
        try {
          const text = uploadUtf8Decoder.decode(rawBytes);
          if (myGen === ctx.state.bootGen) {
            ctx.state.workbenchInstance?.syncExternalFile(destRel, text);
            lspWrites.push({ path: destRel, content: text });
          }
        } catch {
          // Binary or non-UTF-8 file; skip editor and LSP text sync
        }
      }
    }

    if (lspWrites.length > 0 && myGen === ctx.state.bootGen) {
      ctx.state.expertLspInstance?.syncExternalWrites(lspWrites);
    }

    if (writtenPaths.length === 0) {
      const msg =
        skipped > 0 ? `No files imported (${skipped} skipped)` : "No supported files to import";
      ctx.actions.setSaveMetric?.(msg, "pending");
      ctx.actions.logVm?.(`[upload] ${msg}`);
      return { ok: false, count: 0, skipped };
    }

    const opfsPaths = writtenPaths.filter((p) => !p.startsWith("mnt/local/") && p !== "mnt/local");
    const targetingMountedFolder =
      targetIsLocalMount || (opfsPaths.length === 0 && writtenPaths.length > 0);
    if (opfsPaths.length > 0 && myGen === ctx.state.bootGen) {
      ctx.actions.maybeCheckStoragePressureBeforeSync?.();
      ctx.state.workspaceDbInstance?.scheduleSyncToOpfs(opfsPaths);
      ctx.stores.fileBus.evictCodeSyncCacheAndNotify(opfsPaths);
      void ctx.actions.onRealUserPersistAction?.();
    }

    await ctx.actions.refreshFileTree?.({ defaultOpen: null });

    const countLabel = `${writtenPaths.length} file${writtenPaths.length === 1 ? "" : "s"}`;
    const skipNote = skipped > 0 ? `, ${skipped} skipped` : "";
    const msg = targetingMountedFolder
      ? `Saved ${countLabel} to mounted folder${skipped > 0 ? ` (${skipped} skipped)` : ""}`
      : `Saved ${countLabel} locally in browser OPFS (never uploaded${skipNote})`;
    ctx.actions.setSaveMetric?.(msg, "ok");
    ctx.actions.logVm?.(`[upload] ${msg}`);

    if (touchedMix) {
      ctx.actions.showMixDepsBanner?.("mix.exs changed");
    }
    if (reloadCode) {
      await fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
      ctx.actions.reloadPreviewFramePreservingPath?.();
    }
    return { ok: true, count: writtenPaths.length, skipped };
  }

  async function uploadDroppedEntries(dataTransferOrSnapshot, targetDir = "") {
    const captured = captureDataTransferSnapshot(dataTransferOrSnapshot);
    if (!ctx.state.vm) throw new Error("VM is not running");
    await ctx.modules.waitForOpfsWorkspaceReady();
    const { collectDroppedEntries } = await ctx.modules.loadWorkspaceDbModule();
    const { files, skipped } = await collectDroppedEntries(captured);
    if (files.length === 0) {
      ctx.actions.setSaveMetric?.("No supported files to import", "pending");
      return { ok: false, count: 0, skipped };
    }
    return applyUploadedFiles(files, targetDir, skipped);
  }

  return {
    downloadPath,
    uploadDroppedEntries,
    applyUploadedFiles,
  };
}
