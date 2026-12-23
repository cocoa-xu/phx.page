// VM shell execution and workspace CRUD operations backed by shared
// workspace path guards and per-path write serialization.

import {
  safeWorkspacePath,
  normalizeWorkspaceRel,
  isMixConfigPath,
  isReloadableCodePath,
  isExcludedWorkspaceRel,
  CRITICAL_ROOT_DIRS,
  EXCLUDED_WORKSPACE_SEGMENTS,
  WORKSPACE_FIND_PRUNE,
} from "../shared/workspace_paths.js";
import {
  PROTECTED_MOUNT_ROOTS,
  shellQuote,
  isManagedSqliteWorkspacePath,
  assertNotManagedSqlitePath,
  buildGuestPathGuardSh,
  captureDataTransferSnapshot,
  splitDuplicateStem,
  resolveUploadTarget,
  resolveUploadDest,
  createVmUploadOps,
} from "./vm_upload_ops.js";

export {
  CRITICAL_ROOT_DIRS,
  EXCLUDED_WORKSPACE_SEGMENTS,
  WORKSPACE_FIND_PRUNE,
  PROTECTED_MOUNT_ROOTS,
  shellQuote,
  isManagedSqliteWorkspacePath,
  assertNotManagedSqlitePath,
  buildGuestPathGuardSh,
  captureDataTransferSnapshot,
  splitDuplicateStem,
  resolveUploadTarget,
  resolveUploadDest,
};

async function drainTextStream(stream) {
  if (!stream) return "";
  const reader = stream.getReader();
  const dec = new TextDecoder();
  let text = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) text += dec.decode(value, { stream: true });
    }
    text += dec.decode();
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return text;
}

async function drainBytesStream(stream) {
  if (!stream) return new Uint8Array(0);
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
    try { reader.releaseLock(); } catch {}
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function isCompileResponseOk(r) {
  return Boolean(r && (r.type === "opaqueredirect" || (r.status > 0 && r.status < 500)));
}

export function createVmFileOpsController(ctx) {
  const { fileBus } = ctx.stores;
  const pendingFileWrites = new Map();

  function fetchWithEnv(url, init) {
    return ctx.win && typeof ctx.win.fetch === "function" ? ctx.win.fetch(url, init) : fetch(url, init);
  }

  function confirmWithUser(message) {
    if (ctx.win && typeof ctx.win.confirm === "function") return ctx.win.confirm(message);
    return typeof confirm === "function" ? confirm(message) : false;
  }

  async function execInVm(cmd) {
    const activeVm = ctx.state.vm;
    if (!activeVm) throw new Error("VM is not running");
    const r = await activeVm.exec("sh", ["-c", cmd], { user: "root" });
    return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
  }

  async function execInVmOrTeardown(cmd) {
    const targetVm = ctx.state.vm || ctx.state.teardownVm;
    if (!targetVm) throw new Error("VM is not running");
    const r = await targetVm.exec("sh", ["-c", cmd], { user: "root" });
    return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
  }

  async function listFiles({ includeLocalMount = true } = {}) {
    const r = await execInVm(
      `cd /workspace/app && find . -maxdepth 8 ${WORKSPACE_FIND_PRUNE} -o -type f ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.db-journal' ! -name '.DS_Store' ! -name '.phx_project.json' -print 2>/dev/null | sed 's|^\\./||' | LC_ALL=C sort -u`
    );
    const files = r.stdout
      .split("\n")
      .map((s) => s.trim())
      .filter((rel) => !isExcludedWorkspaceRel(rel));
    if (includeLocalMount && ctx.state.activeMountInfo) {
      const lr = await execInVm(
        "find /mnt/local -maxdepth 3 -type f 2>/dev/null | head -n 80 | sort"
      );
      for (const p of lr.stdout.split("\n").map((s) => s.trim()).filter(Boolean)) {
        files.push(p.replace(/^\/+/, ""));
      }
    }
    return files;
  }

  async function listEmptyDirs() {
    const r = await execInVm(
      `cd /workspace/app && find . -maxdepth 8 ${WORKSPACE_FIND_PRUNE} -o -type d -empty -print 2>/dev/null | sed 's|^\\./||' | grep -v '^\\.$' | LC_ALL=C sort -u`
    );
    return r.stdout
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => Boolean(s) && s !== "." && !isExcludedWorkspaceRel(s));
  }

  async function listExportFiles() {
    const r = await execInVm(
      `cd /workspace/app && find . -maxdepth 12 ${WORKSPACE_FIND_PRUNE} -o -type f ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.db-journal' ! -name '.DS_Store' ! -name '.phx_project.json' -print 2>/dev/null | sed 's|^\\./||' | LC_ALL=C sort -u`
    );
    return r.stdout
      .split("\n")
      .map((s) => s.trim().replace(/^\.\//, ""))
      .filter((rel) => !isExcludedWorkspaceRel(rel));
  }

  async function readFile(relPath, { allowLocalMount = true } = {}) {
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount });
    const guard = buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(`set -- ${shellQuote(abs)}; ${guard} cat -- "$1"`);
    if (r.code !== 0) throw new Error(r.stderr || `Failed to read ${abs}`);
    return r.stdout;
  }

  async function readFileBytes(relPath, { allowLocalMount = true } = {}) {
    const activeVm = ctx.state.vm;
    if (!activeVm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount });
    const guard = buildGuestPathGuardSh("$1", abs);
    const proc = await activeVm.spawn("sh", ["-c", `${guard} cat -- "$1"`, "--", abs], {
      pty: false,
      user: "root",
    });

    try {
      const closeStdin = (async () => {
        if (!proc.stdin) return;
        const writer = proc.stdin.getWriter();
        try { await writer.close(); } catch {} finally {
          try { writer.releaseLock(); } catch {}
        }
      })();
      const [bytes, errText] = await Promise.all([
        drainBytesStream(proc.stdout),
        drainTextStream(proc.stderr),
        closeStdin,
      ]);
      const end = await proc.ended;
      const exitCode = end?.type === "exit" ? end.code : null;
      if (exitCode !== 0) {
        throw new Error(
          errText.trim() || `Failed to read ${abs} (exit=${exitCode ?? end?.signal ?? "unknown"})`
        );
      }
      return bytes;
    } finally {
      try { await proc.close?.(); } catch {}
    }
  }

  async function writeFileBytes(relPath, uint8Array, options = {}) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel, {
      allowLocalMount: options?.allowLocalMount !== undefined ? Boolean(options.allowLocalMount) : true,
    });
    const syncOpfs = options?.syncOpfs !== undefined ? Boolean(options.syncOpfs) : true;
    assertNotManagedSqlitePath(abs);
    const myGen = ctx.state.bootGen;
    const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array || 0);

    const run = async () => {
      await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) throw new Error("VM is not running");
      const guard = buildGuestPathGuardSh("$1", abs);
      const atomicWriteSh =
        guard +
        'mkdir -p -- "$(dirname -- "$1")" || exit $?; ' +
        '_tmp="${1}.tmp.$$"; ' +
        'cat > "$_tmp" && mv -f -- "$_tmp" "$1" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }';
      const proc = await ctx.state.vm.spawn("sh", ["-c", atomicWriteSh, "--", abs], {
        pty: false,
        user: "root",
      });

      const feedStdin = async () => {
        const writer = proc.stdin.getWriter();
        try {
          if (bytes.byteLength > 0) await writer.write(bytes);
          await writer.close();
        } finally {
          try { writer.releaseLock(); } catch {}
        }
      };

      try {
        const [, errText] = await Promise.all([
          drainTextStream(proc.stdout),
          drainTextStream(proc.stderr),
          feedStdin(),
        ]);
        const end = await proc.ended;
        const exitCode = end?.type === "exit" ? end.code : null;
        if (exitCode !== 0) {
          throw new Error(
            errText.trim() ||
              `Failed to write ${abs} (exit=${exitCode ?? end?.signal ?? "unknown"})`
          );
        }
      } finally {
        try { await proc.close?.(); } catch {}
      }

      if (syncOpfs && !abs.startsWith("/mnt/local") && myGen === ctx.state.bootGen) {
        ctx.actions.maybeCheckStoragePressureBeforeSync?.();
        ctx.state.workspaceDbInstance?.scheduleSyncToOpfs([cleanRel]);
      }
      const notifyCodeSync =
        options?.notifyCodeSync !== undefined ? Boolean(options.notifyCodeSync) : true;
      if (!abs.startsWith("/mnt/local") && myGen === ctx.state.bootGen) {
        if (notifyCodeSync) fileBus.evictCodeSyncCacheAndNotify([cleanRel]);
        else fileBus.codeSyncHashCache?.delete?.(cleanRel);
      }
      return { ok: true, path: cleanRel, bytes: bytes.byteLength };
    };

    const prev = pendingFileWrites.get(abs) || Promise.resolve();
    const next = prev.then(run, run);
    const settled = next
      .then(() => {}, () => {})
      .finally(() => {
        if (pendingFileWrites.get(abs) === settled) pendingFileWrites.delete(abs);
      });
    pendingFileWrites.set(abs, settled);
    return next;
  }

  async function writeFile(relPath, content, opts = {}) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRelInput = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRelInput, { allowLocalMount: opts.allowLocalMount !== false });
    const { allowLocalMount = true, syncWorkbench = true, triggerReload = true, notifyCodeSync = true, onAfterDiskWrite = null } = opts;
    assertNotManagedSqlitePath(abs);
    await ctx.modules.waitForOpfsWorkspaceReady();
    const t0 = performance.now();
    const text = String(content ?? "");
    const bytes = new TextEncoder().encode(text);
    const { path: cleanRel } = await writeFileBytes(cleanRelInput, bytes, {
      allowLocalMount,
      syncOpfs: true,
      notifyCodeSync,
    });
    if (typeof onAfterDiskWrite === "function") {
      await onAfterDiskWrite({ path: cleanRel, bytes, text });
    }

    let compileDt = 0;
    if (triggerReload) {
      const tCompile0 = performance.now();
      const r = await fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => null);
      compileDt = Math.round(performance.now() - tCompile0);
      ctx.actions.reloadPreviewFramePreservingPath?.();
      if (isCompileResponseOk(r)) {
        ctx.state.clusterManagerInstance?.notifyViewersReload?.("file-saved");
      }
    }

    const dt = Math.round(performance.now() - t0);
    ctx.actions.logVm?.(`write ${cleanRel} (total=${dt}ms, reloader=${compileDt}ms)`);
    if (syncWorkbench) ctx.state.workbenchInstance?.syncExternalFile(cleanRel, text);
    if (isMixConfigPath(cleanRel)) ctx.actions.showMixDepsBanner?.(`${cleanRel} changed`);
    void ctx.actions.onRealUserPersistAction?.();
    return { ok: true, path: cleanRel, totalMs: dt, reloaderMs: compileDt };
  }

  async function createFile(relPath) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel);
    assertNotManagedSqlitePath(abs);
    await ctx.modules.waitForOpfsWorkspaceReady();
    const guard = buildGuestPathGuardSh("$1", abs);
    const existsRes = await execInVm(
      `set -- ${shellQuote(abs)}; ${guard} [ -e "$1" ] && echo EXISTS || echo FREE`
    );
    if (existsRes.code !== 0) {
      throw new Error(existsRes.stderr.trim() || `Blocked create path (${cleanRel})`);
    }
    if (existsRes.stdout.includes("EXISTS")) throw new Error(`Already exists (${cleanRel})`);
    await writeFileBytes(cleanRel, new Uint8Array(0), { syncOpfs: true });
    await ctx.actions.refreshFileTree?.({ defaultOpen: null });
    const wb = await ctx.modules.getWorkbench();
    await wb.openFile(cleanRel, { focus: true });
    ctx.actions.setSaveMetric?.(`Created ${cleanRel}`, "ok");
    void ctx.actions.onRealUserPersistAction?.();
    if (isMixConfigPath(cleanRel)) ctx.actions.showMixDepsBanner?.(`${cleanRel} changed`);
    return { ok: true, path: cleanRel };
  }

  async function createFolder(relPath) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    const abs = safeWorkspacePath(cleanRel);
    assertNotManagedSqlitePath(abs);
    const myGen = ctx.state.bootGen;
    await ctx.modules.waitForOpfsWorkspaceReady(myGen);
    const guard = buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(`set -- ${shellQuote(abs)}; ${guard} mkdir -p -- "$1"`);
    if (r.code !== 0) throw new Error(r.stderr || `Failed to create folder ${cleanRel}`);
    if (!abs.startsWith("/mnt/local") && myGen === ctx.state.bootGen) {
      ctx.state.workspaceDbInstance?.scheduleSyncToOpfs([cleanRel]);
      fileBus.evictCodeSyncCacheAndNotify([cleanRel], { isDir: true });
    }
    await ctx.actions.refreshFileTree?.({ defaultOpen: null });
    ctx.actions.setSaveMetric?.(`Created folder ${cleanRel}`, "ok");
    return { ok: true, path: cleanRel };
  }

  async function renamePath(oldPath, newPath, isDir = false) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanOld = normalizeWorkspaceRel(oldPath);
    const cleanNew = normalizeWorkspaceRel(newPath);
    if (!cleanOld || !cleanNew || cleanOld === cleanNew) return { ok: false };
    if (PROTECTED_MOUNT_ROOTS.has(cleanOld) || PROTECTED_MOUNT_ROOTS.has(cleanNew)) {
      throw new Error("Cannot rename protected mount root");
    }
    const srcAbs = safeWorkspacePath(cleanOld);
    const dstAbs = safeWorkspacePath(cleanNew);
    assertNotManagedSqlitePath(srcAbs);
    assertNotManagedSqlitePath(dstAbs);
    const myGen = ctx.state.bootGen;
    await ctx.modules.waitForOpfsWorkspaceReady(myGen);
    const srcGuard = buildGuestPathGuardSh("$1", srcAbs);
    const dstGuard = buildGuestPathGuardSh("$2", dstAbs);
    const check = await execInVm(
      `set -- ${shellQuote(srcAbs)} ${shellQuote(dstAbs)}; ${srcGuard} ${dstGuard} [ -e "$2" ] && echo EXISTS || echo FREE`
    );
    if (check.code !== 0) throw new Error(check.stderr.trim() || "Blocked rename path");
    if (check.stdout.includes("EXISTS")) throw new Error(`Target already exists (${cleanNew})`);
    const r = await execInVm(
      `set -- ${shellQuote(srcAbs)} ${shellQuote(dstAbs)}; ${srcGuard} ${dstGuard} mkdir -p -- "$(dirname -- "$2")" && mv -- "$1" "$2"`
    );
    if (r.code !== 0) throw new Error(r.stderr || `Failed to rename ${cleanOld}`);
    ctx.state.workbenchInstance?.handleRenamedPath(cleanOld, cleanNew, isDir);
    const srcInWorkspace = srcAbs.startsWith("/workspace/app/");
    const dstInWorkspace = dstAbs.startsWith("/workspace/app/");
    if ((srcInWorkspace || dstInWorkspace) && myGen === ctx.state.bootGen) {
      const changed = [
        ...(srcInWorkspace ? [cleanOld] : []),
        ...(dstInWorkspace ? [cleanNew] : []),
      ];
      ctx.state.workspaceDbInstance?.scheduleSyncToOpfs(isDir ? null : changed);
      fileBus.evictCodeSyncCacheAndNotify(changed, { isDir });
    }
    await ctx.actions.refreshFileTree?.({ defaultOpen: null });
    if (isMixConfigPath(cleanOld) || isMixConfigPath(cleanNew)) {
      ctx.actions.showMixDepsBanner?.("mix.exs changed");
    } else if (isDir || isReloadableCodePath(cleanOld) || isReloadableCodePath(cleanNew)) {
      const r = await fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => null);
      ctx.actions.reloadPreviewFramePreservingPath?.();
      if (isCompileResponseOk(r)) {
        ctx.state.clusterManagerInstance?.notifyViewersReload?.("file-renamed");
      }
    }
    ctx.actions.setSaveMetric?.(`Renamed to ${cleanNew}`, "ok");
    return { ok: true, oldPath: cleanOld, newPath: cleanNew };
  }

  async function deletePath(relPath, isDir = false) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    if (PROTECTED_MOUNT_ROOTS.has(cleanRel)) throw new Error("Cannot delete protected mount root");
    const abs = safeWorkspacePath(cleanRel);
    assertNotManagedSqlitePath(abs);
    const myGen = ctx.state.bootGen;
    await ctx.modules.waitForOpfsWorkspaceReady(myGen);
    const guard = buildGuestPathGuardSh("$1", abs);
    const isCritical = isDir && CRITICAL_ROOT_DIRS.has(cleanRel);
    const sizeCheck = await execInVm(
      isDir
        ? `set -- ${shellQuote(abs)}; ${guard} [ -n "$(ls -A -- "$1" 2>/dev/null)" ] && echo NONEMPTY || echo EMPTY`
        : `set -- ${shellQuote(abs)}; ${guard} [ -s "$1" ] && echo NONEMPTY || echo EMPTY`
    );
    if (sizeCheck.code !== 0) {
      throw new Error(sizeCheck.stderr.trim() || `Blocked delete path (${cleanRel})`);
    }
    const nonEmpty = sizeCheck.stdout.includes("NONEMPTY");
    if (isCritical) {
      const ok = confirmWithUser(
        `Delete core project directory "${cleanRel}" and all files inside it? This may break your Phoenix app.`
      );
      if (!ok) return { ok: false, cancelled: true };
    } else if (nonEmpty || isDir) {
      const kindLabel = isDir ? "folder" : "file";
      if (!confirmWithUser(`Delete ${kindLabel} "${cleanRel}"?`)) {
        return { ok: false, cancelled: true };
      }
    }
    const r = await execInVm(`set -- ${shellQuote(abs)}; ${guard} rm -rf -- "$1"`);
    if (r.code !== 0) throw new Error(r.stderr || `Failed to delete ${cleanRel}`);
    ctx.state.workbenchInstance?.handleDeletedPath(cleanRel, isDir);
    if (!abs.startsWith("/mnt/local") && myGen === ctx.state.bootGen) {
      ctx.state.workspaceDbInstance?.scheduleSyncToOpfs(isDir ? null : [cleanRel]);
      fileBus.evictCodeSyncCacheAndNotify([cleanRel], { isDir });
    }
    await ctx.actions.refreshFileTree?.({ defaultOpen: null });
    if (isMixConfigPath(cleanRel)) {
      ctx.actions.showMixDepsBanner?.("mix.exs changed");
    } else if (isDir || isReloadableCodePath(cleanRel)) {
      const r = await fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => null);
      ctx.actions.reloadPreviewFramePreservingPath?.();
      if (isCompileResponseOk(r)) {
        ctx.state.clusterManagerInstance?.notifyViewersReload?.("file-deleted");
      }
    }
    ctx.actions.setSaveMetric?.(`Deleted ${cleanRel}`, "ok");
    return { ok: true, path: cleanRel };
  }

  async function duplicateFile(relPath) {
    if (!ctx.state.vm) throw new Error("VM is not running");
    const cleanRel = normalizeWorkspaceRel(relPath);
    assertNotManagedSqlitePath(safeWorkspacePath(cleanRel));
    await ctx.modules.waitForOpfsWorkspaceReady();
    const slash = cleanRel.lastIndexOf("/");
    const parent = slash === -1 ? "" : cleanRel.slice(0, slash);
    const base = slash === -1 ? cleanRel : cleanRel.slice(slash + 1);
    const { stem, ext } = splitDuplicateStem(base);

    let candidate = "";
    for (let i = 1; i <= 50; i += 1) {
      const suffix = i === 1 ? "_copy" : `_copy_${i}`;
      const rel = parent ? `${parent}/${stem}${suffix}${ext}` : `${stem}${suffix}${ext}`;
      const abs = safeWorkspacePath(rel);
      const guard = buildGuestPathGuardSh("$1", abs);
      const chk = await execInVm(
        `set -- ${shellQuote(abs)}; ${guard} if [ -e "$1" ] || [ -L "$1" ]; then echo EXISTS; else echo FREE; fi`
      );
      if (chk.code !== 0) {
        if (chk.stderr.includes("Symlink path blocked")) continue;
        throw new Error(chk.stderr.trim() || `Blocked duplicate path (${rel})`);
      }
      if (!chk.stdout.includes("EXISTS")) {
        candidate = rel;
        break;
      }
    }
    if (!candidate) throw new Error("Could not find a free filename for duplicate");

    const bytes = await readFileBytes(cleanRel);
    await writeFileBytes(candidate, bytes, { syncOpfs: true });
    await ctx.actions.refreshFileTree?.({ defaultOpen: null });
    const wb = await ctx.modules.getWorkbench();
    await wb.openFile(candidate, { focus: true });
    ctx.actions.setSaveMetric?.(`Duplicated to ${candidate}`, "ok");
    void ctx.actions.onRealUserPersistAction?.();
    return { ok: true, path: candidate };
  }

  const uploadOps = createVmUploadOps(ctx, { execInVm, readFileBytes, writeFileBytes });
  const vmFileOps = {
    listFiles,
    listEmptyDirs,
    listExportFiles,
    readFile,
    readFileBytes,
    writeFileBytes,
    writeFile,
    createFile,
    createFolder,
    renamePath,
    deletePath,
    duplicateFile,
    downloadPath: uploadOps.downloadPath,
    uploadDroppedEntries: uploadOps.uploadDroppedEntries,
    applyUploadedFiles: uploadOps.applyUploadedFiles,
  };

  ctx.state.vmFileOps = vmFileOps;
  ctx.register({
    execInVm,
    execInVmOrTeardown,
    shellQuote,
    buildGuestPathGuardSh,
    captureDataTransferSnapshot,
  });

  return { execInVm, execInVmOrTeardown, vmFileOps };
}
