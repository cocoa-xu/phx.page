// VM adapter for tag-scoped multi-tab code sync with SHA-256 verification,
// atomic staging and rollback, symlink guards, and editor/OPFS reconciliation.

import { MAX_SYNC_FILE_BYTES, isValidTag } from "../../cluster/code_sync_constants.js";
import { isSyncablePath, validateBatch, classifyPostApply, resolveSmartPostApplyPlan, shouldMigrate } from "../../cluster/code_sync_paths.js";
import { buildManifestScanCommand, parseManifestScanOutput, buildGuestPathGuardSh as buildCodeSyncGuestPathGuardSh } from "../../cluster/code_sync_scan.js";
import { applyOpfsGuardAfterCodeSync } from "../editor/cm6_yjs_binding.js";
import { normalizeWorkspaceRel, safeWorkspacePath } from "../shared/workspace_paths.js";
import { shellQuote } from "../workspace/validators.js";
import { buildGuestPathGuardSh as buildVmGuestPathGuardSh } from "../vm/vm_upload_ops.js";

export { applyOpfsGuardAfterCodeSync };

const HEX64_RE = /^[0-9a-f]{64}$/i;

function bytesToHex(arr) {
  let out = "";
  for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, "0");
  return out;
}

export async function sha256HexBrowser(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}

export function randomHexBytes(byteCount = 16) {
  const buf = new Uint8Array(byteCount);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function writeVmStageBytes(vm, absPath, bytes) {
  if (!vm) throw new Error("VM is not running");
  const payload = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  const proc = await vm.spawn(
    "sh",
    ["-c", 'mkdir -p -- "$(dirname -- "$1")" && cat > "$1"', "--", absPath],
    { pty: false, user: "root" }
  );
  const drainStream = async (stream) => {
    if (!stream) return "";
    const reader = stream.getReader();
    const dec = new TextDecoder();
    let text = "";
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value?.byteLength) text += dec.decode(value, { stream: true });
      }
      return text + dec.decode();
    } finally {
      try { reader.releaseLock(); } catch {}
    }
  };
  const feedStdin = async () => {
    const writer = proc.stdin.getWriter();
    try {
      if (payload.byteLength > 0) await writer.write(payload);
      await writer.close();
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  };
  try {
    const [, errText] = await Promise.all([drainStream(proc.stdout), drainStream(proc.stderr), feedStdin()]);
    const end = await proc.ended;
    const exitCode = end?.type === "exit" ? end.code : null;
    if (exitCode !== 0) {
      throw new Error(
        errText.trim() || `Failed writing stage file ${absPath} (exit=${exitCode ?? end?.signal ?? "unknown"})`
      );
    }
  } finally {
    try { await proc.close?.(); } catch {}
  }
}

function buildAtomicSwapScript(stageDir, pathGuards) {
  return [
    "set -eu",
    "APP=/workspace/app",
    `ST=${shellQuote(stageDir)}`,
    pathGuards,
    'if [ -s "$ST/SHA256SUMS" ]; then (cd "$ST/files" && sha256sum -c --quiet "$ST/SHA256SUMS"); fi',
    'while IFS= read -r p; do',
    '  [ -n "$p" ] || continue',
    '  [ -d "$APP/$p" ] && exit 41',
    'done < "$ST/DELETES"',
    'while IFS= read -r p; do',
    '  [ -n "$p" ] || continue',
    '  [ -d "$APP/$p" ] && exit 41',
    '  d=$(dirname -- "$p")',
    '  while [ "$d" != "." ] && [ "$d" != "/" ]; do',
    '    if [ -e "$APP/$d" ] && [ ! -d "$APP/$d" ]; then',
    '      if ! grep -Fxq -- "$d" "$ST/DELETES" 2>/dev/null; then',
    '        exit 42',
    '      fi',
    '    fi',
    '    d=$(dirname -- "$d")',
    '  done',
    'done < "$ST/MOVES"',
    'mkdir -p -- "$ST/backup"',
    ': > "$ST/ADDED"',
    'rollback() {',
    '  set +e',
    '  if [ -f "$ST/ADDED" ]; then',
    '    while IFS= read -r ap; do',
    '      [ -n "$ap" ] || continue',
    '      rm -f -- "$APP/$ap"',
    '      ad=$(dirname -- "$ap")',
    '      while [ "$ad" != "." ] && rmdir -- "$APP/$ad" 2>/dev/null; do ad=$(dirname -- "$ad"); done',
    '    done < "$ST/ADDED"',
    '  fi',
    '  if [ -d "$ST/backup" ]; then',
    '    (cd "$ST/backup" && find . -type f -o -type l) | while IFS= read -r bp; do',
    '      bp=${bp#./}',
    '      [ -n "$bp" ] || continue',
    '      mkdir -p -- "$APP/$(dirname -- "$bp")"',
    '      mv -f -- "$ST/backup/$bp" "$APP/$bp"',
    '    done',
    '  fi',
    '  rm -rf -- "$ST"',
    '}',
    'while IFS= read -r p; do',
    '  [ -n "$p" ] || continue',
    '  if [ -f "$APP/$p" ]; then',
    '    mkdir -p -- "$ST/backup/$(dirname -- "$p")" || { rollback; exit 43; }',
    '    mv -f -- "$APP/$p" "$ST/backup/$p" || { rollback; exit 43; }',
    '    d=$(dirname -- "$p")',
    '    while [ "$d" != "." ] && rmdir -- "$APP/$d" 2>/dev/null; do d=$(dirname -- "$d"); done',
    '  fi',
    'done < "$ST/DELETES"',
    'while IFS= read -r p; do',
    '  [ -n "$p" ] || continue',
    '  if [ -x "$APP/$p" ]; then',
    '    chmod +x "$ST/files/$p" || { rollback; exit 43; }',
    '  else',
    '    case "$p" in',
    '      bin/*|rel/overlays/bin/*)',
    '        chmod +x "$ST/files/$p" || { rollback; exit 43; }',
    '        ;;',
    '    esac',
    '  fi',
    '  if [ -e "$APP/$p" ]; then',
    '    if [ ! -e "$ST/backup/$p" ]; then',
    '      mkdir -p -- "$ST/backup/$(dirname -- "$p")" || { rollback; exit 43; }',
    '      mv -f -- "$APP/$p" "$ST/backup/$p" || { rollback; exit 43; }',
    '    fi',
    '  else',
    '    printf \'%s\\n\' "$p" >> "$ST/ADDED" || { rollback; exit 43; }',
    '  fi',
    '  mkdir -p -- "$APP/$(dirname -- "$p")" || { rollback; exit 43; }',
    '  mv -f -- "$ST/files/$p" "$APP/$p" || { rollback; exit 43; }',
    'done < "$ST/MOVES"',
    'while IFS= read -r p; do',
    '  [ -n "$p" ] || continue',
    '  st_row=$(cd "$APP" && stat --printf \'%s\\t%Y\\t%n\\n\' -- "$p") || st_row=""',
    '  if [ -n "$st_row" ]; then',
    '    printf \'MTIME\\t%s\\n\' "$st_row"',
    '  fi',
    'done < "$ST/MOVES"',
    'if [ -s "$ST/ADDED" ]; then echo PHX_SYNC_ADDED; fi',
    'rm -rf -- "$ST"',
    "echo PHX_SYNC_OK",
  ].join("\n");
}

export function isCompileResponseOk(r) {
  return Boolean(r && (r.type === "opaqueredirect" || (r.status > 0 && r.status < 500)));
}

export function createClusterCodeSyncAdapter(ctx, { onProtocolMismatch = null } = {}) {
  const fileBus = ctx.stores.fileBus;
  const codeSyncHashCache = fileBus.codeSyncHashCache;
  const suppressedLocalWritePaths = fileBus.suppressedLocalWritePaths;
  const utf8Encoder = new TextEncoder();
  const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });
  let activeEngine = null;
  let boundWorkbench = null;
  let cachedBridgeEngine = null;
  let cachedBridge = null;

  function buildCrdtBufferBridge(engine) {
    return {
      async openBuffer({ path, rawBytes, text, genesisSha, existingDocKey, skipProbe = false } = {}) {
        if (!isSyncablePath(path) || typeof engine?.openCrdtBuffer !== "function") return null;
        const bytes = rawBytes instanceof Uint8Array ? rawBytes : utf8Encoder.encode(String(text ?? rawBytes ?? ""));
        const sha =
          typeof genesisSha === "string" && HEX64_RE.test(genesisSha)
            ? genesisSha.toLowerCase()
            : await sha256HexBrowser(bytes);
        let resolvedDocKey = existingDocKey || null;
        if (skipProbe && !resolvedDocKey) {
          const tag = engine?.getLocalTag?.();
          const ep = engine?.getTagCodeState?.()?.[tag]?.rebaseEpoch;
          if (isValidTag(tag) && Number.isSafeInteger(ep) && ep >= 0) {
            resolvedDocKey = JSON.stringify([1, tag, ep, path, sha]);
          }
        }
        let opened = await engine.openCrdtBuffer({ path, rawBytes: bytes, genesisSha: sha, existingDocKey: resolvedDocKey });
        if (!opened && skipProbe && resolvedDocKey && !existingDocKey) {
          opened = await engine.openCrdtBuffer({ path, rawBytes: bytes, genesisSha: sha, existingDocKey: null });
        }
        return opened;
      },
      closeBuffer: (path) => engine?.closeCrdtBuffer?.(path) ?? false,
      renameBuffer: (oldPath, newPath) => engine?.renameCrdtBuffer?.(oldPath, newPath) ?? false,
      async checkpointSave({ path, text, rawBytes, sha256, docKey } = {}) {
        if (!isSyncablePath(path) || typeof engine?.checkpointCrdtSave !== "function") return null;
        const bytes = rawBytes instanceof Uint8Array ? rawBytes : utf8Encoder.encode(String(text ?? ""));
        const digest =
          typeof sha256 === "string" && HEX64_RE.test(sha256) ? sha256.toLowerCase() : await sha256HexBrowser(bytes);
        return await engine.checkpointCrdtSave({ path, rawBytes: bytes, sha256: digest, docKey });
      },
      getOpenBuffer: (path) => engine?.getOpenCrdtBuffer?.(path) ?? null,
      getDirtyOpenCount: (tag) => engine?.getDirtyOpenCount?.(tag) ?? 0,
      publishCursor: (path, pos) => engine?.publishCrdtCursor?.(path, pos) ?? false,
      getRemoteCursors: (path) => engine?.getRemoteCrdtCursors?.(path) || [],
    };
  }

  function syncWorkbenchCrdtBridge(wb = ctx.state.workbenchInstance) {
    if (!wb || typeof wb.setCrdtBufferBridge !== "function") return false;
    if (!activeEngine || typeof activeEngine.openCrdtBuffer !== "function") {
      wb.setCrdtBufferBridge(null);
      if (boundWorkbench === wb) boundWorkbench = null;
      cachedBridgeEngine = null;
      cachedBridge = null;
      return false;
    }
    if (cachedBridgeEngine !== activeEngine || !cachedBridge) {
      cachedBridgeEngine = activeEngine;
      cachedBridge = buildCrdtBufferBridge(activeEngine);
    }
    if (boundWorkbench === wb && typeof wb.bindUnboundCrdtPanes === "function") {
      wb.bindUnboundCrdtPanes();
      return true;
    }
    wb.setCrdtBufferBridge(cachedBridge);
    boundWorkbench = wb;
    return true;
  }

  const adapter = {
    onCodeSyncEngineChanged(engine) {
      const changed = activeEngine !== (engine || null);
      activeEngine = engine || null;
      if (changed) { cachedBridgeEngine = null; cachedBridge = null; }
      if (!activeEngine && boundWorkbench) {
        boundWorkbench.setCrdtBufferBridge?.(null);
        boundWorkbench = null;
        return;
      }
      if (changed) boundWorkbench = null;
      syncWorkbenchCrdtBridge(ctx.state.workbenchInstance);
    },

    syncWorkbenchCrdtBridge,

    onCrdtConvergenceReady() {
      return syncWorkbenchCrdtBridge(ctx.state.workbenchInstance);
    },

    onCrdtBufferClosed(path) {
      if (!path) return false;
      return Boolean(ctx.state.workbenchInstance?.unbindCrdtBuffer?.(path));
    },

    onCrdtBufferRebound(pathOrEv, maybeHandle = null) {
      const path = typeof pathOrEv === "string" ? pathOrEv : pathOrEv?.path || "";
      const handle = maybeHandle || pathOrEv?.buffer || pathOrEv || null;
      if (!path || !handle) return false;
      return Boolean(ctx.state.workbenchInstance?.rebindCrdtBuffer?.(path, handle));
    },

    onCrdtExternalConflict(pathOrEv, maybeInfo = null) {
      const info = typeof pathOrEv === "string" ? maybeInfo || {} : pathOrEv || {};
      const path = typeof pathOrEv === "string" ? pathOrEv : info.path || "";
      if (!path) return false;
      const wb = ctx.state.workbenchInstance;
      if (info.kind === "external_commit" && wb && typeof wb.getLocalEditedPaths === "function") {
        const localEdited = wb.getLocalEditedPaths();
        if (Array.isArray(localEdited) && !localEdited.includes(path)) return false;
      }
      let remoteContent = typeof info.remoteContent === "string" ? info.remoteContent : null;
      if (remoteContent === null && info.rawBytes instanceof Uint8Array) {
        try { remoteContent = utf8FatalDecoder.decode(info.rawBytes); } catch { remoteContent = null; }
      }
      return Boolean(
        wb?.showCodeSyncConflictBanner?.([
          {
            path,
            kind: info.kind === "deleted" ? "deleted" : "modified",
            tag: typeof info.tag === "string" ? info.tag : activeEngine?.getLocalTag?.() || "",
            remoteContent,
            codeEpoch: Number.isSafeInteger(info.codeEpoch) ? info.codeEpoch : 0,
            fromNodeId: typeof info.peerId === "string" ? info.peerId : typeof info.fromNodeId === "string" ? info.fromNodeId : "",
          },
        ])
      );
    },

    onCrdtRemoteRename(ev = {}) {
      if (!ev?.oldPath || !ev?.newPath) return false;
      ctx.state.workbenchInstance?.handleRenamedPath?.(ev.oldPath, ev.newPath, false);
      return true;
    },

    onCrdtCursorsChange(path, cursors) {
      return Boolean(ctx.state.workbenchInstance?.updateRemoteCursors?.(path, cursors));
    },

    async savePoolDirtyFiles(targetTag = "") {
      const wb = ctx.state.workbenchInstance;
      if (activeEngine && wb && boundWorkbench !== wb) syncWorkbenchCrdtBridge(wb);
      if (!wb || typeof wb.saveAllDirtyOpenFiles !== "function") {
        return { ok: true, targetTag, savedPaths: [] };
      }
      const res = await wb.saveAllDirtyOpenFiles();
      if (Array.isArray(res?.failedPaths) && res.failedPaths.length > 0) {
        throw new Error(`Failed saving ${res.failedPaths.map((f) => f.path).join(", ")}`);
      }
      const savedPaths = Array.isArray(res?.savedPaths) ? res.savedPaths : [];
      const hasNonCrdtSaved = Array.isArray(res?.nonCrdtSavedPaths)
        ? res.nonCrdtSavedPaths.length > 0
        : savedPaths.some((p) => !wb.getActiveCrdtDocKey?.(p));
      if (hasNonCrdtSaved && typeof activeEngine?.flushLocal === "function") {
        await activeEngine.flushLocal();
      }
      return { ok: true, targetTag, savedPaths };
    },

    onProtocolMismatch(info = {}) {
      const message =
        typeof info?.message === "string" && info.message.trim()
          ? info.message.trim()
          : "Cluster peer is running a newer sync version, reload this tab";
      ctx.actions.setSaveMetric?.(message, "err");
      ctx.actions.logVm?.(`[code-sync] ${message}`);
      if (typeof onProtocolMismatch === "function") {
        try { onProtocolMismatch({ ...info, message }); } catch {}
      }
    },

    runExclusive(kind, fn) {
      return fileBus.runWorkspaceExclusive(kind, fn);
    },

    async scanManifest({ rescan = false } = {}) {
      const myGen = ctx.state.bootGen;
      if (!ctx.state.vm || myGen <= 0) { const err = new Error("VM_NOT_READY"); err.code = "VM_NOT_READY"; throw err; }
      try { await ctx.modules.waitForOpfsWorkspaceReady(myGen); }
      catch { const err = new Error("VM_NOT_READY"); err.code = "VM_NOT_READY"; throw err; }
      if (!ctx.state.vm || myGen !== ctx.state.bootGen) { const err = new Error("BOOT_GEN_STALE"); err.code = "BOOT_GEN_STALE"; throw err; }
      const known = rescan ? new Map() : codeSyncHashCache;
      const r = await ctx.actions.execInVm(buildManifestScanCommand(known, Math.floor(Date.now() / 1000)));
      if (!ctx.state.vm || myGen !== ctx.state.bootGen) { const err = new Error("BOOT_GEN_STALE"); err.code = "BOOT_GEN_STALE"; throw err; }
      if (r.code !== 0) throw new Error(r.stderr?.trim() || `Manifest scan failed (exit=${r.code})`);
      const parsed = parseManifestScanOutput(r.stdout, codeSyncHashCache);
      return { entries: parsed.entries, codeHash: parsed.codeHash, skippedOversize: parsed.skippedOversize };
    },

    async readFileBytes(relPath) {
      if (!isSyncablePath(relPath)) throw new Error(`Path is not syncable (${String(relPath || "")})`);
      if (!ctx.state.vm || ctx.state.bootGen <= 0) { const err = new Error("VM_NOT_READY"); err.code = "VM_NOT_READY"; throw err; }
      const cleanRel = normalizeWorkspaceRel(relPath);
      const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
      const guard = buildVmGuestPathGuardSh("$1", abs);
      const checkSh =
        `set -- ${shellQuote(abs)}; ${guard}` +
        `[ ! -L "$1" ] && [ -f "$1" ] || exit 44; ` +
        `sz=$(stat -c '%s' -- "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null | tr -d '[:space:]'); ` +
        `[ -n "$sz" ] && [ "$sz" -le ${MAX_SYNC_FILE_BYTES} ] || exit 45`;
      const pre = await ctx.actions.execInVm(checkSh);
      if (pre.code === 44) throw new Error(`Refused symlink or non-regular file (${cleanRel})`);
      if (pre.code === 45) throw new Error(`File exceeds ${MAX_SYNC_FILE_BYTES} byte sync limit (${cleanRel})`);
      if (pre.code !== 0) throw new Error(pre.stderr?.trim() || `File precheck failed for ${cleanRel}`);
      const bytes = await ctx.state.vmFileOps.readFileBytes(cleanRel, { allowLocalMount: false });
      if (bytes.byteLength > MAX_SYNC_FILE_BYTES) throw new Error(`File exceeds ${MAX_SYNC_FILE_BYTES} byte sync limit (${cleanRel})`);
      return bytes;
    },

    async applyRemoteCodeBatch({ tag, version, files = [], deleted = [], crdtCheckpointedPaths = [] } = {}) {
      const myGen = ctx.state.bootGen;
      if (!ctx.state.vm || myGen <= 0) { const err = new Error("VM_NOT_READY"); err.code = "VM_NOT_READY"; throw err; }
      const check = validateBatch(files, deleted);
      if (!check.ok) throw new Error(check.detail || check.code || "Invalid code sync batch");

      const normalizedFiles = [];
      for (const f of files) {
        const bytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
        const actualSha = await sha256HexBrowser(bytes);
        if (actualSha !== String(f.sha256 || "").toLowerCase()) throw new Error(`SHA-256 verification failed for ${f.path}`);
        normalizedFiles.push({
          path: f.path,
          sha256: actualSha,
          bytes,
          docKey: typeof f.docKey === "string" && f.docKey ? f.docKey : null,
          committedNormalizedSha: typeof f.committedNormalizedSha === "string" && f.committedNormalizedSha ? f.committedNormalizedSha : null,
        });
      }

      const deletedRelPaths = deleted.slice();
      const writtenRelPaths = normalizedFiles.map((f) => f.path);
      const stageDir = `/workspace/.phx_sync_stage/${randomHexBytes(16)}`;

      fileBus.beginRemoteCodeSync();
      try {
        try { await ctx.modules.waitForOpfsWorkspaceReady(myGen); }
        catch { const err = new Error("VM_NOT_READY"); err.code = "VM_NOT_READY"; throw err; }
        if (!ctx.state.vm || myGen !== ctx.state.bootGen) return { ok: false, aborted: true };

        const prevTextsForSmartPlan = new Map();
        for (const key of ["config/dev.exs", "mix.exs"]) {
          if (writtenRelPaths.includes(key)) {
            const prev = await ctx.state.vmFileOps?.readFile?.(key, { allowLocalMount: false }).catch(() => null);
            if (typeof prev === "string") prevTextsForSmartPlan.set(key, prev);
          }
        }

        const mkRes = await ctx.actions.execInVm(`mkdir -p -- ${shellQuote(`${stageDir}/files`)}`);
        if (mkRes.code !== 0) throw new Error(mkRes.stderr?.trim() || "Failed creating sync staging directory");

        let hasTreeShapeChange = deletedRelPaths.length > 0;
        try {
          for (const f of normalizedFiles) {
            if (myGen !== ctx.state.bootGen) {
              await ctx.actions.execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
              return { ok: false, aborted: true };
            }
            await writeVmStageBytes(ctx.state.vm, `${stageDir}/files/${f.path}`, f.bytes);
          }
          const shaLines = normalizedFiles.map((f) => `${f.sha256}  ${f.path}`).join("\n");
          const moveLines = writtenRelPaths.join("\n");
          const delLines = deletedRelPaths.join("\n");
          await writeVmStageBytes(ctx.state.vm, `${stageDir}/SHA256SUMS`, utf8Encoder.encode(shaLines ? `${shaLines}\n` : ""));
          await writeVmStageBytes(ctx.state.vm, `${stageDir}/MOVES`, utf8Encoder.encode(moveLines ? `${moveLines}\n` : ""));
          await writeVmStageBytes(ctx.state.vm, `${stageDir}/DELETES`, utf8Encoder.encode(delLines ? `${delLines}\n` : ""));

          const pathGuards = buildCodeSyncGuestPathGuardSh([...writtenRelPaths, ...deletedRelPaths]);
          const swapRes = await ctx.actions.execInVm(buildAtomicSwapScript(stageDir, pathGuards));
          if (swapRes.code !== 0 || !swapRes.stdout.includes("PHX_SYNC_OK")) {
            await ctx.actions.execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
            throw new Error(swapRes.stderr?.trim() || `Atomic code sync swap failed (exit=${swapRes.code})`);
          }
          if (myGen !== ctx.state.bootGen) return { ok: false, aborted: true };

          const wbPre = ctx.state.workbenchInstance;
          const existingTreeFiles = typeof wbPre?.getAllFiles === "function" ? new Set(wbPre.getAllFiles()) : null;
          hasTreeShapeChange =
            deletedRelPaths.length > 0 ||
            swapRes.stdout.includes("PHX_SYNC_ADDED") ||
            (existingTreeFiles
              ? writtenRelPaths.some((p) => !existingTreeFiles.has(p))
              : writtenRelPaths.some((p) => !codeSyncHashCache.has(p)));

          const statByPath = new Map();
          for (const line of swapRes.stdout.split(/\r?\n/)) {
            if (!line.startsWith("MTIME\t")) continue;
            const parts = line.split("\t");
            if (parts.length >= 4) {
              const sz = Number(parts[1]);
              const mt = Number(parts[2]);
              const rel = parts.slice(3).join("\t").replace(/^\/workspace\/app\//, "");
              if (Number.isSafeInteger(sz) && Number.isSafeInteger(mt)) statByPath.set(rel, { size: sz, mtime: mt });
            }
          }
          for (const f of normalizedFiles) {
            const st = statByPath.get(f.path);
            if (st) codeSyncHashCache.set(f.path, { size: st.size, mtime: st.mtime, sha256: f.sha256 });
            else codeSyncHashCache.delete(f.path);
          }
          for (const delPath of deletedRelPaths) codeSyncHashCache.delete(delPath);
        } catch (err) {
          await ctx.actions.execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
          throw err;
        }

        const decodedTexts = new Map();
        const lspWrites = [];
        for (const f of normalizedFiles) {
          if (f.bytes.byteLength <= 1024 * 1024 && !f.bytes.includes(0)) {
            try {
              const text = utf8FatalDecoder.decode(f.bytes);
              decodedTexts.set(f.path, text);
              lspWrites.push({ path: f.path, content: text });
            } catch {}
          }
        }
        if (lspWrites.length > 0 && myGen === ctx.state.bootGen) ctx.state.expertLspInstance?.syncExternalWrites?.(lspWrites);
        if (hasTreeShapeChange) await ctx.actions.refreshFileTree?.({ defaultOpen: null });
        if (myGen !== ctx.state.bootGen) return { ok: false, aborted: true };

        const wb = ctx.state.workbenchInstance;
        if (activeEngine && wb && boundWorkbench !== wb) syncWorkbenchCrdtBridge(wb);
        const dirtySet = new Set(wb?.getDirtyFiles?.() || []);
        const localEditedSet = new Set(wb?.getLocalEditedPaths?.() || dirtySet);
        const checkpointedSet = new Set(Array.isArray(crdtCheckpointedPaths) ? crdtCheckpointedPaths : []);
        const conflicts = [];
        const codeEpoch = Number.isSafeInteger(version?.codeEpoch) ? version.codeEpoch : 0;
        const fromNodeId = typeof version?.updatedByNodeId === "string" ? version.updatedByNodeId : "";
        const docKeysByPath = version?.docKeysByPath && typeof version.docKeysByPath === "object" ? version.docKeysByPath : null;
        const pushConflict = (path, kind, remoteContent = null) =>
          conflicts.push({ path, kind, tag: tag || "", remoteContent, codeEpoch, fromNodeId });

        for (const f of normalizedFiles) {
          if (!decodedTexts.has(f.path)) {
            if (localEditedSet.has(f.path) && dirtySet.has(f.path)) pushConflict(f.path, "modified", null);
            else wb?.closeStaleNonTextPath?.(f.path);
            continue;
          }
          const text = decodedTexts.get(f.path);
          const commitDocKey = f.docKey || (typeof docKeysByPath?.[f.path] === "string" ? docKeysByPath[f.path] : null);
          const activeDocKey = wb?.getActiveCrdtDocKey?.(f.path) || null;
          const isSameDocCheckpoint = Boolean(
            checkpointedSet.has(f.path) || (commitDocKey && activeDocKey && commitDocKey === activeDocKey)
          );
          const syncRes = wb?.syncExternalFile?.(f.path, text, {
            docKey: isSameDocCheckpoint ? commitDocKey || activeDocKey : commitDocKey,
            isSameDocCheckpoint,
          });
          if (!isSameDocCheckpoint && (syncRes === "skipped_dirty" || (syncRes === undefined && localEditedSet.has(f.path) && dirtySet.has(f.path)))) {
            pushConflict(f.path, "modified", text);
          }
        }
        for (const delPath of deletedRelPaths) {
          if (localEditedSet.has(delPath) && dirtySet.has(delPath)) pushConflict(delPath, "deleted", null);
          else wb?.handleDeletedPath?.(delPath, false);
        }
        if (conflicts.length > 0) wb?.showCodeSyncConflictBanner?.(conflicts);

        const touchedPaths = [...writtenRelPaths, ...deletedRelPaths];
        applyOpfsGuardAfterCodeSync({
          isPersistentOpfsActive: () => ctx.isPersistentOpfsActive(),
          myGen,
          getBootGen: () => ctx.state.bootGen,
          touchedPaths,
          onCheckStoragePressure: () => ctx.actions.maybeCheckStoragePressureBeforeSync?.(),
          scheduleSyncToOpfs: (paths) => ctx.state.workspaceDbInstance?.scheduleSyncToOpfs?.(paths),
        });

        let plan = classifyPostApply(touchedPaths);
        if (plan.tier === "restart") {
          let depsStatus = "needs_fetch";
          if (plan.fetchDeps && myGen === ctx.state.bootGen) {
            const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm).catch(() => null);
            if (wdb?.checkDepsSatisfied && myGen === ctx.state.bootGen) {
              depsStatus = await wdb.checkDepsSatisfied().catch(() => "needs_fetch");
            }
          }
          plan = resolveSmartPostApplyPlan(touchedPaths, {
            depsStatus,
            prevDevExs: prevTextsForSmartPlan.get("config/dev.exs") ?? null,
            nextDevExs: decodedTexts.get("config/dev.exs") ?? null,
            prevMixExs: prevTextsForSmartPlan.get("mix.exs") ?? null,
            nextMixExs: decodedTexts.get("mix.exs") ?? null,
          });
        }
        const lastDbInfo = ctx.stores.dbStore.getLastDbInfo();
        const clusterState = ctx.state.clusterManagerInstance?.getState?.() || null;
        const remotePgActive = Boolean(
          (lastDbInfo?.remoteClusterPg && lastDbInfo.remoteClusterPg.active !== false) ||
            (clusterState?.mesh?.pg?.remote && clusterState.mesh.pg.remote.active !== false)
        );
        const isPgActive = Boolean(remotePgActive || lastDbInfo?.engine === "postgres" || lastDbInfo?.postgresRunning);
        const sharedDb = Boolean(remotePgActive || clusterState?.mesh?.pg?.providing);
        const dbEngine = !isPgActive ? "local_sqlite" : sharedDb ? "shared_pg" : "local_pg";
        const doMigrate =
          plan.migrate &&
          shouldMigrate({
            dbEngine, sharedDb,
            isController: Boolean(clusterState?.activeCluster?.isController),
            isLocalAuthor: false,
          });

        let postApply = { ok: true };
        const runWorkspaceMigrations = async () => {
          const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
          if (myGen !== ctx.state.bootGen) return { ok: false, aborted: true };
          const migRes = await wdb.runMigrations({ onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk) });
          ctx.actions.flushStreamingVmLog?.();
          if (!migRes?.ok) {
            const migErr = `mix ecto.migrate failed (exit ${migRes?.exitCode ?? "unknown"})`;
            ctx.actions.logVm?.(`[code-sync] ${migErr}`);
            postApply = { ok: false, reason: migErr, error: migErr };
            return { ok: false, error: migErr };
          }
          return { ok: true };
        };

        const pgDeferred = Boolean(ctx.state.deferredClusterPgActive || ctx.state.clusterPgPhase?.previewParked);
        if (pgDeferred) {
          // PG attach/fallback will configure Ecto and start Phoenix once ready
        } else if (plan.tier === "restart") {
          const restartRes = await ctx.actions.restartPhoenixServerUnlocked?.({
            fetchDeps: plan.fetchDeps, runMigrations: doMigrate, needCompile: true,
            openLogs: plan.fetchDeps, reason: `Synced ${tag || "tag"} rev ${codeEpoch}`,
          });
          if (!restartRes || restartRes.ok === false) {
            const errMsg = restartRes?.error || "Phoenix restart failed after code sync";
            postApply = { ok: false, reason: errMsg, error: errMsg };
          }
        } else if (plan.tier === "recompile") {
          if (doMigrate && myGen === ctx.state.bootGen) await runWorkspaceMigrations();
          if (myGen === ctx.state.bootGen && ctx.state.phoenixServerState === "ready") {
            const fetchFn = ctx.win?.fetch || globalThis.fetch;
            const r = await fetchFn("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => null);
            if (r && (r.status === 502 || r.status === 503)) {
              // Server is not ready yet, skip compile error reporting
            } else if (r && r.status >= 500) {
              const msg = `Compile error after syncing ${tag || "tag"} (HTTP ${r.status})`;
              ctx.actions.logVm?.(`[code-sync] ${msg}`);
              ctx.actions.setSaveMetric?.(msg, "err");
            } else if (myGen === ctx.state.bootGen) {
              ctx.actions.reloadPreviewFramePreservingPath?.();
              if (isCompileResponseOk(r)) ctx.state.clusterManagerInstance?.notifyViewersReload?.("code-synced");
            }
          }
        } else if (plan.tier === "preview") {
          if (doMigrate && myGen === ctx.state.bootGen) await runWorkspaceMigrations();
          if (myGen === ctx.state.bootGen) {
            ctx.actions.reloadPreviewFramePreservingPath?.();
            ctx.state.clusterManagerInstance?.notifyViewersReload?.("preview-synced");
          }
        } else if (doMigrate && myGen === ctx.state.bootGen) {
          await runWorkspaceMigrations();
        }

        return { ok: true, appliedToDisk: true, applied: writtenRelPaths.length, deleted: deletedRelPaths.length, plan, postApply };
      } finally {
        fileBus.endRemoteCodeSync();
        if (!fileBus.isApplyingRemoteCodeSync() && suppressedLocalWritePaths.size > 0 && myGen === ctx.state.bootGen) {
          const drained = Array.from(suppressedLocalWritePaths);
          suppressedLocalWritePaths.clear();
          ctx.state.clusterManagerInstance?.notifyLocalCodeChange?.(drained);
        }
      }
    },
  };

  ctx.register({ createCodeSyncVmAdapter: () => adapter });
  return adapter;
}
