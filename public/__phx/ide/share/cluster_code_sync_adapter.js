// VM adapter for tag-scoped multi-tab code sync with SHA-256 verification,
// atomic staging and rollback, symlink guards, and editor/OPFS reconciliation.

import {
  MAX_SYNC_FILE_BYTES,
  isSyncablePath,
  validateBatch,
  classifyPostApply,
  resolveSmartPostApplyPlan,
  shouldMigrate,
  buildManifestScanCommand,
  parseManifestScanOutput,
  buildGuestPathGuardSh as buildCodeSyncGuestPathGuardSh,
  applyOpfsGuardAfterCodeSync,
} from "../../../cluster_code_sync.js";
import { normalizeWorkspaceRel, safeWorkspacePath } from "../shared/workspace_paths.js";
import { shellQuote } from "../workspace/validators.js";
import { buildGuestPathGuardSh as buildVmGuestPathGuardSh } from "../vm/vm_upload_ops.js";

export async function sha256HexBrowser(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
  const arr = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function randomHexBytes(byteCount = 16) {
  const buf = new Uint8Array(byteCount);
  globalThis.crypto.getRandomValues(buf);
  let out = "";
  for (let i = 0; i < buf.length; i++) {
    out += buf[i].toString(16).padStart(2, "0");
  }
  return out;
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
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength) text += dec.decode(value, { stream: true });
      }
      text += dec.decode();
    } finally {
      try {
        reader.releaseLock();
      } catch {}
    }
    return text;
  };
  const feedStdin = async () => {
    const writer = proc.stdin.getWriter();
    try {
      if (payload.byteLength > 0) {
        await writer.write(payload);
      }
      await writer.close();
    } finally {
      try {
        writer.releaseLock();
      } catch {}
    }
  };
  try {
    const [, errText] = await Promise.all([
      drainStream(proc.stdout),
      drainStream(proc.stderr),
      feedStdin(),
    ]);
    const end = await proc.ended;
    const exitCode = end?.type === "exit" ? end.code : null;
    if (exitCode !== 0) {
      throw new Error(
        errText.trim() ||
          `Failed writing stage file ${absPath} (exit=${exitCode ?? end?.signal ?? "unknown"})`
      );
    }
  } finally {
    try {
      await proc.close?.();
    } catch {}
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

  const adapter = {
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
      if (!ctx.state.vm || myGen <= 0) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      try {
        await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      } catch {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      if (!ctx.state.vm || myGen !== ctx.state.bootGen) {
        const err = new Error("BOOT_GEN_STALE");
        err.code = "BOOT_GEN_STALE";
        throw err;
      }
      const known = rescan ? new Map() : codeSyncHashCache;
      const cmd = buildManifestScanCommand(known, Math.floor(Date.now() / 1000));
      const r = await ctx.actions.execInVm(cmd);
      if (!ctx.state.vm || myGen !== ctx.state.bootGen) {
        const err = new Error("BOOT_GEN_STALE");
        err.code = "BOOT_GEN_STALE";
        throw err;
      }
      if (r.code !== 0) {
        throw new Error(r.stderr?.trim() || `Manifest scan failed (exit=${r.code})`);
      }
      const parsed = parseManifestScanOutput(r.stdout, codeSyncHashCache);
      return {
        entries: parsed.entries,
        codeHash: parsed.codeHash,
        skippedOversize: parsed.skippedOversize,
      };
    },

    async readFileBytes(relPath) {
      if (!isSyncablePath(relPath)) {
        throw new Error(`Path is not syncable (${String(relPath || "")})`);
      }
      if (!ctx.state.vm || ctx.state.bootGen <= 0) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      const cleanRel = normalizeWorkspaceRel(relPath);
      const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
      const guard = buildVmGuestPathGuardSh("$1", abs);
      const checkSh =
        `set -- ${shellQuote(abs)}; ${guard}` +
        `[ ! -L "$1" ] && [ -f "$1" ] || exit 44; ` +
        `sz=$(stat -c '%s' -- "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null | tr -d '[:space:]'); ` +
        `[ -n "$sz" ] && [ "$sz" -le ${MAX_SYNC_FILE_BYTES} ] || exit 45`;
      const pre = await ctx.actions.execInVm(checkSh);
      if (pre.code === 44) {
        throw new Error(`Refused symlink or non-regular file (${cleanRel})`);
      }
      if (pre.code === 45) {
        throw new Error(`File exceeds ${MAX_SYNC_FILE_BYTES} byte sync limit (${cleanRel})`);
      }
      if (pre.code !== 0) {
        throw new Error(pre.stderr?.trim() || `File precheck failed for ${cleanRel}`);
      }
      const bytes = await ctx.state.vmFileOps.readFileBytes(cleanRel, {
        allowLocalMount: false,
      });
      if (bytes.byteLength > MAX_SYNC_FILE_BYTES) {
        throw new Error(`File exceeds ${MAX_SYNC_FILE_BYTES} byte sync limit (${cleanRel})`);
      }
      return bytes;
    },

    async applyRemoteCodeBatch({ tag, version, files = [], deleted = [] } = {}) {
      const myGen = ctx.state.bootGen;
      if (!ctx.state.vm || myGen <= 0) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      const check = validateBatch(files, deleted);
      if (!check.ok) {
        throw new Error(check.detail || check.code || "Invalid code sync batch");
      }

      const normalizedFiles = [];
      for (const f of files) {
        const bytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
        const actualSha = await sha256HexBrowser(bytes);
        if (actualSha !== String(f.sha256 || "").toLowerCase()) {
          throw new Error(`SHA-256 verification failed for ${f.path}`);
        }
        normalizedFiles.push({ path: f.path, sha256: actualSha, bytes });
      }

      const deletedRelPaths = deleted.slice();
      const writtenRelPaths = normalizedFiles.map((f) => f.path);
      const txid = randomHexBytes(16);
      const stageDir = `/workspace/.phx_sync_stage/${txid}`;

      fileBus.beginRemoteCodeSync();
      try {
        try {
          await ctx.modules.waitForOpfsWorkspaceReady(myGen);
        } catch {
          const err = new Error("VM_NOT_READY");
          err.code = "VM_NOT_READY";
          throw err;
        }
        if (!ctx.state.vm || myGen !== ctx.state.bootGen) {
          return { ok: false, aborted: true };
        }

        const prevTextsForSmartPlan = new Map();
        for (const key of ["config/dev.exs", "mix.exs"]) {
          if (writtenRelPaths.includes(key)) {
            const prev = await ctx.state.vmFileOps
              ?.readFile?.(key, { allowLocalMount: false })
              .catch(() => null);
            if (typeof prev === "string") prevTextsForSmartPlan.set(key, prev);
          }
        }

        const mkRes = await ctx.actions.execInVm(
          `mkdir -p -- ${shellQuote(`${stageDir}/files`)}`
        );
        if (mkRes.code !== 0) {
          throw new Error(mkRes.stderr?.trim() || "Failed creating sync staging directory");
        }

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
          await writeVmStageBytes(
            ctx.state.vm,
            `${stageDir}/SHA256SUMS`,
            utf8Encoder.encode(shaLines ? `${shaLines}\n` : "")
          );
          await writeVmStageBytes(
            ctx.state.vm,
            `${stageDir}/MOVES`,
            utf8Encoder.encode(moveLines ? `${moveLines}\n` : "")
          );
          await writeVmStageBytes(
            ctx.state.vm,
            `${stageDir}/DELETES`,
            utf8Encoder.encode(delLines ? `${delLines}\n` : "")
          );

          const pathGuards = buildCodeSyncGuestPathGuardSh([
            ...writtenRelPaths,
            ...deletedRelPaths,
          ]);
          const swapRes = await ctx.actions.execInVm(
            buildAtomicSwapScript(stageDir, pathGuards)
          );
          if (swapRes.code !== 0 || !swapRes.stdout.includes("PHX_SYNC_OK")) {
            await ctx.actions.execInVm(`rm -rf -- ${shellQuote(stageDir)}`).catch(() => {});
            throw new Error(
              swapRes.stderr?.trim() || `Atomic code sync swap failed (exit=${swapRes.code})`
            );
          }

          if (myGen !== ctx.state.bootGen) {
            return { ok: false, aborted: true };
          }

          const statByPath = new Map();
          for (const line of swapRes.stdout.split(/\r?\n/)) {
            if (!line.startsWith("MTIME\t")) continue;
            const parts = line.split("\t");
            if (parts.length >= 4) {
              const sz = Number(parts[1]);
              const mt = Number(parts[2]);
              const rel = parts.slice(3).join("\t").replace(/^\/workspace\/app\//, "");
              if (Number.isSafeInteger(sz) && Number.isSafeInteger(mt)) {
                statByPath.set(rel, { size: sz, mtime: mt });
              }
            }
          }

          for (const f of normalizedFiles) {
            const st = statByPath.get(f.path);
            if (st) {
              codeSyncHashCache.set(f.path, {
                size: st.size,
                mtime: st.mtime,
                sha256: f.sha256,
              });
            } else {
              codeSyncHashCache.delete(f.path);
            }
          }
          for (const delPath of deletedRelPaths) {
            codeSyncHashCache.delete(delPath);
          }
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
            } catch {
              // Binary or non-UTF-8 file skipped for text sync
            }
          }
        }

        if (lspWrites.length > 0 && myGen === ctx.state.bootGen) {
          ctx.state.expertLspInstance?.syncExternalWrites?.(lspWrites);
        }

        await ctx.actions.refreshFileTree?.({ defaultOpen: null });
        if (myGen !== ctx.state.bootGen) {
          return { ok: false, aborted: true };
        }

        const wb = ctx.state.workbenchInstance;
        const dirtySet = new Set(wb?.getDirtyFiles?.() || []);
        const conflicts = [];
        const codeEpoch = Number.isSafeInteger(version?.codeEpoch) ? version.codeEpoch : 0;
        const fromNodeId =
          typeof version?.updatedByNodeId === "string" ? version.updatedByNodeId : "";
        const pushConflict = (path, kind, remoteContent = null) => {
          conflicts.push({ path, kind, tag: tag || "", remoteContent, codeEpoch, fromNodeId });
        };

        for (const f of normalizedFiles) {
          if (!decodedTexts.has(f.path)) {
            if (dirtySet.has(f.path)) pushConflict(f.path, "modified", null);
            else wb?.closeStaleNonTextPath?.(f.path);
            continue;
          }
          const text = decodedTexts.get(f.path);
          if (dirtySet.has(f.path)) {
            pushConflict(f.path, "modified", text);
          } else if (wb?.syncExternalFile?.(f.path, text) === "skipped_dirty") {
            pushConflict(f.path, "modified", text);
          }
        }

        for (const delPath of deletedRelPaths) {
          if (dirtySet.has(delPath)) pushConflict(delPath, "deleted", null);
          else wb?.handleDeletedPath?.(delPath, false);
        }

        if (conflicts.length > 0) {
          wb?.showCodeSyncConflictBanner?.(conflicts);
        }

        const touchedPaths = [...writtenRelPaths, ...deletedRelPaths];
        applyOpfsGuardAfterCodeSync({
          isPersistentOpfsActive: () => ctx.isPersistentOpfsActive(),
          myGen,
          getBootGen: () => ctx.state.bootGen,
          touchedPaths,
          onCheckStoragePressure: () => ctx.actions.maybeCheckStoragePressureBeforeSync?.(),
          scheduleSyncToOpfs: (paths) =>
            ctx.state.workspaceDbInstance?.scheduleSyncToOpfs?.(paths),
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
        const activeCluster = clusterState?.activeCluster || null;
        const remotePgActive = Boolean(
          (lastDbInfo?.remoteClusterPg && lastDbInfo.remoteClusterPg.active !== false) ||
            (clusterState?.mesh?.pg?.remote && clusterState.mesh.pg.remote.active !== false)
        );
        const providingClusterPg = Boolean(clusterState?.mesh?.pg?.providing);
        const isPgActive = Boolean(
          remotePgActive || lastDbInfo?.engine === "postgres" || lastDbInfo?.postgresRunning
        );
        const sharedDb = Boolean(remotePgActive || providingClusterPg);
        const dbEngine = !isPgActive ? "local_sqlite" : sharedDb ? "shared_pg" : "local_pg";
        const doMigrate =
          plan.migrate &&
          shouldMigrate({
            dbEngine,
            sharedDb,
            isController: Boolean(activeCluster?.isController),
            isLocalAuthor: false,
          });

        let postApply = { ok: true };
        const runWorkspaceMigrations = async () => {
          const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
          if (myGen !== ctx.state.bootGen) return { ok: false, aborted: true };
          const migRes = await wdb.runMigrations({
            onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk),
          });
          ctx.actions.flushStreamingVmLog?.();
          if (!migRes?.ok) {
            const migErr = `mix ecto.migrate failed (exit ${migRes?.exitCode ?? "unknown"})`;
            ctx.actions.logVm?.(`[code-sync] ${migErr}`);
            postApply = { ok: false, reason: migErr, error: migErr };
            return { ok: false, error: migErr };
          }
          return { ok: true };
        };

        if (plan.tier === "restart") {
          const restartRes = await ctx.actions.restartPhoenixServerUnlocked?.({
            fetchDeps: plan.fetchDeps,
            runMigrations: doMigrate,
            needCompile: true,
            openLogs: plan.fetchDeps,
            reason: `Synced ${tag || "tag"} rev ${codeEpoch}`,
          });
          if (!restartRes || restartRes.ok === false) {
            const errMsg = restartRes?.error || "Phoenix restart failed after code sync";
            postApply = { ok: false, reason: errMsg, error: errMsg };
          }
        } else if (plan.tier === "recompile") {
          if (doMigrate && myGen === ctx.state.bootGen) {
            await runWorkspaceMigrations();
          }
          if (myGen === ctx.state.bootGen && ctx.state.phoenixServerState === "ready") {
            const fetchFn = ctx.win?.fetch || globalThis.fetch;
            const r = await fetchFn("/__vm/4000/", {
              cache: "no-store",
              redirect: "manual",
            }).catch(() => null);
            if (r && (r.status === 502 || r.status === 503)) {
              // Server is not ready yet; skip compile error reporting
            } else if (r && r.status >= 500) {
              const msg = `Compile error after syncing ${tag || "tag"} (HTTP ${r.status})`;
              ctx.actions.logVm?.(`[code-sync] ${msg}`);
              ctx.actions.setSaveMetric?.(msg, "err");
            } else if (myGen === ctx.state.bootGen) {
              ctx.actions.reloadPreviewFramePreservingPath?.();
              if (isCompileResponseOk(r)) {
                ctx.state.clusterManagerInstance?.notifyViewersReload?.("code-synced");
              }
            }
          }
        } else if (plan.tier === "preview") {
          if (doMigrate && myGen === ctx.state.bootGen) {
            await runWorkspaceMigrations();
          }
          if (myGen === ctx.state.bootGen) {
            ctx.actions.reloadPreviewFramePreservingPath?.();
            ctx.state.clusterManagerInstance?.notifyViewersReload?.("preview-synced");
          }
        } else if (doMigrate && myGen === ctx.state.bootGen) {
          await runWorkspaceMigrations();
        }

        return {
          ok: true,
          appliedToDisk: true,
          applied: writtenRelPaths.length,
          deleted: deletedRelPaths.length,
          plan,
          postApply,
        };
      } finally {
        fileBus.endRemoteCodeSync();
        if (
          !fileBus.isApplyingRemoteCodeSync() &&
          suppressedLocalWritePaths.size > 0 &&
          myGen === ctx.state.bootGen
        ) {
          const drained = Array.from(suppressedLocalWritePaths);
          suppressedLocalWritePaths.clear();
          ctx.state.clusterManagerInstance?.notifyLocalCodeChange?.(drained);
        }
      }
    },
  };

  ctx.register({
    createCodeSyncVmAdapter: () => adapter,
  });

  return adapter;
}
