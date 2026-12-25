// ============================================================================
// Sandboxed Workspace File Read/Write, Patch & Atomic Changeset Executor
// ============================================================================
// Enforces /workspace/app canonical root, symlink/hardlink blocking, 2 MiB
// read/write cap, synchronous dirty-editor re-checks, revision protection,
// bounded compile reload timeout, and workspace-file-only safe rollback.

import { isCompileResponseOk } from "../ide/vm/vm_file_ops.js";
import { buildGuestPathGuardSh, shellQuote } from "../ide/vm/vm_upload_ops.js";
import { safeWorkspacePath } from "../ide/shared/workspace_paths.js";
import { assertJailedMcpWorkspacePath } from "./mcp_policy.js";
import { createMcpClusterWriteGuard, assertNoCrossNodeAdvance } from "./mcp_cluster_write_guard.js";
import { createBoundedChangesetHistory, executeBoundedChangesetUndo } from "./mcp_changeset_history.js";
import {
  applyPatchEdits,
  classifyPhoenixReloadFailure,
  computeContentRevision,
  computeLineDiffRanges,
  evaluateSafePatchRebase,
  extractCommitRebaseMeta,
  parsePhoenixCompileDiagnostics,
  splitLinesPreserve,
} from "./mcp_diff.js";

export {
  applyPatchEdits,
  classifyPhoenixReloadFailure,
  computeContentRevision,
  computeLineDiffRanges,
  parsePhoenixCompileDiagnostics,
};

const MAX_READ_BYTES = 2 * 1024 * 1024;
const MAX_WRITE_BYTES = MAX_READ_BYTES;
const MAX_BATCH_WRITE_BYTES = 8 * 1024 * 1024;
const MAX_CHANGESET_FILES = 32;
const MAX_COMMIT_PATHS = 64;
const MAX_COMMITS_PER_PATH = 16;
const COMPILE_RELOAD_TIMEOUT_MS = 20_000;
const utf8Enc = new TextEncoder();

function assertNotAborted(signal) {
  if (signal?.aborted) throw new Error("Cancelled by MCP client");
}

function sliceLines(text, startLine, endLine) {
  const hasStart = startLine !== undefined && startLine !== null;
  const hasEnd = endLine !== undefined && endLine !== null;
  if (!hasStart && !hasEnd) return text;
  if (hasStart && (!Number.isInteger(startLine) || startLine < 1)) throw new Error("start_line must be a positive integer");
  if (hasEnd && (!Number.isInteger(endLine) || endLine < 1)) throw new Error("end_line must be a positive integer");
  const s = hasStart ? startLine : 1, e = hasEnd ? endLine : Number.MAX_SAFE_INTEGER;
  if (e < s) throw new Error("end_line must be greater than or equal to start_line");
  return text.split("\n").slice(s - 1, e).join("\n");
}

export function createMcpWorkspaceFileOps({ ctx, execInVm, onHistoryChange = () => {} }) {
  let changesetSeq = 1;
  // Bounded metadata-only commit log (zero file contents in RAM) for safe non-overlapping patch rebase
  const recentCommitsByPath = new Map();
  const historyStore = createBoundedChangesetHistory({ onChange: onHistoryChange });
  const writeGuard = createMcpClusterWriteGuard({ ctx });

  function syncWorkbenchMcpFile(path, content, { force = false } = {}) {
    const wb = ctx.state.workbenchInstance;
    const res = wb?.syncExternalFile?.(path, content, { force: Boolean(force), isMcpWrite: true });
    return res === "crdt_updated" || res === "checkpointed" ? wb?.getActiveCrdtDocKey?.(path) || null : null;
  }

  function recordCommitTransition(path, { fromRevision, toRevision, beforeText, afterText, changedRanges, agentName }) {
    if (!fromRevision || !toRevision || fromRevision === toRevision) return;
    const list = recentCommitsByPath.get(path) || [];
    if (recentCommitsByPath.has(path)) recentCommitsByPath.delete(path);
    else if (recentCommitsByPath.size >= MAX_COMMIT_PATHS) {
      const oldest = recentCommitsByPath.keys().next().value;
      if (oldest) recentCommitsByPath.delete(oldest);
    }
    const meta = extractCommitRebaseMeta(beforeText, afterText);
    list.push({
      fromRevision, toRevision,
      lineDelta: meta.lineDelta, addedLines: meta.addedLines, deletedLines: meta.deletedLines,
      removedBlocks: meta.removedBlocks, nonRebasable: meta.nonRebasable,
      changedRanges: Array.isArray(changedRanges) ? changedRanges.map((r) => ({ ...r })) : meta.changedRanges,
      agentName: String(agentName || "MCP Agent"), ts: Date.now(),
    });
    while (list.length > MAX_COMMITS_PER_PATH) list.shift();
    recentCommitsByPath.set(path, list);
  }

  function fetchWithEnv(url, init) {
    return ctx.win && typeof ctx.win.fetch === "function" ? ctx.win.fetch(url, init) : fetch(url, init);
  }

  function getDirtyPaths() {
    const wb = ctx.state.workbenchInstance;
    const rawDirty = wb?.getDirtyOpenPaths?.() ?? wb?.getLocalEditedPaths?.();
    if (Array.isArray(rawDirty)) return new Set(rawDirty);
    return new Set(rawDirty && typeof rawDirty[Symbol.iterator] === "function" ? Array.from(rawDirty) : []);
  }

  function buildStrictPathCmd(abs, cleanRel, modeLines) {
    return [
      `set -- ${shellQuote(abs)} ${shellQuote(cleanRel)}`,
      ...modeLines,
      `_mcp_root=$(realpath -m -- /workspace/app 2>/dev/null) || { echo "Workspace root error" >&2; exit 2; }`,
    ];
  }

  async function readJailedFileRaw(rawPath, { signal } = {}) {
    assertNotAborted(signal);
    const cleanRel = assertJailedMcpWorkspacePath(rawPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const cmd = [
      ...buildStrictPathCmd(abs, cleanRel, [buildGuestPathGuardSh("$1", abs), `[ -f "$1" ] || { echo "Not a regular file" >&2; exit 2; }`]),
      `_mcp_real=$(realpath -e -- "$1" 2>/dev/null) || { echo "Path resolution failed" >&2; exit 2; }`,
      `[ "$_mcp_real" = "$_mcp_root/$2" ] || { echo "Symlinked directory component blocked in MCP" >&2; exit 2; }`,
      `_mcp_nlink=$(stat -c '%h' "$1" 2>/dev/null || echo 2); [ "$_mcp_nlink" -eq 1 ] || { echo "Hardlinked file blocked in MCP" >&2; exit 2; }`,
      `_mcp_sz=$(stat -c '%s' "$1" 2>/dev/null) || _mcp_sz=$(wc -c < "$1") || { echo "File size check failed" >&2; exit 3; }`,
      `[ "$_mcp_sz" -le ${MAX_READ_BYTES} ] || { echo "File exceeds 2 MiB MCP read cap" >&2; exit 3; }`,
      `head -c ${MAX_READ_BYTES} -- "$1"`,
    ].join("\n");
    const r = await execInVm(cmd);
    assertNotAborted(signal);
    if (r.code !== 0) throw new Error((r.stderr || `Failed to read ${cleanRel}`).trim());
    return { path: cleanRel, content: r.stdout };
  }

  async function readJailedFile(rawPath, { startLine, endLine, signal } = {}) {
    const raw = await readJailedFileRaw(rawPath, { signal });
    const totalLines = raw.content ? raw.content.split("\n").length : 0;
    const sliced = sliceLines(raw.content, startLine, endLine);
    const hasStart = startLine !== undefined && startLine !== null, hasEnd = endLine !== undefined && endLine !== null;
    const isRanged = hasStart || hasEnd;
    const effStart = isRanged ? (hasStart ? startLine : 1) : (totalLines > 0 ? 1 : 0);
    const rawEnd = isRanged ? Math.min(totalLines, hasEnd ? endLine : totalLines) : totalLines;
    const effEnd = totalLines === 0 || (isRanged && effStart > totalLines) ? null : rawEnd;
    return {
      path: raw.path, content: sliced, diskRevision: await computeContentRevision(raw.content),
      totalLines, startLine: effStart, endLine: effEnd, isRanged, dirty: getDirtyPaths().has(raw.path),
    };
  }

  async function checkWriteTargetGuard(cleanRel, signal) {
    assertNotAborted(signal);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const guardCheck = await execInVm([
      ...buildStrictPathCmd(abs, cleanRel, [
        `[ ! -L "$1" ] && [ ! -d "$1" ] || { echo "Target is a symlink or directory" >&2; exit 2; }`,
        `[ ! -e "$1" ] || [ -f "$1" ] || { echo "Target must be a regular file" >&2; exit 2; }`,
        `if [ -e "$1" ]; then _nl=$(stat -c '%h' "$1" 2>/dev/null || echo 2); [ "$_nl" -eq 1 ] || { echo "Hardlinked file blocked in MCP" >&2; exit 2; }; fi`,
      ]),
      `_mcp_norm=$(realpath -m -- "$1" 2>/dev/null) || exit 2`,
      `[ "$_mcp_norm" = "$_mcp_root/$2" ] || { echo "Symlinked directory component blocked in MCP" >&2; exit 2; }`,
    ].join("\n"));
    assertNotAborted(signal);
    if (guardCheck.code !== 0) throw new Error((guardCheck.stderr || "Target path blocked in MCP").trim());
  }

  async function readExistingOrMissing(cleanRel, signal) {
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const existsRes = await execInVm(`set -- ${shellQuote(abs)}; [ -e "$1" ] || [ -L "$1" ] && echo EXISTS || echo MISSING`);
    assertNotAborted(signal);
    if (existsRes.code !== 0) throw new Error((existsRes.stderr || `Failed checking ${cleanRel}`).trim());
    if (existsRes.stdout.includes("MISSING")) return { existed: false, content: "" };
    const raw = await readJailedFileRaw(cleanRel, { signal });
    return { existed: true, content: raw.content };
  }

  async function removeCreatedFile(cleanRel) {
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const r = await execInVm([
      ...buildStrictPathCmd(abs, cleanRel, [
        `if [ ! -e "$1" ] && [ ! -L "$1" ]; then exit 0; fi`,
        `[ ! -L "$1" ] && [ -f "$1" ] || { echo "Refusing to remove non-regular path" >&2; exit 2; }`,
      ]),
      `_mcp_real=$(realpath -e -- "$1" 2>/dev/null) || exit 2`,
      `[ "$_mcp_real" = "$_mcp_root/$2" ] || { echo "Symlinked directory component blocked" >&2; exit 2; }`,
      `_nl=$(stat -c '%h' "$1" 2>/dev/null || echo 2); [ "$_nl" -eq 1 ] || { echo "Hardlinked file blocked" >&2; exit 2; }`,
      `rm -f -- "$1"`,
    ].join("\n"));
    if (r.code !== 0) throw new Error((r.stderr || `Failed removing ${cleanRel}`).trim());
    ctx.state.workspaceDbInstance?.scheduleSyncToOpfs?.([cleanRel]);
    ctx.stores?.fileBus?.codeSyncHashCache?.delete?.(cleanRel);
  }

  async function compileAndReloadOnce() {
    const t0 = performance.now();
    let res = null;
    const timeoutSig = typeof AbortSignal?.timeout === "function" ? AbortSignal.timeout(COMPILE_RELOAD_TIMEOUT_MS) : undefined;
    try {
      res = await fetchWithEnv("/__vm/4000/", {
        cache: "no-store",
        redirect: "manual",
        headers: { Accept: "text/plain, text/html;q=0.9" },
        ...(timeoutSig ? { signal: timeoutSig } : {}),
      });
    } catch {
      res = null;
    }
    const reloaderMs = Math.round(performance.now() - t0);
    ctx.actions.reloadPreviewFramePreservingPath?.();
    if (isCompileResponseOk(res)) {
      ctx.state.clusterManagerInstance?.notifyViewersReload?.("file-saved");
      return { compiled: true, isCompileError: false, reloaderMs, diagnostics: [] };
    }
    let body = "";
    try {
      body = res && typeof res.text === "function" ? await res.text() : "";
    } catch {}
    const classified = classifyPhoenixReloadFailure(res?.status || 0, body);
    return {
      compiled: classified.isCompileError ? false : null,
      isCompileError: classified.isCompileError,
      reloaderMs,
      diagnostics: classified.diagnostics,
    };
  }

  async function safeRollbackFiles(entries) {
    // Post-commit rollback never aborts on caller signal and re-checks dirty state per file
    const conflicts = [];
    for (const entry of entries) {
      if (getDirtyPaths().has(entry.path)) {
        conflicts.push({ path: entry.path, reason: "unsaved_editor_changes" });
        continue;
      }
      try {
        await checkWriteTargetGuard(entry.path, null);
        const cur = await readExistingOrMissing(entry.path, null);
        const curRev = cur.existed ? await computeContentRevision(cur.content) : null;
        if (curRev !== entry.afterRevision) {
          conflicts.push({
            path: entry.path,
            reason: "modified_after_changeset",
            expected_revision: entry.afterRevision,
            actual_revision: curRev,
          });
        }
      } catch (err) {
        conflicts.push({ path: entry.path, reason: err?.message || "guard_failed" });
      }
    }
    if (conflicts.length > 0) {
      return { ok: false, conflicts, rollbackFailed: [], restoredPaths: new Set(), postRollbackCompiled: null };
    }

    const wb = ctx.state.workbenchInstance;
    const syncedWrites = [];
    const rollbackFailed = [];
    const restoredPaths = new Set();
    let removedAny = false;

    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const entry = entries[i];
      if (getDirtyPaths().has(entry.path)) {
        conflicts.push({ path: entry.path, reason: "unsaved_editor_changes_during_rollback" });
        continue;
      }
      try {
        await checkWriteTargetGuard(entry.path, null);
        if (entry.existed) {
          await ctx.state.vmFileOps.writeFile(entry.path, entry.beforeContent, {
            allowLocalMount: false, syncWorkbench: false, triggerReload: false, notifyCodeSync: false,
          });
          syncWorkbenchMcpFile(entry.path, entry.beforeContent, { force: false });
          syncedWrites.push({ path: entry.path, content: entry.beforeContent });
          restoredPaths.add(entry.path);
        } else {
          await removeCreatedFile(entry.path);
          wb?.handleDeletedPath?.(entry.path, false);
          removedAny = true;
          restoredPaths.add(entry.path);
        }
      } catch (err) {
        rollbackFailed.push({ path: entry.path, error: err?.message || String(err) });
      }
    }
    if (syncedWrites.length > 0) ctx.state.expertLspInstance?.syncExternalWrites?.(syncedWrites);
    if (removedAny) void ctx.actions.refreshFileTree?.()?.catch?.(() => {});
    const allPaths = entries.map((e) => e.path);
    const cache = ctx.stores?.fileBus?.codeSyncHashCache;
    if (cache) for (const p of allPaths) cache.delete(p);
    let postRollbackCompiled = true;
    if (allPaths.some((p) => p !== "mix.exs" && p !== "mix.lock")) {
      const afterRb = await compileAndReloadOnce();
      postRollbackCompiled = afterRb.compiled;
    }
    return {
      ok: conflicts.length === 0 && rollbackFailed.length === 0,
      conflicts, rollbackFailed, restoredPaths, postRollbackCompiled,
    };
  }

  async function writeJailedFile(rawPath, content, { expectedRevision = null, overwriteDirty = false, agentName = "", signal } = {}) {
    assertNotAborted(signal);
    const cleanRel = assertJailedMcpWorkspacePath(rawPath);
    if (typeof content !== "string") throw new Error("content must be a string");
    const byteLen = utf8Enc.encode(content).byteLength;
    if (byteLen > MAX_WRITE_BYTES) throw new Error(`File "${cleanRel}" exceeds 2 MiB MCP write cap (${byteLen} bytes)`);
    const runExclusive = ctx.stores?.fileBus?.runWorkspaceExclusive;
    return writeGuard.withWriteGuard({
      paths: [cleanRel],
      signal,
      runLocalCommit: async (commitCtx) => {
        const doWrite = async () => {
          await checkWriteTargetGuard(cleanRel, signal);
          const cur = await readExistingOrMissing(cleanRel, signal);
          const beforeContent = cur.content;
          const previousRevision = cur.existed ? await computeContentRevision(beforeContent) : null;
          await assertNoCrossNodeAdvance(cleanRel, expectedRevision, beforeContent, cur.existed, commitCtx);
          if (expectedRevision !== undefined && expectedRevision !== null) {
            if (typeof expectedRevision !== "string" || !expectedRevision.trim()) throw new Error(`Invalid expected_revision for "${cleanRel}"`);
            if (!cur.existed || expectedRevision.trim() !== previousRevision) {
              const peer = commitCtx?.latestByPath?.[cleanRel];
              const who = peer && peer.authorNodeId !== commitCtx?.selfNodeId ? ` (concurrent edit from ${peer.authorLabel || peer.authorNodeId})` : "";
              throw new Error(`Revision conflict on "${cleanRel}"${who} (full-file write refuses stale revision; expected ${expectedRevision.trim()}, actual ${previousRevision || "missing"})`);
            }
          }
          if (getDirtyPaths().has(cleanRel) && !overwriteDirty) {
            throw new Error(`File "${cleanRel}" has unsaved editor changes in the browser tab. Save it or pass overwrite_dirty: true.`);
          }
          commitCtx?.assertLeaseValid?.();
          const triggerReload = cleanRel !== "mix.exs" && cleanRel !== "mix.lock";
          const res = await ctx.state.vmFileOps.writeFile(cleanRel, content, { allowLocalMount: false, syncWorkbench: false, triggerReload: false, notifyCodeSync: false });
          const cache = ctx.stores?.fileBus?.codeSyncHashCache;
          if (cache) cache.delete(cleanRel);
          if (triggerReload) await compileAndReloadOnce();
          const crdtDocKey = syncWorkbenchMcpFile(cleanRel, content, { force: Boolean(overwriteDirty) });
          ctx.state.expertLspInstance?.syncExternalWrites?.([{ path: cleanRel, content }]);
          if (!cur.existed) void ctx.actions.refreshFileTree?.()?.catch?.(() => {});
          const revision = await computeContentRevision(content);
          const changedRanges = cur.existed ? computeLineDiffRanges(beforeContent, content) : [{ fromLine: 1, toLine: Math.max(1, content ? content.split("\n").length : 1), kind: "added" }];
          if (cur.existed) recordCommitTransition(cleanRel, { fromRevision: previousRevision, toRevision: revision, beforeText: beforeContent, afterText: content, changedRanges, agentName });
          const csId = `cs_${String(changesetSeq++).padStart(4, "0")}`;
          historyStore.record({
            changesetId: csId, agentName, toolName: "vm_write_file",
            files: [{ path: cleanRel, existed: cur.existed, beforeRevision: previousRevision, afterRevision: revision, beforeContent }],
          });
          return {
            clusterFlushEntries: [{ path: cleanRel, content, revision, crdtDocKey }],
            rolledBack: false,
            result: { ok: true, changeset_id: csId, path: cleanRel, revision, previous_revision: previousRevision, changed_ranges: changedRanges, reloaded: triggerReload, bytes: byteLen, detail: res || null },
          };
        };
        return typeof runExclusive === "function" ? runExclusive("mcp-write", doWrite) : doWrite();
      },
    });
  }

  async function applyChangeset({ files, rollbackOnCompileError = false, agentName = "", signal } = {}) {
    if (!Array.isArray(files) || files.length === 0) throw new Error("files must be a non-empty array");
    if (files.length > MAX_CHANGESET_FILES) throw new Error(`Too many files in changeset (${files.length}, max ${MAX_CHANGESET_FILES})`);
    const guardPaths = files.map((f) => assertJailedMcpWorkspacePath(f?.path));
    const runExclusive = ctx.stores?.fileBus?.runWorkspaceExclusive;

    return writeGuard.withWriteGuard({
      paths: guardPaths,
      signal,
      runLocalCommit: async (commitCtx) => {
        const executeBatch = async () => {
          assertNotAborted(signal);
          const seenPaths = new Set();
          const planned = [];
          let totalBatchBytes = 0;

          // Phase 1 upfront validation and in-memory patching (zero disk writes)
          for (let i = 0; i < files.length; i += 1) {
        const raw = files[i];
        if (!raw || typeof raw !== "object") throw new Error(`Changeset entry #${i + 1} must be an object`);
        const cleanRel = assertJailedMcpWorkspacePath(raw.path);
        if (seenPaths.has(cleanRel)) throw new Error(`Duplicate path "${cleanRel}" in changeset`);
        seenPaths.add(cleanRel);

        const overwriteDirty = Boolean(raw.overwrite_dirty);
        if (overwriteDirty && rollbackOnCompileError) {
          throw new Error(
            `Cannot combine overwrite_dirty with rollback_on_compile_error on "${cleanRel}" because rollback restores saved disk content only`
          );
        }
        await checkWriteTargetGuard(cleanRel, signal);
        if (getDirtyPaths().has(cleanRel) && !overwriteDirty) {
          throw new Error(
            `File "${cleanRel}" has unsaved editor changes in the browser tab. Save it or pass overwrite_dirty: true.`
          );
        }

        const hasEdits = Array.isArray(raw.edits);
        const hasContent = typeof raw.content === "string";
        if (hasEdits === hasContent) {
          throw new Error(`Changeset entry "${cleanRel}" must specify either edits or content (not both)`);
        }

        const cur = await readExistingOrMissing(cleanRel, signal);
        const beforeRevision = cur.existed ? await computeContentRevision(cur.content) : null;
        await assertNoCrossNodeAdvance(cleanRel, raw.expected_revision, cur.content, cur.existed, commitCtx);
        let rebasedFromRevision = null;
        let concurrentEditors = [];
        if (raw.expected_revision !== undefined && raw.expected_revision !== null) {
          if (typeof raw.expected_revision !== "string" || !raw.expected_revision.trim()) {
            throw new Error(`Invalid expected_revision for "${cleanRel}"`);
          }
          const expRev = raw.expected_revision.trim();
          if (!cur.existed) {
            throw new Error(`Revision conflict on "${cleanRel}" (expected ${expRev}, actual missing)`);
          }
          if (expRev !== beforeRevision) {
            const peer = commitCtx?.latestByPath?.[cleanRel];
            const peerNote = peer && peer.authorNodeId !== commitCtx?.selfNodeId ? `concurrent edit from ${peer.authorLabel || peer.authorNodeId}` : "";
            if (!hasEdits) {
              throw new Error(`Revision conflict on "${cleanRel}" (${peerNote || "full-file overwrite refuses stale revision"}; expected ${expRev}, actual ${beforeRevision})`);
            }
            const rbEval = evaluateSafePatchRebase({
              historyEntries: recentCommitsByPath.get(cleanRel) || [],
              expectedRevision: expRev, currentRevision: beforeRevision, currentContent: cur.content, edits: raw.edits, pathLabel: cleanRel,
            });
            if (!rbEval.canRebase) {
              const who = peerNote || (rbEval.concurrentEditors?.length ? `${rbEval.reason} by ${rbEval.concurrentEditors.join(", ")}` : rbEval.reason);
              throw new Error(`Revision conflict on "${cleanRel}" (${who}; expected ${expRev}, actual ${beforeRevision}; re-read file before retrying)`);
            }
            rebasedFromRevision = expRev;
            concurrentEditors = rbEval.concurrentEditors || [];
          }
        }

        let afterContent;
        let changedRanges;
        if (hasEdits) {
          if (!cur.existed) throw new Error(`Cannot apply patch edits to non-existent file "${cleanRel}"`);
          if (cur.content.includes("\0") || cur.content.includes("\uFFFD")) {
            throw new Error(`Refusing to patch non-UTF-8 or binary file "${cleanRel}"`);
          }
          const patched = applyPatchEdits(cur.content, raw.edits, cleanRel);
          afterContent = patched.content;
          changedRanges = patched.changedRanges;
        } else {
          afterContent = raw.content;
          changedRanges = cur.existed
            ? computeLineDiffRanges(cur.content, afterContent)
            : [{ fromLine: 1, toLine: Math.max(1, splitLinesPreserve(afterContent).length), kind: "added" }];
        }

        const byteLen = utf8Enc.encode(afterContent).byteLength;
        if (byteLen > MAX_WRITE_BYTES) {
          throw new Error(`File "${cleanRel}" exceeds 2 MiB MCP write cap (${byteLen} bytes)`);
        }
        totalBatchBytes += byteLen;
        if (totalBatchBytes > MAX_BATCH_WRITE_BYTES) {
          throw new Error(`Changeset total payload exceeds 8 MiB MCP batch cap`);
        }

        const afterRevision = await computeContentRevision(afterContent);
        planned.push({
          path: cleanRel,
          existed: cur.existed,
          beforeContent: cur.content,
          beforeRevision,
          afterContent,
          afterRevision,
          changedRanges,
          overwriteDirty,
          rebasedFromRevision,
          concurrentEditors,
          bytes: byteLen,
        });
      }

      // Synchronous dirty re-check and lease fence immediately before touching disk
      const freshDirty = getDirtyPaths();
      for (const item of planned) {
        if (freshDirty.has(item.path) && !item.overwriteDirty) {
          throw new Error(
            `File "${item.path}" gained unsaved editor changes before commit. Save it or pass overwrite_dirty: true.`
          );
        }
      }
      commitCtx?.assertLeaseValid?.();

      // Phase 2 disk commit; track item BEFORE write so partial failures are restored too
      const touched = [];
      let createdAny = false;
      try {
        for (const item of planned) {
          assertNotAborted(signal);
          if (getDirtyPaths().has(item.path) && !item.overwriteDirty) {
            throw new Error(`File "${item.path}" gained unsaved editor changes before write`);
          }
          if (!item.existed) createdAny = true;
          touched.push(item);
          await ctx.state.vmFileOps.writeFile(item.path, item.afterContent, {
            allowLocalMount: false,
            syncWorkbench: false,
            triggerReload: false,
            notifyCodeSync: false,
          });
        }
      } catch (writeErr) {
        const restoreFailures = [];
        for (let i = touched.length - 1; i >= 0; i -= 1) {
          const prev = touched[i];
          try {
            if (prev.existed) {
              await ctx.state.vmFileOps.writeFile(prev.path, prev.beforeContent, {
                allowLocalMount: false,
                syncWorkbench: false,
                triggerReload: false,
                notifyCodeSync: false,
              });
            } else {
              await removeCreatedFile(prev.path);
            }
          } catch (rbErr) {
            restoreFailures.push(`${prev.path}: ${rbErr?.message || rbErr}`);
          }
        }
        const suffix = restoreFailures.length > 0
          ? ` (rollback failed for: ${restoreFailures.join("; ")})`
          : " and was rolled back";
        throw new Error(`Changeset write failed${suffix} (${writeErr?.message || writeErr})`);
      }

      // Phase 3 single compile & optional rollback BEFORE mutating live Yjs CRDT buffers
      // so rollback never trips over our own uncommitted Yjs edit or broadcasts broken code to peers.
      const allPaths = planned.map((p) => p.path);
      const hashCache = ctx.stores?.fileBus?.codeSyncHashCache;
      if (hashCache) for (const p of allPaths) hashCache.delete(p);

      const shouldReload = allPaths.some((p) => p !== "mix.exs" && p !== "mix.lock");
      const compileRes = shouldReload
        ? await compileAndReloadOnce()
        : { compiled: true, isCompileError: false, reloaderMs: 0, diagnostics: [] };

      const changesetId = `cs_${String(changesetSeq++).padStart(4, "0")}`;
      let applied = true, rolledBack = false, rollbackConflicts = [], rollbackFailed = [], postRollbackCompiled = null;
      let restoredPaths = new Set(), failedRollbackPaths = new Set();

      if (compileRes.isCompileError && rollbackOnCompileError) {
        const rb = await safeRollbackFiles(planned);
        rollbackConflicts = rb.conflicts;
        rollbackFailed = rb.rollbackFailed;
        restoredPaths = rb.restoredPaths || new Set();
        failedRollbackPaths = new Set(rollbackFailed.map((f) => f.path));
        postRollbackCompiled = rb.postRollbackCompiled;
        if (rb.ok) { applied = false; rolledBack = true; }
      }

      // Phase 4 post-compile / post-rollback workbench & LSP sync (only files remaining at afterContent)
      const crdtDocKeys = new Map();
      const lspSynced = [];
      for (const item of planned) {
        if (rolledBack || restoredPaths.has(item.path) || failedRollbackPaths.has(item.path)) {
          recentCommitsByPath.delete(item.path);
          continue;
        }
        try {
          const dk = syncWorkbenchMcpFile(item.path, item.afterContent, { force: item.overwriteDirty });
          if (dk) crdtDocKeys.set(item.path, dk);
        } catch {}
        lspSynced.push({ path: item.path, content: item.afterContent });
        if (applied && item.existed) {
          recordCommitTransition(item.path, {
            fromRevision: item.beforeRevision, toRevision: item.afterRevision,
            beforeText: item.beforeContent, afterText: item.afterContent,
            changedRanges: item.changedRanges, agentName,
          });
        }
      }
      if (lspSynced.length > 0) {
        try { ctx.state.expertLspInstance?.syncExternalWrites?.(lspSynced); } catch {}
      }
      if (createdAny && !rolledBack) void ctx.actions.refreshFileTree?.()?.catch?.(() => {});
      const recordedUndo = applied && !rolledBack
        ? historyStore.record({ changesetId, agentName, toolName: "vm_apply_changeset", files: planned })
        : null;

          return {
            clusterFlushEntries: planned.map((p) => {
              const wasRestored = rolledBack || restoredPaths.has(p.path);
              const deleted = wasRestored && !p.existed;
              return {
                path: p.path, deleted, rollbackFailed: failedRollbackPaths.has(p.path),
                content: deleted ? "" : (wasRestored ? p.beforeContent : p.afterContent),
                revision: deleted ? "" : (wasRestored ? p.beforeRevision : p.afterRevision),
                crdtDocKey: wasRestored ? null : (crdtDocKeys.get(p.path) || null),
              };
            }),
            rolledBack,
            result: {
              changeset_id: changesetId, scope: "workspace_files_only", applied,
              compiled: compileRes.compiled, rolled_back: rolledBack, reloaded: shouldReload, reloader_ms: compileRes.reloaderMs,
              files: planned.map((p) => {
                const wasRestored = rolledBack || restoredPaths.has(p.path);
                return {
                  path: p.path, revision: wasRestored ? p.beforeRevision : p.afterRevision, previous_revision: p.beforeRevision,
                  ...(p.rebasedFromRevision ? { rebased: true, rebased_from_revision: p.rebasedFromRevision, concurrent_editors: p.concurrentEditors } : {}),
                  bytes: p.bytes, changed_ranges: p.changedRanges,
                };
              }),
              diagnostics: compileRes.diagnostics,
              ...(rollbackConflicts.length > 0 ? { rollback_conflicts: rollbackConflicts } : {}),
              ...(rollbackFailed.length > 0 ? { rollback_failed: rollbackFailed } : {}),
              ...(postRollbackCompiled !== null ? { post_rollback_compiled: postRollbackCompiled } : {}),
              recovery: { can_undo: Boolean(recordedUndo?.canUndo), rollback_supported_via: "rollback_on_compile_error" },
              presenceFiles: rolledBack ? [] : planned.filter((p) => !restoredPaths.has(p.path)).map((p) => ({
                path: p.path, ranges: p.changedRanges, caretLine: p.changedRanges[0]?.fromLine || 1, revision: p.afterRevision,
              })),
            },
          };
        };
        return typeof runExclusive === "function" ? runExclusive("mcp-changeset", executeBatch) : executeBatch();
      },
    });
  }

  async function applyPatch({ path, edits, expectedRevision, overwriteDirty = false, agentName = "", signal } = {}) {
    const res = await applyChangeset({
      files: [{ path, edits, expected_revision: expectedRevision, overwrite_dirty: overwriteDirty }],
      rollbackOnCompileError: false, agentName, signal,
    });
    const f = res.files[0];
    return {
      ok: res.applied, changeset_id: res.changeset_id, path: f.path, revision: f.revision, previous_revision: f.previous_revision,
      ...(f.rebased ? { rebased: true, rebased_from_revision: f.rebased_from_revision, concurrent_editors: f.concurrent_editors } : {}),
      bytes: f.bytes, changed_ranges: f.changed_ranges, reloaded: res.reloaded, compiled: res.compiled,
      diagnostics: res.diagnostics, recovery: res.recovery, presenceFiles: res.presenceFiles,
    };
  }

  function undoChangeset(changesetId) {
    return executeBoundedChangesetUndo({ changesetId, historyStore, writeGuard, runExclusive: ctx.stores?.fileBus?.runWorkspaceExclusive, safeRollbackFiles, recentCommitsByPath });
  }

  return {
    readJailedFileRaw, readJailedFile, writeJailedFile, applyPatch, applyChangeset,
    undoChangeset, getHistorySnapshot: historyStore.getSnapshot,
    clearHistory: () => { recentCommitsByPath.clear(); historyStore.clear(); },
  };
}
