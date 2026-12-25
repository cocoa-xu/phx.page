// ============================================================================
// Strictly Memory-Bounded AI Changeset History & Safe Conflict-Checked Undo
// ============================================================================
// Enforces hard entry and byte ceilings (max 8 entries, max 1 MiB total RAM,
// max 512 KiB per changeset) so rollback history never bloats browser memory.
// Evicts oldest before-snapshots automatically and nulls payloads on undo/clear.

const utf8Enc = new TextEncoder();

export const MAX_HISTORY_ENTRIES = 8;
export const MAX_HISTORY_TOTAL_BYTES = 1024 * 1024; // 1 MiB hard RAM ceiling
export const MAX_SINGLE_CHANGESET_BYTES = 512 * 1024; // 512 KiB single-changeset cap

function utf8Bytes(str) {
  return typeof str === "string" && str.length > 0 ? utf8Enc.encode(str).byteLength : 0;
}

export function formatRamBudget(bytes, maxBytes = MAX_HISTORY_TOTAL_BYTES) {
  const b = Math.max(0, Number(bytes) || 0);
  const used = b >= 1024 * 1024
    ? `${(b / (1024 * 1024)).toFixed(1)} MB`
    : b >= 1024
      ? `${Math.max(1, Math.round(b / 1024))} KB`
      : `${b} B`;
  const cap = maxBytes >= 1024 * 1024
    ? `${Math.round(maxBytes / (1024 * 1024))} MB`
    : `${Math.round(maxBytes / 1024)} KB`;
  return `${used} / ${cap}`;
}

export function createBoundedChangesetHistory({
  maxEntries = MAX_HISTORY_ENTRIES,
  maxTotalBytes = MAX_HISTORY_TOTAL_BYTES,
  maxSingleBytes = MAX_SINGLE_CHANGESET_BYTES,
  now = () => Date.now(),
  onChange = () => {},
} = {}) {
  const entries = []; // newest first
  let totalBytes = 0;

  function dropPayload(entry, nextStatus) {
    if (!entry) return;
    if (entry.storedBytes > 0) {
      totalBytes = Math.max(0, totalBytes - entry.storedBytes);
      entry.storedBytes = 0;
    }
    for (const f of entry.files) f.beforeContent = null;
    entry.canUndo = false;
    if (nextStatus) entry.status = nextStatus;
  }

  function evictToBudget() {
    while (entries.length > maxEntries) {
      const oldest = entries.pop();
      dropPayload(oldest, "evicted");
    }
    for (let i = entries.length - 1; i >= 0 && totalBytes > maxTotalBytes; i -= 1) {
      const e = entries[i];
      if (e.canUndo && e.storedBytes > 0) {
        dropPayload(e, "evicted");
      }
    }
  }

  function record({ changesetId, agentName = "", toolName = "vm_apply_changeset", files = [] }) {
    if (!changesetId || !Array.isArray(files) || files.length === 0) return null;
    const rawFiles = files.map((f) => ({
      path: String(f.path || ""),
      existed: Boolean(f.existed),
      beforeRevision: f.beforeRevision || null,
      afterRevision: f.afterRevision || null,
      beforeContent: f.existed ? String(f.beforeContent ?? "") : "",
      bytes: f.existed ? utf8Bytes(String(f.beforeContent ?? "")) : 0,
    }));
    const payloadBytes = rawFiles.reduce((acc, f) => acc + f.bytes, 0);
    const fitsSingleCap = payloadBytes <= maxSingleBytes && payloadBytes <= maxTotalBytes;

    const entry = {
      changesetId: String(changesetId),
      ts: now(),
      agentName: String(agentName || "MCP Agent"),
      toolName: String(toolName || "vm_apply_changeset"),
      status: fitsSingleCap ? "applied" : "too_large",
      canUndo: fitsSingleCap,
      storedBytes: fitsSingleCap ? payloadBytes : 0,
      files: rawFiles.map((f) => ({
        path: f.path,
        existed: f.existed,
        beforeRevision: f.beforeRevision,
        afterRevision: f.afterRevision,
        beforeContent: fitsSingleCap ? f.beforeContent : null,
      })),
    };

    entries.unshift(entry);
    totalBytes += entry.storedBytes;
    evictToBudget();
    onChange();
    return {
      changesetId: entry.changesetId,
      canUndo: entry.canUndo,
      status: entry.status,
      storedBytes: entry.storedBytes,
    };
  }

  function getUndoEntry(changesetId) {
    const entry = entries.find((e) => e.changesetId === changesetId);
    if (!entry) return { ok: false, error: `Changeset "${changesetId}" is no longer in memory` };
    if (!entry.canUndo) {
      const reason = entry.status === "undone"
        ? "Changeset was already undone"
        : entry.status === "too_large"
          ? "Changeset exceeded the 512 KiB undo memory cap"
          : "Changeset snapshot was evicted to stay within the 1 MiB memory cap";
      return { ok: false, error: reason };
    }
    return { ok: true, entry };
  }

  function markUndone(changesetId) {
    const entry = entries.find((e) => e.changesetId === changesetId);
    if (!entry) return false;
    dropPayload(entry, "undone");
    onChange();
    return true;
  }

  function clear() {
    for (const e of entries) dropPayload(e, "evicted");
    entries.length = 0;
    totalBytes = 0;
    onChange();
  }

  function getSnapshot() {
    return {
      totalBytes,
      maxTotalBytes,
      maxEntries,
      entries: entries.map((e) => ({
        changesetId: e.changesetId,
        ts: e.ts,
        agentName: e.agentName,
        toolName: e.toolName,
        status: e.status,
        canUndo: e.canUndo,
        storedBytes: e.storedBytes,
        files: e.files.map((f) => ({ path: f.path, existed: f.existed })),
      })),
    };
  }

  return { record, getUndoEntry, markUndone, clear, getSnapshot };
}

/**
 * Runs a conflict-checked, workspace-exclusive, cluster-guarded undo of a
 * recorded changeset via safeRollbackFiles. Never overwrites newer edits.
 */
export async function executeBoundedChangesetUndo({
  changesetId,
  historyStore,
  writeGuard,
  runExclusive,
  safeRollbackFiles,
  recentCommitsByPath,
}) {
  const lookup = historyStore.getUndoEntry(changesetId);
  if (!lookup.ok) return { ok: false, error: lookup.error, conflicts: [] };
  const entry = lookup.entry;
  const guardPaths = entry.files.map((f) => f.path);

  return writeGuard.withWriteGuard({
    paths: guardPaths,
    runLocalCommit: async () => {
      const doUndo = async () => {
        const recheck = historyStore.getUndoEntry(changesetId);
        if (!recheck.ok) {
          return { clusterFlushEntries: [], rolledBack: false, result: { ok: false, error: recheck.error, conflicts: [] } };
        }
        const rb = await safeRollbackFiles(entry.files);
        if (!rb.ok) {
          const conflictSummary = rb.conflicts.length > 0
            ? rb.conflicts.map((c) => `${c.path} (${c.reason})`).join(", ")
            : rb.rollbackFailed.map((f) => `${f.path} (${f.error})`).join(", ");
          return {
            clusterFlushEntries: [],
            rolledBack: false,
            result: {
              ok: false,
              error: `Cannot undo ${changesetId} safely (${conflictSummary})`,
              conflicts: rb.conflicts,
              rollbackFailed: rb.rollbackFailed,
            },
          };
        }
        for (const f of entry.files) recentCommitsByPath.delete(f.path);
        const flushEntries = entry.files.map((f) => ({
          path: f.path,
          deleted: !f.existed,
          rollbackFailed: false,
          content: f.existed ? f.beforeContent : "",
          revision: f.existed ? (f.beforeRevision || "") : "",
          crdtDocKey: null,
        }));
        historyStore.markUndone(changesetId);
        return {
          clusterFlushEntries: flushEntries,
          rolledBack: true,
          result: {
            ok: true,
            changesetId,
            restoredFiles: entry.files.map((f) => f.path),
            postRollbackCompiled: rb.postRollbackCompiled,
          },
        };
      };
      return typeof runExclusive === "function" ? runExclusive("mcp-undo", doUndo) : doUndo();
    },
  });
}
