// ============================================================================
// Linearizable MCP Cluster Write Guard (Per-Path Lease + Sync Barrier + Flush)
// ============================================================================
// Enforces deadlock-free lock ordering:
//   1. Local per-path queue + PQC pool write lease with heartbeat renewal (OUTSIDE runWorkspaceExclusive)
//   2. Per-path code-sync convergence barrier (OUTSIDE runWorkspaceExclusive)
//   3. Lease-fenced local validation, disk write, compile/rollback, and post-compile editor sync (INSIDE runWorkspaceExclusive)
//   4. Atomic CRDT checkpoint / code-sync flush & post-flush verification (OUTSIDE runWorkspaceExclusive)
//   5. Release PQC pool write lease with per-path committed metadata (in finally)

import { isSyncablePath } from "../cluster/code_sync_paths.js";

const utf8Enc = new TextEncoder();
const SYNC_BARRIER_TIMEOUT_MS = 8_000;
const SETTLE_TIMEOUT_MS = 4_500;
const COORD_PQC_RETRY_MS = 2_500;
const POLL_INTERVAL_MS = 35;
const LEASE_SAFETY_MARGIN_MS = 3_000;
const MAX_SYNCABLE_LEASE_PATHS = 32;

async function sha256Hex(text) {
  const bytes = utf8Enc.encode(String(text ?? ""));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i += 1) hex += view[i].toString(16).padStart(2, "0");
  return hex;
}

function sleep(ms, signal = null) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error("Cancelled by MCP client"));
    const t = setTimeout(() => {
      signal?.removeEventListener?.("abort", onAbort);
      resolve();
    }, ms);
    t.unref?.();
    const onAbort = () => {
      clearTimeout(t);
      reject(new Error("Cancelled by MCP client"));
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });
  });
}

function manifestShaByPath(engine) {
  const out = new Map();
  const list = engine?.getLocalManifest?.();
  if (Array.isArray(list)) {
    for (const e of list) {
      if (e?.path && e?.sha256) out.set(e.path, String(e.sha256).toLowerCase());
    }
  }
  return out;
}

export async function assertNoCrossNodeAdvance(path, expectedRevision, curContent, curExisted, commitCtx) {
  if (!commitCtx?.coordinated) return;
  if (expectedRevision !== undefined && expectedRevision !== null) return;
  const preSha = commitCtx.preLeaseShas?.get?.(path);
  if (!preSha) return;
  const curSha = curExisted ? await sha256Hex(curContent) : "";
  if (curSha !== preSha) {
    const latest = commitCtx.latestByPath?.[path];
    const who = latest?.authorLabel || latest?.authorNodeId || "another cluster node";
    throw new Error(
      `Revision conflict on "${path}" (updated concurrently by ${who} while acquiring cluster write lock; re-read file before retrying)`
    );
  }
}

export function createMcpClusterWriteGuard({ ctx }) {
  const localPathChains = new Map();

  async function withLocalPathQueue(sortedPaths, signal, fn) {
    if (signal?.aborted) throw new Error("Cancelled by MCP client");
    const prevPromises = sortedPaths.map((p) => localPathChains.get(p) || Promise.resolve());
    let release;
    const gate = new Promise((r) => { release = r; });
    for (const p of sortedPaths) localPathChains.set(p, gate);
    try {
      await Promise.all(prevPromises.map((pr) => pr.catch(() => {})));
      if (signal?.aborted) throw new Error("Cancelled by MCP client");
      return await fn();
    } finally {
      release();
      for (const p of sortedPaths) {
        if (localPathChains.get(p) === gate) localPathChains.delete(p);
      }
    }
  }

  async function acquireLeaseWithRetry(mgr, syncablePaths, signal) {
    const deadline = Date.now() + COORD_PQC_RETRY_MS;
    while (true) {
      try {
        return await mgr.acquirePoolWriteLease({ paths: syncablePaths, waitTimeoutMs: 15_000, signal });
      } catch (err) {
        const msg = String(err?.message || err);
        const retryable = err?.code === "COORD_NOT_READY" || msg.includes("not ready on PQC mesh") || msg.includes("Not the active pool write coordinator");
        if (Date.now() < deadline && !signal?.aborted && retryable) {
          await sleep(150, signal);
          continue;
        }
        throw err;
      }
    }
  }

  async function waitForSyncBarrier(mgr, syncablePaths, latestByPath, selfNodeId, coordinated, signal) {
    const engine = mgr?.getCodeSyncEngine?.();
    if (!engine) {
      if (coordinated) throw new Error("Cluster code sync engine is unavailable; retry once cluster sync is ready");
      return;
    }
    const required = [];
    for (const p of syncablePaths) {
      const meta = latestByPath?.[p];
      if (meta && meta.authorNodeId && meta.authorNodeId !== selfNodeId && (meta.sha256 || meta.deleted)) {
        required.push({
          path: p,
          deleted: Boolean(meta.deleted),
          sha256: String(meta.sha256 || "").toLowerCase(),
          codeHash: String(meta.codeHash || "").toLowerCase(),
          pathLamport: Number.isSafeInteger(meta.pathLamport) ? meta.pathLamport : 0,
          authorNodeId: meta.authorNodeId,
          authorLabel: meta.authorLabel || meta.authorNodeId,
        });
      }
    }
    const deadline = Date.now() + SYNC_BARRIER_TIMEOUT_MS;
    while (true) {
      if (signal?.aborted) throw new Error("Cancelled by MCP client");
      const applying = Boolean(engine.isApplyingRemoteCodeSync?.());
      const fsm = engine.getFsmState?.() || null;
      const phase = fsm?.phase || "converged";
      const dirtyDiskPending = Boolean(fsm?.dirtyDiskPending);
      const convergedPhase = phase === "converged" || phase === "stopped";
      const localShas = manifestShaByPath(engine);
      const localHash = engine.getLocalCodeHash?.() || "";

      let pendingAuthor = "";
      if (!applying && convergedPhase && !dirtyDiskPending) {
        let allSatisfied = true;
        for (const req of required) {
          const curSha = localShas.get(req.path) || "";
          const exactMatch = req.deleted ? !curSha : curSha === req.sha256;
          const hashMatch = Boolean(req.codeHash && localHash === req.codeHash);
          // Per-path Lamport dominance check (never tag-global codeEpoch!)
          const regEntry = engine.getPathRegisterEntry?.(req.path) || null;
          const pathSuperseded = Boolean(
            regEntry && req.pathLamport > 0 &&
            (regEntry.lamport > req.pathLamport || (regEntry.lamport === req.pathLamport && String(regEntry.nodeId || "") > req.authorNodeId))
          );
          if (!exactMatch && !hashMatch && !pathSuperseded) {
            allSatisfied = false;
            pendingAuthor = req.authorLabel;
            break;
          }
        }
        if (allSatisfied) return;
      }
      if (Date.now() >= deadline) {
        if (!coordinated) return; // Lone node proceeds gracefully if non-coordinated engine is idle/recovering
        const who = pendingAuthor ? ` from ${pendingAuthor}` : "";
        throw new Error(`Cluster code sync barrier timed out waiting for latest revision${who}; retry once sync settles`);
      }
      await sleep(POLL_INTERVAL_MS, signal);
    }
  }

  async function commitAndFlushToCluster(mgr, entries, preWriteShas, { coordinated = false, rolledBack = false } = {}) {
    const syncEntries = (entries || []).filter((e) => e && isSyncablePath(e.path) && !e.rollbackFailed);
    if (!mgr || syncEntries.length === 0) return { committedByPath: Object.create(null), codeHash: "", warning: null };
    const st = mgr.getState?.();
    const meshActive = Boolean(mgr.getMeshStatus?.()?.active);
    if (st?.connectionState !== "connected" && !meshActive) {
      return { committedByPath: Object.create(null), codeHash: "", warning: null };
    }

    const expected = new Map();
    const committedByPath = Object.create(null);
    for (const item of syncEntries) {
      if (item.deleted) {
        expected.set(item.path, { deleted: true, sha256: "" });
        committedByPath[item.path] = { deleted: true, sha256: "", revision: "" };
      } else {
        const sha = await sha256Hex(item.content);
        expected.set(item.path, { deleted: false, sha256: sha });
        committedByPath[item.path] = { deleted: false, sha256: sha, revision: item.revision || "" };
      }
    }

    // Single CRDT-open file uses fast checkpointCrdtSave; multi-file changesets use one atomic flushLocalCodeSync
    let needAtomicFlush = syncEntries.length > 1 || syncEntries.some((e) => e.deleted || !e.crdtDocKey);
    if (!needAtomicFlush && syncEntries.length === 1 && typeof mgr.checkpointCrdtSave === "function") {
      const only = syncEntries[0];
      const expSha = expected.get(only.path).sha256;
      const cp = await mgr.checkpointCrdtSave({ path: only.path, rawBytes: only.content, sha256: expSha, docKey: only.crdtDocKey });
      if (!cp || cp.ok === false || cp.deferred || cp.checkpoint?.status === "not_open") needAtomicFlush = true;
    } else {
      needAtomicFlush = true;
    }

    if (needAtomicFlush && typeof mgr.flushLocalCodeSync === "function") {
      await mgr.flushLocalCodeSync({ rescan: true });
    }

    const engine = mgr.getCodeSyncEngine?.();
    let settled = true;
    if (engine) {
      settled = false;
      const deadline = Date.now() + SETTLE_TIMEOUT_MS;
      while (Date.now() < deadline) {
        const phase = engine.getFsmState?.()?.phase;
        const localShas = manifestShaByPath(engine);
        const allMatch = Array.from(expected.entries()).every(([p, exp]) => (exp.deleted ? !localShas.has(p) : localShas.get(p) === exp.sha256));
        if (allMatch && (!phase || phase === "converged" || phase === "stopped")) { settled = true; break; }
        if (phase === "error") break;
        await sleep(POLL_INTERVAL_MS);
      }
    }

    const codeHash = engine?.getLocalCodeHash?.() || "";
    const localShas = engine ? manifestShaByPath(engine) : new Map();
    for (const [p, meta] of Object.entries(committedByPath)) {
      const reg = engine?.getPathRegisterEntry?.(p);
      if (reg && Number.isSafeInteger(reg.lamport) && reg.lamport > 0) meta.pathLamport = reg.lamport;
    }

    // Only treat as divergence if manifest settled on a DIFFERENT third-party SHA (not merely pre-write unflushed SHA)
    if (coordinated && !rolledBack && engine) {
      for (const [p, exp] of expected.entries()) {
        if (exp.deleted) continue;
        const actualSha = localShas.get(p);
        const preSha = preWriteShas?.get?.(p) || "";
        if (actualSha && actualSha !== exp.sha256 && actualSha !== preSha) {
          return {
            committedByPath: Object.create(null),
            codeHash,
            divergedError: `Cluster code sync diverged on "${p}" while committing; another node's revision won convergence, re-read before retrying`,
          };
        }
      }
    }

    return {
      committedByPath: settled ? committedByPath : Object.create(null),
      codeHash,
      warning: settled ? null : "cluster_sync_flushing",
    };
  }

  async function withWriteGuard({ paths, signal = null, runLocalCommit }) {
    const sortedPaths = Array.from(new Set((paths || []).map((p) => String(p || "").trim()).filter(Boolean))).sort();
    const syncablePaths = sortedPaths.filter((p) => isSyncablePath(p));
    if (syncablePaths.length > MAX_SYNCABLE_LEASE_PATHS) {
      throw new Error(`Too many syncable paths in one write (${syncablePaths.length}, max ${MAX_SYNCABLE_LEASE_PATHS})`);
    }
    return withLocalPathQueue(sortedPaths, signal, async () => {
      const mgr = ctx.state.clusterManagerInstance || null;
      const mgrState = mgr?.getState?.() || null;
      const selfNodeId = mgrState?.activeCluster?.nodeId || "";
      const preLeaseShas = manifestShaByPath(mgr?.getCodeSyncEngine?.());

      let lease = { coordinated: false, localLeased: false, leaseId: "", latestByPath: Object.create(null), selfLabel: "", expiresAtMs: Infinity, ttlMs: 35_000, lost: false };
      if (mgr && syncablePaths.length > 0 && typeof mgr.acquirePoolWriteLease === "function") {
        const acquired = await acquireLeaseWithRetry(mgr, syncablePaths, signal);
        lease = { ...lease, ...acquired, lost: false };
      }

      // Heartbeat renewal keeps long compiles safely fenced within TTL
      let renewTimer = null;
      if (lease.leaseId && typeof mgr?.renewPoolWriteLease === "function") {
        const renewEveryMs = Math.max(4000, Math.floor((lease.ttlMs || 35_000) / 3));
        renewTimer = setInterval(() => {
          void mgr.renewPoolWriteLease(lease).then((res) => {
            if (res?.ok && Number.isFinite(res.expiresAtMs)) lease.expiresAtMs = res.expiresAtMs;
            else lease.lost = true;
          }).catch(() => { lease.lost = true; });
        }, renewEveryMs);
        renewTimer.unref?.();
      }

      const assertLeaseValid = () => {
        if (!lease.coordinated) return;
        if (lease.lost || Date.now() >= lease.expiresAtMs - LEASE_SAFETY_MARGIN_MS) {
          throw new Error("Cluster write lease expired before disk commit; retry the operation");
        }
      };

      let releasePayload = {};
      let diskTouched = false;
      try {
        if (syncablePaths.length > 0) {
          await waitForSyncBarrier(mgr, syncablePaths, lease.latestByPath, selfNodeId, Boolean(lease.coordinated), signal);
        }
        assertLeaseValid();

        const preWriteShas = manifestShaByPath(mgr?.getCodeSyncEngine?.());
        const out = await runLocalCommit({
          coordinated: Boolean(lease.coordinated),
          selfNodeId,
          latestByPath: lease.latestByPath || Object.create(null),
          preLeaseShas,
          assertLeaseValid,
        });
        diskTouched = true;

        if (out && Array.isArray(out.clusterFlushEntries) && out.clusterFlushEntries.length > 0) {
          try {
            const flushed = await commitAndFlushToCluster(mgr, out.clusterFlushEntries, preWriteShas, {
              coordinated: Boolean(lease.coordinated),
              rolledBack: Boolean(out.rolledBack),
            });
            if (flushed.divergedError) throw new Error(flushed.divergedError);
            releasePayload = {
              committedByPath: flushed.committedByPath,
              codeHash: flushed.codeHash,
              authorLabel: lease.selfLabel || selfNodeId,
            };
            if (flushed.warning && out.result && typeof out.result === "object") {
              out.result.cluster_sync_warning = flushed.warning;
            }
          } catch (flushErr) {
            if (String(flushErr?.message || "").includes("Cluster code sync diverged")) throw flushErr;
            // Never discard an already-committed local result on a transient cluster flush warning
            if (out.result && typeof out.result === "object") {
              out.result.cluster_sync_warning = String(flushErr?.message || "cluster_sync_flush_deferred").slice(0, 160);
            }
          }
        }
        return out?.result;
      } catch (err) {
        if (diskTouched && mgr?.flushLocalCodeSync) {
          void mgr.flushLocalCodeSync({ rescan: true }).catch(() => {});
        }
        throw err;
      } finally {
        if (renewTimer) { clearInterval(renewTimer); renewTimer = null; }
        if (lease.leaseId && mgr && typeof mgr.releasePoolWriteLease === "function") {
          try { mgr.releasePoolWriteLease(lease, releasePayload); } catch {}
        }
      }
    });
  }

  return { withWriteGuard };
}
