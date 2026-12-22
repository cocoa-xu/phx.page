// ============================================================================
// phx.page Cluster Single-Node Web Lock Ownership
// ============================================================================
// Coordinates exclusive per-node ownership across browser tabs via atomic
// Web Locks API `ifAvailable: true` probing with cancellation support,
// stale session pin cleanup, and exact lock-to-record validation.

import { NODE_ID_RE } from "./core/jcs_and_ids.js";

export function createNodeLockController({ locksImpl = null, vault = null } = {}) {
  const webLocks =
    locksImpl ||
    (typeof globalThis.navigator !== "undefined" && globalThis.navigator?.locks
      ? globalThis.navigator.locks
      : null);

  let heldNodeLock = null; // null | { clusterId, nodeId, release, settledPromise }
  let pendingLockReleasePromise = null;

  function releaseActiveNodeLock() {
    const held = heldNodeLock;
    heldNodeLock = null;
    if (typeof held?.release === "function") {
      try {
        held.release();
      } catch {}
    }
    if (held?.settledPromise) {
      const prev = pendingLockReleasePromise;
      pendingLockReleasePromise = prev
        ? Promise.allSettled([prev, held.settledPromise])
        : held.settledPromise.catch(() => {});
    }
  }

  async function acquireSingleNodeLockHandle(clusterId, nodeId) {
    if (!webLocks || typeof webLocks.request !== "function") {
      return { acquired: true, release: null, settledPromise: null };
    }
    const lockName = `phx_cluster_node_${clusterId}_${nodeId}`;
    return await new Promise((resolve) => {
      let settled = false;
      let settledPromise = null;
      try {
        settledPromise = Promise.resolve(
          webLocks.request(lockName, { ifAvailable: true }, (lock) => {
            if (!lock) {
              if (!settled) {
                settled = true;
                resolve({ acquired: false, release: null, settledPromise: null });
              }
              return;
            }
            return new Promise((releaseResolve) => {
              if (!settled) {
                settled = true;
                queueMicrotask(() => {
                  resolve({ acquired: true, release: releaseResolve, settledPromise });
                });
              }
            });
          })
        ).catch(() => {
          if (!settled) {
            settled = true;
            resolve({ acquired: true, release: null, settledPromise: null });
          }
        });
      } catch {
        if (!settled) {
          settled = true;
          resolve({ acquired: true, release: null, settledPromise: null });
        }
      }
    });
  }

  async function acquireFirstAvailableNodeLock(
    clusterId,
    candidateNodeIds,
    { isCancelled = null } = {}
  ) {
    const checkCancelled = () => typeof isCancelled === "function" && Boolean(isCancelled());
    if (checkCancelled()) {
      return { acquired: false, nodeId: null, cancelled: true };
    }
    if (pendingLockReleasePromise) {
      const toWait = pendingLockReleasePromise;
      await toWait.catch(() => {});
      if (pendingLockReleasePromise === toWait) {
        pendingLockReleasePromise = null;
      }
      if (checkCancelled()) {
        return { acquired: false, nodeId: null, cancelled: true };
      }
    }
    const candidates = [];
    const seen = new Set();
    for (const rawId of candidateNodeIds || []) {
      if (typeof rawId === "string" && NODE_ID_RE.test(rawId) && !seen.has(rawId)) {
        seen.add(rawId);
        candidates.push(rawId);
      }
    }
    for (const nid of candidates) {
      if (checkCancelled()) {
        return { acquired: false, nodeId: null, cancelled: true };
      }
      if (heldNodeLock && heldNodeLock.clusterId === clusterId && heldNodeLock.nodeId === nid) {
        return { acquired: true, nodeId: nid };
      }
      const res = await acquireSingleNodeLockHandle(clusterId, nid);
      if (checkCancelled()) {
        if (res.acquired && typeof res.release === "function") {
          try {
            res.release();
          } catch {}
        }
        return { acquired: false, nodeId: null, cancelled: true };
      }
      if (res.acquired) {
        const prev = heldNodeLock;
        heldNodeLock = {
          clusterId,
          nodeId: nid,
          release: res.release,
          settledPromise: res.settledPromise,
        };
        if (prev && typeof prev.release === "function") {
          try {
            prev.release();
          } catch {}
        }
        return { acquired: true, nodeId: nid };
      }
    }
    return { acquired: false, nodeId: null };
  }

  async function resolveAndAcquireNodeForConnect(
    clusterId,
    { explicitNodeId = null, isCancelled = null } = {}
  ) {
    const checkCancelled = () => typeof isCancelled === "function" && Boolean(isCancelled());
    let candidateNodeIds = [];
    if (explicitNodeId && NODE_ID_RE.test(explicitNodeId)) {
      candidateNodeIds = [explicitNodeId];
    } else if (vault && typeof vault.listClusterNodes === "function") {
      const allNodes = await vault.listClusterNodes(clusterId);
      if (checkCancelled()) {
        releaseActiveNodeLock();
        throw new Error("Cluster connection cancelled");
      }
      const existingNodeIds = new Set(
        allNodes
          .map((n) => n?.nodeIdentity?.nodeId)
          .filter((id) => typeof id === "string" && NODE_ID_RE.test(id))
      );
      const pinnedId =
        typeof vault.getTabNodePin === "function" ? vault.getTabNodePin(clusterId) : null;
      if (pinnedId && NODE_ID_RE.test(pinnedId)) {
        if (existingNodeIds.has(pinnedId)) {
          candidateNodeIds = [pinnedId];
        } else if (typeof vault.setTabNodePin === "function") {
          // Clear stale tab pin that no longer exists in this vault before falling back
          vault.setTabNodePin(clusterId, null);
        }
      }
      if (candidateNodeIds.length === 0 && allNodes.length > 0) {
        const sorted = [...allNodes].sort((a, b) => {
          if (a.isController && !b.isController) return -1;
          if (!a.isController && b.isController) return 1;
          return (b.updatedAt || 0) - (a.updatedAt || 0);
        });
        candidateNodeIds = sorted
          .map((n) => n?.nodeIdentity?.nodeId)
          .filter((id) => typeof id === "string" && NODE_ID_RE.test(id));
      }
    } else if (vault && typeof vault.getTabNodePin === "function") {
      const pinnedId = vault.getTabNodePin(clusterId);
      if (pinnedId && NODE_ID_RE.test(pinnedId)) {
        candidateNodeIds = [pinnedId];
      }
    }

    if (candidateNodeIds.length === 0) {
      const fallbackRec = await vault.getCluster(clusterId, { nodeId: explicitNodeId });
      if (checkCancelled()) {
        releaseActiveNodeLock();
        throw new Error("Cluster connection cancelled");
      }
      if (!fallbackRec) {
        releaseActiveNodeLock();
        throw new Error("Cluster not found in vault");
      }
      candidateNodeIds = [fallbackRec.nodeIdentity.nodeId];
    }

    // Drop any preserved lock that is not in the validated candidate list
    if (
      heldNodeLock &&
      (heldNodeLock.clusterId !== clusterId || !candidateNodeIds.includes(heldNodeLock.nodeId))
    ) {
      releaseActiveNodeLock();
    }

    const lockRes = await acquireFirstAvailableNodeLock(clusterId, candidateNodeIds, {
      isCancelled: checkCancelled,
    });
    if (checkCancelled() || lockRes.cancelled) {
      releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    }
    if (!lockRes.acquired || !lockRes.nodeId) {
      return { acquired: false, record: null, nodeId: null };
    }

    const record = await vault.getCluster(clusterId, { nodeId: lockRes.nodeId });
    if (checkCancelled()) {
      releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    }
    if (!record) {
      releaseActiveNodeLock();
      throw new Error("Cluster not found in vault");
    }
    if (record.nodeIdentity?.nodeId !== lockRes.nodeId) {
      releaseActiveNodeLock();
      throw new Error("Cluster node lock mismatch");
    }

    // Pin tab ownership ONLY after acquiring the lock and verifying exact record match
    if (typeof vault.setTabNodePin === "function") {
      vault.setTabNodePin(clusterId, lockRes.nodeId);
    }

    return { acquired: true, record, nodeId: lockRes.nodeId };
  }

  function hasHeldLock() {
    return heldNodeLock !== null;
  }

  function isHoldingLockFor(clusterId, explicitNodeId = null) {
    return Boolean(
      heldNodeLock &&
        heldNodeLock.clusterId === clusterId &&
        (!explicitNodeId || heldNodeLock.nodeId === explicitNodeId)
    );
  }

  return {
    acquireFirstAvailableNodeLock,
    resolveAndAcquireNodeForConnect,
    releaseActiveNodeLock,
    hasHeldLock,
    isHoldingLockFor,
  };
}
