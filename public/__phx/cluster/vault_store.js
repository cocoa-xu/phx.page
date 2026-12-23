// Post-Quantum Cluster Vault Store orchestrator: RAM-only closure default,
// closure-only ephemeralClusterIds, promoteClusterToPermanent, and serialized
// CRUD mutations over encrypted IndexedDB persistence.
import { CLUSTER_ID_RE, NODE_ID_RE, isPlainObject } from "./core/jcs_and_ids.js";
import {
  CLUSTER_VAULT_DB_NAME,
  CLUSTER_VAULT_DB_VERSION,
  CLUSTER_VAULT_BLOB_FORMAT,
  cloneRecord,
  createEncryptedIdbBlobDriver,
  createInMemoryBlobDriver,
  createTabPinManager,
} from "./vault_idb.js";
import {
  compositeNodeKey,
  sanitizeClusterName,
  sanitizeBoundProjectSlug,
  sanitizeVerifiedRebaseCmds,
  validateNodeIdentity,
  validateClusterRecord,
  recordOriginatedAt,
  recordMaxTimestamp,
} from "./vault_merge.js";
import {
  assembleClusterView,
  upsertValidatedRecordInMemory,
} from "./vault_state.js";
import { createVaultSecurityController } from "./vault_security.js";
import {
  CLUSTER_VAULT_BACKUP_SCHEMA,
  createVaultBackupHandlers,
} from "./vault_backup.js";

export {
  CLUSTER_VAULT_DB_NAME,
  CLUSTER_VAULT_DB_VERSION,
  CLUSTER_VAULT_BLOB_FORMAT,
  CLUSTER_VAULT_BACKUP_SCHEMA,
  sanitizeVerifiedRebaseCmds,
};

export function createClusterStore({
  dbName = CLUSTER_VAULT_DB_NAME,
  memoryOnly = false,
  indexedDBImpl = null,
  blobDriver = null,
  tabPinStorage = null,
  locksImpl = null,
  now = null,
} = {}) {
  const currentTimeMs = () => (typeof now === "function" ? now() : Date.now());
  const idb = memoryOnly ? null : indexedDBImpl || globalThis.indexedDB || null;
  const encryptedBlobDriver =
    blobDriver ||
    (idb && typeof idb.open === "function"
      ? createEncryptedIdbBlobDriver(idb, dbName)
      : createInMemoryBlobDriver());

  // Non-secret per-tab public nodeId pin storage (never stores keys or secrets!)
  const resolvedTabStorage =
    tabPinStorage ||
    (!memoryOnly && typeof globalThis !== "undefined" && globalThis.sessionStorage
      ? globalThis.sessionStorage
      : null);
  const { readTabNodePin, writeTabNodePin } = createTabPinManager(resolvedTabStorage);

  // Strict ES-module-closure RAM state (ZERO plaintext persistence by default!)
  const rootsByClusterId = new Map(); // clusterId -> RootRecord
  const nodesByKey = new Map(); // `${clusterId}:${nodeId}` -> NodeRecord
  const pendingCsrs = new Map(); // nodeId -> PendingCsrEntry
  const ephemeralClusterIds = new Set(); // Closure-only set of RAM-only temporary cluster IDs
  const deletedClusterTombstones = new Map(); // clusterId -> timestamp ms
  const deletedNodeTombstones = new Map(); // `${clusterId}:${nodeId}` -> timestamp ms
  let activeClusterId = null;

  const state = {
    rootsByClusterId,
    nodesByKey,
    pendingCsrs,
    ephemeralClusterIds,
    deletedClusterTombstones,
    deletedNodeTombstones,
    getActiveClusterId: () => activeClusterId,
    setActiveClusterId: (v) => { activeClusterId = v; },
    currentTimeMs,
    readTabNodePin,
    writeTabNodePin,
  };

  // Serialized atomic mutation queue
  let mutationChain = Promise.resolve();
  function enqueueMutation(fn) {
    const next = mutationChain.then(fn, fn);
    mutationChain = next.catch(() => {});
    return next;
  }

  const security = createVaultSecurityController({
    dbName,
    locksImpl,
    encryptedBlobDriver,
    state,
    enqueueMutation,
  });

  function isEphemeralCluster(clusterId) {
    return typeof clusterId === "string" && ephemeralClusterIds.has(clusterId);
  }

  async function listClusters() {
    const clusterIds = new Set();
    for (const nodeRec of nodesByKey.values()) {
      clusterIds.add(nodeRec.clusterId);
    }
    const out = [];
    for (const cid of clusterIds) {
      const view = assembleClusterView(state, cid);
      if (view) out.push(view);
    }
    return out.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  async function listClusterNodes(clusterId) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) return [];
    const out = [];
    for (const nodeRec of nodesByKey.values()) {
      if (nodeRec.clusterId === clusterId) {
        const view = assembleClusterView(state, clusterId, nodeRec.nodeIdentity.nodeId);
        if (view) out.push(view);
      }
    }
    return out.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  async function getClusterRoot(clusterId) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) return null;
    const r = rootsByClusterId.get(clusterId);
    return r ? cloneRecord(r) : null;
  }

  async function getCluster(clusterId, { nodeId = null } = {}) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      return null;
    }
    return assembleClusterView(state, clusterId, nodeId);
  }

  async function saveCluster(record, { pinTab = true, ephemeral = false } = {}) {
    return await enqueueMutation(async () => {
      const validated = validateClusterRecord(record, { verifyCrypto: false });
      const cid = validated.clusterId;
      const key = compositeNodeKey(cid, validated.nodeIdentity.nodeId);
      const effTombAt = Math.max(
        deletedClusterTombstones.get(cid) || 0,
        deletedNodeTombstones.get(key) || 0
      );
      const nowMs = currentTimeMs();
      const existingNode = nodesByKey.get(key) || null;
      const existingRoot = rootsByClusterId.get(cid) || null;
      const isFreshIdentity = !existingNode;
      if (isFreshIdentity) {
        const freshTs = Math.max(nowMs, effTombAt + 1);
        validated.originatedAt = freshTs;
        validated.updatedAt = freshTs;
      } else {
        validated.originatedAt = recordOriginatedAt(existingNode);
        validated.updatedAt = Math.max(nowMs, (existingNode.updatedAt || 0) + 1);
      }
      if (ephemeral === true) {
        ephemeralClusterIds.add(cid);
      }
      const view = upsertValidatedRecordInMemory(state, validated, { pinTab });
      if (!ephemeralClusterIds.has(cid)) {
        const overrideIds =
          !existingRoot && validated.rootKeypair ? new Set([cid]) : null;
        await security.persistIfEncryptedEnabled({ overrideTombstoneClusterIds: overrideIds });
      }
      return assembleClusterView(state, cid, validated.nodeIdentity.nodeId) || view;
    });
  }

  async function promoteClusterToPermanent(clusterId, nameOrOpts = {}, maybeOpts = {}) {
    const opts =
      typeof nameOrOpts === "string"
        ? { ...(isPlainObject(maybeOpts) ? maybeOpts : {}), name: nameOrOpts }
        : isPlainObject(nameOrOpts)
          ? nameOrOpts
          : {};
    return await enqueueMutation(async () => {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        throw new Error("Invalid clusterId for promoteClusterToPermanent");
      }
      let rt = security.getVaultRuntime();
      if (rt.vaultProbeState === "unknown" && rt.vaultMode !== "encrypted_idb") {
        try {
          const blob = await encryptedBlobDriver.readPrimaryBlob();
          security.setProbeResult(Boolean(blob && blob.format === CLUSTER_VAULT_BLOB_FORMAT), "known");
          rt = security.getVaultRuntime();
        } catch {
          throw new Error("Unable to verify browser vault state before saving a permanent link");
        }
      }
      if (rt.vaultLocked || (rt.knownHasEncryptedBlob && rt.vaultMode !== "encrypted_idb")) {
        throw new Error("Unlock the encrypted vault before promoting a temporary cluster");
      }
      const current = assembleClusterView(state, clusterId);
      if (!current) {
        throw new Error("Cluster not found in vault");
      }
      const hasBoundSlug = Object.prototype.hasOwnProperty.call(opts, "boundProjectSlug");
      const nextBoundSlug = hasBoundSlug
        ? sanitizeBoundProjectSlug(opts.boundProjectSlug, { strict: true })
        : current.boundProjectSlug || null;
      const nextName =
        typeof opts.name === "string" && opts.name.trim()
          ? sanitizeClusterName(opts.name, clusterId)
          : current.name;
      const effTombAt = deletedClusterTombstones.get(clusterId) || 0;
      const nowMs = Math.max(currentTimeMs(), (current.updatedAt || 0) + 1, effTombAt + 1);

      // Snapshot full RAM vault state before mutating so persist errors roll back atomically
      const prevEphemeral = new Set(ephemeralClusterIds);
      const prevRoots = new Map(
        Array.from(rootsByClusterId.entries(), ([k, v]) => [k, cloneRecord(v)])
      );
      const prevNodes = new Map(
        Array.from(nodesByKey.entries(), ([k, v]) => [k, cloneRecord(v)])
      );
      const prevClusterTombstones = new Map(deletedClusterTombstones);
      const prevNodeTombstones = new Map(deletedNodeTombstones);
      const prevActiveClusterId = activeClusterId;

      ephemeralClusterIds.delete(clusterId);
      deletedClusterTombstones.delete(clusterId);

      const curRoot = rootsByClusterId.get(clusterId) || null;
      if (curRoot) {
        rootsByClusterId.set(clusterId, {
          ...curRoot,
          name: nextName,
          boundProjectSlug: nextBoundSlug,
          originatedAt: nowMs,
          updatedAt: nowMs,
        });
      }
      for (const [k, nodeRec] of Array.from(nodesByKey.entries())) {
        if (nodeRec.clusterId === clusterId) {
          deletedNodeTombstones.delete(k);
          nodesByKey.set(k, {
            ...nodeRec,
            name: nextName,
            originatedAt: nowMs,
            updatedAt: nowMs,
          });
        }
      }
      activeClusterId = clusterId;
      try {
        await security.persistIfEncryptedEnabled({ overrideTombstoneClusterIds: new Set([clusterId]) });
      } catch (err) {
        ephemeralClusterIds.clear();
        for (const id of prevEphemeral) ephemeralClusterIds.add(id);
        rootsByClusterId.clear();
        for (const [k, v] of prevRoots.entries()) rootsByClusterId.set(k, v);
        nodesByKey.clear();
        for (const [k, v] of prevNodes.entries()) nodesByKey.set(k, v);
        deletedClusterTombstones.clear();
        for (const [k, v] of prevClusterTombstones.entries()) deletedClusterTombstones.set(k, v);
        deletedNodeTombstones.clear();
        for (const [k, v] of prevNodeTombstones.entries()) deletedNodeTombstones.set(k, v);
        activeClusterId = prevActiveClusterId;
        throw err;
      }
      return assembleClusterView(state, clusterId);
    });
  }

  async function updateCluster(clusterId, mutatorFn, { nodeId = null, pinTab = true } = {}) {
    if (typeof mutatorFn !== "function") {
      throw new TypeError("updateCluster requires a mutator function");
    }
    return await enqueueMutation(async () => {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        throw new Error("Invalid clusterId for updateCluster");
      }
      const current = assembleClusterView(state, clusterId, nodeId);
      if (!current) {
        throw new Error("Cluster not found in vault");
      }
      const next = await mutatorFn(cloneRecord(current));
      if (!next) {
        return current;
      }
      const validated = validateClusterRecord(next, { verifyCrypto: false });
      const key = compositeNodeKey(clusterId, validated.nodeIdentity.nodeId);
      const existingNode = nodesByKey.get(key) || null;
      const existingRoot = rootsByClusterId.get(clusterId) || null;
      // Routine updates NEVER bump originatedAt so stale tabs cannot resurrect tombstoned clusters
      validated.originatedAt = Math.max(
        recordOriginatedAt(existingNode),
        validated.rootKeypair ? recordOriginatedAt(existingRoot) : 0,
        recordOriginatedAt(current)
      );
      validated.updatedAt = Math.max(currentTimeMs(), (current.updatedAt || 0) + 1);
      if (
        Object.prototype.hasOwnProperty.call(next, "boundProjectSlug") &&
        next.boundProjectSlug === null
      ) {
        validated._clearBoundProjectSlug = true;
      }
      upsertValidatedRecordInMemory(state, validated, { pinTab });
      if (!ephemeralClusterIds.has(clusterId)) {
        await security.persistIfEncryptedEnabled();
      }
      return assembleClusterView(state, clusterId, validated.nodeIdentity.nodeId);
    });
  }

  async function deleteCluster(clusterId, { nodeId = null, deleteAllNodes = true } = {}) {
    return await enqueueMutation(async () => {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        return false;
      }
      const wasEphemeral = ephemeralClusterIds.has(clusterId);
      const nowMs = currentTimeMs();
      let localMaxTs = 0;
      let pendingDelete = null;
      if (nodeId && !deleteAllNodes) {
        const k = compositeNodeKey(clusterId, nodeId);
        const existingNode = nodesByKey.get(k);
        if (existingNode) localMaxTs = Math.max(localMaxTs, recordMaxTimestamp(existingNode));
        nodesByKey.delete(k);
        if (!wasEphemeral) {
          const prevAt = deletedNodeTombstones.get(k) || 0;
          deletedNodeTombstones.set(k, Math.max(nowMs, prevAt, localMaxTs + 1));
          pendingDelete = { clusterId, nodeKey: k, localMaxTs };
        }
        if (readTabNodePin(clusterId) === nodeId) {
          writeTabNodePin(clusterId, null);
        }
      } else {
        const existingRoot = rootsByClusterId.get(clusterId);
        if (existingRoot) localMaxTs = Math.max(localMaxTs, recordMaxTimestamp(existingRoot));
        for (const [k, v] of Array.from(nodesByKey.entries())) {
          if (v.clusterId === clusterId) {
            localMaxTs = Math.max(localMaxTs, recordMaxTimestamp(v));
            nodesByKey.delete(k);
          }
        }
        rootsByClusterId.delete(clusterId);
        ephemeralClusterIds.delete(clusterId);
        if (!wasEphemeral) {
          const prevAt = deletedClusterTombstones.get(clusterId) || 0;
          deletedClusterTombstones.set(clusterId, Math.max(nowMs, prevAt, localMaxTs + 1));
          pendingDelete = { clusterId, nodeKey: null, localMaxTs };
        }
        writeTabNodePin(clusterId, null);
      }
      if (activeClusterId === clusterId) {
        const remaining = await listClusters();
        const nextPermanent = remaining.find((c) => !ephemeralClusterIds.has(c.clusterId));
        activeClusterId = nextPermanent ? nextPermanent.clusterId : null;
      }
      if (!wasEphemeral) {
        await security.persistIfEncryptedEnabled({ pendingDelete });
      }
      return true;
    });
  }

  async function getActiveClusterId() {
    return typeof activeClusterId === "string" && CLUSTER_ID_RE.test(activeClusterId)
      ? activeClusterId
      : null;
  }

  async function setActiveClusterId(clusterId) {
    return await enqueueMutation(async () => {
      if (clusterId === null || clusterId === undefined || clusterId === "") {
        activeClusterId = null;
        await security.persistIfEncryptedEnabled();
        return null;
      }
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        throw new Error("Invalid active clusterId");
      }
      if (ephemeralClusterIds.has(clusterId)) {
        return activeClusterId;
      }
      activeClusterId = clusterId;
      await security.persistIfEncryptedEnabled();
      return activeClusterId;
    });
  }

  async function savePendingCsr(entry) {
    return await enqueueMutation(async () => {
      if (!isPlainObject(entry)) {
        throw new Error("Pending CSR entry must be a plain object");
      }
      const nodeIdentity = validateNodeIdentity(entry.nodeIdentity);
      const normalized = {
        nodeIdentity,
        requestedRole: String(entry.requestedRole || "web"),
        requestedVariant: String(entry.requestedVariant || "primary"),
        requestedLabel: String(entry.requestedLabel || nodeIdentity.nodeId),
        createdAt: Number.isSafeInteger(entry.createdAt) && entry.createdAt > 0 ? entry.createdAt : Date.now(),
      };
      pendingCsrs.set(nodeIdentity.nodeId, normalized);
      await security.persistIfEncryptedEnabled();
      return cloneRecord(normalized);
    });
  }

  async function getPendingCsr(nodeId) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      return null;
    }
    const hit = pendingCsrs.get(nodeId);
    return hit ? cloneRecord(hit) : null;
  }

  async function listPendingCsrs() {
    return Array.from(pendingCsrs.values())
      .map(cloneRecord)
      .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  }

  async function deletePendingCsr(nodeId) {
    return await enqueueMutation(async () => {
      if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
        return false;
      }
      pendingCsrs.delete(nodeId);
      await security.persistIfEncryptedEnabled();
      return true;
    });
  }

  const { exportClusterBackup, importClusterBackup } = createVaultBackupHandlers({
    state,
    enqueueMutation,
    encryptedBlobDriver,
    getCluster,
    getVaultRuntime: security.getVaultRuntime,
    setProbeResult: security.setProbeResult,
    persistIfEncryptedEnabled: security.persistIfEncryptedEnabled,
  });

  return {
    get backend() {
      return security.getBackend();
    },
    getVaultStatus: security.getVaultStatus,
    hasEncryptedVault: security.hasEncryptedVault,
    unlockEncryptedVault: security.unlockEncryptedVault,
    resetEncryptedVault: security.resetEncryptedVault,
    clearEncryptedVault: security.clearEncryptedVault,
    lockEncryptedVault: security.lockEncryptedVault,
    clearRamSecrets: security.lockEncryptedVault,
    isEphemeralCluster,
    promoteClusterToPermanent,
    listClusters,
    listClusterNodes,
    getClusterRoot,
    getCluster,
    saveCluster,
    updateCluster,
    deleteCluster,
    getActiveClusterId,
    setActiveClusterId,
    setTabNodePin: writeTabNodePin,
    getTabNodePin: readTabNodePin,
    savePendingCsr,
    getPendingCsr,
    listPendingCsrs,
    deletePendingCsr,
    exportClusterBackup,
    importClusterBackup,
    close: () => encryptedBlobDriver.close(),
  };
}

let defaultStoreInstance = null;

export function getDefaultClusterStore() {
  if (!defaultStoreInstance) {
    defaultStoreInstance = createClusterStore();
  }
  return defaultStoreInstance;
}

export function listClusters() { return getDefaultClusterStore().listClusters(); }
export function getCluster(clusterId, opts) { return getDefaultClusterStore().getCluster(clusterId, opts); }
export function saveCluster(record, opts) { return getDefaultClusterStore().saveCluster(record, opts); }
export function updateCluster(clusterId, mutatorFn, opts) { return getDefaultClusterStore().updateCluster(clusterId, mutatorFn, opts); }
export function deleteCluster(clusterId, opts) { return getDefaultClusterStore().deleteCluster(clusterId, opts); }
export function getActiveClusterId() { return getDefaultClusterStore().getActiveClusterId(); }
export function setActiveClusterId(clusterId) { return getDefaultClusterStore().setActiveClusterId(clusterId); }
export function exportClusterBackup(clusterIdOrAll, passphrase, opts) { return getDefaultClusterStore().exportClusterBackup(clusterIdOrAll, passphrase, opts); }
export function importClusterBackup(blobText, passphrase, opts) { return getDefaultClusterStore().importClusterBackup(blobText, passphrase, opts); }
export function unlockEncryptedVault(passphrase, opts) { return getDefaultClusterStore().unlockEncryptedVault(passphrase, opts); }
export function resetEncryptedVault(newPassphrase, opts) { return getDefaultClusterStore().resetEncryptedVault(newPassphrase, opts); }
export function lockEncryptedVault() { return getDefaultClusterStore().lockEncryptedVault(); }
export function isEphemeralCluster(clusterId) { return getDefaultClusterStore().isEphemeralCluster(clusterId); }
export function promoteClusterToPermanent(clusterId, nameOrOpts, maybeOpts) { return getDefaultClusterStore().promoteClusterToPermanent(clusterId, nameOrOpts, maybeOpts); }
