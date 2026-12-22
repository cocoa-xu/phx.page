// Portable encrypted .phx-vault.json backup export/import, passphrase
// validation, and fresh controller node identity minting on backup restore.
import { isPlainObject, base64UrlToBytes } from "./core/jcs_and_ids.js";
import { encryptClusterBackup, decryptClusterBackup } from "./core/backup_codec.js";
import { generateNodeIdentity } from "./crypto_identity.js";
import { signNodeCertificate } from "./crypto_sign.js";
import {
  CLUSTER_VAULT_BLOB_FORMAT,
  MIN_NEW_VAULT_PASSPHRASE_LENGTH,
} from "./vault_idb.js";
import {
  compositeNodeKey,
  validateClusterRecord,
  recordOriginatedAt,
} from "./vault_merge.js";
import {
  assembleClusterView,
  upsertValidatedRecordInMemory,
} from "./vault_state.js";

export const CLUSTER_VAULT_BACKUP_SCHEMA = "phx.cluster.vault/1";

const IMPORTED_CONTROL_CERT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const IMPORTED_CERT_NOT_BEFORE_BACKDATE_MS = 5 * 60 * 1000;

export function assertUnlockPassphrase(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length < 4) {
    throw new Error("Vault passphrase must be at least 4 characters");
  }
}

export function assertNewVaultPassphrase(passphrase) {
  if (
    typeof passphrase !== "string" ||
    passphrase.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH
  ) {
    throw new Error(
      `New vault passphrase must be at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`
    );
  }
}

function mintFreshControllerRecord(incoming, nowMs) {
  const freshId = generateNodeIdentity(nowMs);
  const rootPubBytes = base64UrlToBytes(incoming.rootKeypair.rootPubKeyB64);
  const rootSecBytes = base64UrlToBytes(incoming.rootKeypair.rootSecretKeyB64);
  const origPayload = incoming.nodeCert?.payload || {};
  const freshCert = signNodeCertificate(rootSecBytes, rootPubBytes, {
    clusterId: incoming.clusterId,
    nodePubKeyBytes: base64UrlToBytes(freshId.nodePubKeyB64),
    label: origPayload.label || "node-1",
    role: "control",
    variant: origPayload.variant || "blue",
    meshIp: origPayload.meshIp || "10.42.0.1",
    allowedPorts: Array.isArray(origPayload.allowedPorts) ? origPayload.allowedPorts : [4000, 5432],
    issuedAt: nowMs,
    notBefore: nowMs - IMPORTED_CERT_NOT_BEFORE_BACKDATE_MS,
    expiresAt: nowMs + IMPORTED_CONTROL_CERT_TTL_MS,
    revocationEpoch: Math.max(
      Number.isSafeInteger(incoming.revocationList?.payload?.epoch)
        ? incoming.revocationList.payload.epoch
        : 1,
      Number.isSafeInteger(origPayload.revocationEpoch) ? origPayload.revocationEpoch : 1
    ),
  });
  const origNodeId = incoming.nodeIdentity?.nodeId || null;
  const nextKnown = { ...(incoming.knownNodes || {}) };
  if (
    origNodeId &&
    Object.prototype.hasOwnProperty.call(nextKnown, origNodeId) &&
    Object.keys(nextKnown).length <= 1
  ) {
    delete nextKnown[origNodeId];
  }
  nextKnown[freshId.nodeId] = {
    nodeId: freshId.nodeId,
    label: freshCert.payload.label,
    role: "control",
    variant: freshCert.payload.variant,
    expiresAt: freshCert.payload.expiresAt,
  };
  return {
    nodeId: freshId.nodeId,
    record: {
      ...incoming,
      nodeIdentity: {
        nodeId: freshId.nodeId,
        nodePubKeyB64: freshId.nodePubKeyB64,
        nodeSecretKeyB64: freshId.nodeSecretKeyB64,
      },
      nodeCert: freshCert,
      knownNodes: nextKnown,
      originatedAt: nowMs,
      updatedAt: Math.max(incoming.updatedAt || 0, nowMs),
    },
  };
}

export function createVaultBackupHandlers(ctx) {
  const {
    state,
    enqueueMutation,
    encryptedBlobDriver,
    getCluster,
    getVaultRuntime,
    setProbeResult,
    persistIfEncryptedEnabled,
  } = ctx;

  async function exportClusterBackup(clusterIdOrAll, passphrase, opts = {}) {
    let records;
    if (clusterIdOrAll === null || clusterIdOrAll === undefined || clusterIdOrAll === "all" || clusterIdOrAll === "") {
      records = [];
      for (const nodeRec of state.nodesByKey.values()) {
        if (state.ephemeralClusterIds.has(nodeRec.clusterId)) continue;
        const view = assembleClusterView(state, nodeRec.clusterId, nodeRec.nodeIdentity.nodeId);
        if (view) records.push(view);
      }
      if (records.length === 0) {
        throw new Error("No clusters stored in vault to export");
      }
    } else {
      if (state.ephemeralClusterIds.has(clusterIdOrAll)) {
        throw new Error("Temporary clusters cannot be exported until saved as permanent");
      }
      const rec = await getCluster(clusterIdOrAll);
      if (!rec) {
        throw new Error("Cluster not found in vault");
      }
      records = [rec];
    }

    const payload = {
      schema: CLUSTER_VAULT_BACKUP_SCHEMA,
      exportedAt: state.currentTimeMs(),
      clusters: records,
    };
    return encryptClusterBackup(payload, passphrase, opts);
  }

  async function importClusterBackup(
    blobText,
    passphrase,
    { pinTab = false, requireEncryptedVault = false, mintFreshNodeId = true } = {}
  ) {
    return await enqueueMutation(async () => {
      let rt = getVaultRuntime();
      if (rt.vaultProbeState === "unknown" && rt.vaultMode !== "encrypted_idb") {
        try {
          const blob = await encryptedBlobDriver.readPrimaryBlob();
          setProbeResult(Boolean(blob && blob.format === CLUSTER_VAULT_BLOB_FORMAT), "known");
          rt = getVaultRuntime();
        } catch {
          throw new Error("Unable to verify browser vault state before importing a backup");
        }
      }
      if (rt.vaultLocked || (rt.knownHasEncryptedBlob && rt.vaultMode !== "encrypted_idb")) {
        throw new Error("Unlock the encrypted vault before importing a backup");
      }
      if (requireEncryptedVault && rt.vaultMode !== "encrypted_idb") {
        throw new Error("Create or unlock an encrypted vault before importing a backup");
      }

      const decrypted = decryptClusterBackup(blobText, passphrase);
      let rawList;
      if (
        isPlainObject(decrypted) &&
        decrypted.schema === CLUSTER_VAULT_BACKUP_SCHEMA &&
        Array.isArray(decrypted.clusters)
      ) {
        rawList = decrypted.clusters;
      } else if (isPlainObject(decrypted) && typeof decrypted.clusterId === "string") {
        rawList = [decrypted];
      } else {
        throw new Error("Unrecognized cluster vault backup payload");
      }

      if (rawList.length === 0) {
        throw new Error("Backup contains no cluster records");
      }

      // Validate all records cryptographically before mutating state (atomic fail-closed)
      const validatedList = rawList.map((raw) => validateClusterRecord(raw, { verifyCrypto: true }));

      const existingLocalClusterIds = new Set();
      for (const cid of state.rootsByClusterId.keys()) existingLocalClusterIds.add(cid);
      for (const n of state.nodesByKey.values()) existingLocalClusterIds.add(n.clusterId);

      const importedIds = [];
      const mintedNodeIds = {};
      const nowMs = state.currentTimeMs();

      for (const incoming of validatedList) {
        let recordToStore = incoming;
        if (
          mintFreshNodeId &&
          incoming.isController &&
          incoming.rootKeypair &&
          !existingLocalClusterIds.has(incoming.clusterId)
        ) {
          const minted = mintFreshControllerRecord(incoming, nowMs);
          recordToStore = minted.record;
          mintedNodeIds[incoming.clusterId] = minted.nodeId;
          existingLocalClusterIds.add(incoming.clusterId);
        }

        const cid = recordToStore.clusterId;
        const key = compositeNodeKey(cid, recordToStore.nodeIdentity.nodeId);
        const effTombAt = Math.max(
          state.deletedClusterTombstones.get(cid) || 0,
          state.deletedNodeTombstones.get(key) || 0
        );
        const importTs = Math.max(nowMs, effTombAt + 1);
        recordToStore = {
          ...recordToStore,
          originatedAt: Math.max(recordOriginatedAt(recordToStore), importTs),
          updatedAt: Math.max(recordToStore.updatedAt || 0, importTs),
        };
        state.ephemeralClusterIds.delete(cid);
        upsertValidatedRecordInMemory(state, recordToStore, {
          pinTab: Boolean(pinTab),
          allowTombstoneOverride: true,
        });
        if (!importedIds.includes(cid)) {
          importedIds.push(cid);
        }
      }

      if (!state.getActiveClusterId() && importedIds.length > 0) {
        state.setActiveClusterId(importedIds[0]);
      }
      await persistIfEncryptedEnabled({
        overrideTombstoneClusterIds: importedIds.length > 0 ? new Set(importedIds) : null,
      });

      return {
        imported: importedIds,
        count: importedIds.length,
        persisted: getVaultRuntime().vaultMode === "encrypted_idb",
        mintedNodeIds,
      };
    });
  }

  return { exportClusterBackup, importClusterBackup };
}
