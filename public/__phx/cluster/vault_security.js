// Encrypted vault lifecycle controller: RAM-only closure default, opt-in
// scrypt + AES-256-GCM IndexedDB persistence, lock/unlock/reset, probe state,
// and fail-closed cross-tab salt/KDF mismatch detection.
import { randomBytes } from "./core/backup_codec.js";
import {
  CLUSTER_VAULT_BLOB_FORMAT,
  DEFAULT_VAULT_SCRYPT_PARAMS,
  kdfMetaMatches,
  deriveVaultKey,
  encryptVaultBlobWithKey,
  decryptVaultBlobWithKey,
  decryptVaultBlob,
  runWithCrossTabVaultLock,
} from "./vault_idb.js";
import {
  applyPendingDeleteToRemote,
  applyTombstoneOverridesFromRemote,
} from "./vault_merge.js";
import {
  clearNonEphemeralRamState,
  mergeRemoteDecryptedVaultState,
  serializeVaultState,
  hydrateDecryptedVaultData,
} from "./vault_state.js";
import {
  assertUnlockPassphrase,
  assertNewVaultPassphrase,
} from "./vault_backup.js";

export function createVaultSecurityController({
  dbName,
  locksImpl,
  encryptedBlobDriver,
  state,
  enqueueMutation,
}) {
  // Encrypted persistence state (opt-in via unlockEncryptedVault)
  let vaultMode = "ram"; // "ram" | "encrypted_idb"
  let vaultDek = null; // Uint8Array(32) held strictly in RAM closure while unlocked
  let vaultKdfMeta = null;
  let vaultLocked = false;
  let vaultChangedInAnotherTab = false;
  let knownHasEncryptedBlob = false;
  let vaultProbeState = "unknown"; // "unknown" | "known"
  let lastPersistenceError = null;

  function failClosedVaultChangedInAnotherTab() {
    if (vaultDek) {
      vaultDek.fill(0);
      vaultDek = null;
    }
    vaultKdfMeta = null;
    vaultLocked = true;
    vaultChangedInAnotherTab = true;
    knownHasEncryptedBlob = true;
    vaultProbeState = "known";
    const msg = "Vault changed in another tab. Re-unlock the vault to continue saving.";
    lastPersistenceError = msg;
    throw new Error(msg);
  }

  async function persistIfEncryptedEnabled({
    pendingDelete = null,
    overrideTombstoneClusterIds = null,
  } = {}) {
    if (vaultMode !== "encrypted_idb" || !vaultDek || !vaultKdfMeta || vaultLocked) {
      return;
    }
    try {
      await runWithCrossTabVaultLock(locksImpl, dbName, async () => {
        // Read-merge-write under cross-tab Web Lock. Fail closed on salt/KDF mismatch or decrypt error.
        const existingBlob = await encryptedBlobDriver.readPrimaryBlob();
        if (existingBlob) {
          if (
            existingBlob.format !== CLUSTER_VAULT_BLOB_FORMAT ||
            !kdfMetaMatches(existingBlob.kdf, vaultKdfMeta)
          ) {
            failClosedVaultChangedInAnotherTab();
          }
          let remoteData;
          try {
            remoteData = decryptVaultBlobWithKey(existingBlob, vaultDek);
          } catch {
            failClosedVaultChangedInAnotherTab();
          }
          applyPendingDeleteToRemote(state, remoteData, pendingDelete);
          applyTombstoneOverridesFromRemote(state, remoteData, overrideTombstoneClusterIds);
          mergeRemoteDecryptedVaultState(state, remoteData);
          if (overrideTombstoneClusterIds && overrideTombstoneClusterIds.size > 0) {
            for (const cid of overrideTombstoneClusterIds) {
              state.deletedClusterTombstones.delete(cid);
              for (const k of Array.from(state.deletedNodeTombstones.keys())) {
                if (k.startsWith(`${cid}:`)) state.deletedNodeTombstones.delete(k);
              }
            }
          }
        }
        const blob = encryptVaultBlobWithKey(serializeVaultState(state), vaultDek, vaultKdfMeta);
        await encryptedBlobDriver.writePrimaryBlob(blob);
      });
      knownHasEncryptedBlob = true;
      vaultProbeState = "known";
      lastPersistenceError = null;
    } catch (err) {
      lastPersistenceError = err?.message || "Failed to persist encrypted cluster vault";
      throw err;
    }
  }

  async function hasEncryptedVault() {
    try {
      const blob = await encryptedBlobDriver.readPrimaryBlob();
      knownHasEncryptedBlob = Boolean(blob && blob.format === CLUSTER_VAULT_BLOB_FORMAT);
      vaultProbeState = "known";
      return knownHasEncryptedBlob;
    } catch {
      vaultProbeState = "unknown";
      return knownHasEncryptedBlob;
    }
  }

  function getVaultStatus() {
    const clusterIds = new Set();
    for (const n of state.nodesByKey.values()) clusterIds.add(n.clusterId);
    const needsUnlock = Boolean(
      vaultLocked || (knownHasEncryptedBlob && vaultMode !== "encrypted_idb")
    );
    return {
      mode: vaultMode,
      locked: vaultLocked,
      needsUnlock,
      vaultChangedInAnotherTab,
      hasEncryptedVault: knownHasEncryptedBlob,
      vaultProbeState,
      clusterCount: clusterIds.size,
      nodeCount: state.nodesByKey.size,
      lastPersistenceError,
    };
  }

  async function unlockEncryptedVault(passphrase, { scryptParams = DEFAULT_VAULT_SCRYPT_PARAMS } = {}) {
    return await enqueueMutation(async () => {
      assertUnlockPassphrase(passphrase);
      await runWithCrossTabVaultLock(locksImpl, dbName, async () => {
        const existingBlob = await encryptedBlobDriver.readPrimaryBlob();
        if (existingBlob && existingBlob.format === CLUSTER_VAULT_BLOB_FORMAT) {
          knownHasEncryptedBlob = true;
          vaultProbeState = "known";
        }
        if (existingBlob) {
          let decrypted;
          try {
            decrypted = decryptVaultBlob(existingBlob, passphrase);
          } catch (firstErr) {
            const trimmed = typeof passphrase === "string" ? passphrase.trim() : "";
            if (trimmed && trimmed !== passphrase && trimmed.length >= 4) {
              decrypted = decryptVaultBlob(existingBlob, trimmed);
            } else {
              throw firstErr;
            }
          }
          const { data, dek, kdf } = decrypted;
          const wasChangedInAnotherTab = vaultChangedInAnotherTab;
          if (vaultDek) vaultDek.fill(0);
          vaultDek = dek;
          vaultKdfMeta = kdf;
          vaultMode = "encrypted_idb";
          vaultLocked = false;
          vaultChangedInAnotherTab = false;
          knownHasEncryptedBlob = true;
          vaultProbeState = "known";
          if (wasChangedInAnotherTab) {
            // Clear stale non-ephemeral RAM so old clusters cannot resurrect into a newly reset vault
            clearNonEphemeralRamState(state);
          }
          hydrateDecryptedVaultData(state, data);
          try {
            const blob = encryptVaultBlobWithKey(serializeVaultState(state), vaultDek, vaultKdfMeta);
            await encryptedBlobDriver.writePrimaryBlob(blob);
            lastPersistenceError = null;
          } catch (err) {
            lastPersistenceError = err?.message || "Failed to persist encrypted cluster vault";
            throw err;
          }
        } else {
          assertNewVaultPassphrase(passphrase);
          const salt = randomBytes(16);
          const { key, kdf } = deriveVaultKey(passphrase, salt, scryptParams);
          const wasChangedInAnotherTab = vaultChangedInAnotherTab;
          if (vaultDek) vaultDek.fill(0);
          vaultDek = key;
          vaultKdfMeta = kdf;
          vaultMode = "encrypted_idb";
          vaultLocked = false;
          vaultChangedInAnotherTab = false;
          if (wasChangedInAnotherTab) {
            clearNonEphemeralRamState(state);
          }
          try {
            const blob = encryptVaultBlobWithKey(serializeVaultState(state), vaultDek, vaultKdfMeta);
            await encryptedBlobDriver.writePrimaryBlob(blob);
            knownHasEncryptedBlob = true;
            vaultProbeState = "known";
            lastPersistenceError = null;
          } catch (err) {
            lastPersistenceError = err?.message || "Failed to persist encrypted cluster vault";
            throw err;
          }
        }
      });
      return getVaultStatus();
    });
  }

  async function resetEncryptedVault(newPassphrase, { scryptParams = DEFAULT_VAULT_SCRYPT_PARAMS } = {}) {
    return await enqueueMutation(async () => {
      assertNewVaultPassphrase(newPassphrase);
      await runWithCrossTabVaultLock(locksImpl, dbName, async () => {
        const salt = randomBytes(16);
        const { key, kdf } = deriveVaultKey(newPassphrase, salt, scryptParams);
        if (vaultDek) vaultDek.fill(0);
        vaultDek = key;
        vaultKdfMeta = kdf;
        vaultMode = "encrypted_idb";
        vaultLocked = false;
        vaultChangedInAnotherTab = false;

        // Clear previously persisted non-ephemeral state while preserving live temporary clusters in RAM
        clearNonEphemeralRamState(state);

        try {
          const blob = encryptVaultBlobWithKey(serializeVaultState(state), vaultDek, vaultKdfMeta);
          await encryptedBlobDriver.writePrimaryBlob(blob);
          knownHasEncryptedBlob = true;
          vaultProbeState = "known";
          lastPersistenceError = null;
        } catch (err) {
          lastPersistenceError = err?.message || "Failed to replace encrypted cluster vault";
          throw err;
        }
      });
      return getVaultStatus();
    });
  }

  async function clearEncryptedVault() {
    return await enqueueMutation(async () => {
      await runWithCrossTabVaultLock(locksImpl, dbName, async () => {
        if (vaultDek) {
          vaultDek.fill(0);
          vaultDek = null;
        }
        vaultKdfMeta = null;
        vaultMode = "ram";
        vaultLocked = false;
        vaultChangedInAnotherTab = false;
        clearNonEphemeralRamState(state);
        try {
          await encryptedBlobDriver.deletePrimaryBlob();
          knownHasEncryptedBlob = false;
          vaultProbeState = "known";
          lastPersistenceError = null;
        } catch (err) {
          lastPersistenceError = err?.message || "Failed to clear encrypted cluster vault";
          throw err;
        }
      });
      return getVaultStatus();
    });
  }

  async function lockEncryptedVault() {
    return await enqueueMutation(async () => {
      if (vaultDek) {
        vaultDek.fill(0);
        vaultDek = null;
      }
      vaultKdfMeta = null;
      state.rootsByClusterId.clear();
      state.nodesByKey.clear();
      state.pendingCsrs.clear();
      state.ephemeralClusterIds.clear();
      state.deletedClusterTombstones.clear();
      state.deletedNodeTombstones.clear();
      state.setActiveClusterId(null);
      vaultChangedInAnotherTab = false;
      const hasBlob = await hasEncryptedVault();
      vaultLocked = hasBlob;
      if (!hasBlob) {
        vaultMode = "ram";
      }
      return getVaultStatus();
    });
  }

  function getVaultRuntime() {
    return {
      vaultMode,
      vaultLocked,
      knownHasEncryptedBlob,
      vaultProbeState,
    };
  }

  function setProbeResult(hasBlob, probeState) {
    knownHasEncryptedBlob = hasBlob;
    vaultProbeState = probeState;
  }

  return {
    getBackend: () => (vaultMode === "encrypted_idb" ? "encrypted_idb" : "memory"),
    getVaultRuntime,
    setProbeResult,
    persistIfEncryptedEnabled,
    hasEncryptedVault,
    getVaultStatus,
    unlockEncryptedVault,
    resetEncryptedVault,
    clearEncryptedVault,
    lockEncryptedVault,
  };
}
