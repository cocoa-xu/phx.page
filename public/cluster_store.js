// ============================================================================
// phx.page Post-Quantum Cluster Vault Store
// ============================================================================
// Thin facade re-exporting the orthogonal cluster vault store under
// ./__phx/cluster/vault_store.js (RAM-only closure default + opt-in scrypt +
// AES-256-GCM encrypted IndexedDB persistence).

export {
  CLUSTER_VAULT_DB_NAME,
  CLUSTER_VAULT_DB_VERSION,
  CLUSTER_VAULT_BLOB_FORMAT,
  CLUSTER_VAULT_BACKUP_SCHEMA,
  sanitizeVerifiedRebaseCmds,
  createClusterStore,
  getDefaultClusterStore,
  listClusters,
  getCluster,
  saveCluster,
  updateCluster,
  deleteCluster,
  getActiveClusterId,
  setActiveClusterId,
  exportClusterBackup,
  importClusterBackup,
  unlockEncryptedVault,
  resetEncryptedVault,
  lockEncryptedVault,
  isEphemeralCluster,
  promoteClusterToPermanent,
} from "./__phx/cluster/vault_store.js";
