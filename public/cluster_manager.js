// ============================================================================
// phx.page Post-Quantum Cluster Manager (Control Plane, Router & Enrollment)
// ============================================================================
// Thin facade re-exporting the orthogonal cluster manager modules under
// ./__phx/cluster/ and wiring the default createCodeSyncEngine adapter.

import { createCodeSyncEngine } from "./cluster_code_sync.js";
import {
  computeClusterViewerKnockToken,
  computeClusterViewerKnockHash,
  computeEnrollKnockToken,
  computeEnrollKnockHash,
} from "./__phx/cluster/crypto_identity.js";
import { normalizeAbWeights } from "./__phx/cluster/policy_controller.js";
import {
  MANUAL_CSR_FORMAT,
  MANUAL_CERT_BUNDLE_FORMAT,
} from "./__phx/cluster/manual_csr.js";
import {
  createClusterManagerCore,
  renderClusterQrSvg,
} from "./__phx/cluster/manager_core.js";

export {
  computeClusterViewerKnockToken,
  computeClusterViewerKnockHash,
  computeEnrollKnockToken,
  computeEnrollKnockHash,
  normalizeAbWeights,
  renderClusterQrSvg,
  MANUAL_CSR_FORMAT,
  MANUAL_CERT_BUNDLE_FORMAT,
};

export function createClusterManager(opts = {}) {
  return createClusterManagerCore({
    createCodeSyncEngine,
    ...opts,
  });
}
