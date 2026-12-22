// Signal Worker ML-DSA-87 cluster verification adapter (Cloudflare Workers).
// Imports ONLY ml_dsa87 and sha512 from the 24 KB ./vendor/pqc_verify.min.mjs
// bundle and delegates all verification, JCS, ID/knock derivation, and routing
// to the single-source DI factory in public/__phx/cluster/core/verify_core.js.

import { ml_dsa87, sha512 } from "./vendor/pqc_verify.min.mjs";
import { createClusterVerifier } from "../../../public/__phx/cluster/core/verify_core.js";

const workerVerifier = createClusterVerifier({
  ml_dsa87,
  sha512,
  defaults: {
    enforceRevocationRootPubHash: false,
    allowNullNodeSlots: true,
    defaultMaxViewersPerNode: null,
    fallbackToDefaultCap: false,
    nonStickyBucketMode: "sha512-ephemeral",
  },
});

export const {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  TAG_RE,
  BUILTIN_TAGS,
  RESERVED_TAGS,
  isValidTag,
  VALID_NODE_SLOTS,
  VALID_ROUTING_MODES,
  CLUSTER_ID_RE,
  NODE_ID_RE,
  ENROLL_ID_RE,
  ROOM_ID_RE,
  SHA512_HEX_RE,
  CLUSTER_BASE_HOST_RE,
  DOM_TAG_CODE_REBASE,
  parseClusterSubdomainBaseHost,
  isClusterSubdomainHost,
  jcsStringify,
  base32LowerEncode,
  bytesToBase64Url,
  base64UrlToBytes,
  bytesToHex,
  hexToBytes,
  constantTimeEqualBytes,
  sha512Hex,
  deriveClusterId,
  deriveNodeId,
  deriveViewerKnockHash,
  deriveEnrollmentIds,
  computeClusterViewerKnockToken,
  computeClusterViewerKnockHash,
  hashClusterViewerKnockToken,
  computeEnrollKnockToken,
  computeEnrollKnockHash,
  hashEnrollKnockToken,
  verifyNodeCertificate,
  verifyChallenge,
  verifyRevocationList,
  verifyRoutingPolicy,
  verifyTagRebaseCmd,
  verifyViewerKeyPolicy,
  verifyEnrollOpenProof,
  getEffectiveNodeVariant,
  selectRouteTarget,
} = workerVerifier;
