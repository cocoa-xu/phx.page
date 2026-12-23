// Composed DI factory for ML-DSA-87 cluster verification, JCS, ID/knock
// derivations, and traffic routing shared by browser and Signal Worker.
import {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  TAG_RE,
  BUILTIN_TAGS,
  RESERVED_TAGS,
  isValidTag,
  isValidActiveVariantOrTag,
  VALID_NODE_SLOTS,
  VALID_ROUTING_MODES,
  VALID_VIEWER_ACCESS_MODES,
  normalizeViewerAccessMode,
  CLUSTER_ID_RE,
  NODE_ID_RE,
  ENROLL_ID_RE,
  ROOM_ID_RE,
  SHA512_HEX_RE,
  SHA256_HEX_RE,
  CLUSTER_BASE_HOST_RE,
  DOM_TAG_CODE_REBASE,
  parseClusterSubdomainBaseHost,
  isClusterSubdomainHost,
  base32LowerEncode,
  bytesToBase64Url,
  base64UrlToBytes,
  bytesToHex,
  hexToBytes,
  constantTimeEqualBytes,
  jcsStringify,
  validateNodeSlots,
  createCoreDerivers,
} from "./jcs_and_ids.js";
import { createPayloadVerifiers } from "./payload_verifiers.js";
import { createViewerHostAuthVerifier } from "./viewer_host_auth.js";
import { getEffectiveNodeVariant, createRouteSelector } from "./route_selector.js";

export * from "./jcs_and_ids.js";
export { getEffectiveNodeVariant };

export function createClusterVerifier({ ml_dsa87, sha512, randomBytes = null }) {
  const derivers = createCoreDerivers({ sha512 });
  const verifiers = createPayloadVerifiers({ ml_dsa87, sha512, derivers });
  const verifyViewerHostAuth = createViewerHostAuthVerifier({
    mlDsaVerifySafe: verifiers.mlDsaVerifySafe,
    deriveNodeId: derivers.deriveNodeId,
  });
  const router = createRouteSelector({
    sha512,
    sha512Hex: derivers.sha512Hex,
    randomBytes,
  });

  return {
    ML_DSA_87_PUB_BYTES,
    ML_DSA_87_SIG_BYTES,
    VALID_NODE_ROLES,
    VALID_VARIANTS,
    TAG_RE,
    BUILTIN_TAGS,
    RESERVED_TAGS,
    isValidTag,
    isValidActiveVariantOrTag,
    VALID_NODE_SLOTS,
    VALID_ROUTING_MODES,
    VALID_VIEWER_ACCESS_MODES,
    normalizeViewerAccessMode,
    CLUSTER_ID_RE,
    NODE_ID_RE,
    ENROLL_ID_RE,
    ROOM_ID_RE,
    SHA512_HEX_RE,
    SHA256_HEX_RE,
    CLUSTER_BASE_HOST_RE,
    DOM_TAG_CODE_REBASE,
    parseClusterSubdomainBaseHost,
    isClusterSubdomainHost,
    base32LowerEncode,
    bytesToBase64Url,
    base64UrlToBytes,
    bytesToHex,
    hexToBytes,
    constantTimeEqualBytes,
    jcsStringify,
    validateNodeSlots,
    ...derivers,
    ...verifiers,
    verifyViewerHostAuth,
    ...router,
  };
}
