// ============================================================================
// phx.page Post-Quantum Cluster Cryptography & Protocol Core (CNSA 2.0)
// ============================================================================
// Thin barrel re-exporting the orthogonal cluster crypto modules under
// ./__phx/cluster/. Runs identically in modern browsers and Node.js (>= 18).
//
// Algorithms (zero classical-only signing or key exchange):
//   - Signatures & identity: FIPS 204 ML-DSA-87
//   - Key exchange: IETF CFRG MLKEM1024-P384 hybrid KEM
//   - Hashing & KDF: SHA-512, SHA3-256, HKDF-SHA-512, scrypt
//   - Authenticated encryption: AES-256-GCM

export {
  CLUSTER_BACKUP_FORMAT,
  randomBytes,
  generateRecoveryKey,
  encryptClusterBackup,
  decryptClusterBackup,
} from "./__phx/cluster/core/backup_codec.js";

export {
  buildClusterShareUrl,
  parseClusterShareLocation,
  buildEnrollmentUrl,
  parseEnrollmentLocation,
} from "./__phx/cluster/core/urls.js";

export {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SEC_BYTES,
  ML_DSA_87_SIG_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  TAG_RE,
  BUILTIN_TAGS,
  RESERVED_TAGS,
  isValidTag,
  VALID_NODE_SLOTS,
  VALID_ROUTING_MODES,
  VALID_VIEWER_ACCESS_MODES,
  normalizeViewerAccessMode,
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
  concatBytes,
  sha512Bytes,
  sha512Hex,
  sha3_256Bytes,
  sha3_256Hex,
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
  verifyViewerHostAuth,
  verifyEnrollOpenProof,
  getEffectiveNodeVariant,
  selectRouteTarget,
  generateClusterRoot,
  generateNodeIdentity,
  generateEnrollmentSecret,
  derivePairErlangCookie,
  createSlotEnvEpochAuth,
} from "./__phx/cluster/crypto_identity.js";

export {
  signNodeCertificate,
  signChallenge,
  signRevocationList,
  signViewerKeyPolicy,
  signViewerHostAuth,
  signEnrollOpenProof,
  signRoutingPolicy,
  signTagRebaseCmd,
} from "./__phx/cluster/crypto_sign.js";

export {
  PQC_PROTO_VERSION,
  HYBRID_KEM_PUB_BYTES,
  HYBRID_KEM_CT_BYTES,
  HYBRID_KEM_SS_BYTES,
  computeSasCode,
  PqcAeadChannel,
  PqcHandshakeInitiator,
  PqcHandshakeResponder,
  createPqcHandshakePair,
} from "./__phx/cluster/pqc_handshake.js";
