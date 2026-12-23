// ML-DSA-87 cluster signing primitives: node certificates, challenges,
// revocation lists, viewer key policies, enrollment open proofs, routing
// policies, and cross-tag code rebase commands.
import { ml_dsa87 } from "../../vendor/pqc_core.min.mjs";
import {
  ML_DSA_87_PUB_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  VALID_ROUTING_MODES,
  VALID_VIEWER_ACCESS_MODES,
  CLUSTER_ID_RE,
  NODE_ID_RE,
  ENROLL_ID_RE,
  SHA512_HEX_RE,
  SHA256_HEX_RE,
  PURPOSE_RE,
  NONCE_STR_RE,
  MAX_REVOKED_NODE_IDS,
  TAG_REBASE_MAX_TTL_MS,
  DOM_NODE_CERT,
  DOM_CHALLENGE,
  DOM_REVLIST,
  DOM_ROUTE_POLICY,
  DOM_TAG_CODE_REBASE,
  DOM_VIEWER_KEY_POLICY,
  DOM_VIEWER_HOST_AUTH,
  DOM_ENROLL_OPEN,
  isPlainObject,
  isValidIpv4,
  isValidLabel,
  isValidTag,
  isValidActiveVariantOrTag,
  validateAllowedPorts,
  validateWeights,
  validateNodeSlots,
  bytesToBase64Url,
  base64UrlToBytes,
  jcsStringify,
  utf8Enc,
} from "./core/jcs_and_ids.js";
import { DOM_DB_CHARTER, normalizeDbCharterFields } from "./core/db_charter.js";
import {
  ML_DSA_87_SEC_BYTES,
  concatBytes,
  deriveClusterId,
  deriveNodeId,
  generateClusterRoot,
  generateNodeIdentity,
  generateEnrollmentSecret,
  derivePairErlangCookie,
  createSlotEnvEpochAuth,
} from "./crypto_identity.js";

export {
  generateClusterRoot,
  generateNodeIdentity,
  generateEnrollmentSecret,
  derivePairErlangCookie,
  createSlotEnvEpochAuth,
};

const DEFAULT_CERT_TTL_MS = 24 * 60 * 60 * 1000;

// ----------------------------------------------------------------------------
// ML-DSA-87 Node Certificates
// ----------------------------------------------------------------------------

export function signNodeCertificate(rootSecretKeyBytes, rootPubKeyBytes, fields = {}) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }
  if (!isPlainObject(fields)) {
    throw new TypeError("Certificate fields must be an object");
  }

  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (fields.clusterId !== undefined && fields.clusterId !== derivedClusterId) {
    throw new Error("Certificate clusterId does not match root public key");
  }

  let nodePubKeyBytes;
  if (fields.nodePubKeyBytes instanceof Uint8Array) {
    nodePubKeyBytes = fields.nodePubKeyBytes;
  } else if (typeof fields.nodePubKeyB64 === "string") {
    nodePubKeyBytes = base64UrlToBytes(fields.nodePubKeyB64);
  } else {
    throw new TypeError("Certificate requires nodePubKeyBytes or nodePubKeyB64");
  }
  if (nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new Error("Node public key must be 2592 bytes");
  }

  const derivedNodeId = deriveNodeId(nodePubKeyBytes);
  if (fields.nodeId !== undefined && fields.nodeId !== derivedNodeId) {
    throw new Error("Certificate nodeId does not match node public key");
  }

  const label = fields.label;
  if (!isValidLabel(label)) {
    throw new Error("Invalid certificate label");
  }

  const role = fields.role;
  if (!VALID_NODE_ROLES.includes(role)) {
    throw new Error("Invalid certificate role");
  }

  const variant = fields.variant === undefined ? "primary" : fields.variant;
  if (!VALID_VARIANTS.includes(variant)) {
    throw new Error("Invalid certificate variant");
  }

  const meshIp = fields.meshIp === undefined || fields.meshIp === null ? "" : fields.meshIp;
  if (meshIp !== "" && !isValidIpv4(meshIp)) {
    throw new Error("Invalid certificate meshIp");
  }

  const rawPorts = fields.allowedPorts === undefined ? [] : fields.allowedPorts;
  const portsCheck = validateAllowedPorts(rawPorts);
  if (!portsCheck.ok) {
    throw new Error(portsCheck.error);
  }
  const allowedPorts = [...rawPorts].sort((a, b) => a - b);

  const issuedAt = fields.issuedAt === undefined ? Date.now() : fields.issuedAt;
  const notBefore = fields.notBefore === undefined ? issuedAt : fields.notBefore;
  const expiresAt =
    fields.expiresAt === undefined
      ? issuedAt + (Number.isSafeInteger(fields.ttlMs) && fields.ttlMs > 0 ? fields.ttlMs : DEFAULT_CERT_TTL_MS)
      : fields.expiresAt;
  const revocationEpoch = fields.revocationEpoch === undefined ? 0 : fields.revocationEpoch;

  if (
    !Number.isSafeInteger(issuedAt) ||
    issuedAt <= 0 ||
    !Number.isSafeInteger(notBefore) ||
    notBefore <= 0 ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0
  ) {
    throw new Error("Invalid certificate timestamps");
  }
  if (notBefore >= expiresAt || issuedAt > expiresAt) {
    throw new Error("Certificate expiresAt must be after notBefore and not before issuedAt");
  }
  if (!Number.isSafeInteger(revocationEpoch) || revocationEpoch < 0) {
    throw new Error("Invalid certificate revocationEpoch");
  }

  const payload = {
    v: 1,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
    nodeId: derivedNodeId,
    nodePubKeyB64: bytesToBase64Url(nodePubKeyBytes),
    label,
    role,
    variant,
    meshIp,
    allowedPorts,
    issuedAt,
    notBefore,
    expiresAt,
    revocationEpoch,
  };

  const signingInput = concatBytes(DOM_NODE_CERT, utf8Enc.encode(jcsStringify(payload)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return {
    payload,
    sigB64: bytesToBase64Url(sigBytes),
  };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Challenges
// ----------------------------------------------------------------------------

function buildChallengeCanonical({ purpose, clusterId, nodeId, nonce, ts }) {
  if (typeof purpose !== "string" || !PURPOSE_RE.test(purpose)) {
    throw new Error("Invalid challenge purpose");
  }
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid challenge clusterId");
  }
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
    throw new Error("Invalid challenge nodeId");
  }
  if (typeof nonce !== "string" || !NONCE_STR_RE.test(nonce)) {
    throw new Error("Invalid challenge nonce");
  }
  if (!Number.isSafeInteger(ts) || ts <= 0) {
    throw new Error("Invalid challenge timestamp");
  }
  return { clusterId, nodeId, nonce, purpose, ts };
}

export function signChallenge(nodeSecretKeyBytes, { purpose, clusterId, nodeId, nonce, ts }) {
  if (!(nodeSecretKeyBytes instanceof Uint8Array) || nodeSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Node secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  const canonical = buildChallengeCanonical({ purpose, clusterId, nodeId, nonce, ts });
  const signingInput = concatBytes(DOM_CHALLENGE, utf8Enc.encode(jcsStringify(canonical)));
  return bytesToBase64Url(ml_dsa87.sign(signingInput, nodeSecretKeyBytes));
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Revocation Lists
// ----------------------------------------------------------------------------

export function signRevocationList(
  rootSecretKeyBytes,
  rootPubKeyBytes,
  { clusterId, epoch, revokedNodeIds = [], updatedAt = Date.now() } = {}
) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }

  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (clusterId !== undefined && clusterId !== derivedClusterId) {
    throw new Error("Revocation list clusterId does not match root public key");
  }
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new Error("Invalid revocation list epoch");
  }
  if (!Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error("Invalid revocation list updatedAt");
  }
  if (!Array.isArray(revokedNodeIds) || revokedNodeIds.length > MAX_REVOKED_NODE_IDS) {
    throw new Error("Invalid revokedNodeIds list");
  }

  const uniqueIds = new Set();
  for (const id of revokedNodeIds) {
    if (typeof id !== "string" || !NODE_ID_RE.test(id)) {
      throw new Error("Invalid nodeId in revokedNodeIds");
    }
    uniqueIds.add(id);
  }
  const normalizedIds = Array.from(uniqueIds).sort();

  const payload = {
    v: 1,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
    epoch,
    revokedNodeIds: normalizedIds,
    updatedAt,
  };

  const signingInput = concatBytes(DOM_REVLIST, utf8Enc.encode(jcsStringify(payload)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return { payload, sigB64: bytesToBase64Url(sigBytes) };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Monotonic Viewer Key Policies
// ----------------------------------------------------------------------------

export function signViewerKeyPolicy(
  rootSecretKeyBytes,
  rootPubKeyBytes,
  { clusterId, keyEpoch = 1, viewerKnockHash, accessMode = undefined, updatedAt = Date.now() } = {}
) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }

  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (clusterId !== undefined && clusterId !== derivedClusterId) {
    throw new Error("Viewer key policy clusterId does not match root public key");
  }
  if (!Number.isSafeInteger(keyEpoch) || keyEpoch < 1) {
    throw new Error("Invalid viewer key policy keyEpoch");
  }
  if (typeof viewerKnockHash !== "string" || !SHA512_HEX_RE.test(viewerKnockHash.toLowerCase())) {
    throw new Error("Invalid viewer key policy viewerKnockHash");
  }
  if (accessMode !== undefined && !VALID_VIEWER_ACCESS_MODES.includes(accessMode)) {
    throw new Error("Invalid viewer key policy accessMode");
  }
  if (!Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error("Invalid viewer key policy updatedAt");
  }

  const payload = {
    v: 1,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
    keyEpoch,
    viewerKnockHash: viewerKnockHash.toLowerCase(),
    ...(accessMode !== undefined ? { accessMode } : {}),
    updatedAt,
  };

  const signingInput = concatBytes(DOM_VIEWER_KEY_POLICY, utf8Enc.encode(jcsStringify(payload)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return { payload, sigB64: bytesToBase64Url(sigBytes) };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 DTLS-Bound Host Proof for Keyless Public / Approval Viewers (v3)
// ----------------------------------------------------------------------------

export function signViewerHostAuth(
  nodeSecretKeyBytes,
  { clusterId, nodeId, hostNonce, viewerNonce, hostDtlsFp, viewerDtlsFp } = {}
) {
  if (!(nodeSecretKeyBytes instanceof Uint8Array) || nodeSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Node secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid viewer host auth clusterId");
  }
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
    throw new Error("Invalid viewer host auth nodeId");
  }
  if (typeof hostNonce !== "string" || !SHA256_HEX_RE.test(hostNonce.toLowerCase())) {
    throw new Error("Invalid viewer host auth hostNonce");
  }
  if (typeof viewerNonce !== "string" || !SHA256_HEX_RE.test(viewerNonce.toLowerCase())) {
    throw new Error("Invalid viewer host auth viewerNonce");
  }
  const fpRe = /^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$/;
  if (typeof hostDtlsFp !== "string" || !fpRe.test(hostDtlsFp) || typeof viewerDtlsFp !== "string" || !fpRe.test(viewerDtlsFp)) {
    throw new Error("Invalid viewer host auth DTLS fingerprint");
  }
  const canonical = {
    clusterId,
    hostDtlsFp,
    hostNonce: hostNonce.toLowerCase(),
    nodeId,
    viewerDtlsFp,
    viewerNonce: viewerNonce.toLowerCase(),
  };
  const signingInput = concatBytes(DOM_VIEWER_HOST_AUTH, utf8Enc.encode(jcsStringify(canonical)));
  return bytesToBase64Url(ml_dsa87.sign(signingInput, nodeSecretKeyBytes));
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Enrollment Open Proof (Cryptographic clusterId Binding)
// ----------------------------------------------------------------------------

export function signEnrollOpenProof(
  rootSecretKeyBytes,
  rootPubKeyBytes,
  { enrollId, enrollKnockHash, clusterId } = {}
) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }
  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (clusterId !== undefined && clusterId !== derivedClusterId) {
    throw new Error("Enrollment open clusterId does not match root public key");
  }
  if (typeof enrollId !== "string" || !ENROLL_ID_RE.test(enrollId)) {
    throw new Error("Invalid enrollment enrollId");
  }
  if (typeof enrollKnockHash !== "string" || !SHA512_HEX_RE.test(enrollKnockHash.toLowerCase())) {
    throw new Error("Invalid enrollment enrollKnockHash");
  }
  const rootPubKeyB64 = bytesToBase64Url(rootPubKeyBytes);
  const canonical = {
    clusterId: derivedClusterId,
    enrollId,
    enrollKnockHash: enrollKnockHash.toLowerCase(),
    rootPubKeyB64,
  };
  const signingInput = concatBytes(DOM_ENROLL_OPEN, utf8Enc.encode(jcsStringify(canonical)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return {
    clusterId: derivedClusterId,
    rootPubKeyB64,
    enrollOpenSigB64: bytesToBase64Url(sigBytes),
  };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Routing Policy
// ----------------------------------------------------------------------------

export function signRoutingPolicy(
  rootSecretKeyBytes,
  rootPubKeyBytes,
  {
    clusterId,
    policyEpoch = 1,
    mode = "blue-green",
    activeVariant = "blue",
    weights,
    sticky = true,
    pinnedNodeId = null,
    nodeSlots = undefined,
    updatedAt = Date.now(),
  } = {}
) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }

  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (clusterId !== undefined && clusterId !== derivedClusterId) {
    throw new Error("Routing policy clusterId does not match root public key");
  }
  if (!Number.isSafeInteger(policyEpoch) || policyEpoch < 0) {
    throw new Error("Invalid routing policyEpoch");
  }
  if (!VALID_ROUTING_MODES.includes(mode)) {
    throw new Error("Invalid routing policy mode");
  }
  if (!isValidActiveVariantOrTag(activeVariant)) {
    throw new Error("Invalid routing policy activeVariant");
  }

  const normalizedWeights =
    weights === undefined ? { [activeVariant]: 100 } : { ...weights };
  const weightsCheck = validateWeights(normalizedWeights);
  if (!weightsCheck.ok) {
    throw new Error(weightsCheck.error);
  }
  if (typeof sticky !== "boolean") {
    throw new Error("Routing policy sticky must be a boolean");
  }
  if (pinnedNodeId !== null && (typeof pinnedNodeId !== "string" || !NODE_ID_RE.test(pinnedNodeId))) {
    throw new Error("Invalid routing policy pinnedNodeId");
  }
  let normalizedSlots = null;
  if (nodeSlots !== undefined && nodeSlots !== null) {
    const slotsCheck = validateNodeSlots(nodeSlots);
    if (!slotsCheck.ok) {
      throw new Error(slotsCheck.error);
    }
    if (slotsCheck.count > 0) {
      normalizedSlots = slotsCheck.normalized;
    }
  }
  if (!Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error("Invalid routing policy updatedAt");
  }

  const payload = {
    v: 1,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
    policyEpoch,
    mode,
    activeVariant,
    weights: normalizedWeights,
    sticky,
    pinnedNodeId,
    updatedAt,
  };
  if (normalizedSlots) {
    payload.nodeSlots = normalizedSlots;
  }

  const signingInput = concatBytes(DOM_ROUTE_POLICY, utf8Enc.encode(jcsStringify(payload)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return { payload, sigB64: bytesToBase64Url(sigBytes) };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Cross-Tag Code Rebase Commands
// ----------------------------------------------------------------------------

export function signTagRebaseCmd(
  rootSecretKeyBytes,
  rootPubKeyBytes,
  {
    clusterId,
    targetTag,
    sourceTag,
    sourceCodeHash,
    sourceCodeEpoch = 0,
    rebaseEpoch,
    targetCodeEpoch,
    controllerNodeId,
    issuedAtMs = Date.now(),
    expiresAtMs = undefined,
  } = {}
) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }
  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (clusterId !== undefined && clusterId !== derivedClusterId) {
    throw new Error("Rebase command clusterId does not match root public key");
  }
  if (!isValidTag(targetTag) || !isValidTag(sourceTag) || targetTag === sourceTag) {
    throw new Error("Invalid targetTag or sourceTag for tag rebase command");
  }
  if (typeof sourceCodeHash !== "string" || !SHA256_HEX_RE.test(sourceCodeHash)) {
    throw new Error("Invalid sourceCodeHash for tag rebase command");
  }
  if (!Number.isSafeInteger(sourceCodeEpoch) || sourceCodeEpoch < 0) {
    throw new Error("Invalid sourceCodeEpoch for tag rebase command");
  }
  if (!Number.isSafeInteger(rebaseEpoch) || rebaseEpoch < 1) {
    throw new Error("Invalid rebaseEpoch for tag rebase command");
  }
  if (!Number.isSafeInteger(targetCodeEpoch) || targetCodeEpoch < 1) {
    throw new Error("Invalid targetCodeEpoch for tag rebase command");
  }
  if (typeof controllerNodeId !== "string" || !NODE_ID_RE.test(controllerNodeId)) {
    throw new Error("Invalid controllerNodeId for tag rebase command");
  }
  if (!Number.isSafeInteger(issuedAtMs) || issuedAtMs <= 0) {
    throw new Error("Invalid issuedAtMs for tag rebase command");
  }
  const resolvedExpiresAtMs = expiresAtMs === undefined ? issuedAtMs + TAG_REBASE_MAX_TTL_MS : expiresAtMs;
  if (
    !Number.isSafeInteger(resolvedExpiresAtMs) ||
    resolvedExpiresAtMs <= issuedAtMs ||
    resolvedExpiresAtMs - issuedAtMs > TAG_REBASE_MAX_TTL_MS
  ) {
    throw new Error("Invalid expiresAtMs window for tag rebase command");
  }

  const payload = {
    v: 1,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
    targetTag,
    sourceTag,
    sourceCodeHash,
    sourceCodeEpoch,
    rebaseEpoch,
    targetCodeEpoch,
    controllerNodeId,
    issuedAtMs,
    expiresAtMs: resolvedExpiresAtMs,
  };
  const canonicalJson = jcsStringify(payload);
  const signingInput = concatBytes(DOM_TAG_CODE_REBASE, utf8Enc.encode(canonicalJson));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return {
    payload,
    canonicalJson,
    signingInput,
    sigBytes,
    sigB64: bytesToBase64Url(sigBytes),
  };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Database HA Charter
// ----------------------------------------------------------------------------

export function signDbCharter(rootSecretKeyBytes, rootPubKeyBytes, fields = {}) {
  if (!(rootSecretKeyBytes instanceof Uint8Array) || rootSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new TypeError("Root secret key must be a 4896-byte ML-DSA-87 Uint8Array");
  }
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }
  const derivedClusterId = deriveClusterId(rootPubKeyBytes);
  if (fields.clusterId !== undefined && fields.clusterId !== derivedClusterId) {
    throw new Error("dbCharter clusterId does not match root public key");
  }
  const normalized = normalizeDbCharterFields(fields);
  const payload = {
    ...normalized,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
  };
  const signingInput = concatBytes(DOM_DB_CHARTER, utf8Enc.encode(jcsStringify(payload)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return { payload, sigB64: bytesToBase64Url(sigBytes) };
}
