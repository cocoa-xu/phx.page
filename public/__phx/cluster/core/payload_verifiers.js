// Pure DI ML-DSA-87 payload verifiers shared by browser (pqc_core.min.mjs)
// and Signal Worker (24 KB pqc_verify.min.mjs).
import {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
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
  DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
  DEFAULT_CHALLENGE_MAX_AGE_MS,
  DEFAULT_CHALLENGE_FUTURE_SKEW_MS,
  MAX_REVOKED_NODE_IDS,
  TAG_REBASE_MAX_TTL_MS,
  TAG_REBASE_CLOCK_SKEW_MS,
  utf8Enc,
  DOM_NODE_CERT,
  DOM_CHALLENGE,
  DOM_REVLIST,
  DOM_ROUTE_POLICY,
  DOM_TAG_CODE_REBASE,
  DOM_VIEWER_KEY_POLICY,
  DOM_ENROLL_OPEN,
  CERT_PAYLOAD_KEYS,
  REVLIST_PAYLOAD_KEYS,
  ROUTE_POLICY_PAYLOAD_KEYS,
  ROUTE_POLICY_PAYLOAD_KEYS_WITH_SLOTS,
  VIEWER_KEY_POLICY_PAYLOAD_KEYS,
  VIEWER_KEY_POLICY_PAYLOAD_KEYS_WITH_ACCESS,
  TAG_REBASE_PAYLOAD_KEYS,
  isPlainObject,
  toUint8Array,
  concatParts,
  hasExactKeys,
  isValidIpv4,
  isValidLabel,
  isValidTag,
  isValidActiveVariantOrTag,
  validateAllowedPorts,
  validateWeights,
  validateNodeSlots,
  base64UrlToBytes,
  hexToBytes,
  constantTimeEqualBytes,
  jcsStringify,
} from "./jcs_and_ids.js";

export function createPayloadVerifiers({ ml_dsa87, sha512, derivers }) {
  const { deriveClusterId, deriveNodeId } = derivers;

  function mlDsaVerifySafe(sigBytes, msgBytes, pubBytes) {
    if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== ML_DSA_87_PUB_BYTES) return false;
    if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== ML_DSA_87_SIG_BYTES) return false;
    try {
      return ml_dsa87.verify(sigBytes, msgBytes, pubBytes) === true;
    } catch {
      return false;
    }
  }

  function verifyRootPubHash(rootPubKey, expectedRootPubHash, label) {
    if (expectedRootPubHash === null || expectedRootPubHash === undefined) return { ok: true };
    if (typeof expectedRootPubHash !== "string" || !SHA512_HEX_RE.test(expectedRootPubHash.toLowerCase())) {
      return { ok: false, error: "Invalid expectedRootPubHash" };
    }
    const actualHashBytes = sha512(rootPubKey);
    const expectedHashBytes = hexToBytes(expectedRootPubHash.toLowerCase());
    if (!constantTimeEqualBytes(actualHashBytes, expectedHashBytes)) {
      return { ok: false, error: `${label} root public key hash mismatch` };
    }
    return { ok: true };
  }

  function verifyNodeCertificate(
    cert,
    {
      expectedClusterId,
      now = Date.now(),
      minEpoch = 0,
      revokedNodeIds = null,
      maxNotBeforeSkewMs = DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
      expectedRootPubHash = null,
    } = {}
  ) {
    if (!isPlainObject(cert) || !isPlainObject(cert.payload) || typeof cert.sigB64 !== "string") {
      return { ok: false, error: "Malformed certificate envelope" };
    }
    if (typeof expectedClusterId !== "string" || !CLUSTER_ID_RE.test(expectedClusterId)) {
      return { ok: false, error: "Invalid expectedClusterId" };
    }
    if (!Number.isSafeInteger(now) || now <= 0) return { ok: false, error: "Invalid verification timestamp" };
    if (!Number.isSafeInteger(minEpoch) || minEpoch < 0) return { ok: false, error: "Invalid minEpoch" };
    if (!Number.isFinite(maxNotBeforeSkewMs) || maxNotBeforeSkewMs < 0) {
      return { ok: false, error: "Invalid maxNotBeforeSkewMs" };
    }

    const p = cert.payload;
    if (!hasExactKeys(p, CERT_PAYLOAD_KEYS)) {
      return { ok: false, error: "Certificate payload has unexpected or missing fields" };
    }
    if (p.v !== 1) return { ok: false, error: "Unsupported certificate version" };
    if (typeof p.clusterId !== "string" || !CLUSTER_ID_RE.test(p.clusterId)) {
      return { ok: false, error: "Invalid certificate clusterId" };
    }
    if (p.clusterId !== expectedClusterId) return { ok: false, error: "Certificate clusterId mismatch" };
    if (typeof p.nodeId !== "string" || !NODE_ID_RE.test(p.nodeId)) {
      return { ok: false, error: "Invalid certificate nodeId" };
    }
    if (!isValidLabel(p.label)) return { ok: false, error: "Invalid certificate label" };
    if (!VALID_NODE_ROLES.includes(p.role)) return { ok: false, error: "Invalid certificate role" };
    if (!VALID_VARIANTS.includes(p.variant)) return { ok: false, error: "Invalid certificate variant" };
    if (typeof p.meshIp !== "string" || (p.meshIp !== "" && !isValidIpv4(p.meshIp))) {
      return { ok: false, error: "Invalid certificate meshIp" };
    }
    const portsCheck = validateAllowedPorts(p.allowedPorts);
    if (!portsCheck.ok) return { ok: false, error: portsCheck.error };
    if (
      !Number.isSafeInteger(p.issuedAt) ||
      p.issuedAt <= 0 ||
      !Number.isSafeInteger(p.notBefore) ||
      p.notBefore <= 0 ||
      !Number.isSafeInteger(p.expiresAt) ||
      p.expiresAt <= 0
    ) {
      return { ok: false, error: "Invalid certificate timestamps" };
    }
    if (p.notBefore >= p.expiresAt || p.issuedAt > p.expiresAt) {
      return { ok: false, error: "Invalid certificate validity window" };
    }
    if (!Number.isSafeInteger(p.revocationEpoch) || p.revocationEpoch < 0) {
      return { ok: false, error: "Invalid certificate revocationEpoch" };
    }
    if (now > p.expiresAt) return { ok: false, error: "Certificate expired" };
    if (now + maxNotBeforeSkewMs < p.notBefore) return { ok: false, error: "Certificate not yet valid" };
    if (p.revocationEpoch < minEpoch) {
      return { ok: false, error: "Certificate revocationEpoch is below minimum epoch" };
    }
    if (revokedNodeIds) {
      const isRevoked =
        revokedNodeIds instanceof Set
          ? revokedNodeIds.has(p.nodeId)
          : Array.isArray(revokedNodeIds)
            ? revokedNodeIds.includes(p.nodeId)
            : false;
      if (isRevoked) return { ok: false, error: "Certificate nodeId is revoked" };
    }

    let rootPubKey;
    let nodePubKey;
    let sigBytes;
    try {
      rootPubKey = base64UrlToBytes(p.rootPubKeyB64);
      nodePubKey = base64UrlToBytes(p.nodePubKeyB64);
      sigBytes = base64UrlToBytes(cert.sigB64);
    } catch {
      return { ok: false, error: "Malformed certificate key or signature encoding" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || nodePubKey.length !== ML_DSA_87_PUB_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 public key length" };
    }
    if (sigBytes.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 signature length" };
    }
    if (deriveClusterId(rootPubKey) !== expectedClusterId) {
      return { ok: false, error: "Certificate root public key does not derive expectedClusterId" };
    }
    if (deriveNodeId(nodePubKey) !== p.nodeId) {
      return { ok: false, error: "Certificate node public key does not derive nodeId" };
    }
    const pinCheck = verifyRootPubHash(rootPubKey, expectedRootPubHash, "Certificate");
    if (!pinCheck.ok) return pinCheck;

    let signingInput;
    try {
      signingInput = concatParts(DOM_NODE_CERT, utf8Enc.encode(jcsStringify(p)));
    } catch {
      return { ok: false, error: "Certificate payload failed canonical serialization" };
    }
    if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
      return { ok: false, error: "Certificate ML-DSA-87 signature verification failed" };
    }
    return { ok: true, payload: p, rootPubKey, nodePubKey };
  }

  function verifyChallenge(
    sigB64,
    nodePubKeyBytes,
    {
      purpose,
      clusterId,
      nodeId,
      nonce,
      ts,
      now = Date.now(),
      maxAgeMs = DEFAULT_CHALLENGE_MAX_AGE_MS,
      maxFutureSkewMs = DEFAULT_CHALLENGE_FUTURE_SKEW_MS,
    } = {}
  ) {
    if (typeof sigB64 !== "string") return { ok: false, error: "Invalid challenge signature encoding" };
    if (!(nodePubKeyBytes instanceof Uint8Array) || nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
      return { ok: false, error: "Invalid node public key" };
    }
    if (!Number.isSafeInteger(now) || now <= 0) return { ok: false, error: "Invalid verification timestamp" };
    if (!Number.isFinite(maxAgeMs) || maxAgeMs < 0) return { ok: false, error: "Invalid maxAgeMs" };
    if (!Number.isFinite(maxFutureSkewMs) || maxFutureSkewMs < 0) {
      return { ok: false, error: "Invalid maxFutureSkewMs" };
    }
    if (typeof purpose !== "string" || !PURPOSE_RE.test(purpose)) {
      return { ok: false, error: "Invalid challenge purpose" };
    }
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      return { ok: false, error: "Invalid challenge clusterId" };
    }
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      return { ok: false, error: "Invalid challenge nodeId" };
    }
    if (typeof nonce !== "string" || !NONCE_STR_RE.test(nonce)) {
      return { ok: false, error: "Invalid challenge nonce" };
    }
    if (!Number.isSafeInteger(ts) || ts <= 0) return { ok: false, error: "Invalid challenge timestamp" };
    if (deriveNodeId(nodePubKeyBytes) !== nodeId) {
      return { ok: false, error: "Challenge nodeId does not match node public key" };
    }
    if (now - ts > maxAgeMs) return { ok: false, error: "Challenge expired" };
    if (ts - now > maxFutureSkewMs) {
      return { ok: false, error: "Challenge timestamp is too far in the future" };
    }

    let sigBytes;
    try {
      sigBytes = base64UrlToBytes(sigB64);
    } catch {
      return { ok: false, error: "Malformed challenge signature base64url" };
    }
    const canonical = { clusterId, nodeId, nonce, purpose, ts };
    const signingInput = concatParts(DOM_CHALLENGE, utf8Enc.encode(jcsStringify(canonical)));
    if (!mlDsaVerifySafe(sigBytes, signingInput, nodePubKeyBytes)) {
      return { ok: false, error: "Challenge ML-DSA-87 signature verification failed" };
    }
    return { ok: true };
  }

  function verifyRevocationList(
    revList,
    {
      expectedClusterId,
      expectedRootPubHash = null,
      currentEpoch = 0,
      requireStrictlyNewer = false,
    } = {}
  ) {
    if (!isPlainObject(revList) || !isPlainObject(revList.payload) || typeof revList.sigB64 !== "string") {
      return { ok: false, error: "Malformed revocation list envelope" };
    }
    if (typeof expectedClusterId !== "string" || !CLUSTER_ID_RE.test(expectedClusterId)) {
      return { ok: false, error: "Invalid expectedClusterId" };
    }
    if (!Number.isSafeInteger(currentEpoch) || currentEpoch < 0) {
      return { ok: false, error: "Invalid currentEpoch" };
    }

    const p = revList.payload;
    if (!hasExactKeys(p, REVLIST_PAYLOAD_KEYS)) {
      return { ok: false, error: "Revocation list payload has unexpected or missing fields" };
    }
    if (p.v !== 1) return { ok: false, error: "Unsupported revocation list version" };
    if (p.clusterId !== expectedClusterId) return { ok: false, error: "Revocation list clusterId mismatch" };
    if (!Number.isSafeInteger(p.epoch) || p.epoch < 0) return { ok: false, error: "Invalid revocation list epoch" };
    if (requireStrictlyNewer ? p.epoch <= currentEpoch : p.epoch < currentEpoch) {
      return { ok: false, error: "Revocation list epoch rollback rejected" };
    }
    if (!Number.isSafeInteger(p.updatedAt) || p.updatedAt <= 0) {
      return { ok: false, error: "Invalid revocation list updatedAt" };
    }
    if (!Array.isArray(p.revokedNodeIds) || p.revokedNodeIds.length > MAX_REVOKED_NODE_IDS) {
      return { ok: false, error: "Invalid revokedNodeIds array" };
    }

    const revokedSet = new Set();
    for (const id of p.revokedNodeIds) {
      if (typeof id !== "string" || !NODE_ID_RE.test(id)) {
        return { ok: false, error: "Invalid nodeId in revocation list" };
      }
      if (revokedSet.has(id)) return { ok: false, error: "Duplicate nodeId in revocation list" };
      revokedSet.add(id);
    }

    let rootPubKey;
    let sigBytes;
    try {
      rootPubKey = base64UrlToBytes(p.rootPubKeyB64);
      sigBytes = base64UrlToBytes(revList.sigB64);
    } catch {
      return { ok: false, error: "Malformed revocation list key or signature encoding" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || sigBytes.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 key or signature length" };
    }
    if (deriveClusterId(rootPubKey) !== expectedClusterId) {
      return { ok: false, error: "Revocation list root public key does not derive expectedClusterId" };
    }
    const pinCheck = verifyRootPubHash(rootPubKey, expectedRootPubHash, "Revocation list");
    if (!pinCheck.ok) return pinCheck;

    let signingInput;
    try {
      signingInput = concatParts(DOM_REVLIST, utf8Enc.encode(jcsStringify(p)));
    } catch {
      return { ok: false, error: "Revocation list failed canonical serialization" };
    }
    if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
      return { ok: false, error: "Revocation list ML-DSA-87 signature verification failed" };
    }
    return { ok: true, payload: p, rootPubKey, revokedSet };
  }

  function verifyRoutingPolicy(
    policy,
    {
      expectedClusterId,
      currentEpoch = 0,
      requireStrictlyNewer = false,
    } = {}
  ) {
    if (!isPlainObject(policy) || !isPlainObject(policy.payload) || typeof policy.sigB64 !== "string") {
      return { ok: false, error: "Malformed routing policy envelope" };
    }
    if (typeof expectedClusterId !== "string" || !CLUSTER_ID_RE.test(expectedClusterId)) {
      return { ok: false, error: "Invalid expectedClusterId" };
    }
    if (!Number.isSafeInteger(currentEpoch) || currentEpoch < 0) {
      return { ok: false, error: "Invalid currentEpoch" };
    }

    const p = policy.payload;
    const keysValid =
      hasExactKeys(p, ROUTE_POLICY_PAYLOAD_KEYS) ||
      hasExactKeys(p, ROUTE_POLICY_PAYLOAD_KEYS_WITH_SLOTS);
    if (!keysValid) {
      return { ok: false, error: "Routing policy payload has unexpected or missing fields" };
    }
    if (Object.prototype.hasOwnProperty.call(p, "nodeSlots")) {
      const slotsCheck = validateNodeSlots(p.nodeSlots);
      if (!slotsCheck.ok) return { ok: false, error: slotsCheck.error };
    }
    if (p.v !== 1) return { ok: false, error: "Unsupported routing policy version" };
    if (p.clusterId !== expectedClusterId) return { ok: false, error: "Routing policy clusterId mismatch" };
    if (!Number.isSafeInteger(p.policyEpoch) || p.policyEpoch < 0) {
      return { ok: false, error: "Invalid routing policyEpoch" };
    }
    if (requireStrictlyNewer ? p.policyEpoch <= currentEpoch : p.policyEpoch < currentEpoch) {
      return { ok: false, error: "Routing policy epoch rollback rejected" };
    }
    if (!VALID_ROUTING_MODES.includes(p.mode)) return { ok: false, error: "Invalid routing policy mode" };
    if (!isValidActiveVariantOrTag(p.activeVariant)) {
      return { ok: false, error: "Invalid routing policy activeVariant" };
    }
    const weightsCheck = validateWeights(p.weights);
    if (!weightsCheck.ok) return { ok: false, error: weightsCheck.error };
    if (typeof p.sticky !== "boolean") return { ok: false, error: "Invalid routing policy sticky flag" };
    if (p.pinnedNodeId !== null && (typeof p.pinnedNodeId !== "string" || !NODE_ID_RE.test(p.pinnedNodeId))) {
      return { ok: false, error: "Invalid routing policy pinnedNodeId" };
    }
    if (!Number.isSafeInteger(p.updatedAt) || p.updatedAt <= 0) {
      return { ok: false, error: "Invalid routing policy updatedAt" };
    }

    let rootPubKey;
    let sigBytes;
    try {
      rootPubKey = base64UrlToBytes(p.rootPubKeyB64);
      sigBytes = base64UrlToBytes(policy.sigB64);
    } catch {
      return { ok: false, error: "Malformed routing policy key or signature encoding" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || sigBytes.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 key or signature length" };
    }
    if (deriveClusterId(rootPubKey) !== expectedClusterId) {
      return { ok: false, error: "Routing policy root public key does not derive expectedClusterId" };
    }

    let signingInput;
    try {
      signingInput = concatParts(DOM_ROUTE_POLICY, utf8Enc.encode(jcsStringify(p)));
    } catch {
      return { ok: false, error: "Routing policy failed canonical serialization" };
    }
    if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
      return { ok: false, error: "Routing policy ML-DSA-87 signature verification failed" };
    }
    return { ok: true, payload: p, rootPubKey };
  }

  function verifyTagRebaseCmd(
    payload,
    sigBytes,
    {
      expectedClusterId,
      expectedRootPubHash,
      minRebaseEpoch = 0,
      nowMs = Date.now(),
      maxSkewMs = TAG_REBASE_CLOCK_SKEW_MS,
      allowExpired = false,
    } = {}
  ) {
    if (!isPlainObject(payload)) return { ok: false, error: "Malformed tag rebase command payload" };
    let sigArr;
    try {
      sigArr = toUint8Array(sigBytes);
    } catch {
      return { ok: false, error: "Invalid tag rebase signature bytes" };
    }
    if (typeof expectedClusterId !== "string" || !CLUSTER_ID_RE.test(expectedClusterId)) {
      return { ok: false, error: "Invalid expectedClusterId" };
    }
    if (typeof expectedRootPubHash !== "string" || !SHA512_HEX_RE.test(expectedRootPubHash.toLowerCase())) {
      return { ok: false, error: "Invalid expectedRootPubHash" };
    }
    if (!Number.isSafeInteger(minRebaseEpoch) || minRebaseEpoch < 0) {
      return { ok: false, error: "Invalid minRebaseEpoch" };
    }
    if (!Number.isSafeInteger(nowMs) || nowMs <= 0) return { ok: false, error: "Invalid verification timestamp" };
    if (!Number.isFinite(maxSkewMs) || maxSkewMs < 0) return { ok: false, error: "Invalid maxSkewMs" };

    const p = payload;
    if (!hasExactKeys(p, TAG_REBASE_PAYLOAD_KEYS)) {
      return { ok: false, error: "Tag rebase payload has unexpected or missing fields" };
    }
    if (p.v !== 1) return { ok: false, error: "Unsupported tag rebase version" };
    if (p.clusterId !== expectedClusterId) return { ok: false, error: "Tag rebase clusterId mismatch" };
    if (!isValidTag(p.targetTag) || !isValidTag(p.sourceTag) || p.targetTag === p.sourceTag) {
      return { ok: false, error: "Invalid targetTag or sourceTag" };
    }
    if (typeof p.sourceCodeHash !== "string" || !SHA256_HEX_RE.test(p.sourceCodeHash)) {
      return { ok: false, error: "Invalid sourceCodeHash" };
    }
    if (!Number.isSafeInteger(p.sourceCodeEpoch) || p.sourceCodeEpoch < 0) {
      return { ok: false, error: "Invalid sourceCodeEpoch" };
    }
    if (!Number.isSafeInteger(p.rebaseEpoch) || p.rebaseEpoch < 1) {
      return { ok: false, error: "Invalid rebaseEpoch" };
    }
    if (p.rebaseEpoch <= minRebaseEpoch) return { ok: false, error: "Tag rebase epoch replay rejected" };
    if (!Number.isSafeInteger(p.targetCodeEpoch) || p.targetCodeEpoch < 1) {
      return { ok: false, error: "Invalid targetCodeEpoch" };
    }
    if (typeof p.controllerNodeId !== "string" || !NODE_ID_RE.test(p.controllerNodeId)) {
      return { ok: false, error: "Invalid controllerNodeId" };
    }
    if (!Number.isSafeInteger(p.issuedAtMs) || p.issuedAtMs <= 0) {
      return { ok: false, error: "Invalid issuedAtMs" };
    }
    if (!Number.isSafeInteger(p.expiresAtMs) || p.expiresAtMs <= p.issuedAtMs) {
      return { ok: false, error: "Invalid expiresAtMs" };
    }
    if (p.expiresAtMs - p.issuedAtMs > TAG_REBASE_MAX_TTL_MS) {
      return { ok: false, error: "Tag rebase validity window exceeds maximum" };
    }
    const isExpired = nowMs > p.expiresAtMs + maxSkewMs;
    const isFuture = p.issuedAtMs > nowMs + maxSkewMs;
    if (!allowExpired) {
      if (isExpired) return { ok: false, error: "Tag rebase command expired" };
      if (isFuture) return { ok: false, error: "Tag rebase command timestamp is too far in the future" };
    }

    let rootPubKey;
    try {
      rootPubKey = base64UrlToBytes(p.rootPubKeyB64);
    } catch {
      return { ok: false, error: "Malformed tag rebase root public key encoding" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || sigArr.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 key or signature length" };
    }
    if (deriveClusterId(rootPubKey) !== expectedClusterId) {
      return { ok: false, error: "Tag rebase root public key does not derive expectedClusterId" };
    }
    const pinCheck = verifyRootPubHash(rootPubKey, expectedRootPubHash, "Tag rebase");
    if (!pinCheck.ok) return pinCheck;

    let signingInput;
    try {
      signingInput = concatParts(DOM_TAG_CODE_REBASE, utf8Enc.encode(jcsStringify(p)));
    } catch {
      return { ok: false, error: "Tag rebase payload failed canonical serialization" };
    }
    if (!mlDsaVerifySafe(sigArr, signingInput, rootPubKey)) {
      return { ok: false, error: "Tag rebase ML-DSA-87 signature verification failed" };
    }
    return { ok: true, payload: p, rootPubKey, signingInput, expired: Boolean(isExpired || isFuture) };
  }

  function verifyViewerKeyPolicy(
    policy,
    { expectedClusterId, currentEpoch = 0, requireStrictlyNewer = false } = {}
  ) {
    if (!isPlainObject(policy) || !isPlainObject(policy.payload) || typeof policy.sigB64 !== "string") {
      return { ok: false, error: "Malformed viewer key policy envelope" };
    }
    if (typeof expectedClusterId !== "string" || !CLUSTER_ID_RE.test(expectedClusterId)) {
      return { ok: false, error: "Invalid expectedClusterId" };
    }
    if (!Number.isSafeInteger(currentEpoch) || currentEpoch < 0) {
      return { ok: false, error: "Invalid currentEpoch" };
    }
    const p = policy.payload;
    const hasAccessField = Object.prototype.hasOwnProperty.call(p, "accessMode");
    const expectedKeys = hasAccessField
      ? VIEWER_KEY_POLICY_PAYLOAD_KEYS_WITH_ACCESS
      : VIEWER_KEY_POLICY_PAYLOAD_KEYS;
    if (!hasExactKeys(p, expectedKeys)) {
      return { ok: false, error: "Viewer key policy payload has unexpected or missing fields" };
    }
    if (hasAccessField && !VALID_VIEWER_ACCESS_MODES.includes(p.accessMode)) {
      return { ok: false, error: "Invalid viewer key policy accessMode" };
    }
    if (p.v !== 1) return { ok: false, error: "Unsupported viewer key policy version" };
    if (typeof p.clusterId !== "string" || !CLUSTER_ID_RE.test(p.clusterId)) {
      return { ok: false, error: "Invalid viewer key policy clusterId" };
    }
    if (p.clusterId !== expectedClusterId) return { ok: false, error: "Viewer key policy clusterId mismatch" };
    if (!Number.isSafeInteger(p.keyEpoch) || p.keyEpoch < 1) {
      return { ok: false, error: "Invalid viewer key policy keyEpoch" };
    }
    if (requireStrictlyNewer ? p.keyEpoch <= currentEpoch : p.keyEpoch < currentEpoch) {
      return { ok: false, error: "Viewer key policy epoch rollback rejected" };
    }
    if (typeof p.viewerKnockHash !== "string" || !SHA512_HEX_RE.test(p.viewerKnockHash)) {
      return { ok: false, error: "Invalid viewer key policy viewerKnockHash" };
    }
    if (!Number.isSafeInteger(p.updatedAt) || p.updatedAt <= 0) {
      return { ok: false, error: "Invalid viewer key policy updatedAt" };
    }

    let rootPubKey;
    let sigBytes;
    try {
      rootPubKey = base64UrlToBytes(p.rootPubKeyB64);
      sigBytes = base64UrlToBytes(policy.sigB64);
    } catch {
      return { ok: false, error: "Malformed viewer key policy key or signature encoding" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || sigBytes.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 key or signature length" };
    }
    if (deriveClusterId(rootPubKey) !== expectedClusterId) {
      return { ok: false, error: "Viewer key policy root public key does not derive expectedClusterId" };
    }

    let signingInput;
    try {
      signingInput = concatParts(DOM_VIEWER_KEY_POLICY, utf8Enc.encode(jcsStringify(p)));
    } catch {
      return { ok: false, error: "Viewer key policy failed canonical serialization" };
    }
    if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
      return { ok: false, error: "Viewer key policy ML-DSA-87 signature verification failed" };
    }
    return { ok: true, payload: p, rootPubKey, accessMode: hasAccessField ? p.accessMode : "secret" };
  }

  function verifyEnrollOpenProof(
    { rootPubKeyB64, enrollOpenSigB64 } = {},
    { expectedEnrollId, expectedEnrollKnockHash, expectedClusterId } = {}
  ) {
    if (typeof expectedEnrollId !== "string" || !ENROLL_ID_RE.test(expectedEnrollId)) {
      return { ok: false, error: "Invalid expectedEnrollId" };
    }
    if (typeof expectedEnrollKnockHash !== "string" || !SHA512_HEX_RE.test(expectedEnrollKnockHash)) {
      return { ok: false, error: "Invalid expectedEnrollKnockHash" };
    }
    if (typeof expectedClusterId !== "string" || !CLUSTER_ID_RE.test(expectedClusterId)) {
      return { ok: false, error: "Invalid expectedClusterId" };
    }
    if (typeof rootPubKeyB64 !== "string" || typeof enrollOpenSigB64 !== "string") {
      return { ok: false, error: "Missing enrollment open root key or signature" };
    }
    let rootPubKey;
    let sigBytes;
    try {
      rootPubKey = base64UrlToBytes(rootPubKeyB64);
      sigBytes = base64UrlToBytes(enrollOpenSigB64);
    } catch {
      return { ok: false, error: "Malformed enrollment open key or signature encoding" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || sigBytes.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 key or signature length" };
    }
    const derivedClusterId = deriveClusterId(rootPubKey);
    if (derivedClusterId !== expectedClusterId) {
      return {
        ok: false,
        error: "Enrollment open root public key does not derive expectedClusterId",
        derivedClusterId,
      };
    }
    const canonical = {
      clusterId: derivedClusterId,
      enrollId: expectedEnrollId,
      enrollKnockHash: expectedEnrollKnockHash,
      rootPubKeyB64,
    };
    let signingInput;
    try {
      signingInput = concatParts(DOM_ENROLL_OPEN, utf8Enc.encode(jcsStringify(canonical)));
    } catch {
      return { ok: false, error: "Enrollment open payload failed canonical serialization" };
    }
    if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
      return { ok: false, error: "Enrollment open ML-DSA-87 signature verification failed" };
    }
    return { ok: true, derivedClusterId, rootPubKey };
  }

  return {
    mlDsaVerifySafe,
    verifyNodeCertificate,
    verifyChallenge,
    verifyRevocationList,
    verifyRoutingPolicy,
    verifyTagRebaseCmd,
    verifyViewerKeyPolicy,
    verifyEnrollOpenProof,
  };
}
