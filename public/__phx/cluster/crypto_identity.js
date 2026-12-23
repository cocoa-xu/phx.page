// Browser cluster verifier instantiation, ML-DSA-87 identity/root keygen,
// hashing helpers, and HKDF-derived pair Erlang cookie / slot-env epoch MAC.
import {
  ml_dsa87,
  sha512,
  sha3_256,
  hkdf,
} from "../../vendor/pqc_core.min.mjs";
import {
  createClusterVerifier,
  toUint8Array,
  concatParts,
  utf8Enc,
} from "./core/verify_core.js";
import { randomBytes } from "./core/backup_codec.js";

export const ML_DSA_87_SEC_BYTES = 4896;

const DOM_ERL_DIST_COOKIE = utf8Enc.encode("phx-erl-dist-cookie-v1");
const DOM_SLOT_ENV_EPOCH_KEY = utf8Enc.encode("phx.page/cluster-slot-env-epoch/v1");
const MAX_SLOT_ENV_EPOCH = 1_000_000_000;

export function concatBytes(...parts) {
  return concatParts(...parts);
}

const browserVerifier = createClusterVerifier({
  ml_dsa87,
  sha512,
  randomBytes,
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
  verifyViewerHostAuth,
  verifyDbCharter,
  HA_PROTO_VERSION,
  VALID_DB_MODES,
  VALID_DB_ENGINES,
  VALID_DB_SYNC_POLICIES,
  VALID_DB_SYNC_DEGRADE,
  VALID_DB_ELIGIBLE_ROLES,
  VALID_EXTERNAL_AUTH_METHODS,
  DB_LEASE_MIN_TTL_MS,
  DB_LEASE_MAX_TTL_MS,
  DB_LEASE_DEFAULT_TTL_MS,
  DB_HANDOFF_TTL_MS,
  DB_LEASE_SAFETY_MARGIN_MS,
  PG_LSN_RE,
  PG_SYSTEM_ID_RE,
  isValidCharterDbName,
  isValidPgLsn,
  isValidSystemId,
  pgLsnToBigInt,
  compareTimelineLsn,
  isNodeEligibleForDbCharter,
  computeExternalTargetHash,
  verifyEnrollOpenProof,
  getEffectiveNodeVariant,
  selectRouteTarget,
  mlDsaVerifySafe,
} = browserVerifier;

export function sha512Bytes(data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : toUint8Array(data);
  return sha512(bytes);
}

export function sha3_256Bytes(data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : toUint8Array(data);
  return sha3_256(bytes);
}

export function sha3_256Hex(data) {
  return bytesToHex(sha3_256Bytes(data));
}

export function generateClusterRoot(now = Date.now()) {
  if (!Number.isSafeInteger(now) || now <= 0) {
    throw new TypeError("Invalid timestamp");
  }
  const kp = ml_dsa87.keygen();
  const clusterId = deriveClusterId(kp.publicKey);
  const rootPubKeyB64 = bytesToBase64Url(kp.publicKey);
  const rootSecretKeyB64 = bytesToBase64Url(kp.secretKey);
  const rootPubHash = sha512Hex(kp.publicKey);
  const viewerKey = bytesToBase64Url(randomBytes(32));
  const viewerKnockHash = deriveViewerKnockHash(viewerKey);
  return {
    clusterId,
    rootPubKeyB64,
    rootSecretKeyB64,
    rootPubHash,
    viewerKey,
    viewerKnockHash,
    createdAt: now,
  };
}

export function generateNodeIdentity(now = Date.now()) {
  if (!Number.isSafeInteger(now) || now <= 0) {
    throw new TypeError("Invalid timestamp");
  }
  const kp = ml_dsa87.keygen();
  const nodeId = deriveNodeId(kp.publicKey);
  return {
    nodeId,
    nodePubKeyB64: bytesToBase64Url(kp.publicKey),
    nodeSecretKeyB64: bytesToBase64Url(kp.secretKey),
    createdAt: now,
  };
}

export function generateEnrollmentSecret() {
  const enrollSecret = bytesToBase64Url(randomBytes(32));
  const { enrollId, enrollKnockHash } = deriveEnrollmentIds(enrollSecret);
  return { enrollSecret, enrollId, enrollKnockHash };
}

/**
 * Derive an ephemeral 256-bit per-pair Erlang Distribution cookie bound strictly
 * to an established PQC peer handshake (ML-KEM-1024 + P-384 + ML-DSA-87).
 * Both initiator and responder hold identical (i2rKey, r2iKey, clusterId) and
 * derive the exact same cookie without exposing any cluster root or node keys
 * to the guest Linux VM.
 */
export function derivePairErlangCookie(session) {
  if (
    !session ||
    !(session.i2rKey instanceof Uint8Array) ||
    !(session.r2iKey instanceof Uint8Array) ||
    session.i2rKey.length !== 32 ||
    session.r2iKey.length !== 32
  ) {
    throw new Error("derivePairErlangCookie requires 32-byte PQC session keys");
  }
  if (typeof session.clusterId !== "string" || !CLUSTER_ID_RE.test(session.clusterId)) {
    throw new Error("derivePairErlangCookie requires valid clusterId");
  }
  const ikm = concatBytes(session.i2rKey, session.r2iKey);
  const salt = utf8Enc.encode(session.clusterId);
  const derived = hkdf(sha512, ikm, salt, DOM_ERL_DIST_COOKIE, 32);
  try {
    return `c_${bytesToHex(derived)}`;
  } finally {
    ikm.fill(0);
    derived.fill(0);
  }
}

export function createSlotEnvEpochAuth({ clusterId, rootSecretKeyB64 }) {
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("createSlotEnvEpochAuth requires a valid clusterId");
  }
  if (typeof rootSecretKeyB64 !== "string" || !rootSecretKeyB64) {
    throw new Error("createSlotEnvEpochAuth requires rootSecretKeyB64");
  }
  const rootSecBytes = base64UrlToBytes(rootSecretKeyB64);
  if (rootSecBytes.length !== ML_DSA_87_SEC_BYTES) {
    rootSecBytes.fill(0);
    throw new Error("createSlotEnvEpochAuth requires a valid ML-DSA-87 root secret key");
  }
  let rawMacKey = null;
  try {
    rawMacKey = hkdf(sha512, rootSecBytes, utf8Enc.encode(clusterId), DOM_SLOT_ENV_EPOCH_KEY, 32);
  } finally {
    rootSecBytes.fill(0);
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    rawMacKey.fill(0);
    throw new Error("WebCrypto SubtleCrypto is required for slot env epoch MAC");
  }
  const hmacKeyPromise = subtle
    .importKey("raw", rawMacKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"])
    .finally(() => {
      rawMacKey.fill(0);
    });
  hmacKeyPromise.catch(() => {});

  function buildPayloadBytes(epoch) {
    return utf8Enc.encode(`phx.page/slot-env-epoch/v1|${clusterId}|${String(epoch)}`);
  }

  async function signSlotEnvEpoch(epoch) {
    if (!Number.isSafeInteger(epoch) || epoch < 0 || epoch > MAX_SLOT_ENV_EPOCH) {
      return "";
    }
    const key = await hmacKeyPromise;
    const sigBuf = await subtle.sign("HMAC", key, buildPayloadBytes(epoch));
    return bytesToBase64Url(new Uint8Array(sigBuf));
  }

  async function verifySlotEnvEpoch(epoch, tag) {
    if (!Number.isSafeInteger(epoch) || epoch < 0 || epoch > MAX_SLOT_ENV_EPOCH) {
      return false;
    }
    if (typeof tag !== "string" || tag.length === 0 || tag.length > 128) {
      return false;
    }
    let tagBytes;
    try {
      tagBytes = base64UrlToBytes(tag);
    } catch {
      return false;
    }
    if (tagBytes.length !== 32) return false;
    const key = await hmacKeyPromise;
    return await subtle.verify("HMAC", key, tagBytes, buildPayloadBytes(epoch));
  }

  return { signSlotEnvEpoch, verifySlotEnvEpoch };
}
