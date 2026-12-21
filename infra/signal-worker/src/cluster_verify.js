// ============================================================================
// phx.page Signal Worker PQC Cluster Verification Module (Cloudflare Workers)
// ============================================================================
// Ultra-minimal verifier importing ONLY ml_dsa87 and sha512 from
// ./vendor/pqc_verify.min.mjs. Shares exact JCS, ID derivation, verification,
// and deterministic routing parity with public/cluster_crypto.js.

import { ml_dsa87, sha512 } from "./vendor/pqc_verify.min.mjs";

export const ML_DSA_87_PUB_BYTES = 2592;
export const ML_DSA_87_SIG_BYTES = 4627;

export const VALID_NODE_ROLES = Object.freeze(["control", "web", "db", "worker"]);
export const VALID_VARIANTS = Object.freeze(["blue", "green", "canary", "primary"]);
export const TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
export const BUILTIN_TAGS = Object.freeze(["blue", "green", "canary"]);
export const RESERVED_TAGS = Object.freeze(new Set(["primary", "all", "none", "default", "constructor", "prototype"]));
export const isValidTag = (t) => typeof t === "string" && TAG_RE.test(t) && !RESERVED_TAGS.has(t);
export const VALID_NODE_SLOTS = BUILTIN_TAGS;
export const VALID_ROUTING_MODES = Object.freeze(["blue-green", "ab-weighted", "manual-pin"]);

export const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;
export const NODE_ID_RE = /^[a-z2-7]{16}$/;
export const ENROLL_ID_RE = /^enr_[a-z2-7]{20}$/;
export const SHA512_HEX_RE = /^[0-9a-f]{128}$/;

const PURPOSE_RE = /^[A-Za-z0-9._-]{1,64}$/;
const NONCE_STR_RE = /^[A-Za-z0-9_-]{16,128}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const IPV4_STRICT_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

const DEFAULT_MAX_NOT_BEFORE_SKEW_MS = 300_000;
const DEFAULT_CHALLENGE_MAX_AGE_MS = 300_000;
const DEFAULT_CHALLENGE_FUTURE_SKEW_MS = 30_000;
const MAX_NODE_LABEL_LEN = 64;
const MAX_ALLOWED_PORTS = 64;
const MAX_REVOKED_NODE_IDS = 10_000;
const MAX_NODE_SLOTS = 32;

const utf8Enc = new TextEncoder();

// Domain separators (exact parity with public/cluster_crypto.js)
const DOM_CLUSTER_ID = utf8Enc.encode("phx-cluster-id-v1:");
const DOM_NODE_ID = utf8Enc.encode("phx-node-id-v1:");
const DOM_VIEWER_KNOCK = utf8Enc.encode("phx-cluster-knock-v1:");
const DOM_ENROLL_ID = utf8Enc.encode("phx-enroll-id-v1:");
const DOM_ENROLL_KNOCK = utf8Enc.encode("phx-enroll-knock-v1:");
const DOM_NODE_CERT = utf8Enc.encode("phx-node-cert-v1\0");
const DOM_CHALLENGE = utf8Enc.encode("phx-challenge-v1\0");
const DOM_REVLIST = utf8Enc.encode("phx-revlist-v1\0");
const DOM_ROUTE_POLICY = utf8Enc.encode("phx-route-policy-v1\0");
export const DOM_TAG_CODE_REBASE = utf8Enc.encode("phx.page/tag-code-rebase/v1\0");
const DOM_VIEWER_KEY_POLICY = utf8Enc.encode("phx-viewer-key-v1\0");
const DOM_ENROLL_OPEN = utf8Enc.encode("phx-cluster-enroll-open-v1\0");

const CERT_PAYLOAD_KEYS = Object.freeze([
  "allowedPorts",
  "clusterId",
  "expiresAt",
  "issuedAt",
  "label",
  "meshIp",
  "nodeId",
  "nodePubKeyB64",
  "notBefore",
  "revocationEpoch",
  "role",
  "rootPubKeyB64",
  "v",
  "variant",
]);

const REVLIST_PAYLOAD_KEYS = Object.freeze([
  "clusterId",
  "epoch",
  "revokedNodeIds",
  "rootPubKeyB64",
  "updatedAt",
  "v",
]);

const ROUTE_POLICY_PAYLOAD_KEYS = Object.freeze([
  "activeVariant",
  "clusterId",
  "mode",
  "pinnedNodeId",
  "policyEpoch",
  "rootPubKeyB64",
  "sticky",
  "updatedAt",
  "v",
  "weights",
]);

const ROUTE_POLICY_PAYLOAD_KEYS_WITH_SLOTS = Object.freeze([
  "activeVariant",
  "clusterId",
  "mode",
  "nodeSlots",
  "pinnedNodeId",
  "policyEpoch",
  "rootPubKeyB64",
  "sticky",
  "updatedAt",
  "v",
  "weights",
]);

const VIEWER_KEY_POLICY_PAYLOAD_KEYS = Object.freeze([
  "clusterId",
  "keyEpoch",
  "rootPubKeyB64",
  "updatedAt",
  "v",
  "viewerKnockHash",
]);

const TAG_REBASE_PAYLOAD_KEYS = Object.freeze([
  "clusterId",
  "controllerNodeId",
  "expiresAtMs",
  "issuedAtMs",
  "rebaseEpoch",
  "rootPubKeyB64",
  "sourceCodeEpoch",
  "sourceCodeHash",
  "sourceTag",
  "targetCodeEpoch",
  "targetTag",
  "v",
]);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const TAG_REBASE_MAX_TTL_MS = 600_000;
const TAG_REBASE_CLOCK_SKEW_MS = 120_000;

// ----------------------------------------------------------------------------
// Internal Helpers
// ----------------------------------------------------------------------------

function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function hasExactKeys(obj, sortedExpectedKeys) {
  if (!isPlainObject(obj)) return false;
  const keys = Object.keys(obj).sort();
  if (keys.length !== sortedExpectedKeys.length) return false;
  for (let i = 0; i < keys.length; i++) {
    if (keys[i] !== sortedExpectedKeys[i]) return false;
  }
  return true;
}

function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function isValidIpv4(ip) {
  if (typeof ip !== "string" || !IPV4_STRICT_RE.test(ip)) return false;
  const parts = ip.split(".");
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isValidLabel(label) {
  return (
    typeof label === "string" &&
    label.length >= 1 &&
    label.length <= MAX_NODE_LABEL_LEN &&
    !CONTROL_CHAR_RE.test(label)
  );
}

function validateAllowedPorts(ports) {
  if (!Array.isArray(ports) || ports.length > MAX_ALLOWED_PORTS) {
    return { ok: false, error: "Invalid allowedPorts array" };
  }
  const seen = new Set();
  for (const p of ports) {
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      return { ok: false, error: "Invalid port number in allowedPorts" };
    }
    if (seen.has(p)) {
      return { ok: false, error: "Duplicate port number in allowedPorts" };
    }
    seen.add(p);
  }
  return { ok: true };
}

function isValidActiveVariantOrTag(v) {
  return isValidTag(v) || v === "primary";
}

function validateWeights(weights) {
  if (!isPlainObject(weights)) {
    return { ok: false, error: "Routing weights must be a plain object" };
  }
  const entries = Object.entries(weights);
  if (entries.length === 0) {
    return { ok: false, error: "Routing weights must not be empty" };
  }
  if (entries.length > MAX_NODE_SLOTS) {
    return { ok: false, error: "Routing weights exceed maximum entry limit" };
  }
  let total = 0;
  for (const [variant, weight] of entries) {
    if (!isValidActiveVariantOrTag(variant)) {
      return { ok: false, error: "Routing weights contain an unsupported variant" };
    }
    if (!Number.isInteger(weight) || weight < 0 || weight > 100) {
      return { ok: false, error: "Routing weights must be integers from 0 to 100" };
    }
    total += weight;
  }
  if (total !== 100) {
    return { ok: false, error: "Routing weights must sum to 100" };
  }
  return { ok: true };
}

function validateNodeSlots(nodeSlots) {
  if (!isPlainObject(nodeSlots)) {
    return { ok: false, error: "Routing nodeSlots must be a plain object" };
  }
  const entries = Object.entries(nodeSlots);
  if (entries.length > MAX_NODE_SLOTS) {
    return { ok: false, error: "Routing nodeSlots exceeds maximum entry limit" };
  }
  for (const [nodeId, slot] of entries) {
    if (!NODE_ID_RE.test(nodeId)) {
      return { ok: false, error: "Routing nodeSlots contains an invalid nodeId" };
    }
    if (!isValidTag(slot)) {
      return { ok: false, error: "Routing nodeSlots contains an unsupported slot" };
    }
  }
  return { ok: true };
}

function mlDsaVerifySafe(sigBytes, msgBytes, pubBytes) {
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== ML_DSA_87_PUB_BYTES) {
    return false;
  }
  if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== ML_DSA_87_SIG_BYTES) {
    return false;
  }
  try {
    return ml_dsa87.verify(sigBytes, msgBytes, pubBytes) === true;
  } catch {
    return false;
  }
}

// ----------------------------------------------------------------------------
// RFC 8785 Canonical JSON (JCS) & Encoding Utilities
// ----------------------------------------------------------------------------

function jcsSerialize(value, ancestors) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("RFC 8785 JCS forbids NaN and Infinity");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (t === "object") {
    if (ancestors.has(value)) {
      throw new TypeError("RFC 8785 JCS forbids circular references");
    }
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        const parts = new Array(value.length);
        for (let i = 0; i < value.length; i++) {
          const item = value[i];
          parts[i] =
            item === undefined || typeof item === "function" || typeof item === "symbol"
              ? "null"
              : jcsSerialize(item, ancestors);
        }
        return `[${parts.join(",")}]`;
      }
      const keys = Object.keys(value)
        .filter((k) => {
          const v = value[k];
          return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
        })
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const parts = new Array(keys.length);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        parts[i] = `${JSON.stringify(k)}:${jcsSerialize(value[k], ancestors)}`;
      }
      return `{${parts.join(",")}}`;
    } finally {
      ancestors.delete(value);
    }
  }
  throw new TypeError(`Unsupported JCS value type (${t})`);
}

export function jcsStringify(value) {
  return jcsSerialize(value, new Set());
}

export function base32LowerEncode(bytes) {
  const arr = toUint8Array(bytes);
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    value = (value << 8) | arr[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  const arr = toUint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 8192) {
    bin += String.fromCharCode(...arr.subarray(i, i + 8192));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    throw new Error("Invalid base64url string");
  }
  if (str.length === 0) return new Uint8Array(0);
  let b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) b64 += "=";
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  if (bytesToBase64Url(out) !== str) {
    throw new Error("Non-canonical base64url string");
  }
  return out;
}

export function bytesToHex(bytes) {
  const arr = toUint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function constantTimeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  let diff = a.length ^ b.length;
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i++) {
    const av = i < a.length ? a[i] : 0;
    const bv = i < b.length ? b[i] : 0;
    diff |= av ^ bv;
  }
  return diff === 0;
}

export function sha512Hex(data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : toUint8Array(data);
  return bytesToHex(sha512(bytes));
}

// ----------------------------------------------------------------------------
// Deterministic ID & Knock Derivations
// ----------------------------------------------------------------------------

export function deriveClusterId(rootPubKeyBytes) {
  if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }
  const digest = sha512(concatBytes(DOM_CLUSTER_ID, rootPubKeyBytes));
  return base32LowerEncode(digest).slice(0, 26);
}

export function deriveNodeId(nodePubKeyBytes) {
  if (!(nodePubKeyBytes instanceof Uint8Array) || nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    throw new TypeError("Node public key must be a 2592-byte ML-DSA-87 Uint8Array");
  }
  const digest = sha512(concatBytes(DOM_NODE_ID, nodePubKeyBytes));
  return base32LowerEncode(digest).slice(0, 16);
}

export function deriveViewerKnockHash(viewerKey) {
  if (typeof viewerKey !== "string" || viewerKey.length < 16 || CONTROL_CHAR_RE.test(viewerKey)) {
    throw new Error("Invalid viewerKey");
  }
  const digest = sha512(concatBytes(DOM_VIEWER_KNOCK, utf8Enc.encode(viewerKey)));
  return bytesToHex(digest);
}

export function deriveEnrollmentIds(enrollSecret) {
  if (typeof enrollSecret !== "string" || enrollSecret.length < 16 || CONTROL_CHAR_RE.test(enrollSecret)) {
    throw new Error("Invalid enrollSecret");
  }
  const secretBytes = utf8Enc.encode(enrollSecret);
  const idDigest = sha512(concatBytes(DOM_ENROLL_ID, secretBytes));
  const knockDigest = sha512(concatBytes(DOM_ENROLL_KNOCK, secretBytes));
  return {
    enrollId: `enr_${base32LowerEncode(idDigest).slice(0, 20)}`,
    enrollKnockHash: bytesToHex(knockDigest),
  };
}

// ----------------------------------------------------------------------------
// ML-DSA-87 Verifiers
// ----------------------------------------------------------------------------

export function verifyNodeCertificate(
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
  if (!Number.isSafeInteger(now) || now <= 0) {
    return { ok: false, error: "Invalid verification timestamp" };
  }
  if (!Number.isSafeInteger(minEpoch) || minEpoch < 0) {
    return { ok: false, error: "Invalid minEpoch" };
  }
  if (!Number.isFinite(maxNotBeforeSkewMs) || maxNotBeforeSkewMs < 0) {
    return { ok: false, error: "Invalid maxNotBeforeSkewMs" };
  }

  const p = cert.payload;
  if (!hasExactKeys(p, CERT_PAYLOAD_KEYS)) {
    return { ok: false, error: "Certificate payload has unexpected or missing fields" };
  }
  if (p.v !== 1) {
    return { ok: false, error: "Unsupported certificate version" };
  }
  if (typeof p.clusterId !== "string" || !CLUSTER_ID_RE.test(p.clusterId)) {
    return { ok: false, error: "Invalid certificate clusterId" };
  }
  if (p.clusterId !== expectedClusterId) {
    return { ok: false, error: "Certificate clusterId mismatch" };
  }
  if (typeof p.nodeId !== "string" || !NODE_ID_RE.test(p.nodeId)) {
    return { ok: false, error: "Invalid certificate nodeId" };
  }
  if (!isValidLabel(p.label)) {
    return { ok: false, error: "Invalid certificate label" };
  }
  if (!VALID_NODE_ROLES.includes(p.role)) {
    return { ok: false, error: "Invalid certificate role" };
  }
  if (!VALID_VARIANTS.includes(p.variant)) {
    return { ok: false, error: "Invalid certificate variant" };
  }
  if (typeof p.meshIp !== "string" || (p.meshIp !== "" && !isValidIpv4(p.meshIp))) {
    return { ok: false, error: "Invalid certificate meshIp" };
  }
  const portsCheck = validateAllowedPorts(p.allowedPorts);
  if (!portsCheck.ok) {
    return { ok: false, error: portsCheck.error };
  }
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

  if (now > p.expiresAt) {
    return { ok: false, error: "Certificate expired" };
  }
  if (now + maxNotBeforeSkewMs < p.notBefore) {
    return { ok: false, error: "Certificate not yet valid" };
  }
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
    if (isRevoked) {
      return { ok: false, error: "Certificate nodeId is revoked" };
    }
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

  if (expectedRootPubHash !== null && expectedRootPubHash !== undefined) {
    if (typeof expectedRootPubHash !== "string" || !SHA512_HEX_RE.test(expectedRootPubHash.toLowerCase())) {
      return { ok: false, error: "Invalid expectedRootPubHash" };
    }
    const actualHashBytes = sha512(rootPubKey);
    const expectedHashBytes = hexToBytes(expectedRootPubHash.toLowerCase());
    if (!constantTimeEqualBytes(actualHashBytes, expectedHashBytes)) {
      return { ok: false, error: "Certificate root public key hash mismatch" };
    }
  }

  let signingInput;
  try {
    signingInput = concatBytes(DOM_NODE_CERT, utf8Enc.encode(jcsStringify(p)));
  } catch {
    return { ok: false, error: "Certificate payload failed canonical serialization" };
  }

  if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
    return { ok: false, error: "Certificate ML-DSA-87 signature verification failed" };
  }

  return { ok: true, payload: p, rootPubKey, nodePubKey };
}

export function verifyChallenge(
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
  if (typeof sigB64 !== "string") {
    return { ok: false, error: "Invalid challenge signature encoding" };
  }
  if (!(nodePubKeyBytes instanceof Uint8Array) || nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
    return { ok: false, error: "Invalid node public key" };
  }
  if (!Number.isSafeInteger(now) || now <= 0) {
    return { ok: false, error: "Invalid verification timestamp" };
  }
  if (!Number.isFinite(maxAgeMs) || maxAgeMs < 0) {
    return { ok: false, error: "Invalid maxAgeMs" };
  }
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
  if (!Number.isSafeInteger(ts) || ts <= 0) {
    return { ok: false, error: "Invalid challenge timestamp" };
  }

  if (deriveNodeId(nodePubKeyBytes) !== nodeId) {
    return { ok: false, error: "Challenge nodeId does not match node public key" };
  }
  if (now - ts > maxAgeMs) {
    return { ok: false, error: "Challenge expired" };
  }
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
  const signingInput = concatBytes(DOM_CHALLENGE, utf8Enc.encode(jcsStringify(canonical)));
  if (!mlDsaVerifySafe(sigBytes, signingInput, nodePubKeyBytes)) {
    return { ok: false, error: "Challenge ML-DSA-87 signature verification failed" };
  }
  return { ok: true };
}

export function verifyRevocationList(
  revList,
  { expectedClusterId, currentEpoch = 0, requireStrictlyNewer = false } = {}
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
  if (p.v !== 1) {
    return { ok: false, error: "Unsupported revocation list version" };
  }
  if (p.clusterId !== expectedClusterId) {
    return { ok: false, error: "Revocation list clusterId mismatch" };
  }
  if (!Number.isSafeInteger(p.epoch) || p.epoch < 0) {
    return { ok: false, error: "Invalid revocation list epoch" };
  }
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
    if (revokedSet.has(id)) {
      return { ok: false, error: "Duplicate nodeId in revocation list" };
    }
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

  let signingInput;
  try {
    signingInput = concatBytes(DOM_REVLIST, utf8Enc.encode(jcsStringify(p)));
  } catch {
    return { ok: false, error: "Revocation list failed canonical serialization" };
  }

  if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
    return { ok: false, error: "Revocation list ML-DSA-87 signature verification failed" };
  }

  return { ok: true, payload: p, rootPubKey, revokedSet };
}

export function verifyRoutingPolicy(
  policy,
  { expectedClusterId, currentEpoch = 0, requireStrictlyNewer = false } = {}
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
  if (p.nodeSlots !== undefined && p.nodeSlots !== null) {
    const slotsCheck = validateNodeSlots(p.nodeSlots);
    if (!slotsCheck.ok) {
      return { ok: false, error: slotsCheck.error };
    }
  }
  if (p.v !== 1) {
    return { ok: false, error: "Unsupported routing policy version" };
  }
  if (p.clusterId !== expectedClusterId) {
    return { ok: false, error: "Routing policy clusterId mismatch" };
  }
  if (!Number.isSafeInteger(p.policyEpoch) || p.policyEpoch < 0) {
    return { ok: false, error: "Invalid routing policyEpoch" };
  }
  if (requireStrictlyNewer ? p.policyEpoch <= currentEpoch : p.policyEpoch < currentEpoch) {
    return { ok: false, error: "Routing policy epoch rollback rejected" };
  }
  if (!VALID_ROUTING_MODES.includes(p.mode)) {
    return { ok: false, error: "Invalid routing policy mode" };
  }
  if (!isValidActiveVariantOrTag(p.activeVariant)) {
    return { ok: false, error: "Invalid routing policy activeVariant" };
  }
  const weightsCheck = validateWeights(p.weights);
  if (!weightsCheck.ok) {
    return { ok: false, error: weightsCheck.error };
  }
  if (typeof p.sticky !== "boolean") {
    return { ok: false, error: "Invalid routing policy sticky flag" };
  }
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
    signingInput = concatBytes(DOM_ROUTE_POLICY, utf8Enc.encode(jcsStringify(p)));
  } catch {
    return { ok: false, error: "Routing policy failed canonical serialization" };
  }

  if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
    return { ok: false, error: "Routing policy ML-DSA-87 signature verification failed" };
  }

  return { ok: true, payload: p, rootPubKey };
}

export function verifyTagRebaseCmd(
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
  if (!isPlainObject(payload)) {
    return { ok: false, error: "Malformed tag rebase command payload" };
  }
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
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0) {
    return { ok: false, error: "Invalid verification timestamp" };
  }
  if (!Number.isFinite(maxSkewMs) || maxSkewMs < 0) {
    return { ok: false, error: "Invalid maxSkewMs" };
  }

  const p = payload;
  if (!hasExactKeys(p, TAG_REBASE_PAYLOAD_KEYS)) {
    return { ok: false, error: "Tag rebase payload has unexpected or missing fields" };
  }
  if (p.v !== 1) {
    return { ok: false, error: "Unsupported tag rebase version" };
  }
  if (p.clusterId !== expectedClusterId) {
    return { ok: false, error: "Tag rebase clusterId mismatch" };
  }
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
  if (p.rebaseEpoch <= minRebaseEpoch) {
    return { ok: false, error: "Tag rebase epoch replay rejected" };
  }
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
    if (isExpired) {
      return { ok: false, error: "Tag rebase command expired" };
    }
    if (isFuture) {
      return { ok: false, error: "Tag rebase command timestamp is too far in the future" };
    }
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
  const actualHashBytes = sha512(rootPubKey);
  const expectedHashBytes = hexToBytes(expectedRootPubHash.toLowerCase());
  if (!constantTimeEqualBytes(actualHashBytes, expectedHashBytes)) {
    return { ok: false, error: "Tag rebase root public key hash mismatch" };
  }

  let signingInput;
  try {
    signingInput = concatBytes(DOM_TAG_CODE_REBASE, utf8Enc.encode(jcsStringify(p)));
  } catch {
    return { ok: false, error: "Tag rebase payload failed canonical serialization" };
  }
  if (!mlDsaVerifySafe(sigArr, signingInput, rootPubKey)) {
    return { ok: false, error: "Tag rebase ML-DSA-87 signature verification failed" };
  }
  return { ok: true, payload: p, rootPubKey, signingInput, expired: Boolean(isExpired || isFuture) };
}

export function verifyViewerKeyPolicy(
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
  if (!hasExactKeys(p, VIEWER_KEY_POLICY_PAYLOAD_KEYS)) {
    return { ok: false, error: "Viewer key policy payload has unexpected or missing fields" };
  }
  if (p.v !== 1) {
    return { ok: false, error: "Unsupported viewer key policy version" };
  }
  if (typeof p.clusterId !== "string" || !CLUSTER_ID_RE.test(p.clusterId)) {
    return { ok: false, error: "Invalid viewer key policy clusterId" };
  }
  if (p.clusterId !== expectedClusterId) {
    return { ok: false, error: "Viewer key policy clusterId mismatch" };
  }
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
    signingInput = concatBytes(DOM_VIEWER_KEY_POLICY, utf8Enc.encode(jcsStringify(p)));
  } catch {
    return { ok: false, error: "Viewer key policy failed canonical serialization" };
  }

  if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
    return { ok: false, error: "Viewer key policy ML-DSA-87 signature verification failed" };
  }

  return { ok: true, payload: p, rootPubKey };
}

export function verifyEnrollOpenProof(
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
    signingInput = concatBytes(DOM_ENROLL_OPEN, utf8Enc.encode(jcsStringify(canonical)));
  } catch {
    return { ok: false, error: "Enrollment open payload failed canonical serialization" };
  }
  if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
    return { ok: false, error: "Enrollment open ML-DSA-87 signature verification failed" };
  }
  return { ok: true, derivedClusterId, rootPubKey };
}

// ----------------------------------------------------------------------------
// Deterministic Traffic Router (exact parity with public/cluster_crypto.js)
// ----------------------------------------------------------------------------

function pickLeastLoadedNode(nodes, viewerSeedHex) {
  if (nodes.length === 0) return null;
  if (nodes.length === 1) return nodes[0];

  let minCount = Infinity;
  for (const n of nodes) {
    const c = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
    if (c < minCount) minCount = c;
  }

  let best = null;
  let bestTieHash = null;
  const seedStr = String(viewerSeedHex || "");

  for (const n of nodes) {
    const c = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
    if (c !== minCount) continue;
    const nodeIdStr = String(n.nodeId || "");
    const tieHash = sha512Hex(`${seedStr}${nodeIdStr}`);
    if (
      best === null ||
      tieHash < bestTieHash ||
      (tieHash === bestTieHash && nodeIdStr < String(best.nodeId || ""))
    ) {
      best = n;
      bestTieHash = tieHash;
    }
  }
  return best;
}

function generateEphemeralSeedHex() {
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const buf = new Uint8Array(16);
    globalThis.crypto.getRandomValues(buf);
    return bytesToHex(buf);
  }
  return sha512Hex(`${Date.now()}:${Math.random()}`).slice(0, 32);
}

export function getEffectiveNodeVariant(node, policy) {
  const p = isPlainObject(policy?.payload) ? policy.payload : policy;
  const slots = isPlainObject(p?.nodeSlots) ? p.nodeSlots : null;
  const nodeId = typeof node?.nodeId === "string" ? node.nodeId : "";
  if (slots && nodeId && Object.prototype.hasOwnProperty.call(slots, nodeId)) {
    const slot = slots[nodeId];
    if (isValidTag(slot)) {
      return slot;
    }
  }
  return typeof node?.variant === "string" && isValidActiveVariantOrTag(node.variant)
    ? node.variant
    : "primary";
}

export function selectRouteTarget(
  policy,
  healthyWebNodes,
  { viewerSeedHex = "", requestedVariant = null, maxViewersPerNode = null } = {}
) {
  if (!Array.isArray(healthyWebNodes) || healthyWebNodes.length === 0) {
    return null;
  }

  const enforceCap = Number.isInteger(maxViewersPerNode) && maxViewersPerNode > 0;
  const candidates = [];
  for (const n of healthyWebNodes) {
    if (!n || typeof n !== "object") continue;
    if (n.healthy === false) continue;
    if (n.role !== undefined && n.role !== "web") continue;
    if (enforceCap) {
      const vc = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
      if (vc >= maxViewersPerNode) continue;
    }
    candidates.push(n);
  }
  if (candidates.length === 0) return null;

  const p = isPlainObject(policy?.payload) ? policy.payload : policy;
  const seedStr = p?.sticky === false ? generateEphemeralSeedHex() : String(viewerSeedHex || "");

  const byVariant = new Map();
  for (const n of candidates) {
    const v = getEffectiveNodeVariant(n, p);
    let list = byVariant.get(v);
    if (!list) {
      list = [];
      byVariant.set(v, list);
    }
    list.push(n);
  }

  if (typeof requestedVariant === "string" && isValidActiveVariantOrTag(requestedVariant)) {
    const reqNodes = byVariant.get(requestedVariant);
    if (reqNodes && reqNodes.length > 0) {
      return pickLeastLoadedNode(reqNodes, seedStr);
    }
  }

  const mode = p?.mode;

  if (mode === "manual-pin") {
    if (typeof p.pinnedNodeId === "string") {
      const pinned = candidates.find((n) => n.nodeId === p.pinnedNodeId);
      if (pinned) return pinned;
    }
    return pickLeastLoadedNode(candidates, seedStr);
  }

  if (mode === "blue-green") {
    const active = isValidActiveVariantOrTag(p.activeVariant) ? p.activeVariant : "blue";
    const activeNodes = byVariant.get(active);
    if (activeNodes && activeNodes.length > 0) {
      return pickLeastLoadedNode(activeNodes, seedStr);
    }
    if (active === "blue" && byVariant.has("green")) {
      return pickLeastLoadedNode(byVariant.get("green"), seedStr);
    }
    if (active === "green" && byVariant.has("blue")) {
      return pickLeastLoadedNode(byVariant.get("blue"), seedStr);
    }
    return pickLeastLoadedNode(candidates, seedStr);
  }

  if (mode === "ab-weighted" && isPlainObject(p.weights)) {
    const healthyWeighted = [];
    let totalHealthyWeight = 0;
    const sortedVariants = Object.keys(p.weights).sort();
    for (const variant of sortedVariants) {
      const w = p.weights[variant];
      if (!Number.isInteger(w) || w <= 0) continue;
      const list = byVariant.get(variant);
      if (!list || list.length === 0) continue;
      healthyWeighted.push([variant, w, list]);
      totalHealthyWeight += w;
    }

    if (totalHealthyWeight > 0) {
      const clusterPart = typeof p.clusterId === "string" ? p.clusterId : "";
      const digest = sha512(utf8Enc.encode(`${clusterPart}${seedStr}`));
      const dv = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
      const bucket = dv.getUint32(0, false) % 100;
      const scaled = bucket * totalHealthyWeight;
      let cumulative = 0;
      for (const [, w, list] of healthyWeighted) {
        cumulative += w * 100;
        if (scaled < cumulative) {
          return pickLeastLoadedNode(list, seedStr);
        }
      }
      return pickLeastLoadedNode(healthyWeighted[healthyWeighted.length - 1][2], seedStr);
    }
  }

  return pickLeastLoadedNode(candidates, seedStr);
}
