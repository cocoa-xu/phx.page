// ============================================================================
// phx.page Post-Quantum Cluster Cryptography & Protocol Core (CNSA 2.0)
// ============================================================================
// Pure ES module importing from ./vendor/pqc_core.min.mjs.
// Runs identically in modern browsers and Node.js (>= 18).
//
// Algorithms (zero classical-only signing or key exchange):
//   - Signatures & identity: FIPS 204 ML-DSA-87
//   - Key exchange: IETF CFRG MLKEM1024-P384 hybrid KEM
//   - Hashing & KDF: SHA-512, SHA3-256, HKDF-SHA-512, scrypt
//   - Authenticated encryption: AES-256-GCM

import {
  ml_dsa87,
  ml_kem1024_p384,
  sha512,
  sha3_256,
  hkdf,
  scrypt,
  gcm,
} from "./vendor/pqc_core.min.mjs";

// ----------------------------------------------------------------------------
// Protocol Constants & Strict Identifiers
// ----------------------------------------------------------------------------

export const ML_DSA_87_PUB_BYTES = 2592;
export const ML_DSA_87_SEC_BYTES = 4896;
export const ML_DSA_87_SIG_BYTES = 4627;
export const HYBRID_KEM_PUB_BYTES = 1665;
export const HYBRID_KEM_CT_BYTES = 1665;
export const HYBRID_KEM_SS_BYTES = 32;

export const PQC_PROTO_VERSION = "phx-pqc-v1";
export const CLUSTER_BACKUP_FORMAT = "phx.cluster.backup/1";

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
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const SHA512_HEX_RE = /^[0-9a-f]{128}$/;

const PURPOSE_RE = /^[A-Za-z0-9._-]{1,64}$/;
const NONCE_STR_RE = /^[A-Za-z0-9_-]{16,128}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const IPV4_STRICT_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;
const CLUSTER_BASE_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const SAS_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"; // Excludes 0, O, 1, I, L

const DEFAULT_CERT_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_MAX_NOT_BEFORE_SKEW_MS = 300_000;
const DEFAULT_CHALLENGE_MAX_AGE_MS = 300_000;
const DEFAULT_CHALLENGE_FUTURE_SKEW_MS = 30_000;
const DEFAULT_MAX_VIEWERS_PER_NODE = 10;
const MAX_NODE_LABEL_LEN = 64;
const MAX_ALLOWED_PORTS = 64;
const MAX_REVOKED_NODE_IDS = 10_000;
const MAX_NODE_SLOTS = 32;

const DEFAULT_SCRYPT_PARAMS = Object.freeze({ N: 1 << 15, r: 8, p: 1 });
const MIN_SCRYPT_N = 1 << 10;
const MAX_SCRYPT_N = 1 << 18;
const MAX_U64 = (1n << 64n) - 1n;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8", { fatal: true });

// Domain separators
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
const DOM_PQC_TH1 = utf8Enc.encode("phx-pqc-th1-v1\0");
const DOM_PQC_TH2 = utf8Enc.encode("phx-pqc-th2-v1\0");
const DOM_PQC_PSK = utf8Enc.encode("phx-psk-v1:");
const DOM_PQC_SAS = utf8Enc.encode("phx-pqc-sas-v1\0");
const DOM_PQC_FRAME = utf8Enc.encode("phx-pqc-frame-v1\0");
const DOM_ERL_DIST_COOKIE = utf8Enc.encode("phx-erl-dist-cookie-v1");
const DOM_SLOT_ENV_EPOCH_KEY = utf8Enc.encode("phx.page/cluster-slot-env-epoch/v1");
const DOM_BACKUP_AAD = utf8Enc.encode("phx.cluster.backup/1\0");
const MAX_SLOT_ENV_EPOCH = 1_000_000_000;

const DIR_PREFIX_I2R = new Uint8Array([0x69, 0x32, 0x72, 0x00]); // "i2r\0"
const DIR_PREFIX_R2I = new Uint8Array([0x72, 0x32, 0x69, 0x00]); // "r2i\0"
const DIR_BYTES_I2R = utf8Enc.encode("i2r");
const DIR_BYTES_R2I = utf8Enc.encode("r2i");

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

export function concatBytes(...parts) {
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

export function randomBytes(length) {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError("Random byte length must be a non-negative integer");
  }
  const out = new Uint8Array(length);
  if (length > 0) {
    globalThis.crypto.getRandomValues(out);
  }
  return out;
}

export function sha512Bytes(data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : toUint8Array(data);
  return sha512(bytes);
}

export function sha512Hex(data) {
  return bytesToHex(sha512Bytes(data));
}

export function sha3_256Bytes(data) {
  const bytes = typeof data === "string" ? utf8Enc.encode(data) : toUint8Array(data);
  return sha3_256(bytes);
}

export function sha3_256Hex(data) {
  return bytesToHex(sha3_256Bytes(data));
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
  const normalized = {};
  for (const [nodeId, slot] of entries) {
    if (!NODE_ID_RE.test(nodeId)) {
      return { ok: false, error: "Routing nodeSlots contains an invalid nodeId" };
    }
    if (!isValidTag(slot)) {
      return { ok: false, error: "Routing nodeSlots contains an unsupported slot" };
    }
    normalized[nodeId] = slot;
  }
  return { ok: true, normalized, count: entries.length };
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

function resolveNow(nowOpt) {
  const val = typeof nowOpt === "function" ? nowOpt() : nowOpt;
  if (val === undefined || val === null) return Date.now();
  return val;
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

// ----------------------------------------------------------------------------
// Deterministic Cluster / Node / Viewer / Enrollment Derivations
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

  // Zero expiry grace period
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

  let canonical;
  try {
    canonical = buildChallengeCanonical({ purpose, clusterId, nodeId, nonce, ts });
  } catch (err) {
    return { ok: false, error: err?.message || "Invalid challenge parameters" };
  }

  if (deriveNodeId(nodePubKeyBytes) !== canonical.nodeId) {
    return { ok: false, error: "Challenge nodeId does not match node public key" };
  }
  if (now - canonical.ts > maxAgeMs) {
    return { ok: false, error: "Challenge expired" };
  }
  if (canonical.ts - now > maxFutureSkewMs) {
    return { ok: false, error: "Challenge timestamp is too far in the future" };
  }

  let sigBytes;
  try {
    sigBytes = base64UrlToBytes(sigB64);
  } catch {
    return { ok: false, error: "Malformed challenge signature base64url" };
  }

  const signingInput = concatBytes(DOM_CHALLENGE, utf8Enc.encode(jcsStringify(canonical)));
  if (!mlDsaVerifySafe(sigBytes, signingInput, nodePubKeyBytes)) {
    return { ok: false, error: "Challenge ML-DSA-87 signature verification failed" };
  }
  return { ok: true };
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

export function verifyRevocationList(
  revList,
  { expectedClusterId, expectedRootPubHash = null, currentEpoch = 0, requireStrictlyNewer = false } = {}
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
  if (expectedRootPubHash !== null && expectedRootPubHash !== undefined) {
    if (typeof expectedRootPubHash !== "string" || !SHA512_HEX_RE.test(expectedRootPubHash.toLowerCase())) {
      return { ok: false, error: "Invalid expectedRootPubHash" };
    }
    const actualHashBytes = sha512(rootPubKey);
    const expectedHashBytes = hexToBytes(expectedRootPubHash.toLowerCase());
    if (!constantTimeEqualBytes(actualHashBytes, expectedHashBytes)) {
      return { ok: false, error: "Revocation list root public key hash mismatch" };
    }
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

// ----------------------------------------------------------------------------
// ML-DSA-87 Signed Monotonic Viewer Key Policies
// ----------------------------------------------------------------------------

export function signViewerKeyPolicy(
  rootSecretKeyBytes,
  rootPubKeyBytes,
  { clusterId, keyEpoch = 1, viewerKnockHash, updatedAt = Date.now() } = {}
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
  if (!Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error("Invalid viewer key policy updatedAt");
  }

  const payload = {
    v: 1,
    clusterId: derivedClusterId,
    rootPubKeyB64: bytesToBase64Url(rootPubKeyBytes),
    keyEpoch,
    viewerKnockHash: viewerKnockHash.toLowerCase(),
    updatedAt,
  };

  const signingInput = concatBytes(DOM_VIEWER_KEY_POLICY, utf8Enc.encode(jcsStringify(payload)));
  const sigBytes = ml_dsa87.sign(signingInput, rootSecretKeyBytes);
  return { payload, sigB64: bytesToBase64Url(sigBytes) };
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
// ML-DSA-87 Signed Routing Policy & Deterministic Traffic Router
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
  if (Object.prototype.hasOwnProperty.call(p, "nodeSlots")) {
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

function pickRandomBucket100(randomFn = null) {
  if (typeof randomFn === "function") {
    const r = Number(randomFn());
    if (Number.isFinite(r) && r >= 0 && r < 1) {
      return Math.floor(r * 100);
    }
  }
  const buf = randomBytes(4);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return dv.getUint32(0, false) % 100;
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
  {
    viewerSeedHex = "",
    requestedVariant = null,
    maxViewersPerNode = DEFAULT_MAX_VIEWERS_PER_NODE,
    randomFn = null,
  } = {}
) {
  if (!Array.isArray(healthyWebNodes) || healthyWebNodes.length === 0) {
    return null;
  }

  const cap =
    Number.isFinite(maxViewersPerNode) && maxViewersPerNode > 0
      ? maxViewersPerNode
      : DEFAULT_MAX_VIEWERS_PER_NODE;

  const candidates = [];
  for (const n of healthyWebNodes) {
    if (!n || typeof n !== "object") continue;
    if (n.healthy === false) continue;
    if (n.role !== undefined && n.role !== "web") continue;
    const vc = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
    if (vc >= cap) continue;
    candidates.push(n);
  }
  if (candidates.length === 0) return null;

  const p = isPlainObject(policy?.payload) ? policy.payload : policy;
  const isSticky = p?.sticky !== false;
  const seedStr = isSticky ? String(viewerSeedHex || "") : bytesToHex(randomBytes(16));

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

  // 1. Explicit ?variant= override if valid and healthy
  if (typeof requestedVariant === "string" && isValidActiveVariantOrTag(requestedVariant)) {
    const reqNodes = byVariant.get(requestedVariant);
    if (reqNodes && reqNodes.length > 0) {
      return pickLeastLoadedNode(reqNodes, seedStr);
    }
  }

  const mode = p?.mode;

  // 2. Manual pin (falls back to any healthy web node if pinned node is offline)
  if (mode === "manual-pin") {
    if (typeof p.pinnedNodeId === "string") {
      const pinned = candidates.find((n) => n.nodeId === p.pinnedNodeId);
      if (pinned) return pinned;
    }
    return pickLeastLoadedNode(candidates, seedStr);
  }

  // 3. Blue-Green routing with automatic failover to another healthy variant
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

  // 4. A/B weighted routing with sticky hash or non-sticky random buckets and live re-normalization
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
      let bucket;
      if (isSticky) {
        const clusterPart = typeof p.clusterId === "string" ? p.clusterId : "";
        const digest = sha512(utf8Enc.encode(`${clusterPart}${seedStr}`));
        const dv = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
        bucket = dv.getUint32(0, false) % 100; // 0..99
      } else {
        bucket = pickRandomBucket100(randomFn);
      }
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

  // 5. Resilient fallback across all healthy web nodes
  return pickLeastLoadedNode(candidates, seedStr);
}

// ----------------------------------------------------------------------------
// P2P Mutual PQC Handshake (MLKEM1024-P384 + ML-DSA-87) & AES-256-GCM Channel
// ----------------------------------------------------------------------------

export function computeSasCode(transcriptBytes) {
  const bytes = toUint8Array(transcriptBytes);
  const digest = sha512(concatBytes(DOM_PQC_SAS, bytes));
  const dv = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  let chars = "";
  for (let i = 0; i < 6; i++) {
    const idx = dv.getUint32(i * 4, false) % SAS_ALPHABET.length;
    chars += SAS_ALPHABET[idx];
  }
  return `${chars.slice(0, 3)}-${chars.slice(3, 6)}`;
}

function buildFrameNonce(dirPrefix4, seqBigInt) {
  const nonce = new Uint8Array(12);
  nonce.set(dirPrefix4, 0);
  new DataView(nonce.buffer).setBigUint64(4, seqBigInt, false);
  return nonce;
}

function buildFrameAad(clusterIdBytes, dirBytes, seqBigInt) {
  const seqBytes = new Uint8Array(8);
  new DataView(seqBytes.buffer).setBigUint64(0, seqBigInt, false);
  return concatBytes(DOM_PQC_FRAME, clusterIdBytes, dirBytes, seqBytes);
}

export class PqcAeadChannel {
  constructor({ clusterId, txKey, rxKey, txDir = "i2r", rxDir = "r2i" }) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Invalid clusterId for PqcAeadChannel");
    }
    if (!(txKey instanceof Uint8Array) || txKey.length !== 32) {
      throw new TypeError("PqcAeadChannel txKey must be a 32-byte Uint8Array");
    }
    if (!(rxKey instanceof Uint8Array) || rxKey.length !== 32) {
      throw new TypeError("PqcAeadChannel rxKey must be a 32-byte Uint8Array");
    }
    if ((txDir !== "i2r" && txDir !== "r2i") || (rxDir !== "i2r" && rxDir !== "r2i") || txDir === rxDir) {
      throw new Error("Invalid PqcAeadChannel directions");
    }

    this.clusterId = clusterId;
    this._clusterIdBytes = utf8Enc.encode(clusterId);
    this._txKey = new Uint8Array(txKey);
    this._rxKey = new Uint8Array(rxKey);
    this._txDir = txDir;
    this._rxDir = rxDir;
    this._txPrefix = txDir === "i2r" ? DIR_PREFIX_I2R : DIR_PREFIX_R2I;
    this._rxPrefix = rxDir === "i2r" ? DIR_PREFIX_I2R : DIR_PREFIX_R2I;
    this._txDirBytes = txDir === "i2r" ? DIR_BYTES_I2R : DIR_BYTES_R2I;
    this._rxDirBytes = rxDir === "i2r" ? DIR_BYTES_I2R : DIR_BYTES_R2I;
    this._txSeq = 0n;
    this._rxSeq = 0n;
    this._closed = false;
  }

  get txSeq() {
    return this._txSeq;
  }

  get rxSeq() {
    return this._rxSeq;
  }

  get closed() {
    return this._closed;
  }

  encrypt(plaintext) {
    if (this._closed) {
      throw new Error("PqcAeadChannel is closed");
    }
    const ptBytes = typeof plaintext === "string" ? utf8Enc.encode(plaintext) : toUint8Array(plaintext);
    const nextSeq = this._txSeq + 1n;
    if (nextSeq > MAX_U64) {
      throw new RangeError("PqcAeadChannel sequence counter exhausted");
    }

    const nonce = buildFrameNonce(this._txPrefix, nextSeq);
    const aad = buildFrameAad(this._clusterIdBytes, this._txDirBytes, nextSeq);
    const ct = gcm(this._txKey, nonce, aad).encrypt(ptBytes);

    this._txSeq = nextSeq;
    const frame = new Uint8Array(8 + ct.length);
    new DataView(frame.buffer).setBigUint64(0, nextSeq, false);
    frame.set(ct, 8);
    return frame;
  }

  decrypt(frameData) {
    if (this._closed) {
      throw new Error("PqcAeadChannel is closed");
    }
    const frame = toUint8Array(frameData);
    if (frame.byteLength < 24) {
      throw new Error("Truncated PQC AEAD frame");
    }
    const seq = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getBigUint64(0, false);
    const expectedSeq = this._rxSeq + 1n;
    if (seq === 0n || seq <= this._rxSeq) {
      throw new Error("Replayed PQC AEAD frame sequence");
    }
    if (seq !== expectedSeq) {
      throw new Error("Out-of-order PQC AEAD frame sequence");
    }

    const nonce = buildFrameNonce(this._rxPrefix, seq);
    const aad = buildFrameAad(this._clusterIdBytes, this._rxDirBytes, seq);
    const ct = frame.subarray(8);
    let pt;
    try {
      pt = gcm(this._rxKey, nonce, aad).decrypt(ct);
    } catch {
      throw new Error("PQC AEAD frame authentication failed");
    }

    this._rxSeq = seq;
    return pt;
  }

  encryptJson(obj) {
    return this.encrypt(utf8Enc.encode(JSON.stringify(obj)));
  }

  decryptJson(frameData) {
    const pt = this.decrypt(frameData);
    return JSON.parse(utf8Dec.decode(pt));
  }

  destroy() {
    if (this._closed) return;
    this._closed = true;
    this._txKey.fill(0);
    this._rxKey.fill(0);
  }
}

function normalizePskBytes(pskBytes, enrollSecret) {
  if (pskBytes !== undefined && pskBytes !== null) {
    const bytes = toUint8Array(pskBytes);
    if (bytes.length < 16) {
      throw new Error("Handshake PSK must be at least 16 bytes");
    }
    return new Uint8Array(bytes);
  }
  if (enrollSecret !== undefined && enrollSecret !== null) {
    if (typeof enrollSecret !== "string" || enrollSecret.length < 16) {
      throw new Error("Handshake enrollSecret must be at least 16 characters");
    }
    return utf8Enc.encode(enrollSecret);
  }
  return null;
}

function computePskCommitB64(pskBytes, nonceIBytes, nonceRBytes) {
  const digest = sha512(concatBytes(DOM_PQC_PSK, pskBytes, nonceIBytes, nonceRBytes));
  return bytesToBase64Url(digest);
}

function computeTranscriptHashes(th1Object) {
  const th1 = sha512(concatBytes(DOM_PQC_TH1, utf8Enc.encode(jcsStringify(th1Object))));
  const th2 = sha512(concatBytes(DOM_PQC_TH2, th1));
  return { th1, th2 };
}

function derivePqcSessionMaterial(sharedSecret, pskBytes, th2, clusterId) {
  const ikm = pskBytes ? concatBytes(sharedSecret, pskBytes) : sharedSecret;
  const info = utf8Enc.encode(`phx-pqc-session-v1${clusterId}`);
  const material = hkdf(sha512, ikm, th2, info, 64);
  const i2rKey = material.slice(0, 32);
  const r2iKey = material.slice(32, 64);
  const sasCode = computeSasCode(th2);
  material.fill(0);
  return { i2rKey, r2iKey, sasCode };
}

export class PqcHandshakeInitiator {
  constructor({
    clusterId,
    nodeSecretKeyBytes,
    nodePubKeyBytes = null,
    cert = null,
    mode = "peer",
    pskBytes = null,
    enrollSecret = null,
    expectedRootPubHash = null,
    requestedRole = null,
    requestedVariant = null,
    requestedLabel = null,
    minEpoch = 0,
    revokedNodeIds = null,
    maxNotBeforeSkewMs = DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
    requireControlRoleForEnroll = true,
    now = null,
  } = {}) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Invalid handshake clusterId");
    }
    if (mode !== "peer" && mode !== "enroll") {
      throw new Error("Invalid handshake mode");
    }
    if (!(nodeSecretKeyBytes instanceof Uint8Array) || nodeSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
      throw new TypeError("Initiator nodeSecretKeyBytes must be a 4896-byte ML-DSA-87 Uint8Array");
    }

    this.clusterId = clusterId;
    this.mode = mode;
    this._nodeSecretKey = nodeSecretKeyBytes;
    this._minEpoch = minEpoch;
    this._revokedNodeIds = revokedNodeIds;
    this._expectedRootPubHash =
      expectedRootPubHash !== null && expectedRootPubHash !== undefined
        ? String(expectedRootPubHash).toLowerCase()
        : null;
    this._maxNotBeforeSkewMs = maxNotBeforeSkewMs;
    this._requireControlRoleForEnroll = requireControlRoleForEnroll !== false;
    this._now = now;
    this._state = "init";
    this._kemKp = null;
    this._nonceIBytes = null;
    this._helloMsg = null;

    if (mode === "peer") {
      if (!isPlainObject(cert) || !isPlainObject(cert.payload)) {
        throw new Error("Peer handshake initiator requires a signed node certificate");
      }
      if (cert.payload.clusterId !== clusterId) {
        throw new Error("Initiator certificate clusterId mismatch");
      }
      this._cert = cert;
      this._pskBytes = normalizePskBytes(pskBytes, enrollSecret);
      this._expectedRootPubHash =
        expectedRootPubHash !== null && expectedRootPubHash !== undefined
          ? String(expectedRootPubHash).toLowerCase()
          : null;
      this._enrollPayload = null;
    } else {
      if (!(nodePubKeyBytes instanceof Uint8Array) || nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
        throw new TypeError("Enrollment initiator requires 2592-byte nodePubKeyBytes");
      }
      if (!VALID_NODE_ROLES.includes(requestedRole)) {
        throw new Error("Enrollment initiator requires a valid requestedRole");
      }
      if (!isValidLabel(requestedLabel)) {
        throw new Error("Enrollment initiator requires a valid requestedLabel");
      }
      if (requestedVariant !== null && requestedVariant !== undefined && !VALID_VARIANTS.includes(requestedVariant)) {
        throw new Error("Enrollment initiator received an invalid requestedVariant");
      }
      const psk = normalizePskBytes(pskBytes, enrollSecret);
      if (!psk) {
        throw new Error("Enrollment initiator requires pskBytes or enrollSecret");
      }
      if (typeof expectedRootPubHash !== "string" || !SHA512_HEX_RE.test(expectedRootPubHash.toLowerCase())) {
        throw new Error("Enrollment initiator requires a valid 128-hex expectedRootPubHash");
      }
      this._cert = null;
      this._pskBytes = psk;
      this._expectedRootPubHash = expectedRootPubHash.toLowerCase();
      this._enrollPayload = {
        nodePubKeyB64: bytesToBase64Url(nodePubKeyBytes),
        requestedRole,
        requestedLabel,
        ...(requestedVariant ? { requestedVariant } : {}),
      };
    }
  }

  createHello() {
    if (this._state !== "init") {
      throw new Error("Handshake hello already created");
    }
    this._kemKp = ml_kem1024_p384.keygen();
    this._nonceIBytes = randomBytes(32);
    const nonceI = bytesToBase64Url(this._nonceIBytes);
    const kemPkB64 = bytesToBase64Url(this._kemKp.publicKey);

    if (this.mode === "peer") {
      this._helloMsg = {
        t: "pqc_hello",
        proto: PQC_PROTO_VERSION,
        mode: "peer",
        clusterId: this.clusterId,
        nonceI,
        kemPkB64,
        certI: this._cert,
      };
    } else {
      this._helloMsg = {
        t: "pqc_hello",
        proto: PQC_PROTO_VERSION,
        mode: "enroll",
        clusterId: this.clusterId,
        nonceI,
        kemPkB64,
        ...this._enrollPayload,
      };
    }

    this._state = "hello_sent";
    return this._helloMsg;
  }

  start() {
    return this.createHello();
  }

  handleHelloAck(msg2) {
    if (this._state !== "hello_sent") {
      throw new Error("Handshake initiator is not awaiting pqc_hello_ack");
    }
    if (!isPlainObject(msg2) || msg2.t !== "pqc_hello_ack") {
      this._state = "failed";
      throw new Error("Expected pqc_hello_ack message");
    }
    if (typeof msg2.nonceR !== "string" || typeof msg2.kemCtB64 !== "string" || typeof msg2.sigR !== "string") {
      this._state = "failed";
      throw new Error("Malformed pqc_hello_ack fields");
    }

    let nonceRBytes;
    let kemCtBytes;
    let sigRBytes;
    try {
      nonceRBytes = base64UrlToBytes(msg2.nonceR);
      kemCtBytes = base64UrlToBytes(msg2.kemCtB64);
      sigRBytes = base64UrlToBytes(msg2.sigR);
    } catch {
      this._state = "failed";
      throw new Error("Invalid base64url field in pqc_hello_ack");
    }

    if (nonceRBytes.length !== 32) {
      this._state = "failed";
      throw new Error("Invalid responder nonce length");
    }
    if (kemCtBytes.length !== HYBRID_KEM_CT_BYTES) {
      this._state = "failed";
      throw new Error("Invalid MLKEM1024-P384 ciphertext length");
    }
    if (sigRBytes.length !== ML_DSA_87_SIG_BYTES) {
      this._state = "failed";
      throw new Error("Invalid responder ML-DSA-87 signature length");
    }

    const certRes = verifyNodeCertificate(msg2.certR, {
      expectedClusterId: this.clusterId,
      now: resolveNow(this._now),
      minEpoch: this._minEpoch,
      revokedNodeIds: this._revokedNodeIds,
      maxNotBeforeSkewMs: this._maxNotBeforeSkewMs,
      expectedRootPubHash: this._expectedRootPubHash,
    });
    if (!certRes.ok) {
      this._state = "failed";
      throw new Error(`Responder certificate rejected (${certRes.error})`);
    }
    if (this.mode === "enroll" && this._requireControlRoleForEnroll && certRes.payload.role !== "control") {
      this._state = "failed";
      throw new Error("Enrollment responder must hold a control role certificate");
    }

    const th1Input =
      this.mode === "peer"
        ? {
            proto: PQC_PROTO_VERSION,
            mode: "peer",
            clusterId: this.clusterId,
            nonceI: this._helloMsg.nonceI,
            nonceR: msg2.nonceR,
            kemPkB64: this._helloMsg.kemPkB64,
            kemCtB64: msg2.kemCtB64,
            certI: this._cert,
            certR: msg2.certR,
            ...(this._pskBytes
              ? { pskCommitB64: computePskCommitB64(this._pskBytes, this._nonceIBytes, nonceRBytes) }
              : {}),
          }
        : {
            proto: PQC_PROTO_VERSION,
            mode: "enroll",
            clusterId: this.clusterId,
            nonceI: this._helloMsg.nonceI,
            nonceR: msg2.nonceR,
            kemPkB64: this._helloMsg.kemPkB64,
            kemCtB64: msg2.kemCtB64,
            ...this._enrollPayload,
            certR: msg2.certR,
            pskCommitB64: computePskCommitB64(this._pskBytes, this._nonceIBytes, nonceRBytes),
          };

    const { th1, th2 } = computeTranscriptHashes(th1Input);

    if (!mlDsaVerifySafe(sigRBytes, th1, certRes.nodePubKey)) {
      this._state = "failed";
      throw new Error("Responder handshake signature verification failed");
    }

    let sharedSecret;
    try {
      sharedSecret = ml_kem1024_p384.decapsulate(kemCtBytes, this._kemKp.secretKey);
    } catch {
      this._state = "failed";
      throw new Error("MLKEM1024-P384 decapsulation failed");
    }

    const sigIBytes = ml_dsa87.sign(th2, this._nodeSecretKey);
    const { i2rKey, r2iKey, sasCode } = derivePqcSessionMaterial(
      sharedSecret,
      this._pskBytes,
      th2,
      this.clusterId
    );

    sharedSecret.fill(0);
    this._kemKp.secretKey.fill(0);
    if (this._pskBytes) this._pskBytes.fill(0);
    this._state = "established";

    const channel = new PqcAeadChannel({
      clusterId: this.clusterId,
      txKey: i2rKey,
      rxKey: r2iKey,
      txDir: "i2r",
      rxDir: "r2i",
    });

    return {
      message: {
        t: "pqc_finish",
        sigI: bytesToBase64Url(sigIBytes),
      },
      session: {
        clusterId: this.clusterId,
        mode: this.mode,
        role: "initiator",
        peerNodeId: certRes.payload.nodeId,
        peerNodePubKey: certRes.nodePubKey,
        peerCert: certRes.payload,
        peerRootPubHash: sha512Hex(certRes.rootPubKey),
        sasCode,
        transcriptHashHex: bytesToHex(th2),
        i2rKey,
        r2iKey,
        txKey: i2rKey,
        rxKey: r2iKey,
        channel,
      },
    };
  }
}

export class PqcHandshakeResponder {
  constructor({
    clusterId,
    nodeSecretKeyBytes,
    cert,
    mode = "peer",
    pskBytes = null,
    enrollSecret = null,
    minEpoch = 0,
    revokedNodeIds = null,
    expectedRootPubHash = null,
    maxNotBeforeSkewMs = DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
    now = null,
  } = {}) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Invalid handshake clusterId");
    }
    if (mode !== "peer" && mode !== "enroll") {
      throw new Error("Invalid handshake mode");
    }
    if (!(nodeSecretKeyBytes instanceof Uint8Array) || nodeSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
      throw new TypeError("Responder nodeSecretKeyBytes must be a 4896-byte ML-DSA-87 Uint8Array");
    }
    if (!isPlainObject(cert) || !isPlainObject(cert.payload)) {
      throw new Error("Handshake responder requires a signed node certificate");
    }
    if (cert.payload.clusterId !== clusterId) {
      throw new Error("Responder certificate clusterId mismatch");
    }

    const psk = normalizePskBytes(pskBytes, enrollSecret);
    if (mode === "enroll" && !psk) {
      throw new Error("Enrollment responder requires pskBytes or enrollSecret");
    }

    this.clusterId = clusterId;
    this.mode = mode;
    this._nodeSecretKey = nodeSecretKeyBytes;
    this._cert = cert;
    this._pskBytes = psk;
    this._minEpoch = minEpoch;
    this._revokedNodeIds = revokedNodeIds;
    this._expectedRootPubHash =
      expectedRootPubHash !== null && expectedRootPubHash !== undefined
        ? String(expectedRootPubHash).toLowerCase()
        : null;
    this._maxNotBeforeSkewMs = maxNotBeforeSkewMs;
    this._now = now;
    this._state = "init";
    this._th2 = null;
    this._sharedSecret = null;
    this._peerNodePubKey = null;
    this._peerNodeId = null;
    this._peerCert = null;
    this._enrollRequest = null;
  }

  handleHello(msg1) {
    if (this._state !== "init") {
      throw new Error("Handshake responder already processed pqc_hello");
    }
    if (!isPlainObject(msg1) || msg1.t !== "pqc_hello") {
      this._state = "failed";
      throw new Error("Expected pqc_hello message");
    }
    if (msg1.proto !== PQC_PROTO_VERSION) {
      this._state = "failed";
      throw new Error("Unsupported or downgraded PQC protocol version");
    }
    const wireMode = msg1.mode === undefined ? "peer" : msg1.mode;
    if (wireMode !== this.mode) {
      this._state = "failed";
      throw new Error("Handshake mode mismatch");
    }
    if (msg1.clusterId !== this.clusterId) {
      this._state = "failed";
      throw new Error("Handshake clusterId mismatch");
    }
    if (typeof msg1.nonceI !== "string" || typeof msg1.kemPkB64 !== "string") {
      this._state = "failed";
      throw new Error("Malformed pqc_hello fields");
    }

    let nonceIBytes;
    let kemPkBytes;
    try {
      nonceIBytes = base64UrlToBytes(msg1.nonceI);
      kemPkBytes = base64UrlToBytes(msg1.kemPkB64);
    } catch {
      this._state = "failed";
      throw new Error("Invalid base64url field in pqc_hello");
    }
    if (nonceIBytes.length !== 32) {
      this._state = "failed";
      throw new Error("Invalid initiator nonce length");
    }
    if (kemPkBytes.length !== HYBRID_KEM_PUB_BYTES) {
      this._state = "failed";
      throw new Error("Invalid MLKEM1024-P384 public key length");
    }

    let enrollPayload = null;
    if (this.mode === "peer") {
      const certRes = verifyNodeCertificate(msg1.certI, {
        expectedClusterId: this.clusterId,
        expectedRootPubHash: this._expectedRootPubHash,
        now: resolveNow(this._now),
        minEpoch: this._minEpoch,
        revokedNodeIds: this._revokedNodeIds,
        maxNotBeforeSkewMs: this._maxNotBeforeSkewMs,
      });
      if (!certRes.ok) {
        this._state = "failed";
        throw new Error(`Initiator certificate rejected (${certRes.error})`);
      }
      this._peerNodePubKey = certRes.nodePubKey;
      this._peerNodeId = certRes.payload.nodeId;
      this._peerCert = certRes.payload;
    } else {
      if (typeof msg1.nodePubKeyB64 !== "string") {
        this._state = "failed";
        throw new Error("Enrollment pqc_hello requires nodePubKeyB64");
      }
      let candidatePub;
      try {
        candidatePub = base64UrlToBytes(msg1.nodePubKeyB64);
      } catch {
        this._state = "failed";
        throw new Error("Malformed enrollment nodePubKeyB64");
      }
      if (candidatePub.length !== ML_DSA_87_PUB_BYTES) {
        this._state = "failed";
        throw new Error("Invalid enrollment ML-DSA-87 public key length");
      }
      if (!VALID_NODE_ROLES.includes(msg1.requestedRole)) {
        this._state = "failed";
        throw new Error("Invalid enrollment requestedRole");
      }
      if (!isValidLabel(msg1.requestedLabel)) {
        this._state = "failed";
        throw new Error("Invalid enrollment requestedLabel");
      }
      if (msg1.requestedVariant !== undefined && !VALID_VARIANTS.includes(msg1.requestedVariant)) {
        this._state = "failed";
        throw new Error("Invalid enrollment requestedVariant");
      }
      enrollPayload = {
        nodePubKeyB64: msg1.nodePubKeyB64,
        requestedRole: msg1.requestedRole,
        requestedLabel: msg1.requestedLabel,
        ...(msg1.requestedVariant !== undefined ? { requestedVariant: msg1.requestedVariant } : {}),
      };
      this._peerNodePubKey = candidatePub;
      this._peerNodeId = deriveNodeId(candidatePub);
      this._peerCert = null;
      this._enrollRequest = {
        nodeId: this._peerNodeId,
        nodePubKeyB64: msg1.nodePubKeyB64,
        requestedRole: msg1.requestedRole,
        requestedVariant: msg1.requestedVariant || "primary",
        requestedLabel: msg1.requestedLabel,
      };
    }

    const nonceRBytes = randomBytes(32);
    const nonceR = bytesToBase64Url(nonceRBytes);

    let encap;
    try {
      encap = ml_kem1024_p384.encapsulate(kemPkBytes);
    } catch {
      this._state = "failed";
      throw new Error("MLKEM1024-P384 encapsulation failed");
    }

    const kemCtB64 = bytesToBase64Url(encap.cipherText);
    const th1Input =
      this.mode === "peer"
        ? {
            proto: PQC_PROTO_VERSION,
            mode: "peer",
            clusterId: this.clusterId,
            nonceI: msg1.nonceI,
            nonceR,
            kemPkB64: msg1.kemPkB64,
            kemCtB64,
            certI: msg1.certI,
            certR: this._cert,
            ...(this._pskBytes
              ? { pskCommitB64: computePskCommitB64(this._pskBytes, nonceIBytes, nonceRBytes) }
              : {}),
          }
        : {
            proto: PQC_PROTO_VERSION,
            mode: "enroll",
            clusterId: this.clusterId,
            nonceI: msg1.nonceI,
            nonceR,
            kemPkB64: msg1.kemPkB64,
            kemCtB64,
            ...enrollPayload,
            certR: this._cert,
            pskCommitB64: computePskCommitB64(this._pskBytes, nonceIBytes, nonceRBytes),
          };

    const { th1, th2 } = computeTranscriptHashes(th1Input);
    const sigRBytes = ml_dsa87.sign(th1, this._nodeSecretKey);

    this._th2 = th2;
    this._sharedSecret = encap.sharedSecret;
    this._state = "hello_acked";

    return {
      t: "pqc_hello_ack",
      nonceR,
      kemCtB64,
      certR: this._cert,
      sigR: bytesToBase64Url(sigRBytes),
    };
  }

  handleFinish(msg3) {
    if (this._state !== "hello_acked") {
      throw new Error("Handshake responder is not awaiting pqc_finish");
    }
    if (!isPlainObject(msg3) || msg3.t !== "pqc_finish" || typeof msg3.sigI !== "string") {
      this._state = "failed";
      throw new Error("Expected pqc_finish message");
    }

    let sigIBytes;
    try {
      sigIBytes = base64UrlToBytes(msg3.sigI);
    } catch {
      this._state = "failed";
      throw new Error("Invalid sigI encoding in pqc_finish");
    }

    if (!mlDsaVerifySafe(sigIBytes, this._th2, this._peerNodePubKey)) {
      this._state = "failed";
      throw new Error("Initiator handshake finish signature verification failed");
    }

    const { i2rKey, r2iKey, sasCode } = derivePqcSessionMaterial(
      this._sharedSecret,
      this._pskBytes,
      this._th2,
      this.clusterId
    );

    const transcriptHashHex = bytesToHex(this._th2);
    this._sharedSecret.fill(0);
    if (this._pskBytes) this._pskBytes.fill(0);
    this._state = "established";

    const channel = new PqcAeadChannel({
      clusterId: this.clusterId,
      txKey: r2iKey,
      rxKey: i2rKey,
      txDir: "r2i",
      rxDir: "i2r",
    });

    return {
      clusterId: this.clusterId,
      mode: this.mode,
      role: "responder",
      peerNodeId: this._peerNodeId,
      peerNodePubKey: this._peerNodePubKey,
      peerCert: this._peerCert,
      enrollRequest: this._enrollRequest,
      sasCode,
      transcriptHashHex,
      i2rKey,
      r2iKey,
      txKey: r2iKey,
      rxKey: i2rKey,
      channel,
    };
  }
}

export function createPqcHandshakePair(initiatorOpts, responderOpts) {
  return {
    initiator: new PqcHandshakeInitiator(initiatorOpts),
    responder: new PqcHandshakeResponder(responderOpts),
  };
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

// ----------------------------------------------------------------------------
// Encrypted Cluster Backup (scrypt + AES-256-GCM)
// ----------------------------------------------------------------------------

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

export function generateRecoveryKey() {
  const raw = base32LowerEncode(randomBytes(16)).slice(0, 26);
  return `${raw.slice(0, 5)}-${raw.slice(5, 10)}-${raw.slice(10, 15)}-${raw.slice(15, 20)}-${raw.slice(20, 26)}`;
}

export function encryptClusterBackup(
  obj,
  passphrase,
  { scryptParams = DEFAULT_SCRYPT_PARAMS, minPassphraseLength = 10 } = {}
) {
  const minLen =
    Number.isInteger(minPassphraseLength) && minPassphraseLength >= 4
      ? minPassphraseLength
      : 10;
  if (typeof passphrase !== "string" || passphrase.length < minLen) {
    throw new Error(`Backup passphrase must be at least ${minLen} characters`);
  }
  const N = scryptParams?.N ?? DEFAULT_SCRYPT_PARAMS.N;
  const r = scryptParams?.r ?? DEFAULT_SCRYPT_PARAMS.r;
  const p = scryptParams?.p ?? DEFAULT_SCRYPT_PARAMS.p;
  if (!isPowerOfTwo(N) || N < MIN_SCRYPT_N || N > MAX_SCRYPT_N) {
    throw new Error("Invalid scrypt N parameter");
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new Error("Invalid scrypt r parameter");
  }
  if (!Number.isInteger(p) || p < 1 || p > 8) {
    throw new Error("Invalid scrypt p parameter");
  }

  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = scrypt(utf8Enc.encode(passphrase), salt, { N, r, p, dkLen: 32 });

  const header = {
    format: CLUSTER_BACKUP_FORMAT,
    kdf: {
      alg: "scrypt",
      N,
      r,
      p,
      saltB64: bytesToBase64Url(salt),
    },
    aead: {
      alg: "AES-256-GCM",
      nonceB64: bytesToBase64Url(nonce),
    },
  };

  const aad = concatBytes(DOM_BACKUP_AAD, utf8Enc.encode(jcsStringify(header)));
  const plaintextBytes = utf8Enc.encode(JSON.stringify(obj));
  const ciphertext = gcm(key, nonce, aad).encrypt(plaintextBytes);
  key.fill(0);

  return JSON.stringify({
    ...header,
    ciphertextB64: bytesToBase64Url(ciphertext),
  });
}

export function decryptClusterBackup(bytesOrJson, passphrase) {
  if (typeof passphrase !== "string" || passphrase.length < 4) {
    throw new Error("Backup passphrase must be at least 4 characters");
  }

  let envelope;
  if (bytesOrJson instanceof Uint8Array || bytesOrJson instanceof ArrayBuffer || ArrayBuffer.isView(bytesOrJson)) {
    envelope = JSON.parse(utf8Dec.decode(toUint8Array(bytesOrJson)));
  } else if (typeof bytesOrJson === "string") {
    envelope = JSON.parse(bytesOrJson);
  } else if (isPlainObject(bytesOrJson)) {
    envelope = bytesOrJson;
  } else {
    throw new TypeError("Backup input must be a JSON string, Uint8Array, or object");
  }

  if (!isPlainObject(envelope) || envelope.format !== CLUSTER_BACKUP_FORMAT) {
    throw new Error("Unsupported cluster backup format");
  }
  if (!isPlainObject(envelope.kdf) || envelope.kdf.alg !== "scrypt") {
    throw new Error("Unsupported cluster backup KDF");
  }
  if (!isPlainObject(envelope.aead) || envelope.aead.alg !== "AES-256-GCM") {
    throw new Error("Unsupported cluster backup AEAD");
  }
  if (typeof envelope.ciphertextB64 !== "string") {
    throw new Error("Missing cluster backup ciphertext");
  }

  const { N, r, p, saltB64 } = envelope.kdf;
  if (!isPowerOfTwo(N) || N < MIN_SCRYPT_N || N > MAX_SCRYPT_N) {
    throw new Error("Out-of-range scrypt N parameter");
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new Error("Out-of-range scrypt r parameter");
  }
  if (!Number.isInteger(p) || p < 1 || p > 8) {
    throw new Error("Out-of-range scrypt p parameter");
  }

  const salt = base64UrlToBytes(saltB64);
  const nonce = base64UrlToBytes(envelope.aead.nonceB64);
  const ciphertext = base64UrlToBytes(envelope.ciphertextB64);
  if (salt.length < 16 || salt.length > 32) {
    throw new Error("Invalid cluster backup salt length");
  }
  if (nonce.length !== 12) {
    throw new Error("Invalid cluster backup nonce length");
  }

  const header = {
    format: CLUSTER_BACKUP_FORMAT,
    kdf: { alg: "scrypt", N, r, p, saltB64 },
    aead: { alg: "AES-256-GCM", nonceB64: envelope.aead.nonceB64 },
  };
  const aad = concatBytes(DOM_BACKUP_AAD, utf8Enc.encode(jcsStringify(header)));
  const key = scrypt(utf8Enc.encode(passphrase), salt, { N, r, p, dkLen: 32 });

  let plaintext;
  try {
    plaintext = gcm(key, nonce, aad).decrypt(ciphertext);
  } catch {
    throw new Error("Cluster backup decryption failed");
  } finally {
    key.fill(0);
  }

  return JSON.parse(utf8Dec.decode(plaintext));
}

// ----------------------------------------------------------------------------
// Dual-Mode Cluster Share & Enrollment URL Helpers
// ----------------------------------------------------------------------------

function normalizeLocationParts(locationLike) {
  if (typeof locationLike === "string") {
    const u = new URL(locationLike);
    return {
      hostname: u.hostname.toLowerCase(),
      pathname: u.pathname,
      search: u.search,
      hash: u.hash,
    };
  }
  if (locationLike instanceof URL) {
    return {
      hostname: locationLike.hostname.toLowerCase(),
      pathname: locationLike.pathname,
      search: locationLike.search,
      hash: locationLike.hash,
    };
  }
  if (locationLike && typeof locationLike === "object") {
    if (typeof locationLike.href === "string" && !locationLike.hostname && !locationLike.pathname) {
      const u = new URL(locationLike.href);
      return {
        hostname: u.hostname.toLowerCase(),
        pathname: u.pathname,
        search: u.search,
        hash: u.hash,
      };
    }
    let hostname = String(locationLike.hostname || "").toLowerCase();
    if (!hostname && typeof locationLike.host === "string") {
      hostname = locationLike.host.replace(/:\d+$/, "").toLowerCase();
    }
    if (!hostname && typeof locationLike.origin === "string") {
      try {
        hostname = new URL(locationLike.origin).hostname.toLowerCase();
      } catch {}
    }
    return {
      hostname,
      pathname: String(locationLike.pathname || "/"),
      search: String(locationLike.search || ""),
      hash: String(locationLike.hash || ""),
    };
  }
  throw new TypeError("Invalid location input");
}

export function buildClusterShareUrl(
  shareOrigin,
  clusterId,
  viewerKey,
  { useSubdomain = false, variant = null } = {}
) {
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid clusterId");
  }
  if (typeof viewerKey !== "string" || viewerKey.length < 16 || /[\s\u0000-\u001F\u007F]/.test(viewerKey)) {
    throw new Error("Invalid viewerKey");
  }
  if (variant !== null && variant !== undefined && variant !== "" && !VALID_VARIANTS.includes(variant)) {
    throw new Error("Invalid routing variant");
  }

  const u = new URL(shareOrigin);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("Share origin must use http or https");
  }

  if (useSubdomain) {
    const lowerHost = u.hostname.toLowerCase();
    if (!lowerHost.startsWith(`${clusterId}.`)) {
      u.hostname = `${clusterId}.${lowerHost}`;
    }
    u.pathname = "/";
  } else {
    u.pathname = `/c/${clusterId}`;
  }

  u.search = "";
  if (variant) {
    u.searchParams.set("variant", variant);
  }
  u.hash = `k=${encodeURIComponent(viewerKey)}`;
  return u.toString();
}

export function parseClusterShareLocation(
  locationLike,
  { knownPathHosts = [], clusterShareBaseHost = "" } = {}
) {
  const { hostname, pathname, search, hash } = normalizeLocationParts(locationLike);
  const searchParams = new URLSearchParams(search);
  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  const viewerKey = (hashParams.get("k") || "").trim();

  const rawVariant = (searchParams.get("variant") || "").trim().toLowerCase();
  const requestedVariant = VALID_VARIANTS.includes(rawVariant) ? rawVariant : null;
  const clusterQuery = (searchParams.get("cluster") || "").trim();

  const knownSet = new Set(
    Array.isArray(knownPathHosts)
      ? knownPathHosts.map((h) => String(h || "").trim().toLowerCase()).filter(Boolean)
      : []
  );

  const rawBaseHost =
    typeof clusterShareBaseHost === "string" ? clusterShareBaseHost.trim().toLowerCase() : "";
  const normalizedBaseHost =
    rawBaseHost && rawBaseHost.length <= 220 && CLUSTER_BASE_HOST_RE.test(rawBaseHost)
      ? rawBaseHost
      : "";

  // 0. Strict 1-level configured base host match (<clusterId>.<clusterShareBaseHost>)
  if (normalizedBaseHost && hostname && !knownSet.has(hostname)) {
    if (hostname === normalizedBaseHost || hostname === `www.${normalizedBaseHost}`) {
      return {
        mode: "cluster",
        clusterId: "",
        roomId: "",
        viewerKey: "",
        requestedVariant: null,
        urlStyle: "none",
      };
    }
    if (hostname.endsWith(`.${normalizedBaseHost}`)) {
      const subLabel = hostname.slice(0, -(normalizedBaseHost.length + 1));
      const isForbiddenSubPath =
        pathname === "/s" ||
        pathname.startsWith("/s/") ||
        pathname === "/c" ||
        pathname.startsWith("/c/");
      if (
        !CLUSTER_ID_RE.test(subLabel) ||
        isForbiddenSubPath ||
        (clusterQuery && clusterQuery !== subLabel)
      ) {
        return {
          mode: "cluster",
          clusterId: "",
          roomId: "",
          viewerKey: "",
          requestedVariant: null,
          urlStyle: "none",
        };
      }
      return {
        mode: "cluster",
        clusterId: subLabel,
        roomId: "",
        viewerKey,
        requestedVariant,
        urlStyle: "subdomain",
      };
    }
  }

  // 1. Path-mode cluster URL (/c/<clusterId>#k=...)
  const clusterPathMatch = /^\/c\/([a-z2-7]{26})\/?$/.exec(pathname);
  if (clusterPathMatch) {
    return {
      mode: "cluster",
      clusterId: clusterPathMatch[1],
      roomId: "",
      viewerKey,
      requestedVariant,
      urlStyle: "path",
    };
  }

  // 2. Query-mode cluster URL (?cluster=<clusterId>#k=...)
  if (CLUSTER_ID_RE.test(clusterQuery)) {
    return {
      mode: "cluster",
      clusterId: clusterQuery,
      roomId: "",
      viewerKey,
      requestedVariant,
      urlStyle: "query",
    };
  }

  // 3. Fallback 1-level subdomain-mode cluster URL (<clusterId>.<host>/#k=...)
  if (hostname && !knownSet.has(hostname)) {
    const labels = hostname.split(".");
    const isSubdomainHost = labels.length === 3 || (labels.length === 2 && labels[1] === "localhost");
    if (isSubdomainHost && CLUSTER_ID_RE.test(labels[0])) {
      return {
        mode: "cluster",
        clusterId: labels[0],
        roomId: "",
        viewerKey,
        requestedVariant,
        urlStyle: "subdomain",
      };
    }
  }

  // 4. Legacy / single-host room URL (/s/<roomId>#k=... or ?room=<roomId>#k=...)
  let roomId = "";
  let urlStyle = "none";
  const roomPathMatch = /^\/s\/([^/?#]+)\/?$/.exec(pathname);
  if (roomPathMatch) {
    try {
      const decoded = decodeURIComponent(roomPathMatch[1]).trim();
      if (ROOM_ID_RE.test(decoded)) {
        roomId = decoded;
        urlStyle = "path";
      }
    } catch {}
  }
  if (!roomId) {
    const roomQuery = (searchParams.get("room") || "").trim();
    if (ROOM_ID_RE.test(roomQuery)) {
      roomId = roomQuery;
      urlStyle = "query";
    }
  }

  return {
    mode: "room",
    clusterId: "",
    roomId,
    viewerKey,
    requestedVariant: null,
    urlStyle,
  };
}

export function buildEnrollmentUrl(
  ideOrigin,
  { enrollId, enrollSecret, clusterId, rootPubHash, role, variant = "primary", label = "" } = {}
) {
  if (typeof enrollSecret !== "string" || enrollSecret.length < 16 || /[\s\u0000-\u001F\u007F]/.test(enrollSecret)) {
    throw new Error("Invalid enrollSecret");
  }
  const derived = deriveEnrollmentIds(enrollSecret);
  const resolvedEnrollId = enrollId === undefined || enrollId === null ? derived.enrollId : enrollId;
  if (typeof resolvedEnrollId !== "string" || !ENROLL_ID_RE.test(resolvedEnrollId) || resolvedEnrollId !== derived.enrollId) {
    throw new Error("Enrollment enrollId does not match enrollSecret");
  }
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid enrollment clusterId");
  }
  if (typeof rootPubHash !== "string" || !SHA512_HEX_RE.test(rootPubHash.toLowerCase())) {
    throw new Error("Invalid enrollment rootPubHash");
  }
  if (!VALID_NODE_ROLES.includes(role)) {
    throw new Error("Invalid enrollment role");
  }
  const resolvedVariant = variant === undefined || variant === null || variant === "" ? "primary" : variant;
  if (!VALID_VARIANTS.includes(resolvedVariant)) {
    throw new Error("Invalid enrollment variant");
  }
  const resolvedLabel = label === undefined || label === null ? "" : String(label);
  if (resolvedLabel.length > MAX_NODE_LABEL_LEN || CONTROL_CHAR_RE.test(resolvedLabel)) {
    throw new Error("Invalid enrollment label");
  }

  const u = new URL(ideOrigin);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("IDE origin must use http or https");
  }

  u.search = "";
  u.searchParams.set("join", resolvedEnrollId);
  u.searchParams.set("role", role);
  u.searchParams.set("variant", resolvedVariant);
  if (resolvedLabel) {
    u.searchParams.set("label", resolvedLabel);
  }

  const hashParams = new URLSearchParams();
  hashParams.set("ek", enrollSecret);
  hashParams.set("cid", clusterId);
  hashParams.set("rpk", rootPubHash.toLowerCase());
  u.hash = hashParams.toString();
  return u.toString();
}

export function parseEnrollmentLocation(locationLike) {
  const { search, hash } = normalizeLocationParts(locationLike);
  const searchParams = new URLSearchParams(search);
  const rawJoin = searchParams.get("join");
  if (rawJoin === null) {
    return null;
  }

  const enrollId = rawJoin.trim();
  const role = (searchParams.get("role") || "").trim();
  const rawVariant = (searchParams.get("variant") || "").trim();
  const variant = rawVariant || "primary";
  const label = (searchParams.get("label") || "").trim();

  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  const enrollSecret = (hashParams.get("ek") || "").trim();
  const clusterId = (hashParams.get("cid") || "").trim();
  const rootPubHash = (hashParams.get("rpk") || "").trim().toLowerCase();

  if (!ENROLL_ID_RE.test(enrollId)) {
    return { ok: false, error: "Invalid enrollment join identifier" };
  }
  if (!enrollSecret || enrollSecret.length < 16 || /[\s\u0000-\u001F\u007F]/.test(enrollSecret)) {
    return { ok: false, error: "Missing or invalid enrollment secret" };
  }
  const derived = deriveEnrollmentIds(enrollSecret);
  if (derived.enrollId !== enrollId) {
    return { ok: false, error: "Enrollment secret does not match join identifier" };
  }
  if (!CLUSTER_ID_RE.test(clusterId)) {
    return { ok: false, error: "Missing or invalid clusterId in enrollment link" };
  }
  if (!SHA512_HEX_RE.test(rootPubHash)) {
    return { ok: false, error: "Missing or invalid rootPubHash in enrollment link" };
  }
  if (!VALID_NODE_ROLES.includes(role)) {
    return { ok: false, error: "Invalid role in enrollment link" };
  }
  if (!VALID_VARIANTS.includes(variant)) {
    return { ok: false, error: "Invalid variant in enrollment link" };
  }
  if (label.length > MAX_NODE_LABEL_LEN || CONTROL_CHAR_RE.test(label)) {
    return { ok: false, error: "Invalid label in enrollment link" };
  }

  return {
    ok: true,
    enrollId,
    enrollSecret,
    enrollKnockHash: derived.enrollKnockHash,
    clusterId,
    rootPubHash,
    role,
    variant,
    label,
  };
}
