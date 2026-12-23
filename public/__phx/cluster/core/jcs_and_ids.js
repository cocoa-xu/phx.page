// Canonical RFC 8785 JCS serializer, cluster ID/tag/host validators,
// domain separators, payload key sets, and SHA-512 ID/knock derivers.
import {
  isPlainObject,
  toUint8Array,
  concatUint8Arrays,
  base32LowerEncode,
  bytesToBase64Url,
  base64UrlToBytes,
  bytesToHex,
  hexToBytes,
  constantTimeEqualBytes,
} from "../../shared/bytes.js";

export {
  isPlainObject,
  toUint8Array,
  base32LowerEncode,
  bytesToBase64Url,
  base64UrlToBytes,
  bytesToHex,
  hexToBytes,
  constantTimeEqualBytes,
};

export const ML_DSA_87_PUB_BYTES = 2592;
export const ML_DSA_87_SIG_BYTES = 4627;

export const VALID_NODE_ROLES = Object.freeze(["control", "web", "db", "worker"]);
export const VALID_VARIANTS = Object.freeze(["blue", "green", "canary", "primary"]);
export const TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
export const BUILTIN_TAGS = Object.freeze(["blue", "green", "canary"]);
export const RESERVED_TAGS = Object.freeze(
  new Set(["primary", "all", "none", "default", "constructor", "prototype"])
);
export const isValidTag = (t) => typeof t === "string" && TAG_RE.test(t) && !RESERVED_TAGS.has(t);
export const isValidActiveVariantOrTag = (v) => isValidTag(v) || v === "primary";
export const VALID_NODE_SLOTS = BUILTIN_TAGS;
export const VALID_ROUTING_MODES = Object.freeze(["blue-green", "ab-weighted", "manual-pin"]);
export const VALID_VIEWER_ACCESS_MODES = Object.freeze(["approval", "secret", "open"]);
export function normalizeViewerAccessMode(raw, fallback = "approval") {
  const v = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (v === "approval" || v === "secret" || v === "open") return v;
  if (v === "public") return "open";
  return fallback;
}

export const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;
export const NODE_ID_RE = /^[a-z2-7]{16}$/;
export const ENROLL_ID_RE = /^enr_[a-z2-7]{20}$/;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const SHA512_HEX_RE = /^[0-9a-f]{128}$/;
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
export const CLUSTER_BASE_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export const PURPOSE_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const NONCE_STR_RE = /^[A-Za-z0-9_-]{16,128}$/;
export const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const IPV4_STRICT_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

export const DEFAULT_MAX_NOT_BEFORE_SKEW_MS = 300_000;
export const DEFAULT_CHALLENGE_MAX_AGE_MS = 300_000;
export const DEFAULT_CHALLENGE_FUTURE_SKEW_MS = 30_000;
export const MAX_NODE_LABEL_LEN = 64;
export const MAX_ALLOWED_PORTS = 64;
export const MAX_REVOKED_NODE_IDS = 10_000;
export const MAX_NODE_SLOTS = 32;
export const TAG_REBASE_MAX_TTL_MS = 600_000;
export const TAG_REBASE_CLOCK_SKEW_MS = 120_000;

export const utf8Enc = new TextEncoder();

export const DOM_CLUSTER_ID = utf8Enc.encode("phx-cluster-id-v1:");
export const DOM_NODE_ID = utf8Enc.encode("phx-node-id-v1:");
export const DOM_VIEWER_KNOCK = utf8Enc.encode("phx-cluster-knock-v1:");
export const DOM_ENROLL_ID = utf8Enc.encode("phx-enroll-id-v1:");
export const DOM_ENROLL_KNOCK = utf8Enc.encode("phx-enroll-knock-v1:");
export const DOM_NODE_CERT = utf8Enc.encode("phx-node-cert-v1\0");
export const DOM_CHALLENGE = utf8Enc.encode("phx-challenge-v1\0");
export const DOM_REVLIST = utf8Enc.encode("phx-revlist-v1\0");
export const DOM_ROUTE_POLICY = utf8Enc.encode("phx-route-policy-v1\0");
export const DOM_TAG_CODE_REBASE = utf8Enc.encode("phx.page/tag-code-rebase/v1\0");
export const DOM_VIEWER_KEY_POLICY = utf8Enc.encode("phx-viewer-key-v1\0");
export const DOM_VIEWER_HOST_AUTH = utf8Enc.encode("phx-viewer-host-auth-v3\0");
export const DOM_ENROLL_OPEN = utf8Enc.encode("phx-cluster-enroll-open-v1\0");

export const CERT_PAYLOAD_KEYS = Object.freeze([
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

export const REVLIST_PAYLOAD_KEYS = Object.freeze([
  "clusterId",
  "epoch",
  "revokedNodeIds",
  "rootPubKeyB64",
  "updatedAt",
  "v",
]);

export const ROUTE_POLICY_PAYLOAD_KEYS = Object.freeze([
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

export const ROUTE_POLICY_PAYLOAD_KEYS_WITH_SLOTS = Object.freeze([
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

export const VIEWER_KEY_POLICY_PAYLOAD_KEYS = Object.freeze([
  "clusterId",
  "keyEpoch",
  "rootPubKeyB64",
  "updatedAt",
  "v",
  "viewerKnockHash",
]);

export const VIEWER_KEY_POLICY_PAYLOAD_KEYS_WITH_ACCESS = Object.freeze([
  "accessMode",
  "clusterId",
  "keyEpoch",
  "rootPubKeyB64",
  "updatedAt",
  "v",
  "viewerKnockHash",
]);

export const TAG_REBASE_PAYLOAD_KEYS = Object.freeze([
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

export function concatParts(...parts) {
  return concatUint8Arrays(parts);
}

export function hasExactKeys(obj, sortedExpectedKeys) {
  if (!isPlainObject(obj)) return false;
  const keys = Object.keys(obj).sort();
  if (keys.length !== sortedExpectedKeys.length) return false;
  for (let i = 0; i < keys.length; i++) {
    if (keys[i] !== sortedExpectedKeys[i]) return false;
  }
  return true;
}

export function isValidIpv4(ip) {
  if (typeof ip !== "string" || !IPV4_STRICT_RE.test(ip)) return false;
  const parts = ip.split(".");
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

export function isValidLabel(label) {
  return (
    typeof label === "string" &&
    label.length >= 1 &&
    label.length <= MAX_NODE_LABEL_LEN &&
    !CONTROL_CHAR_RE.test(label)
  );
}

export function validateAllowedPorts(ports) {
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

export function validateWeights(weights) {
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

export function validateNodeSlots(nodeSlots) {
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

export function parseClusterSubdomainBaseHost(val) {
  if (typeof val !== "string") return null;
  const trimmed = val.trim().toLowerCase();
  if (!trimmed || trimmed.length > 220 || !CLUSTER_BASE_HOST_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function isClusterSubdomainHost(hostname, baseHost = null) {
  const host = String(hostname || "").trim().toLowerCase();
  if (!host || host.endsWith(".")) return false;
  if (baseHost !== null && baseHost !== undefined && String(baseHost).trim() !== "") {
    const normalizedBase = parseClusterSubdomainBaseHost(baseHost);
    if (!normalizedBase) return false;
    if (!host.endsWith(`.${normalizedBase}`)) return false;
    const subLabel = host.slice(0, -(normalizedBase.length + 1));
    return CLUSTER_ID_RE.test(subLabel);
  }
  const labels = host.split(".");
  return labels.length === 3 && CLUSTER_ID_RE.test(labels[0]);
}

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
  if (t === "string") return JSON.stringify(value);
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

export function createCoreDerivers({ sha512 }) {
  function sha512Hex(data) {
    const bytes = typeof data === "string" ? utf8Enc.encode(data) : toUint8Array(data);
    return bytesToHex(sha512(bytes));
  }

  function deriveClusterId(rootPubKeyBytes) {
    if (!(rootPubKeyBytes instanceof Uint8Array) || rootPubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
      throw new TypeError("Root public key must be a 2592-byte ML-DSA-87 Uint8Array");
    }
    return base32LowerEncode(sha512(concatParts(DOM_CLUSTER_ID, rootPubKeyBytes))).slice(0, 26);
  }

  function deriveNodeId(nodePubKeyBytes) {
    if (!(nodePubKeyBytes instanceof Uint8Array) || nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
      throw new TypeError("Node public key must be a 2592-byte ML-DSA-87 Uint8Array");
    }
    return base32LowerEncode(sha512(concatParts(DOM_NODE_ID, nodePubKeyBytes))).slice(0, 16);
  }

  function deriveViewerKnockHash(viewerKey) {
    if (typeof viewerKey !== "string" || viewerKey.length < 16 || CONTROL_CHAR_RE.test(viewerKey)) {
      throw new Error("Invalid viewerKey");
    }
    return bytesToHex(sha512(concatParts(DOM_VIEWER_KNOCK, utf8Enc.encode(viewerKey))));
  }

  function deriveEnrollmentIds(enrollSecret) {
    if (typeof enrollSecret !== "string" || enrollSecret.length < 16 || CONTROL_CHAR_RE.test(enrollSecret)) {
      throw new Error("Invalid enrollSecret");
    }
    const secretBytes = utf8Enc.encode(enrollSecret);
    return {
      enrollId: `enr_${base32LowerEncode(sha512(concatParts(DOM_ENROLL_ID, secretBytes))).slice(0, 20)}`,
      enrollKnockHash: bytesToHex(sha512(concatParts(DOM_ENROLL_KNOCK, secretBytes))),
    };
  }

  // Canonical 2-stage viewer and enrollment knock formulas used across browser and signal-worker.
  function computeClusterViewerKnockToken(clusterId, viewerKey) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Invalid clusterId for viewer knock token");
    }
    if (typeof viewerKey !== "string" || viewerKey.length < 16 || CONTROL_CHAR_RE.test(viewerKey)) {
      throw new Error("Invalid viewerKey for viewer knock token");
    }
    return sha512Hex(`phx-cluster-knock-token-v1:${clusterId}:${viewerKey}`);
  }

  function hashClusterViewerKnockToken(knockToken) {
    return sha512Hex(`phx-cluster-knock-hash-v1:${knockToken}`);
  }

  function computeClusterViewerKnockHash(clusterId, viewerKey) {
    return hashClusterViewerKnockToken(computeClusterViewerKnockToken(clusterId, viewerKey));
  }

  function computeEnrollKnockToken(enrollSecret) {
    if (typeof enrollSecret !== "string" || enrollSecret.length < 16 || CONTROL_CHAR_RE.test(enrollSecret)) {
      throw new Error("Invalid enrollSecret for enrollment knock token");
    }
    return sha512Hex(`phx-enroll-knock-token-v1:${enrollSecret}`);
  }

  function hashEnrollKnockToken(knockToken) {
    return sha512Hex(`phx-enroll-knock-hash-v1:${knockToken}`);
  }

  function computeEnrollKnockHash(enrollSecret) {
    return hashEnrollKnockToken(computeEnrollKnockToken(enrollSecret));
  }

  return {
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
  };
}
