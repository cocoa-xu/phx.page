// ============================================================================
// phx.page Post-Quantum Cluster Vault Store
// ============================================================================
// Security architecture:
//   - Default mode is RAM-only inside ES module closure so private ML-DSA-87
//     keys and viewer keys never touch IndexedDB unless the user explicitly
//     unlocks/enables encrypted vault persistence with a passphrase.
//   - When encrypted vault persistence is enabled, IndexedDB stores ONLY
//     scrypt + AES-256-GCM ciphertext blobs (format "phx.cluster.vault-blob/1");
//     same-origin preview iframes reading IndexedDB see only opaque ciphertext.
//   - Multi-tab safe composite storage separates Cluster Roots (keyed by
//     clusterId) from Node Memberships (keyed by "clusterId:nodeId"), with a
//     non-secret per-tab sessionStorage pin ("phx_cluster_tab_node_<cid>")
//     tracking which public nodeId this tab owns.
//   - All mutations execute through an atomic async mutex with strict monotonic
//     merge guarantees (never drops rootKeypair, never downgrades revocation,
//     routing, viewerKey, or nodeCert epochs).

import { scrypt, gcm } from "./vendor/pqc_core.min.mjs";

import {
  CLUSTER_ID_RE,
  NODE_ID_RE,
  SHA512_HEX_RE,
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SEC_BYTES,
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  randomBytes,
  jcsStringify,
  deriveClusterId,
  deriveNodeId,
  sha512Hex,
  verifyNodeCertificate,
  verifyRoutingPolicy,
  verifyRevocationList,
  verifyViewerKeyPolicy,
  encryptClusterBackup,
  decryptClusterBackup,
} from "./cluster_crypto.js";

export const CLUSTER_VAULT_DB_NAME = "phx_cluster_vault_v1";
export const CLUSTER_VAULT_DB_VERSION = 2;
export const CLUSTER_VAULT_BLOB_FORMAT = "phx.cluster.vault-blob/1";
export const CLUSTER_VAULT_BACKUP_SCHEMA = "phx.cluster.vault/1";

const STORE_VAULT_BLOBS = "vault_blobs";
const BLOB_PRIMARY_KEY = "primary";
const LEGACY_STORE_CLUSTERS = "clusters";
const LEGACY_STORE_META = "meta";
const TAB_NODE_PIN_PREFIX = "phx_cluster_tab_node_";
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const PERSISTED_TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
const PERSISTED_RESERVED_TAGS = Object.freeze(
  new Set(["primary", "all", "none", "default", "constructor", "prototype"])
);
const PERSISTED_HEX64_RE = /^[0-9a-f]{64}$/;
const PERSISTED_NODE_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const PERSISTED_B64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_PERSISTED_TAGS = 32;
const MAX_PERSISTED_EPOCH = 1e12;
const TAG_REBASE_MAX_TTL_MS = 600_000;
const TAG_REBASE_PAYLOAD_KEY_SET = Object.freeze(
  new Set([
    "v",
    "clusterId",
    "rootPubKeyB64",
    "targetTag",
    "sourceTag",
    "sourceCodeHash",
    "sourceCodeEpoch",
    "rebaseEpoch",
    "targetCodeEpoch",
    "controllerNodeId",
    "issuedAtMs",
    "expiresAtMs",
  ])
);

function isValidStoredTag(tag) {
  return typeof tag === "string" && PERSISTED_TAG_RE.test(tag) && !PERSISTED_RESERVED_TAGS.has(tag);
}

function sanitizePersistedTagCodeState(raw) {
  if (!isPlainObject(raw)) return {};
  const out = {};
  let count = 0;
  for (const [tag, st] of Object.entries(raw)) {
    if (count >= MAX_PERSISTED_TAGS) break;
    if (!isValidStoredTag(tag) || !isPlainObject(st)) continue;
    const rebaseEpoch = st.rebaseEpoch;
    const codeEpoch = st.codeEpoch;
    if (
      !Number.isSafeInteger(rebaseEpoch) ||
      rebaseEpoch < 0 ||
      rebaseEpoch > MAX_PERSISTED_EPOCH ||
      !Number.isSafeInteger(codeEpoch) ||
      codeEpoch < 0 ||
      codeEpoch > MAX_PERSISTED_EPOCH ||
      typeof st.codeHash !== "string" ||
      !PERSISTED_HEX64_RE.test(st.codeHash) ||
      typeof st.updatedByNodeId !== "string" ||
      !PERSISTED_NODE_ID_RE.test(st.updatedByNodeId)
    ) {
      continue;
    }
    const baseCodeHash =
      st.baseCodeHash === null || st.baseCodeHash === undefined
        ? null
        : typeof st.baseCodeHash === "string" && PERSISTED_HEX64_RE.test(st.baseCodeHash)
          ? st.baseCodeHash
          : null;
    const lastRebaseFromTag =
      isValidStoredTag(st.lastRebaseFromTag)
        ? st.lastRebaseFromTag
        : null;
    out[tag] = {
      tag,
      rebaseEpoch,
      codeEpoch,
      codeHash: st.codeHash,
      baseCodeHash,
      updatedByNodeId: st.updatedByNodeId,
      updatedAtMs: Number.isSafeInteger(st.updatedAtMs) && st.updatedAtMs >= 0 ? st.updatedAtMs : 0,
      lastRebaseFromTag,
    };
    count += 1;
  }
  return out;
}

function comparePersistedTagVersion(a, b) {
  if (!a && !b) return 0;
  if (!a) return -1;
  if (!b) return 1;
  return (
    ((a.rebaseEpoch || 0) - (b.rebaseEpoch || 0)) ||
    ((a.codeEpoch || 0) - (b.codeEpoch || 0)) ||
    (a.updatedByNodeId < b.updatedByNodeId ? -1 : a.updatedByNodeId > b.updatedByNodeId ? 1 : 0) ||
    (a.codeHash < b.codeHash ? -1 : a.codeHash > b.codeHash ? 1 : 0)
  );
}

function mergePersistedTagCodeState(existing, incoming) {
  const a = sanitizePersistedTagCodeState(existing);
  const b = sanitizePersistedTagCodeState(incoming);
  const out = { ...a };
  for (const [tag, st] of Object.entries(b)) {
    if (!Object.hasOwn(out, tag) || comparePersistedTagVersion(st, out[tag]) >= 0) {
      out[tag] = st;
    }
  }
  const keys = Object.keys(out);
  if (keys.length > MAX_PERSISTED_TAGS) {
    const trimmed = {};
    for (const k of keys.slice(0, MAX_PERSISTED_TAGS)) trimmed[k] = out[k];
    return trimmed;
  }
  return out;
}

export function sanitizeVerifiedRebaseCmds(raw) {
  if (!isPlainObject(raw)) return {};
  const out = {};
  let count = 0;
  for (const [tag, item] of Object.entries(raw)) {
    if (count >= MAX_PERSISTED_TAGS) break;
    if (!isValidStoredTag(tag) || !isPlainObject(item)) continue;
    const p = item.payload;
    if (!isPlainObject(p)) continue;
    if (
      typeof item.sigB64 !== "string" ||
      item.sigB64.length < 64 ||
      item.sigB64.length > 8192 ||
      !PERSISTED_B64URL_RE.test(item.sigB64)
    ) {
      continue;
    }
    const keys = Object.keys(p);
    if (keys.length !== TAG_REBASE_PAYLOAD_KEY_SET.size) continue;
    let allAllowed = true;
    for (let i = 0; i < keys.length; i++) {
      if (!TAG_REBASE_PAYLOAD_KEY_SET.has(keys[i])) {
        allAllowed = false;
        break;
      }
    }
    if (!allAllowed) continue;
    if (
      p.v !== 1 ||
      typeof p.clusterId !== "string" ||
      !CLUSTER_ID_RE.test(p.clusterId) ||
      typeof p.rootPubKeyB64 !== "string" ||
      p.rootPubKeyB64.length < 64 ||
      p.rootPubKeyB64.length > 8192 ||
      !PERSISTED_B64URL_RE.test(p.rootPubKeyB64) ||
      !isValidStoredTag(p.targetTag) ||
      p.targetTag !== tag ||
      !isValidStoredTag(p.sourceTag) ||
      p.sourceTag === p.targetTag ||
      typeof p.sourceCodeHash !== "string" ||
      !PERSISTED_HEX64_RE.test(p.sourceCodeHash) ||
      !Number.isSafeInteger(p.sourceCodeEpoch) ||
      p.sourceCodeEpoch < 0 ||
      p.sourceCodeEpoch > MAX_PERSISTED_EPOCH ||
      !Number.isSafeInteger(p.rebaseEpoch) ||
      p.rebaseEpoch < 1 ||
      p.rebaseEpoch > MAX_PERSISTED_EPOCH ||
      !Number.isSafeInteger(p.targetCodeEpoch) ||
      p.targetCodeEpoch < 1 ||
      p.targetCodeEpoch > MAX_PERSISTED_EPOCH ||
      typeof p.controllerNodeId !== "string" ||
      !NODE_ID_RE.test(p.controllerNodeId) ||
      !Number.isSafeInteger(p.issuedAtMs) ||
      p.issuedAtMs <= 0 ||
      !Number.isSafeInteger(p.expiresAtMs) ||
      p.expiresAtMs <= p.issuedAtMs ||
      p.expiresAtMs - p.issuedAtMs > TAG_REBASE_MAX_TTL_MS
    ) {
      continue;
    }
    out[tag] = {
      payload: {
        v: 1,
        clusterId: p.clusterId,
        rootPubKeyB64: p.rootPubKeyB64,
        targetTag: p.targetTag,
        sourceTag: p.sourceTag,
        sourceCodeHash: p.sourceCodeHash,
        sourceCodeEpoch: p.sourceCodeEpoch,
        rebaseEpoch: p.rebaseEpoch,
        targetCodeEpoch: p.targetCodeEpoch,
        controllerNodeId: p.controllerNodeId,
        issuedAtMs: p.issuedAtMs,
        expiresAtMs: p.expiresAtMs,
      },
      sigB64: item.sigB64,
    };
    count += 1;
  }
  return out;
}

function mergeVerifiedRebaseCmds(existing, incoming) {
  const a = sanitizeVerifiedRebaseCmds(existing);
  const b = sanitizeVerifiedRebaseCmds(incoming);
  const out = { ...a };
  for (const [tag, item] of Object.entries(b)) {
    const curEp = Object.hasOwn(out, tag) ? out[tag]?.payload?.rebaseEpoch || 0 : 0;
    const nextEp = item.payload.rebaseEpoch || 0;
    if (!Object.hasOwn(out, tag) || nextEp >= curEp) {
      out[tag] = item;
    }
  }
  const keys = Object.keys(out);
  if (keys.length > MAX_PERSISTED_TAGS) {
    const trimmed = {};
    for (const k of keys.slice(0, MAX_PERSISTED_TAGS)) trimmed[k] = out[k];
    return trimmed;
  }
  return out;
}

const DEFAULT_VAULT_SCRYPT_PARAMS = Object.freeze({ N: 1 << 14, r: 8, p: 1 });
const MIN_SCRYPT_N = 1 << 10;
const MAX_SCRYPT_N = 1 << 18;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8", { fatal: true });
const DOM_VAULT_BLOB_AAD = utf8Enc.encode("phx.cluster.vault-blob/1\0");

function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

function cloneRecord(obj) {
  if (obj === null || obj === undefined) return obj;
  if (typeof structuredClone === "function") {
    return structuredClone(obj);
  }
  return JSON.parse(JSON.stringify(obj));
}

function compositeNodeKey(clusterId, nodeId) {
  return `${clusterId}:${nodeId}`;
}

function canRoleHaveViewerKey(role) {
  return role === "control" || role === "web";
}

function sanitizeClusterName(rawName, fallbackClusterId) {
  const s = typeof rawName === "string" ? rawName.trim() : "";
  if (s.length >= 1 && s.length <= 64 && !CONTROL_CHAR_RE.test(s)) {
    return s;
  }
  return `Cluster ${String(fallbackClusterId || "").slice(0, 8)}`;
}

function validateNodeIdentity(nodeIdentity) {
  if (!isPlainObject(nodeIdentity)) {
    throw new Error("Cluster record requires a valid nodeIdentity object");
  }
  if (typeof nodeIdentity.nodeId !== "string" || !NODE_ID_RE.test(nodeIdentity.nodeId)) {
    throw new Error("Invalid nodeIdentity nodeId");
  }
  if (typeof nodeIdentity.nodePubKeyB64 !== "string" || typeof nodeIdentity.nodeSecretKeyB64 !== "string") {
    throw new Error("Invalid nodeIdentity ML-DSA-87 key fields");
  }
  const pubBytes = base64UrlToBytes(nodeIdentity.nodePubKeyB64);
  const secBytes = base64UrlToBytes(nodeIdentity.nodeSecretKeyB64);
  if (pubBytes.length !== ML_DSA_87_PUB_BYTES || secBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new Error("Invalid nodeIdentity ML-DSA-87 key lengths");
  }
  if (deriveNodeId(pubBytes) !== nodeIdentity.nodeId) {
    throw new Error("nodeIdentity nodeId does not match nodePubKeyB64");
  }
  return {
    nodeId: nodeIdentity.nodeId,
    nodePubKeyB64: nodeIdentity.nodePubKeyB64,
    nodeSecretKeyB64: nodeIdentity.nodeSecretKeyB64,
  };
}

function validateRootKeypair(rootKeypair, expectedClusterId) {
  if (rootKeypair === null || rootKeypair === undefined) {
    return null;
  }
  if (!isPlainObject(rootKeypair)) {
    throw new Error("Invalid rootKeypair object");
  }
  if (
    typeof rootKeypair.rootPubKeyB64 !== "string" ||
    typeof rootKeypair.rootSecretKeyB64 !== "string" ||
    typeof rootKeypair.rootPubHash !== "string"
  ) {
    throw new Error("Incomplete rootKeypair fields");
  }
  const pubBytes = base64UrlToBytes(rootKeypair.rootPubKeyB64);
  const secBytes = base64UrlToBytes(rootKeypair.rootSecretKeyB64);
  if (pubBytes.length !== ML_DSA_87_PUB_BYTES || secBytes.length !== ML_DSA_87_SEC_BYTES) {
    throw new Error("Invalid rootKeypair ML-DSA-87 key lengths");
  }
  if (deriveClusterId(pubBytes) !== expectedClusterId) {
    throw new Error("rootKeypair public key does not derive clusterId");
  }
  const computedHash = sha512Hex(pubBytes);
  const providedHash = rootKeypair.rootPubHash.toLowerCase();
  if (!SHA512_HEX_RE.test(providedHash) || providedHash !== computedHash) {
    throw new Error("rootKeypair rootPubHash does not match rootPubKeyB64");
  }
  return {
    rootPubKeyB64: rootKeypair.rootPubKeyB64,
    rootSecretKeyB64: rootKeypair.rootSecretKeyB64,
    rootPubHash: computedHash,
  };
}

function viewerKeyMatchesPolicy(clusterId, viewerKey, viewerKeyPolicy) {
  if (typeof clusterId !== "string" || typeof viewerKey !== "string" || !viewerKey) return false;
  const expectedHash = viewerKeyPolicy?.payload?.viewerKnockHash;
  if (typeof expectedHash !== "string" || !SHA512_HEX_RE.test(expectedHash)) return false;
  const token = sha512Hex(`phx-cluster-knock-token-v1:${clusterId}:${viewerKey}`);
  const computed = sha512Hex(`phx-cluster-knock-hash-v1:${token}`);
  return computed === expectedHash;
}

function validateClusterRecord(record, { verifyCrypto = false } = {}) {
  if (!isPlainObject(record)) {
    throw new Error("Cluster record must be a plain object");
  }
  const clusterId = record.clusterId;
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid clusterId in cluster record");
  }
  const isController = Boolean(record.isController);
  const rootKeypair = validateRootKeypair(record.rootKeypair ?? null, clusterId);
  if (isController && !rootKeypair) {
    throw new Error("Controller cluster record requires rootKeypair");
  }

  const nodeIdentity = validateNodeIdentity(record.nodeIdentity);
  const nodeCert = record.nodeCert || null;
  const certRole = nodeCert?.payload?.role || (isController ? "control" : "web");

  if (nodeCert !== null) {
    if (!isPlainObject(nodeCert) || !isPlainObject(nodeCert.payload)) {
      throw new Error("Malformed nodeCert in cluster record");
    }
    if (nodeCert.payload.clusterId !== clusterId) {
      throw new Error("nodeCert clusterId mismatch");
    }
    if (nodeCert.payload.nodeId !== nodeIdentity.nodeId) {
      throw new Error("nodeCert nodeId does not match nodeIdentity");
    }
    if (nodeCert.payload.nodePubKeyB64 !== nodeIdentity.nodePubKeyB64) {
      throw new Error("nodeCert public key does not match nodeIdentity");
    }
    if (verifyCrypto) {
      const checkNow =
        Number.isSafeInteger(nodeCert.payload.issuedAt) && nodeCert.payload.issuedAt > 0
          ? nodeCert.payload.issuedAt
          : Date.now();
      const certRes = verifyNodeCertificate(nodeCert, {
        expectedClusterId: clusterId,
        expectedRootPubHash: rootKeypair ? rootKeypair.rootPubHash : null,
        now: checkNow,
      });
      if (!certRes.ok) {
        throw new Error(`Invalid nodeCert signature (${certRes.error})`);
      }
    }
  }

  let viewerKey = record.viewerKey ?? null;
  if (viewerKey !== null && viewerKey !== undefined && viewerKey !== "") {
    if (typeof viewerKey !== "string" || viewerKey.length < 16 || CONTROL_CHAR_RE.test(viewerKey)) {
      throw new Error("Invalid viewerKey in cluster record");
    }
  } else {
    viewerKey = null;
  }
  if (canRoleHaveViewerKey(certRole) && !viewerKey) {
    throw new Error("Web and control nodes require a valid viewerKey");
  }

  const routingPolicy = record.routingPolicy || null;
  if (routingPolicy !== null && verifyCrypto) {
    const polRes = verifyRoutingPolicy(routingPolicy, { expectedClusterId: clusterId });
    if (!polRes.ok) {
      throw new Error(`Invalid routingPolicy (${polRes.error})`);
    }
  }

  const revocationList = record.revocationList || null;
  if (revocationList !== null && verifyCrypto) {
    const revRes = verifyRevocationList(revocationList, { expectedClusterId: clusterId });
    if (!revRes.ok) {
      throw new Error(`Invalid revocationList (${revRes.error})`);
    }
  }

  const viewerKeyPolicy = record.viewerKeyPolicy || null;
  if (viewerKeyPolicy !== null && verifyCrypto) {
    const vkRes = verifyViewerKeyPolicy(viewerKeyPolicy, { expectedClusterId: clusterId });
    if (!vkRes.ok) {
      throw new Error(`Invalid viewerKeyPolicy (${vkRes.error})`);
    }
  }

  const now = Date.now();
  const createdAt = Number.isSafeInteger(record.createdAt) && record.createdAt > 0 ? record.createdAt : now;
  const updatedAt = Number.isSafeInteger(record.updatedAt) && record.updatedAt > 0 ? record.updatedAt : now;
  const knownNodes = isPlainObject(record.knownNodes) ? cloneRecord(record.knownNodes) : {};
  const explicitKeyEpoch =
    Number.isSafeInteger(record.viewerKeyEpoch) && record.viewerKeyEpoch >= 1 ? record.viewerKeyEpoch : 0;
  const policyKeyEpoch =
    Number.isSafeInteger(viewerKeyPolicy?.payload?.keyEpoch) && viewerKeyPolicy.payload.keyEpoch >= 1
      ? viewerKeyPolicy.payload.keyEpoch
      : 0;
  const viewerKeyEpoch =
    viewerKey && policyKeyEpoch >= 1 && viewerKeyMatchesPolicy(clusterId, viewerKey, viewerKeyPolicy)
      ? policyKeyEpoch
      : explicitKeyEpoch >= 1
        ? explicitKeyEpoch
        : viewerKey
          ? 1
          : 0;

  const controllerRebaseEpoch =
    Number.isSafeInteger(record.controllerRebaseEpoch) &&
    record.controllerRebaseEpoch >= 0 &&
    record.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
      ? record.controllerRebaseEpoch
      : 0;
  const persistedTagCodeState = sanitizePersistedTagCodeState(record.persistedTagCodeState);
  const verifiedRebaseCmds = sanitizeVerifiedRebaseCmds(record.verifiedRebaseCmds);

  return {
    clusterId,
    name: sanitizeClusterName(record.name, clusterId),
    isController: Boolean(rootKeypair && isController),
    rootKeypair,
    viewerKey: canRoleHaveViewerKey(certRole) ? viewerKey : null,
    viewerKeyEpoch,
    viewerKeyPolicy: cloneRecord(viewerKeyPolicy),
    nodeIdentity,
    nodeCert: cloneRecord(nodeCert),
    routingPolicy: cloneRecord(routingPolicy),
    revocationList: cloneRecord(revocationList),
    controllerRebaseEpoch,
    persistedTagCodeState,
    verifiedRebaseCmds,
    knownNodes,
    createdAt,
    updatedAt,
  };
}

function getRevocationEpoch(obj) {
  const ep = obj?.revocationList?.payload?.epoch;
  return Number.isSafeInteger(ep) && ep >= 0 ? ep : 0;
}

function getPolicyEpoch(obj) {
  const ep = obj?.routingPolicy?.payload?.policyEpoch;
  return Number.isSafeInteger(ep) && ep >= 0 ? ep : 0;
}

function getViewerKeyPolicyEpoch(obj) {
  const pEp = obj?.viewerKeyPolicy?.payload?.keyEpoch;
  return Number.isSafeInteger(pEp) && pEp >= 1 ? pEp : 0;
}

function getViewerKeyEpoch(obj) {
  const fEp = obj?.viewerKeyEpoch;
  if (Number.isSafeInteger(fEp) && fEp >= 1) return fEp;
  const pEp = getViewerKeyPolicyEpoch(obj);
  if (pEp >= 1 && obj?.clusterId && viewerKeyMatchesPolicy(obj.clusterId, obj.viewerKey, obj.viewerKeyPolicy)) {
    return pEp;
  }
  return obj?.viewerKey ? 1 : 0;
}

function getCertIssuedAt(obj) {
  const ts = obj?.nodeCert?.payload?.issuedAt;
  return Number.isSafeInteger(ts) && ts > 0 ? ts : 0;
}

function pickMonotonicPolicy(existing, incoming) {
  if (!existing) return incoming ? cloneRecord(incoming) : null;
  if (!incoming) return cloneRecord(existing);
  const eEp = Number.isSafeInteger(existing?.payload?.policyEpoch) ? existing.payload.policyEpoch : 0;
  const iEp = Number.isSafeInteger(incoming?.payload?.policyEpoch) ? incoming.payload.policyEpoch : 0;
  return eEp > iEp ? cloneRecord(existing) : cloneRecord(incoming);
}

function pickMonotonicRevocation(existing, incoming) {
  if (!existing) return incoming ? cloneRecord(incoming) : null;
  if (!incoming) return cloneRecord(existing);
  const eEp = Number.isSafeInteger(existing?.payload?.epoch) ? existing.payload.epoch : 0;
  const iEp = Number.isSafeInteger(incoming?.payload?.epoch) ? incoming.payload.epoch : 0;
  return eEp > iEp ? cloneRecord(existing) : cloneRecord(incoming);
}

function pickMonotonicViewerKey(existing, incoming) {
  const cid = incoming?.clusterId || existing?.clusterId || "";
  const ePolEp = getViewerKeyPolicyEpoch(existing);
  const iPolEp = getViewerKeyPolicyEpoch(incoming);
  const bestPolicy =
    ePolEp > iPolEp
      ? existing?.viewerKeyPolicy
        ? cloneRecord(existing.viewerKeyPolicy)
        : null
      : incoming?.viewerKeyPolicy
        ? cloneRecord(incoming.viewerKeyPolicy)
        : existing?.viewerKeyPolicy
          ? cloneRecord(existing.viewerKeyPolicy)
          : null;

  const eKeyEp = getViewerKeyEpoch(existing);
  const iKeyEp = getViewerKeyEpoch(incoming);
  // Only advance the actually-held viewerKey + held viewerKeyEpoch when a record carries a higher-epoch key
  // (never silently claim the new policy epoch when only an older viewerKey is held!).
  if (existing?.viewerKey && (!incoming?.viewerKey || eKeyEp > iKeyEp)) {
    const heldEp =
      bestPolicy && viewerKeyMatchesPolicy(cid, existing.viewerKey, bestPolicy)
        ? Math.max(eKeyEp, getViewerKeyPolicyEpoch({ viewerKeyPolicy: bestPolicy }))
        : eKeyEp;
    return {
      viewerKey: existing.viewerKey,
      viewerKeyEpoch: heldEp,
      viewerKeyPolicy: bestPolicy,
    };
  }
  const chosenKey = incoming?.viewerKey ?? existing?.viewerKey ?? null;
  const baseHeldEp = incoming?.viewerKey ? iKeyEp : eKeyEp;
  const finalHeldEp =
    chosenKey && bestPolicy && viewerKeyMatchesPolicy(cid, chosenKey, bestPolicy)
      ? Math.max(baseHeldEp, getViewerKeyPolicyEpoch({ viewerKeyPolicy: bestPolicy }))
      : baseHeldEp;
  return {
    viewerKey: chosenKey,
    viewerKeyEpoch: chosenKey ? finalHeldEp : 0,
    viewerKeyPolicy: bestPolicy,
  };
}

function mergeNodeRecordMonotonic(existing, incoming) {
  if (!existing) return cloneRecord(incoming);
  const merged = cloneRecord(incoming);
  const role = merged.nodeCert?.payload?.role || existing.nodeCert?.payload?.role || "web";

  merged.revocationList = pickMonotonicRevocation(existing.revocationList, incoming.revocationList);
  merged.routingPolicy = pickMonotonicPolicy(existing.routingPolicy, incoming.routingPolicy);

  if (canRoleHaveViewerKey(role)) {
    const vk = pickMonotonicViewerKey(existing, incoming);
    merged.viewerKey = vk.viewerKey;
    merged.viewerKeyEpoch = vk.viewerKeyEpoch;
    merged.viewerKeyPolicy = vk.viewerKeyPolicy;
  } else {
    merged.viewerKey = null;
    merged.viewerKeyEpoch = 0;
    merged.viewerKeyPolicy = null;
  }

  // Never downgrade nodeCert to an older issuedAt for the same nodeId
  if (existing.nodeCert && getCertIssuedAt(existing) > getCertIssuedAt(incoming)) {
    merged.nodeCert = cloneRecord(existing.nodeCert);
  }

  // Preserve controller flag if existing was controller on the same nodeId
  if (existing.isController && !merged.isController) {
    merged.isController = true;
  }

  merged.controllerRebaseEpoch = Math.max(
    Number.isSafeInteger(existing.controllerRebaseEpoch) &&
      existing.controllerRebaseEpoch >= 0 &&
      existing.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
      ? existing.controllerRebaseEpoch
      : 0,
    Number.isSafeInteger(incoming.controllerRebaseEpoch) &&
      incoming.controllerRebaseEpoch >= 0 &&
      incoming.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
      ? incoming.controllerRebaseEpoch
      : 0
  );
  merged.persistedTagCodeState = mergePersistedTagCodeState(
    existing.persistedTagCodeState,
    incoming.persistedTagCodeState
  );
  merged.verifiedRebaseCmds = mergeVerifiedRebaseCmds(
    existing.verifiedRebaseCmds,
    incoming.verifiedRebaseCmds
  );
  merged.knownNodes = {
    ...(isPlainObject(existing.knownNodes) ? cloneRecord(existing.knownNodes) : {}),
    ...(isPlainObject(incoming.knownNodes) ? cloneRecord(incoming.knownNodes) : {}),
  };
  merged.createdAt = Math.min(existing.createdAt || merged.createdAt, merged.createdAt);
  merged.updatedAt = Math.max(Date.now(), existing.updatedAt || 0, incoming.updatedAt || 0);
  // Node records never store rootKeypair directly (roots live in rootsByClusterId)
  merged.rootKeypair = null;
  return merged;
}

function mergeRootRecordMonotonic(existingRoot, incoming) {
  const incomingRootKp = incoming.rootKeypair || null;
  const finalRootKp = incomingRootKp
    ? cloneRecord(incomingRootKp)
    : existingRoot?.rootKeypair
      ? cloneRecord(existingRoot.rootKeypair)
      : null;
  if (!finalRootKp) return existingRoot ? cloneRecord(existingRoot) : null;

  const vk = pickMonotonicViewerKey(existingRoot, incoming);
  return {
    clusterId: incoming.clusterId,
    name: incoming.name || existingRoot?.name || `Cluster ${incoming.clusterId.slice(0, 8)}`,
    rootKeypair: finalRootKp,
    viewerKey: vk.viewerKey,
    viewerKeyEpoch: vk.viewerKeyEpoch,
    viewerKeyPolicy: vk.viewerKeyPolicy,
    routingPolicy: pickMonotonicPolicy(existingRoot?.routingPolicy, incoming.routingPolicy),
    revocationList: pickMonotonicRevocation(existingRoot?.revocationList, incoming.revocationList),
    controllerRebaseEpoch: Math.max(
      Number.isSafeInteger(existingRoot?.controllerRebaseEpoch) &&
        existingRoot.controllerRebaseEpoch >= 0 &&
        existingRoot.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
        ? existingRoot.controllerRebaseEpoch
        : 0,
      Number.isSafeInteger(incoming.controllerRebaseEpoch) &&
        incoming.controllerRebaseEpoch >= 0 &&
        incoming.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
        ? incoming.controllerRebaseEpoch
        : 0
    ),
    verifiedRebaseCmds: mergeVerifiedRebaseCmds(
      existingRoot?.verifiedRebaseCmds,
      incoming.verifiedRebaseCmds
    ),
    knownNodes: {
      ...(isPlainObject(existingRoot?.knownNodes) ? cloneRecord(existingRoot.knownNodes) : {}),
      ...(isPlainObject(incoming.knownNodes) ? cloneRecord(incoming.knownNodes) : {}),
    },
    createdAt: Math.min(existingRoot?.createdAt || incoming.createdAt || Date.now(), incoming.createdAt || Date.now()),
    updatedAt: Math.max(Date.now(), existingRoot?.updatedAt || 0, incoming.updatedAt || 0),
  };
}

// ----------------------------------------------------------------------------
// Vault Blob Encryption (scrypt + AES-256-GCM, RAM-cached DEK)
// ----------------------------------------------------------------------------

function deriveVaultKey(passphrase, saltBytes, scryptParams = DEFAULT_VAULT_SCRYPT_PARAMS) {
  if (typeof passphrase !== "string" || passphrase.length < 4) {
    throw new Error("Vault passphrase must be at least 4 characters");
  }
  const N = scryptParams?.N ?? DEFAULT_VAULT_SCRYPT_PARAMS.N;
  const r = scryptParams?.r ?? DEFAULT_VAULT_SCRYPT_PARAMS.r;
  const p = scryptParams?.p ?? DEFAULT_VAULT_SCRYPT_PARAMS.p;
  if (!isPowerOfTwo(N) || N < MIN_SCRYPT_N || N > MAX_SCRYPT_N) {
    throw new Error("Invalid scrypt N parameter");
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new Error("Invalid scrypt r parameter");
  }
  if (!Number.isInteger(p) || p < 1 || p > 8) {
    throw new Error("Invalid scrypt p parameter");
  }
  const key = scrypt(utf8Enc.encode(passphrase), saltBytes, { N, r, p, dkLen: 32 });
  return {
    key,
    kdf: {
      alg: "scrypt",
      N,
      r,
      p,
      saltB64: bytesToBase64Url(saltBytes),
    },
  };
}

function encryptVaultBlobWithKey(payloadObj, dekBytes, kdfMeta) {
  const nonce = randomBytes(12);
  const header = {
    format: CLUSTER_VAULT_BLOB_FORMAT,
    kdf: { ...kdfMeta },
    aead: {
      alg: "AES-256-GCM",
      nonceB64: bytesToBase64Url(nonce),
    },
  };
  const aad = concatBytes(DOM_VAULT_BLOB_AAD, utf8Enc.encode(jcsStringify(header)));
  const pt = utf8Enc.encode(JSON.stringify(payloadObj));
  const ct = gcm(dekBytes, nonce, aad).encrypt(pt);
  return {
    ...header,
    ciphertextB64: bytesToBase64Url(ct),
  };
}

function decryptVaultBlobWithKey(envelope, dek) {
  if (!isPlainObject(envelope) || envelope.format !== CLUSTER_VAULT_BLOB_FORMAT) {
    throw new Error("Unsupported encrypted vault blob format");
  }
  if (!isPlainObject(envelope.kdf) || !isPlainObject(envelope.aead) || typeof envelope.ciphertextB64 !== "string") {
    throw new Error("Invalid encrypted vault blob envelope");
  }
  const nonce = base64UrlToBytes(envelope.aead.nonceB64);
  const ct = base64UrlToBytes(envelope.ciphertextB64);
  if (nonce.length !== 12) {
    throw new Error("Invalid encrypted vault nonce");
  }
  const header = {
    format: CLUSTER_VAULT_BLOB_FORMAT,
    kdf: envelope.kdf,
    aead: {
      alg: "AES-256-GCM",
      nonceB64: envelope.aead.nonceB64,
    },
  };
  const aad = concatBytes(DOM_VAULT_BLOB_AAD, utf8Enc.encode(jcsStringify(header)));
  const pt = gcm(dek, nonce, aad).decrypt(ct);
  return JSON.parse(utf8Dec.decode(pt));
}

function decryptVaultBlob(envelope, passphrase) {
  if (!isPlainObject(envelope) || envelope.format !== CLUSTER_VAULT_BLOB_FORMAT) {
    throw new Error("Unsupported encrypted vault blob format");
  }
  if (!isPlainObject(envelope.kdf) || envelope.kdf.alg !== "scrypt") {
    throw new Error("Unsupported encrypted vault KDF");
  }
  if (!isPlainObject(envelope.aead) || envelope.aead.alg !== "AES-256-GCM") {
    throw new Error("Unsupported encrypted vault AEAD");
  }
  if (typeof envelope.ciphertextB64 !== "string") {
    throw new Error("Missing encrypted vault ciphertext");
  }

  const { N, r, p, saltB64 } = envelope.kdf;
  const salt = base64UrlToBytes(saltB64);
  const nonce = base64UrlToBytes(envelope.aead.nonceB64);
  const ct = base64UrlToBytes(envelope.ciphertextB64);
  if (salt.length < 16 || salt.length > 32 || nonce.length !== 12) {
    throw new Error("Invalid encrypted vault salt or nonce");
  }

  const { key, kdf } = deriveVaultKey(passphrase, salt, { N, r, p });
  const header = {
    format: CLUSTER_VAULT_BLOB_FORMAT,
    kdf,
    aead: {
      alg: "AES-256-GCM",
      nonceB64: envelope.aead.nonceB64,
    },
  };
  const aad = concatBytes(DOM_VAULT_BLOB_AAD, utf8Enc.encode(jcsStringify(header)));
  try {
    const pt = gcm(key, nonce, aad).decrypt(ct);
    const data = JSON.parse(utf8Dec.decode(pt));
    return { data, dek: key, kdf };
  } catch {
    key.fill(0);
    throw new Error("Incorrect vault passphrase or corrupted encrypted vault");
  }
}

// ----------------------------------------------------------------------------
// Resilient Encrypted-Blob-Only IndexedDB Persistence Driver
// ----------------------------------------------------------------------------

function createEncryptedIdbBlobDriver(idbFactory, dbName) {
  let dbPromise = null;

  function resetDb() {
    if (dbPromise) {
      dbPromise.then((db) => { try { db.close(); } catch {} }).catch(() => {});
      dbPromise = null;
    }
  }

  function openDb() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
      let req;
      try {
        req = idbFactory.open(dbName, CLUSTER_VAULT_DB_VERSION);
      } catch (err) {
        dbPromise = null;
        reject(err);
        return;
      }
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_VAULT_BLOBS)) {
          db.createObjectStore(STORE_VAULT_BLOBS, { keyPath: "id" });
        }
        // Purge any legacy v1 plaintext stores on upgrade so plaintext keys cannot linger
        if (db.objectStoreNames.contains(LEGACY_STORE_CLUSTERS)) {
          try { db.deleteObjectStore(LEGACY_STORE_CLUSTERS); } catch {}
        }
        if (db.objectStoreNames.contains(LEGACY_STORE_META)) {
          try { db.deleteObjectStore(LEGACY_STORE_META); } catch {}
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        db.onversionchange = () => {
          try { db.close(); } catch {}
          dbPromise = null;
        };
        db.onclose = () => {
          dbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => {
        dbPromise = null;
        reject(req.error || new Error("Failed to open IndexedDB encrypted vault"));
      };
      req.onblocked = () => {
        dbPromise = null;
        reject(new Error("IndexedDB encrypted vault open blocked"));
      };
    });
    return dbPromise;
  }

  async function runTxWithRetry(mode, fn) {
    let lastErr = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const db = await openDb();
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(STORE_VAULT_BLOBS, mode);
          const store = tx.objectStore(STORE_VAULT_BLOBS);
          let req;
          try {
            req = fn(store);
          } catch (err) {
            reject(err);
            return;
          }
          let resultValue;
          if (req && typeof req === "object" && "onsuccess" in req) {
            req.onsuccess = () => {
              resultValue = req.result;
            };
            req.onerror = () => reject(req.error || new Error("IndexedDB request failed"));
          }
          tx.oncomplete = () => resolve(resultValue);
          tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed"));
          tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
        });
      } catch (err) {
        lastErr = err;
        resetDb();
      }
    }
    throw lastErr || new Error("IndexedDB persistence failed");
  }

  return {
    async readPrimaryBlob() {
      const row = await runTxWithRetry("readonly", (s) => s.get(BLOB_PRIMARY_KEY));
      return row?.blob ? cloneRecord(row.blob) : null;
    },
    async writePrimaryBlob(blobObj) {
      await runTxWithRetry("readwrite", (s) =>
        s.put({
          id: BLOB_PRIMARY_KEY,
          blob: cloneRecord(blobObj),
          updatedAt: Date.now(),
        })
      );
    },
    async deletePrimaryBlob() {
      await runTxWithRetry("readwrite", (s) => s.delete(BLOB_PRIMARY_KEY));
    },
    async close() {
      resetDb();
    },
  };
}

function createInMemoryBlobDriver() {
  let primaryBlob = null;
  return {
    async readPrimaryBlob() {
      return primaryBlob ? cloneRecord(primaryBlob) : null;
    },
    async writePrimaryBlob(blobObj) {
      primaryBlob = cloneRecord(blobObj);
    },
    async deletePrimaryBlob() {
      primaryBlob = null;
    },
    async close() {},
  };
}

// ----------------------------------------------------------------------------
// Cluster Vault Store Factory
// ----------------------------------------------------------------------------

export function createClusterStore({
  dbName = CLUSTER_VAULT_DB_NAME,
  memoryOnly = false,
  indexedDBImpl = null,
  blobDriver = null,
  tabPinStorage = null,
} = {}) {
  const idb = memoryOnly ? null : indexedDBImpl || globalThis.indexedDB || null;
  const encryptedBlobDriver =
    blobDriver ||
    (idb && typeof idb.open === "function"
      ? createEncryptedIdbBlobDriver(idb, dbName)
      : createInMemoryBlobDriver());

  // Non-secret per-tab public nodeId pin storage (never stores keys or secrets!)
  const resolvedTabStorage =
    tabPinStorage ||
    (!memoryOnly && typeof globalThis !== "undefined" && globalThis.sessionStorage
      ? globalThis.sessionStorage
      : null);

  // Strict ES-module-closure RAM state (ZERO plaintext persistence by default!)
  const rootsByClusterId = new Map(); // clusterId -> RootRecord
  const nodesByKey = new Map(); // `${clusterId}:${nodeId}` -> NodeRecord
  const pendingCsrs = new Map(); // nodeId -> PendingCsrEntry
  const tabNodePins = new Map(); // clusterId -> public nodeId owned by this tab
  let activeClusterId = null;

  // Encrypted persistence state (opt-in via unlockEncryptedVault)
  let vaultMode = "ram"; // "ram" | "encrypted_idb"
  let vaultDek = null; // Uint8Array(32) held strictly in RAM closure while unlocked
  let vaultKdfMeta = null;
  let vaultLocked = false;
  let knownHasEncryptedBlob = false;
  let lastPersistenceError = null;

  // Serialized atomic mutation queue
  let mutationChain = Promise.resolve();
  function enqueueMutation(fn) {
    const next = mutationChain.then(fn, fn);
    mutationChain = next.catch(() => {});
    return next;
  }

  function readTabNodePin(clusterId) {
    const memPin = tabNodePins.get(clusterId);
    if (memPin && NODE_ID_RE.test(memPin)) return memPin;
    if (resolvedTabStorage) {
      try {
        const val = resolvedTabStorage.getItem(`${TAB_NODE_PIN_PREFIX}${clusterId}`);
        if (typeof val === "string" && NODE_ID_RE.test(val)) {
          tabNodePins.set(clusterId, val);
          return val;
        }
      } catch {}
    }
    return null;
  }

  function writeTabNodePin(clusterId, nodeId) {
    if (!CLUSTER_ID_RE.test(clusterId)) return;
    if (nodeId && NODE_ID_RE.test(nodeId)) {
      tabNodePins.set(clusterId, nodeId);
      if (resolvedTabStorage) {
        try {
          resolvedTabStorage.setItem(`${TAB_NODE_PIN_PREFIX}${clusterId}`, nodeId);
        } catch {}
      }
    } else {
      tabNodePins.delete(clusterId);
      if (resolvedTabStorage) {
        try {
          resolvedTabStorage.removeItem(`${TAB_NODE_PIN_PREFIX}${clusterId}`);
        } catch {}
      }
    }
  }

  const deletedClusterIds = new Set();
  const deletedNodeKeys = new Set();

  function runWithCrossTabVaultLock(fn) {
    const locksApi = typeof navigator !== "undefined" ? navigator.locks : null;
    if (locksApi && typeof locksApi.request === "function") {
      return locksApi.request(`phx_cluster_vault_write_${dbName}`, fn);
    }
    return fn();
  }

  function mergeRemoteDecryptedVaultState(remoteData) {
    if (!isPlainObject(remoteData)) return;
    if (Array.isArray(remoteData.roots)) {
      for (const r of remoteData.roots) {
        if (!isPlainObject(r) || typeof r.clusterId !== "string" || !CLUSTER_ID_RE.test(r.clusterId)) continue;
        if (deletedClusterIds.has(r.clusterId)) continue;
        const curRoot = rootsByClusterId.get(r.clusterId) || null;
        const mergedRoot = mergeRootRecordMonotonic(curRoot, r);
        if (mergedRoot) rootsByClusterId.set(r.clusterId, mergedRoot);
      }
    }
    if (Array.isArray(remoteData.nodes)) {
      for (const n of remoteData.nodes) {
        if (!isPlainObject(n) || typeof n.clusterId !== "string" || !CLUSTER_ID_RE.test(n.clusterId)) continue;
        const nid = n.nodeIdentity?.nodeId;
        if (typeof nid !== "string" || !NODE_ID_RE.test(nid)) continue;
        const k = compositeNodeKey(n.clusterId, nid);
        if (deletedClusterIds.has(n.clusterId) || deletedNodeKeys.has(k)) continue;
        const curNode = nodesByKey.get(k) || null;
        const mergedNode = mergeNodeRecordMonotonic(curNode, n);
        nodesByKey.set(k, mergedNode);
      }
    }
    if (Array.isArray(remoteData.pendingCsrs)) {
      for (const p of remoteData.pendingCsrs) {
        if (!isPlainObject(p) || typeof p.nodeId !== "string" || !NODE_ID_RE.test(p.nodeId)) continue;
        if (!pendingCsrs.has(p.nodeId)) {
          pendingCsrs.set(p.nodeId, cloneRecord(p));
        }
      }
    }
  }

  function serializeVaultState() {
    return {
      v: 2,
      roots: Array.from(rootsByClusterId.values()).map(cloneRecord),
      nodes: Array.from(nodesByKey.values()).map(cloneRecord),
      pendingCsrs: Array.from(pendingCsrs.values()).map(cloneRecord),
      activeClusterId,
    };
  }

  async function persistIfEncryptedEnabled() {
    if (vaultMode !== "encrypted_idb" || !vaultDek || !vaultKdfMeta || vaultLocked) {
      return;
    }
    try {
      await runWithCrossTabVaultLock(async () => {
        // Read-merge-write under cross-tab Web Lock so two tabs
        // with the encrypted vault unlocked never drop each other's newly created roots/nodes.
        const existingBlob = await encryptedBlobDriver.readPrimaryBlob();
        if (existingBlob && existingBlob.format === CLUSTER_VAULT_BLOB_FORMAT) {
          try {
            const remoteData = decryptVaultBlobWithKey(existingBlob, vaultDek);
            mergeRemoteDecryptedVaultState(remoteData);
          } catch {
            // Different passphrase/salt from an overwritten vault; proceed with local state
          }
        }
        const blob = encryptVaultBlobWithKey(serializeVaultState(), vaultDek, vaultKdfMeta);
        await encryptedBlobDriver.writePrimaryBlob(blob);
      });
      knownHasEncryptedBlob = true;
      lastPersistenceError = null;
    } catch (err) {
      lastPersistenceError = err?.message || "Failed to persist encrypted cluster vault";
      throw err;
    }
  }

  function resolveNodeRecordForTab(clusterId, explicitNodeId = null) {
    if (explicitNodeId && NODE_ID_RE.test(explicitNodeId)) {
      const exact = nodesByKey.get(compositeNodeKey(clusterId, explicitNodeId));
      if (exact) return exact;
    }
    const pinned = readTabNodePin(clusterId);
    if (pinned) {
      const hit = nodesByKey.get(compositeNodeKey(clusterId, pinned));
      if (hit) return hit;
    }
    let best = null;
    for (const nodeRec of nodesByKey.values()) {
      if (nodeRec.clusterId !== clusterId) continue;
      if (!best || (nodeRec.isController && !best.isController) || (nodeRec.updatedAt || 0) > (best.updatedAt || 0)) {
        best = nodeRec;
      }
    }
    return best;
  }

  function assembleClusterView(clusterId, explicitNodeId = null) {
    const nodeRec = resolveNodeRecordForTab(clusterId, explicitNodeId);
    const rootRec = rootsByClusterId.get(clusterId) || null;
    if (!nodeRec) return null;

    const certRole = nodeRec.nodeCert?.payload?.role || (nodeRec.isController ? "control" : "web");
    const hasControllerAccess = Boolean(nodeRec.isController && rootRec?.rootKeypair);
    const mergedPol = pickMonotonicPolicy(rootRec?.routingPolicy, nodeRec.routingPolicy);
    const mergedRev = pickMonotonicRevocation(rootRec?.revocationList, nodeRec.revocationList);
    const vk = canRoleHaveViewerKey(certRole)
      ? pickMonotonicViewerKey(rootRec, nodeRec)
      : { viewerKey: null, viewerKeyEpoch: 0, viewerKeyPolicy: null };

    return cloneRecord({
      clusterId,
      name: nodeRec.name || rootRec?.name || `Cluster ${clusterId.slice(0, 8)}`,
      isController: hasControllerAccess,
      rootKeypair: hasControllerAccess ? rootRec.rootKeypair : null,
      viewerKey: vk.viewerKey,
      viewerKeyEpoch: vk.viewerKeyEpoch,
      viewerKeyPolicy: vk.viewerKeyPolicy,
      nodeIdentity: nodeRec.nodeIdentity,
      controllerRebaseEpoch: Math.max(
        Number.isSafeInteger(rootRec?.controllerRebaseEpoch) &&
          rootRec.controllerRebaseEpoch >= 0 &&
          rootRec.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
          ? rootRec.controllerRebaseEpoch
          : 0,
        Number.isSafeInteger(nodeRec.controllerRebaseEpoch) &&
          nodeRec.controllerRebaseEpoch >= 0 &&
          nodeRec.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
          ? nodeRec.controllerRebaseEpoch
          : 0
      ),
      persistedTagCodeState: sanitizePersistedTagCodeState(nodeRec.persistedTagCodeState),
      verifiedRebaseCmds: mergeVerifiedRebaseCmds(rootRec?.verifiedRebaseCmds, nodeRec.verifiedRebaseCmds),
      nodeCert: nodeRec.nodeCert,
      routingPolicy: mergedPol,
      revocationList: mergedRev,
      knownNodes: {
        ...(rootRec?.knownNodes || {}),
        ...(nodeRec.knownNodes || {}),
      },
      createdAt: Math.min(rootRec?.createdAt || nodeRec.createdAt, nodeRec.createdAt),
      updatedAt: Math.max(rootRec?.updatedAt || 0, nodeRec.updatedAt || 0),
    });
  }

  function upsertValidatedRecordInMemory(validated, { pinTab = true } = {}) {
    const cid = validated.clusterId;
    const nid = validated.nodeIdentity.nodeId;
    const key = compositeNodeKey(cid, nid);
    deletedClusterIds.delete(cid);
    deletedNodeKeys.delete(key);

    // Update Cluster Root store ONLY if controller/rootKeypair present OR root already exists
    const existingRoot = rootsByClusterId.get(cid) || null;
    if (validated.rootKeypair || existingRoot) {
      const nextRoot = mergeRootRecordMonotonic(existingRoot, validated);
      if (nextRoot) {
        rootsByClusterId.set(cid, nextRoot);
      }
    }

    // Update composite node membership store (never overwrites other nodeIds!)
    const existingNode = nodesByKey.get(key) || null;
    const mergedNode = mergeNodeRecordMonotonic(existingNode, validated);
    nodesByKey.set(key, mergedNode);

    if (pinTab) {
      writeTabNodePin(cid, nid);
    }
    return assembleClusterView(cid, nid);
  }

  // --------------------------------------------------------------------------
  // Public Vault Security API (RAM-only default + Opt-in Encrypted IDB)
  // --------------------------------------------------------------------------

  async function hasEncryptedVault() {
    try {
      const blob = await encryptedBlobDriver.readPrimaryBlob();
      knownHasEncryptedBlob = Boolean(blob && blob.format === CLUSTER_VAULT_BLOB_FORMAT);
      return knownHasEncryptedBlob;
    } catch {
      return knownHasEncryptedBlob;
    }
  }

  function getVaultStatus() {
    const clusterIds = new Set();
    for (const n of nodesByKey.values()) clusterIds.add(n.clusterId);
    return {
      mode: vaultMode,
      locked: vaultLocked,
      hasEncryptedVault: knownHasEncryptedBlob,
      clusterCount: clusterIds.size,
      nodeCount: nodesByKey.size,
      lastPersistenceError,
    };
  }

  async function unlockEncryptedVault(passphrase, { scryptParams = DEFAULT_VAULT_SCRYPT_PARAMS } = {}) {
    return await enqueueMutation(async () => {
      if (typeof passphrase !== "string" || passphrase.length < 4) {
        throw new Error("Vault passphrase must be at least 4 characters");
      }
      const existingBlob = await encryptedBlobDriver.readPrimaryBlob();
      if (existingBlob) {
        const { data, dek, kdf } = decryptVaultBlob(existingBlob, passphrase);
        if (vaultDek) vaultDek.fill(0);
        vaultDek = dek;
        vaultKdfMeta = kdf;
        vaultMode = "encrypted_idb";
        vaultLocked = false;
        knownHasEncryptedBlob = true;

        // Monotonically hydrate roots, nodes, and pending CSRs from decrypted vault
        if (Array.isArray(data?.roots)) {
          for (const rawRoot of data.roots) {
            if (!isPlainObject(rawRoot) || !CLUSTER_ID_RE.test(rawRoot.clusterId || "")) continue;
            const validRootKp = validateRootKeypair(rawRoot.rootKeypair, rawRoot.clusterId);
            if (!validRootKp) continue;
            const existingRoot = rootsByClusterId.get(rawRoot.clusterId) || null;
            const mergedRoot = mergeRootRecordMonotonic(existingRoot, { ...rawRoot, rootKeypair: validRootKp });
            if (mergedRoot) rootsByClusterId.set(rawRoot.clusterId, mergedRoot);
          }
        }
        if (Array.isArray(data?.nodes)) {
          for (const rawNode of data.nodes) {
            if (!isPlainObject(rawNode) || !CLUSTER_ID_RE.test(rawNode.clusterId || "")) continue;
            const rootForNode = rootsByClusterId.get(rawNode.clusterId) || null;
            const validated = validateClusterRecord(
              {
                ...rawNode,
                rootKeypair: rawNode.isController && rootForNode ? rootForNode.rootKeypair : null,
              },
              { verifyCrypto: false }
            );
            upsertValidatedRecordInMemory(validated, { pinTab: false });
          }
        }
        if (Array.isArray(data?.pendingCsrs)) {
          for (const rawCsr of data.pendingCsrs) {
            if (isPlainObject(rawCsr) && isPlainObject(rawCsr.nodeIdentity)) {
              const id = validateNodeIdentity(rawCsr.nodeIdentity);
              if (!pendingCsrs.has(id.nodeId)) {
                pendingCsrs.set(id.nodeId, cloneRecord({ ...rawCsr, nodeIdentity: id }));
              }
            }
          }
        }
        if (!activeClusterId && typeof data?.activeClusterId === "string" && CLUSTER_ID_RE.test(data.activeClusterId)) {
          activeClusterId = data.activeClusterId;
        }
        await persistIfEncryptedEnabled();
      } else {
        const salt = randomBytes(16);
        const { key, kdf } = deriveVaultKey(passphrase, salt, scryptParams);
        if (vaultDek) vaultDek.fill(0);
        vaultDek = key;
        vaultKdfMeta = kdf;
        vaultMode = "encrypted_idb";
        vaultLocked = false;
        await persistIfEncryptedEnabled();
      }
      return getVaultStatus();
    });
  }

  async function lockEncryptedVault() {
    return await enqueueMutation(async () => {
      if (vaultDek) {
        vaultDek.fill(0);
        vaultDek = null;
      }
      vaultKdfMeta = null;
      rootsByClusterId.clear();
      nodesByKey.clear();
      pendingCsrs.clear();
      activeClusterId = null;
      const hasBlob = await hasEncryptedVault();
      vaultLocked = hasBlob;
      if (!hasBlob) {
        vaultMode = "ram";
      }
      return getVaultStatus();
    });
  }

  // --------------------------------------------------------------------------
  // CRUD & Atomic Serialized Updates
  // --------------------------------------------------------------------------

  async function listClusters() {
    const clusterIds = new Set();
    for (const nodeRec of nodesByKey.values()) {
      clusterIds.add(nodeRec.clusterId);
    }
    const out = [];
    for (const cid of clusterIds) {
      const view = assembleClusterView(cid);
      if (view) out.push(view);
    }
    return out.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  async function listClusterNodes(clusterId) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) return [];
    const out = [];
    for (const nodeRec of nodesByKey.values()) {
      if (nodeRec.clusterId === clusterId) {
        const view = assembleClusterView(clusterId, nodeRec.nodeIdentity.nodeId);
        if (view) out.push(view);
      }
    }
    return out.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  async function getClusterRoot(clusterId) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) return null;
    const r = rootsByClusterId.get(clusterId);
    return r ? cloneRecord(r) : null;
  }

  async function getCluster(clusterId, { nodeId = null } = {}) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      return null;
    }
    return assembleClusterView(clusterId, nodeId);
  }

  async function saveCluster(record, { pinTab = true } = {}) {
    return await enqueueMutation(async () => {
      const validated = validateClusterRecord(record, { verifyCrypto: false });
      validated.updatedAt = Date.now();
      const view = upsertValidatedRecordInMemory(validated, { pinTab });
      await persistIfEncryptedEnabled();
      return view;
    });
  }

  async function updateCluster(clusterId, mutatorFn, { nodeId = null } = {}) {
    if (typeof mutatorFn !== "function") {
      throw new TypeError("updateCluster requires a mutator function");
    }
    return await enqueueMutation(async () => {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        throw new Error("Invalid clusterId for updateCluster");
      }
      const current = assembleClusterView(clusterId, nodeId);
      if (!current) {
        throw new Error("Cluster not found in vault");
      }
      const next = await mutatorFn(cloneRecord(current));
      if (!next) {
        return current;
      }
      const validated = validateClusterRecord(next, { verifyCrypto: false });
      validated.updatedAt = Date.now();
      const view = upsertValidatedRecordInMemory(validated, { pinTab: true });
      await persistIfEncryptedEnabled();
      return view;
    });
  }

  async function deleteCluster(clusterId, { nodeId = null, deleteAllNodes = true } = {}) {
    return await enqueueMutation(async () => {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        return false;
      }
      if (nodeId && !deleteAllNodes) {
        const k = compositeNodeKey(clusterId, nodeId);
        nodesByKey.delete(k);
        deletedNodeKeys.add(k);
        if (readTabNodePin(clusterId) === nodeId) {
          writeTabNodePin(clusterId, null);
        }
      } else {
        for (const [k, v] of Array.from(nodesByKey.entries())) {
          if (v.clusterId === clusterId) nodesByKey.delete(k);
        }
        rootsByClusterId.delete(clusterId);
        deletedClusterIds.add(clusterId);
        writeTabNodePin(clusterId, null);
      }
      if (activeClusterId === clusterId) {
        const remaining = await listClusters();
        activeClusterId = remaining.length > 0 ? remaining[0].clusterId : null;
      }
      await persistIfEncryptedEnabled();
      return true;
    });
  }

  async function getActiveClusterId() {
    return typeof activeClusterId === "string" && CLUSTER_ID_RE.test(activeClusterId)
      ? activeClusterId
      : null;
  }

  async function setActiveClusterId(clusterId) {
    return await enqueueMutation(async () => {
      if (clusterId === null || clusterId === undefined || clusterId === "") {
        activeClusterId = null;
        await persistIfEncryptedEnabled();
        return null;
      }
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
        throw new Error("Invalid active clusterId");
      }
      activeClusterId = clusterId;
      await persistIfEncryptedEnabled();
      return activeClusterId;
    });
  }

  async function savePendingCsr(entry) {
    return await enqueueMutation(async () => {
      if (!isPlainObject(entry)) {
        throw new Error("Pending CSR entry must be a plain object");
      }
      const nodeIdentity = validateNodeIdentity(entry.nodeIdentity);
      const normalized = {
        nodeIdentity,
        requestedRole: String(entry.requestedRole || "web"),
        requestedVariant: String(entry.requestedVariant || "primary"),
        requestedLabel: String(entry.requestedLabel || nodeIdentity.nodeId),
        createdAt: Number.isSafeInteger(entry.createdAt) && entry.createdAt > 0 ? entry.createdAt : Date.now(),
      };
      pendingCsrs.set(nodeIdentity.nodeId, normalized);
      await persistIfEncryptedEnabled();
      return cloneRecord(normalized);
    });
  }

  async function getPendingCsr(nodeId) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      return null;
    }
    const hit = pendingCsrs.get(nodeId);
    return hit ? cloneRecord(hit) : null;
  }

  async function listPendingCsrs() {
    return Array.from(pendingCsrs.values())
      .map(cloneRecord)
      .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  }

  async function deletePendingCsr(nodeId) {
    return await enqueueMutation(async () => {
      if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
        return false;
      }
      pendingCsrs.delete(nodeId);
      await persistIfEncryptedEnabled();
      return true;
    });
  }

  // --------------------------------------------------------------------------
  // Encrypted Portable Backup / Restore
  // --------------------------------------------------------------------------

  async function exportClusterBackup(clusterIdOrAll, passphrase, opts = {}) {
    let records;
    if (clusterIdOrAll === null || clusterIdOrAll === undefined || clusterIdOrAll === "all" || clusterIdOrAll === "") {
      records = [];
      for (const nodeRec of nodesByKey.values()) {
        const view = assembleClusterView(nodeRec.clusterId, nodeRec.nodeIdentity.nodeId);
        if (view) records.push(view);
      }
      if (records.length === 0) {
        throw new Error("No clusters stored in vault to export");
      }
    } else {
      const rec = await getCluster(clusterIdOrAll);
      if (!rec) {
        throw new Error("Cluster not found in vault");
      }
      records = [rec];
    }

    const payload = {
      schema: CLUSTER_VAULT_BACKUP_SCHEMA,
      exportedAt: Date.now(),
      clusters: records,
    };
    return encryptClusterBackup(payload, passphrase, opts);
  }

  async function importClusterBackup(blobText, passphrase) {
    return await enqueueMutation(async () => {
      const decrypted = decryptClusterBackup(blobText, passphrase);
      let rawList;
      if (
        isPlainObject(decrypted) &&
        decrypted.schema === CLUSTER_VAULT_BACKUP_SCHEMA &&
        Array.isArray(decrypted.clusters)
      ) {
        rawList = decrypted.clusters;
      } else if (isPlainObject(decrypted) && typeof decrypted.clusterId === "string") {
        rawList = [decrypted];
      } else {
        throw new Error("Unrecognized cluster vault backup payload");
      }

      if (rawList.length === 0) {
        throw new Error("Backup contains no cluster records");
      }

      // Validate all records cryptographically before mutating state (atomic fail-closed)
      const validatedList = rawList.map((raw) => validateClusterRecord(raw, { verifyCrypto: true }));

      const importedIds = [];
      for (const incoming of validatedList) {
        upsertValidatedRecordInMemory(incoming, { pinTab: true });
        if (!importedIds.includes(incoming.clusterId)) {
          importedIds.push(incoming.clusterId);
        }
      }

      if (!activeClusterId && importedIds.length > 0) {
        activeClusterId = importedIds[0];
      }
      await persistIfEncryptedEnabled();

      return {
        imported: importedIds,
        count: importedIds.length,
      };
    });
  }

  return {
    get backend() {
      return vaultMode === "encrypted_idb" ? "encrypted_idb" : "memory";
    },
    getVaultStatus,
    hasEncryptedVault,
    unlockEncryptedVault,
    lockEncryptedVault,
    clearRamSecrets: lockEncryptedVault,
    listClusters,
    listClusterNodes,
    getClusterRoot,
    getCluster,
    saveCluster,
    updateCluster,
    deleteCluster,
    getActiveClusterId,
    setActiveClusterId,
    setTabNodePin: writeTabNodePin,
    getTabNodePin: readTabNodePin,
    savePendingCsr,
    getPendingCsr,
    listPendingCsrs,
    deletePendingCsr,
    exportClusterBackup,
    importClusterBackup,
    close: () => encryptedBlobDriver.close(),
  };
}

let defaultStoreInstance = null;

export function getDefaultClusterStore() {
  if (!defaultStoreInstance) {
    defaultStoreInstance = createClusterStore();
  }
  return defaultStoreInstance;
}

export function listClusters() {
  return getDefaultClusterStore().listClusters();
}

export function getCluster(clusterId, opts) {
  return getDefaultClusterStore().getCluster(clusterId, opts);
}

export function saveCluster(record, opts) {
  return getDefaultClusterStore().saveCluster(record, opts);
}

export function updateCluster(clusterId, mutatorFn, opts) {
  return getDefaultClusterStore().updateCluster(clusterId, mutatorFn, opts);
}

export function deleteCluster(clusterId, opts) {
  return getDefaultClusterStore().deleteCluster(clusterId, opts);
}

export function getActiveClusterId() {
  return getDefaultClusterStore().getActiveClusterId();
}

export function setActiveClusterId(clusterId) {
  return getDefaultClusterStore().setActiveClusterId(clusterId);
}

export function exportClusterBackup(clusterIdOrAll, passphrase, opts) {
  return getDefaultClusterStore().exportClusterBackup(clusterIdOrAll, passphrase, opts);
}

export function importClusterBackup(blobText, passphrase) {
  return getDefaultClusterStore().importClusterBackup(blobText, passphrase);
}

export function unlockEncryptedVault(passphrase, opts) {
  return getDefaultClusterStore().unlockEncryptedVault(passphrase, opts);
}

export function lockEncryptedVault() {
  return getDefaultClusterStore().lockEncryptedVault();
}
