// Cluster vault record validators, persisted tag code state sanitizers, and
// verified rebase command sanitizers.
import {
  CLUSTER_ID_RE,
  NODE_ID_RE,
  SHA512_HEX_RE,
  ML_DSA_87_PUB_BYTES,
  CONTROL_CHAR_RE,
  isPlainObject,
  base64UrlToBytes,
} from "./core/jcs_and_ids.js";
import {
  ML_DSA_87_SEC_BYTES,
  deriveClusterId,
  deriveNodeId,
  sha512Hex,
  computeClusterViewerKnockHash,
  verifyNodeCertificate,
  verifyRoutingPolicy,
  verifyRevocationList,
  verifyViewerKeyPolicy,
} from "./crypto_identity.js";
import { cloneRecord } from "./vault_idb.js";

const PERSISTED_TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
const PERSISTED_RESERVED_TAGS = Object.freeze(
  new Set(["primary", "all", "none", "default", "constructor", "prototype"])
);
const PERSISTED_HEX64_RE = /^[0-9a-f]{64}$/;
const PERSISTED_NODE_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const PERSISTED_B64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_PERSISTED_TAGS = 32;
export const MAX_PERSISTED_EPOCH = 1e12;
export const MAX_PERSISTED_TOMBSTONES = 256;
export const TOMBSTONE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const TAG_REBASE_MAX_TTL_MS = 600_000;
const PROJECT_SLUG_RE = /^[a-z][a-z0-9_-]{0,40}$/;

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

export function compositeNodeKey(clusterId, nodeId) {
  return `${clusterId}:${nodeId}`;
}

export function canRoleHaveViewerKey(role) {
  return role === "control" || role === "web";
}

export function sanitizeClusterName(rawName, fallbackClusterId) {
  const s = typeof rawName === "string" ? rawName.trim() : "";
  if (s.length >= 1 && s.length <= 64 && !CONTROL_CHAR_RE.test(s)) {
    return s;
  }
  return `Cluster ${String(fallbackClusterId || "").slice(0, 8)}`;
}

export function sanitizeBoundProjectSlug(raw, { strict = false } = {}) {
  if (raw === null || raw === undefined || raw === "") return null;
  if (typeof raw === "string") {
    const trimmed = raw.trim().toLowerCase();
    if (PROJECT_SLUG_RE.test(trimmed)) return trimmed;
  }
  if (strict) {
    throw new Error("Invalid boundProjectSlug in cluster record");
  }
  return null;
}

export function sanitizePersistedTagCodeState(raw) {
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
    const lastRebaseFromTag = isValidStoredTag(st.lastRebaseFromTag)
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

export function comparePersistedTagVersion(a, b) {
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

export function mergePersistedTagCodeState(existing, incoming) {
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

export function mergeVerifiedRebaseCmds(existing, incoming) {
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

export function validateNodeIdentity(nodeIdentity) {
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

export function validateRootKeypair(rootKeypair, expectedClusterId) {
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

export function viewerKeyMatchesPolicy(clusterId, viewerKey, viewerKeyPolicy) {
  if (typeof clusterId !== "string" || typeof viewerKey !== "string" || !viewerKey) return false;
  const expectedHash = viewerKeyPolicy?.payload?.viewerKnockHash;
  if (typeof expectedHash !== "string" || !SHA512_HEX_RE.test(expectedHash)) return false;
  try {
    return computeClusterViewerKnockHash(clusterId, viewerKey) === expectedHash;
  } catch {
    return false;
  }
}

export function validateClusterRecord(record, { verifyCrypto = false } = {}) {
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
  const originatedAt =
    Number.isSafeInteger(record.originatedAt) && record.originatedAt > 0
      ? record.originatedAt
      : createdAt;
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
  const boundProjectSlug = sanitizeBoundProjectSlug(record.boundProjectSlug, { strict: true });
  const approvalMode =
    record.approvalMode === "approval" || record.approvalMode === "secret" || record.approvalMode === "open"
      ? record.approvalMode
      : null;

  return {
    clusterId,
    name: sanitizeClusterName(record.name, clusterId),
    isController: Boolean(rootKeypair && isController),
    rootKeypair,
    boundProjectSlug: rootKeypair ? boundProjectSlug : null,
    approvalMode: rootKeypair ? approvalMode : null,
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
    originatedAt,
    updatedAt,
  };
}
