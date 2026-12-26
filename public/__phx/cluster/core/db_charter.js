// Pure ML-DSA-87 Database HA Charter verification, lineage comparison,
// and eligibility helpers shared by browser and Signal Worker DO.
import {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  CLUSTER_ID_RE,
  NODE_ID_RE,
  SHA512_HEX_RE,
  isPlainObject,
  hasExactKeys,
  base64UrlToBytes,
  concatParts,
  jcsStringify,
  utf8Enc,
} from "./jcs_and_ids.js";

export const HA_PROTO_VERSION = 1;
export const SUPPORTED_PG_MAJORS = Object.freeze([17, 18, 19]);
export const DEFAULT_PG_MAJOR = 19;
export const VALID_DB_MODES = Object.freeze(["local_primary", "replicated_ha", "external"]);
export const VALID_DB_ENGINES = Object.freeze(["postgres", "sqlite"]);
export const VALID_DB_SYNC_POLICIES = Object.freeze(["async", "sync"]);
export const VALID_DB_SYNC_DEGRADE = Object.freeze(["manual_warn", "auto_degrade_10s", "strict"]);
export const VALID_DB_ELIGIBLE_ROLES = Object.freeze(["control", "db", "web"]);
export const VALID_EXTERNAL_AUTH_METHODS = Object.freeze(["scram-sha-256", "md5", "cleartext"]);
export const DB_LEASE_MIN_TTL_MS = 5_000;
export const DB_LEASE_MAX_TTL_MS = 60_000;
export const DB_LEASE_DEFAULT_TTL_MS = 20_000;
export const DB_HANDOFF_TTL_MS = 15_000;
export const DB_LEASE_SAFETY_MARGIN_MS = 2_000;
export const MAX_ELIGIBLE_NODE_IDS = 32;

export const PG_LSN_RE = /^[0-9A-Fa-f]{1,8}\/[0-9A-Fa-f]{1,8}$/;
export const PG_SYSTEM_ID_RE = /^[0-9]{1,20}$/;
export const CHARTER_DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
const RESERVED_DB_NAMES = new Set(["postgres", "template0", "template1"]);

export const DOM_DB_CHARTER = utf8Enc.encode("phx.page/cluster/db-charter/v1\0");

export const DB_CHARTER_PAYLOAD_KEYS = Object.freeze([
  "autoFailover",
  "charterEpoch",
  "clusterId",
  "dbName",
  "eligibleNodeIds",
  "eligibleRoles",
  "engine",
  "externalAllowedAuth",
  "externalTargetHash",
  "leaseTtlMs",
  "mode",
  "rootPubKeyB64",
  "syncDegradePolicy",
  "syncPolicy",
  "updatedAt",
  "v",
]);

export const DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR = Object.freeze([
  "autoFailover",
  "charterEpoch",
  "clusterId",
  "dbName",
  "eligibleNodeIds",
  "eligibleRoles",
  "engine",
  "externalAllowedAuth",
  "externalTargetHash",
  "leaseTtlMs",
  "mode",
  "pgMajor",
  "rootPubKeyB64",
  "syncDegradePolicy",
  "syncPolicy",
  "updatedAt",
  "v",
]);

export function isSupportedPgMajor(val) {
  return Number.isInteger(val) && SUPPORTED_PG_MAJORS.includes(val);
}

export function getCharterPgMajor(charterPayload) {
  if (!charterPayload || typeof charterPayload !== "object") return null;
  if (isSupportedPgMajor(charterPayload.pgMajor)) return charterPayload.pgMajor;
  return charterPayload.engine === "postgres" ? 17 : null;
}

export function isValidCharterDbName(name) {
  return typeof name === "string" && CHARTER_DB_NAME_RE.test(name) && !RESERVED_DB_NAMES.has(name);
}

export function isValidPgLsn(raw) {
  return typeof raw === "string" && PG_LSN_RE.test(raw);
}

export function isValidSystemId(raw) {
  return typeof raw === "string" && PG_SYSTEM_ID_RE.test(raw);
}

export function pgLsnToBigInt(raw) {
  if (!isValidPgLsn(raw)) return null;
  const slash = raw.indexOf("/");
  const hi = BigInt("0x" + raw.slice(0, slash));
  const lo = BigInt("0x" + raw.slice(slash + 1));
  return (hi << 32n) | lo;
}

export function compareTimelineLsn(a, b) {
  const tlA = Number.isSafeInteger(a?.timeline) && a.timeline >= 0 ? a.timeline : 0;
  const tlB = Number.isSafeInteger(b?.timeline) && b.timeline >= 0 ? b.timeline : 0;
  if (tlA !== tlB) return tlA < tlB ? -1 : 1;
  const lsnA = pgLsnToBigInt(a?.lsn || "0/0");
  const lsnB = pgLsnToBigInt(b?.lsn || "0/0");
  if (lsnA === null || lsnB === null) return 0;
  return lsnA < lsnB ? -1 : lsnA > lsnB ? 1 : 0;
}

export function normalizeDbCharterFields(fields = {}) {
  const mode = typeof fields.mode === "string" ? fields.mode : "local_primary";
  if (!VALID_DB_MODES.includes(mode)) throw new Error("Invalid dbCharter mode");
  const engine = typeof fields.engine === "string" ? fields.engine : "postgres";
  if (!VALID_DB_ENGINES.includes(engine)) throw new Error("Invalid dbCharter engine");
  if (!isValidCharterDbName(fields.dbName)) throw new Error("Invalid dbCharter dbName");
  const charterEpoch = fields.charterEpoch;
  if (!Number.isSafeInteger(charterEpoch) || charterEpoch < 1) {
    throw new Error("Invalid dbCharter charterEpoch");
  }
  const syncPolicy = fields.syncPolicy === undefined ? "async" : fields.syncPolicy;
  if (!VALID_DB_SYNC_POLICIES.includes(syncPolicy)) throw new Error("Invalid dbCharter syncPolicy");
  const syncDegradePolicy =
    fields.syncDegradePolicy === undefined ? "manual_warn" : fields.syncDegradePolicy;
  if (!VALID_DB_SYNC_DEGRADE.includes(syncDegradePolicy)) {
    throw new Error("Invalid dbCharter syncDegradePolicy");
  }
  const autoFailover = Boolean(fields.autoFailover);
  const leaseTtlMs = fields.leaseTtlMs === undefined ? DB_LEASE_DEFAULT_TTL_MS : fields.leaseTtlMs;
  if (!Number.isSafeInteger(leaseTtlMs) || leaseTtlMs < DB_LEASE_MIN_TTL_MS || leaseTtlMs > DB_LEASE_MAX_TTL_MS) {
    throw new Error("Invalid dbCharter leaseTtlMs");
  }

  const rawRoles = Array.isArray(fields.eligibleRoles) ? fields.eligibleRoles : ["control", "db", "web"];
  const roleSet = new Set();
  for (const r of rawRoles) {
    if (typeof r !== "string" || !VALID_DB_ELIGIBLE_ROLES.includes(r)) {
      throw new Error("Invalid dbCharter eligibleRoles entry");
    }
    roleSet.add(r);
  }
  const eligibleRoles = Array.from(roleSet).sort();

  const rawIds = Array.isArray(fields.eligibleNodeIds) ? fields.eligibleNodeIds : [];
  if (rawIds.length > MAX_ELIGIBLE_NODE_IDS) throw new Error("Too many dbCharter eligibleNodeIds");
  const idSet = new Set();
  for (const id of rawIds) {
    if (typeof id !== "string" || !NODE_ID_RE.test(id)) {
      throw new Error("Invalid dbCharter eligibleNodeIds entry");
    }
    idSet.add(id);
  }
  const eligibleNodeIds = Array.from(idSet).sort();
  if (mode === "replicated_ha" && eligibleRoles.length === 0 && eligibleNodeIds.length === 0) {
    throw new Error("replicated_ha dbCharter requires at least one eligible role or nodeId");
  }

  const rawAuth = Array.isArray(fields.externalAllowedAuth) ? fields.externalAllowedAuth : ["scram-sha-256"];
  const authSet = new Set();
  for (const m of rawAuth) {
    if (typeof m !== "string" || !VALID_EXTERNAL_AUTH_METHODS.includes(m)) {
      throw new Error("Invalid dbCharter externalAllowedAuth entry");
    }
    authSet.add(m);
  }
  const externalAllowedAuth = Array.from(authSet).sort();
  if (mode === "external" && externalAllowedAuth.length === 0) {
    throw new Error("external dbCharter requires at least one allowed auth method");
  }

  let externalTargetHash = fields.externalTargetHash === undefined ? null : fields.externalTargetHash;
  if (mode === "external") {
    if (typeof externalTargetHash !== "string" || !SHA512_HEX_RE.test(externalTargetHash.toLowerCase())) {
      throw new Error("external dbCharter requires valid SHA-512 externalTargetHash");
    }
    externalTargetHash = externalTargetHash.toLowerCase();
  } else if (externalTargetHash !== null) {
    throw new Error("Non-external dbCharter must set externalTargetHash to null");
  }

  const updatedAt = fields.updatedAt === undefined ? Date.now() : fields.updatedAt;
  if (!Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error("Invalid dbCharter updatedAt");
  }

  let hasPgMajor = false;
  let pgMajor;
  if (fields.pgMajor !== undefined) {
    hasPgMajor = true;
    if (engine === "postgres") {
      if (!isSupportedPgMajor(fields.pgMajor)) {
        throw new Error("Invalid dbCharter pgMajor");
      }
      pgMajor = fields.pgMajor;
    } else if (fields.pgMajor !== null) {
      throw new Error("Non-PostgreSQL dbCharter must set pgMajor to null");
    } else {
      pgMajor = null;
    }
  }

  return {
    v: 1,
    charterEpoch,
    mode,
    ...(hasPgMajor ? { pgMajor } : {}),
    engine,
    dbName: fields.dbName,
    eligibleRoles,
    eligibleNodeIds,
    syncPolicy,
    syncDegradePolicy,
    autoFailover,
    leaseTtlMs,
    externalTargetHash,
    externalAllowedAuth,
    updatedAt,
  };
}

export function isNodeEligibleForDbCharter(charterPayload, nodeId, nodeRole) {
  if (!charterPayload || typeof charterPayload !== "object") return false;
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) return false;
  if (typeof nodeRole !== "string" || !VALID_DB_ELIGIBLE_ROLES.includes(nodeRole)) return false;
  if (Array.isArray(charterPayload.eligibleNodeIds) && charterPayload.eligibleNodeIds.length > 0) {
    return charterPayload.eligibleNodeIds.includes(nodeId);
  }
  return Array.isArray(charterPayload.eligibleRoles) && charterPayload.eligibleRoles.includes(nodeRole);
}

export function computeExternalTargetHash(sha512HexFn, { clusterId, wssUrl, username, dbName, allowedAuth = ["scram-sha-256"] }) {
  if (typeof sha512HexFn !== "function") throw new TypeError("sha512Hex function required");
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) throw new Error("Invalid clusterId");
  if (typeof wssUrl !== "string" || !wssUrl.startsWith("wss://")) throw new Error("External DB URL must use wss://");
  if (typeof username !== "string" || !username.trim()) throw new Error("Invalid external DB username");
  if (!isValidCharterDbName(dbName)) throw new Error("Invalid external DB name");
  const sortedAuth = Array.from(new Set(allowedAuth)).sort();
  return sha512HexFn(
    jcsStringify({
      allowedAuth: sortedAuth,
      dbName,
      salt: clusterId,
      username: username.trim(),
      wssUrl: wssUrl.trim(),
    })
  );
}

export function createDbCharterVerifier({ mlDsaVerifySafe, deriveClusterId }) {
  return function verifyDbCharter(
    signedCharter,
    { expectedClusterId = null, currentEpoch = 0, requireStrictlyNewer = false } = {}
  ) {
    if (!isPlainObject(signedCharter) || !isPlainObject(signedCharter.payload) || typeof signedCharter.sigB64 !== "string") {
      return { ok: false, error: "Malformed dbCharter envelope" };
    }
    const p = signedCharter.payload;
    const hasPgMajorKey = hasExactKeys(p, DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR);
    if (!hasPgMajorKey && !hasExactKeys(p, DB_CHARTER_PAYLOAD_KEYS)) {
      return { ok: false, error: "Unexpected keys in dbCharter payload" };
    }
    if (p.v !== 1) return { ok: false, error: "Unsupported dbCharter version" };
    if (hasPgMajorKey) {
      if (p.engine === "postgres") {
        if (!isSupportedPgMajor(p.pgMajor)) {
          return { ok: false, error: "Invalid dbCharter pgMajor" };
        }
      } else if (p.pgMajor !== null) {
        return { ok: false, error: "Non-PostgreSQL dbCharter must set pgMajor to null" };
      }
    }
    if (typeof p.clusterId !== "string" || !CLUSTER_ID_RE.test(p.clusterId)) {
      return { ok: false, error: "Invalid dbCharter clusterId" };
    }
    if (expectedClusterId !== null && p.clusterId !== expectedClusterId) {
      return { ok: false, error: "dbCharter clusterId mismatch" };
    }
    if (typeof p.rootPubKeyB64 !== "string") {
      return { ok: false, error: "Invalid dbCharter rootPubKeyB64" };
    }

    let rootPubKey;
    let sigBytes;
    try {
      rootPubKey = base64UrlToBytes(p.rootPubKeyB64);
      sigBytes = base64UrlToBytes(signedCharter.sigB64);
    } catch {
      return { ok: false, error: "Malformed base64url encoding in dbCharter" };
    }
    if (rootPubKey.length !== ML_DSA_87_PUB_BYTES || sigBytes.length !== ML_DSA_87_SIG_BYTES) {
      return { ok: false, error: "Invalid ML-DSA-87 key or signature length in dbCharter" };
    }
    if (deriveClusterId(rootPubKey) !== p.clusterId) {
      return { ok: false, error: "dbCharter clusterId does not match rootPubKey" };
    }

    let normalized;
    try {
      normalized = normalizeDbCharterFields(p);
    } catch (err) {
      return { ok: false, error: err?.message || "Invalid dbCharter payload fields" };
    }
    // Enforce canonical sorted arrays & lowercase hash (prevent signature malleability)
    if (
      jcsStringify(p.eligibleRoles) !== jcsStringify(normalized.eligibleRoles) ||
      jcsStringify(p.eligibleNodeIds) !== jcsStringify(normalized.eligibleNodeIds) ||
      jcsStringify(p.externalAllowedAuth) !== jcsStringify(normalized.externalAllowedAuth) ||
      p.externalTargetHash !== normalized.externalTargetHash ||
      p.autoFailover !== normalized.autoFailover ||
      (hasPgMajorKey && p.pgMajor !== normalized.pgMajor)
    ) {
      return { ok: false, error: "Non-canonical dbCharter fields" };
    }

    if (requireStrictlyNewer ? p.charterEpoch <= currentEpoch : p.charterEpoch < currentEpoch) {
      return { ok: false, error: "dbCharter epoch rollback rejected" };
    }

    const signingInput = concatParts(DOM_DB_CHARTER, utf8Enc.encode(jcsStringify(p)));
    if (!mlDsaVerifySafe(sigBytes, signingInput, rootPubKey)) {
      return { ok: false, error: "Invalid dbCharter ML-DSA-87 signature" };
    }
    return { ok: true, payload: p, rootPubKey };
  };
}
