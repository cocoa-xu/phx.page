// Low-level encrypted IndexedDB blob persistence driver, scrypt + AES-256-GCM
// vault blob codec, cross-tab Web Lock wrapper, and non-secret tab pin storage.
import { scrypt, gcm } from "../../vendor/pqc_core.min.mjs";
import {
  CLUSTER_ID_RE,
  NODE_ID_RE,
  isPlainObject,
  bytesToBase64Url,
  base64UrlToBytes,
  jcsStringify,
  utf8Enc,
} from "./core/jcs_and_ids.js";
import {
  MIN_SCRYPT_N,
  MAX_SCRYPT_N,
  isPowerOfTwo,
  randomBytes,
} from "./core/backup_codec.js";
import { concatBytes } from "./crypto_identity.js";

export const CLUSTER_VAULT_DB_NAME = "phx_cluster_vault_v1";
export const CLUSTER_VAULT_DB_VERSION = 2;
export const CLUSTER_VAULT_BLOB_FORMAT = "phx.cluster.vault-blob/1";
export const DEFAULT_VAULT_SCRYPT_PARAMS = Object.freeze({ N: 1 << 15, r: 8, p: 1 });
export const MIN_NEW_VAULT_PASSPHRASE_LENGTH = 10;

const STORE_VAULT_BLOBS = "vault_blobs";
const BLOB_PRIMARY_KEY = "primary";
const LEGACY_STORE_CLUSTERS = "clusters";
const LEGACY_STORE_META = "meta";
const TAB_NODE_PIN_PREFIX = "phx_cluster_tab_node_";

const utf8Dec = new TextDecoder("utf-8", { fatal: true });
const DOM_VAULT_BLOB_AAD = utf8Enc.encode("phx.cluster.vault-blob/1\0");

export function cloneRecord(obj) {
  if (obj === null || obj === undefined) return obj;
  if (typeof structuredClone === "function") {
    return structuredClone(obj);
  }
  return JSON.parse(JSON.stringify(obj));
}

export function kdfMetaMatches(a, b) {
  if (!isPlainObject(a) || !isPlainObject(b)) return false;
  return (
    a.alg === b.alg &&
    a.N === b.N &&
    a.r === b.r &&
    a.p === b.p &&
    a.saltB64 === b.saltB64
  );
}

// ----------------------------------------------------------------------------
// Vault Blob Encryption (scrypt + AES-256-GCM, RAM-cached DEK)
// ----------------------------------------------------------------------------

export function deriveVaultKey(passphrase, saltBytes, scryptParams = DEFAULT_VAULT_SCRYPT_PARAMS) {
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

export function encryptVaultBlobWithKey(payloadObj, dekBytes, kdfMeta) {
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

export function decryptVaultBlobWithKey(envelope, dek) {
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

export function decryptVaultBlob(envelope, passphrase) {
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

export function createEncryptedIdbBlobDriver(idbFactory, dbName) {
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
      if (!dbPromise && typeof idbFactory.databases === "function") {
        try {
          const dbs = await idbFactory.databases();
          if (Array.isArray(dbs) && !dbs.some((d) => d && d.name === dbName)) {
            return null;
          }
        } catch {
          // Fall through to openDb when databases() is unavailable or blocked
        }
      }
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

export function createInMemoryBlobDriver() {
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

export function runWithCrossTabVaultLock(locksImpl, dbName, fn) {
  const locksApi = locksImpl || (typeof navigator !== "undefined" ? navigator.locks : null);
  if (locksApi && typeof locksApi.request === "function") {
    return locksApi.request(`phx_cluster_vault_write_${dbName}`, fn);
  }
  return fn();
}

export function createTabPinManager(resolvedTabStorage) {
  const tabNodePins = new Map();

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

  return { readTabNodePin, writeTabNodePin };
}
