// Encrypted cluster backup codec (scrypt + AES-256-GCM) and recovery key
// generator. Browser-only cluster-core module (never imported by Signal Worker).
import { scrypt, gcm } from "../../../vendor/pqc_core.min.mjs";
import {
  isPlainObject,
  toUint8Array,
  concatParts,
  base32LowerEncode,
  bytesToBase64Url,
  base64UrlToBytes,
  jcsStringify,
  utf8Enc,
} from "./jcs_and_ids.js";

export const CLUSTER_BACKUP_FORMAT = "phx.cluster.backup/1";
export const DEFAULT_SCRYPT_PARAMS = Object.freeze({ N: 1 << 15, r: 8, p: 1 });
export const MIN_SCRYPT_N = 1 << 10;
export const MAX_SCRYPT_N = 1 << 18;

const utf8Dec = new TextDecoder("utf-8", { fatal: true });
const DOM_BACKUP_AAD = utf8Enc.encode("phx.cluster.backup/1\0");

export function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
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

  const aad = concatParts(DOM_BACKUP_AAD, utf8Enc.encode(jcsStringify(header)));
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
  const aad = concatParts(DOM_BACKUP_AAD, utf8Enc.encode(jcsStringify(header)));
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
