// PQC AES-256-GCM bidirectional frame channel, SAS derivation, and handshake
// transcript/PSK/HKDF helpers shared by PqcHandshakeInitiator and Responder.
import { sha512, hkdf, gcm } from "../../vendor/pqc_core.min.mjs";
import {
  CLUSTER_ID_RE,
  toUint8Array,
  bytesToBase64Url,
  jcsStringify,
  utf8Enc,
} from "./core/jcs_and_ids.js";
import { concatBytes } from "./crypto_identity.js";

export const HYBRID_KEM_PUB_BYTES = 1665;
export const HYBRID_KEM_CT_BYTES = 1665;
export const HYBRID_KEM_SS_BYTES = 32;
export const PQC_PROTO_VERSION = "phx-pqc-v1";

const SAS_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"; // Excludes 0, O, 1, I, L
const MAX_U64 = (1n << 64n) - 1n;
const utf8Dec = new TextDecoder("utf-8", { fatal: true });

const DOM_PQC_TH1 = utf8Enc.encode("phx-pqc-th1-v1\0");
const DOM_PQC_TH2 = utf8Enc.encode("phx-pqc-th2-v1\0");
const DOM_PQC_PSK = utf8Enc.encode("phx-psk-v1:");
const DOM_PQC_SAS = utf8Enc.encode("phx-pqc-sas-v1\0");
const DOM_PQC_FRAME = utf8Enc.encode("phx-pqc-frame-v1\0");

const DIR_PREFIX_I2R = new Uint8Array([0x69, 0x32, 0x72, 0x00]); // "i2r\0"
const DIR_PREFIX_R2I = new Uint8Array([0x72, 0x32, 0x69, 0x00]); // "r2i\0"
const DIR_BYTES_I2R = utf8Enc.encode("i2r");
const DIR_BYTES_R2I = utf8Enc.encode("r2i");

export function resolveNow(nowOpt) {
  const val = typeof nowOpt === "function" ? nowOpt() : nowOpt;
  if (val === undefined || val === null) return Date.now();
  return val;
}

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

  deriveSubChannel(label) {
    if (this._closed) throw new Error("PqcAeadChannel is closed");
    if (typeof label !== "string" || !label.trim() || label.length > 64) {
      throw new Error("Invalid subchannel label");
    }
    const salt = utf8Enc.encode(`phx-subchan-v1:${this.clusterId}:${label}`);
    const txSub = hkdf(sha512, this._txKey, salt, utf8Enc.encode(this._txDir), 32);
    const rxSub = hkdf(sha512, this._rxKey, salt, utf8Enc.encode(this._rxDir), 32);
    return new PqcAeadChannel({
      clusterId: this.clusterId,
      txKey: txSub,
      rxKey: rxSub,
      txDir: this._txDir,
      rxDir: this._rxDir,
    });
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

export function normalizePskBytes(pskBytes, enrollSecret) {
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

export function computePskCommitB64(pskBytes, nonceIBytes, nonceRBytes) {
  const digest = sha512(concatBytes(DOM_PQC_PSK, pskBytes, nonceIBytes, nonceRBytes));
  return bytesToBase64Url(digest);
}

export function computeTranscriptHashes(th1Object) {
  const th1 = sha512(concatBytes(DOM_PQC_TH1, utf8Enc.encode(jcsStringify(th1Object))));
  const th2 = sha512(concatBytes(DOM_PQC_TH2, th1));
  return { th1, th2 };
}

export function derivePqcSessionMaterial(sharedSecret, pskBytes, th2, clusterId) {
  const ikm = pskBytes ? concatBytes(sharedSecret, pskBytes) : sharedSecret;
  const info = utf8Enc.encode(`phx-pqc-session-v1${clusterId}`);
  const material = hkdf(sha512, ikm, th2, info, 64);
  const i2rKey = material.slice(0, 32);
  const r2iKey = material.slice(32, 64);
  const sasCode = computeSasCode(th2);
  material.fill(0);
  return { i2rKey, r2iKey, sasCode };
}
