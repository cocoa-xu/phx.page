// ============================================================================
// phx.page Generic Tag-Scoped Multi-Tab Code Sync & Blue/Green Release Engine
// ============================================================================
// Pure ES module compatible with modern browsers and Node.js (>= 18).
// Zero browser-only hard dependencies; all I/O, timers, crypto, compression,
// transport, and guest VM hooks are injectable with sensible defaults.

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8", { fatal: true });

// ----------------------------------------------------------------------------
// Tags, Roles, Limits & Wire Protocol Constants
// ----------------------------------------------------------------------------

export const TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
export const BUILTIN_TAGS = Object.freeze(["blue", "green", "canary"]);
export const RESERVED_TAGS = Object.freeze(new Set(["primary", "all", "none", "default", "constructor", "prototype"]));
export const isValidTag = (t) => typeof t === "string" && TAG_RE.test(t) && !RESERVED_TAGS.has(t);
export const VALID_NODE_SLOTS = BUILTIN_TAGS;
export const CODE_SYNC_ROLES = Object.freeze(new Set(["control", "web", "worker"]));

export const EMPTY_CODE_HASH =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export const SYNC_STALL_MS = 30_000;

export const MAX_SYNC_FILES = 2000;
export const MAX_SYNC_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_SYNC_TOTAL_BYTES = 32 * 1024 * 1024;
export const MAX_SYNC_PATH_LEN = 512;
export const MAX_SYNC_DEPTH = 12;
export const SYNC_CHUNK_BYTES = 48 * 1024;

export const TC_VERSION = 0x01;
export const TC_HDR_BYTES = 8;
export const TC_JSON_MAX = 8 * 1024;
export const TC_BODY_MAX = 48 * 1024;
export const TC_PLAINTEXT_MAX = 7 + TC_HDR_BYTES + TC_JSON_MAX + TC_BODY_MAX;

export const TC_FLAG_DEFLATE_RAW = 0x01;
export const TC_FLAG_FINAL = 0x02;
export const TC_FLAG_ERROR = 0x04;

export const MESH_MSG_TAG_CODE_ANNOUNCE = 0x0a;
export const MESH_MSG_TAG_CODE_DELTA = 0x0b;
export const MESH_MSG_TAG_CODE_MANIFEST_REQ = 0x0c;
export const MESH_MSG_TAG_CODE_MANIFEST_RES = 0x0d;
export const MESH_MSG_TAG_CODE_FILES_REQ = 0x0e;
export const MESH_MSG_TAG_CODE_FILES_CHUNK = 0x0f;
export const MESH_MSG_TAG_CODE_REBASE_CMD = 0x10;

export const TAG_CODE_PORT = 0;
export const LOCAL_DEBOUNCE_MS = 150;
export const LOCAL_MAX_WAIT_MS = 2000;

const HEX64_RE = /^[0-9a-f]{64}$/;
const NODE_ID_SYNC_RE = /^[a-zA-Z0-9._-]{1,64}$/;
export const MAX_CODE_EPOCH = 1e12;
export const MAX_REBASE_EPOCH = 1e12;
export const MAX_FILES_REQ_WANT = 96;
const MAX_DELTA_OPS = 64;
const MAX_FILES_REQ_BYTES = 4 * 1024 * 1024;
const MAX_FILES_STREAM_BYTES = MAX_FILES_REQ_BYTES + 64 * 1024;
const MAX_MANIFEST_SEQS = 64;
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_FILES_SEQS = 512;
const MAX_CHUNK_PARTS = 64;
const MAX_ORPHANS_PER_TAG = 3;
const MAX_OUTBOUND_TOTAL = 4;
const MAX_OUTBOUND_PER_PEER = 2;
const MAX_CONCURRENT_FILE_REQS = 2;
const MAX_BLOB_CACHE_BYTES = 8 * 1024 * 1024;
const MAX_VERIFIED_REBASE_TAGS = 32;
const STATE_EMIT_PROGRESS_INTERVAL_MS = 250;

const DENY_SEGMENTS = new Set([
  "_build",
  "deps",
  ".git",
  ".expert",
  ".elixir_ls",
  "node_modules",
  ".opfs_deps",
  ".opfs_build",
  ".phx_sync_stage",
]);

const DENY_FILE_RE = [
  /^\.DS_Store$/,
  /^\.phx_project\.json$/,
  /^\.seed_complete$/,
  /\.phx_tmp\./,
  /^\.env(\..*)?$/,
  /\.(?:db|db-wal|db-shm|db-journal)$/i,
  /\.sqlite\d*(?:-wal|-shm|-journal)?$/i,
];

// ----------------------------------------------------------------------------
// Internal Helpers & Pure-JS SHA-256 (for sync manifest hashing)
// ----------------------------------------------------------------------------

function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function cmpAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function toUint8Array(data) {
  if (data == null) return new Uint8Array(0);
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytesList(chunks, totalLen = null) {
  if (!chunks.length) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0];
  let len = totalLen;
  if (len == null) {
    len = 0;
    for (const c of chunks) len += c.byteLength;
  }
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

// Compact FIPS 180-4 SHA-256 for deterministic synchronous manifest hashing
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexSync(input) {
  const bytes = typeof input === "string" ? utf8Enc.encode(input) : toUint8Array(input);
  const len = bytes.byteLength;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = ((len + 9 + 63) & ~63);
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false);
  odv.setUint32(28, h7, false);
  return bytesToHex(out);
}

async function defaultSha256HexAsync(input) {
  const bytes = typeof input === "string" ? utf8Enc.encode(input) : toUint8Array(input);
  if (globalThis.crypto?.subtle?.digest) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return sha256HexSync(bytes);
}

function jcsSerialize(value, ancestors) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new TypeError("JCS forbids NaN and Infinity");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (t === "object") {
    if (ancestors.has(value)) throw new TypeError("JCS forbids circular references");
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        return `[${value.map((x) => (x === undefined || typeof x === "function" || typeof x === "symbol" ? "null" : jcsSerialize(x, ancestors))).join(",")}]`;
      }
      const keys = Object.keys(value)
        .filter((k) => {
          const v = value[k];
          return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
        })
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${keys.map((k) => `${JSON.stringify(k)}:${jcsSerialize(value[k], ancestors)}`).join(",")}}`;
    } finally {
      ancestors.delete(value);
    }
  }
  throw new TypeError(`Unsupported JCS value type (${t})`);
}

function jcsStringifyLocal(value) {
  return jcsSerialize(value, new Set());
}

// ----------------------------------------------------------------------------
// Path Validation, Batch Limits, Sorting & Canonical Hashing
// ----------------------------------------------------------------------------

export function isSyncablePath(rel) {
  if (typeof rel !== "string" || rel.length === 0) return false;
  if (utf8Enc.encode(rel).byteLength > MAX_SYNC_PATH_LEN) return false;
  if (/[\x00-\x1f\x7f\\]/.test(rel)) return false;
  if (rel.startsWith("/") || rel.startsWith("./")) return false;
  const segs = rel.split("/");
  if (segs.length > MAX_SYNC_DEPTH || segs[0] === "mnt") return false;
  for (const s of segs) {
    if (s === "" || s === "." || s === ".." || DENY_SEGMENTS.has(s)) return false;
  }
  const leaf = segs[segs.length - 1];
  return !DENY_FILE_RE.some((re) => re.test(leaf));
}

function findPathPrefixCollision(pathSet) {
  for (const p of pathSet) {
    let idx = p.indexOf("/");
    while (idx !== -1) {
      const prefix = p.slice(0, idx);
      if (pathSet.has(prefix)) {
        return { prev: prefix, cur: p };
      }
      idx = p.indexOf("/", idx + 1);
    }
  }
  return null;
}

export function validateBatch(files, deletedPaths = []) {
  if (!Array.isArray(files) || !Array.isArray(deletedPaths)) {
    return { ok: false, code: "limit:invalid", detail: "files and deletedPaths must be arrays" };
  }
  if (files.length > MAX_SYNC_FILES) {
    return { ok: false, code: "limit:files", detail: `File count ${files.length} exceeds ${MAX_SYNC_FILES}` };
  }
  if (deletedPaths.length > MAX_SYNC_FILES) {
    return { ok: false, code: "limit:files", detail: `Deleted count ${deletedPaths.length} exceeds ${MAX_SYNC_FILES}` };
  }
  const seen = new Set();
  let totalBytes = 0;
  for (const entry of files) {
    if (!entry || typeof entry !== "object") {
      return { ok: false, code: "limit:invalid", detail: "Invalid file entry" };
    }
    if (!isSyncablePath(entry.path)) {
      return { ok: false, code: "limit:path", detail: `Invalid syncable path (${String(entry.path || "")})` };
    }
    if (seen.has(entry.path)) {
      return { ok: false, code: "limit:path", detail: `Duplicate path (${entry.path})` };
    }
    seen.add(entry.path);
    const hasBytes = entry.bytes !== undefined && entry.bytes !== null;
    const byteLen = hasBytes ? toUint8Array(entry.bytes).byteLength : entry.size;
    if (!Number.isSafeInteger(byteLen) || byteLen < 0) {
      return { ok: false, code: "limit:file", detail: `Invalid file size for ${entry.path}` };
    }
    if (hasBytes && entry.size !== undefined && entry.size !== byteLen) {
      return { ok: false, code: "limit:file", detail: `Declared size mismatch for ${entry.path}` };
    }
    if (byteLen > MAX_SYNC_FILE_BYTES) {
      return {
        ok: false,
        code: "limit:file",
        detail: `File ${entry.path} (${byteLen} B) exceeds ${MAX_SYNC_FILE_BYTES} B`,
      };
    }
    totalBytes += byteLen;
    if (totalBytes > MAX_SYNC_TOTAL_BYTES) {
      return {
        ok: false,
        code: "limit:total",
        detail: `Total workspace bytes ${totalBytes} exceeds ${MAX_SYNC_TOTAL_BYTES}`,
      };
    }
  }
  const collision = findPathPrefixCollision(seen);
  if (collision) {
    return {
      ok: false,
      code: "limit:path",
      detail: `Path prefix collision (${collision.prev} vs ${collision.cur})`,
    };
  }
  const seenDeleted = new Set();
  for (const delPath of deletedPaths) {
    if (!isSyncablePath(delPath)) {
      return { ok: false, code: "limit:path", detail: `Invalid deleted path (${String(delPath || "")})` };
    }
    if (seenDeleted.has(delPath)) {
      return { ok: false, code: "limit:path", detail: `Duplicate deleted path (${delPath})` };
    }
    seenDeleted.add(delPath);
  }
  return { ok: true, fileCount: files.length, totalBytes };
}

export function compareUtf8Bytes(a, b) {
  const ab = a instanceof Uint8Array ? a : utf8Enc.encode(String(a ?? ""));
  const bb = b instanceof Uint8Array ? b : utf8Enc.encode(String(b ?? ""));
  const minLen = Math.min(ab.byteLength, bb.byteLength);
  for (let i = 0; i < minLen; i++) {
    if (ab[i] !== bb[i]) return ab[i] < bb[i] ? -1 : 1;
  }
  return ab.byteLength < bb.byteLength ? -1 : ab.byteLength > bb.byteLength ? 1 : 0;
}

export function compareCodeVersion(a, b) {
  if (!a && !b) return 0;
  if (!a) return -1;
  if (!b) return 1;
  return (
    ((a.rebaseEpoch || 0) - (b.rebaseEpoch || 0)) ||
    ((a.codeEpoch || 0) - (b.codeEpoch || 0)) ||
    cmpAscii(a.updatedByNodeId || "", b.updatedByNodeId || "") ||
    cmpAscii(a.codeHash || "", b.codeHash || "")
  );
}

export function computeCodeHash(manifest, sha256Fn = null) {
  if (!Array.isArray(manifest)) {
    throw new TypeError("Manifest must be an array");
  }
  if (manifest.length === 0) {
    return sha256Fn ? sha256Fn(new Uint8Array(0)) : EMPTY_CODE_HASH;
  }
  const sorted = [...manifest].sort((a, b) => compareUtf8Bytes(a.path, b.path));
  const parts = [];
  let totalLen = 0;
  for (const entry of sorted) {
    const pathBytes = utf8Enc.encode(String(entry.path || ""));
    const hashStr = String(entry.sha256 || "").toLowerCase();
    if (!HEX64_RE.test(hashStr)) {
      throw new Error(`Invalid sha256 in manifest for ${entry.path}`);
    }
    const hashBytes = utf8Enc.encode(hashStr);
    const rec = new Uint8Array(pathBytes.byteLength + 1 + hashBytes.byteLength + 1);
    rec.set(pathBytes, 0);
    rec[pathBytes.byteLength] = 0x00;
    rec.set(hashBytes, pathBytes.byteLength + 1);
    rec[rec.byteLength - 1] = 0x0a;
    parts.push(rec);
    totalLen += rec.byteLength;
  }
  const payload = concatBytesList(parts, totalLen);
  if (typeof sha256Fn === "function") {
    return sha256Fn(payload);
  }
  return sha256HexSync(payload);
}

export function diffManifests(localManifest = [], remoteManifest = []) {
  const localByPath = new Map();
  const localPathByHash = new Map();
  for (const entry of localManifest || []) {
    if (!entry || typeof entry.path !== "string") continue;
    localByPath.set(entry.path, entry);
    if (typeof entry.sha256 === "string" && !localPathByHash.has(entry.sha256)) {
      localPathByHash.set(entry.sha256, entry.path);
    }
  }

  const remoteByPath = new Map();
  const put = [];
  const needSet = new Set();
  const need = [];
  const localCopyOps = [];

  for (const entry of remoteManifest || []) {
    if (!entry || typeof entry.path !== "string") continue;
    remoteByPath.set(entry.path, entry);
    const cur = localByPath.get(entry.path);
    if (!cur || cur.sha256 !== entry.sha256) {
      put.push({ path: entry.path, size: entry.size, sha256: entry.sha256 });
      const existingPath = localPathByHash.get(entry.sha256);
      if (existingPath !== undefined) {
        localCopyOps.push({
          path: entry.path,
          size: entry.size,
          sha256: entry.sha256,
          fromPath: existingPath,
        });
      } else if (!needSet.has(entry.sha256)) {
        needSet.add(entry.sha256);
        need.push(entry.sha256);
      }
    }
  }

  const deleted = [];
  for (const localPath of localByPath.keys()) {
    if (!remoteByPath.has(localPath)) {
      deleted.push(localPath);
    }
  }
  put.sort((a, b) => compareUtf8Bytes(a.path, b.path));
  deleted.sort((a, b) => compareUtf8Bytes(a, b));

  return { put, need, needHashes: need, localCopyOps, deleted };
}

// ----------------------------------------------------------------------------
// Post-Apply Action Matrix & Migration Ownership Policy
// ----------------------------------------------------------------------------

const TIER_RANK = Object.freeze({
  none: 0,
  preview: 1,
  recompile: 2,
  restart: 3,
});

export function classifyPostApply(changedPaths = []) {
  let migrate = false;
  let tier = "none";
  let fetchDeps = false;

  const bumpTier = (candidate) => {
    if ((TIER_RANK[candidate] || 0) > (TIER_RANK[tier] || 0)) {
      tier = candidate;
    }
  };

  for (const raw of changedPaths || []) {
    const p = String(raw || "").replace(/^\.?\//, "");
    if (!p) continue;
    if (/^priv\/[^/]+\/migrations\//.test(p)) {
      migrate = true;
      continue;
    }
    if (p === "mix.exs" || p === "mix.lock") {
      bumpTier("restart");
      fetchDeps = true;
      continue;
    }
    if (
      /^config\//.test(p) ||
      /^lib\/[^/]+\/application\.ex$/.test(p) ||
      /^lib\/[^/]+_web\/endpoint\.ex$/.test(p) ||
      /^rel\//.test(p)
    ) {
      bumpTier("restart");
      continue;
    }
    if (/^lib\//.test(p) || /^assets\//.test(p) || /^priv\/gettext\//.test(p)) {
      bumpTier("recompile");
      continue;
    }
    if (/^priv\/static\//.test(p)) {
      bumpTier("preview");
      continue;
    }
  }

  return { migrate, tier, fetchDeps };
}

export function shouldMigrate({
  dbEngine = "local_sqlite",
  sharedDb = undefined,
  isController = false,
  isLocalAuthor = false,
} = {}) {
  if (sharedDb === false) {
    return true;
  }
  const eng = String(dbEngine || "local_sqlite").toLowerCase();
  if (eng === "local_sqlite" || eng === "sqlite" || eng === "sqlite3" || eng === "local_pg") {
    return true;
  }
  if (sharedDb === true || eng === "shared_pg" || eng === "postgres" || eng === "postgresql" || eng.startsWith("shared")) {
    return Boolean(isController || isLocalAuthor);
  }
  return true;
}

// ----------------------------------------------------------------------------
// Guest Manifest Scan Command, Output Parser & Guest Path Guard
// ----------------------------------------------------------------------------

function shellSingleQuote(str) {
  return `'${String(str).replace(/'/g, "'\\''")}'`;
}

export function buildManifestScanCommand(knownCacheRows = [], nowSec = Math.floor(Date.now() / 1000)) {
  const safeNowSec = Number.isSafeInteger(nowSec) && nowSec >= 0 ? nowSec : Math.floor(Date.now() / 1000);
  const lines = [];
  const rowsIter = knownCacheRows instanceof Map ? Array.from(knownCacheRows.entries()) : knownCacheRows || [];

  for (const row of rowsIter) {
    let rel;
    let size;
    let mtime;
    if (Array.isArray(row) && row.length === 2 && typeof row[0] === "string" && isPlainObject(row[1])) {
      rel = row[0];
      size = row[1].size;
      mtime = row[1].mtime;
    } else if (Array.isArray(row) && row.length >= 3) {
      size = row[0];
      mtime = row[1];
      rel = row[2];
    } else if (isPlainObject(row)) {
      rel = row.path;
      size = row.size;
      mtime = row.mtime;
    } else {
      continue;
    }
    if (typeof rel !== "string") continue;
    const stripped = rel.startsWith("./") ? rel.slice(2) : rel;
    if (!isSyncablePath(stripped)) continue;
    if (/[\t\r\n]/.test(stripped)) continue;
    if (!Number.isSafeInteger(size) || size < 0 || size > MAX_SYNC_FILE_BYTES) continue;
    if (!Number.isSafeInteger(mtime) || mtime < 0) continue;
    const line = `${size}\t${mtime}\t./${stripped}`;
    if (line.includes("__PHX_KNOWN__")) continue;
    lines.push(line);
  }

  const heredocBody = lines.length > 0 ? `${lines.join("\n")}\n` : "";
  return [
    "set -eu",
    "cd /workspace/app",
    "K=$(mktemp); S=$(mktemp); trap 'rm -f \"$K\" \"$S\"' EXIT",
    `cat > "$K" <<'__PHX_KNOWN__'\n#K\n${heredocBody}__PHX_KNOWN__`,
    "BAD_CHARS=$(printf '*[\\t\\n\\r]*')",
    "find . -maxdepth 12 \\( -type d \\( -name _build -o -name deps -o -name .git -o -name .expert -o -name .elixir_ls -o -name node_modules -o -name .opfs_deps -o -name .opfs_build -o -name .phx_sync_stage -o -path ./mnt -o -name \"$BAD_CHARS\" \\) \\) -prune -o \\( -type f ! -name \"$BAD_CHARS\" ! -name .DS_Store ! -name .phx_project.json ! -name .seed_complete ! -name .env ! -name '.env.*' ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.db-journal' ! -name '*.sqlite*' ! -name '*.phx_tmp.*' \\) -print0 | xargs -0 -r stat --printf '%s\\t%Y\\t%n\\n' 2>/dev/null > \"$S\" || true",
    "echo '#STAT'; cat \"$S\"; echo '#HASH'",
    `awk -F'\\t' -v racy=$((${safeNowSec} - 2)) -v max=${MAX_SYNC_FILE_BYTES} 'NR==FNR{if($0!="#K")k[$3]=$1"\\t"$2;next} $1<=max && (k[$3]!=$1"\\t"$2 || $2>=racy){print $3}' "$K" "$S" | tr '\\n' '\\0' | xargs -0 -r sha256sum 2>/dev/null || true`,
    "echo '#END'",
  ].join("\n");
}

export function parseManifestScanOutput(stdout, prevHashCache = null) {
  if (typeof stdout !== "string") {
    throw new Error("ScanIncomplete");
  }
  const lines = stdout.split(/\r?\n/);
  let section = null;
  let sawStat = false;
  let sawHash = false;
  let sawEnd = false;
  const statRows = [];
  const freshHashes = new Map();

  for (const rawLine of lines) {
    if (rawLine === "#STAT") {
      section = "stat";
      sawStat = true;
      continue;
    }
    if (rawLine === "#HASH") {
      section = "hash";
      sawHash = true;
      continue;
    }
    if (rawLine === "#END") {
      sawEnd = true;
      section = "end";
      break;
    }
    if (!rawLine) continue;
    if (section === "stat") {
      const firstTab = rawLine.indexOf("\t");
      const secondTab = firstTab >= 0 ? rawLine.indexOf("\t", firstTab + 1) : -1;
      if (firstTab < 0 || secondTab < 0) continue;
      const size = Number(rawLine.slice(0, firstTab));
      const mtime = Number(rawLine.slice(firstTab + 1, secondTab));
      const rawPath = rawLine.slice(secondTab + 1);
      const rel = rawPath.startsWith("./") ? rawPath.slice(2) : rawPath;
      if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(mtime) || mtime < 0) {
        continue;
      }
      if (!isSyncablePath(rel)) continue;
      statRows.push({ path: rel, size, mtime });
    } else if (section === "hash") {
      const m = /^([0-9a-fA-F]{64}) [ *](.+)$/.exec(rawLine);
      if (!m) continue;
      const hash = m[1].toLowerCase();
      const rawPath = m[2];
      const rel = rawPath.startsWith("./") ? rawPath.slice(2) : rawPath;
      if (!isSyncablePath(rel)) continue;
      freshHashes.set(rel, hash);
    }
  }

  if (!sawStat || !sawHash || !sawEnd) {
    throw new Error("ScanIncomplete");
  }

  const prevMap = prevHashCache instanceof Map ? prevHashCache : new Map();
  const nextCache = new Map();
  const entries = [];
  const skippedOversize = [];

  for (const row of statRows) {
    if (row.size > MAX_SYNC_FILE_BYTES) {
      skippedOversize.push({ path: row.path, size: row.size });
      continue;
    }
    let sha256 = freshHashes.get(row.path) || null;
    if (!sha256) {
      const cached = prevMap.get(row.path);
      if (
        cached &&
        cached.size === row.size &&
        cached.mtime === row.mtime &&
        typeof cached.sha256 === "string" &&
        HEX64_RE.test(cached.sha256)
      ) {
        sha256 = cached.sha256;
      }
    }
    if (!sha256) {
      // Transient file vanished between stat and sha256sum; skip safely
      continue;
    }
    nextCache.set(row.path, { size: row.size, mtime: row.mtime, sha256 });
    entries.push({ path: row.path, size: row.size, sha256 });
  }

  if (prevHashCache instanceof Map) {
    prevHashCache.clear();
    for (const [k, v] of nextCache.entries()) {
      prevHashCache.set(k, v);
    }
  }

  entries.sort((a, b) => compareUtf8Bytes(a.path, b.path));
  const codeHash = computeCodeHash(entries);
  return {
    entries,
    codeHash,
    hashCache: prevHashCache instanceof Map ? prevHashCache : nextCache,
    skippedOversize,
    rehashedCount: freshHashes.size,
  };
}

export function buildGuestPathGuardSh(relPaths = []) {
  const prefixes = new Set();
  for (const raw of relPaths || []) {
    if (!isSyncablePath(raw)) {
      throw new Error(`Unsafe syncable path for guest guard (${String(raw || "")})`);
    }
    const segs = raw.split("/");
    let cur = "";
    for (const s of segs) {
      cur = cur ? `${cur}/${s}` : s;
      prefixes.add(cur);
    }
  }
  const lines = ['[ ! -L "$APP" ] && [ -d "$APP" ] || exit 42'];
  const sortedPrefixes = Array.from(prefixes).sort((a, b) => compareUtf8Bytes(a, b));
  for (const p of sortedPrefixes) {
    lines.push(`[ ! -L "$APP"/${shellSingleQuote(p)} ] || exit 42`);
  }
  return lines.join("\n");
}

// ----------------------------------------------------------------------------
// Binary Framing, Deflate-Raw Compression & Binary Manifest Codec
// ----------------------------------------------------------------------------

async function defaultCompressDeflateRaw(bytes) {
  if (typeof globalThis.CompressionStream !== "function") return null;
  const cs = new globalThis.CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  const writePromise = writer.write(bytes).then(() => writer.close());
  const reader = cs.readable.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const chunk = toUint8Array(value);
        chunks.push(chunk);
        total += chunk.byteLength;
      }
    }
    await writePromise;
    return concatBytesList(chunks, total);
  } catch {
    try { await reader.cancel(); } catch {}
    return null;
  }
}

async function defaultDecompressDeflateRaw(bytes, maxBytes) {
  if (typeof globalThis.DecompressionStream !== "function") {
    throw new Error("BAD_FRAME deflate-raw decompression unavailable");
  }
  const ds = new globalThis.DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();
  const SLICE_BYTES = 4096;
  let aborted = false;

  const writePromise = (async () => {
    try {
      for (let off = 0; off < bytes.byteLength; off += SLICE_BYTES) {
        if (aborted) return;
        const end = Math.min(bytes.byteLength, off + SLICE_BYTES);
        await writer.write(bytes.subarray(off, end));
      }
      if (!aborted) {
        await writer.close();
      }
    } catch (err) {
      if (!aborted) throw err;
    }
  })();

  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const chunk = toUint8Array(value);
        total += chunk.byteLength;
        if (total > maxBytes) {
          aborted = true;
          await writer.abort(new Error("BAD_FRAME decompression limit exceeded")).catch(() => {});
          await reader.cancel().catch(() => {});
          throw new Error("BAD_FRAME decompression limit exceeded");
        }
        chunks.push(chunk);
      }
    }
    await writePromise;
    return concatBytesList(chunks, total);
  } catch (err) {
    aborted = true;
    await writer.abort(err).catch(() => {});
    await reader.cancel().catch(() => {});
    await writePromise.catch(() => {});
    if (String(err?.message || "").includes("BAD_FRAME")) throw err;
    throw new Error("BAD_FRAME deflate-raw decode failed");
  }
}

export async function encodeTagCodeFrame({
  flags = 0,
  header = {},
  rawJson = null,
  body = null,
  compress = null,
  peerSupportsDeflate = false,
} = {}) {
  const cleanFlags = flags & 0x07;
  if ((flags & ~0x07) !== 0) {
    throw new RangeError("Reserved tag code frame flag bits must be zero");
  }
  const bodyBytes = toUint8Array(body);
  if (bodyBytes.byteLength > TC_BODY_MAX) {
    throw new RangeError(`Tag code body length ${bodyBytes.byteLength} exceeds ${TC_BODY_MAX}`);
  }

  let outFlags = cleanFlags & ~TC_FLAG_DEFLATE_RAW;
  let wireBody = bodyBytes;

  if (
    peerSupportsDeflate &&
    (outFlags & TC_FLAG_ERROR) === 0 &&
    bodyBytes.byteLength >= 1024
  ) {
    const compFn = typeof compress === "function" ? compress : defaultCompressDeflateRaw;
    try {
      const compressed = await compFn(bodyBytes);
      if (
        compressed instanceof Uint8Array &&
        compressed.byteLength < bodyBytes.byteLength * 0.9 &&
        compressed.byteLength <= TC_BODY_MAX
      ) {
        wireBody = compressed;
        outFlags |= TC_FLAG_DEFLATE_RAW;
      }
    } catch {
      wireBody = bodyBytes;
      outFlags &= ~TC_FLAG_DEFLATE_RAW;
    }
  }

  let jsonStr;
  if (typeof rawJson === "string") {
    jsonStr = rawJson;
  } else {
    const hdrObj = isPlainObject(header) ? { ...header } : {};
    if (bodyBytes.byteLength > 0 && (outFlags & TC_FLAG_DEFLATE_RAW) !== 0 && hdrObj.rawLen === undefined) {
      hdrObj.rawLen = bodyBytes.byteLength;
    }
    jsonStr = JSON.stringify(hdrObj);
  }
  const jsonBytes = utf8Enc.encode(jsonStr);
  if (jsonBytes.byteLength > TC_JSON_MAX) {
    throw new RangeError(`Tag code JSON header length ${jsonBytes.byteLength} exceeds ${TC_JSON_MAX}`);
  }

  const out = new Uint8Array(TC_HDR_BYTES + jsonBytes.byteLength + wireBody.byteLength);
  const view = new DataView(out.buffer);
  out[0] = TC_VERSION;
  out[1] = outFlags;
  view.setUint16(2, jsonBytes.byteLength, false);
  view.setUint32(4, wireBody.byteLength, false);
  out.set(jsonBytes, TC_HDR_BYTES);
  if (wireBody.byteLength > 0) {
    out.set(wireBody, TC_HDR_BYTES + jsonBytes.byteLength);
  }
  return out;
}

export async function decodeTagCodeFrame(rawBytes, { decompress = null } = {}) {
  let bytes;
  try {
    bytes = toUint8Array(rawBytes);
  } catch {
    throw new Error("BAD_FRAME invalid buffer");
  }
  if (bytes.byteLength < TC_HDR_BYTES) {
    throw new Error("BAD_FRAME truncated header");
  }
  const version = bytes[0];
  if (version !== TC_VERSION) {
    throw new Error("BAD_FRAME unsupported version");
  }
  const flags = bytes[1];
  if ((flags & ~0x07) !== 0) {
    throw new Error("BAD_FRAME nonzero reserved flags");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const jsonLen = view.getUint16(2, false);
  const bodyLen = view.getUint32(4, false);
  if (jsonLen > TC_JSON_MAX || bodyLen > TC_BODY_MAX) {
    throw new Error("BAD_FRAME length exceeds protocol cap");
  }
  if (TC_HDR_BYTES + jsonLen + bodyLen !== bytes.byteLength) {
    throw new Error("BAD_FRAME length mismatch");
  }

  let rawJson;
  let header;
  try {
    rawJson = utf8Dec.decode(bytes.subarray(TC_HDR_BYTES, TC_HDR_BYTES + jsonLen));
    header = JSON.parse(rawJson);
  } catch {
    throw new Error("BAD_FRAME malformed JSON header");
  }
  if (!isPlainObject(header)) {
    throw new Error("BAD_FRAME JSON header must be an object");
  }

  const wireBody = bytes.subarray(TC_HDR_BYTES + jsonLen);
  const compressed = Boolean(flags & TC_FLAG_DEFLATE_RAW);
  let body;
  if (compressed) {
    if (!Number.isSafeInteger(header.rawLen) || header.rawLen < 0 || header.rawLen > TC_BODY_MAX) {
      throw new Error("BAD_FRAME invalid rawLen for compressed body");
    }
    const decompFn = typeof decompress === "function" ? decompress : defaultDecompressDeflateRaw;
    const raw = await decompFn(wireBody, header.rawLen);
    const outBytes = toUint8Array(raw);
    if (outBytes.byteLength !== header.rawLen || outBytes.byteLength > TC_BODY_MAX) {
      throw new Error("BAD_FRAME decompressed size mismatch");
    }
    body = outBytes;
  } else {
    if (header.rawLen !== undefined) {
      if (!Number.isSafeInteger(header.rawLen) || header.rawLen !== wireBody.byteLength || header.rawLen > TC_BODY_MAX) {
        throw new Error("BAD_FRAME uncompressed rawLen mismatch");
      }
    }
    body = wireBody.slice();
  }

  return {
    version,
    flags,
    compressed,
    final: Boolean(flags & TC_FLAG_FINAL),
    error: Boolean(flags & TC_FLAG_ERROR),
    header,
    rawJson,
    body,
  };
}

export function encodeManifestBinary(entries = []) {
  if (!Array.isArray(entries)) {
    throw new TypeError("Manifest entries must be an array");
  }
  const check = validateBatch(entries, []);
  if (!check.ok) {
    throw new Error(`Invalid manifest (${check.code})`);
  }
  const sorted = [...entries].sort((a, b) => compareUtf8Bytes(a.path, b.path));
  const encodedParts = [];
  let totalLen = 0;
  for (const e of sorted) {
    const pathBytes = utf8Enc.encode(e.path);
    const hashStr = String(e.sha256 || "").toLowerCase();
    if (!HEX64_RE.test(hashStr)) {
      throw new Error(`Invalid sha256 in manifest entry (${e.path})`);
    }
    const hashBytes = hexToBytes(hashStr);
    const rec = new Uint8Array(2 + pathBytes.byteLength + 32 + 4);
    const dv = new DataView(rec.buffer);
    dv.setUint16(0, pathBytes.byteLength, false);
    rec.set(pathBytes, 2);
    rec.set(hashBytes, 2 + pathBytes.byteLength);
    dv.setUint32(2 + pathBytes.byteLength + 32, e.size >>> 0, false);
    encodedParts.push(rec);
    totalLen += rec.byteLength;
  }
  return concatBytesList(encodedParts, totalLen);
}

export function decodeManifestBinary(rawBytes) {
  const bytes = toUint8Array(rawBytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = [];
  let off = 0;
  let totalBytes = 0;
  let prevPath = null;

  while (off < bytes.byteLength) {
    if (off + 2 > bytes.byteLength) {
      throw new Error("BAD_FRAME truncated binary manifest pathLen");
    }
    const pathLen = view.getUint16(off, false);
    off += 2;
    if (pathLen === 0 || pathLen > MAX_SYNC_PATH_LEN || off + pathLen + 36 > bytes.byteLength) {
      throw new Error("BAD_FRAME invalid binary manifest record");
    }
    let pathStr;
    try {
      pathStr = utf8Dec.decode(bytes.subarray(off, off + pathLen));
    } catch {
      throw new Error("BAD_FRAME invalid UTF-8 manifest path");
    }
    off += pathLen;
    if (!isSyncablePath(pathStr)) {
      throw new Error("BAD_FRAME non-syncable manifest path");
    }
    if (prevPath !== null && compareUtf8Bytes(prevPath, pathStr) >= 0) {
      throw new Error("BAD_FRAME unsorted or duplicate manifest path");
    }
    prevPath = pathStr;

    const sha256 = bytesToHex(bytes.subarray(off, off + 32));
    off += 32;
    const size = view.getUint32(off, false);
    off += 4;
    if (size > MAX_SYNC_FILE_BYTES) {
      throw new Error("BAD_FRAME manifest file size exceeds cap");
    }
    totalBytes += size;
    if (totalBytes > MAX_SYNC_TOTAL_BYTES) {
      throw new Error("BAD_FRAME manifest total bytes exceeds cap");
    }
    entries.push({ path: pathStr, size, sha256 });
    if (entries.length > MAX_SYNC_FILES) {
      throw new Error("BAD_FRAME manifest file count exceeds cap");
    }
  }
  const pathSet = new Set(entries.map((e) => e.path));
  if (findPathPrefixCollision(pathSet)) {
    throw new Error("BAD_FRAME manifest path prefix collision");
  }
  return entries;
}

// ----------------------------------------------------------------------------
// Pure 4-State Release Status Derivation
// ----------------------------------------------------------------------------

export function liveTagsOf(policy) {
  const p = policy?.payload || policy || { mode: "blue-green", activeVariant: "blue" };
  if (p.mode === "ab-weighted") {
    const weighted = Object.entries(p.weights ?? {})
      .filter(([t, w]) => isValidTag(t) && Number(w) > 0)
      .sort(([ta, wa], [tb, wb]) => Number(wb) - Number(wa) || cmpAscii(ta, tb));
    if (weighted.length > 0) {
      return { liveSet: new Set(weighted.map(([t]) => t)), refLiveTag: weighted[0][0] };
    }
  }
  const active = isValidTag(p.activeVariant) ? p.activeVariant : "blue";
  return { liveSet: new Set([active]), refLiveTag: active };
}

export function deriveTagReleaseStatus(tag, { tagCodeState, routingPolicy, memberViews, nowMs }) {
  if (!isValidTag(tag)) return null;
  const views = memberViews && Object.hasOwn(memberViews, tag) ? memberViews[tag] : [];
  if (!Array.isArray(views) || views.length === 0) return null;

  const state = tagCodeState && Object.hasOwn(tagCodeState, tag) ? tagCodeState[tag] : null;
  const errView = views.find((v) => v.error);
  if (errView) {
    return { status: "Error", label: "Error", reason: errView.error.code, nodeId: errView.nodeId };
  }

  const lagging = views.filter((v) => !state || v.appliedCodeHash !== state.codeHash);
  if (lagging.length > 0) {
    const since = Math.min(...lagging.map((v) => v.mismatchSinceMs ?? nowMs));
    if (nowMs - since > SYNC_STALL_MS && lagging.every((v) => !v.syncing)) {
      return { status: "Error", label: "Error", reason: "STALLED" };
    }
    return {
      status: "Syncing...",
      label: "Syncing...",
      done: views.length - lagging.length,
      total: views.length,
    };
  }

  const { liveSet, refLiveTag } = liveTagsOf(routingPolicy);
  if (liveSet.has(tag)) {
    return { status: "Live", label: "Live" };
  }

  const live = tagCodeState && Object.hasOwn(tagCodeState, refLiveTag) ? tagCodeState[refLiveTag] : null;
  if (!live) {
    return { status: "Syncing...", label: "Syncing...", reason: "LIVE_UNKNOWN" };
  }
  if (state.codeHash === live.codeHash) {
    return { status: "Synced", label: "Synced" };
  }
  if (state.baseCodeHash === live.codeHash) {
    return { status: "Staged", label: "Staged" };
  }
  return {
    status: "Stale",
    label: "Stale",
    action: { kind: "sync-from", sourceTag: refLiveTag, label: `Sync from ${refLiveTag}` },
  };
}

// ----------------------------------------------------------------------------
// Helper to Resolve Effective Tag From Routing Policy
// ----------------------------------------------------------------------------

function resolveEffectiveTag(node, policy) {
  const p = isPlainObject(policy?.payload) ? policy.payload : policy;
  const slots = isPlainObject(p?.nodeSlots) ? p.nodeSlots : null;
  const nodeId = typeof node?.nodeId === "string" ? node.nodeId : "";
  if (slots && nodeId && Object.prototype.hasOwnProperty.call(slots, nodeId)) {
    const slot = slots[nodeId];
    if (isValidTag(slot)) return slot;
  }
  if (typeof node?.tag === "string" && isValidTag(node.tag)) return node.tag;
  if (typeof node?.variant === "string" && isValidTag(node.variant)) return node.variant;
  return "blue";
}

function hasRangeOverlap(ranges, start, end) {
  if (end <= start) return false;
  for (const [rs, re] of ranges) {
    if (start < re && end > rs) return true;
  }
  return false;
}

function mergeByteRange(ranges, start, end) {
  if (end <= start) return ranges;
  ranges.push([start, end]);
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [ranges[0]];
  for (let i = 1; i < ranges.length; i++) {
    const prev = merged[merged.length - 1];
    const cur = ranges[i];
    if (cur[0] <= prev[1]) {
      if (cur[1] > prev[1]) prev[1] = cur[1];
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function isRangeComplete(ranges, fileSize) {
  if (fileSize === 0) return true;
  return ranges.length === 1 && ranges[0][0] === 0 && ranges[0][1] === fileSize;
}

// ----------------------------------------------------------------------------
// Tag-Scoped Code Sync Engine
// ----------------------------------------------------------------------------

export function createCodeSyncEngine({
  clusterId = "",
  selfNodeId = "",
  selfRole = "web",
  selfVariant = "blue",
  isController = selfRole === "control",
  localTag: initialLocalTag = null,
  routingPolicy: initialRoutingPolicy = null,
  expectedRootPubHash = "",
  transport = null,
  vm: initialVm = null,
  signRebaseCmd = null,
  verifyRebaseCmd = null,
  sha256 = null,
  compress = null,
  decompress = null,
  now = () => Date.now(),
  setTimeoutFn = (fn, ms) => {
    const t = setTimeout(fn, ms);
    t?.unref?.();
    return t;
  },
  clearTimeoutFn = (t) => clearTimeout(t),
  random = () => Math.random(),
  onStateChange = null,
  onLog = null,
  onRebaseEpochAdvance = null,
  onPersistTagCodeState = null,
  initialRebaseEpoch = 0,
  initialTagCodeState = null,
  initialVerifiedRebaseCmds = null,
  joinSettleMs = 3000,
  localDebounceMs = LOCAL_DEBOUNCE_MS,
  localMaxWaitMs = LOCAL_MAX_WAIT_MS,
  deltaGraceMs = 20,
  manifestFirstTimeoutMs = 5000,
  manifestIdleTimeoutMs = 2000,
  filesIdleTimeoutMs = 10_000,
  transferTotalTimeoutMs = 120_000,
  retryBaseMs = 500,
  retryCapMs = 8000,
  maxRetryAttempts = 5,
  heartbeatMs = 30_000,
} = {}) {
  const hashBytes = async (bytes) => {
    const arr = toUint8Array(bytes);
    if (typeof sha256 === "function") {
      return String(await sha256(arr)).toLowerCase();
    }
    return defaultSha256HexAsync(arr);
  };

  let routingPolicy = initialRoutingPolicy;
  let localTag =
    initialLocalTag && isValidTag(initialLocalTag)
      ? initialLocalTag
      : resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);
  let vm = initialVm;
  let destroyed = false;
  let started = false;
  let engineGen = 0;

  const tagCodeState = new Map();
  const lamport = new Map();
  const peerAnnounces = new Map();
  const peerCaps = new Map();
  const mismatchSince = new Map();
  const tagCodeOrphans = new Map();
  const lastAppliedCodeHash = new Map();
  const seenRebaseCmds = new Set();
  const verifiedRebaseEpochByTag = new Map();
  const verifiedRebaseCmdByTag = new Map();
  const persistedLocalTagStates = new Map();
  const peerFrameChains = new Map();

  let localManifest = [];
  let localCodeHash = null;
  let localSyncState = "idle";
  let localSyncProgress = null;
  let lastError = null;
  let skippedOversize = [];
  let applyingRemoteCodeSync = 0;
  let suppressedLocalChangeDuringApply = false;
  let pendingLocalFlushAfterSettle = false;
  let tagSwitchFlushInFlight = false;
  let pendingTagSwitchTarget = null;
  let lastStateEmitMs = 0;
  let progressEmitTimer = null;
  let controllerRebaseEpoch =
    Number.isSafeInteger(initialRebaseEpoch) &&
    initialRebaseEpoch >= 0 &&
    initialRebaseEpoch <= MAX_REBASE_EPOCH
      ? initialRebaseEpoch
      : 0;

  // Hydrate persisted tag state and verified rebase commands cleanly
  if (initialTagCodeState && typeof initialTagCodeState === "object") {
    const entries =
      initialTagCodeState instanceof Map
        ? Array.from(initialTagCodeState.entries())
        : Object.entries(initialTagCodeState);
    for (const [tagKey, raw] of entries) {
      if (!isValidTag(tagKey) || !isPlainObject(raw)) continue;
      if (
        !Number.isSafeInteger(raw.rebaseEpoch) ||
        raw.rebaseEpoch < 0 ||
        raw.rebaseEpoch > MAX_REBASE_EPOCH ||
        !Number.isSafeInteger(raw.codeEpoch) ||
        raw.codeEpoch < 0 ||
        raw.codeEpoch > MAX_CODE_EPOCH ||
        typeof raw.codeHash !== "string" ||
        !HEX64_RE.test(raw.codeHash) ||
        typeof raw.updatedByNodeId !== "string" ||
        !NODE_ID_SYNC_RE.test(raw.updatedByNodeId)
      ) {
        continue;
      }
      const baseCodeHash =
        raw.baseCodeHash === null || raw.baseCodeHash === undefined
          ? null
          : typeof raw.baseCodeHash === "string" && HEX64_RE.test(raw.baseCodeHash)
            ? raw.baseCodeHash
            : null;
      const lastRebaseFromTag =
        typeof raw.lastRebaseFromTag === "string" && isValidTag(raw.lastRebaseFromTag)
          ? raw.lastRebaseFromTag
          : null;
      const sanitized = {
        tag: tagKey,
        rebaseEpoch: raw.rebaseEpoch,
        codeEpoch: raw.codeEpoch,
        codeHash: raw.codeHash,
        baseCodeHash,
        updatedByNodeId: raw.updatedByNodeId,
        updatedAtMs: Number.isSafeInteger(raw.updatedAtMs) && raw.updatedAtMs >= 0 ? raw.updatedAtMs : 0,
        lastRebaseFromTag,
      };
      persistedLocalTagStates.set(tagKey, sanitized);
      lamport.set(tagKey, Math.max(lamport.get(tagKey) || 0, sanitized.codeEpoch));
      if (sanitized.rebaseEpoch > 0) {
        verifiedRebaseEpochByTag.set(
          tagKey,
          Math.max(verifiedRebaseEpochByTag.get(tagKey) || 0, sanitized.rebaseEpoch)
        );
      }
    }
  }

  if (initialVerifiedRebaseCmds && typeof initialVerifiedRebaseCmds === "object") {
    const items = Array.isArray(initialVerifiedRebaseCmds)
      ? initialVerifiedRebaseCmds
      : initialVerifiedRebaseCmds instanceof Map
        ? Array.from(initialVerifiedRebaseCmds.values())
        : Object.values(initialVerifiedRebaseCmds);
    for (const item of items) {
      if (!isPlainObject(item) || !isPlainObject(item.payload)) continue;
      const tTag = item.payload.targetTag;
      if (!isValidTag(tTag)) continue;
      let sig;
      try {
        sig = toUint8Array(item.sigBytes).slice();
      } catch {
        continue;
      }
      if (typeof verifyRebaseCmd === "function") {
        const check = verifyRebaseCmd(item.payload, sig, {
          expectedClusterId: clusterId,
          expectedRootPubHash,
          minRebaseEpoch: 0,
          nowMs: now(),
          allowExpired: true,
        });
        if (!check || !check.ok) continue;
      }
      const ep = item.payload.rebaseEpoch;
      if (!Number.isSafeInteger(ep) || ep < 1 || ep > MAX_REBASE_EPOCH) continue;
      if (ep >= (verifiedRebaseEpochByTag.get(tTag) || 0)) {
        verifiedRebaseEpochByTag.set(tTag, ep);
        verifiedRebaseCmdByTag.set(tTag, { payload: { ...item.payload }, sigBytes: sig });
      }
      seenRebaseCmds.add(`${tTag}:${ep}`);
      if (ep > controllerRebaseEpoch) {
        controllerRebaseEpoch = ep;
      }
    }
  }

  // Bounded verified blob cache across cancelled transfers
  const transferBlobCache = new Map();
  let transferBlobCacheBytes = 0;

  function cacheVerifiedBlob(hash, bytes) {
    if (!HEX64_RE.test(hash) || !(bytes instanceof Uint8Array)) return;
    if (bytes.byteLength > MAX_BLOB_CACHE_BYTES) return;
    const prev = transferBlobCache.get(hash);
    if (prev) {
      transferBlobCacheBytes -= prev.byteLength;
      transferBlobCache.delete(hash);
    }
    while (transferBlobCacheBytes + bytes.byteLength > MAX_BLOB_CACHE_BYTES && transferBlobCache.size > 0) {
      const oldestKey = transferBlobCache.keys().next().value;
      const oldestVal = transferBlobCache.get(oldestKey);
      transferBlobCache.delete(oldestKey);
      transferBlobCacheBytes -= oldestVal.byteLength;
    }
    transferBlobCache.set(hash, bytes);
    transferBlobCacheBytes += bytes.byteLength;
  }

  // Serialized workspace mutex fallback when vm.runExclusive is not injected
  let fallbackMutexChain = Promise.resolve();
  function runExclusive(kind, fn) {
    if (vm && typeof vm.runExclusive === "function") {
      return vm.runExclusive(kind, fn);
    }
    const run = fallbackMutexChain.then(() => fn(), () => fn());
    fallbackMutexChain = run.catch(() => {});
    return run;
  }

  // Coalescing apply queue
  let pendingApply = null;
  let applyingVersion = null;
  let applyInFlight = false;

  function isApplyPendingOrInFlightFor(codeHash) {
    if (!codeHash) return false;
    if (applyingVersion && applyingVersion.codeHash === codeHash) return true;
    if (pendingApply && pendingApply.version?.codeHash === codeHash) return true;
    return false;
  }

  // Local debounce timers
  let pendingLocalPaths = new Set();
  let localDebounceTimer = null;
  let localMaxWaitTimer = null;

  // Join settle tracking
  let joinSettled = false;
  let joinSettleTimer = null;
  const joinSettleExpectedPeers = new Set();
  const joinSettleReceivedPeers = new Set();
  let waitingLiveUnknown = false;
  let vmReadyDeferred = false;
  let vmReadyInFlight = false;

  // Delta grace timer (avoids racing MANIFEST_REQ against imminent 1-RTT DELTA)
  let deltaGraceTimer = null;

  // Heartbeat timer
  let heartbeatTimer = null;

  // Inbound pull job & active stream handlers
  let activePull = null;
  const inboundStreams = new Map();
  let streamSeq = 1;

  // Outbound serving concurrency limits
  let outboundTotal = 0;
  const outboundByPeer = new Map();
  const activeOutboundStreams = new Map();

  function log(line) {
    try {
      onLog?.(line);
    } catch {}
  }

  function isSyncEnabledRole() {
    return CODE_SYNC_ROLES.has(selfRole);
  }

  function nextStreamId() {
    let candidate = ((Math.floor(random() * 0x7fffffff) ^ (streamSeq++ * 2654435761)) >>> 0);
    if (candidate === 0) candidate = 1;
    while (inboundStreams.has(candidate)) {
      candidate = ((candidate + 1) >>> 0) || 1;
    }
    return candidate;
  }

  function getConnectedCodeSyncPeers() {
    if (!transport || typeof transport.getPeers !== "function") return [];
    const raw = transport.getPeers() || [];
    const out = [];
    for (const p of raw) {
      if (!p || typeof p.nodeId !== "string" || p.nodeId === selfNodeId) continue;
      if (!CODE_SYNC_ROLES.has(p.role)) continue;
      out.push({
        ...p,
        effectiveTag: resolveEffectiveTag(p, routingPolicy),
      });
    }
    return out;
  }

  function getKnownValidTags() {
    const known = new Set(BUILTIN_TAGS);
    if (isValidTag(localTag)) known.add(localTag);
    const p = isPlainObject(routingPolicy?.payload) ? routingPolicy.payload : routingPolicy;
    if (p && typeof p === "object") {
      if (isValidTag(p.activeVariant)) known.add(p.activeVariant);
      if (isPlainObject(p.weights)) {
        for (const t of Object.keys(p.weights)) {
          if (isValidTag(t)) known.add(t);
        }
      }
      if (isPlainObject(p.nodeSlots)) {
        for (const t of Object.values(p.nodeSlots)) {
          if (isValidTag(t)) known.add(t);
        }
      }
    }
    for (const peer of getConnectedCodeSyncPeers()) {
      if (isValidTag(peer.effectiveTag)) known.add(peer.effectiveTag);
    }
    return known;
  }

  function pruneUnknownTags() {
    const known = getKnownValidTags();
    for (const k of Array.from(tagCodeState.keys())) {
      if (!known.has(k)) tagCodeState.delete(k);
    }
    for (const k of Array.from(lamport.keys())) {
      if (!known.has(k)) lamport.delete(k);
    }
    for (const k of Array.from(tagCodeOrphans.keys())) {
      if (!known.has(k)) tagCodeOrphans.delete(k);
    }
    for (const k of Array.from(lastAppliedCodeHash.keys())) {
      if (!known.has(k)) lastAppliedCodeHash.delete(k);
    }
    while (verifiedRebaseCmdByTag.size > MAX_VERIFIED_REBASE_TAGS) {
      const oldest = verifiedRebaseCmdByTag.keys().next().value;
      verifiedRebaseCmdByTag.delete(oldest);
    }
    while (verifiedRebaseEpochByTag.size > MAX_VERIFIED_REBASE_TAGS) {
      const oldest = verifiedRebaseEpochByTag.keys().next().value;
      verifiedRebaseEpochByTag.delete(oldest);
    }
  }

  function persistSyncMetadata() {
    if (typeof onPersistTagCodeState !== "function") return;
    try {
      const tagStatesOut = {};
      for (const [t, st] of persistedLocalTagStates.entries()) {
        if (isValidTag(t) && st) tagStatesOut[t] = { ...st };
      }
      const cmdsOut = {};
      for (const [t, item] of verifiedRebaseCmdByTag.entries()) {
        if (isValidTag(t) && item && item.payload && item.sigBytes instanceof Uint8Array) {
          cmdsOut[t] = { payload: { ...item.payload }, sigBytes: item.sigBytes };
        }
      }
      onPersistTagCodeState({
        tagCodeState: tagStatesOut,
        verifiedRebaseCmds: cmdsOut,
      });
    } catch {}
  }

  function peerSupportsDeflate(peerId) {
    const caps = peerCaps.get(peerId);
    return Boolean(caps && caps.includes("deflate-raw"));
  }

  function recordOrphan(tag, state, manifestSnapshot, reason) {
    if (!tag || !state) return;
    let ring = tagCodeOrphans.get(tag);
    if (!ring) {
      ring = [];
      tagCodeOrphans.set(tag, ring);
    }
    ring.push({
      codeHash: state.codeHash,
      codeEpoch: state.codeEpoch,
      rebaseEpoch: state.rebaseEpoch,
      atMs: now(),
      reason,
      manifest: manifestSnapshot ? manifestSnapshot.map((e) => ({ ...e })) : [],
    });
    while (ring.length > MAX_ORPHANS_PER_TAG) {
      ring.shift();
    }
  }

  function buildTagCodeStateObj() {
    const out = {};
    for (const [tag, st] of tagCodeState.entries()) {
      out[tag] = { ...st };
    }
    return out;
  }

  function buildMemberViews() {
    const nowMs = now();
    const viewsByTag = {};
    const addView = (tag, view) => {
      if (!isValidTag(tag)) return;
      if (!Object.hasOwn(viewsByTag, tag)) viewsByTag[tag] = [];
      const state = tagCodeState.get(tag) || null;
      const key = `${tag}:${view.nodeId}`;
      const matches = Boolean(state && view.appliedCodeHash === state.codeHash);
      let msSince = null;
      if (!matches) {
        if (!mismatchSince.has(key)) {
          mismatchSince.set(key, nowMs);
        }
        msSince = mismatchSince.get(key);
      } else {
        mismatchSince.delete(key);
      }
      viewsByTag[tag].push({
        nodeId: view.nodeId,
        appliedCodeHash: view.appliedCodeHash,
        syncing: view.syncing ? { ...view.syncing } : null,
        error: view.error ? { ...view.error } : null,
        mismatchSinceMs: msSince,
      });
    };

    if (isSyncEnabledRole() && selfNodeId && isValidTag(localTag)) {
      const curState = tagCodeState.get(localTag);
      const selfSyncing =
        localSyncState === "syncing"
          ? localSyncProgress || { targetCodeHash: curState?.codeHash || "", pct: 0 }
          : null;
      addView(localTag, {
        nodeId: selfNodeId,
        appliedCodeHash: localCodeHash,
        syncing: selfSyncing,
        error: lastError,
      });
    }

    const activeKeys = new Set();
    if (isSyncEnabledRole() && selfNodeId && isValidTag(localTag)) {
      activeKeys.add(`${localTag}:${selfNodeId}`);
    }

    for (const p of getConnectedCodeSyncPeers()) {
      const pTag = p.effectiveTag;
      if (!isValidTag(pTag)) continue;
      activeKeys.add(`${pTag}:${p.nodeId}`);
      const ann = peerAnnounces.get(p.nodeId);
      if (ann && ann.tag === pTag) {
        addView(pTag, {
          nodeId: p.nodeId,
          appliedCodeHash: ann.applied ? ann.v.codeHash : ann.lastAppliedHash || null,
          syncing: ann.syncing || null,
          error: ann.error || null,
        });
      } else {
        addView(pTag, {
          nodeId: p.nodeId,
          appliedCodeHash: null,
          syncing: null,
          error: null,
        });
      }
    }

    for (const key of Array.from(mismatchSince.keys())) {
      if (!activeKeys.has(key)) mismatchSince.delete(key);
    }

    return viewsByTag;
  }

  function getTagReleaseStatus() {
    const nowMs = now();
    const stateObj = buildTagCodeStateObj();
    const memberViews = buildMemberViews();
    const out = {};
    for (const tag of Object.keys(memberViews)) {
      const status = deriveTagReleaseStatus(tag, {
        tagCodeState: stateObj,
        routingPolicy,
        memberViews,
        nowMs,
      });
      if (status) out[tag] = status;
    }
    return out;
  }

  function getSnapshot() {
    const orphans = {};
    for (const [tag, list] of tagCodeOrphans.entries()) {
      orphans[tag] = list.map((x) => ({
        codeHash: x.codeHash,
        codeEpoch: x.codeEpoch,
        rebaseEpoch: x.rebaseEpoch,
        atMs: x.atMs,
        reason: x.reason,
        fileCount: Array.isArray(x.manifest) ? x.manifest.length : 0,
      }));
    }
    return {
      localTag,
      localCodeHash,
      localSyncState,
      localSyncProgress: localSyncProgress ? { ...localSyncProgress } : null,
      lastError: lastError ? { ...lastError } : null,
      skippedOversize: skippedOversize.map((x) => ({ ...x })),
      tagCodeState: buildTagCodeStateObj(),
      tagReleaseStatus: getTagReleaseStatus(),
      tagCodeOrphans: orphans,
      controllerRebaseEpoch,
    };
  }

  function emitState({ progressTick = false } = {}) {
    if (destroyed) return;
    if (progressTick) {
      const elapsed = now() - lastStateEmitMs;
      if (elapsed < STATE_EMIT_PROGRESS_INTERVAL_MS) {
        if (!progressEmitTimer) {
          const delay = Math.max(10, STATE_EMIT_PROGRESS_INTERVAL_MS - elapsed);
          const myGen = engineGen;
          progressEmitTimer = setTimeoutFn(() => {
            progressEmitTimer = null;
            if (destroyed || myGen !== engineGen) return;
            lastStateEmitMs = now();
            try {
              onStateChange?.(getSnapshot());
            } catch {}
          }, delay);
        }
        return;
      }
    }
    if (progressEmitTimer) {
      clearTimeoutFn(progressEmitTimer);
      progressEmitTimer = null;
    }
    lastStateEmitMs = now();
    try {
      onStateChange?.(getSnapshot());
    } catch {}
  }

  // --------------------------------------------------------------------------
  // Wire Send Helpers
  // --------------------------------------------------------------------------

  async function sendFrameToPeer(peerId, msgType, streamId, frameOpts, sendOpts = {}) {
    if (destroyed || !isSyncEnabledRole() || !transport || typeof transport.sendFrame !== "function") {
      return false;
    }
    const bytes = await encodeTagCodeFrame({
      ...frameOpts,
      compress,
      peerSupportsDeflate: Boolean(sendOpts.allowCompress && peerSupportsDeflate(peerId)),
    });
    if (destroyed) return false;
    return await transport.sendFrame(peerId, msgType, streamId, bytes, { bulk: Boolean(sendOpts.bulk) });
  }

  function buildAnnounceHeader() {
    const st = tagCodeState.get(localTag);
    if (!st) return null;
    const totalBytes = localManifest.reduce((acc, e) => acc + (e.size || 0), 0);
    const applied = Boolean(localCodeHash && localCodeHash === st.codeHash && localSyncState !== "syncing");
    return {
      tag: localTag,
      v: {
        rebaseEpoch: st.rebaseEpoch,
        codeEpoch: st.codeEpoch,
        updatedByNodeId: st.updatedByNodeId,
        codeHash: st.codeHash,
      },
      baseCodeHash: st.baseCodeHash ?? null,
      updatedAtMs: st.updatedAtMs || now(),
      lastRebaseFromTag: st.lastRebaseFromTag ?? null,
      applied,
      fileCount: localManifest.length,
      totalBytes,
      caps: ["deflate-raw", "delta1"],
      syncing: localSyncState === "syncing" ? (localSyncProgress || { targetCodeHash: st.codeHash, pct: 0 }) : null,
      error: lastError ? { code: lastError.code, atMs: lastError.atMs } : null,
    };
  }

  async function sendAnnounceToPeer(peerId) {
    if (destroyed || !isSyncEnabledRole()) return;
    const hdr = buildAnnounceHeader();
    if (!hdr) return;
    await sendFrameToPeer(peerId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, { flags: TC_FLAG_FINAL, header: hdr }, { bulk: false });
  }

  async function broadcastAnnounce({ filter = null } = {}) {
    if (destroyed || !isSyncEnabledRole()) return;
    const hdr = buildAnnounceHeader();
    if (!hdr) return;
    const bytes = await encodeTagCodeFrame({ flags: TC_FLAG_FINAL, header: hdr });
    if (destroyed) return;
    if (transport && typeof transport.broadcastFrame === "function") {
      await transport.broadcastFrame(MESH_MSG_TAG_CODE_ANNOUNCE, bytes, { filter, bulk: false });
    } else {
      for (const p of getConnectedCodeSyncPeers()) {
        if (filter && !filter(p.nodeId, p)) continue;
        await transport?.sendFrame?.(p.nodeId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, bytes, { bulk: false });
      }
    }
  }

  // --------------------------------------------------------------------------
  // Local Scan & 1-RTT Fast-Path Delta Broadcast
  // --------------------------------------------------------------------------

  async function scanLocalManifest({ rescan = true } = {}) {
    if (!vm || typeof vm.scanManifest !== "function") {
      return { entries: localManifest, codeHash: localCodeHash ?? EMPTY_CODE_HASH, skippedOversize };
    }
    const res = await vm.scanManifest({ rescan });
    const rawEntries = Array.isArray(res?.entries) ? res.entries : [];
    const entries = rawEntries
      .filter((e) => e && isSyncablePath(e.path) && HEX64_RE.test(String(e.sha256 || "").toLowerCase()))
      .map((e) => ({ path: e.path, size: e.size, sha256: e.sha256.toLowerCase() }))
      .sort((a, b) => compareUtf8Bytes(a.path, b.path));
    const codeHash =
      typeof res?.codeHash === "string" && HEX64_RE.test(res.codeHash)
        ? res.codeHash
        : await computeCodeHash(entries, sha256 ? hashBytes : null);
    skippedOversize = Array.isArray(res?.skippedOversize) ? res.skippedOversize : [];
    return { entries, codeHash, skippedOversize };
  }

  async function maybeSendFastPathDelta(prevManifest, nextManifest, prevCodeHash, nextState) {
    if (!vm || typeof vm.readFileBytes !== "function") return false;
    const sameTagPeers = getConnectedCodeSyncPeers().filter((p) => p.effectiveTag === nextState.tag);
    if (sameTagPeers.length === 0) return false;

    const diff = diffManifests(prevManifest, nextManifest);
    const totalOps = diff.put.length + diff.deleted.length;
    if (totalOps === 0 || totalOps > MAX_DELTA_OPS) return false;

    let totalPutBytes = 0;
    for (const p of diff.put) {
      totalPutBytes += p.size || 0;
      if (totalPutBytes > TC_BODY_MAX) return false;
    }

    const ops = [];
    const bodyChunks = [];
    let offset = 0;
    for (const p of diff.put) {
      let bytes;
      try {
        bytes = toUint8Array(await vm.readFileBytes(p.path));
      } catch {
        return false;
      }
      if (bytes.byteLength !== p.size || offset + bytes.byteLength > TC_BODY_MAX) {
        return false;
      }
      const actualHash = await hashBytes(bytes);
      if (actualHash !== p.sha256) return false;
      ops.push({ op: "put", path: p.path, sha256: p.sha256, size: bytes.byteLength, off: offset });
      bodyChunks.push(bytes);
      offset += bytes.byteLength;
    }
    for (const delPath of diff.deleted) {
      ops.push({ op: "del", path: delPath });
    }

    const body = concatBytesList(bodyChunks, offset);
    const header = {
      tag: nextState.tag,
      v: {
        rebaseEpoch: nextState.rebaseEpoch,
        codeEpoch: nextState.codeEpoch,
        updatedByNodeId: nextState.updatedByNodeId,
        codeHash: nextState.codeHash,
      },
      baseCodeHash: nextState.baseCodeHash ?? null,
      prevCodeHash,
      rawLen: body.byteLength,
      ops,
    };

    try {
      const jsonByteLen = utf8Enc.encode(JSON.stringify(header)).byteLength;
      if (jsonByteLen > TC_JSON_MAX) {
        return false;
      }
      await Promise.allSettled(
        sameTagPeers.map((peer) =>
          sendFrameToPeer(
            peer.nodeId,
            MESH_MSG_TAG_CODE_DELTA,
            0,
            { flags: TC_FLAG_FINAL, header, body },
            { bulk: true, allowCompress: true }
          )
        )
      );
      return true;
    } catch {
      return false;
    }
  }

  function clearLocalDebounceTimers() {
    if (localDebounceTimer) {
      clearTimeoutFn(localDebounceTimer);
      localDebounceTimer = null;
    }
    if (localMaxWaitTimer) {
      clearTimeoutFn(localMaxWaitTimer);
      localMaxWaitTimer = null;
    }
  }

  function noteLocalChange(relPaths = []) {
    if (destroyed || !isSyncEnabledRole()) return;
    if (Array.isArray(relPaths)) {
      for (const p of relPaths) {
        if (typeof p === "string" && p) pendingLocalPaths.add(p);
      }
    }
    if (applyingRemoteCodeSync > 0) {
      suppressedLocalChangeDuringApply = true;
      return;
    }
    if (localDebounceTimer) {
      clearTimeoutFn(localDebounceTimer);
      localDebounceTimer = null;
    }
    if (!localMaxWaitTimer) {
      localMaxWaitTimer = setTimeoutFn(() => {
        localMaxWaitTimer = null;
        void flushLocal({ rescan: true }).catch((err) => {
          log(`[code-sync] Deferred local flush failed (${err?.message || err})`);
        });
      }, localMaxWaitMs);
    }
    localDebounceTimer = setTimeoutFn(() => {
      localDebounceTimer = null;
      void flushLocal({ rescan: false }).catch((err) => {
        log(`[code-sync] Debounced local flush failed (${err?.message || err})`);
      });
    }, localDebounceMs);
  }

  function isVmNotReadyError(err) {
    const code = err?.code;
    return code === "VM_NOT_READY" || code === "BOOT_GEN_STALE" || code === "SCAN_UNAVAILABLE";
  }

  async function flushLocalInternal({ rescan = true } = {}) {
    if (destroyed || !isSyncEnabledRole() || !vm) return null;
    if (applyingRemoteCodeSync > 0) {
      suppressedLocalChangeDuringApply = true;
      return null;
    }
    if (waitingLiveUnknown) {
      return null;
    }
    if (vmReadyDeferred && tagCodeState.has(localTag)) {
      void notifyVmReady();
      return null;
    }
    if (started && !joinSettled && getConnectedCodeSyncPeers().length > 0) {
      pendingLocalFlushAfterSettle = true;
      return null;
    }

    const startTag = localTag;
    const prevManifest = localManifest;
    const prevLocalCodeHash = localCodeHash;
    let scan;
    try {
      scan = await scanLocalManifest({ rescan });
    } catch (err) {
      if (isVmNotReadyError(err)) {
        return null;
      }
      throw err;
    }
    if (destroyed || applyingRemoteCodeSync > 0 || localTag !== startTag) return null;

    if (started && !joinSettled) {
      if (getConnectedCodeSyncPeers().length > 0) {
        pendingLocalFlushAfterSettle = true;
        return null;
      }
      localManifest = scan.entries;
      localCodeHash = scan.codeHash;
      const persistedLone = persistedLocalTagStates.get(localTag) || null;
      if (
        persistedLone &&
        scan.codeHash !== EMPTY_CODE_HASH &&
        persistedLone.codeHash === scan.codeHash
      ) {
        joinSettled = true;
        tagCodeState.set(localTag, { ...persistedLone });
        lamport.set(localTag, Math.max(lamport.get(localTag) || 0, persistedLone.codeEpoch));
        if (persistedLone.rebaseEpoch > 0) {
          verifiedRebaseEpochByTag.set(
            localTag,
            Math.max(verifiedRebaseEpochByTag.get(localTag) || 0, persistedLone.rebaseEpoch)
          );
        }
        lastAppliedCodeHash.set(localTag, persistedLone.codeHash);
        emitState();
        return null;
      }
      if (isController) {
        joinSettled = true;
      } else {
        return null;
      }
    }

    const batchCheck = validateBatch(scan.entries, []);
    if (!batchCheck.ok) {
      localSyncState = "error";
      lastError = { code: batchCheck.code, detail: batchCheck.detail, atMs: now() };
      emitState();
      return { kind: "error" };
    }

    localManifest = scan.entries;
    localCodeHash = scan.codeHash;
    vmReadyDeferred = false;

    const cur = tagCodeState.get(localTag) || null;
    if (cur && prevLocalCodeHash !== cur.codeHash) {
      // Unconverged node (cold boot or pending pull) must never overwrite tag state with stale template disk
      if (scan.codeHash === cur.codeHash) {
        cancelActivePull({ sendCancelFrames: true });
        lastAppliedCodeHash.set(localTag, cur.codeHash);
        persistedLocalTagStates.set(localTag, { ...cur });
        persistSyncMetadata();
        localSyncState = "idle";
        localSyncProgress = null;
        lastError = null;
        emitState();
        void broadcastAnnounce();
      } else if (!activePull && !isApplyPendingOrInFlightFor(cur.codeHash)) {
        startPull(cur, { sourceTagHint: cur.lastRebaseFromTag || localTag });
      }
      return null;
    }
    if (cur && (scan.codeHash === cur.codeHash || scan.codeHash === lastAppliedCodeHash.get(localTag))) {
      return null;
    }

    const nextEpoch = Math.max(cur?.codeEpoch || 0, lamport.get(localTag) || 0) + 1;
    if (nextEpoch > MAX_CODE_EPOCH) {
      localSyncState = "error";
      lastError = { code: "limit:epoch", detail: "Code epoch limit exceeded", atMs: now() };
      emitState();
      return { kind: "error" };
    }
    lamport.set(localTag, nextEpoch);
    const prevHash = cur?.codeHash ?? EMPTY_CODE_HASH;
    const nextState = {
      tag: localTag,
      rebaseEpoch: cur?.rebaseEpoch ?? 0,
      codeEpoch: nextEpoch,
      codeHash: scan.codeHash,
      baseCodeHash: cur ? cur.baseCodeHash : null,
      updatedByNodeId: selfNodeId,
      updatedAtMs: now(),
      lastRebaseFromTag: cur?.lastRebaseFromTag ?? null,
    };

    tagCodeState.set(localTag, nextState);
    persistedLocalTagStates.set(localTag, { ...nextState });
    // Clear remote-apply echo guard on local commit so undo/revert commits cleanly
    lastAppliedCodeHash.delete(localTag);
    localSyncState = "idle";
    localSyncProgress = null;
    lastError = null;
    persistSyncMetadata();
    emitState();

    return {
      kind: "commit",
      prevManifest,
      nextManifest: scan.entries,
      prevHash,
      nextState,
    };
  }

  async function flushLocal({ rescan = true } = {}) {
    clearLocalDebounceTimers();
    pendingLocalPaths.clear();
    if (destroyed || !isSyncEnabledRole() || !vm) return null;
    const result = await runExclusive("code_sync_commit", () => flushLocalInternal({ rescan }));
    if (!result || destroyed) return null;
    if (result.kind === "error") {
      await broadcastAnnounce();
      return null;
    }
    // Network sends run outside workspace mutex; DELTA precedes ANNOUNCE on ordered DC
    await maybeSendFastPathDelta(
      result.prevManifest,
      result.nextManifest,
      result.prevHash,
      result.nextState
    );
    await broadcastAnnounce();
    return result.nextState;
  }

  // --------------------------------------------------------------------------
  // Coalescing Remote Apply Pipeline
  // --------------------------------------------------------------------------

  async function executeApplyBatch(batch) {
    if (destroyed || !vm || batch.tag !== localTag) return;

    // Pre-apply local flush so pending local saves receive their own codeEpoch first
    if (pendingLocalPaths.size > 0 || localDebounceTimer || localMaxWaitTimer) {
      try {
        await flushLocal({ rescan: true });
      } catch (err) {
        log(`[code-sync] Pre-apply flush error (${err?.message || err})`);
      }
      if (destroyed || batch.tag !== localTag) return;
      const afterFlush = tagCodeState.get(localTag);
      if (afterFlush && compareCodeVersion(batch.version, afterFlush) < 0) {
        return;
      }
    }

    let shouldBroadcastAnnounce = false;
    let needsFreshPullVersion = null;
    let needsReevaluateAfterTagSwitch = false;

    await runExclusive("code_sync_apply", async () => {
      if (destroyed || batch.tag !== localTag) return;
      const curState = tagCodeState.get(localTag);
      if (curState && compareCodeVersion(batch.version, curState) < 0) {
        return;
      }

      if (localCodeHash && localCodeHash === batch.version.codeHash) {
        const latest = tagCodeState.get(batch.tag);
        if (!latest || compareCodeVersion(batch.version, latest) >= 0) {
          tagCodeState.set(batch.tag, { ...batch.version });
          persistedLocalTagStates.set(batch.tag, { ...batch.version });
        }
        lamport.set(batch.tag, Math.max(lamport.get(batch.tag) || 0, batch.version.codeEpoch));
        lastAppliedCodeHash.set(batch.tag, batch.version.codeHash);
        localSyncState = "idle";
        localSyncProgress = null;
        lastError = null;
        persistSyncMetadata();
        emitState();
        shouldBroadcastAnnounce = true;
        return;
      }

      let applyFiles = batch.files;
      let applyDeleted = batch.deleted;

      // Verify diff base inside mutex so concurrent applies never leave stale files or wrong deletes
      if (batch.baseCodeHash !== undefined && batch.baseCodeHash !== localCodeHash) {
        const freshDiff = diffManifests(localManifest, batch.postManifest);
        const availableBlobs = new Map();
        for (const f of batch.files || []) {
          if (f && typeof f.sha256 === "string" && f.bytes instanceof Uint8Array) {
            availableBlobs.set(f.sha256, f.bytes);
          }
        }
        let allAvailable = true;
        for (const op of freshDiff.localCopyOps) {
          if (availableBlobs.has(op.sha256)) continue;
          const cached = transferBlobCache.get(op.sha256);
          if (cached && cached.byteLength === op.size) {
            availableBlobs.set(op.sha256, cached);
            continue;
          }
          if (typeof vm.readFileBytes === "function") {
            try {
              const bytes = toUint8Array(await vm.readFileBytes(op.fromPath));
              const digest = await hashBytes(bytes);
              if (digest === op.sha256 && bytes.byteLength === op.size) {
                availableBlobs.set(op.sha256, bytes);
                continue;
              }
            } catch {}
          }
          allAvailable = false;
          break;
        }
        if (allAvailable) {
          const recomputedFiles = [];
          for (const p of freshDiff.put) {
            let bytes = availableBlobs.get(p.sha256);
            if (!bytes) {
              const cached = transferBlobCache.get(p.sha256);
              if (cached && cached.byteLength === p.size) {
                bytes = cached;
                availableBlobs.set(p.sha256, cached);
              }
            }
            if (!bytes) {
              allAvailable = false;
              break;
            }
            recomputedFiles.push({ path: p.path, sha256: p.sha256, size: bytes.byteLength, bytes });
          }
          if (allAvailable) {
            applyFiles = recomputedFiles;
            applyDeleted = freshDiff.deleted;
          }
        }
        if (!allAvailable) {
          needsFreshPullVersion = batch.version;
          return;
        }
      }

      const check = validateBatch(applyFiles, applyDeleted);
      if (!check.ok) {
        localSyncState = "error";
        lastError = { code: check.code, detail: check.detail, atMs: now() };
        emitState();
        shouldBroadcastAnnounce = true;
        return;
      }

      for (const f of applyFiles) {
        const digest = await hashBytes(f.bytes);
        if (digest !== f.sha256) {
          localSyncState = "error";
          lastError = { code: "integrity", detail: `SHA-256 mismatch for ${f.path}`, atMs: now() };
          emitState();
          shouldBroadcastAnnounce = true;
          return;
        }
      }

      let applyRes = null;
      applyingRemoteCodeSync += 1;
      try {
        applyRes = await vm.applyRemoteCodeBatch({
          tag: batch.tag,
          version: { ...batch.version },
          files: applyFiles,
          deleted: applyDeleted,
        });
      } catch (err) {
        if (isVmNotReadyError(err)) {
          vmReadyDeferred = true;
          localSyncState = "idle";
          localSyncProgress = null;
          lastError = null;
          emitState();
          return;
        }
        localSyncState = "error";
        lastError = { code: "apply_failed", detail: String(err?.message || err), atMs: now() };
        emitState();
        shouldBroadcastAnnounce = true;
        return;
      } finally {
        applyingRemoteCodeSync = Math.max(0, applyingRemoteCodeSync - 1);
      }

      if (destroyed) return;

      // Never adopt state or announce applied:true when VM apply failed or aborted
      if (applyRes && (applyRes.ok === false || applyRes.aborted)) {
        if (applyRes.aborted) {
          localSyncState = "idle";
          localSyncProgress = null;
          emitState();
          return;
        }
        localSyncState = "error";
        lastError = {
          code: applyRes.code || "apply_failed",
          detail: String(applyRes.error || applyRes.detail || "Remote apply failed"),
          atMs: now(),
        };
        emitState();
        shouldBroadcastAnnounce = true;
        return;
      }

      // Disk now holds batch.postManifest even if localTag changed mid-apply
      localManifest = batch.postManifest.map((e) => ({ ...e }));
      localCodeHash = batch.version.codeHash;

      if (batch.tag !== localTag) {
        needsReevaluateAfterTagSwitch = true;
        emitState();
        return;
      }

      const latestTagState = tagCodeState.get(batch.tag);
      if (!latestTagState || compareCodeVersion(batch.version, latestTagState) >= 0) {
        tagCodeState.set(batch.tag, { ...batch.version });
        persistedLocalTagStates.set(batch.tag, { ...batch.version });
      }
      lamport.set(batch.tag, Math.max(lamport.get(batch.tag) || 0, batch.version.codeEpoch));
      lastAppliedCodeHash.set(batch.tag, batch.version.codeHash);
      localSyncProgress = null;
      if (applyRes && applyRes.postApply && applyRes.postApply.ok === false) {
        localSyncState = "error";
        lastError = {
          code: "post_apply_failed",
          detail: String(applyRes.postApply.error || applyRes.postApply.reason || "Post-apply step failed"),
          atMs: now(),
        };
      } else {
        localSyncState = "idle";
        lastError = null;
      }
      persistSyncMetadata();
      emitState();
      // Verbatim adoption emits ANNOUNCE only (zero TAG_CODE_DELTA)
      shouldBroadcastAnnounce = true;
    });

    if (destroyed) return;
    if (needsFreshPullVersion) {
      startPull(needsFreshPullVersion, {
        sourceTagHint: needsFreshPullVersion.lastRebaseFromTag || localTag,
      });
      return;
    }
    if (needsReevaluateAfterTagSwitch) {
      evaluateJoinDecision();
      return;
    }
    if (shouldBroadcastAnnounce) {
      await broadcastAnnounce();
    }
    if (suppressedLocalChangeDuringApply && applyingRemoteCodeSync === 0 && !destroyed) {
      suppressedLocalChangeDuringApply = false;
      void flushLocal({ rescan: false }).catch((err) => {
        log(`[code-sync] Post-apply local flush failed (${err?.message || err})`);
      });
    }
  }

  function enqueueApply(batch) {
    if (destroyed || batch.tag !== localTag) return;
    if (pendingApply && compareCodeVersion(batch.version, pendingApply.version) <= 0) {
      return;
    }
    pendingApply = batch;
    if (applyInFlight) return;
    applyInFlight = true;
    void (async () => {
      try {
        while (pendingApply && !destroyed) {
          const next = pendingApply;
          pendingApply = null;
          applyingVersion = next.version;
          try {
            await executeApplyBatch(next);
          } catch (err) {
            log(`[code-sync] Apply batch error (${err?.message || err})`);
            localSyncState = "error";
            lastError = { code: "apply_failed", detail: String(err?.message || err), atMs: now() };
            emitState();
          } finally {
            applyingVersion = null;
          }
        }
      } finally {
        applyInFlight = false;
      }
    })();
  }

  // --------------------------------------------------------------------------
  // Manifest-Diff Pull Engine (Concurrency, Retries, Cancellation)
  // --------------------------------------------------------------------------

  function cancelActivePull({ sendCancelFrames = true } = {}) {
    if (!activePull) return;
    const job = activePull;
    activePull = null;
    job.cancelled = true;
    if (job.totalTimer) {
      clearTimeoutFn(job.totalTimer);
      job.totalTimer = null;
    }
    if (job.retryTimer) {
      clearTimeoutFn(job.retryTimer);
      job.retryTimer = null;
    }
    for (const [sid, st] of Array.from(job.openStreams.entries())) {
      if (st.timer) clearTimeoutFn(st.timer);
      inboundStreams.delete(sid);
      if (sendCancelFrames && st.kind === "files") {
        void sendFrameToPeer(
          st.peerId,
          MESH_MSG_TAG_CODE_FILES_REQ,
          sid,
          { flags: TC_FLAG_FINAL, header: { cancel: true } },
          { bulk: false }
        );
      }
      st.reject?.(new Error("CANCELLED"));
    }
    job.openStreams.clear();
  }

  function selectSourcesForHash(targetCodeHash, { preferredPeerId = null, sourceTagHint = null } = {}) {
    const allowedTags = new Set([localTag]);
    if (sourceTagHint && isValidTag(sourceTagHint)) {
      allowedTags.add(sourceTagHint);
    }
    const peers = getConnectedCodeSyncPeers();
    const candidates = [];
    for (const p of peers) {
      if (!allowedTags.has(p.effectiveTag)) continue;
      const ann = peerAnnounces.get(p.nodeId);
      if (!ann || !ann.applied || ann.tag !== p.effectiveTag || ann.v?.codeHash !== targetCodeHash) continue;
      let rank = 3;
      if (preferredPeerId && p.nodeId === preferredPeerId) rank = 0;
      else if (p.effectiveTag === localTag) rank = 1;
      else if (sourceTagHint && p.effectiveTag === sourceTagHint) rank = 2;
      candidates.push({ peerId: p.nodeId, tag: ann.tag, rank });
    }
    candidates.sort((a, b) => a.rank - b.rank || cmpAscii(a.peerId, b.peerId));
    return candidates.slice(0, 3);
  }

  function fetchManifestFromPeer(job, source) {
    return new Promise((resolve, reject) => {
      if (job.cancelled || destroyed) {
        reject(new Error("CANCELLED"));
        return;
      }
      const sid = nextStreamId();
      const chunks = new Map();
      let finalSeq = null;
      let receivedBytes = 0;
      let settled = false;

      const streamEntry = {
        kind: "manifest",
        peerId: source.peerId,
        timer: null,
        reject: null,
        onFrame: null,
      };

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        if (streamEntry.timer) {
          clearTimeoutFn(streamEntry.timer);
          streamEntry.timer = null;
        }
        job.openStreams.delete(sid);
        inboundStreams.delete(sid);
        if (err) reject(err);
        else resolve(val);
      };

      const armTimer = (ms) => {
        if (streamEntry.timer) clearTimeoutFn(streamEntry.timer);
        streamEntry.timer = setTimeoutFn(() => finish(new Error("TIMEOUT")), ms);
      };

      streamEntry.reject = (err) => finish(err);
      streamEntry.onFrame = (msgType, frame) => {
        if (settled || job.cancelled) return;
        if (msgType !== MESH_MSG_TAG_CODE_MANIFEST_RES) return;
        if (frame.error) {
          const err = new Error(frame.header?.code || "MANIFEST_ERROR");
          err.code = frame.header?.code || "MANIFEST_ERROR";
          err.retryAfterMs = frame.header?.retryAfterMs;
          finish(err);
          return;
        }
        const seq = frame.header?.seq;
        if (!Number.isSafeInteger(seq) || seq < 0 || seq > MAX_MANIFEST_SEQS || chunks.has(seq)) {
          finish(new Error("BAD_FRAME"));
          return;
        }
        if (frame.final && finalSeq !== null) {
          finish(new Error("BAD_FRAME"));
          return;
        }
        receivedBytes += frame.body.byteLength;
        if (receivedBytes > MAX_MANIFEST_BYTES) {
          finish(new Error("BAD_FRAME"));
          return;
        }
        chunks.set(seq, frame.body);
        if (frame.final) finalSeq = seq;

        if (finalSeq !== null) {
          let complete = true;
          const ordered = [];
          let totalLen = 0;
          for (let i = 0; i <= finalSeq; i++) {
            const c = chunks.get(i);
            if (!c) {
              complete = false;
              break;
            }
            ordered.push(c);
            totalLen += c.byteLength;
          }
          if (complete) {
            try {
              const manifest = decodeManifestBinary(concatBytesList(ordered, totalLen));
              finish(null, manifest);
            } catch (err) {
              finish(err);
            }
            return;
          }
        }
        armTimer(manifestIdleTimeoutMs);
      };

      job.openStreams.set(sid, streamEntry);
      inboundStreams.set(sid, streamEntry);
      armTimer(manifestFirstTimeoutMs);

      void sendFrameToPeer(
        source.peerId,
        MESH_MSG_TAG_CODE_MANIFEST_REQ,
        sid,
        {
          flags: TC_FLAG_FINAL,
          header: {
            tag: source.tag,
            codeHash: job.target.codeHash,
            haveCodeHash: localCodeHash || EMPTY_CODE_HASH,
          },
        },
        { bulk: false }
      )
        .then((ok) => {
          if (!ok) finish(new Error("SEND_FAILED"));
        })
        .catch((err) => {
          finish(err instanceof Error ? err : new Error(String(err || "SEND_FAILED")));
        });
    });
  }

  function fetchFilesBatchFromPeer(
    job,
    source,
    wantHashes,
    sizeByHash,
    { onStreamOpen = null, onStreamClose = null } = {}
  ) {
    return new Promise((resolve, reject) => {
      if (job.cancelled || destroyed) {
        reject(new Error("CANCELLED"));
        return;
      }
      const sid = nextStreamId();
      const wantSet = new Set(wantHashes);
      const assembled = new Map();
      const verified = new Map();
      const receivedSeqs = new Set();
      let finalSeq = null;
      let receivedPayloadBytes = 0;
      let settled = false;

      const streamEntry = {
        kind: "files",
        peerId: source.peerId,
        timer: null,
        reject: null,
        onFrame: null,
      };

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        if (streamEntry.timer) {
          clearTimeoutFn(streamEntry.timer);
          streamEntry.timer = null;
        }
        job.openStreams.delete(sid);
        inboundStreams.delete(sid);
        try {
          onStreamClose?.(sid);
        } catch {}
        if (err) reject(err);
        else resolve(val);
      };

      const armTimer = () => {
        if (streamEntry.timer) clearTimeoutFn(streamEntry.timer);
        streamEntry.timer = setTimeoutFn(() => finish(new Error("TIMEOUT")), filesIdleTimeoutMs);
      };

      streamEntry.reject = (err) => finish(err);
      let frameChain = Promise.resolve();
      streamEntry.onFrame = (msgType, frame) => {
        frameChain = frameChain.then(async () => {
          if (settled || job.cancelled) return;
          if (msgType !== MESH_MSG_TAG_CODE_FILES_CHUNK) return;
          if (frame.error) {
            const err = new Error(frame.header?.code || "FILES_ERROR");
            err.code = frame.header?.code || "FILES_ERROR";
            err.retryAfterMs = frame.header?.retryAfterMs;
            finish(err);
            return;
          }
          const seq = frame.header?.seq;
          if (!Number.isSafeInteger(seq) || seq < 0 || seq > MAX_FILES_SEQS || receivedSeqs.has(seq)) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          if (frame.final && finalSeq !== null) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          const parts = frame.header?.parts;
          if (!Array.isArray(parts) || parts.length === 0 || parts.length > MAX_CHUNK_PARTS) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          receivedPayloadBytes += frame.body.byteLength;
          if (receivedPayloadBytes > MAX_FILES_STREAM_BYTES) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          let bodyOff = 0;
          let madeProgress = false;
          for (const part of parts) {
            const h = part?.sha256;
            const off = part?.off;
            const len = part?.len;
            const fileSize = part?.fileSize;
            if (
              typeof h !== "string" ||
              !wantSet.has(h) ||
              verified.has(h) ||
              !Number.isSafeInteger(off) ||
              !Number.isSafeInteger(len) ||
              !Number.isSafeInteger(fileSize) ||
              off < 0 ||
              len < 0 ||
              fileSize < 0 ||
              fileSize > MAX_SYNC_FILE_BYTES ||
              off + len > fileSize ||
              bodyOff + len > frame.body.byteLength
            ) {
              finish(new Error("BAD_FRAME"));
              return;
            }
            const expectedSize = sizeByHash.get(h);
            if (expectedSize !== undefined && expectedSize !== fileSize) {
              finish(new Error("BAD_FRAME"));
              return;
            }
            let st = assembled.get(h);
            if (!st) {
              st = { buf: new Uint8Array(fileSize), ranges: [], fileSize, receivedEmpty: false };
              assembled.set(h, st);
            } else if (st.fileSize !== fileSize) {
              finish(new Error("BAD_FRAME"));
              return;
            }
            if (fileSize === 0) {
              if (len !== 0 || st.receivedEmpty) {
                finish(new Error("BAD_FRAME"));
                return;
              }
              st.receivedEmpty = true;
              madeProgress = true;
            } else {
              if (len === 0 || hasRangeOverlap(st.ranges, off, off + len)) {
                finish(new Error("BAD_FRAME"));
                return;
              }
              st.buf.set(frame.body.subarray(bodyOff, bodyOff + len), off);
              st.ranges = mergeByteRange(st.ranges, off, off + len);
              madeProgress = true;
            }
            bodyOff += len;

            if (!verified.has(h) && isRangeComplete(st.ranges, st.fileSize)) {
              const digest = await hashBytes(st.buf);
              if (settled || job.cancelled) return;
              if (digest !== h) {
                finish(new Error("INTEGRITY_MISMATCH"));
                return;
              }
              verified.set(h, st.buf);
              cacheVerifiedBlob(h, st.buf);
              job.doneHashes.add(h);
              if (job.totalNeeded > 0) {
                const pct = Math.min(99, Math.round((job.doneHashes.size / job.totalNeeded) * 100));
                localSyncProgress = { targetCodeHash: job.target.codeHash, pct };
                emitState({ progressTick: true });
              }
            }
          }
          if (bodyOff !== frame.body.byteLength || !madeProgress) {
            finish(new Error("BAD_FRAME"));
            return;
          }
          receivedSeqs.add(seq);
          if (frame.final) finalSeq = seq;
          if (verified.size === wantSet.size) {
            finish(null, verified);
            return;
          }
          if (finalSeq !== null) {
            let allSeqsArrived = finalSeq >= 0;
            for (let i = 0; i <= finalSeq; i++) {
              if (!receivedSeqs.has(i)) {
                allSeqsArrived = false;
                break;
              }
            }
            if (allSeqsArrived) {
              finish(new Error("INCOMPLETE_FILES_STREAM"));
              return;
            }
          }
          armTimer();
        });
      };

      job.openStreams.set(sid, streamEntry);
      inboundStreams.set(sid, streamEntry);
      try {
        onStreamOpen?.(sid);
      } catch {}
      armTimer();

      void sendFrameToPeer(
        source.peerId,
        MESH_MSG_TAG_CODE_FILES_REQ,
        sid,
        {
          flags: TC_FLAG_FINAL,
          header: {
            tag: source.tag,
            codeHash: job.target.codeHash,
            want: wantHashes,
          },
        },
        { bulk: false }
      )
        .then((ok) => {
          if (!ok) finish(new Error("SEND_FAILED"));
        })
        .catch((err) => {
          finish(err instanceof Error ? err : new Error(String(err || "SEND_FAILED")));
        });
    });
  }

  function startPull(targetVersion, { preferredPeerId = null, sourceTagHint = null } = {}) {
    if (destroyed || !isSyncEnabledRole() || targetVersion.tag !== localTag) return;
    if (deltaGraceTimer) {
      clearTimeoutFn(deltaGraceTimer);
      deltaGraceTimer = null;
    }
    if (localCodeHash && localCodeHash === targetVersion.codeHash) {
      cancelActivePull({ sendCancelFrames: true });
      tagCodeState.set(localTag, { ...targetVersion });
      lastAppliedCodeHash.set(localTag, targetVersion.codeHash);
      localSyncState = "idle";
      localSyncProgress = null;
      lastError = null;
      emitState();
      void broadcastAnnounce();
      return;
    }
    if (activePull) {
      const cmp = compareCodeVersion(targetVersion, activePull.target);
      if (cmp <= 0) {
        return;
      }
      cancelActivePull({ sendCancelFrames: true });
    }

    const job = {
      target: { ...targetVersion },
      preferredPeerId,
      sourceTagHint,
      attempt: 0,
      cancelled: false,
      openStreams: new Map(),
      totalTimer: null,
      retryTimer: null,
      doneHashes: new Set(),
      totalNeeded: 0,
    };
    activePull = job;
    localSyncState = "syncing";
    localSyncProgress = { targetCodeHash: targetVersion.codeHash, pct: 0 };
    lastError = null;
    emitState();
    void broadcastAnnounce();

    const myGen = engineGen;
    job.totalTimer = setTimeoutFn(() => {
      if (job.cancelled || myGen !== engineGen) return;
      failPullJob(job, "TRANSFER_TIMEOUT", "Transfer exceeded total time cap");
    }, transferTotalTimeoutMs);

    void runPullAttempt(job, myGen);
  }

  function failPullJob(job, code, detail) {
    if (job.cancelled) return;
    cancelActivePull({ sendCancelFrames: true });
    localSyncState = "error";
    localSyncProgress = null;
    lastError = { code, detail, atMs: now() };
    emitState();
    void broadcastAnnounce();
  }

  function schedulePullRetry(job, myGen, err) {
    if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;
    job.attempt += 1;
    if (job.attempt >= maxRetryAttempts) {
      failPullJob(job, err?.code || String(err?.message || "SYNC_FAILED"), String(err?.message || ""));
      return;
    }
    const expDelay = Math.min(retryCapMs, retryBaseMs * Math.pow(2, job.attempt - 1));
    const delay = Math.max(expDelay, Number(err?.retryAfterMs) || 0);
    job.retryTimer = setTimeoutFn(() => {
      job.retryTimer = null;
      if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;
      void runPullAttempt(job, myGen);
    }, delay);
  }

  async function runPullAttempt(job, myGen) {
    if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;
    if (localCodeHash === null && vm && typeof vm.scanManifest === "function") {
      try {
        const scan = await scanLocalManifest({ rescan: true });
        if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;
        localManifest = scan.entries;
        localCodeHash = scan.codeHash;
        vmReadyDeferred = false;
        if (localCodeHash === job.target.codeHash) {
          cancelActivePull({ sendCancelFrames: true });
          tagCodeState.set(localTag, { ...job.target });
          persistedLocalTagStates.set(localTag, { ...job.target });
          lastAppliedCodeHash.set(localTag, job.target.codeHash);
          persistSyncMetadata();
          localSyncState = "idle";
          localSyncProgress = null;
          lastError = null;
          emitState();
          void broadcastAnnounce();
          return;
        }
      } catch (err) {
        if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;
        if (isVmNotReadyError(err)) {
          vmReadyDeferred = true;
          cancelActivePull({ sendCancelFrames: false });
          localSyncState = "idle";
          localSyncProgress = null;
          lastError = null;
          emitState();
          return;
        }
      }
    }
    const sources = selectSourcesForHash(job.target.codeHash, {
      preferredPeerId: job.preferredPeerId,
      sourceTagHint: job.sourceTagHint,
    });
    if (sources.length === 0) {
      schedulePullRetry(job, myGen, { code: "NO_SOURCE", message: "No online peer holds target codeHash" });
      return;
    }

    const primary = sources[job.attempt % sources.length];
    let remoteManifest;
    try {
      remoteManifest = await fetchManifestFromPeer(job, primary);
    } catch (err) {
      if (job.cancelled) return;
      schedulePullRetry(job, myGen, err);
      return;
    }
    if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;

    const batchCheck = validateBatch(remoteManifest, []);
    if (!batchCheck.ok) {
      failPullJob(job, batchCheck.code, batchCheck.detail);
      return;
    }
    const manifestHash = await computeCodeHash(remoteManifest, sha256 ? hashBytes : null);
    if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;
    if (manifestHash !== job.target.codeHash) {
      schedulePullRetry(job, myGen, { code: "HASH_MISMATCH", message: "Remote manifest hash mismatch" });
      return;
    }

    const baseCodeHash = localCodeHash;
    const diff = diffManifests(localManifest, remoteManifest);
    const sizeByHash = new Map();
    for (const e of remoteManifest) {
      if (!sizeByHash.has(e.sha256)) sizeByHash.set(e.sha256, e.size);
    }

    const blobsByHash = new Map();
    const stillNeeded = [];
    for (const h of diff.need) {
      const cached = transferBlobCache.get(h);
      if (cached && cached.byteLength === sizeByHash.get(h)) {
        // Refresh LRU order on cache hit
        transferBlobCache.delete(h);
        transferBlobCache.set(h, cached);
        blobsByHash.set(h, cached);
        job.doneHashes.add(h);
      } else {
        stillNeeded.push(h);
      }
    }
    job.totalNeeded = diff.need.length;

    // Partition stillNeeded into batches respecting <= MAX_FILES_REQ_WANT hashes and <= 4 MiB total raw bytes
    const batches = [];
    let curBatch = [];
    let curBytes = 0;
    for (const h of stillNeeded) {
      const sz = sizeByHash.get(h) || 0;
      if (
        curBatch.length > 0 &&
        (curBatch.length >= MAX_FILES_REQ_WANT || curBytes + sz > MAX_FILES_REQ_BYTES)
      ) {
        batches.push(curBatch);
        curBatch = [];
        curBytes = 0;
      }
      curBatch.push(h);
      curBytes += sz;
    }
    if (curBatch.length > 0) batches.push(curBatch);

    if (batches.length > 0) {
      let nextIdx = 0;
      let attemptAborted = false;
      const attemptSids = new Set();
      const abortAttempt = () => {
        if (attemptAborted) return;
        attemptAborted = true;
        for (const sid of Array.from(attemptSids)) {
          const st = job.openStreams.get(sid);
          if (!st) continue;
          if (st.timer) clearTimeoutFn(st.timer);
          job.openStreams.delete(sid);
          inboundStreams.delete(sid);
          void sendFrameToPeer(
            st.peerId,
            MESH_MSG_TAG_CODE_FILES_REQ,
            sid,
            { flags: TC_FLAG_FINAL, header: { cancel: true } },
            { bulk: false }
          ).catch(() => {});
          st.reject?.(new Error("ATTEMPT_ABORTED"));
        }
        attemptSids.clear();
      };
      const workerCount = Math.min(MAX_CONCURRENT_FILE_REQS, batches.length);
      const runWorker = async (workerSlot) => {
        while (!job.cancelled && !attemptAborted && nextIdx < batches.length) {
          const bIdx = nextIdx++;
          const want = batches[bIdx];
          const src = sources[(job.attempt + workerSlot + bIdx) % sources.length];
          try {
            const got = await fetchFilesBatchFromPeer(job, src, want, sizeByHash, {
              onStreamOpen: (sid) => attemptSids.add(sid),
              onStreamClose: (sid) => attemptSids.delete(sid),
            });
            for (const [h, bytes] of got.entries()) {
              blobsByHash.set(h, bytes);
            }
          } catch (err) {
            abortAttempt();
            throw err;
          }
        }
      };
      try {
        await Promise.all(Array.from({ length: workerCount }, (_, i) => runWorker(i)));
      } catch (err) {
        abortAttempt();
        if (job.cancelled) return;
        schedulePullRetry(job, myGen, err);
        return;
      }
    }

    if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;

    // Resolve local copy / rename ops locally without wire transfer
    for (const op of diff.localCopyOps) {
      if (!blobsByHash.has(op.sha256)) {
        try {
          const bytes = toUint8Array(await vm.readFileBytes(op.fromPath));
          const digest = await hashBytes(bytes);
          if (digest !== op.sha256) {
            schedulePullRetry(job, myGen, { code: "LOCAL_READ_STALE", message: "Local file changed mid-sync" });
            return;
          }
          blobsByHash.set(op.sha256, bytes);
        } catch (err) {
          schedulePullRetry(job, myGen, err);
          return;
        }
      }
    }

    if (job.cancelled || destroyed || myGen !== engineGen || activePull !== job) return;

    const files = [];
    for (const p of diff.put) {
      const bytes = blobsByHash.get(p.sha256);
      if (!bytes) {
        schedulePullRetry(job, myGen, { code: "MISSING_BLOB", message: `Missing blob for ${p.path}` });
        return;
      }
      files.push({ path: p.path, sha256: p.sha256, size: bytes.byteLength, bytes });
    }

    // Clear activePull before enqueuing apply
    if (job.totalTimer) {
      clearTimeoutFn(job.totalTimer);
      job.totalTimer = null;
    }
    activePull = null;
    enqueueApply({
      tag: localTag,
      version: job.target,
      baseCodeHash,
      files,
      deleted: diff.deleted,
      postManifest: remoteManifest,
    });
  }

  // --------------------------------------------------------------------------
  // Outbound Responder Handlers (MANIFEST_REQ & FILES_REQ)
  // --------------------------------------------------------------------------

  async function sendErrorReply(peerId, msgType, streamId, code, retryAfterMs = undefined) {
    const header = retryAfterMs !== undefined ? { code, retryAfterMs } : { code };
    await sendFrameToPeer(
      peerId,
      msgType,
      streamId,
      { flags: TC_FLAG_ERROR | TC_FLAG_FINAL, header },
      { bulk: false }
    );
  }

  async function handleManifestReq(peerId, streamId, frame) {
    const reqHash = frame.header?.codeHash;
    if (typeof reqHash !== "string" || !HEX64_RE.test(reqHash)) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "BAD_REQ");
      return;
    }
    if (!localCodeHash || localCodeHash !== reqHash) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "NOT_HELD");
      return;
    }
    const peerCount = outboundByPeer.get(peerId) || 0;
    if (outboundTotal >= MAX_OUTBOUND_TOTAL || peerCount >= MAX_OUTBOUND_PER_PEER) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "BUSY", 1000);
      return;
    }

    outboundTotal += 1;
    outboundByPeer.set(peerId, peerCount + 1);
    try {
      const manifestBin = encodeManifestBinary(localManifest);
      const totalBytes = localManifest.reduce((acc, e) => acc + (e.size || 0), 0);
      const totalChunks = Math.max(1, Math.ceil(manifestBin.byteLength / SYNC_CHUNK_BYTES));
      for (let seq = 0; seq < totalChunks; seq++) {
        if (destroyed) return;
        const start = seq * SYNC_CHUNK_BYTES;
        const end = Math.min(manifestBin.byteLength, start + SYNC_CHUNK_BYTES);
        const slice = manifestBin.subarray(start, end);
        const isFinal = seq === totalChunks - 1;
        await sendFrameToPeer(
          peerId,
          MESH_MSG_TAG_CODE_MANIFEST_RES,
          streamId,
          {
            flags: isFinal ? TC_FLAG_FINAL : 0,
            header: {
              tag: localTag,
              codeHash: localCodeHash,
              seq,
              fileCount: localManifest.length,
              totalBytes,
              rawLen: slice.byteLength,
            },
            body: slice,
          },
          { bulk: true, allowCompress: true }
        );
      }
    } finally {
      outboundTotal = Math.max(0, outboundTotal - 1);
      const cur = (outboundByPeer.get(peerId) || 1) - 1;
      if (cur <= 0) outboundByPeer.delete(peerId);
      else outboundByPeer.set(peerId, cur);
    }
  }

  async function handleFilesReq(peerId, streamId, frame) {
    const streamKey = `${peerId}:${streamId}`;
    if (frame.header?.cancel === true) {
      const outEntry = activeOutboundStreams.get(streamKey);
      if (outEntry) outEntry.cancelled = true;
      return;
    }

    if (activeOutboundStreams.has(streamKey)) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_REQ");
      return;
    }

    const reqHash = frame.header?.codeHash;
    const want = frame.header?.want;
    if (
      typeof reqHash !== "string" ||
      !HEX64_RE.test(reqHash) ||
      !Array.isArray(want) ||
      want.length === 0 ||
      want.length > MAX_FILES_REQ_WANT
    ) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_REQ");
      return;
    }
    if (!localCodeHash || localCodeHash !== reqHash || !vm || typeof vm.readFileBytes !== "function") {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
      return;
    }

    const entryByHash = new Map();
    for (const e of localManifest) {
      if (!entryByHash.has(e.sha256)) entryByHash.set(e.sha256, e);
    }

    const uniqueWant = [];
    const seenWant = new Set();
    let totalRawRequested = 0;
    for (const h of want) {
      if (typeof h !== "string" || !HEX64_RE.test(h)) {
        await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_REQ");
        return;
      }
      if (seenWant.has(h)) continue;
      seenWant.add(h);
      const meta = entryByHash.get(h);
      if (!meta) {
        await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
        return;
      }
      totalRawRequested += meta.size;
      if (totalRawRequested > MAX_FILES_REQ_BYTES) {
        await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "TOO_LARGE");
        return;
      }
      uniqueWant.push(meta);
    }

    const peerCount = outboundByPeer.get(peerId) || 0;
    if (outboundTotal >= MAX_OUTBOUND_TOTAL || peerCount >= MAX_OUTBOUND_PER_PEER) {
      await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BUSY", 1000);
      return;
    }

    const outState = { cancelled: false };
    activeOutboundStreams.set(streamKey, outState);
    outboundTotal += 1;
    outboundByPeer.set(peerId, peerCount + 1);

    try {
      const framesToSend = [];
      let curParts = [];
      let curChunks = [];
      let curBodyBytes = 0;

      const flushPendingFrame = () => {
        if (curParts.length === 0) return;
        framesToSend.push({
          parts: curParts,
          body: concatBytesList(curChunks, curBodyBytes),
        });
        curParts = [];
        curChunks = [];
        curBodyBytes = 0;
      };

      for (const meta of uniqueWant) {
        if (outState.cancelled || destroyed) return;
        let fileBytes;
        try {
          fileBytes = toUint8Array(await vm.readFileBytes(meta.path));
        } catch {
          await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
          return;
        }
        const actualHash = await hashBytes(fileBytes);
        if (actualHash !== meta.sha256) {
          await sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "NOT_HELD");
          return;
        }
        if (fileBytes.byteLength === 0) {
          if (curParts.length >= MAX_CHUNK_PARTS) flushPendingFrame();
          curParts.push({ sha256: meta.sha256, off: 0, len: 0, fileSize: 0 });
          continue;
        }
        let off = 0;
        while (off < fileBytes.byteLength) {
          if (curParts.length >= MAX_CHUNK_PARTS || curBodyBytes >= SYNC_CHUNK_BYTES) {
            flushPendingFrame();
          }
          const space = SYNC_CHUNK_BYTES - curBodyBytes;
          const take = Math.min(space, fileBytes.byteLength - off);
          curParts.push({ sha256: meta.sha256, off, len: take, fileSize: fileBytes.byteLength });
          curChunks.push(fileBytes.subarray(off, off + take));
          curBodyBytes += take;
          off += take;
        }
      }
      flushPendingFrame();

      for (let seq = 0; seq < framesToSend.length; seq++) {
        if (outState.cancelled || destroyed) return;
        const f = framesToSend[seq];
        const isFinal = seq === framesToSend.length - 1;
        await sendFrameToPeer(
          peerId,
          MESH_MSG_TAG_CODE_FILES_CHUNK,
          streamId,
          {
            flags: isFinal ? TC_FLAG_FINAL : 0,
            header: {
              seq,
              rawLen: f.body.byteLength,
              parts: f.parts,
            },
            body: f.body,
          },
          { bulk: true, allowCompress: true }
        );
      }
    } finally {
      activeOutboundStreams.delete(streamKey);
      outboundTotal = Math.max(0, outboundTotal - 1);
      const cur = (outboundByPeer.get(peerId) || 1) - 1;
      if (cur <= 0) outboundByPeer.delete(peerId);
      else outboundByPeer.set(peerId, cur);
    }
  }

  // --------------------------------------------------------------------------
  // Incoming ANNOUNCE, DELTA & REBASE_CMD Handlers
  // --------------------------------------------------------------------------

  function parseVersionHeader(hdr) {
    if (!isPlainObject(hdr) || !isValidTag(hdr.tag) || !isPlainObject(hdr.v)) return null;
    const v = hdr.v;
    if (
      !Number.isSafeInteger(v.rebaseEpoch) ||
      v.rebaseEpoch < 0 ||
      v.rebaseEpoch > MAX_REBASE_EPOCH ||
      !Number.isSafeInteger(v.codeEpoch) ||
      v.codeEpoch < 0 ||
      v.codeEpoch > MAX_CODE_EPOCH ||
      typeof v.updatedByNodeId !== "string" ||
      !NODE_ID_SYNC_RE.test(v.updatedByNodeId) ||
      typeof v.codeHash !== "string" ||
      !HEX64_RE.test(v.codeHash)
    ) {
      return null;
    }
    const baseCodeHash =
      hdr.baseCodeHash === null || hdr.baseCodeHash === undefined
        ? null
        : typeof hdr.baseCodeHash === "string" && HEX64_RE.test(hdr.baseCodeHash)
          ? hdr.baseCodeHash
          : undefined;
    if (baseCodeHash === undefined) return null;
    return {
      tag: hdr.tag,
      rebaseEpoch: v.rebaseEpoch,
      codeEpoch: v.codeEpoch,
      updatedByNodeId: v.updatedByNodeId,
      codeHash: v.codeHash,
      baseCodeHash,
      updatedAtMs: Number.isSafeInteger(hdr.updatedAtMs) && hdr.updatedAtMs >= 0 ? hdr.updatedAtMs : 0,
      lastRebaseFromTag:
        hdr.lastRebaseFromTag === null || hdr.lastRebaseFromTag === undefined
          ? null
          : isValidTag(hdr.lastRebaseFromTag)
            ? hdr.lastRebaseFromTag
            : null,
    };
  }

  async function sendCachedRebaseCmdToPeer(peerId, targetTag) {
    if (destroyed || !isSyncEnabledRole() || !isValidTag(targetTag)) return false;
    const cached = verifiedRebaseCmdByTag.get(targetTag);
    if (!cached || !cached.payload || !(cached.sigBytes instanceof Uint8Array)) return false;
    const activeEpochForTag = Math.max(
      tagCodeState.get(targetTag)?.rebaseEpoch || 0,
      persistedLocalTagStates.get(targetTag)?.rebaseEpoch || 0
    );
    if (liveTagsOf(routingPolicy).liveSet.has(targetTag) && activeEpochForTag < cached.payload.rebaseEpoch) {
      return false;
    }
    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL,
      rawJson: jcsStringifyLocal(cached.payload),
      body: cached.sigBytes,
      peerSupportsDeflate: false,
    });
    if (destroyed) return false;
    return Boolean(
      await transport?.sendFrame?.(peerId, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wireFrame, { bulk: false })
    );
  }

  async function handleAnnounce(peerId, peerRole, peerVariant, frame) {
    const ver = parseVersionHeader(frame.header);
    if (!ver) return;

    // Enforce strict cross-tag isolation and reject unknown-tag floods
    const senderEffectiveTag = resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, routingPolicy);
    if (ver.tag !== senderEffectiveTag) {
      log(`[code-sync] Dropped cross-tag ANNOUNCE from ${peerId} (claimed ${ver.tag}, effective ${senderEffectiveTag})`);
      return;
    }
    if (!getKnownValidTags().has(ver.tag)) {
      return;
    }

    // Reject unsigned rebaseEpoch above highest ML-DSA-87 verified rebaseEpoch for this tag
    const verifiedRebase = verifiedRebaseEpochByTag.get(ver.tag) || 0;
    if (ver.rebaseEpoch > verifiedRebase) {
      log(`[code-sync] Dropped unverified rebaseEpoch ${ver.rebaseEpoch} ANNOUNCE from ${peerId} on ${ver.tag} (verified ${verifiedRebase})`);
      return;
    }

    const prevAnn = peerAnnounces.get(peerId);
    const applied = Boolean(frame.header.applied);
    const caps = Array.isArray(frame.header.caps)
      ? frame.header.caps.filter((c) => typeof c === "string")
      : [];
    peerCaps.set(peerId, caps);
    peerAnnounces.set(peerId, {
      tag: ver.tag,
      v: {
        rebaseEpoch: ver.rebaseEpoch,
        codeEpoch: ver.codeEpoch,
        updatedByNodeId: ver.updatedByNodeId,
        codeHash: ver.codeHash,
      },
      baseCodeHash: ver.baseCodeHash,
      updatedAtMs: ver.updatedAtMs,
      lastRebaseFromTag: ver.lastRebaseFromTag,
      applied,
      lastAppliedHash: applied
        ? ver.codeHash
        : prevAnn && prevAnn.tag === ver.tag
          ? prevAnn.lastAppliedHash
          : null,
      fileCount: Number.isSafeInteger(frame.header.fileCount) ? frame.header.fileCount : 0,
      totalBytes: Number.isSafeInteger(frame.header.totalBytes) ? frame.header.totalBytes : 0,
      caps,
      syncing: isPlainObject(frame.header.syncing) ? frame.header.syncing : null,
      error: isPlainObject(frame.header.error) ? frame.header.error : null,
      receivedAtMs: now(),
    });

    lamport.set(ver.tag, Math.max(lamport.get(ver.tag) || 0, ver.codeEpoch));

    // If peer is behind a verified rebase on its tag, re-send cached signed rebase command
    if (ver.rebaseEpoch < verifiedRebase) {
      void sendCachedRebaseCmdToPeer(peerId, ver.tag).catch(() => {});
    }

    // Check join settle completion
    if (!joinSettled && joinSettleExpectedPeers.has(peerId)) {
      joinSettleReceivedPeers.add(peerId);
      if (joinSettleReceivedPeers.size >= joinSettleExpectedPeers.size) {
        completeJoinSettle();
      }
    }

    const cur = tagCodeState.get(ver.tag) || null;
    const cmp = compareCodeVersion(ver, cur);

    if (ver.tag !== localTag) {
      if (cmp > 0) {
        tagCodeState.set(ver.tag, ver);
      }
      if (waitingLiveUnknown && applied && ver.tag === liveTagsOf(routingPolicy).refLiveTag) {
        waitingLiveUnknown = false;
        evaluateJoinDecision();
      }
      emitState();
      return;
    }

    // Same tag as localTag
    if (!joinSettled) {
      // Wait for join settle to choose the highest applied version cleanly
      if (applied && cmp > 0) {
        tagCodeState.set(ver.tag, ver);
      }
      emitState();
      return;
    }

    if (cmp < 0) {
      if (cur && localCodeHash === cur.codeHash) {
        void sendAnnounceToPeer(peerId);
      }
      emitState();
      return;
    }

    if (cmp > 0) {
      if (cur && cur.updatedByNodeId === selfNodeId && cur.codeHash !== ver.codeHash) {
        recordOrphan(localTag, cur, localManifest, "lww_superseded");
      }
      tagCodeState.set(localTag, ver);
      if (localCodeHash && localCodeHash === ver.codeHash) {
        cancelActivePull({ sendCancelFrames: true });
        lastAppliedCodeHash.set(localTag, ver.codeHash);
        persistedLocalTagStates.set(localTag, { ...ver });
        persistSyncMetadata();
        localSyncState = "idle";
        localSyncProgress = null;
        lastError = null;
        emitState();
        void broadcastAnnounce();
        return;
      }
      if (applied) {
        if (caps.includes("delta1") && deltaGraceMs > 0 && !activePull) {
          if (deltaGraceTimer) clearTimeoutFn(deltaGraceTimer);
          const myGen = engineGen;
          deltaGraceTimer = setTimeoutFn(() => {
            deltaGraceTimer = null;
            if (destroyed || myGen !== engineGen) return;
            const latest = tagCodeState.get(localTag);
            if (
              latest &&
              localCodeHash !== latest.codeHash &&
              !isApplyPendingOrInFlightFor(latest.codeHash)
            ) {
              startPull(latest, { preferredPeerId: peerId, sourceTagHint: localTag });
            }
          }, deltaGraceMs);
        } else {
          startPull(ver, { preferredPeerId: peerId, sourceTagHint: localTag });
        }
      }
      emitState();
      return;
    }

    // cmp === 0
    if (
      cur &&
      localCodeHash !== cur.codeHash &&
      applied &&
      !activePull &&
      !isApplyPendingOrInFlightFor(cur.codeHash)
    ) {
      startPull(cur, { preferredPeerId: peerId, sourceTagHint: localTag });
    }
    emitState();
  }

  async function handleDelta(peerId, peerRole, peerVariant, frame) {
    const ver = parseVersionHeader(frame.header);
    if (!ver || ver.tag !== localTag) return;

    const senderEffectiveTag = resolveEffectiveTag({ nodeId: peerId, variant: peerVariant }, routingPolicy);
    if (senderEffectiveTag !== ver.tag || ver.updatedByNodeId !== peerId) {
      return;
    }
    const verifiedRebase = verifiedRebaseEpochByTag.get(ver.tag) || 0;
    if (ver.rebaseEpoch > verifiedRebase) {
      return;
    }

    lamport.set(ver.tag, Math.max(lamport.get(ver.tag) || 0, ver.codeEpoch));
    const cur = tagCodeState.get(localTag) || null;
    const cmp = compareCodeVersion(ver, cur);
    if (cmp < 0) return;
    if (cmp === 0 && localCodeHash === ver.codeHash) return;

    if (deltaGraceTimer) {
      clearTimeoutFn(deltaGraceTimer);
      deltaGraceTimer = null;
    }

    const fallbackToPull = () => {
      if (cmp > 0) {
        if (cur && cur.updatedByNodeId === selfNodeId && cur.codeHash !== ver.codeHash) {
          recordOrphan(localTag, cur, localManifest, "lww_superseded");
        }
        tagCodeState.set(localTag, ver);
      }
      // Make sure sender is known as a holder for fallback pull
      const prevAnn = peerAnnounces.get(peerId);
      if (!prevAnn || prevAnn.v?.codeHash !== ver.codeHash || !prevAnn.applied) {
        peerAnnounces.set(peerId, {
          tag: ver.tag,
          v: {
            rebaseEpoch: ver.rebaseEpoch,
            codeEpoch: ver.codeEpoch,
            updatedByNodeId: ver.updatedByNodeId,
            codeHash: ver.codeHash,
          },
          baseCodeHash: ver.baseCodeHash,
          updatedAtMs: ver.updatedAtMs,
          lastRebaseFromTag: ver.lastRebaseFromTag,
          applied: true,
          lastAppliedHash: ver.codeHash,
          fileCount: prevAnn?.fileCount || 0,
          totalBytes: prevAnn?.totalBytes || 0,
          caps: prevAnn?.caps || [],
          syncing: null,
          error: null,
          receivedAtMs: now(),
        });
      }
      startPull(ver, { preferredPeerId: peerId, sourceTagHint: localTag });
    };

    const prevCodeHash = frame.header.prevCodeHash;
    const ops = frame.header.ops;
    if (
      typeof prevCodeHash !== "string" ||
      !HEX64_RE.test(prevCodeHash) ||
      !localCodeHash ||
      localCodeHash !== prevCodeHash ||
      !Array.isArray(ops) ||
      ops.length === 0 ||
      ops.length > MAX_DELTA_OPS
    ) {
      fallbackToPull();
      return;
    }

    const nextManifestMap = new Map(localManifest.map((e) => [e.path, { ...e }]));
    const putFiles = [];
    const deleted = [];
    const touchedPaths = new Set();

    for (const op of ops) {
      if (!isPlainObject(op) || !isSyncablePath(op.path) || touchedPaths.has(op.path)) {
        fallbackToPull();
        return;
      }
      touchedPaths.add(op.path);
      if (op.op === "put") {
        if (
          typeof op.sha256 !== "string" ||
          !HEX64_RE.test(op.sha256) ||
          !Number.isSafeInteger(op.size) ||
          op.size < 0 ||
          op.size > MAX_SYNC_FILE_BYTES ||
          !Number.isSafeInteger(op.off) ||
          op.off < 0 ||
          op.off + op.size > frame.body.byteLength
        ) {
          fallbackToPull();
          return;
        }
        const bytes = frame.body.subarray(op.off, op.off + op.size).slice();
        const digest = await hashBytes(bytes);
        if (digest !== op.sha256) {
          fallbackToPull();
          return;
        }
        putFiles.push({ path: op.path, sha256: op.sha256, size: bytes.byteLength, bytes });
        nextManifestMap.set(op.path, { path: op.path, size: bytes.byteLength, sha256: op.sha256 });
      } else if (op.op === "del") {
        deleted.push(op.path);
        nextManifestMap.delete(op.path);
      } else {
        fallbackToPull();
        return;
      }
    }

    const postManifest = Array.from(nextManifestMap.values()).sort((a, b) =>
      compareUtf8Bytes(a.path, b.path)
    );
    const postCheck = validateBatch(postManifest, []);
    if (!postCheck.ok) {
      localSyncState = "error";
      lastError = { code: postCheck.code, detail: postCheck.detail, atMs: now() };
      emitState();
      void broadcastAnnounce();
      return;
    }
    const postHash = await computeCodeHash(postManifest, sha256 ? hashBytes : null);
    if (postHash !== ver.codeHash) {
      fallbackToPull();
      return;
    }

    if (cmp > 0 && cur && cur.updatedByNodeId === selfNodeId && cur.codeHash !== ver.codeHash) {
      recordOrphan(localTag, cur, localManifest, "lww_superseded");
    }
    cancelActivePull({ sendCancelFrames: true });
    tagCodeState.set(localTag, ver);
    enqueueApply({
      tag: localTag,
      version: ver,
      baseCodeHash: prevCodeHash,
      files: putFiles,
      deleted,
      postManifest,
    });
  }

  function applyVerifiedRebaseCmd(payload) {
    if (!payload || !isValidTag(payload.targetTag)) return false;
    if (liveTagsOf(routingPolicy).liveSet.has(payload.targetTag)) {
      return false;
    }
    if (
      !Number.isSafeInteger(payload.rebaseEpoch) ||
      payload.rebaseEpoch < 1 ||
      payload.rebaseEpoch > MAX_REBASE_EPOCH ||
      !Number.isSafeInteger(payload.targetCodeEpoch) ||
      payload.targetCodeEpoch < 1 ||
      payload.targetCodeEpoch > MAX_CODE_EPOCH
    ) {
      return false;
    }

    const nextState = {
      tag: payload.targetTag,
      rebaseEpoch: payload.rebaseEpoch,
      codeEpoch: payload.targetCodeEpoch,
      codeHash: payload.sourceCodeHash,
      baseCodeHash: payload.sourceCodeHash,
      updatedByNodeId: payload.controllerNodeId,
      updatedAtMs: payload.issuedAtMs,
      lastRebaseFromTag: payload.sourceTag,
    };

    verifiedRebaseEpochByTag.set(
      payload.targetTag,
      Math.max(verifiedRebaseEpochByTag.get(payload.targetTag) || 0, payload.rebaseEpoch)
    );
    controllerRebaseEpoch = Math.max(controllerRebaseEpoch, payload.rebaseEpoch);

    const cur = tagCodeState.get(payload.targetTag) || null;
    if (cur && compareCodeVersion(nextState, cur) <= 0) {
      return false;
    }

    lamport.set(
      payload.targetTag,
      Math.max(lamport.get(payload.targetTag) || 0, payload.targetCodeEpoch)
    );
    tagCodeState.set(payload.targetTag, nextState);

    if (payload.targetTag === localTag) {
      if (cur && cur.updatedByNodeId === selfNodeId && cur.codeHash !== nextState.codeHash) {
        recordOrphan(localTag, cur, localManifest, "rebased");
      }
      if (localCodeHash && localCodeHash === nextState.codeHash) {
        cancelActivePull({ sendCancelFrames: true });
        lastAppliedCodeHash.set(localTag, nextState.codeHash);
        persistedLocalTagStates.set(localTag, { ...nextState });
        persistSyncMetadata();
        localSyncState = "idle";
        localSyncProgress = null;
        lastError = null;
        emitState();
        void broadcastAnnounce();
      } else {
        startPull(nextState, { sourceTagHint: payload.sourceTag });
      }
    } else {
      emitState();
    }
    return true;
  }

  async function handleRebaseCmd(peerId, frame) {
    if (typeof verifyRebaseCmd !== "function") return;
    const payload = frame.header;
    const sigBytes = frame.body;
    const targetTag = payload?.targetTag;
    if (!isValidTag(targetTag)) return;

    const currentVerified = verifiedRebaseEpochByTag.get(targetTag) || 0;
    const incomingEpoch = payload?.rebaseEpoch;
    if (
      !Number.isSafeInteger(incomingEpoch) ||
      incomingEpoch < 1 ||
      incomingEpoch > MAX_REBASE_EPOCH ||
      !Number.isSafeInteger(payload?.targetCodeEpoch) ||
      payload.targetCodeEpoch < 1 ||
      payload.targetCodeEpoch > MAX_CODE_EPOCH
    ) {
      return;
    }
    if (incomingEpoch < currentVerified) {
      return;
    }
    if (incomingEpoch === currentVerified && verifiedRebaseCmdByTag.has(targetTag)) {
      return;
    }

    const nowMs = now();
    const minRebaseEpoch =
      incomingEpoch === currentVerified ? Math.max(0, currentVerified - 1) : currentVerified;
    const check = verifyRebaseCmd(payload, sigBytes, {
      expectedClusterId: clusterId,
      expectedRootPubHash,
      minRebaseEpoch,
      nowMs,
      allowExpired: true,
    });
    if (!check || !check.ok) {
      log(`[code-sync] Rejected TAG_CODE_REBASE_CMD from ${peerId} (${check?.error || "invalid"})`);
      return;
    }

    const raisedVerified = payload.rebaseEpoch > currentVerified;
    const existingCached = verifiedRebaseCmdByTag.get(targetTag);
    verifiedRebaseEpochByTag.set(
      payload.targetTag,
      Math.max(verifiedRebaseEpochByTag.get(payload.targetTag) || 0, payload.rebaseEpoch)
    );
    if (payload.rebaseEpoch >= (existingCached?.payload?.rebaseEpoch || 0)) {
      verifiedRebaseCmdByTag.set(payload.targetTag, {
        payload: { ...payload },
        sigBytes: toUint8Array(sigBytes).slice(),
      });
    }
    pruneUnknownTags();
    persistSyncMetadata();

    const isLiveTarget = liveTagsOf(routingPolicy).liveSet.has(targetTag);
    const isExpired =
      Boolean(check.expired) ||
      nowMs > payload.expiresAtMs + 120_000 ||
      payload.issuedAtMs > nowMs + 120_000;
    const dedupKey = `${payload.targetTag}:${payload.rebaseEpoch}`;
    const curTagRebaseEpoch = tagCodeState.get(targetTag)?.rebaseEpoch || 0;
    if (
      !raisedVerified ||
      isLiveTarget ||
      isExpired ||
      seenRebaseCmds.has(dedupKey) ||
      payload.rebaseEpoch <= curTagRebaseEpoch
    ) {
      if (isLiveTarget) {
        log(`[code-sync] Cached ML-DSA-87 epoch proof for live tag ${targetTag} without executing rebase`);
      }
      return;
    }

    seenRebaseCmds.add(dedupKey);
    if (seenRebaseCmds.size > 512) {
      const oldest = seenRebaseCmds.values().next().value;
      seenRebaseCmds.delete(oldest);
    }

    // Re-flood once to other connected code-sync peers
    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL,
      rawJson: jcsStringifyLocal(payload),
      body: sigBytes,
      peerSupportsDeflate: false,
    });
    if (!destroyed) {
      const filter = (pid) => pid !== peerId;
      if (transport && typeof transport.broadcastFrame === "function") {
        void transport.broadcastFrame(MESH_MSG_TAG_CODE_REBASE_CMD, wireFrame, { filter, bulk: false });
      } else {
        for (const p of getConnectedCodeSyncPeers()) {
          if (filter(p.nodeId)) {
            void transport?.sendFrame?.(p.nodeId, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wireFrame, { bulk: false });
          }
        }
      }
    }

    applyVerifiedRebaseCmd(payload);
  }

  // --------------------------------------------------------------------------
  // Controller Cross-Tag Rebase Action (syncTagFrom)
  // --------------------------------------------------------------------------

  async function syncTagFrom(targetTag, sourceTag) {
    if (destroyed || !isController || typeof signRebaseCmd !== "function") {
      throw new Error("Only the cluster controller can rebase a tag");
    }
    if (!isValidTag(targetTag) || !isValidTag(sourceTag) || targetTag === sourceTag) {
      throw new Error("Invalid targetTag or sourceTag");
    }
    const { liveSet } = liveTagsOf(routingPolicy);
    if (liveSet.has(targetTag)) {
      throw new Error("Cannot rebase a live tag");
    }

    if (localTag === sourceTag && vm) {
      await flushLocal({ rescan: true });
    }

    const srcState = tagCodeState.get(sourceTag);
    if (!srcState || !HEX64_RE.test(srcState.codeHash)) {
      throw new Error("Source tag state is unavailable");
    }

    const memberViews = buildMemberViews();
    const srcViews = memberViews[sourceTag] || [];
    const hasHolder =
      (localTag === sourceTag && localCodeHash === srcState.codeHash) ||
      srcViews.some((v) => v.appliedCodeHash === srcState.codeHash);
    if (!hasHolder) {
      throw new Error("Source tag has no reachable holder");
    }
    const srcConverged = srcViews.every(
      (v) => !v.error && !v.syncing && v.appliedCodeHash === srcState.codeHash
    );
    if (!srcConverged) {
      throw new Error("Source tag is not yet converged");
    }

    // Compute controllerRebaseEpoch strictly from trusted persisted/verified epochs
    let maxObsRebase = controllerRebaseEpoch;
    for (const ep of verifiedRebaseEpochByTag.values()) {
      if (ep > maxObsRebase) maxObsRebase = ep;
    }
    if (maxObsRebase >= MAX_REBASE_EPOCH) {
      throw new Error("Rebase epoch limit reached");
    }
    controllerRebaseEpoch = maxObsRebase + 1;
    try {
      onRebaseEpochAdvance?.(controllerRebaseEpoch);
    } catch {}

    const nowMs = now();
    const targetCodeEpoch = Math.max(lamport.get(targetTag) || 0, srcState.codeEpoch) + 1;
    if (targetCodeEpoch > MAX_CODE_EPOCH) {
      throw new Error("Target code epoch limit reached");
    }
    const signed = signRebaseCmd({
      clusterId,
      targetTag,
      sourceTag,
      sourceCodeHash: srcState.codeHash,
      sourceCodeEpoch: srcState.codeEpoch,
      rebaseEpoch: controllerRebaseEpoch,
      targetCodeEpoch,
      controllerNodeId: selfNodeId,
      issuedAtMs: nowMs,
      expiresAtMs: nowMs + 600_000,
    });

    const dedupKey = `${targetTag}:${signed.payload.rebaseEpoch}`;
    seenRebaseCmds.add(dedupKey);
    verifiedRebaseEpochByTag.set(
      targetTag,
      Math.max(verifiedRebaseEpochByTag.get(targetTag) || 0, signed.payload.rebaseEpoch)
    );
    verifiedRebaseCmdByTag.set(targetTag, {
      payload: { ...signed.payload },
      sigBytes: toUint8Array(signed.sigBytes).slice(),
    });
    pruneUnknownTags();
    persistSyncMetadata();

    const wireFrame = await encodeTagCodeFrame({
      flags: TC_FLAG_FINAL,
      rawJson: signed.canonicalJson || jcsStringifyLocal(signed.payload),
      body: signed.sigBytes,
      peerSupportsDeflate: false,
    });
    if (transport && typeof transport.broadcastFrame === "function") {
      await transport.broadcastFrame(MESH_MSG_TAG_CODE_REBASE_CMD, wireFrame, { bulk: false });
    } else {
      for (const p of getConnectedCodeSyncPeers()) {
        await transport?.sendFrame?.(p.nodeId, MESH_MSG_TAG_CODE_REBASE_CMD, 0, wireFrame, { bulk: false });
      }
    }

    applyVerifiedRebaseCmd(signed.payload);
    return { payload: signed.payload, sigBytes: signed.sigBytes };
  }

  // --------------------------------------------------------------------------
  // Join Settle, Fork/Clone Rules, Peer Lifecycle & Routing Policy Updates
  // --------------------------------------------------------------------------

  function clearJoinSettleTimer() {
    if (joinSettleTimer) {
      clearTimeoutFn(joinSettleTimer);
      joinSettleTimer = null;
    }
  }

  function evaluateJoinDecision() {
    if (destroyed || !isSyncEnabledRole()) return;

    const peers = getConnectedCodeSyncPeers();
    // Find online peers holding localTag
    let bestSameTag = null;
    let bestSameTagPeerId = null;
    for (const p of peers) {
      if (p.effectiveTag !== localTag) continue;
      const ann = peerAnnounces.get(p.nodeId);
      if (!ann || ann.tag !== localTag || !ann.applied) continue;
      const ver = {
        tag: localTag,
        rebaseEpoch: ann.v.rebaseEpoch,
        codeEpoch: ann.v.codeEpoch,
        updatedByNodeId: ann.v.updatedByNodeId,
        codeHash: ann.v.codeHash,
        baseCodeHash: ann.baseCodeHash ?? null,
        updatedAtMs: ann.updatedAtMs || 0,
        lastRebaseFromTag: ann.lastRebaseFromTag ?? null,
      };
      if (!bestSameTag || compareCodeVersion(ver, bestSameTag) > 0) {
        bestSameTag = ver;
        bestSameTagPeerId = p.nodeId;
      }
    }

    if (bestSameTag) {
      waitingLiveUnknown = false;
      const cur = tagCodeState.get(localTag);
      const chosen = !cur || compareCodeVersion(bestSameTag, cur) >= 0 ? bestSameTag : cur;
      tagCodeState.set(localTag, chosen);
      lamport.set(localTag, Math.max(lamport.get(localTag) || 0, chosen.codeEpoch));
      if (localCodeHash && localCodeHash === chosen.codeHash) {
        lastAppliedCodeHash.set(localTag, chosen.codeHash);
        localSyncState = "idle";
        localSyncProgress = null;
        lastError = null;
        emitState();
        void broadcastAnnounce();
      } else {
        startPull(chosen, { preferredPeerId: bestSameTagPeerId, sourceTagHint: localTag });
      }
      return;
    }

    // Empty tag (no online holder in localTag)
    const { refLiveTag } = liveTagsOf(routingPolicy);
    if (localTag === refLiveTag) {
      waitingLiveUnknown = false;
      const existing = tagCodeState.get(localTag);
      if (!existing && localCodeHash) {
        const ep = Math.max(1, (lamport.get(localTag) || 0) + 1);
        lamport.set(localTag, ep);
        const initState = {
          tag: localTag,
          rebaseEpoch: 0,
          codeEpoch: ep,
          codeHash: localCodeHash,
          baseCodeHash: null,
          updatedByNodeId: selfNodeId,
          updatedAtMs: now(),
          lastRebaseFromTag: null,
        };
        tagCodeState.set(localTag, initState);
        persistedLocalTagStates.set(localTag, { ...initState });
        persistSyncMetadata();
      }
      localSyncState = "idle";
      localSyncProgress = null;
      emitState();
      void broadcastAnnounce();
      return;
    }

    // Standby tag with no other online peer
    let bestLive = null;
    let bestLivePeerId = null;
    for (const p of peers) {
      if (p.effectiveTag !== refLiveTag) continue;
      const ann = peerAnnounces.get(p.nodeId);
      if (!ann || ann.tag !== refLiveTag || !ann.applied) continue;
      const ver = {
        tag: refLiveTag,
        rebaseEpoch: ann.v.rebaseEpoch,
        codeEpoch: ann.v.codeEpoch,
        updatedByNodeId: ann.v.updatedByNodeId,
        codeHash: ann.v.codeHash,
        baseCodeHash: ann.baseCodeHash ?? null,
        updatedAtMs: ann.updatedAtMs || 0,
        lastRebaseFromTag: ann.lastRebaseFromTag ?? null,
      };
      if (!bestLive || compareCodeVersion(ver, bestLive) > 0) {
        bestLive = ver;
        bestLivePeerId = p.nodeId;
      }
    }

    // Preserve lone standby node's staged work on reload/reconnect when persisted state matches local disk
    const persistedStandby = persistedLocalTagStates.get(localTag) || tagCodeState.get(localTag) || null;
    if (
      persistedStandby &&
      localCodeHash &&
      localCodeHash !== EMPTY_CODE_HASH &&
      persistedStandby.codeHash === localCodeHash
    ) {
      waitingLiveUnknown = false;
      if (bestLive) {
        tagCodeState.set(refLiveTag, bestLive);
      }
      tagCodeState.set(localTag, { ...persistedStandby });
      lamport.set(localTag, Math.max(lamport.get(localTag) || 0, persistedStandby.codeEpoch));
      if (persistedStandby.rebaseEpoch > 0) {
        verifiedRebaseEpochByTag.set(
          localTag,
          Math.max(verifiedRebaseEpochByTag.get(localTag) || 0, persistedStandby.rebaseEpoch)
        );
      }
      lastAppliedCodeHash.set(localTag, persistedStandby.codeHash);
      localSyncState = "idle";
      localSyncProgress = null;
      lastError = null;
      emitState();
      void broadcastAnnounce();
      return;
    }

    if (!bestLive) {
      // Never fork from EMPTY_CODE_HASH when refLiveTag state is unknown
      waitingLiveUnknown = true;
      emitState();
      return;
    }

    waitingLiveUnknown = false;
    tagCodeState.set(refLiveTag, bestLive);
    const prevLocalTagState = tagCodeState.get(localTag);
    const nextEpoch = Math.max(prevLocalTagState?.codeEpoch || 0, lamport.get(localTag) || 0) + 1;
    lamport.set(localTag, nextEpoch);
    const forkState = {
      tag: localTag,
      rebaseEpoch: prevLocalTagState?.rebaseEpoch ?? 0,
      codeEpoch: nextEpoch,
      codeHash: bestLive.codeHash,
      baseCodeHash: bestLive.codeHash,
      updatedByNodeId: selfNodeId,
      updatedAtMs: now(),
      lastRebaseFromTag: refLiveTag,
    };
    tagCodeState.set(localTag, forkState);

    if (localCodeHash && localCodeHash === forkState.codeHash) {
      lastAppliedCodeHash.set(localTag, forkState.codeHash);
      persistedLocalTagStates.set(localTag, { ...forkState });
      persistSyncMetadata();
      localSyncState = "idle";
      localSyncProgress = null;
      lastError = null;
      emitState();
      void broadcastAnnounce();
    } else {
      startPull(forkState, { preferredPeerId: bestLivePeerId, sourceTagHint: refLiveTag });
    }
  }

  function completeJoinSettle() {
    if (joinSettled || destroyed) return;
    joinSettled = true;
    clearJoinSettleTimer();
    joinSettleExpectedPeers.clear();
    joinSettleReceivedPeers.clear();
    evaluateJoinDecision();
    if (
      pendingLocalFlushAfterSettle &&
      !waitingLiveUnknown &&
      !vmReadyDeferred &&
      !activePull &&
      localSyncState === "idle" &&
      !destroyed
    ) {
      pendingLocalFlushAfterSettle = false;
      void flushLocal({ rescan: true }).catch((err) => {
        log(`[code-sync] Post-settle local flush failed (${err?.message || err})`);
      });
    }
  }

  function beginJoinSettle() {
    clearJoinSettleTimer();
    joinSettled = false;
    joinSettleExpectedPeers.clear();
    joinSettleReceivedPeers.clear();

    const peers = getConnectedCodeSyncPeers();
    if (peers.length === 0) {
      const persistedLone = persistedLocalTagStates.get(localTag) || null;
      if (
        persistedLone &&
        localCodeHash &&
        localCodeHash !== EMPTY_CODE_HASH &&
        persistedLone.codeHash === localCodeHash
      ) {
        joinSettled = true;
        tagCodeState.set(localTag, { ...persistedLone });
        lamport.set(localTag, Math.max(lamport.get(localTag) || 0, persistedLone.codeEpoch));
        lastAppliedCodeHash.set(localTag, persistedLone.codeHash);
        emitState();
        return;
      }
      if (isController && localCodeHash) {
        joinSettled = true;
        if (!tagCodeState.has(localTag)) {
          const ep = Math.max(1, (lamport.get(localTag) || 0) + 1);
          lamport.set(localTag, ep);
          const initState = {
            tag: localTag,
            rebaseEpoch: 0,
            codeEpoch: ep,
            codeHash: localCodeHash,
            baseCodeHash: null,
            updatedByNodeId: selfNodeId,
            updatedAtMs: now(),
            lastRebaseFromTag: null,
          };
          tagCodeState.set(localTag, initState);
          persistedLocalTagStates.set(localTag, { ...initState });
          persistSyncMetadata();
        }
        emitState();
      }
      return;
    }

    for (const p of peers) {
      joinSettleExpectedPeers.add(p.nodeId);
      if (peerAnnounces.has(p.nodeId)) {
        joinSettleReceivedPeers.add(p.nodeId);
      }
    }
    if (joinSettleReceivedPeers.size >= joinSettleExpectedPeers.size) {
      completeJoinSettle();
      return;
    }
    const myGen = engineGen;
    joinSettleTimer = setTimeoutFn(() => {
      joinSettleTimer = null;
      if (destroyed || myGen !== engineGen) return;
      completeJoinSettle();
    }, joinSettleMs);
  }

  function scheduleHeartbeat() {
    if (heartbeatTimer) {
      clearTimeoutFn(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (destroyed || !started || !isSyncEnabledRole() || !Number.isFinite(heartbeatMs) || heartbeatMs <= 0) {
      return;
    }
    const jitter = 0.8 + 0.4 * random();
    const delay = Math.max(50, Math.round(heartbeatMs * jitter));
    const myGen = engineGen;
    heartbeatTimer = setTimeoutFn(() => {
      heartbeatTimer = null;
      if (destroyed || myGen !== engineGen) return;
      void broadcastAnnounce();
      scheduleHeartbeat();
    }, delay);
  }

  // --------------------------------------------------------------------------
  // Incoming Frame Dispatcher (Per-Peer Serialized Decode & Dispatch)
  // --------------------------------------------------------------------------

  async function processIncomingFrame({ peerId, peerRole, peerVariant = "blue", msgType, streamId, payload } = {}) {
    if (destroyed || !isSyncEnabledRole()) return;
    if (!CODE_SYNC_ROLES.has(peerRole)) return;
    if (typeof peerId !== "string" || !peerId || peerId === selfNodeId) return;

    let frame;
    try {
      frame = await decodeTagCodeFrame(payload, { decompress });
    } catch (err) {
      log(`[code-sync] Dropped malformed frame from ${peerId} (${err?.message || err})`);
      if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ && streamId) {
        void sendErrorReply(peerId, MESH_MSG_TAG_CODE_MANIFEST_RES, streamId, "BAD_FRAME");
      } else if (msgType === MESH_MSG_TAG_CODE_FILES_REQ && streamId) {
        void sendErrorReply(peerId, MESH_MSG_TAG_CODE_FILES_CHUNK, streamId, "BAD_FRAME");
      }
      return;
    }

    if (destroyed) return;

    if (msgType === MESH_MSG_TAG_CODE_ANNOUNCE) {
      await handleAnnounce(peerId, peerRole, peerVariant, frame);
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_DELTA) {
      await handleDelta(peerId, peerRole, peerVariant, frame);
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ) {
      void handleManifestReq(peerId, streamId, frame).catch((err) => {
        log(`[code-sync] Outbound manifest error for ${peerId} (${err?.message || err})`);
      });
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_FILES_REQ) {
      if (frame.header?.cancel === true) {
        const outEntry = activeOutboundStreams.get(`${peerId}:${streamId}`);
        if (outEntry) outEntry.cancelled = true;
        return;
      }
      void handleFilesReq(peerId, streamId, frame).catch((err) => {
        log(`[code-sync] Outbound files error for ${peerId} (${err?.message || err})`);
      });
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_MANIFEST_RES || msgType === MESH_MSG_TAG_CODE_FILES_CHUNK) {
      const stream = inboundStreams.get(streamId);
      if (stream && stream.peerId === peerId) {
        stream.onFrame(msgType, frame);
      }
      return;
    }
    if (msgType === MESH_MSG_TAG_CODE_REBASE_CMD) {
      await handleRebaseCmd(peerId, frame);
    }
  }

  function handleIncomingFrame(ev = {}) {
    if (destroyed || !isSyncEnabledRole()) return Promise.resolve();
    const peerId = ev?.peerId;
    if (!CODE_SYNC_ROLES.has(ev?.peerRole)) return Promise.resolve();
    if (typeof peerId !== "string" || !peerId || peerId === selfNodeId) return Promise.resolve();

    const prev = peerFrameChains.get(peerId) || Promise.resolve();
    const next = prev
      .then(() => processIncomingFrame(ev))
      .catch((err) => {
        log(`[code-sync] Incoming frame handler error from ${peerId} (${err?.message || err})`);
      });
    peerFrameChains.set(peerId, next);
    next.finally(() => {
      if (peerFrameChains.get(peerId) === next) {
        peerFrameChains.delete(peerId);
      }
    });
    return next;
  }

  // --------------------------------------------------------------------------
  // Public Lifecycle & Control Methods
  // --------------------------------------------------------------------------

  async function start() {
    if (destroyed || !isSyncEnabledRole()) return getSnapshot();
    started = true;
    engineGen += 1;

    if (vm) {
      try {
        const scan = await scanLocalManifest({ rescan: true });
        localManifest = scan.entries;
        localCodeHash = scan.codeHash;
        vmReadyDeferred = false;
      } catch (err) {
        if (isVmNotReadyError(err)) {
          vmReadyDeferred = true;
        } else {
          log(`[code-sync] Initial manifest scan deferred (${err?.message || err})`);
        }
      }
    }

    beginJoinSettle();
    if (joinSettled) {
      void broadcastAnnounce();
    }
    scheduleHeartbeat();
    emitState();
    return getSnapshot();
  }

  async function notifyVmReady() {
    if (destroyed || !started || !isSyncEnabledRole() || !vm) return getSnapshot();
    if (vmReadyInFlight) return getSnapshot();
    if (localCodeHash !== null && !vmReadyDeferred) return getSnapshot();
    const myGen = engineGen;
    vmReadyInFlight = true;
    try {
      const scan = await scanLocalManifest({ rescan: true });
      if (destroyed || myGen !== engineGen) return getSnapshot();
      localManifest = scan.entries;
      localCodeHash = scan.codeHash;
      vmReadyDeferred = false;
    } catch (err) {
      if (isVmNotReadyError(err)) {
        vmReadyDeferred = true;
      } else {
        log(`[code-sync] VM-ready manifest scan deferred (${err?.message || err})`);
      }
      return getSnapshot();
    } finally {
      vmReadyInFlight = false;
    }
    if (destroyed || myGen !== engineGen) return getSnapshot();

    if (!joinSettled) {
      beginJoinSettle();
      if (joinSettled) {
        void broadcastAnnounce();
      }
      emitState();
      return getSnapshot();
    }
    if (waitingLiveUnknown) {
      evaluateJoinDecision();
      return getSnapshot();
    }
    const target = tagCodeState.get(localTag);
    if (target) {
      if (localCodeHash === target.codeHash) {
        cancelActivePull({ sendCancelFrames: true });
        lastAppliedCodeHash.set(localTag, target.codeHash);
        persistedLocalTagStates.set(localTag, { ...target });
        persistSyncMetadata();
        localSyncState = "idle";
        localSyncProgress = null;
        lastError = null;
        emitState();
        void broadcastAnnounce();
      } else if (!activePull && !isApplyPendingOrInFlightFor(target.codeHash)) {
        startPull(target, { sourceTagHint: target.lastRebaseFromTag || localTag });
      }
      return getSnapshot();
    }
    evaluateJoinDecision();
    return getSnapshot();
  }

  function setVmAdapter(nextVm) {
    vm = nextVm || null;
    if (vm && started && !destroyed && (localCodeHash === null || vmReadyDeferred)) {
      void notifyVmReady();
    }
  }

  function handlePeerConnected(peerInfo) {
    if (destroyed || !isSyncEnabledRole()) return;
    if (!peerInfo || !CODE_SYNC_ROLES.has(peerInfo.role) || peerInfo.nodeId === selfNodeId) return;
    const peerId = peerInfo.nodeId;
    const cachedTags = Array.from(verifiedRebaseCmdByTag.keys());
    const replayAndAnnounce = async () => {
      for (const tTag of cachedTags) {
        await sendCachedRebaseCmdToPeer(peerId, tTag);
      }
      if (!destroyed && joinSettled && tagCodeState.has(localTag)) {
        await sendAnnounceToPeer(peerId);
      }
    };
    if (cachedTags.length > 0 || (joinSettled && tagCodeState.has(localTag))) {
      void replayAndAnnounce().catch(() => {});
    }
    if (started && !joinSettled) {
      joinSettleExpectedPeers.add(peerId);
      if (!joinSettleTimer) {
        const myGen = engineGen;
        joinSettleTimer = setTimeoutFn(() => {
          joinSettleTimer = null;
          if (destroyed || myGen !== engineGen) return;
          completeJoinSettle();
        }, joinSettleMs);
      }
    }
    emitState();
  }

  function handlePeerDisconnected(peerId) {
    if (destroyed || !peerId) return;
    peerAnnounces.delete(peerId);
    peerCaps.delete(peerId);
    peerFrameChains.delete(peerId);
    for (const [k, outState] of activeOutboundStreams.entries()) {
      if (k.startsWith(`${peerId}:`)) {
        outState.cancelled = true;
      }
    }
    if (activePull) {
      for (const [sid, st] of Array.from(activePull.openStreams.entries())) {
        if (st.peerId === peerId) {
          st.reject?.(new Error("PEER_DISCONNECTED"));
        }
      }
    }
    if (!joinSettled && joinSettleExpectedPeers.has(peerId)) {
      joinSettleExpectedPeers.delete(peerId);
      joinSettleReceivedPeers.delete(peerId);
      if (joinSettleExpectedPeers.size === 0 && started) {
        completeJoinSettle();
      } else if (
        joinSettleExpectedPeers.size > 0 &&
        joinSettleReceivedPeers.size >= joinSettleExpectedPeers.size
      ) {
        completeJoinSettle();
      }
    }
    pruneUnknownTags();
    // Drop ephemeral ghost state for non-local tags that now have zero online members
    // so a future fresh joiner lazily forks the latest live tag cleanly without stale-epoch stall
    const activeNonLocalTags = new Set(getConnectedCodeSyncPeers().map((p) => p.effectiveTag));
    for (const tag of Array.from(tagCodeState.keys())) {
      if (tag !== localTag && !activeNonLocalTags.has(tag)) {
        tagCodeState.delete(tag);
      }
    }
    emitState();
  }

  function finishLocalTagSwitch(nextTag) {
    if (destroyed || !isValidTag(nextTag) || nextTag === localTag) return;
    cancelActivePull({ sendCancelFrames: true });
    clearLocalDebounceTimers();
    pendingLocalPaths.clear();
    if (deltaGraceTimer) {
      clearTimeoutFn(deltaGraceTimer);
      deltaGraceTimer = null;
    }
    pendingApply = null;
    waitingLiveUnknown = false;
    localTag = nextTag;
    localSyncState = "idle";
    localSyncProgress = null;
    lastError = null;
    pruneUnknownTags();
    if (started) {
      beginJoinSettle();
    }
    emitState();
  }

  function setLocalTag(nextTag) {
    if (destroyed || !isValidTag(nextTag)) return false;
    if (tagSwitchFlushInFlight) {
      if (nextTag === pendingTagSwitchTarget) return false;
      pendingTagSwitchTarget = nextTag;
      return true;
    }
    if (nextTag === localTag) return false;
    const hadPendingEdits =
      pendingLocalPaths.size > 0 || Boolean(localDebounceTimer) || Boolean(localMaxWaitTimer);
    if (hadPendingEdits && vm) {
      const oldTag = localTag;
      const prevState = tagCodeState.get(oldTag);
      if (prevState) {
        recordOrphan(oldTag, prevState, localManifest, "tag_switch_pending");
      }
      tagSwitchFlushInFlight = true;
      pendingTagSwitchTarget = nextTag;
      void flushLocal({ rescan: true })
        .catch(() => {})
        .finally(() => {
          const targetTag = pendingTagSwitchTarget;
          tagSwitchFlushInFlight = false;
          pendingTagSwitchTarget = null;
          if (!destroyed && isValidTag(targetTag) && targetTag !== localTag && localTag === oldTag) {
            finishLocalTagSwitch(targetTag);
          }
        });
      return true;
    }
    finishLocalTagSwitch(nextTag);
    return true;
  }

  function handleRoutingPolicyUpdate(nextPolicy) {
    routingPolicy = nextPolicy;
    pruneUnknownTags();
    const nextTag = resolveEffectiveTag({ nodeId: selfNodeId, variant: selfVariant }, routingPolicy);
    const effectiveCurrentTag =
      tagSwitchFlushInFlight && pendingTagSwitchTarget ? pendingTagSwitchTarget : localTag;
    if (isValidTag(nextTag) && nextTag !== effectiveCurrentTag) {
      setLocalTag(nextTag);
      return;
    }
    if (waitingLiveUnknown) {
      evaluateJoinDecision();
    }
    emitState();
  }

  function retrySync() {
    if (destroyed || !isSyncEnabledRole()) return;
    lastError = null;
    localSyncState = "idle";
    localSyncProgress = null;
    const target = tagCodeState.get(localTag);
    if (target && localCodeHash !== target.codeHash) {
      startPull(target, { sourceTagHint: target.lastRebaseFromTag || localTag });
    } else if (!joinSettled || waitingLiveUnknown) {
      evaluateJoinDecision();
    } else {
      emitState();
      void broadcastAnnounce();
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    engineGen += 1;
    tagSwitchFlushInFlight = false;
    pendingTagSwitchTarget = null;
    clearLocalDebounceTimers();
    clearJoinSettleTimer();
    if (deltaGraceTimer) {
      clearTimeoutFn(deltaGraceTimer);
      deltaGraceTimer = null;
    }
    if (heartbeatTimer) {
      clearTimeoutFn(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (progressEmitTimer) {
      clearTimeoutFn(progressEmitTimer);
      progressEmitTimer = null;
    }
    cancelActivePull({ sendCancelFrames: false });
    pendingApply = null;
    for (const outState of activeOutboundStreams.values()) {
      outState.cancelled = true;
    }
    activeOutboundStreams.clear();
    inboundStreams.clear();
    peerFrameChains.clear();
    transferBlobCache.clear();
    transferBlobCacheBytes = 0;
  }

  return {
    start,
    destroy,
    isStarted: () => started && !destroyed,
    setVmAdapter,
    notifyVmReady,
    setLocalTag,
    handleRoutingPolicyUpdate,
    handlePeerConnected,
    handlePeerDisconnected,
    handleIncomingFrame,
    noteLocalChange,
    flushLocal,
    syncTagFrom,
    retrySync,
    getLocalTag: () => localTag,
    getLocalCodeHash: () => localCodeHash,
    getLocalManifest: () => localManifest.map((e) => ({ ...e })),
    getTagCodeState: buildTagCodeStateObj,
    getTagReleaseStatus,
    getMemberViews: buildMemberViews,
    getSnapshot,
    isApplyingRemoteCodeSync: () => applyingRemoteCodeSync > 0,
  };
}

// ----------------------------------------------------------------------------
// OPFS Persistence Guard & Dirty-Safe Editor Conflict Banner Helper
// ----------------------------------------------------------------------------

export function applyOpfsGuardAfterCodeSync({
  isPersistentOpfsActive,
  myGen,
  getBootGen,
  touchedPaths = [],
  onCheckStoragePressure = null,
  scheduleSyncToOpfs = null,
} = {}) {
  const persistent =
    typeof isPersistentOpfsActive === "function"
      ? Boolean(isPersistentOpfsActive())
      : Boolean(isPersistentOpfsActive);
  const currentGen = typeof getBootGen === "function" ? getBootGen() : myGen;
  const cleanPaths = Array.isArray(touchedPaths)
    ? touchedPaths.filter((p) => typeof p === "string" && p.length > 0)
    : [];
  if (!persistent || myGen !== currentGen || cleanPaths.length === 0) {
    return { synced: false, paths: [] };
  }
  if (typeof onCheckStoragePressure === "function") {
    onCheckStoragePressure();
  }
  if (typeof scheduleSyncToOpfs === "function") {
    scheduleSyncToOpfs(cleanPaths);
  }
  return { synced: true, paths: cleanPaths };
}

function normalizeConflictPath(rawPath) {
  return String(rawPath || "")
    .trim()
    .replace(/^\/workspace\/app\//, "")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function createEditorCodeSyncConflictHelper({
  isPathOpen = () => false,
  getDoc = () => null,
  evictClosedDoc = null,
  applyExternalContent = () => {},
  adoptDiskBaseline = null,
  closeNonTextPath = null,
  deleteOpenPath = () => {},
  onConflictVisualsChange = () => {},
} = {}) {
  const conflicts = new Map();
  const dismissedPaths = new Set();
  let dismissedAll = false;

  function syncExternalFile(rawPath, content, { force = false } = {}) {
    const path = normalizeConflictPath(rawPath);
    if (!path) return "not_open";
    if (!isPathOpen(path)) {
      if (typeof evictClosedDoc === "function") {
        evictClosedDoc(path);
      }
      return "not_open";
    }
    const existing = getDoc(path);
    if (existing && existing.dirty && !force) {
      return "skipped_dirty";
    }
    applyExternalContent(path, content);
    if (conflicts.has(path)) {
      conflicts.delete(path);
      dismissedPaths.delete(path);
      if (conflicts.size === 0) dismissedAll = false;
      onConflictVisualsChange();
    }
    return "reloaded";
  }

  function showCodeSyncConflictBanner(incoming = []) {
    if (!Array.isArray(incoming) || incoming.length === 0) return false;
    let changed = false;
    for (const item of incoming) {
      if (!item || typeof item !== "object") continue;
      const path = normalizeConflictPath(item.path);
      if (!path) continue;
      conflicts.set(path, {
        path,
        kind: item.kind === "deleted" ? "deleted" : "modified",
        tag: typeof item.tag === "string" ? item.tag : "",
        remoteContent: typeof item.remoteContent === "string" ? item.remoteContent : null,
        codeEpoch: Number.isSafeInteger(item.codeEpoch) ? item.codeEpoch : 0,
        fromNodeId: typeof item.fromNodeId === "string" ? item.fromNodeId : "",
      });
      dismissedPaths.delete(path);
      changed = true;
    }
    if (changed) {
      dismissedAll = false;
      onConflictVisualsChange();
    }
    return changed;
  }

  function resolveCodeSyncConflict(targetPath, action) {
    const act = String(action || "").toLowerCase();
    if (act === "dismiss") {
      if (conflicts.size === 0) return false;
      if (!targetPath || targetPath === "*") {
        dismissedAll = true;
        for (const p of conflicts.keys()) dismissedPaths.add(p);
      } else {
        const p = normalizeConflictPath(targetPath);
        if (!p || !conflicts.has(p)) return false;
        dismissedPaths.add(p);
      }
      onConflictVisualsChange();
      return true;
    }
    const entries =
      !targetPath || targetPath === "*"
        ? Array.from(conflicts.values())
        : conflicts.has(normalizeConflictPath(targetPath))
          ? [conflicts.get(normalizeConflictPath(targetPath))]
          : [];
    if (entries.length === 0) return false;

    if (act === "reload") {
      for (const entry of entries) {
        conflicts.delete(entry.path);
        dismissedPaths.delete(entry.path);
        if (entry.kind === "deleted") {
          deleteOpenPath(entry.path);
        } else if (entry.remoteContent === null && typeof closeNonTextPath === "function") {
          closeNonTextPath(entry.path);
        } else {
          syncExternalFile(entry.path, entry.remoteContent ?? "", { force: true });
        }
      }
      if (conflicts.size === 0) dismissedAll = false;
      onConflictVisualsChange();
      return true;
    }

    if (act === "keep") {
      for (const entry of entries) {
        conflicts.delete(entry.path);
        dismissedPaths.delete(entry.path);
        if (typeof adoptDiskBaseline === "function") {
          adoptDiskBaseline(entry.path, entry.kind === "deleted" ? null : entry.remoteContent, entry.kind);
        }
      }
      if (conflicts.size === 0) dismissedAll = false;
      onConflictVisualsChange();
      return true;
    }

    return false;
  }

  function clearPathConflict(rawPath) {
    const path = normalizeConflictPath(rawPath);
    if (!path || !conflicts.has(path)) return false;
    conflicts.delete(path);
    dismissedPaths.delete(path);
    if (conflicts.size === 0) dismissedAll = false;
    onConflictVisualsChange();
    return true;
  }

  function reopenBannerForPath(rawPath) {
    const path = normalizeConflictPath(rawPath);
    if (!path || !conflicts.has(path)) return false;
    if (!dismissedAll && !dismissedPaths.has(path)) return false;
    dismissedAll = false;
    dismissedPaths.delete(path);
    onConflictVisualsChange();
    return true;
  }

  function clearAllConflicts() {
    if (conflicts.size === 0 && !dismissedAll && dismissedPaths.size === 0) return;
    conflicts.clear();
    dismissedPaths.clear();
    dismissedAll = false;
    onConflictVisualsChange();
  }

  function formatBannerSummary(entries) {
    const count = entries.length;
    const fileWord = count === 1 ? "open file" : "open files";
    const allDeleted = entries.every((e) => e.kind === "deleted");
    const verb = allDeleted ? "removed" : "updated";
    let tag = "";
    let maxEpoch = 0;
    for (const e of entries) {
      if (e.tag) tag = e.tag;
      if (Number.isSafeInteger(e.codeEpoch) && e.codeEpoch > maxEpoch) {
        maxEpoch = e.codeEpoch;
      }
    }
    const tagPart = tag ? ` on ${tag}` : "";
    const revPart = maxEpoch > 0 ? ` (rev ${maxEpoch})` : "";
    return `${count} ${fileWord} ${verb}${tagPart}${revPart}`;
  }

  function isBannerVisible(rawPath = null) {
    if (dismissedAll || conflicts.size === 0) return false;
    if (rawPath && rawPath !== "*") {
      const p = normalizeConflictPath(rawPath);
      return Boolean(p && conflicts.has(p) && !dismissedPaths.has(p));
    }
    for (const p of conflicts.keys()) {
      if (!dismissedPaths.has(p)) return true;
    }
    return false;
  }

  function buildBannerElement(doc, { targetPath = "*" } = {}) {
    if (!doc || dismissedAll || conflicts.size === 0) return null;
    const entries =
      targetPath && targetPath !== "*"
        ? (() => {
            const p = normalizeConflictPath(targetPath);
            return p && conflicts.has(p) && !dismissedPaths.has(p) ? [conflicts.get(p)] : [];
          })()
        : Array.from(conflicts.values()).filter((e) => !dismissedPaths.has(e.path));
    if (entries.length === 0) return null;

    const banner = doc.createElement("div");
    banner.className = "ed-sync-conflict-banner";
    banner.setAttribute("role", "alert");

    const textEl = doc.createElement("span");
    textEl.className = "ed-sync-conflict-text";
    textEl.textContent = formatBannerSummary(entries);
    const fileNames = entries.map((e) => e.path).join(", ");
    if (fileNames) {
      textEl.title = fileNames;
    }

    const actionsEl = doc.createElement("div");
    actionsEl.className = "ed-sync-conflict-actions";

    const btnDefs = [
      { action: "reload", label: "Reload from Tag", cls: "btn xs primary ed-sync-conflict-btn" },
      { action: "keep", label: "Keep My Version", cls: "btn xs ed-sync-conflict-btn" },
      { action: "dismiss", label: "Dismiss", cls: "btn xs ed-sync-conflict-btn" },
    ];
    for (const def of btnDefs) {
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = def.cls;
      btn.textContent = def.label;
      btn.setAttribute("data-conflict-action", def.action);
      btn.addEventListener("click", (ev) => {
        ev?.stopPropagation?.();
        resolveCodeSyncConflict(targetPath, def.action);
      });
      actionsEl.appendChild(btn);
    }

    banner.appendChild(textEl);
    banner.appendChild(actionsEl);
    return banner;
  }

  return {
    syncExternalFile,
    showCodeSyncConflictBanner,
    resolveCodeSyncConflict,
    clearPathConflict,
    reopenBannerForPath,
    clearAllConflicts,
    buildBannerElement,
    hasConflict: (rawPath) => conflicts.has(normalizeConflictPath(rawPath)),
    getConflict: (rawPath) => {
      const entry = conflicts.get(normalizeConflictPath(rawPath));
      return entry ? { ...entry } : null;
    },
    getConflictPaths: () => Array.from(conflicts.keys()),
    getConflicts: () => Array.from(conflicts.values()).map((c) => ({ ...c })),
    isBannerVisible,
    isDismissed: () => dismissedAll || (conflicts.size > 0 && !isBannerVisible()),
  };
}
