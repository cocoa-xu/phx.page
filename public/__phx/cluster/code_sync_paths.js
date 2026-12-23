// ============================================================================
// Code Sync Path Policy, Canonical Hashing, Manifest Diff & Tag Release State
// ============================================================================
// Pure ES module shared across cluster code-sync subsystems. Zero browser DOM
// dependencies and zero Node builtins.

import {
  isPlainObject,
  toUint8Array,
  bytesToHex,
  concatUint8Arrays,
} from "../shared/bytes.js";
import {
  isValidTag,
  EMPTY_CODE_HASH,
  SYNC_STALL_MS,
  MAX_SYNC_FILES,
  MAX_SYNC_FILE_BYTES,
  MAX_SYNC_TOTAL_BYTES,
  MAX_SYNC_PATH_LEN,
  MAX_SYNC_DEPTH,
  HEX64_RE,
  NODE_ID_SYNC_RE,
  MAX_CODE_EPOCH,
  MAX_REBASE_EPOCH,
} from "./code_sync_constants.js";

export const utf8Enc = new TextEncoder();
export const utf8Dec = new TextDecoder("utf-8", { fatal: true });

export const MAX_FILES_REQ_BYTES = 4 * 1024 * 1024;
export const MAX_FILES_STREAM_BYTES = MAX_FILES_REQ_BYTES + 64 * 1024;
export const MAX_MANIFEST_SEQS = 64;
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
export const MAX_FILES_SEQS = 512;
export const MAX_CHUNK_PARTS = 64;
export const MAX_ORPHANS_PER_TAG = 3;
export const MAX_OUTBOUND_TOTAL = 4;
export const MAX_OUTBOUND_PER_PEER = 2;
export const MAX_CONCURRENT_FILE_REQS = 2;
export const MAX_BLOB_CACHE_BYTES = 8 * 1024 * 1024;
export const MAX_VERIFIED_REBASE_TAGS = 32;
export const STATE_EMIT_PROGRESS_INTERVAL_MS = 250;

export const DENY_SEGMENTS = new Set([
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

export const DENY_FILE_RE = [
  /^\.DS_Store$/,
  /^\.phx_project\.json$/,
  /^\.seed_complete$/,
  /\.phx_tmp\./,
  /^\.env(\..*)?$/,
  /\.(?:db|db-wal|db-shm|db-journal)$/i,
  /\.sqlite\d*(?:-wal|-shm|-journal)?$/i,
];

export function cmpAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function toBytesOrEmpty(data) {
  if (data == null) return new Uint8Array(0);
  return toUint8Array(data);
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

export function sha256HexSync(input) {
  const bytes = typeof input === "string" ? utf8Enc.encode(input) : toBytesOrEmpty(input);
  const len = bytes.byteLength;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = (len + 9 + 63) & ~63;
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
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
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

export async function defaultSha256HexAsync(input) {
  const bytes = typeof input === "string" ? utf8Enc.encode(input) : toBytesOrEmpty(input);
  if (globalThis.crypto?.subtle?.digest) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return sha256HexSync(bytes);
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

export function findPathPrefixCollision(pathSet) {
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
    const byteLen = hasBytes ? toBytesOrEmpty(entry.bytes).byteLength : entry.size;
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
  const payload = concatUint8Arrays(parts, totalLen);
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
  deleted.sort((a, b) => compareUtf8Bytes(a.path, b.path));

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
    if (p === "config/test.exs") {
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
  if (
    sharedDb === true ||
    eng === "shared_pg" ||
    eng === "postgres" ||
    eng === "postgresql" ||
    eng.startsWith("shared")
  ) {
    return Boolean(isController || isLocalAuthor);
  }
  return true;
}

// ----------------------------------------------------------------------------
// Pure 4-State Release Status Derivation & Tag/Header Helpers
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

export function resolveEffectiveTag(node, policy) {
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

export function parseVersionHeader(hdr) {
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

export function isVmNotReadyError(err) {
  const code = err?.code;
  return code === "VM_NOT_READY" || code === "BOOT_GEN_STALE" || code === "SCAN_UNAVAILABLE";
}

export function isFallbackOnlyDevExsDiff(prevText, nextText) {
  if (typeof prevText !== "string" || typeof nextText !== "string" || !prevText || !nextText) {
    return false;
  }
  const hasRuntimeEnv =
    (prevText.includes('System.get_env("DATABASE_URL")') &&
      nextText.includes('System.get_env("DATABASE_URL")')) ||
    (prevText.includes('System.get_env("PHX_DB_PATH")') &&
      nextText.includes('System.get_env("PHX_DB_PATH")'));
  if (!hasRuntimeEnv) return false;
  const norm = (s) =>
    s
      .replace(
        /postgres:\/\/postgres:postgres@127\.0\.0\.1:5432\/[a-zA-Z0-9_]+/g,
        "postgres://postgres:postgres@127.0.0.1:5432/__DB__"
      )
      .replace(
        /Path\.expand\("\.\.\/[a-zA-Z0-9_.-]+\.db",\s*__DIR__\)/g,
        'Path.expand("../__DB__.db", __DIR__)'
      );
  return norm(prevText) === norm(nextText);
}

export function isDepsOnlyMixExsDiff(prevText, nextText) {
  if (typeof prevText !== "string" || typeof nextText !== "string" || !prevText || !nextText) {
    return false;
  }
  const stripDeps = (s) =>
    s.replace(/(^[ \t]*)defp\s+deps\s+do\b[\s\S]*?\n\1end\b/m, "$1defp deps do\n$1end");
  return stripDeps(prevText) === stripDeps(nextText);
}

export function resolveSmartPostApplyPlan(
  touchedPaths = [],
  { depsStatus = "needs_fetch", prevDevExs = null, nextDevExs = null, prevMixExs = null, nextMixExs = null } = {}
) {
  const base = classifyPostApply(touchedPaths);
  if (base.tier !== "restart") return base;
  const filtered = [];
  for (const raw of touchedPaths || []) {
    const p = String(raw || "").replace(/^\.?\//, "");
    if (!p) continue;
    if (p === "mix.lock" && depsStatus === "ok") continue;
    if (p === "mix.exs" && depsStatus === "ok" && isDepsOnlyMixExsDiff(prevMixExs, nextMixExs)) {
      continue;
    }
    if (p === "config/dev.exs" && isFallbackOnlyDevExsDiff(prevDevExs, nextDevExs)) continue;
    filtered.push(p);
  }
  const next = classifyPostApply(filtered);
  return {
    migrate: base.migrate || next.migrate,
    tier: next.tier,
    fetchDeps: next.fetchDeps && depsStatus === "needs_fetch",
  };
}
