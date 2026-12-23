// ============================================================================
// Guest Manifest Scan Command, Output Parser & POSIX Path Guard
// ============================================================================
// Builds incremental guest workspace manifest scan scripts (with #K sentinel),
// parses stat/sha256 output with mtime/hash cache eviction, and constructs
// POSIX sh symlink-guard scripts for safe guest apply execution.

import { isPlainObject, concatUint8Arrays } from "../shared/bytes.js";
import {
  BUILTIN_TAGS, isValidTag, EMPTY_CODE_HASH, MAX_SYNC_FILE_BYTES, SYNC_CHUNK_BYTES,
  TC_JSON_MAX, TC_BODY_MAX, TC_FLAG_FINAL, MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_MANIFEST_RES, MESH_MSG_TAG_CODE_FILES_CHUNK,
  HEX64_RE, NODE_ID_SYNC_RE, MAX_CODE_EPOCH, MAX_REBASE_EPOCH, MAX_FILES_REQ_WANT,
} from "./code_sync_constants.js";
import {
  utf8Enc, utf8Dec, toBytesOrEmpty, sha256HexSync, isSyncablePath, validateBatch,
  compareUtf8Bytes, compareCodeVersion, computeCodeHash, diffManifests, deriveTagReleaseStatus,
  isVmNotReadyError, MAX_MANIFEST_BYTES, MAX_MANIFEST_SEQS, MAX_BLOB_CACHE_BYTES,
} from "./code_sync_paths.js";
import { encodeTagCodeFrame } from "./code_sync_codec.js";

function shellSingleQuote(str) {
  return `'${String(str).replace(/'/g, "'\\''")}'`;
}

export function buildManifestScanCommand(knownCacheRows = [], nowSec = Math.floor(Date.now() / 1000)) {
  const safeNowSec = Number.isSafeInteger(nowSec) && nowSec >= 0 ? nowSec : Math.floor(Date.now() / 1000);
  const lines = [];
  const rowsIter = knownCacheRows instanceof Map ? Array.from(knownCacheRows.entries()) : knownCacheRows || [];

  for (const row of rowsIter) {
    let rel, size, mtime;
    if (Array.isArray(row) && row.length === 2 && typeof row[0] === "string" && isPlainObject(row[1])) {
      rel = row[0]; size = row[1].size; mtime = row[1].mtime;
    } else if (Array.isArray(row) && row.length >= 3) {
      size = row[0]; mtime = row[1]; rel = row[2];
    } else if (isPlainObject(row)) {
      rel = row.path; size = row.size; mtime = row.mtime;
    } else continue;
    if (typeof rel !== "string") continue;
    const stripped = rel.startsWith("./") ? rel.slice(2) : rel;
    if (!isSyncablePath(stripped) || /[\t\r\n]/.test(stripped)) continue;
    if (!Number.isSafeInteger(size) || size < 0 || size > MAX_SYNC_FILE_BYTES) continue;
    if (!Number.isSafeInteger(mtime) || mtime < 0) continue;
    const line = `${size}\t${mtime}\t./${stripped}`;
    if (!line.includes("__PHX_KNOWN__")) lines.push(line);
  }

  const heredocBody = lines.length > 0 ? `${lines.join("\n")}\n` : "";
  return [
    "set -eu",
    "cd /workspace/app",
    "K=$(mktemp); S=$(mktemp); trap 'rm -f \"$K\" \"$S\"' EXIT",
    `cat > "$K" <<'__PHX_KNOWN__'\n#K\n${heredocBody}__PHX_KNOWN__`,
    "BAD_CHARS=$(printf '*[\\t\\n\\r]*')",
    "find . -maxdepth 12 \\( -type d \\( -name _build -o -name deps -o -name .git -o -name .expert -o -name .elixir_ls -o -name node_modules -o -name .opfs_deps -o -name .opfs_build -o -name .phx_sync_stage -o -path ./mnt -o -name \"$BAD_CHARS\" \\) \\) -prune -o \\( -type f ! -name \"$BAD_CHARS\" ! -name .DS_Store ! -name .phx_project.json ! -name .seed_complete ! -name .env ! -name '.env.*' ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.db-journal' ! -name '*.sqlite*' ! -name '*.phx_tmp.*' ! -name '*.tmp.*' \\) -print0 | xargs -0 -r stat --printf '%s\\t%Y\\t%n\\n' 2>/dev/null > \"$S\" || true",
    "echo '#STAT'; cat \"$S\"; echo '#HASH'",
    `awk -F'\\t' -v racy=$((${safeNowSec} - 2)) -v max=${MAX_SYNC_FILE_BYTES} 'NR==FNR{if($0!="#K")k[$3]=$1"\\t"$2;next} $1<=max && (k[$3]!=$1"\\t"$2 || $2>=racy){print $3}' "$K" "$S" | tr '\\n' '\\0' | xargs -0 -r sha256sum 2>/dev/null || true`,
    "echo '#END'",
  ].join("\n");
}

export function parseManifestScanOutput(stdout, prevHashCache = null) {
  if (typeof stdout !== "string") throw new Error("ScanIncomplete");
  const lines = stdout.split(/\r?\n/), statRows = [], freshHashes = new Map();
  let section = null, sawStat = false, sawHash = false, sawEnd = false;
  for (const rawLine of lines) {
    if (rawLine === "#STAT") { section = "stat"; sawStat = true; continue; }
    if (rawLine === "#HASH") { section = "hash"; sawHash = true; continue; }
    if (rawLine === "#END") { sawEnd = true; section = "end"; break; }
    if (!rawLine) continue;
    if (section === "stat") {
      const firstTab = rawLine.indexOf("\t"), secondTab = firstTab >= 0 ? rawLine.indexOf("\t", firstTab + 1) : -1;
      if (firstTab < 0 || secondTab < 0) continue;
      const size = Number(rawLine.slice(0, firstTab)), mtime = Number(rawLine.slice(firstTab + 1, secondTab));
      const rawPath = rawLine.slice(secondTab + 1), rel = rawPath.startsWith("./") ? rawPath.slice(2) : rawPath;
      if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(mtime) || mtime < 0 || !isSyncablePath(rel)) continue;
      statRows.push({ path: rel, size, mtime });
    } else if (section === "hash") {
      const m = /^([0-9a-fA-F]{64}) [ *](.+)$/.exec(rawLine);
      if (!m) continue;
      const hash = m[1].toLowerCase(), rel = m[2].startsWith("./") ? m[2].slice(2) : m[2];
      if (isSyncablePath(rel)) freshHashes.set(rel, hash);
    }
  }
  if (!sawStat || !sawHash || !sawEnd) throw new Error("ScanIncomplete");
  const prevMap = prevHashCache instanceof Map ? prevHashCache : new Map();
  const nextCache = new Map(), entries = [], skippedOversize = [];
  for (const row of statRows) {
    if (row.size > MAX_SYNC_FILE_BYTES) { skippedOversize.push({ path: row.path, size: row.size }); continue; }
    let sha256 = freshHashes.get(row.path) || null;
    if (!sha256) {
      const cached = prevMap.get(row.path);
      if (cached && cached.size === row.size && cached.mtime === row.mtime && typeof cached.sha256 === "string" && HEX64_RE.test(cached.sha256)) sha256 = cached.sha256;
    }
    if (!sha256) continue;
    nextCache.set(row.path, { size: row.size, mtime: row.mtime, sha256 });
    entries.push({ path: row.path, size: row.size, sha256 });
  }
  if (prevHashCache instanceof Map) {
    prevHashCache.clear();
    for (const [k, v] of nextCache.entries()) prevHashCache.set(k, v);
  }
  entries.sort((a, b) => compareUtf8Bytes(a.path, b.path));
  return { entries, codeHash: computeCodeHash(entries), hashCache: prevHashCache instanceof Map ? prevHashCache : nextCache, skippedOversize, rehashedCount: freshHashes.size };
}

export function buildGuestPathGuardSh(relPaths = []) {
  const prefixes = new Set();
  for (const raw of relPaths || []) {
    if (!isSyncablePath(raw)) throw new Error(`Unsafe syncable path for guest guard (${String(raw || "")})`);
    let cur = "";
    for (const s of raw.split("/")) { cur = cur ? `${cur}/${s}` : s; prefixes.add(cur); }
  }
  const lines = ['[ ! -L "$APP" ] && [ -d "$APP" ] || exit 42'];
  for (const p of Array.from(prefixes).sort((a, b) => compareUtf8Bytes(a, b))) lines.push(`[ ! -L "$APP"/${shellSingleQuote(p)} ] || exit 42`);
  return lines.join("\n");
}

export async function scanLocalManifestFromVm(vm, { rescan = true, fallbackManifest = [], fallbackCodeHash = null, fallbackSkippedOversize = [], sha256 = null, hashBytes = null } = {}) {
  if (!vm || typeof vm.scanManifest !== "function") {
    return { entries: fallbackManifest, codeHash: fallbackCodeHash ?? EMPTY_CODE_HASH, skippedOversize: fallbackSkippedOversize };
  }
  const res = await vm.scanManifest({ rescan });
  const entries = (Array.isArray(res?.entries) ? res.entries : [])
    .filter((e) => e && isSyncablePath(e.path) && HEX64_RE.test(String(e.sha256 || "").toLowerCase()))
    .map((e) => ({ path: e.path, size: e.size, sha256: e.sha256.toLowerCase() }))
    .sort((a, b) => compareUtf8Bytes(a.path, b.path));
  const codeHash = typeof res?.codeHash === "string" && HEX64_RE.test(res.codeHash) ? res.codeHash : await computeCodeHash(entries, sha256 ? hashBytes : null);
  return { entries, codeHash, skippedOversize: Array.isArray(res?.skippedOversize) ? res.skippedOversize : [] };
}

export function applyOpfsGuardAfterCodeSync({ isPersistentOpfsActive, myGen, getBootGen, touchedPaths = [], onCheckStoragePressure = null, scheduleSyncToOpfs = null } = {}) {
  const persistent = typeof isPersistentOpfsActive === "function" ? Boolean(isPersistentOpfsActive()) : Boolean(isPersistentOpfsActive);
  const currentGen = typeof getBootGen === "function" ? getBootGen() : myGen;
  const cleanPaths = Array.isArray(touchedPaths) ? touchedPaths.filter((p) => typeof p === "string" && p.length > 0) : [];
  if (!persistent || myGen !== currentGen || cleanPaths.length === 0) return { synced: false, paths: [] };
  onCheckStoragePressure?.();
  scheduleSyncToOpfs?.(cleanPaths);
  return { synced: true, paths: cleanPaths };
}

export async function attachCrdtMetadataToChanges({ changes, crdtSync, vm, hashBytes, normalizeCrlf, blobCache, shouldAbort = null }) {
  for (const c of changes) {
    if (c.deleted) continue;
    const ob = crdtSync.getOpenBuffer(c.path);
    if (!ob) continue;
    const obText = ob.getText(), obBytes = utf8Enc.encode(obText), obNormSha = sha256HexSync(normalizeCrlf(obText));
    let matched = sha256HexSync(obBytes) === c.sha256, cpBytes = obBytes, diskNormSha = obNormSha, diskValidUtf8 = matched;
    if (!matched && vm?.readFileBytes) {
      try {
        const diskBytes = toBytesOrEmpty(await vm.readFileBytes(c.path));
        if ((await hashBytes(diskBytes)) === c.sha256) {
          cpBytes = diskBytes; diskNormSha = sha256HexSync(normalizeCrlf(utf8Dec.decode(diskBytes))); diskValidUtf8 = true;
          if (diskNormSha === obNormSha) matched = true;
        }
      } catch {}
    }
    if (shouldAbort?.()) return false;
    if (matched || (ob.isDirty() && (diskValidUtf8 || !vm?.readFileBytes))) {
      const committedNorm = diskValidUtf8 ? diskNormSha : c.sha256;
      c.docKey = ob.docKey; c.committedNormalizedSha = committedNorm;
      if (diskValidUtf8) blobCache.set(c.sha256, cpBytes);
      crdtSync.checkpointSave(c.path, { committedSha256: c.sha256, committedNormalizedSha: committedNorm, docKey: ob.docKey, rawBytes: diskValidUtf8 ? cpBytes : null });
    }
  }
  return true;
}

const isNonNegInt = (n) => Number.isSafeInteger(n) && n >= 0;

export function hydratePersistedTagStates(rawStates, onRebaseEpoch = null) {
  const out = new Map();
  if (!rawStates || typeof rawStates !== "object") return out;
  const pairs = rawStates instanceof Map ? Array.from(rawStates.entries()) : Object.entries(rawStates);
  for (const [t, raw] of pairs) {
    if (!isValidTag(t) || !isPlainObject(raw) || !isNonNegInt(raw.rebaseEpoch) || raw.rebaseEpoch > MAX_REBASE_EPOCH) continue;
    if (!isNonNegInt(raw.codeEpoch) || raw.codeEpoch > MAX_CODE_EPOCH || !HEX64_RE.test(raw.codeHash || "") || !NODE_ID_SYNC_RE.test(raw.updatedByNodeId || "")) continue;
    const clean = {
      tag: t, rebaseEpoch: raw.rebaseEpoch, codeEpoch: raw.codeEpoch, codeHash: raw.codeHash,
      baseCodeHash: HEX64_RE.test(raw.baseCodeHash || "") ? raw.baseCodeHash : null,
      updatedByNodeId: raw.updatedByNodeId, updatedAtMs: isNonNegInt(raw.updatedAtMs) ? raw.updatedAtMs : 0,
      lastRebaseFromTag: isValidTag(raw.lastRebaseFromTag) ? raw.lastRebaseFromTag : null,
    };
    out.set(t, clean);
    if (clean.rebaseEpoch > 0) onRebaseEpoch?.(t, clean.rebaseEpoch);
  }
  return out;
}

export function createBoundedBlobCache(maxBytes = MAX_BLOB_CACHE_BYTES) {
  const map = new Map();
  let usedBytes = 0;
  return {
    get: (sha) => map.get(sha),
    has: (sha) => map.has(sha),
    set(sha, bytes) {
      if (!HEX64_RE.test(sha) || !(bytes instanceof Uint8Array) || bytes.byteLength > maxBytes) return;
      const prev = map.get(sha);
      if (prev) { usedBytes -= prev.byteLength; map.delete(sha); }
      while (usedBytes + bytes.byteLength > maxBytes && map.size > 0) {
        const k = map.keys().next().value;
        usedBytes -= map.get(k).byteLength;
        map.delete(k);
      }
      map.set(sha, bytes.slice());
      usedBytes += bytes.byteLength;
    },
    clear() { map.clear(); usedBytes = 0; },
  };
}

export function entriesToRegister(entries, lamport, nodeId, prevReg = null) {
  const map = new Map();
  for (const e of entries || []) {
    map.set(e.path, { lamport, nodeId, sha256: e.sha256, size: e.size, kind: prevReg?.get(e.path)?.kind || "text" });
  }
  return map;
}

export function registerToEntries(reg) {
  const out = [];
  for (const [p, e] of reg.entries()) if (e && e.deleted !== true) out.push({ path: p, size: e.size, sha256: e.sha256 });
  return out.sort((a, b) => compareUtf8Bytes(a.path, b.path));
}

export function maxLamportOf(reg) {
  let m = 0;
  for (const e of reg.values()) if (e.lamport > m) m = e.lamport;
  return m;
}

export function getKnownValidTags(localTag, routingPolicy, peers) {
  const known = new Set(BUILTIN_TAGS);
  if (isValidTag(localTag)) known.add(localTag);
  const p = isPlainObject(routingPolicy?.payload) ? routingPolicy.payload : routingPolicy;
  if (p && typeof p === "object") {
    if (isValidTag(p.activeVariant)) known.add(p.activeVariant);
    if (isPlainObject(p.weights)) for (const t of Object.keys(p.weights)) if (isValidTag(t)) known.add(t);
    if (isPlainObject(p.nodeSlots)) for (const t of Object.values(p.nodeSlots)) if (isValidTag(t)) known.add(t);
  }
  for (const peer of peers || []) if (isValidTag(peer.effectiveTag)) known.add(peer.effectiveTag);
  return known;
}

export function buildCodeSyncMemberViews({
  localTag, selfNodeId, isSyncEnabled, localCodeHash, localSyncState, localSyncProgress,
  lastError, tagMeta, peers, peerAnnounces, mismatchSince, nowMs,
}) {
  const viewsByTag = {}, activeKeys = new Set();
  const addView = (tag, view) => {
    if (!isValidTag(tag)) return;
    if (!Object.hasOwn(viewsByTag, tag)) viewsByTag[tag] = [];
    const st = tagMeta.get(tag) || null, key = `${tag}|${view.nodeId}`;
    const ok = Boolean(st && view.appliedCodeHash === st.codeHash);
    if (ok) mismatchSince.delete(key);
    else if (!mismatchSince.has(key)) mismatchSince.set(key, nowMs);
    viewsByTag[tag].push({ ...view, mismatchSinceMs: ok ? null : mismatchSince.get(key) });
  };
  if (isSyncEnabled && selfNodeId && isValidTag(localTag)) {
    activeKeys.add(`${localTag}|${selfNodeId}`);
    addView(localTag, {
      nodeId: selfNodeId, appliedCodeHash: localCodeHash,
      syncing: localSyncState === "syncing" ? (localSyncProgress || { targetCodeHash: tagMeta.get(localTag)?.codeHash || "", pct: 0 }) : null,
      error: lastError ? { ...lastError } : null,
    });
  }
  for (const p of peers || []) {
    if (!isValidTag(p.effectiveTag)) continue;
    activeKeys.add(`${p.effectiveTag}|${p.nodeId}`);
    const ann = peerAnnounces.get(p.nodeId);
    addView(p.effectiveTag, ann && ann.tag === p.effectiveTag
      ? { nodeId: p.nodeId, appliedCodeHash: ann.applied ? ann.digest : ann.appliedCodeHash, syncing: ann.syncing, error: ann.error }
      : { nodeId: p.nodeId, appliedCodeHash: null, syncing: null, error: null });
  }
  for (const k of Array.from(mismatchSince.keys())) if (!activeKeys.has(k)) mismatchSince.delete(k);
  return viewsByTag;
}

export function parsePeerAnnounceHeader(peerId, h, res, nowMs) {
  return {
    tag: res.tag, rebaseEpoch: res.rebaseEpoch, digest: res.digest,
    codeEpoch: Math.max(isNonNegInt(h.v?.codeEpoch) ? h.v.codeEpoch : 0, isNonNegInt(h.maxLamport) ? h.maxLamport : 0),
    applied: h.applied !== false,
    appliedCodeHash: HEX64_RE.test(h.appliedCodeHash || "") ? h.appliedCodeHash : (h.applied === false ? null : res.digest),
    baseCodeHash: HEX64_RE.test(h.baseCodeHash || "") ? h.baseCodeHash : null,
    lastRebaseFromTag: isValidTag(h.lastRebaseFromTag) ? h.lastRebaseFromTag : null,
    updatedByNodeId: NODE_ID_SYNC_RE.test(h.v?.updatedByNodeId || "") ? h.v.updatedByNodeId : peerId,
    updatedAtMs: isNonNegInt(h.updatedAtMs) ? h.updatedAtMs : nowMs,
    syncing: isPlainObject(h.syncing) ? h.syncing : null,
    error: isPlainObject(h.error) ? h.error : null,
    dirtyOpenCount: isNonNegInt(h.dirtyOpenCount) ? h.dirtyOpenCount : 0,
  };
}

export function computeManifestDiffChanges(scanEntries, baseManifest, curReg = null) {
  const baseByPath = new Map((baseManifest || []).map((e) => [e.path, e]));
  const scanByPath = new Map((scanEntries || []).map((e) => [e.path, e]));
  const changes = [];
  for (const e of scanEntries || []) {
    const prev = baseByPath.get(e.path);
    if (!prev || prev.sha256 !== e.sha256 || prev.size !== e.size) {
      changes.push({ path: e.path, sha256: e.sha256, size: e.size, kind: curReg?.get?.(e.path)?.kind || "text" });
    }
  }
  for (const prev of baseManifest || []) {
    if (!scanByPath.has(prev.path)) changes.push({ path: prev.path, deleted: true });
  }
  return changes;
}

export function computeLocalRegisterChanges(scanEntries, curReg) {
  const nextByPath = new Map(scanEntries.map((e) => [e.path, e]));
  const changes = [];
  for (const e of scanEntries) {
    const old = curReg.get(e.path);
    if (!old || old.deleted === true || old.sha256 !== e.sha256 || old.size !== e.size) {
      changes.push({ path: e.path, sha256: e.sha256, size: e.size, kind: old?.kind || "text" });
    }
  }
  for (const [p, old] of curReg.entries()) if (old && old.deleted !== true && !nextByPath.has(p)) changes.push({ path: p, deleted: true });
  return changes;
}

export function encodeRegisterManifestFrames(reg, digest, tag, rebaseEpoch) {
  const bodyBytes = utf8Enc.encode(JSON.stringify(Object.fromEntries(Array.from(reg.entries()).sort(([a], [b]) => compareUtf8Bytes(a, b)))));
  const totalChunks = Math.max(1, Math.ceil(bodyBytes.byteLength / SYNC_CHUNK_BYTES));
  const frames = [];
  for (let seq = 0; seq < totalChunks; seq++) {
    const s = seq * SYNC_CHUNK_BYTES, final = seq === totalChunks - 1;
    frames.push({
      flags: final ? TC_FLAG_FINAL : 0,
      header: { tag, rebaseEpoch, digest, seq, totalChunks, final },
      body: bodyBytes.subarray(s, Math.min(bodyBytes.byteLength, s + SYNC_CHUNK_BYTES)),
    });
  }
  return frames;
}

export function assembleRegisterManifestChunk(streams, key, h, rawBody) {
  const seq = h.seq ?? 0, total = h.totalChunks ?? 1;
  if (!isNonNegInt(seq) || seq > MAX_MANIFEST_SEQS || !isNonNegInt(total) || total < 1 || seq >= total) return null;
  let st = streams.get(key);
  if (!st || st.total !== total) { st = { total, chunks: new Map(), bytes: 0 }; streams.set(key, st); }
  const body = toBytesOrEmpty(rawBody);
  if (st.chunks.has(seq) || st.bytes + body.byteLength > MAX_MANIFEST_BYTES) { streams.delete(key); return null; }
  st.chunks.set(seq, body); st.bytes += body.byteLength;
  if (st.chunks.size < st.total) return null;
  streams.delete(key);
  try {
    return JSON.parse(utf8Dec.decode(concatUint8Arrays(Array.from({ length: st.total }, (_, i) => st.chunks.get(i)), st.bytes)));
  } catch { return null; }
}

export function packBlobWantChunks(wants = [], maxCount = MAX_FILES_REQ_WANT, maxJsonBytes = TC_JSON_MAX - 512) {
  const chunks = [];
  let cur = [], curBytes = 128;
  for (const w of wants) {
    const est = utf8Enc.encode(JSON.stringify(w)).byteLength + 2;
    if (cur.length > 0 && (cur.length >= maxCount || curBytes + est > maxJsonBytes)) {
      chunks.push(cur);
      cur = [];
      curBytes = 128;
    }
    cur.push(w);
    curBytes += est;
  }
  if (cur.length > 0) chunks.push(cur);
  return chunks;
}

export function wrapCrdtBufferHandle(b, closeFn) {
  if (!b) return null;
  return {
    get docKey() { return b.docKey; }, get ydoc() { return b.doc; }, get doc() { return b.doc; },
    get ytext() { return b.yText; }, get yText() { return b.yText; }, get path() { return b.path; },
    get tag() { return b.tag; }, get rebaseEpoch() { return b.rebaseEpoch; }, get dirty() { return b.dirty; },
    get phase() { return b.phase; }, isHydrating: () => b.phase === "hydrating",
    isDirty: () => b.isDirty(), getText: () => b.getText(), destroy: () => closeFn(b.path),
  };
}

export function computeDirtyOpenCountByTag(isSyncEnabled, localTag, crdtSync, peers, peerAnnounces) {
  const out = {};
  if (isSyncEnabled && isValidTag(localTag)) out[localTag] = crdtSync.getDirtyOpenCount(localTag);
  for (const p of peers || []) {
    const ann = peerAnnounces.get(p.nodeId);
    if (ann && ann.tag === p.effectiveTag) out[p.effectiveTag] = (out[p.effectiveTag] || 0) + (ann.dirtyOpenCount || 0);
  }
  return out;
}

export function pickBestPeerForTag(peers, peerAnnounces, tag) {
  let best = null, bestId = null;
  for (const p of peers || []) {
    if (p.effectiveTag !== tag) continue;
    const ann = peerAnnounces.get(p.nodeId);
    if (!ann || ann.tag !== tag || !ann.applied) continue;
    const v = {
      tag, rebaseEpoch: ann.rebaseEpoch, codeEpoch: ann.codeEpoch, updatedByNodeId: ann.updatedByNodeId,
      codeHash: ann.digest, baseCodeHash: ann.baseCodeHash, updatedAtMs: ann.updatedAtMs,
      lastRebaseFromTag: ann.lastRebaseFromTag,
    };
    if (!best || compareCodeVersion(v, best) > 0) { best = v; bestId = p.nodeId; }
  }
  return { best, bestId };
}

export function buildAnnounceHeaderObj({
  localTag, cur, base, localCodeHash, localSyncState, localSyncProgress, lastError,
  dirtyCount, nowMs, allowUnsettled, crdt2Cap,
}) {
  if (!cur && !allowUnsettled) return null;
  if (!cur) return { ...base, applied: false, appliedCodeHash: localCodeHash, baseCodeHash: null, dirtyOpenCount: dirtyCount, caps: [crdt2Cap] };
  return {
    ...base, digest: cur.codeHash, codeHash: cur.codeHash, maxLamport: Math.max(base.maxLamport, cur.codeEpoch),
    v: { rebaseEpoch: cur.rebaseEpoch, codeEpoch: cur.codeEpoch, updatedByNodeId: cur.updatedByNodeId, codeHash: cur.codeHash },
    baseCodeHash: cur.baseCodeHash ?? null, updatedAtMs: cur.updatedAtMs || nowMs,
    lastRebaseFromTag: cur.lastRebaseFromTag ?? null,
    applied: Boolean(localCodeHash && localCodeHash === cur.codeHash && localSyncState !== "syncing"),
    appliedCodeHash: localCodeHash, dirtyOpenCount: dirtyCount,
    syncing: localSyncState === "syncing" ? (localSyncProgress || { targetCodeHash: cur.codeHash, pct: 0 }) : null,
    error: lastError ? { code: lastError.code, atMs: lastError.atMs } : null, caps: [crdt2Cap],
  };
}

export async function fetchMissingBlobsFromPeers({
  localManifest, liveEntries, reg, blobCache, crdtSync, candidates, blobFetch,
  blobTag, blobEpoch, setAbort,
}) {
  const diff = diffManifests(localManifest, liveEntries), fetched = new Map(), missingWants = [];
  for (const sha of diff.need) {
    if (blobCache.has(sha)) { fetched.set(sha, blobCache.get(sha)); continue; }
    const pe = liveEntries.find((e) => e.sha256 === sha), ob = pe ? crdtSync.getOpenBuffer(pe.path) : null;
    if (ob && reg.get(pe.path)?.docKey === ob.docKey) {
      const b = utf8Enc.encode(ob.getText());
      if (sha256HexSync(b) === sha) { fetched.set(sha, b); blobCache.set(sha, b); continue; }
    }
    if (pe) missingWants.push({ path: pe.path, sha256: sha, size: pe.size });
  }
  if (!missingWants.length) return { ok: true, fetched, neededNetwork: false };
  if (!candidates.length) return { ok: false, noCandidates: true, fetched };
  const chunks = packBlobWantChunks(missingWants);
  let lastErr = null;
  for (const cand of candidates) {
    lastErr = null;
    const ac = new AbortController();
    setAbort?.(ac, ac);
    try {
      for (const chunk of chunks) {
        const resMap = await blobFetch.fetchBlobs({ peerId: cand.nodeId, tag: blobTag, rebaseEpoch: blobEpoch, wants: chunk, signal: ac.signal });
        for (const [h, b] of resMap.entries()) { fetched.set(h, b); blobCache.set(h, b); }
      }
      return { ok: true, fetched, neededNetwork: true };
    } catch (err) {
      lastErr = err;
      if (ac.signal.aborted) break;
    } finally { setAbort?.(null, ac); }
  }
  return { ok: false, error: lastErr, fetched };
}

export async function resolveAndApplyDiskBatch({
  vm, hashBytes, localManifest, curEntries, curReg, fetched, blobCache, crdtSync,
  targetTag, version, hintPeerId, onBeginApply, onEndApply,
}) {
  if (!vm) return { status: "vm_not_ready" };
  const freshDiff = diffManifests(localManifest, curEntries), applyFiles = [], crdtCheckpointedPaths = [];
  let localCopyMissed = false;
  for (const op of freshDiff.localCopyOps) {
    if (!fetched.has(op.sha256) && typeof vm.readFileBytes === "function") {
      try {
        const b = toBytesOrEmpty(await vm.readFileBytes(op.fromPath));
        if ((await hashBytes(b)) === op.sha256) fetched.set(op.sha256, b);
        else localCopyMissed = true;
      } catch { localCopyMissed = true; }
    }
  }
  for (const p of freshDiff.put) {
    const b = fetched.get(p.sha256) || blobCache.get(p.sha256);
    if (!b) return { status: localCopyMissed ? "missing_local_copy" : "requeue" };
    const re = curReg.get(p.path);
    const docKey = re?.docKey || null;
    applyFiles.push({ path: p.path, sha256: p.sha256, size: b.byteLength, bytes: b, docKey, committedNormalizedSha: re?.committedNormalizedSha || null });
    if (docKey && crdtSync.getOpenBuffer(p.path)?.docKey === docKey) {
      crdtCheckpointedPaths.push(p.path);
    }
  }
  const chk = validateBatch(applyFiles, freshDiff.deleted);
  if (!chk.ok) return { status: "error", code: chk.code, detail: chk.detail };
  let applyRes = null;
  onBeginApply?.();
  try {
    applyRes = await vm.applyRemoteCodeBatch({ tag: targetTag, version: { ...version }, files: applyFiles, deleted: freshDiff.deleted, crdtCheckpointedPaths });
  } catch (err) {
    if (isVmNotReadyError(err)) return { status: "vm_not_ready" };
    return { status: "error", code: "apply_failed", detail: String(err?.message || err) };
  } finally { onEndApply?.(); }
  if (applyRes?.aborted) return { status: "aborted" };
  if (applyRes?.ok === false) return { status: "error", code: applyRes.code || "apply_failed", detail: String(applyRes.error || "Remote apply failed") };
  for (const f of applyFiles) {
    const re = curReg.get(f.path), ob = crdtSync.getOpenBuffer(f.path);
    let docKey = re?.docKey || null, decodedNorm = null, normSha = null;
    try { decodedNorm = utf8Dec.decode(f.bytes).replace(/\r\n?/g, "\n"); normSha = sha256HexSync(decodedNorm); } catch {}
    if (!docKey && ob && decodedNorm !== null) {
      try { if (String(ob.getText()).replace(/\r\n?/g, "\n") === decodedNorm) docKey = ob.docKey; } catch {}
    }
    let seedUtf16Length = null;
    if (decodedNorm !== null) {
      if (!docKey) seedUtf16Length = decodedNorm.length;
      else {
        let dkArr = null;
        try { dkArr = JSON.parse(docKey); } catch {}
        const genSha = Array.isArray(dkArr) && dkArr.length === 5 ? dkArr[4] : null;
        if (genSha && (genSha === f.sha256 || genSha === normSha)) seedUtf16Length = decodedNorm.length;
      }
    }
    crdtSync.checkpointSave(f.path, {
      committedSha256: f.sha256, committedNormalizedSha: re?.committedNormalizedSha || normSha || null,
      docKey, rawBytes: f.bytes, seedUtf16Length, peerId: hintPeerId || null,
    });
  }
  for (const d of freshDiff.deleted) {
    const ob = crdtSync.getOpenBuffer(d);
    if (ob && !ob.dirty) crdtSync.closeBuffer(d);
  }
  return { status: "applied", postApply: applyRes?.postApply || null };
}

export function restampLiveRegisterEntries(srcRegister, lamport, nodeId) {
  const liveOnly = new Map();
  for (const [p, e] of srcRegister.entries()) {
    if (e && e.deleted !== true) {
      liveOnly.set(p, { lamport, nodeId, sha256: e.sha256, size: e.size, kind: e.kind });
    }
  }
  return liveOnly;
}

export function buildTagStateFromAnnounce(tag, ann) {
  return {
    tag, rebaseEpoch: ann.rebaseEpoch, codeEpoch: ann.codeEpoch, codeHash: ann.digest,
    baseCodeHash: ann.baseCodeHash, updatedByNodeId: ann.updatedByNodeId,
    updatedAtMs: ann.updatedAtMs, lastRebaseFromTag: ann.lastRebaseFromTag,
  };
}

export function buildEngineSnapshotObj({
  localTag, localCodeHash, localSyncState, localSyncProgress, lastError, skippedOversize,
  tagCodeState, tagReleaseStatus, tagCodeOrphans, controllerRebaseEpoch, dirtyOpenCount,
  dirtyOpenCountByTag, protocolMismatch,
}) {
  return {
    localTag, localCodeHash, localSyncState,
    localSyncProgress: localSyncProgress ? { ...localSyncProgress } : null,
    lastError: lastError ? { ...lastError } : null,
    skippedOversize: skippedOversize.map((x) => ({ ...x })),
    tagCodeState, tagReleaseStatus,
    tagCodeOrphans: Object.fromEntries(Array.from(tagCodeOrphans.entries(), ([t, l]) => [t, l.map((x) => ({ ...x }))])),
    controllerRebaseEpoch, dirtyOpenCount, dirtyOpenCountByTag, protocolMismatch,
  };
}

export function pushOrphanRecord(tagCodeOrphans, maxPerTag, tag, state, snap, reason, nowMs) {
  if (!tag || !state) return;
  const ring = tagCodeOrphans.get(tag) || [];
  ring.push({ codeHash: state.codeHash, codeEpoch: state.codeEpoch, rebaseEpoch: state.rebaseEpoch, atMs: nowMs, reason, fileCount: snap?.length || 0 });
  while (ring.length > maxPerTag) ring.shift();
  tagCodeOrphans.set(tag, ring);
}

export function buildTagReleaseStatusMap({ tagCodeState, routingPolicy, memberViews, nowMs, tag }) {
  const out = {};
  for (const t of Object.keys(memberViews)) {
    const s = deriveTagReleaseStatus(t, { tagCodeState, routingPolicy, memberViews, nowMs });
    if (s) out[t] = s;
  }
  return tag !== undefined ? (Object.hasOwn(out, tag) ? out[tag] : null) : out;
}

export function buildNextTagMeta({ localTag, prev, peerAnn, digest, rebaseEpoch, reg, selfNodeId, nowMs, rebased, baseCodeHash, lastRebaseFromTag, codeEpoch, updatedByNodeId }) {
  return {
    tag: localTag, rebaseEpoch, codeHash: digest, updatedAtMs: nowMs,
    codeEpoch: Math.max(codeEpoch || 0, maxLamportOf(reg), prev?.codeEpoch || 0, 1),
    baseCodeHash: baseCodeHash !== undefined ? baseCodeHash : rebased ? digest : (prev ? prev.baseCodeHash : (peerAnn?.baseCodeHash ?? null)),
    updatedByNodeId: updatedByNodeId || peerAnn?.updatedByNodeId || selfNodeId,
    lastRebaseFromTag: lastRebaseFromTag !== undefined ? lastRebaseFromTag : (prev ? prev.lastRebaseFromTag : (peerAnn?.lastRebaseFromTag ?? null)),
  };
}

const BULK_FRAME_TYPES = new Set([MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_MANIFEST_RES, MESH_MSG_TAG_CODE_FILES_CHUNK]);

export function createTagCodeFrameSender({ transport, compress, isDestroyed, isSyncEnabledRole, isPeerCrdt2, getConnectedPeers, buildAnnounceHeader }) {
  async function sendOrBroadcastWire(msgType, wire, filter = null) {
    if (isDestroyed()) return;
    if (typeof transport?.broadcastFrame === "function") return transport.broadcastFrame(msgType, wire, { filter, bulk: false });
    for (const p of getConnectedPeers()) if (!filter || filter(p.nodeId, p)) await transport?.sendFrame?.(p.nodeId, msgType, 0, wire, { bulk: false });
  }
  async function sendEncodedFrame(peerId, msgType, frame) {
    if (isDestroyed() || !isSyncEnabledRole() || !transport?.sendFrame) return false;
    if (msgType !== MESH_MSG_TAG_CODE_ANNOUNCE && (!isPeerCrdt2(peerId) || !getConnectedPeers().some((p) => p.nodeId === peerId))) return false;
    const bodyBytes = toBytesOrEmpty(frame?.body);
    if (bodyBytes.byteLength > TC_BODY_MAX) return false;
    const hdr = msgType === MESH_MSG_TAG_CODE_ANNOUNCE ? (buildAnnounceHeader({ allowUnsettled: true }) || frame.header) : frame.header;
    if (utf8Enc.encode(JSON.stringify(hdr || {})).byteLength > TC_JSON_MAX) return false;
    const isBulk = BULK_FRAME_TYPES.has(msgType);
    const wire = await encodeTagCodeFrame({ flags: frame.flags ?? TC_FLAG_FINAL, header: hdr, body: bodyBytes, compress, peerSupportsDeflate: Boolean(isBulk && (typeof compress === "function" || typeof globalThis.CompressionStream === "function")) });
    return isDestroyed() ? false : Boolean(await transport.sendFrame(peerId, msgType, 0, wire, { bulk: isBulk }));
  }
  async function sendAnnounce(peerId = null, { filter = null, allowUnsettled = false } = {}) {
    const hdr = !isDestroyed() && isSyncEnabledRole() ? buildAnnounceHeader({ allowUnsettled }) : null;
    if (!hdr) return false;
    const wire = await encodeTagCodeFrame({ flags: TC_FLAG_FINAL, header: hdr });
    if (isDestroyed()) return false;
    if (peerId) return Boolean(await transport?.sendFrame?.(peerId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, wire, { bulk: false }));
    await sendOrBroadcastWire(MESH_MSG_TAG_CODE_ANNOUNCE, wire, filter); return true;
  }
  return { sendOrBroadcastWire, sendEncodedFrame, sendAnnounce };
}
