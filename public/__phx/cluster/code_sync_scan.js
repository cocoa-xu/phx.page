// ============================================================================
// Guest Manifest Scan Command, Output Parser & POSIX Path Guard
// ============================================================================
// Builds incremental guest workspace manifest scan scripts (with #K sentinel),
// parses stat/sha256 output with mtime/hash cache eviction, and constructs
// POSIX sh symlink-guard scripts for safe guest apply execution.

import { isPlainObject } from "../shared/bytes.js";
import {
  EMPTY_CODE_HASH,
  MAX_SYNC_FILE_BYTES,
  HEX64_RE,
} from "./code_sync_constants.js";
import {
  isSyncablePath,
  compareUtf8Bytes,
  computeCodeHash,
} from "./code_sync_paths.js";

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

export async function scanLocalManifestFromVm(
  vm,
  {
    rescan = true,
    fallbackManifest = [],
    fallbackCodeHash = null,
    fallbackSkippedOversize = [],
    sha256 = null,
    hashBytes = null,
  } = {}
) {
  if (!vm || typeof vm.scanManifest !== "function") {
    return {
      entries: fallbackManifest,
      codeHash: fallbackCodeHash ?? EMPTY_CODE_HASH,
      skippedOversize: fallbackSkippedOversize,
    };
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
  const skippedOversize = Array.isArray(res?.skippedOversize) ? res.skippedOversize : [];
  return { entries, codeHash, skippedOversize };
}
