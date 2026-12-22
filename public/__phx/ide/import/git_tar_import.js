// Public GitHub / GitLab repository spec parser, /__git/ archive fetcher,
// and safe tar.gz extractor with path, size, symlink, and managed SQLite guards.

import { crc32, decompressWithCap, parseTarArchiveEntries } from "./archive_zip.js";
import {
  TAR_IGNORED_DIRS,
  validateRepoOwnerSegment,
  validateRepoNameSegment,
  validateGitLabProjectSegments,
  validateRepoRefString,
  validateRepoSubdirString,
  isLikelyRepoImportInput,
} from "./repro_and_hexdocs.js";

export { isLikelyRepoImportInput };

const utf8Enc = new TextEncoder();

export const MAX_GIT_ARCHIVE_BYTES = 32 * 1024 * 1024; // 32 MiB compressed archive cap
export const MAX_TAR_DECOMPRESSED_BYTES = 48 * 1024 * 1024; // 48 MiB uncompressed stream cap
export const MAX_TAR_SINGLE_FILE_BYTES = 8 * 1024 * 1024; // 8 MiB single file cap
export const MAX_TAR_FILES = 1500;

function buildRepoProjectSlug(provider, projectPath, subdir) {
  const prefix = provider === "gitlab" ? "gl" : "gh";
  const rawParts = [prefix, ...projectPath.split("/")];
  if (subdir) {
    rawParts.push(...subdir.split("/"));
  }
  let slug = rawParts
    .join("_")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^[^a-z]+/, "")
    .replace(/[_-]+$/, "");

  if (!slug) slug = `${prefix}_repo`;
  if (slug.length > 41) {
    const hashInput = utf8Enc.encode(`${provider}/${projectPath}/${subdir || ""}`);
    const hashHex = crc32(hashInput).toString(16).padStart(8, "0");
    const head = slug.slice(0, 32).replace(/[_-]+$/, "") || prefix;
    slug = `${head}_${hashHex}`;
  }
  if (!/^[a-z][a-z0-9_-]{0,40}$/.test(slug)) {
    const hashInput = utf8Enc.encode(`${provider}/${projectPath}/${subdir || ""}`);
    const hashHex = crc32(hashInput).toString(16).padStart(8, "0");
    slug = `${prefix}_${hashHex}`;
  }
  return slug;
}

function splitAtRefSuffix(raw) {
  const atIdx = raw.indexOf("@");
  if (atIdx === -1) return { base: raw, ref: null };
  if (raw.indexOf("@", atIdx + 1) !== -1) {
    throw new Error("Invalid repository specification (multiple @ symbols)");
  }
  const base = raw.slice(0, atIdx);
  const rawRef = raw.slice(atIdx + 1);
  if (!base || !rawRef) {
    throw new Error("Invalid repository specification (empty repository or ref around @)");
  }
  return { base, ref: validateRepoRefString(rawRef) };
}

export function parseRepoImportSpec(rawInput, opts = {}) {
  if (typeof rawInput !== "string") {
    throw new Error("Repository specification must be a string");
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Repository specification is empty");
  }
  if (trimmed.length > 512) {
    throw new Error("Repository specification exceeds maximum length");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    /\s/.test(trimmed) ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    trimmed.includes("%")
  ) {
    throw new Error("Repository specification contains disallowed characters or path traversal");
  }

  let provider = "github";
  let owner = "";
  let repo = "";
  let projectPath = "";
  let parsedRef = null;
  let parsedSubdir = null;

  if (/^http:\/\//i.test(trimmed)) {
    throw new Error("Only https:// repository URLs are supported");
  }

  if (/^https:\/\//i.test(trimmed)) {
    let parsedUrl;
    try {
      parsedUrl = new URL(trimmed);
    } catch {
      throw new Error("Invalid repository URL");
    }
    if (parsedUrl.protocol !== "https:") {
      throw new Error("Only https:// repository URLs are supported");
    }
    if (parsedUrl.username || parsedUrl.password) {
      throw new Error("Repository URL credentials are not allowed");
    }
    if (parsedUrl.port) {
      throw new Error("Custom ports are not allowed in repository URLs");
    }
    if (parsedUrl.search || parsedUrl.hash) {
      throw new Error("Query strings and fragments are not allowed inside the repository URL");
    }
    const host = parsedUrl.hostname.toLowerCase();
    if (host !== "github.com" && host !== "gitlab.com") {
      throw new Error("Only github.com and gitlab.com repositories are supported");
    }
    if (parsedUrl.pathname.includes("@") || parsedUrl.pathname.includes("//")) {
      throw new Error("Invalid repository URL path");
    }
    const cleanPath = parsedUrl.pathname.replace(/^\/+/, "").replace(/\/+$/, "");
    if (!cleanPath) {
      throw new Error("Repository URL is missing owner and repository name");
    }
    const segs = cleanPath.split("/");

    if (host === "github.com") {
      provider = "github";
      if (segs.length < 2) {
        throw new Error("GitHub URL must include owner and repository name");
      }
      owner = validateRepoOwnerSegment(segs[0], "GitHub owner");
      repo = validateRepoNameSegment(segs[1], "GitHub repository");
      projectPath = `${owner}/${repo}`;
      if (segs.length === 2) {
        // default branch
      } else if (segs[2] === "tree" && segs.length >= 4) {
        parsedRef = validateRepoRefString(segs[3]);
        if (segs.length > 4) {
          parsedSubdir = validateRepoSubdirString(segs.slice(4).join("/"));
        }
      } else {
        throw new Error("Unsupported GitHub URL path (use /owner/repo or /owner/repo/tree/branch)");
      }
    } else {
      provider = "gitlab";
      const dashIdx = segs.indexOf("-");
      if (dashIdx === -1) {
        const projSegs = validateGitLabProjectSegments(segs);
        owner = projSegs[0];
        repo = projSegs[projSegs.length - 1];
        projectPath = projSegs.join("/");
      } else {
        const projSegs = validateGitLabProjectSegments(segs.slice(0, dashIdx));
        owner = projSegs[0];
        repo = projSegs[projSegs.length - 1];
        projectPath = projSegs.join("/");
        if (segs[dashIdx + 1] !== "tree" || segs.length < dashIdx + 3) {
          throw new Error("Unsupported GitLab URL path (use /group/repo or /group/repo/-/tree/branch)");
        }
        parsedRef = validateRepoRefString(segs[dashIdx + 2]);
        if (segs.length > dashIdx + 3) {
          parsedSubdir = validateRepoSubdirString(segs.slice(dashIdx + 3).join("/"));
        }
      }
    }
  } else if (/^gitlab:/i.test(trimmed)) {
    provider = "gitlab";
    if (trimmed.includes("?") || trimmed.includes("#")) {
      throw new Error("Query strings and fragments are not allowed in repository specs");
    }
    const body = trimmed.slice("gitlab:".length).replace(/\/+$/, "");
    if (!body || body.startsWith("/") || body.includes("//") || body.includes(":")) {
      throw new Error("Invalid GitLab repository specification");
    }
    const dashTokenIdx = body.indexOf("/-/");
    if (dashTokenIdx !== -1) {
      if (body.includes("@")) {
        throw new Error("Do not combine @ref with /-/tree/ in a GitLab specification");
      }
      const projPart = body.slice(0, dashTokenIdx);
      const tailSegs = body.slice(dashTokenIdx + 3).split("/");
      const projSegs = validateGitLabProjectSegments(projPart.split("/"));
      owner = projSegs[0];
      repo = projSegs[projSegs.length - 1];
      projectPath = projSegs.join("/");
      if (tailSegs[0] !== "tree" || tailSegs.length < 2) {
        throw new Error("Unsupported GitLab path (expected /-/tree/<ref>)");
      }
      parsedRef = validateRepoRefString(tailSegs[1]);
      if (tailSegs.length > 2) {
        parsedSubdir = validateRepoSubdirString(tailSegs.slice(2).join("/"));
      }
    } else {
      const { base, ref } = splitAtRefSuffix(body);
      const projSegs = validateGitLabProjectSegments(base.split("/"));
      owner = projSegs[0];
      repo = projSegs[projSegs.length - 1];
      projectPath = projSegs.join("/");
      parsedRef = ref;
    }
  } else {
    if (trimmed.includes("://") || (trimmed.includes(":") && !/^github:/i.test(trimmed))) {
      throw new Error("Only github.com and gitlab.com repositories are supported");
    }
    if (trimmed.includes("?") || trimmed.includes("#")) {
      throw new Error("Query strings and fragments are not allowed in repository specs");
    }
    const body = /^github:/i.test(trimmed)
      ? trimmed.slice("github:".length).replace(/\/+$/, "")
      : trimmed.replace(/\/+$/, "");
    if (!body || body.startsWith("/") || body.includes("//") || body.includes(":")) {
      throw new Error("Invalid GitHub repository specification");
    }
    provider = "github";
    const { base, ref: atRef } = splitAtRefSuffix(body);
    const segs = base.split("/");
    if (segs.length < 2) {
      throw new Error("Repository must be in owner/repo format");
    }
    owner = validateRepoOwnerSegment(segs[0], "GitHub owner");
    repo = validateRepoNameSegment(segs[1], "GitHub repository");
    projectPath = `${owner}/${repo}`;
    if (segs.length === 2) {
      parsedRef = atRef;
    } else if (segs[2] === "tree" && segs.length >= 4) {
      if (atRef) {
        throw new Error("Do not combine @ref with /tree/ in a repository specification");
      }
      parsedRef = validateRepoRefString(segs[3]);
      if (segs.length > 4) {
        parsedSubdir = validateRepoSubdirString(segs.slice(4).join("/"));
      }
    } else {
      throw new Error("Unsupported repository path (use owner/repo, owner/repo@ref, or owner/repo/tree/ref/subdir)");
    }
  }

  let finalRef = parsedRef;
  if (opts && opts.ref !== undefined && opts.ref !== null && String(opts.ref).trim() !== "") {
    finalRef = validateRepoRefString(String(opts.ref));
  }
  let finalSubdir = parsedSubdir;
  if (opts && opts.subdir !== undefined && opts.subdir !== null && String(opts.subdir).trim() !== "") {
    finalSubdir = validateRepoSubdirString(String(opts.subdir));
  }

  const labelBase = provider === "gitlab" ? `gitlab.com/${projectPath}` : projectPath;
  const displayLabel = `${labelBase}${finalRef ? `@${finalRef}` : ""}${finalSubdir ? ` (${finalSubdir})` : ""}`;

  let canonicalUrl;
  if (provider === "github") {
    if (finalRef && finalSubdir) {
      canonicalUrl = `https://github.com/${owner}/${repo}/tree/${finalRef}/${finalSubdir}`;
    } else if (finalRef) {
      canonicalUrl = `https://github.com/${owner}/${repo}/tree/${finalRef}`;
    } else if (finalSubdir) {
      canonicalUrl = `https://github.com/${owner}/${repo}/tree/HEAD/${finalSubdir}`;
    } else {
      canonicalUrl = `https://github.com/${owner}/${repo}`;
    }
  } else {
    if (finalRef && finalSubdir) {
      canonicalUrl = `https://gitlab.com/${projectPath}/-/tree/${finalRef}/${finalSubdir}`;
    } else if (finalRef) {
      canonicalUrl = `https://gitlab.com/${projectPath}/-/tree/${finalRef}`;
    } else if (finalSubdir) {
      canonicalUrl = `https://gitlab.com/${projectPath}/-/tree/HEAD/${finalSubdir}`;
    } else {
      canonicalUrl = `https://gitlab.com/${projectPath}`;
    }
  }

  const projectSlug = buildRepoProjectSlug(provider, projectPath, finalSubdir);

  return {
    provider,
    owner,
    repo,
    projectPath,
    ref: finalRef,
    subdir: finalSubdir,
    displayLabel,
    canonicalUrl,
    projectSlug,
  };
}

export function buildGitArchiveUrl(spec, gitMirrorBase = "/__git") {
  if (!spec || typeof spec !== "object") {
    throw new Error("Invalid repository spec");
  }
  const base = String(gitMirrorBase || "/__git").trim().replace(/\/+$/, "");
  if (!base) {
    throw new Error("Invalid git mirror base URL");
  }
  const ref = spec.ref ? validateRepoRefString(spec.ref) : null;

  if (spec.provider === "github") {
    const owner = validateRepoOwnerSegment(spec.owner, "GitHub owner");
    const repo = validateRepoNameSegment(spec.repo, "GitHub repository");
    return ref
      ? `${base}/github/${owner}/${repo}/tar.gz/${ref}`
      : `${base}/github/${owner}/${repo}/tar.gz`;
  }

  if (spec.provider === "gitlab") {
    const projSegs = validateGitLabProjectSegments(String(spec.projectPath || "").split("/"));
    const pathPart = projSegs.join("/");
    return ref
      ? `${base}/gitlab/${pathPart}/archive.tar.gz?sha=${encodeURIComponent(ref)}`
      : `${base}/gitlab/${pathPart}/archive.tar.gz`;
  }

  throw new Error("Unsupported git repository provider");
}

export async function fetchGitArchive(
  archiveUrl,
  { maxBytes = MAX_GIT_ARCHIVE_BYTES, signal = null, fetchImpl = fetch } = {}
) {
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_GIT_ARCHIVE_BYTES;
  const init = {
    credentials: "omit",
    redirect: "error",
    ...(signal ? { signal } : {}),
  };
  const res = await fetchImpl(archiveUrl, init);
  if (res.type === "opaque" || res.type === "opaqueredirect") {
    throw new Error("Blocked opaque archive response");
  }
  if (!res.ok) {
    try { await res.body?.cancel?.(); } catch {}
    if (res.status === 404) {
      throw new Error("Repository or ref not found (HTTP 404)");
    }
    throw new Error(`Archive download failed (HTTP ${res.status})`);
  }

  const rawCl = res.headers?.get?.("content-length");
  if (rawCl && /^\d+$/.test(rawCl.trim())) {
    const cl = Number(rawCl.trim());
    if (Number.isSafeInteger(cl) && cl > limit) {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error(`Repository archive exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`);
    }
  }

  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > limit) {
            try { await reader.cancel(); } catch {}
            throw new Error(`Repository archive exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`);
          }
          chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }

  const all = new Uint8Array(await res.arrayBuffer());
  if (all.byteLength > limit) {
    throw new Error(`Repository archive exceeds ${Math.round(limit / (1024 * 1024))} MiB limit`);
  }
  return all;
}

// ---- Safe Path, Size, SQLite & Elixir/Phoenix Tar Extraction ----

function validateRawTarEntryPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    throw new Error("Archive contains an empty file path");
  }
  if (rawPath.length > 512) {
    throw new Error("Archive contains a path exceeding 512 characters");
  }
  if (/[\u0000-\u001f\u007f]/.test(rawPath)) {
    throw new Error("Archive contains NUL or control characters in file path");
  }
  if (rawPath.includes("\\")) {
    throw new Error(`Archive contains forbidden backslash in path (${rawPath})`);
  }
  if (rawPath.startsWith("/")) {
    throw new Error(`Archive contains forbidden absolute path (${rawPath})`);
  }
  if (/^[A-Za-z]:/.test(rawPath)) {
    throw new Error(`Archive contains forbidden drive-prefixed path (${rawPath})`);
  }
  let cleaned = rawPath;
  while (cleaned.startsWith("./")) {
    cleaned = cleaned.slice(2);
  }
  if (!cleaned || cleaned.endsWith("/")) {
    throw new Error(`Archive contains invalid file path (${rawPath})`);
  }
  const segs = cleaned.split("/");
  for (const seg of segs) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error(`Archive contains forbidden path traversal (${rawPath})`);
    }
  }
  return segs;
}

function isManagedSqliteRelPath(segs) {
  if (!segs || segs.length === 0) return false;
  const firstLower = segs[0].toLowerCase();
  const leafLower = segs[segs.length - 1].toLowerCase();
  return (
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(firstLower) ||
    /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(leafLower) ||
    /\.(?:db-wal|db-shm|db-journal)$/.test(leafLower)
  );
}

function isIgnoredArchiveRelPath(segs) {
  if (!segs || segs.length === 0) return true;
  for (const seg of segs) {
    if (TAR_IGNORED_DIRS.has(seg) || seg === ".DS_Store") {
      return true;
    }
  }
  const leaf = segs[segs.length - 1];
  return (
    leaf === ".phx_project.json" ||
    leaf === ".seed_complete" ||
    leaf.includes(".phx_tmp.") ||
    /\.db$/i.test(leaf)
  );
}

function tryDecodeUtf8Strict(bytes, maxLen = 512 * 1024) {
  if (!bytes || bytes.byteLength > maxLen) return null;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    if (bytes[i] === 0) return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function pickSuggestedOpenFile(files) {
  if (!files || files.length === 0) return null;
  const paths = files.map((f) => f.relPath).sort();

  const liveMatches = paths.filter((p) =>
    /^(?:apps\/[^/]+\/)?lib\/[^/]+_web\/live\/[^/]+_live\.ex$/.test(p)
  );
  if (liveMatches.length > 0) {
    const preferred = liveMatches.find((p) => /\/(?:home|page|index)_live\.ex$/.test(p));
    return preferred || liveMatches[0];
  }

  const anyLive = paths.find((p) => /^(?:apps\/[^/]+\/)?lib\/[^/]+_web\/live\/.*\.ex$/.test(p));
  if (anyLive) return anyLive;

  const router = paths.find((p) => /^(?:apps\/[^/]+\/)?lib\/[^/]+_web\/router\.ex$/.test(p));
  if (router) return router;

  if (paths.includes("mix.exs")) return "mix.exs";

  const readme = paths.find((p) => /^readme(?:\.md|\.txt)?$/i.test(p));
  if (readme) return readme;

  for (const f of files) {
    if (tryDecodeUtf8Strict(f.bytes, 256 * 1024) !== null) {
      return f.relPath;
    }
  }
  return files[0].relPath;
}

export async function extractTarGzArchive(gzipBytes, opts = {}) {
  const maxTotalBytes =
    Number.isFinite(opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : Number.isFinite(opts.maxDecompressedBytes) && opts.maxDecompressedBytes > 0
        ? opts.maxDecompressedBytes
        : MAX_TAR_DECOMPRESSED_BYTES;
  const maxFileBytes =
    Number.isFinite(opts.maxFileBytes) && opts.maxFileBytes > 0
      ? opts.maxFileBytes
      : MAX_TAR_SINGLE_FILE_BYTES;
  const maxFiles =
    Number.isFinite(opts.maxFiles) && opts.maxFiles > 0
      ? opts.maxFiles
      : MAX_TAR_FILES;
  const cleanSubdir = opts.subdir ? validateRepoSubdirString(opts.subdir) : null;

  const bytes =
    gzipBytes instanceof Uint8Array
      ? gzipBytes
      : gzipBytes instanceof ArrayBuffer
        ? new Uint8Array(gzipBytes)
        : null;
  if (!bytes || bytes.byteLength < 10 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) {
    throw new Error("Invalid gzip archive");
  }

  const tarBytes = await decompressWithCap(bytes, {
    format: "gzip",
    maxBytes: maxTotalBytes,
    writeChunk: 4096,
    makeLimitError: (cap) => {
      const mb = Math.max(1, Math.round(cap / (1024 * 1024)));
      return new Error(`Archive exceeds ${mb} MiB decompressed size limit`);
    },
  });

  const { rawEntries, skipped: nonRegularSkipped } = parseTarArchiveEntries(tarBytes);
  let skipped = nonRegularSkipped;
  const rawRegularEntries = rawEntries.map((entry) => ({
    segs: validateRawTarEntryPath(entry.path),
    bytes: entry.bytes,
  }));

  let stripTopDir = false;
  if (rawRegularEntries.length > 0) {
    const firstTop = rawRegularEntries[0].segs[0];
    if (rawRegularEntries.every((e) => e.segs.length >= 2 && e.segs[0] === firstTop)) {
      stripTopDir = true;
    }
  }

  const subdirSegs = cleanSubdir ? cleanSubdir.split("/") : null;
  const dedupMap = new Map();
  let matchedSubdirFiles = 0;

  for (const entry of rawRegularEntries) {
    let segs = stripTopDir ? entry.segs.slice(1) : entry.segs;

    if (subdirSegs) {
      if (segs.length <= subdirSegs.length) {
        skipped += 1;
        continue;
      }
      let match = true;
      for (let i = 0; i < subdirSegs.length; i += 1) {
        if (segs[i] !== subdirSegs[i]) {
          match = false;
          break;
        }
      }
      if (!match) {
        skipped += 1;
        continue;
      }
      segs = segs.slice(subdirSegs.length);
      matchedSubdirFiles += 1;
    }

    const relPath = segs.join("/");
    if (segs.some((seg) => TAR_IGNORED_DIRS.has(seg))) {
      skipped += 1;
      continue;
    }
    if (isManagedSqliteRelPath(segs)) {
      throw new Error(`Archive contains forbidden managed SQLite path (${relPath})`);
    }
    if (isIgnoredArchiveRelPath(segs)) {
      skipped += 1;
      continue;
    }
    if (entry.bytes.byteLength > maxFileBytes) {
      const mb = Math.max(1, Math.round(maxFileBytes / (1024 * 1024)));
      throw new Error(`Archive file "${relPath}" exceeds ${mb} MiB per-file limit`);
    }
    if (!dedupMap.has(relPath) && dedupMap.size + 1 > maxFiles) {
      throw new Error(`Archive exceeds maximum of ${maxFiles} files`);
    }
    dedupMap.set(relPath, { relPath, bytes: entry.bytes });
  }

  if (cleanSubdir && matchedSubdirFiles === 0) {
    throw new Error(`Subdirectory "${cleanSubdir}" was not found or contains no files in archive`);
  }

  const files = Array.from(dedupMap.values());
  if (files.length === 0) {
    throw new Error("Archive contains no importable files");
  }

  let totalBytes = 0;
  let hasPhoenixMixDep = false;
  let hasPhoenixLibCode = false;

  for (const f of files) {
    totalBytes += f.bytes.byteLength;
    if (
      !hasPhoenixMixDep &&
      (f.relPath === "mix.exs" || /^apps\/[^/]+\/mix\.exs$/.test(f.relPath))
    ) {
      const mixSrc = tryDecodeUtf8Strict(f.bytes, 512 * 1024);
      if (mixSrc && /:phoenix\b/.test(mixSrc)) {
        hasPhoenixMixDep = true;
      }
    } else if (
      !hasPhoenixLibCode &&
      f.relPath.endsWith(".ex") &&
      (f.relPath.startsWith("lib/") || /^apps\/[^/]+\/lib\//.test(f.relPath))
    ) {
      const src = tryDecodeUtf8Strict(f.bytes, 512 * 1024);
      if (src && (/\bPhoenix\.Endpoint\b/.test(src) || /\buse\s+Phoenix\./.test(src))) {
        hasPhoenixLibCode = true;
      }
    }
  }

  const isElixir = dedupMap.has("mix.exs");
  const isPhoenix = Boolean(isElixir && (hasPhoenixLibCode || hasPhoenixMixDep));
  const suggestedOpenFile = pickSuggestedOpenFile(files);

  return {
    files,
    skipped,
    totalBytes,
    isElixir,
    isPhoenix,
    suggestedOpenFile,
  };
}
