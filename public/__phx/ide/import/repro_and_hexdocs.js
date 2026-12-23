// Single-file PhoenixPlayground .exs builder, #repro= URL hash codec,
// ExDoc v0.40+ HexDocs llms.txt fetcher, and repository URL/segment validators.

import { base64UrlToBytes, bytesToBase64Url } from "../../shared/bytes.js";
import { deflateRawBytes, decompressWithCap } from "./archive_zip.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export const MAX_REPRO_DECOMPRESSED_BYTES = 512 * 1024; // 512 KiB
const MAX_HEXDOCS_BYTES = 128 * 1024; // 128 KiB hard read cap
const SAFE_HEXDOCS_PAGE_RE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/;

const REPO_OWNER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const REPO_SEG_RE = /^[A-Za-z0-9._-]{1,100}$/;
const REPO_REF_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REPO_SUBDIR_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;

export const TAR_IGNORED_DIRS = new Set([
  ".git",
  "_build",
  "deps",
  "node_modules",
  ".elixir_ls",
  ".expert",
  ".opfs_deps",
  ".opfs_build",
  "mnt",
]);

// ---- Single-file PhoenixPlayground .exs export & URL-hash Repro ----

function hasProjectLocalReferences(source) {
  const text = String(source ?? "");
  const withoutHomeLive = text.replace(/\bDemoWeb\.HomeLive\b/g, "");
  return /\buse\s+DemoWeb\b|\bDemoWeb\.[A-Z{]|\bDemo\.[A-Z{]/.test(withoutHomeLive);
}

export function buildPlaygroundExs(liveViewSource) {
  const trimmed = String(liveViewSource ?? "").trim();
  const warningBanner = hasProjectLocalReferences(trimmed)
    ? `# Notice that this export contains only lib/demo_web/live/home_live.ex.\n` +
      `# This LiveView references project-local modules (such as Demo.* or DemoWeb.*).\n` +
      `# Multi-file or Ecto apps need "Download Full Project (.zip)" from the Share menu to run locally.\n\n`
    : "";
  return `${warningBanner}Mix.install([
  {:phoenix_playground, "~> 0.1.9"}
])

${trimmed}

PhoenixPlayground.start(live: DemoWeb.HomeLive)
`;
}

export async function encodeReproHash(filesObj) {
  const raw = utf8Enc.encode(JSON.stringify(filesObj));
  const compressed = await deflateRawBytes(raw);
  return bytesToBase64Url(compressed);
}

export async function decodeReproHash(hashToken, maxBytes = MAX_REPRO_DECOMPRESSED_BYTES) {
  if (typeof hashToken !== "string" || !hashToken) {
    throw new Error("Empty repro hash");
  }
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_REPRO_DECOMPRESSED_BYTES;
  const maxTokenChars = Math.ceil(((limit + 4096) * 4) / 3) + 8;
  if (hashToken.length > maxTokenChars) {
    throw new Error(`Repro token exceeds maximum size (${Math.round(limit / 1024)} KiB limit)`);
  }
  let compressed;
  try {
    compressed = base64UrlToBytes(hashToken, { strictCanonical: false, allowEmpty: false });
  } catch {
    throw new Error("Invalid base64url repro token");
  }
  const raw = await decompressWithCap(compressed, {
    format: "deflate-raw",
    maxBytes: limit,
    writeChunk: 2048,
    makeLimitError: (cap) => new Error(`Repro payload exceeds ${Math.round(cap / 1024)} KiB decompressed limit`),
  });
  const parsed = JSON.parse(utf8Dec.decode(raw));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid repro payload format");
  }
  return parsed;
}

// ---- ExDoc v0.40+ HexDocs llms.txt fetcher ----

export async function fetchHexDocsLlmsTxt(pkgName, page = "", { signal } = {}) {
  const cleanPkg = String(pkgName || "").trim().toLowerCase();
  if (!/^[a-z0-9_]+$/.test(cleanPkg)) {
    throw new Error("Invalid Hex package name");
  }

  const rawPage = String(page ?? "").trim();
  let suffix = "llms.txt";
  if (rawPage) {
    if (/[\0\\?#]/.test(rawPage) || rawPage.startsWith("//")) {
      throw new Error("Invalid HexDocs page path");
    }
    const stripped = rawPage.replace(/^\/+/, "");
    if (!stripped || !SAFE_HEXDOCS_PAGE_RE.test(stripped)) {
      throw new Error("Invalid HexDocs page path");
    }
    const segments = stripped.split("/");
    if (segments.some((seg) => seg === "." || seg === ".." || seg.includes(".."))) {
      throw new Error("Invalid HexDocs page path");
    }
    suffix = stripped.endsWith(".md") || stripped === "llms.txt" ? stripped : `${stripped}.md`;
  }

  // HexDocs serves per-package subdomains directly with CORS headers (hexdocs.pm/<pkg> 301s without CORS)
  const subdomain = cleanPkg.replace(/_/g, "-");
  const expectedOrigin = `https://${subdomain}.hexdocs.pm`;
  const url = `${expectedOrigin}/${suffix}`;
  const res = await fetch(url, { credentials: "omit", redirect: "follow", ...(signal ? { signal } : {}) });
  if (res.type === "opaque" || res.type === "opaqueredirect") {
    throw new Error("Blocked opaque HexDocs response");
  }
  if (res.redirected && !res.url) {
    try { await res.body?.cancel(); } catch {}
    throw new Error("Blocked HexDocs redirect with empty final URL");
  }
  const finalUrl = res.url || url;
  let finalOrigin = "";
  try {
    finalOrigin = new URL(finalUrl).origin;
  } catch {
    try { await res.body?.cancel(); } catch {}
    throw new Error("Invalid HexDocs response URL");
  }
  if (finalOrigin !== expectedOrigin && finalOrigin !== "https://hexdocs.pm") {
    try { await res.body?.cancel(); } catch {}
    throw new Error(`Blocked HexDocs redirect to disallowed origin (${finalOrigin})`);
  }
  if (!res.ok) {
    try { await res.body?.cancel(); } catch {}
    throw new Error(`HexDocs ${url} returned HTTP ${res.status}`);
  }

  let buf;
  let truncated = false;
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          if (total + value.byteLength > MAX_HEXDOCS_BYTES) {
            const remaining = MAX_HEXDOCS_BYTES - total;
            if (remaining > 0) {
              chunks.push(value.subarray(0, remaining));
              total += remaining;
            }
            truncated = true;
            try { await reader.cancel(); } catch {}
            break;
          }
          chunks.push(value);
          total += value.byteLength;
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    buf = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      buf.set(c, off);
      off += c.byteLength;
    }
  } else {
    const all = new Uint8Array(await res.arrayBuffer());
    if (all.byteLength > MAX_HEXDOCS_BYTES) {
      buf = all.subarray(0, MAX_HEXDOCS_BYTES);
      truncated = true;
    } else {
      buf = all;
    }
  }

  const text = utf8Dec.decode(buf);
  return { url: res.url || url, length: text.length, truncated, content: text.slice(0, 12000) };
}

// ---- Repository URL & Segment Validators ----

export function validateRepoOwnerSegment(owner, label = "repository owner") {
  if (typeof owner !== "string" || !REPO_OWNER_RE.test(owner) || owner.includes("..")) {
    throw new Error(`Invalid ${label} (${String(owner || "")})`);
  }
  return owner;
}

export function validateRepoNameSegment(rawRepo, label = "repository name") {
  if (typeof rawRepo !== "string" || !rawRepo) {
    throw new Error(`Invalid ${label}`);
  }
  const stripped = rawRepo.endsWith(".git") ? rawRepo.slice(0, -4) : rawRepo;
  if (
    !stripped ||
    !REPO_SEG_RE.test(stripped) ||
    stripped === "." ||
    stripped === ".." ||
    stripped.includes("..") ||
    stripped.startsWith("-")
  ) {
    throw new Error(`Invalid ${label} (${rawRepo})`);
  }
  return stripped;
}

export function validateGitLabProjectSegments(segments) {
  if (!Array.isArray(segments) || segments.length < 2 || segments.length > 10) {
    throw new Error("GitLab repository path must include namespace and project name");
  }
  const out = [];
  for (let i = 0; i < segments.length; i += 1) {
    let seg = segments[i];
    if (i === segments.length - 1 && seg.endsWith(".git")) {
      seg = seg.slice(0, -4);
    }
    if (
      !seg ||
      !REPO_SEG_RE.test(seg) ||
      seg === "." ||
      seg === ".." ||
      seg.includes("..") ||
      seg.startsWith(".") ||
      seg.startsWith("-")
    ) {
      throw new Error(`Invalid GitLab project path segment (${segments[i]})`);
    }
    out.push(seg);
  }
  return out;
}

export function validateRepoRefString(rawRef) {
  const ref = String(rawRef ?? "").trim();
  if (!ref || ref.length > 200) {
    throw new Error("Invalid git ref");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(ref) ||
    /\s/.test(ref) ||
    ref.startsWith("/") ||
    ref.endsWith("/") ||
    ref.startsWith("-") ||
    ref.includes("//") ||
    ref.includes("..") ||
    ref.includes("\\") ||
    ref.includes("?") ||
    ref.includes("#") ||
    ref.includes("@") ||
    ref.includes("%") ||
    ref.includes(":")
  ) {
    throw new Error(`Invalid git ref (${ref})`);
  }
  const segs = ref.split("/");
  if (segs.length === 0 || segs.length > 10) {
    throw new Error(`Invalid git ref (${ref})`);
  }
  for (const seg of segs) {
    if (!seg || seg === "." || seg === ".." || !REPO_REF_SEG_RE.test(seg) || seg.includes("..")) {
      throw new Error(`Invalid git ref segment (${seg})`);
    }
  }
  return ref;
}

export function validateRepoSubdirString(rawSubdir) {
  const trimmed = String(rawSubdir ?? "").trim();
  if (!trimmed) return null;
  if (trimmed.length > 256) {
    throw new Error("Subdirectory path exceeds maximum length");
  }
  if (
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    /\s/.test(trimmed) ||
    trimmed.startsWith("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("@") ||
    trimmed.includes("%") ||
    /^[A-Za-z]:/.test(trimmed)
  ) {
    throw new Error(`Invalid subdirectory path (${trimmed})`);
  }
  const noTrailing = trimmed.replace(/\/+$/, "");
  if (!noTrailing) return null;
  const segs = noTrailing.split("/");
  if (segs.length > 20) {
    throw new Error("Subdirectory path is too deeply nested");
  }
  for (const seg of segs) {
    if (
      !seg ||
      seg === "." ||
      seg === ".." ||
      !REPO_SUBDIR_SEG_RE.test(seg) ||
      seg.includes("..") ||
      TAR_IGNORED_DIRS.has(seg) ||
      seg === ".DS_Store"
    ) {
      throw new Error(`Invalid subdirectory segment (${seg})`);
    }
  }
  return segs.join("/");
}

export function isLikelyRepoImportInput(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) return false;
  if (/^(?:gitlab|github):/i.test(trimmed)) return true;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const host = u.hostname.toLowerCase();
      if (host !== "github.com" && host !== "gitlab.com") return false;
      if (/(?:\/raw\/|\/-\/raw\/).*\.exs$/i.test(u.pathname)) return false;
      return true;
    } catch {
      return false;
    }
  }
  if (trimmed.includes("://")) return false;
  return true;
}
