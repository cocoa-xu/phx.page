// ============================================================================
// Zero-Lock-In Import / Export ("Graduate to Local / Fly.io") +
// PhoenixPlayground Single-File .exs Repro + ExDoc llms.txt Fetcher
// ============================================================================

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

// ---- Minimal zero-dependency ZIP archive writer (STORE method) ----
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function sanitizeZipEntryName(rawName) {
  if (typeof rawName !== "string") {
    throw new Error("Invalid ZIP entry path");
  }
  if (rawName.includes("\0")) {
    throw new Error("Invalid ZIP entry path: NUL byte not allowed");
  }
  if (rawName.includes("\\")) {
    throw new Error(`Invalid ZIP entry path: backslash not allowed (${rawName})`);
  }
  const stripped = rawName.replace(/^\/+/, "");
  if (!stripped) {
    throw new Error("Invalid ZIP entry path: empty path");
  }
  const cleanSegments = [];
  for (const seg of stripped.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      throw new Error(`Invalid ZIP entry path: traversal segment not allowed (${rawName})`);
    }
    cleanSegments.push(seg);
  }
  if (cleanSegments.length === 0) {
    throw new Error("Invalid ZIP entry path: empty path");
  }
  return cleanSegments.join("/");
}

function currentDosDateTime(date = new Date()) {
  const year = Math.max(1980, Math.min(2107, date.getFullYear()));
  const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  return { dosTime: dosTime & 0xffff, dosDate: dosDate & 0xffff };
}

export function createZipBlob(files) {
  // files: Array<{ name: string, content: string | Uint8Array }>
  const localChunks = [];
  const centralChunks = [];
  const { dosTime, dosDate } = currentDosDateTime();
  let offset = 0;

  for (const f of files) {
    const safeName = sanitizeZipEntryName(f?.name);
    const nameBytes = utf8Enc.encode(safeName);
    if (nameBytes.length > 0xffff) {
      throw new Error("Invalid ZIP entry path: filename exceeds 65535 bytes");
    }
    const data = f.content instanceof Uint8Array ? f.content : utf8Enc.encode(String(f.content ?? ""));
    const crc = crc32(data);

    const lh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag (bit 11)
    lv.setUint16(8, 0, true); // STORE
    lv.setUint16(10, dosTime, true);
    lv.setUint16(12, dosDate, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lh.set(nameBytes, 30);

    const ch = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true); // UTF-8 filename flag (bit 11)
    cv.setUint16(12, dosTime, true);
    cv.setUint16(14, dosDate, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    ch.set(nameBytes, 46);

    localChunks.push(lh, data);
    centralChunks.push(ch);
    offset += lh.length + data.length;
  }

  let centralSize = 0;
  for (const c of centralChunks) centralSize += c.length;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);

  return new Blob([...localChunks, ...centralChunks, eocd], { type: "application/zip" });
}

export function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ---- Production Graduate Files (Local Dev + Fly.io `fly launch` Ready) ----
// Intentionally omits Dockerfile and fly.toml so `fly launch` runs Phoenix's
// official release scanner cleanly without conflicting defaults.
export const GRADUATE_PROD_EXS = `import Config

# Static assets in priv/static/assets/ are served directly without a digest manifest.
# TLS termination and HTTPS redirects are handled at the edge proxy (e.g. Fly.io).
# If you add \`mix phx.digest\`, set \`cache_static_manifest: "priv/static/cache_manifest.json"\`
# on DemoWeb.Endpoint here.

# Do not print debug messages in production
config :logger, level: :info

# Runtime production configuration, including reading
# of environment variables, is done on config/runtime.exs.
`;

export const GRADUATE_RUNTIME_EXS = `import Config

# config/runtime.exs is executed for all environments, including
# during releases. It is executed after compilation and before the
# system starts, so it is typically used to load production configuration
# and secrets from environment variables or elsewhere.

if System.get_env("PHX_SERVER") do
  config :demo, DemoWeb.Endpoint, server: true
end

if config_env() == :prod do
  database_path =
    case System.get_env("DATABASE_PATH") do
      val when is_binary(val) and val != "" ->
        val

      _ ->
        if File.dir?("/data"), do: "/data/demo.db", else: Path.expand("demo_prod.db")
    end

  config :demo, Demo.Repo,
    database: database_path,
    pool_size: String.to_integer(System.get_env("POOL_SIZE") || "5")

  secret_key_base =
    System.get_env("SECRET_KEY_BASE") ||
      raise """
      environment variable SECRET_KEY_BASE is missing.
      You can generate one by calling: mix phx.gen.secret
      """

  phx_host =
    case System.get_env("PHX_HOST") do
      val when is_binary(val) -> String.trim(val)
      _ -> ""
    end

  host = if phx_host != "", do: phx_host, else: "example.com"
  port = String.to_integer(System.get_env("PORT") || "8080")

  config :demo, :dns_cluster_query, System.get_env("DNS_CLUSTER_QUERY")

  endpoint_config = [
    url: [host: host, port: 443, scheme: "https"],
    http: [
      # Enable IPv6 and bind on all interfaces (required for Fly.io private networking).
      # Set it to {0, 0, 0, 0, 0, 0, 0, 1} for local network only access.
      ip: {0, 0, 0, 0, 0, 0, 0, 0},
      port: port
    ],
    secret_key_base: secret_key_base
  ]

  endpoint_config =
    if phx_host != "" do
      Keyword.put(endpoint_config, :check_origin, [
        "https://#{phx_host}",
        "http://#{phx_host}:#{port}"
      ])
    else
      endpoint_config
    end

  config :demo, DemoWeb.Endpoint, endpoint_config
end
`;

export const GRADUATE_RELEASE_EX = `defmodule Demo.Release do
  @moduledoc """
  Used for executing DB release tasks when run in production without Mix
  installed.
  """
  @app :demo

  def migrate do
    load_app()

    for repo <- repos() do
      {:ok, _, _} = Ecto.Migrator.with_repo(repo, &Ecto.Migrator.run(&1, :up, all: true))
    end
  end

  def rollback(repo, version) do
    load_app()
    {:ok, _, _} = Ecto.Migrator.with_repo(repo, &Ecto.Migrator.run(&1, :down, to: version))
  end

  defp repos do
    Application.fetch_env!(@app, :ecto_repos)
  end

  defp load_app do
    # Many platforms require SSL when connecting to the database
    Application.ensure_all_started(:ssl)
    Application.ensure_loaded(@app)
  end
end
`;

export const GRADUATE_README = `# Exported from phx.page

A standard, standalone Phoenix 1.8 Mix project exported from [phx.page](https://phx.page).

## Local Development

\`\`\`bash
mix setup
mix phx.server
\`\`\`

- **App:** http://localhost:4000
- **LiveDebugger:** http://localhost:4007
- **Tidewave MCP:** http://localhost:4000/tidewave/mcp
  - Claude Code: \`claude mcp add --transport http tidewave http://localhost:4000/tidewave/mcp\`
  - Tidewave IDE: https://tidewave.ai

## Deploy to Production on Fly.io

Install \`flyctl\` if needed (\`curl -L https://fly.io/install.sh | sh\`), then run:

\`\`\`bash
fly launch
\`\`\`

This export includes \`config/prod.exs\`, \`config/runtime.exs\`, \`lib/demo/release.ex\`, and \`priv/static/\` assets, and intentionally omits a pre-baked \`Dockerfile\` and \`fly.toml\` so \`fly launch\` runs Phoenix's official release scanner cleanly.

For SQLite persistence on Fly.io, attach a Fly Volume and set \`DATABASE_PATH\` (for example \`/data/demo.db\`). See the [Fly.io Phoenix guide](https://docs.fly.io/elixir/getting-started) for details.
`;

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

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64u) {
  if (typeof b64u !== "string" || !/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error("Invalid base64url repro token");
  }
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64u.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const MAX_REPRO_DECOMPRESSED_BYTES = 512 * 1024; // 512 KiB

export async function encodeReproHash(filesObj) {
  const raw = utf8Enc.encode(JSON.stringify(filesObj));
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  let writeErr = null;
  const writePromise = (async () => {
    try {
      await writer.write(raw);
      await writer.close();
    } catch (e) {
      writeErr = e;
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  })();
  const compressedBuf = await new Response(cs.readable).arrayBuffer();
  await writePromise;
  if (writeErr) throw writeErr;
  return bytesToBase64Url(new Uint8Array(compressedBuf));
}

export async function decodeReproHash(hashToken, maxBytes = MAX_REPRO_DECOMPRESSED_BYTES) {
  if (typeof hashToken !== "string" || !hashToken) {
    throw new Error("Empty repro hash");
  }
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_REPRO_DECOMPRESSED_BYTES;
  const maxTokenChars = Math.ceil((limit + 4096) * 4 / 3) + 8;
  if (hashToken.length > maxTokenChars) {
    throw new Error(`Repro token exceeds maximum size (${Math.round(limit / 1024)} KiB limit)`);
  }
  const compressed = base64UrlToBytes(hashToken);
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const WRITE_CHUNK = 2048;
  let aborted = false;
  let writeErr = null;
  const writePromise = (async () => {
    try {
      for (let off = 0; off < compressed.byteLength; off += WRITE_CHUNK) {
        if (aborted) return;
        const end = Math.min(off + WRITE_CHUNK, compressed.byteLength);
        await writer.write(compressed.subarray(off, end));
      }
      if (!aborted) {
        await writer.close();
      }
    } catch (e) {
      if (!aborted) writeErr = e;
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  })();

  const chunks = [];
  let total = 0;
  let readErr = null;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > limit) {
          aborted = true;
          const capErr = new Error(`Repro payload exceeds ${Math.round(limit / 1024)} KiB decompressed limit`);
          try { await reader.cancel(capErr); } catch {}
          try { await writer.abort(capErr); } catch {}
          throw capErr;
        }
        chunks.push(value);
      }
    }
  } catch (e) {
    aborted = true;
    readErr = e;
    try { await writer.abort(e); } catch {}
    throw e;
  } finally {
    try { reader.releaseLock(); } catch {}
    await writePromise;
  }

  if (!readErr && writeErr) {
    throw writeErr;
  }

  const raw = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    raw.set(c, off);
    off += c.byteLength;
  }
  const parsed = JSON.parse(utf8Dec.decode(raw));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid repro payload format");
  }
  return parsed;
}

// ---- ExDoc v0.40+ HexDocs llms.txt fetcher ----
const MAX_HEXDOCS_BYTES = 128 * 1024; // 128 KiB hard read cap
const SAFE_HEXDOCS_PAGE_RE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/;

export async function fetchHexDocsLlmsTxt(pkgName, page = "") {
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

  const url = `https://hexdocs.pm/${cleanPkg}/${suffix}`;
  const res = await fetch(url, { credentials: "omit", redirect: "follow" });
  if (res.type === "opaque" || res.type === "opaqueredirect") {
    throw new Error("Blocked opaque HexDocs response");
  }
  if (res.url) {
    let finalOrigin = "";
    try {
      finalOrigin = new URL(res.url).origin;
    } catch {
      try { await res.body?.cancel(); } catch {}
      throw new Error("Invalid HexDocs response URL");
    }
    if (finalOrigin !== "https://hexdocs.pm") {
      try { await res.body?.cancel(); } catch {}
      throw new Error(`Blocked HexDocs redirect to disallowed origin: ${finalOrigin}`);
    }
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

// ============================================================================
// Public GitHub / GitLab Repository Spec Parser, Archive Fetcher & Safe tar.gz Extractor
// ============================================================================

export const MAX_GIT_ARCHIVE_BYTES = 32 * 1024 * 1024; // 32 MiB compressed archive cap
export const MAX_TAR_DECOMPRESSED_BYTES = 48 * 1024 * 1024; // 48 MiB uncompressed stream cap
export const MAX_TAR_SINGLE_FILE_BYTES = 8 * 1024 * 1024; // 8 MiB single file cap
export const MAX_TAR_FILES = 1500;

const REPO_OWNER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const REPO_SEG_RE = /^[A-Za-z0-9._-]{1,100}$/;
const REPO_REF_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REPO_SUBDIR_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;

const TAR_IGNORED_DIRS = new Set([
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

function validateRepoOwnerSegment(owner, label = "repository owner") {
  if (typeof owner !== "string" || !REPO_OWNER_RE.test(owner) || owner.includes("..")) {
    throw new Error(`Invalid ${label} (${String(owner || "")})`);
  }
  return owner;
}

function validateRepoNameSegment(rawRepo, label = "repository name") {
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

function validateGitLabProjectSegments(segments) {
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

function validateRepoRefString(rawRef) {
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

function validateRepoSubdirString(rawSubdir) {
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

export function isLikelyRepoImportInput(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) return false;
  if (/^(?:gitlab|github):/i.test(trimmed)) return true;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const host = u.hostname.toLowerCase();
      if (host !== "github.com" && host !== "gitlab.com") return false;
      // Treat raw .exs blob/raw downloads as single-file .exs only if explicitly /raw/ ending in .exs
      if (/(?:\/raw\/|\/-\/raw\/).*\.exs$/i.test(u.pathname)) return false;
      return true;
    } catch {
      return false;
    }
  }
  if (trimmed.includes("://")) return false;
  return true;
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

// ---- Safe Streaming Gzip Decompressor + POSIX USTAR / PAX / GNU LongName Tar Extractor ----

async function gunzipWithCap(gzipBytes, maxTotalBytes) {
  const bytes =
    gzipBytes instanceof Uint8Array
      ? gzipBytes
      : gzipBytes instanceof ArrayBuffer
        ? new Uint8Array(gzipBytes)
        : null;
  if (!bytes || bytes.byteLength < 10 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) {
    throw new Error("Invalid gzip archive");
  }

  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const WRITE_CHUNK = 4096;
  let aborted = false;
  let writeErr = null;

  const writePromise = (async () => {
    try {
      for (let off = 0; off < bytes.byteLength; off += WRITE_CHUNK) {
        if (aborted) return;
        const end = Math.min(off + WRITE_CHUNK, bytes.byteLength);
        await writer.write(bytes.subarray(off, end));
      }
      if (!aborted) {
        await writer.close();
      }
    } catch (e) {
      if (!aborted) writeErr = e;
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  })();

  const chunks = [];
  let total = 0;
  let readErr = null;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxTotalBytes) {
          aborted = true;
          const mb = Math.max(1, Math.round(maxTotalBytes / (1024 * 1024)));
          const capErr = new Error(`Archive exceeds ${mb} MiB decompressed size limit`);
          try { await reader.cancel(capErr); } catch {}
          try { await writer.abort(capErr); } catch {}
          throw capErr;
        }
        chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
      }
    }
  } catch (e) {
    aborted = true;
    readErr = e;
    try { await writer.abort(e); } catch {}
    throw e;
  } finally {
    try { reader.releaseLock(); } catch {}
    await writePromise;
  }

  if (!readErr && writeErr) {
    throw writeErr;
  }

  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function isAllZeroBlock(buf, offset) {
  const end = offset + 512;
  for (let i = offset; i < end; i += 1) {
    if (buf[i] !== 0) return false;
  }
  return true;
}

function readTarString(buf, start, length) {
  let end = start;
  const max = start + length;
  while (end < max && buf[end] !== 0) end += 1;
  return utf8Dec.decode(buf.subarray(start, end));
}

function parseTarOctalOrBase256(buf, start, length) {
  const first = buf[start];
  // GNU / POSIX base-256 binary encoding when MSB is set
  if ((first & 0x80) !== 0) {
    const negative = (first & 0x40) !== 0;
    if (negative) {
      throw new Error("Invalid negative tar entry size");
    }
    let val = first & 0x3f;
    for (let i = start + 1; i < start + length; i += 1) {
      val = val * 256 + buf[i];
      if (!Number.isSafeInteger(val)) {
        throw new Error("Tar entry size overflow");
      }
    }
    return val;
  }
  const str = readTarString(buf, start, length).trim();
  if (!str) return 0;
  if (!/^[0-7]+$/.test(str)) {
    throw new Error(`Invalid tar octal field (${str})`);
  }
  const parsed = parseInt(str, 8);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error("Invalid tar numeric value");
  }
  return parsed;
}

function verifyTarHeaderChecksum(buf, offset) {
  const stored = parseTarOctalOrBase256(buf, offset + 148, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i += 1) {
    const b = i >= 148 && i < 156 ? 0x20 : buf[offset + i];
    unsignedSum += b;
    signedSum += b < 128 ? b : b - 256;
  }
  if (stored !== unsignedSum && stored !== signedSum) {
    throw new Error("Corrupt tar archive header checksum");
  }
}

function parsePaxRecords(bytes) {
  const out = {};
  let pos = 0;
  while (pos < bytes.byteLength) {
    let sp = pos;
    while (sp < bytes.byteLength && bytes[sp] !== 0x20) sp += 1;
    if (sp === pos || sp >= bytes.byteLength) break;
    const lenStr = utf8Dec.decode(bytes.subarray(pos, sp));
    if (!/^\d+$/.test(lenStr)) break;
    const recLen = Number(lenStr);
    if (!Number.isSafeInteger(recLen) || recLen <= sp - pos + 1 || pos + recLen > bytes.byteLength) {
      break;
    }
    let recEnd = pos + recLen;
    if (recEnd > sp + 1 && bytes[recEnd - 1] === 0x0a) {
      recEnd -= 1;
    }
    const kv = utf8Dec.decode(bytes.subarray(sp + 1, recEnd));
    const eq = kv.indexOf("=");
    if (eq > 0) {
      out[kv.slice(0, eq)] = kv.slice(eq + 1);
    }
    pos += recLen;
  }
  return out;
}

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
  // Allow single standard tar leading "./" prefix (e.g. "./repo-main/mix.exs")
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
  if (
    leaf === ".phx_project.json" ||
    leaf === ".seed_complete" ||
    leaf.includes(".phx_tmp.") ||
    /\.db$/i.test(leaf)
  ) {
    return true;
  }
  return false;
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

  const tarBytes = await gunzipWithCap(gzipBytes, maxTotalBytes);
  if (tarBytes.byteLength < 512) {
    throw new Error("Truncated or empty tar archive");
  }

  const rawRegularEntries = [];
  let skipped = 0;
  let paxGlobal = null;
  let paxNext = null;
  let gnuLongName = null;

  let offset = 0;
  while (offset + 512 <= tarBytes.byteLength) {
    if (isAllZeroBlock(tarBytes, offset)) {
      break;
    }
    verifyTarHeaderChecksum(tarBytes, offset);

    const nameField = readTarString(tarBytes, offset, 100);
    const headerSize = parseTarOctalOrBase256(tarBytes, offset + 124, 12);
    const typeByte = tarBytes[offset + 156];
    const typeflag = typeByte === 0 ? "\0" : String.fromCharCode(typeByte);
    const magic = readTarString(tarBytes, offset + 257, 6);
    const prefixField =
      magic === "ustar" || magic === "ustar "
        ? readTarString(tarBytes, offset + 345, 155)
        : "";

    let entrySize = headerSize;
    if (typeflag !== "x" && typeflag !== "g" && typeflag !== "L" && typeflag !== "K") {
      const paxSizeStr = paxNext?.size ?? paxGlobal?.size;
      if (paxSizeStr !== undefined) {
        if (!/^\d+$/.test(paxSizeStr)) {
          throw new Error("Invalid PAX size record");
        }
        const parsedPaxSize = Number(paxSizeStr);
        if (!Number.isSafeInteger(parsedPaxSize) || parsedPaxSize < 0) {
          throw new Error("Invalid PAX size value");
        }
        entrySize = parsedPaxSize;
      }
    }

    const dataStart = offset + 512;
    const dataEnd = dataStart + entrySize;
    if (dataEnd > tarBytes.byteLength) {
      throw new Error("Truncated tar archive entry");
    }
    const paddedBlocks = Math.ceil(entrySize / 512) * 512;
    const nextOffset = dataStart + paddedBlocks;

    if (typeflag === "g") {
      paxGlobal = { ...(paxGlobal || {}), ...parsePaxRecords(tarBytes.subarray(dataStart, dataEnd)) };
      offset = nextOffset;
      continue;
    }
    if (typeflag === "x") {
      paxNext = { ...(paxNext || {}), ...parsePaxRecords(tarBytes.subarray(dataStart, dataEnd)) };
      offset = nextOffset;
      continue;
    }
    if (typeflag === "L") {
      const rawLong = utf8Dec.decode(tarBytes.subarray(dataStart, dataEnd)).replace(/\0+$/, "");
      gnuLongName = rawLong;
      offset = nextOffset;
      continue;
    }
    if (typeflag === "K") {
      // GNU LongLink target, not needed because symlinks/hardlinks are skipped
      offset = nextOffset;
      continue;
    }

    const ustarPath = prefixField ? `${prefixField}/${nameField}` : nameField;
    const effectivePath =
      paxNext && typeof paxNext.path === "string"
        ? paxNext.path
        : gnuLongName !== null
          ? gnuLongName
          : ustarPath;
    paxNext = null;
    gnuLongName = null;

    const isRegularFile = typeflag === "0" || typeflag === "\0" || typeflag === "";
    if (!isRegularFile) {
      // Silently count and skip directories ("5"), symlinks ("2"), hardlinks ("1"), FIFOs, devices
      skipped += 1;
      offset = nextOffset;
      continue;
    }

    const segs = validateRawTarEntryPath(effectivePath);
    const fileBytes = tarBytes.slice(dataStart, dataEnd);
    rawRegularEntries.push({ segs, bytes: fileBytes });
    offset = nextOffset;
  }

  // Strip common single top-level archive folder (e.g. "phoenix-main/")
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
    // Check ignored directories first (e.g. .git/, _build/, deps/, mnt/)
    if (segs.some((seg) => TAR_IGNORED_DIRS.has(seg))) {
      skipped += 1;
      continue;
    }
    // Managed SQLite live DB & sidecar paths MUST always be rejected (not merely skipped)
    if (isManagedSqliteRelPath(segs)) {
      throw new Error(`Archive contains forbidden managed SQLite path (${relPath})`);
    }
    // Skip workspace metadata files (.DS_Store, .phx_project.json, .seed_complete, *.phx_tmp.*) and non-managed *.db files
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
