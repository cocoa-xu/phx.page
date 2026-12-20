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
export function buildPlaygroundExs(liveViewSource) {
  return `Mix.install([
  {:phoenix_playground, "~> 0.1.9"}
])

${liveViewSource.trim()}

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
