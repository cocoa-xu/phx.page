// Zero-dependency ZIP writer (STORE), graduate project templates, streaming
// deflate/inflate helpers with strict byte caps, and POSIX USTAR / PAX / GNU
// LongName tar archive parser.

import { triggerBlobDownload } from "../../shared/clipboard_download.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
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
  return triggerBlobDownload(blob, filename);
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

// ---- Streaming Deflate / Inflate & Gzip Helpers with Strict Output Caps ----

export async function deflateRawBytes(rawBytes) {
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  let writeErr = null;
  const writePromise = (async () => {
    try {
      await writer.write(rawBytes);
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
  return new Uint8Array(compressedBuf);
}

export async function decompressWithCap(
  compressedBytes,
  { format, maxBytes, writeChunk = 4096, makeLimitError }
) {
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  let aborted = false;
  let writeErr = null;
  const writePromise = (async () => {
    try {
      for (let off = 0; off < compressedBytes.byteLength; off += writeChunk) {
        if (aborted) return;
        const end = Math.min(off + writeChunk, compressedBytes.byteLength);
        await writer.write(compressedBytes.subarray(off, end));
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
        if (total > maxBytes) {
          aborted = true;
          const capErr = makeLimitError(maxBytes);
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

// ---- POSIX USTAR / PAX / GNU LongName Tar Binary Parser ----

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

export function parseTarArchiveEntries(tarBytes) {
  if (tarBytes.byteLength < 512) {
    throw new Error("Truncated or empty tar archive");
  }

  const rawEntries = [];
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
      gnuLongName = utf8Dec.decode(tarBytes.subarray(dataStart, dataEnd)).replace(/\0+$/, "");
      offset = nextOffset;
      continue;
    }
    if (typeflag === "K") {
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

    rawEntries.push({
      path: effectivePath,
      bytes: tarBytes.slice(dataStart, dataEnd),
    });
    offset = nextOffset;
  }

  return { rawEntries, skipped };
}
