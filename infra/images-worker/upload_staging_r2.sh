#!/usr/bin/env bash
set -euo pipefail

# Upload phx.page staging EROFS images, pre-patched Wasm kernels, preboot
# snapshots, and rewritten staging/manifest.json to Cloudflare R2.
#
# Usage:
#   ./upload_staging_r2.sh [--dry-run] [--skip-erofs] [--bucket phx-page-images] \
#     [--base-url https://images-staging.phx.page] [--prefix staging] \
#     [--dist-dir <path>] [--distros-dir <path>] [--manifest-out <path>]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

DIST_DIR="${DIST_DIR:-${REPO_ROOT}/dist}"
DISTROS_DIR="${DISTROS_DIR:-${REPO_ROOT}/distros}"
BUCKET="${BUCKET:-phx-page-images}"
BASE_URL="${BASE_URL:-https://images-staging.phx.page}"
PREFIX="${PREFIX:-staging}"
DRY_RUN=0
SKIP_EROFS=0
MANIFEST_OUT=""

usage() {
  cat <<'EOF'
Usage: ./upload_staging_r2.sh [options]

Options:
  --dry-run               Validate files, generate staging/manifest.json, and print wrangler commands without uploading
  --skip-erofs            Skip uploading the 5 large .erofs images (still uploads wasm, snapshots, and manifest.json)
  --bucket <name>         Target R2 bucket (default: phx-page-images)
  --base-url <url>        Public base URL for images worker (default: https://images-staging.phx.page)
  --prefix <prefix>       R2 key prefix (default: staging)
  --dist-dir <dir>        Path to dist directory (default: ../../dist)
  --distros-dir <dir>     Path to base debian/runtime EROFS distros (default: ../../distros)
  --manifest-out <file>   Optional path to also save the generated staging/manifest.json locally
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --skip-erofs)
      SKIP_EROFS=1
      shift
      ;;
    --bucket)
      BUCKET="${2:?Missing value for --bucket}"
      shift 2
      ;;
    --base-url)
      BASE_URL="${2:?Missing value for --base-url}"
      shift 2
      ;;
    --prefix)
      PREFIX="${2:?Missing value for --prefix}"
      shift 2
      ;;
    --dist-dir)
      DIST_DIR="${2:?Missing value for --dist-dir}"
      shift 2
      ;;
    --distros-dir)
      DISTROS_DIR="${2:?Missing value for --distros-dir}"
      shift 2
      ;;
    --manifest-out)
      MANIFEST_OUT="${2:?Missing value for --manifest-out}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

BASE_URL="${BASE_URL%/}"
PREFIX="${PREFIX#/}"
PREFIX="${PREFIX%/}"

# Fail-closed staging safety guardrails: NEVER allow touching prod bucket or non-staging prefixes.
if [[ "${BUCKET}" != "phx-page-images" ]]; then
  echo "Error: Refusing to upload to bucket '${BUCKET}'. Strictly locked to BUCKET='phx-page-images'." >&2
  exit 1
fi
if [[ "${PREFIX}" != "staging" ]]; then
  echo "Error: Refusing to upload to prefix '${PREFIX}'. Strictly locked to PREFIX='staging' (never v1*, '..', or empty)." >&2
  exit 1
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Error: node is required to verify SHA-256 checksums and generate staging/manifest.json" >&2
  exit 1
fi

SOURCE_MANIFEST="${DIST_DIR}/manifest.json"
if [[ ! -f "${SOURCE_MANIFEST}" ]]; then
  echo "Error: Missing source manifest: ${SOURCE_MANIFEST}" >&2
  exit 1
fi

size_file() {
  stat -f %z "$1" 2>/dev/null || stat -c %s "$1"
}

resolve_erofs() {
  local name="$1"
  if [[ -f "${DIST_DIR}/${name}" ]]; then
    echo "${DIST_DIR}/${name}"
  elif [[ -f "${DISTROS_DIR}/${name}" ]]; then
    echo "${DISTROS_DIR}/${name}"
  else
    echo ""
  fi
}

DEBIAN_EROFS="$(resolve_erofs "debian.erofs")"
LIVEMD_EROFS="$(resolve_erofs "livemd-runtime.erofs")"
PHX_POC_EROFS="${DIST_DIR}/phx-poc.erofs"
CDP_EROFS="${DIST_DIR}/cdp-headless.erofs"
POSTGRES_EROFS="${DIST_DIR}/postgres-17.erofs"
[[ -f "${POSTGRES_EROFS}" ]] || POSTGRES_EROFS="${DIST_DIR}/postgres.erofs"
POSTGRES_18_EROFS="${DIST_DIR}/postgres-18.erofs"
POSTGRES_19_EROFS="${DIST_DIR}/postgres-19.erofs"

EROFS_SOURCE_FILES=(
  "${DEBIAN_EROFS}"
  "${LIVEMD_EROFS}"
  "${PHX_POC_EROFS}"
  "${CDP_EROFS}"
  "${POSTGRES_EROFS}"
  "${POSTGRES_18_EROFS}"
  "${POSTGRES_19_EROFS}"
)

ASSET_SPECS=(
  "${DIST_DIR}/unkernel-smp.wasm|${PREFIX}/unkernel-smp.wasm|application/wasm"
  "${DIST_DIR}/unkernel-smp.wasm.br|${PREFIX}/unkernel-smp.wasm.br|application/octet-stream"
  "${DIST_DIR}/unkernel-smp.wasm.gz|${PREFIX}/unkernel-smp.wasm.gz|application/octet-stream"
  "${DIST_DIR}/unkernel-up.wasm|${PREFIX}/unkernel-up.wasm|application/wasm"
  "${DIST_DIR}/unkernel-up.wasm.br|${PREFIX}/unkernel-up.wasm.br|application/octet-stream"
  "${DIST_DIR}/unkernel-up.wasm.gz|${PREFIX}/unkernel-up.wasm.gz|application/octet-stream"
  "${DIST_DIR}/phx-preboot-1c-1g.kwsnap.zst|${PREFIX}/phx-preboot-1c-1g.kwsnap.zst|application/octet-stream"
  "${DIST_DIR}/phx-preboot-1c-1g.kwsnap.br|${PREFIX}/phx-preboot-1c-1g.kwsnap.br|application/octet-stream"
  "${DIST_DIR}/phx-preboot-4c-1g.kwsnap.zst|${PREFIX}/phx-preboot-4c-1g.kwsnap.zst|application/octet-stream"
  "${DIST_DIR}/phx-preboot-4c-1g.kwsnap.br|${PREFIX}/phx-preboot-4c-1g.kwsnap.br|application/octet-stream"
  "${DIST_DIR}/phx-preboot-8c-2g.kwsnap.zst|${PREFIX}/phx-preboot-8c-2g.kwsnap.zst|application/octet-stream"
  "${DIST_DIR}/phx-preboot-8c-2g.kwsnap.br|${PREFIX}/phx-preboot-8c-2g.kwsnap.br|application/octet-stream"
  "${DIST_DIR}/phx-preboot-pg-1c-1g.kwsnap.zst|${PREFIX}/phx-preboot-pg-1c-1g.kwsnap.zst|application/octet-stream"
  "${DIST_DIR}/phx-preboot-pg-1c-1g.kwsnap.br|${PREFIX}/phx-preboot-pg-1c-1g.kwsnap.br|application/octet-stream"
  "${DIST_DIR}/phx-preboot-pg-4c-1g.kwsnap.zst|${PREFIX}/phx-preboot-pg-4c-1g.kwsnap.zst|application/octet-stream"
  "${DIST_DIR}/phx-preboot-pg-4c-1g.kwsnap.br|${PREFIX}/phx-preboot-pg-4c-1g.kwsnap.br|application/octet-stream"
  "${DIST_DIR}/phx-preboot-pg-8c-2g.kwsnap.zst|${PREFIX}/phx-preboot-pg-8c-2g.kwsnap.zst|application/octet-stream"
  "${DIST_DIR}/phx-preboot-pg-8c-2g.kwsnap.br|${PREFIX}/phx-preboot-pg-8c-2g.kwsnap.br|application/octet-stream"
)

# Verify all required artifacts exist before computing hashes or uploading anything.
for src in "${EROFS_SOURCE_FILES[@]}"; do
  if [[ -z "${src}" || ! -f "${src}" ]]; then
    echo "Error: Missing required .erofs artifact (looked for: ${src:-<not found>})" >&2
    exit 1
  fi
done
for spec in "${ASSET_SPECS[@]}"; do
  IFS='|' read -r src key ctype <<< "${spec}"
  if [[ -z "${src}" || ! -f "${src}" ]]; then
    echo "Error: Missing required artifact for r2://${BUCKET}/${key} (looked for: ${src:-<not found>})" >&2
    exit 1
  fi
done

MANIFEST_TMP="$(mktemp)"
EROFS_SPECS_TMP="$(mktemp)"
trap 'rm -f "${MANIFEST_TMP}" "${EROFS_SPECS_TMP}"' EXIT

# Verify byte sizes AND actual SHA-256 digests on disk for all 5 .erofs images
# and both .wasm binaries BEFORE uploading anything, and derive content-hashed
# staging/<base>-<sha8>.erofs keys (zero ?v= query strings for unkernel ?kwb= sharding).
node - "${SOURCE_MANIFEST}" "${MANIFEST_TMP}" "${EROFS_SPECS_TMP}" "${BASE_URL}" "${PREFIX}" \
  "${DEBIAN_EROFS}" "${LIVEMD_EROFS}" "${PHX_POC_EROFS}" "${CDP_EROFS}" "${POSTGRES_EROFS}" "${POSTGRES_18_EROFS}" "${POSTGRES_19_EROFS}" "${DIST_DIR}" <<'NODE'
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const { spawn } = require("node:child_process");

const [
  srcManifestPath,
  outManifestPath,
  erofsSpecsPath,
  baseUrl,
  prefix,
  debianPath,
  livemdPath,
  phxPocPath,
  cdpPath,
  postgresPath,
  postgres18Path,
  postgres19Path,
  distDir,
] = process.argv.slice(2);

const src = JSON.parse(fs.readFileSync(srcManifestPath, "utf8"));
const urlFor = (filename) => `${baseUrl}/${prefix}/${filename}`;
const basenameOf = (urlStr) => path.posix.basename(String(urlStr).split(/[?#]/)[0]);
const EROFS_KEY_RE = /^staging\/[a-z0-9][a-z0-9._-]{0,80}\.erofs$/;
const WASM_KEY_RE = /^staging\/[a-z0-9][a-z0-9._-]{0,80}\.wasm$/;
const KWSNAP_KEY_RE = /^staging\/[a-z0-9][a-z0-9._-]{0,80}\.kwsnap\.(?:zst|br)$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

function verifyDecompressedStream(label, stream, expectedBytes, expectedSha256, childProc = null) {
  return new Promise((resolve, reject) => {
    const normalizedExpected = typeof expectedSha256 === "string" ? expectedSha256.trim().toLowerCase() : "";
    if (!SHA256_HEX_RE.test(normalizedExpected)) {
      return reject(new Error(`Missing or invalid raw sha256 for ${label}: ${expectedSha256}`));
    }
    if (typeof expectedBytes !== "number" || !Number.isSafeInteger(expectedBytes) || expectedBytes <= 0) {
      return reject(new Error(`Missing or invalid raw byte size for ${label}: ${expectedBytes}`));
    }
    const hash = crypto.createHash("sha256");
    let totalBytes = 0;
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    stream.on("data", (chunk) => {
      totalBytes += chunk.length;
      hash.update(chunk);
    });
    stream.on("error", fail);
    const finish = () => {
      if (settled) return;
      if (totalBytes !== expectedBytes) {
        return fail(new Error(`Decompressed size mismatch for ${label}: got ${totalBytes}, expected ${expectedBytes}`));
      }
      const actualSha = hash.digest("hex");
      if (actualSha !== normalizedExpected) {
        return fail(new Error(`Decompressed SHA-256 mismatch for ${label}: got ${actualSha}, expected ${normalizedExpected}`));
      }
      settled = true;
      console.error(`[verify] ${label}: OK (raw=${totalBytes} bytes, sha256=${actualSha.slice(0, 12)}...)`);
      resolve(actualSha);
    };
    if (childProc) {
      let stderr = "";
      let streamEnded = false;
      let procExited = false;
      let procCode = 0;
      const maybeDone = () => {
        if (!streamEnded || !procExited) return;
        if (procCode !== 0) {
          return fail(new Error(`Decompressor exited with code ${procCode} for ${label}: ${stderr.trim()}`));
        }
        finish();
      };
      childProc.stderr.on("data", (d) => { stderr += String(d); });
      childProc.on("error", fail);
      childProc.on("close", (code) => {
        procExited = true;
        procCode = code ?? 1;
        maybeDone();
      });
      stream.on("end", () => {
        streamEnded = true;
        maybeDone();
      });
    } else {
      stream.on("end", finish);
    }
  });
}

async function verifyCompressedArtifact(label, filePath, codec, expectedBytes, expectedSha256) {
  if (!filePath || !fs.existsSync(filePath)) {
    throw new Error(`Missing compressed artifact for ${label}: ${filePath}`);
  }
  const normalizedExpected = typeof expectedSha256 === "string" ? expectedSha256.trim().toLowerCase() : "";
  if (!SHA256_HEX_RE.test(normalizedExpected)) {
    throw new Error(`Missing or invalid raw sha256 for ${label}: ${expectedSha256}`);
  }
  if (typeof expectedBytes !== "number" || !Number.isSafeInteger(expectedBytes) || expectedBytes <= 0) {
    throw new Error(`Missing or invalid raw byte size for ${label}: ${expectedBytes}`);
  }
  if (codec === "zst") {
    const proc = spawn("zstd", ["-dc", "--", filePath], { stdio: ["ignore", "pipe", "pipe"] });
    return verifyDecompressedStream(label, proc.stdout, expectedBytes, normalizedExpected, proc);
  }
  if (codec === "br") {
    const rs = fs.createReadStream(filePath);
    const dec = zlib.createBrotliDecompress();
    rs.on("error", (err) => dec.destroy(err));
    rs.pipe(dec);
    return verifyDecompressedStream(label, dec, expectedBytes, normalizedExpected);
  }
  if (codec === "gz") {
    const rs = fs.createReadStream(filePath);
    const dec = zlib.createGunzip();
    rs.on("error", (err) => dec.destroy(err));
    rs.pipe(dec);
    return verifyDecompressedStream(label, dec, expectedBytes, normalizedExpected);
  }
  throw new Error(`Unsupported codec ${codec} for ${label}`);
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

async function verifyDiskArtifact(label, filePath, expectedBytes, expectedSha256) {
  if (!filePath || !fs.existsSync(filePath)) {
    throw new Error(`Missing disk artifact for ${label}: ${filePath}`);
  }
  const actualBytes = fs.statSync(filePath).size;
  if (typeof expectedBytes === "number" && actualBytes !== expectedBytes) {
    throw new Error(
      `Byte size mismatch for ${label}: manifest has ${expectedBytes}, disk file ${filePath} has ${actualBytes}`
    );
  }
  const normalizedExpected = typeof expectedSha256 === "string" ? expectedSha256.trim().toLowerCase() : "";
  if (!SHA256_HEX_RE.test(normalizedExpected)) {
    throw new Error(`Missing or invalid sha256 in manifest for ${label}: ${expectedSha256}`);
  }
  const actualSha = await sha256File(filePath);
  if (actualSha !== normalizedExpected) {
    throw new Error(
      `SHA-256 mismatch for ${label}: manifest has ${normalizedExpected}, disk file ${filePath} has ${actualSha}`
    );
  }
  console.error(`[verify] ${label}: OK (${actualBytes} bytes, sha256=${actualSha.slice(0, 12)}...)`);
  return actualSha;
}

(async () => {
  const out = {
    ...src,
    kernels: {},
    images: {},
    presets: {},
  };

  for (const requiredKernel of ["smp", "up"]) {
    if (!src.kernels || !src.kernels[requiredKernel]) {
      throw new Error(`Missing required kernel key in source manifest: kernels.${requiredKernel}`);
    }
  }
  const verifiedAssetKeys = new Set();
  for (const [k, entry] of Object.entries(src.kernels || {})) {
    const filename = basenameOf(entry.url);
    const r2Key = `${prefix}/${filename}`;
    if (!WASM_KEY_RE.test(r2Key)) {
      throw new Error(`Kernel key failed allowlist check: ${r2Key}`);
    }
    const actualSha = await verifyDiskArtifact(`kernels.${k}`, path.join(distDir, filename), entry.bytes, entry.sha256);
    await verifyCompressedArtifact(`kernels.${k}.br`, path.join(distDir, `${filename}.br`), "br", entry.bytes, actualSha);
    await verifyCompressedArtifact(`kernels.${k}.gz`, path.join(distDir, `${filename}.gz`), "gz", entry.bytes, actualSha);
    verifiedAssetKeys.add(r2Key);
    verifiedAssetKeys.add(`${r2Key}.br`);
    verifiedAssetKeys.add(`${r2Key}.gz`);
    out.kernels[k] = {
      ...entry,
      url: urlFor(filename),
    };
  }

  const imageDiskPaths = {
    debian: debianPath,
    livemdRuntime: livemdPath,
    phxPoc: phxPocPath,
    cdpHeadless: cdpPath,
    postgres: postgresPath,
    postgres18: postgres18Path,
    postgres19: postgres19Path,
  };

  for (const requiredKey of Object.keys(imageDiskPaths)) {
    if (!src.images || !src.images[requiredKey]) {
      throw new Error(`Missing required image key in source manifest: images.${requiredKey}`);
    }
  }

  const erofsSpecs = [];
  for (const [k, entry] of Object.entries(src.images || {})) {
    const diskPath = imageDiskPaths[k];
    if (!diskPath) {
      throw new Error(`Unexpected image key in manifest: ${k}`);
    }
    const filename = basenameOf(entry.url);
    if (!filename.toLowerCase().endsWith(".erofs")) {
      throw new Error(`Expected .erofs image for images.${k}, got ${filename}`);
    }
    const actualSha = await verifyDiskArtifact(`images.${k}`, diskPath, entry.bytes, entry.sha256);
    const sha8 = actualSha.slice(0, 8);
    const base = filename.slice(0, -".erofs".length).toLowerCase();
    const hashedFilename = base.endsWith(`-${sha8}`) ? `${base}.erofs` : `${base}-${sha8}.erofs`;
    const r2Key = `${prefix}/${hashedFilename}`;
    if (!EROFS_KEY_RE.test(r2Key)) {
      throw new Error(`Generated content-hashed EROFS key failed allowlist check: ${r2Key}`);
    }
    erofsSpecs.push(`${diskPath}|${r2Key}|application/octet-stream`);
    out.images[k] = {
      ...entry,
      url: urlFor(hashedFilename),
    };
  }

  async function verifyPresetSnapshot(label, snapEntry) {
    const filename = basenameOf(snapEntry.url);
    const zstKey = `${prefix}/${filename}`;
    if (!filename.endsWith(".kwsnap.zst") || !KWSNAP_KEY_RE.test(zstKey)) {
      throw new Error(`Preset snapshot key failed allowlist check for ${label}: ${zstKey}`);
    }
    const baseName = filename.slice(0, -".zst".length);
    const brFilename = `${baseName}.br`;
    const brKey = `${prefix}/${brFilename}`;
    if (!KWSNAP_KEY_RE.test(brKey)) {
      throw new Error(`Preset brotli key failed allowlist check for ${label}: ${brKey}`);
    }
    await verifyCompressedArtifact(
      `${label}.zst`,
      path.join(distDir, filename),
      "zst",
      snapEntry.rawBytes,
      snapEntry.rawSha256
    );
    await verifyCompressedArtifact(
      `${label}.br`,
      path.join(distDir, brFilename),
      "br",
      snapEntry.rawBytes,
      snapEntry.rawSha256
    );
    verifiedAssetKeys.add(zstKey);
    verifiedAssetKeys.add(brKey);
    return { filename, baseName };
  }

  for (const requiredPreset of ["1c-1g", "4c-1g", "8c-2g"]) {
    if (!src.presets || !src.presets[requiredPreset]) {
      throw new Error(`Missing required preset in source manifest: presets.${requiredPreset}`);
    }
    if (!src.presets[requiredPreset].postgres || typeof src.presets[requiredPreset].postgres.url !== "string") {
      throw new Error(`Missing required PostgreSQL preboot preset in source manifest: presets.${requiredPreset}.postgres`);
    }
  }
  for (const [k, entry] of Object.entries(src.presets || {})) {
    const { filename, baseName } = await verifyPresetSnapshot(`presets.${k}`, entry);
    const next = {
      ...entry,
      url: urlFor(filename),
      rawUrl: urlFor(baseName),
    };
    if (entry.postgres && typeof entry.postgres === "object" && typeof entry.postgres.url === "string") {
      const pg = await verifyPresetSnapshot(`presets.${k}.postgres`, entry.postgres);
      next.postgres = {
        ...entry.postgres,
        url: urlFor(pg.filename),
        rawUrl: urlFor(pg.baseName),
      };
    }
    out.presets[k] = next;
  }

  const expectedAssetKeys = [
    `${prefix}/unkernel-smp.wasm`,
    `${prefix}/unkernel-smp.wasm.br`,
    `${prefix}/unkernel-smp.wasm.gz`,
    `${prefix}/unkernel-up.wasm`,
    `${prefix}/unkernel-up.wasm.br`,
    `${prefix}/unkernel-up.wasm.gz`,
    `${prefix}/phx-preboot-1c-1g.kwsnap.zst`,
    `${prefix}/phx-preboot-1c-1g.kwsnap.br`,
    `${prefix}/phx-preboot-4c-1g.kwsnap.zst`,
    `${prefix}/phx-preboot-4c-1g.kwsnap.br`,
    `${prefix}/phx-preboot-8c-2g.kwsnap.zst`,
    `${prefix}/phx-preboot-8c-2g.kwsnap.br`,
    `${prefix}/phx-preboot-pg-1c-1g.kwsnap.zst`,
    `${prefix}/phx-preboot-pg-1c-1g.kwsnap.br`,
    `${prefix}/phx-preboot-pg-4c-1g.kwsnap.zst`,
    `${prefix}/phx-preboot-pg-4c-1g.kwsnap.br`,
    `${prefix}/phx-preboot-pg-8c-2g.kwsnap.zst`,
    `${prefix}/phx-preboot-pg-8c-2g.kwsnap.br`,
  ];
  for (const key of expectedAssetKeys) {
    if (!verifiedAssetKeys.has(key)) {
      throw new Error(`Refusing upload: ASSET_SPECS key was not verified by manifest: ${key}`);
    }
  }

  fs.writeFileSync(outManifestPath, JSON.stringify(out, null, 2) + "\n");
  fs.writeFileSync(erofsSpecsPath, erofsSpecs.join("\n") + "\n");
})().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
NODE

EROFS_SPECS=()
while IFS= read -r line; do
  [[ -n "${line}" ]] && EROFS_SPECS+=("${line}")
done < "${EROFS_SPECS_TMP}"

put_object() {
  local src="$1"
  local key="$2"
  local content_type="$3"
  local cache_control="$4"
  local bytes
  bytes="$(size_file "${src}")"

  local cmd=(
    npx wrangler r2 object put "${BUCKET}/${key}"
    --file "${src}"
    --content-type "${content_type}"
    --cache-control "${cache_control}"
    --remote
  )

  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[dry-run] (%s bytes) %q' "${bytes}" "${cmd[0]}"
    for arg in "${cmd[@]:1}"; do
      printf ' %q' "${arg}"
    done
    printf '\n'
  else
    echo "Uploading ${src} (${bytes} bytes) -> r2://${BUCKET}/${key}"
    "${cmd[@]}"
  fi
}

IMMUTABLE_CC="public, max-age=31536000, immutable, no-transform"
MANIFEST_CC="public, max-age=60, must-revalidate"

if [[ "${SKIP_EROFS}" != "1" ]]; then
  for spec in "${EROFS_SPECS[@]}"; do
    IFS='|' read -r src key ctype <<< "${spec}"
    put_object "${src}" "${key}" "${ctype}" "${IMMUTABLE_CC}"
  done
else
  echo "Skipping .erofs uploads (--skip-erofs)"
fi

for spec in "${ASSET_SPECS[@]}"; do
  IFS='|' read -r src key ctype <<< "${spec}"
  put_object "${src}" "${key}" "${ctype}" "${IMMUTABLE_CC}"
done

if [[ -n "${MANIFEST_OUT}" ]]; then
  mkdir -p "$(dirname "${MANIFEST_OUT}")"
  cp "${MANIFEST_TMP}" "${MANIFEST_OUT}"
  echo "Wrote staging manifest copy to ${MANIFEST_OUT}"
fi

echo "Generated ${PREFIX}/manifest.json:"
cat "${MANIFEST_TMP}"

put_object "${MANIFEST_TMP}" "${PREFIX}/manifest.json" "application/json; charset=utf-8" "${MANIFEST_CC}"

TOTAL_ARTIFACTS=$(( ${#EROFS_SPECS[@]} + ${#ASSET_SPECS[@]} ))
if [[ "${DRY_RUN}" == "1" ]]; then
  echo "Dry-run complete: verified SHA-256 + content-hashed keys for all ${TOTAL_ARTIFACTS} staging artifacts + ${PREFIX}/manifest.json (no R2 changes made)."
else
  echo "Published phx.page staging artifacts and r2://${BUCKET}/${PREFIX}/manifest.json"
fi
