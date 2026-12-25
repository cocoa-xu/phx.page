// ============================================================================
// phx.page - Live Hex.pm Package Search + Safe mix.exs Dependency Parser
//
// Features:
//   - Direct browser queries to Hex.pm API (https://hex.pm/api/packages)
//   - Native NIF heuristic badge detection (known NIF packages & descriptions)
//   - Unified canonical Elixir lexer & mix.exs parser (supports #{...}
//     interpolation, triple-quoted strings/sigils, charlists, and comments)
//   - Injection-safe `addDepToMixExs` preserving indentation, trailing comments,
//     nested keyword lists (e.g. `only: [:dev, :test]`), and line endings
// ============================================================================

import { skipElixirNonCode } from "./__phx/ide/elixir/elixir_lexer.js";
import {
  MIX_DEP_NAME_RE,
  MIX_VERSION_REQ_RE,
  insertMixDep,
  parseMixDeps,
} from "./__phx/ide/elixir/mix_exs_parser.js";

const HEX_API_BASE = "https://hex.pm/api/packages";
const MAX_SEARCH_RESULTS = 20;

export const KNOWN_NIF_PACKAGES = Object.freeze(
  new Set([
    "adbc",
    "argon2_elixir",
    "autumn",
    "axon",
    "bcrypt_elixir",
    "blake3",
    "brotli",
    "bumblebee",
    "bundlex",
    "cc_precompiler",
    "crc32cer",
    "duckdbex",
    "earmark_nif",
    "elixir_make",
    "emlx",
    "enacl",
    "erlport",
    "esqlite",
    "evision",
    "exla",
    "explorer",
    "exqlite",
    "ezstd",
    "fast_html",
    "fine",
    "html5ever",
    "image",
    "jiffy",
    "kcl",
    "libsodium",
    "lumis",
    "mdex",
    "nif",
    "nx",
    "orion",
    "pdf_generator",
    "polars",
    "pythonx",
    "quickbeam",
    "quickjs_ex",
    "rambo",
    "resvg",
    "rustler",
    "rustler_precompiled",
    "scryer",
    "snappyer",
    "sqlite3",
    "tokenizers",
    "torchx",
    "typst",
    "unifex",
    "v8",
    "vix",
    "wasmex",
    "zigler",
    "zstd",
  ])
);

const KNOWN_NIF_PREFIXES = ["membrane_", "rustler_", "exla_", "evision_"];

const NIF_DESC_RE =
  /\b(?:nifs?|rustler|c\s+bindings?|c\+\+\s+bindings?|rust\s+bindings?|elixir_make|zigler|native)\b/i;
const PURE_ELIXIR_NATIVE_RE = /\b(?:native\s+elixir|elixir[\s-]native|pure\s+elixir)\b/i;

/**
 * Returns true if a Hex package is likely to require a native C/C++/Rust NIF compiler.
 * @param {string} name
 * @param {string} [description]
 * @returns {boolean}
 */
export function isLikelyNifPackage(name, description = "") {
  const cleanName = String(name || "").trim().toLowerCase();
  if (!cleanName) return false;
  if (KNOWN_NIF_PACKAGES.has(cleanName)) return true;
  for (const prefix of KNOWN_NIF_PREFIXES) {
    if (cleanName.startsWith(prefix)) return true;
  }
  const desc = String(description || "");
  if (!desc) return false;
  const scrubbed = desc.replace(PURE_ELIXIR_NATIVE_RE, "");
  return NIF_DESC_RE.test(scrubbed);
}

/**
 * Converts a concrete Hex package version string into an idiomatic Elixir ~> requirement.
 * Examples:
 *   "1.4.4"      -> "~> 1.4"
 *   "0.12.3"     -> "~> 0.12"
 *   "0.0.5"      -> "~> 0.0.5"
 *   "2.0.0-rc.1" -> "~> 2.0.0-rc.1"
 * @param {string} version
 * @returns {string}
 */
export function computeRequirement(version) {
  const raw = String(version ?? "").trim().replace(/^v/i, "");
  if (!raw || /[\u0000-\u001f\u007f"'\\]/.test(raw) || raw.includes("#{")) {
    throw new Error(`Invalid package version (${String(version)})`);
  }

  const withoutBuild = raw.split("+")[0];

  if (withoutBuild.includes("-")) {
    const req = `~> ${withoutBuild}`;
    if (!MIX_VERSION_REQ_RE.test(req)) {
      throw new Error(`Unsupported pre-release version format (${raw})`);
    }
    return req;
  }

  const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(withoutBuild);
  if (!m) {
    throw new Error(`Unsupported version format (${raw})`);
  }

  const major = Number(m[1]);
  const minor = m[2] !== undefined ? Number(m[2]) : 0;
  const patch = m[3] !== undefined ? Number(m[3]) : null;

  if (major === 0 && minor === 0 && patch !== null) {
    return `~> 0.0.${patch}`;
  }
  return `~> ${major}.${minor}`;
}

/**
 * Queries Hex.pm directly from the browser and returns normalized package entries.
 *
 * @param {string} query
 * @param {{ signal?: AbortSignal, fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<Array<{
 *   name: string,
 *   version: string,
 *   description: string,
 *   downloads: number,
 *   htmlUrl: string,
 *   docsUrl: string,
 *   isLikelyNif: boolean,
 * }>>}
 */
export async function searchHexPackages(
  query,
  { signal, fetchImpl = globalThis.fetch } = {}
) {
  const q = String(query ?? "").trim();
  if (!q) return [];
  if (typeof fetchImpl !== "function") {
    throw new Error("fetch is not available in this environment");
  }

  const url = `${HEX_API_BASE}?search=${encodeURIComponent(q)}&sort=downloads&page=1`;
  const resp = await fetchImpl(url, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });

  if (!resp.ok) {
    throw new Error(`Hex.pm search failed (HTTP ${resp.status})`);
  }

  const data = await resp.json();
  if (!Array.isArray(data)) return [];

  const results = [];
  for (const item of data) {
    if (results.length >= MAX_SEARCH_RESULTS) break;
    if (!item || typeof item !== "object") continue;

    const name = String(item.name || "").trim();
    if (!MIX_DEP_NAME_RE.test(name)) continue;

    const version = String(
      item.latest_stable_version ||
        item.latest_version ||
        item.releases?.[0]?.version ||
        ""
    ).trim();
    const description = String(item.meta?.description || "").trim();
    const downloads =
      Number(item.downloads?.all ?? item.downloads?.recent ?? 0) || 0;
    const htmlUrl =
      typeof item.html_url === "string" && /^https:\/\/hex\.pm\//.test(item.html_url)
        ? item.html_url
        : `https://hex.pm/packages/${encodeURIComponent(name)}`;
    const docsUrl =
      typeof item.docs_html_url === "string" &&
      /^https:\/\/hexdocs\.pm\//.test(item.docs_html_url)
        ? item.docs_html_url
        : `https://hexdocs.pm/${encodeURIComponent(name)}`;

    results.push({
      name,
      version,
      description,
      downloads,
      htmlUrl,
      docsUrl,
      isLikelyNif: isLikelyNifPackage(name, description),
    });
  }

  return results;
}

/**
 * Fetches exact metadata for a single Hex package directly from https://hex.pm/api/packages/<name>.
 *
 * @param {string} pkgName
 * @param {{ signal?: AbortSignal, fetchImpl?: typeof fetch }} [options]
 */
export async function fetchHexPackageInfo(
  pkgName,
  { signal, fetchImpl = globalThis.fetch } = {}
) {
  const cleanName = String(pkgName ?? "").trim().toLowerCase();
  if (!MIX_DEP_NAME_RE.test(cleanName)) {
    throw new Error(
      `Invalid Hex package name "${String(pkgName)}" must match /^[a-z][a-z0-9_]{0,63}$/`
    );
  }
  if (typeof fetchImpl !== "function") {
    throw new Error("fetch is not available in this environment");
  }
  const url = `${HEX_API_BASE}/${encodeURIComponent(cleanName)}`;
  const resp = await fetchImpl(url, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });
  if (resp.status === 404) {
    throw new Error(`Hex package "${cleanName}" was not found on hex.pm`);
  }
  if (!resp.ok) {
    throw new Error(`Hex.pm lookup for "${cleanName}" failed (HTTP ${resp.status})`);
  }
  const item = await resp.json();
  if (!item || typeof item !== "object") {
    throw new Error(`Invalid Hex.pm response for "${cleanName}"`);
  }
  const name = String(item.name || cleanName).trim();
  const version = String(
    item.latest_stable_version ||
      item.latest_version ||
      item.releases?.[0]?.version ||
      ""
  ).trim();
  const description = String(item.meta?.description || "").trim();
  const downloads = Number(item.downloads?.all ?? item.downloads?.recent ?? 0) || 0;
  const htmlUrl =
    typeof item.html_url === "string" && /^https:\/\/hex\.pm\//.test(item.html_url)
      ? item.html_url
      : `https://hex.pm/packages/${encodeURIComponent(name)}`;
  const docsUrl =
    typeof item.docs_html_url === "string" && /^https:\/\/hexdocs\.pm\//.test(item.docs_html_url)
      ? item.docs_html_url
      : `https://hexdocs.pm/${encodeURIComponent(name)}`;
  return {
    name,
    version,
    requirement: version ? computeRequirement(version) : "",
    description,
    downloads,
    htmlUrl,
    docsUrl,
    isLikelyNif: isLikelyNifPackage(name, description),
  };
}

export { parseMixDeps };

/**
 * Safely validates and inserts `{:<pkgName>, "<versionSpec>"}` into `defp deps do [ ... ] end`.
 * Powered by the unified canonical Elixir lexer (`elixir_lexer.js`) and `mix_exs_parser.js`.
 *
 * @param {string} mixExsSource
 * @param {string} pkgName
 * @param {string} versionSpec
 * @returns {{ changed: boolean, alreadyPresent: boolean, content: string }}
 */
export function addDepToMixExs(mixExsSource, pkgName, versionSpec) {
  void skipElixirNonCode;
  if (typeof pkgName !== "string" || !MIX_DEP_NAME_RE.test(pkgName)) {
    throw new Error(
      `Invalid Hex package name "${String(pkgName)}" must match /^[a-z][a-z0-9_]{0,63}$/`
    );
  }
  return insertMixDep(mixExsSource, pkgName, versionSpec);
}
