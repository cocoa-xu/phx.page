// Ecto Repo & Phoenix config lexical parsing, DB config detection, and safe
// stanza patching utilities (PostgreSQL 17 <-> SQLite3).

import {
  isElixirIdentChar,
  matchElixirKeywordAt,
  parseStaticElixirStringAt,
  parseTopLevelKeywordEntries,
  scanCallArgsEnd,
  skipElixirNonCode,
  skipElixirWsAndComments,
} from "./elixir_lexer.js";
import { OTP_APP_RE, parseMixAppName } from "./mix_exs_parser.js";
import {
  isAllowedPostgresDbName,
  validatePostgresDbName,
  validateRelativeUploadPath,
} from "../workspace/validators.js";

export const POSTGREX_DEP_REQ = "~> 0.23.0";
export const ECTO_SQLITE3_DEP_REQ = "~> 0.27.0";
export const REPO_MODULE_RE = /^[A-Z][A-Za-z0-9_]*(\.[A-Z][A-Za-z0-9_]*)*$/;
export const SQLITE_DB_FILE_RE = /^[A-Za-z0-9._-]{1,120}$/;
export const MAX_MODULE_NESTING = 64;

function assertOtpAppAndRepo(otpApp, repoModule) {
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
    throw new Error("Invalid OTP application name");
  }
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) {
    throw new Error("Invalid Ecto Repo module name");
  }
}

function parseRepoModuleDetailed(repoExContent) {
  if (typeof repoExContent !== "string" || !repoExContent) return null;
  const src = repoExContent;
  const len = src.length;
  const moduleStack = [];
  let blockDepth = 0;
  const found = [];

  let i = 0;
  while (i < len) {
    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) { i = skipped; continue; }

    const ch = src[i];
    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const prevCh = i > 0 ? src[i - 1] : "";
      let j = i + 1;
      while (j < len && isElixirIdentChar(src[j])) j += 1;
      const word = src.slice(i, j);
      const isKwKey = j < len && src[j] === ":" && src[j + 1] !== ":";

      if (!isKwKey && prevCh !== "." && prevCh !== ":") {
        if (word === "defmodule") {
          const modStart = skipElixirWsAndComments(src, j);
          let modEnd = modStart;
          while (modEnd < len && /[A-Za-z0-9_.]/.test(src[modEnd])) modEnd += 1;
          const modName = src.slice(modStart, modEnd);
          const afterMod = skipElixirWsAndComments(src, modEnd);
          if (matchElixirKeywordAt(src, afterMod, "do") && src[afterMod + 2] !== ":") {
            blockDepth += 1;
            if (moduleStack.length >= MAX_MODULE_NESTING) return null;
            moduleStack.push({ name: modName, depth: blockDepth });
            i = afterMod + 2;
            continue;
          }
        } else if (word === "use") {
          const isParen = src[j] === "(";
          const k = skipElixirWsAndComments(src, isParen ? j + 1 : j);
          if (
            src.startsWith("Ecto.Repo", k) &&
            !(k + 9 < len && (isElixirIdentChar(src[k + 9]) || src[k + 9] === "."))
          ) {
            const afterRepo = skipElixirWsAndComments(src, k + 9);
            if (src[afterRepo] === ",") {
              if (found.length >= 1) return null;
              const argsStart = afterRepo + 1;
              const argsEnd = scanCallArgsEnd(src, argsStart, isParen, { includeCloseParen: false });
              if (argsEnd === -1) return null;

              const fullModuleName = moduleStack.map((m) => m.name).join(".");
              const entries = parseTopLevelKeywordEntries(src, argsStart, argsEnd);
              const otpEntry = entries.find((e) => e.key === "otp_app");
              const adapterEntry = entries.find((e) => e.key === "adapter");

              let otpApp = null;
              if (otpEntry) {
                const rawOtp = otpEntry.valueText.trim();
                if (rawOtp.startsWith(":") && !rawOtp.startsWith("::")) {
                  const candidate = rawOtp.slice(1);
                  if (OTP_APP_RE.test(candidate)) otpApp = candidate;
                }
              }

              let adapter = null;
              let adapterStart = -1;
              let adapterEnd = -1;
              if (adapterEntry) {
                const rawAdapter = adapterEntry.valueText.trim();
                if (rawAdapter === "Ecto.Adapters.SQLite3" || rawAdapter === "Ecto.Adapters.Postgres") {
                  adapter = rawAdapter === "Ecto.Adapters.Postgres" ? "postgres" : "sqlite";
                  adapterStart = adapterEntry.valStart;
                  adapterEnd = adapterEntry.valStart + rawAdapter.length;
                }
              }

              found.push({ moduleName: fullModuleName, otpApp, adapter, adapterStart, adapterEnd });
              if (found.length > 1) return null;
              i = argsEnd;
              continue;
            }
          }
        } else if (word === "do" || word === "fn") {
          blockDepth += 1;
        } else if (word === "end" && blockDepth > 0) {
          if (moduleStack.length > 0 && moduleStack[moduleStack.length - 1].depth === blockDepth) {
            moduleStack.pop();
          }
          blockDepth -= 1;
        }
      }
      i = j;
      continue;
    }

    i += 1;
  }

  if (found.length !== 1) return null;
  const item = found[0];
  if (!REPO_MODULE_RE.test(item.moduleName) || !item.otpApp || !OTP_APP_RE.test(item.otpApp)) {
    return null;
  }
  return item;
}

export function parseRepoModule(repoExContent) {
  const detailed = parseRepoModuleDetailed(repoExContent);
  if (!detailed) return null;
  return { moduleName: detailed.moduleName, otpApp: detailed.otpApp, adapter: detailed.adapter };
}

export function findConfigRepoStanza(configContent, otpApp, repoModule) {
  if (typeof configContent !== "string" || !configContent) return null;
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) return null;
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) return null;

  const src = configContent;
  const len = src.length;
  const appAtom = `:${otpApp}`;
  const matches = [];
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let blockDepth = 0;
  let prevCodeToken = "";

  let i = 0;
  while (i < len) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") { i += 1; continue; }

    const skipped = skipElixirNonCode(src, i);
    if (skipped !== -1) {
      if (ch !== "#") prevCodeToken = "LITERAL";
      i = skipped;
      continue;
    }

    if (ch === "(") { paren += 1; prevCodeToken = "("; i += 1; continue; }
    if (ch === ")") { paren = Math.max(0, paren - 1); prevCodeToken = ")"; i += 1; continue; }
    if (ch === "[") { bracket += 1; prevCodeToken = "["; i += 1; continue; }
    if (ch === "]") { bracket = Math.max(0, bracket - 1); prevCodeToken = "]"; i += 1; continue; }
    if (ch === "{") { brace += 1; prevCodeToken = "{"; i += 1; continue; }
    if (ch === "}") { brace = Math.max(0, brace - 1); prevCodeToken = "}"; i += 1; continue; }
    if (src.startsWith("->", i)) { prevCodeToken = "->"; i += 2; continue; }

    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const prevCh = i > 0 ? src[i - 1] : "";
      let j = i + 1;
      while (j < len && isElixirIdentChar(src[j])) j += 1;
      const word = src.slice(i, j);
      const isKwKey = j < len && src[j] === ":" && src[j + 1] !== ":";

      if (!isKwKey && prevCh !== "." && prevCh !== ":" && prevCh !== "@" && prevCh !== "&") {
        if (word === "do" || word === "fn") {
          blockDepth += 1; prevCodeToken = word; i = j; continue;
        }
        if (word === "end") {
          blockDepth = Math.max(0, blockDepth - 1); prevCodeToken = word; i = j; continue;
        }
        if (
          word === "config" &&
          paren === 0 &&
          bracket === 0 &&
          brace === 0 &&
          blockDepth === 0 &&
          prevCodeToken !== "do:" &&
          prevCodeToken !== "else:" &&
          prevCodeToken !== "->"
        ) {
          const stanzaStart = i;
          const isParenCall = src[j] === "(";
          let k = skipElixirWsAndComments(src, isParenCall ? j + 1 : j);
          if (
            src.startsWith(appAtom, k) &&
            !(k + appAtom.length < len && isElixirIdentChar(src[k + appAtom.length]))
          ) {
            k = skipElixirWsAndComments(src, k + appAtom.length);
            if (src[k] === ",") {
              k = skipElixirWsAndComments(src, k + 1);
              if (
                src.startsWith(repoModule, k) &&
                !(
                  k + repoModule.length < len &&
                  (isElixirIdentChar(src[k + repoModule.length]) || src[k + repoModule.length] === ".")
                )
              ) {
                k = skipElixirWsAndComments(src, k + repoModule.length);
                if (src[k] === ",") {
                  if (matches.length >= 1) return null;
                  const stanzaEnd = scanCallArgsEnd(src, k + 1, isParenCall, {
                    includeCloseParen: true,
                  });
                  if (stanzaEnd === -1) return null;
                  matches.push({ start: stanzaStart, end: stanzaEnd, text: src.slice(stanzaStart, stanzaEnd) });
                  prevCodeToken = "STANZA";
                  i = stanzaEnd;
                  continue;
                }
              }
            }
          }
        }
      }

      prevCodeToken = isKwKey ? `${word}:` : word;
      i = isKwKey ? j + 1 : j;
      continue;
    }

    prevCodeToken = ch;
    i += 1;
  }

  return matches.length === 1 ? matches[0] : null;
}

function getStanzaKeywordEntries(stanzaText, otpApp, repoModule) {
  let i = matchElixirKeywordAt(stanzaText, 0, "config") ? 6 : 0;
  const isParen = stanzaText[i] === "(";
  i = skipElixirWsAndComments(stanzaText, isParen ? i + 1 : i);
  const appAtom = `:${otpApp}`;
  if (stanzaText.startsWith(appAtom, i)) i = skipElixirWsAndComments(stanzaText, i + appAtom.length);
  if (stanzaText[i] === ",") i = skipElixirWsAndComments(stanzaText, i + 1);
  if (stanzaText.startsWith(repoModule, i)) i = skipElixirWsAndComments(stanzaText, i + repoModule.length);
  if (stanzaText[i] === ",") i += 1;
  const end = isParen && stanzaText.endsWith(")") ? stanzaText.length - 1 : stanzaText.length;
  return parseTopLevelKeywordEntries(stanzaText, i, end);
}

function isSimpleSystemGetEnvOneArg(exprSrc) {
  const s = String(exprSrc || "").trim();
  const m = /^System\.get_env\s*\(/.exec(s);
  if (!m) return false;
  const arg = parseStaticElixirStringAt(s, skipElixirWsAndComments(s, m[0].length));
  if (!arg) return false;
  const pos = skipElixirWsAndComments(s, arg.end);
  return s[pos] === ")" && skipElixirWsAndComments(s, pos + 1) >= s.length;
}

function extractStaticFallbackStringFromExpr(expr) {
  const src = String(expr || "").trim();
  if (!src) return null;

  if (src[0] === '"') {
    const parsed = parseStaticElixirStringAt(src, 0);
    return parsed && skipElixirWsAndComments(src, parsed.end) >= src.length ? parsed.value : null;
  }

  let i = 0;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  while (i < src.length) {
    const sk = skipElixirNonCode(src, i);
    if (sk !== -1) { i = sk; continue; }
    const ch = src[i];
    if (ch === "(") paren += 1;
    else if (ch === ")") paren = Math.max(0, paren - 1);
    else if (ch === "[") bracket += 1;
    else if (ch === "]") bracket = Math.max(0, bracket - 1);
    else if (ch === "{") brace += 1;
    else if (ch === "}") brace = Math.max(0, brace - 1);
    else if (paren === 0 && bracket === 0 && brace === 0 && src.startsWith("||", i)) {
      if (!isSimpleSystemGetEnvOneArg(src.slice(0, i).trim())) return null;
      const parsed = parseStaticElixirStringAt(src, skipElixirWsAndComments(src, i + 2));
      return parsed && skipElixirWsAndComments(src, parsed.end) >= src.length ? parsed.value : null;
    }
    i += 1;
  }

  const envCallMatch = /^System\.get_env\s*\(/.exec(src);
  if (envCallMatch) {
    let pos = skipElixirWsAndComments(src, envCallMatch[0].length);
    const firstArg = parseStaticElixirStringAt(src, pos);
    if (firstArg) {
      pos = skipElixirWsAndComments(src, firstArg.end);
      if (src[pos] === ",") {
        const secondArg = parseStaticElixirStringAt(src, skipElixirWsAndComments(src, pos + 1));
        if (secondArg) {
          pos = skipElixirWsAndComments(src, secondArg.end);
          if (src[pos] === ")" && skipElixirWsAndComments(src, pos + 1) >= src.length) {
            return secondArg.value;
          }
        }
      }
    }
  }

  return null;
}

export function stanzaReferencesDbEnvVar(stanzaText) {
  if (typeof stanzaText !== "string" || !stanzaText) return false;
  const len = stanzaText.length;
  let i = 0;
  while (i < len) {
    if (stanzaText[i] === "#") { i = skipElixirNonCode(stanzaText, i); continue; }
    if (stanzaText[i] === '"') {
      const parsed = parseStaticElixirStringAt(stanzaText, i);
      if (parsed) {
        if (parsed.value === "DATABASE_URL" || parsed.value === "PGDATABASE") return true;
        i = parsed.end;
        continue;
      }
      const sk = skipElixirNonCode(stanzaText, i);
      i = sk !== -1 ? sk : i + 1;
      continue;
    }
    const sk = skipElixirNonCode(stanzaText, i);
    if (sk !== -1) { i = sk; continue; }
    if (
      matchElixirKeywordAt(stanzaText, i, "System") &&
      !(i > 0 && (stanzaText[i - 1] === "." || stanzaText[i - 1] === ":"))
    ) {
      let j = skipElixirWsAndComments(stanzaText, i + 6);
      if (stanzaText[j] === ".") {
        j = skipElixirWsAndComments(stanzaText, j + 1);
        if (
          matchElixirKeywordAt(stanzaText, j, "get_env") ||
          matchElixirKeywordAt(stanzaText, j, "fetch_env") ||
          matchElixirKeywordAt(stanzaText, j, "fetch_env!")
        ) {
          return true;
        }
      }
      i += 6;
      continue;
    }
    i += 1;
  }
  return false;
}

export function extractPostgresDbNameFromConfig(configContent, otpApp, repoModule) {
  const stanza = findConfigRepoStanza(configContent, otpApp, repoModule);
  if (!stanza) return null;
  const entries = getStanzaKeywordEntries(stanza.text, otpApp, repoModule);

  const dbEntry = entries.find((e) => e.key === "database");
  if (dbEntry) {
    const literal = extractStaticFallbackStringFromExpr(dbEntry.valueText);
    return isAllowedPostgresDbName(literal) ? validatePostgresDbName(literal) : null;
  }

  const urlEntry = entries.find((e) => e.key === "url");
  if (urlEntry) {
    const literalUrl = extractStaticFallbackStringFromExpr(urlEntry.valueText);
    if (literalUrl && /^(?:postgres(?:ql)?|ecto):\/\//i.test(literalUrl)) {
      try {
        const parsed = new URL(literalUrl.replace(/^(?:postgres(?:ql)?|ecto):\/\//i, "http://"));
        const rawPath = parsed.pathname.replace(/^\/+/, "");
        if (!rawPath || rawPath.includes("/")) return null;
        return isAllowedPostgresDbName(rawPath) ? validatePostgresDbName(rawPath) : null;
      } catch {
        return null;
      }
    }
    return null;
  }

  return null;
}

export function buildPostgresDevExsSnippet({
  otpApp = "demo",
  repoModule = "Demo.Repo",
  dbName = "demo_dev",
} = {}) {
  assertOtpAppAndRepo(otpApp, repoModule);
  const safeDbName = validatePostgresDbName(dbName);
  return (
    `config :${otpApp}, ${repoModule},\n` +
    `  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/${safeDbName}",\n` +
    `  pool_size: 5,\n` +
    `  stacktrace: true,\n` +
    `  show_sensitive_data_on_connection_error: true`
  );
}

export function buildSqliteDevExsSnippet({
  otpApp = "demo",
  repoModule = "Demo.Repo",
  defaultDbFile = "demo_dev.db",
} = {}) {
  assertOtpAppAndRepo(otpApp, repoModule);
  const safeFile = String(defaultDbFile || "");
  if (!SQLITE_DB_FILE_RE.test(safeFile) || safeFile === "." || safeFile === ".." || safeFile.includes("..")) {
    throw new Error("Invalid SQLite database filename");
  }
  return (
    `config :${otpApp}, ${repoModule},\n` +
    `  database: System.get_env("PHX_DB_PATH") || Path.expand("../${safeFile}", __DIR__),\n` +
    `  pool_size: 5,\n` +
    `  stacktrace: true,\n` +
    `  show_sensitive_data_on_connection_error: true`
  );
}

export function patchRepoExAdapter(repoExContent, targetEngine) {
  if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
    return { ok: false, reason: "Unsupported target database engine" };
  }
  const parsed = parseRepoModuleDetailed(repoExContent);
  if (!parsed) return { ok: false, reason: "Could not locate a valid Ecto.Repo module" };
  if (parsed.adapter !== "sqlite" && parsed.adapter !== "postgres") {
    return { ok: false, reason: "Repo adapter is not SQLite3 or Postgres" };
  }
  if (parsed.adapter === targetEngine) {
    return { ok: true, content: repoExContent, changed: false };
  }
  const nextAdapter =
    targetEngine === "postgres" ? "Ecto.Adapters.Postgres" : "Ecto.Adapters.SQLite3";
  const content =
    repoExContent.slice(0, parsed.adapterStart) + nextAdapter + repoExContent.slice(parsed.adapterEnd);
  return { ok: true, content, changed: content !== repoExContent };
}

function applyStanzaReplacement(originalContent, stanza, snippet) {
  const eol = originalContent.includes("\r\n") ? "\r\n" : "\n";
  const lineStart = originalContent.lastIndexOf("\n", stanza.start - 1) + 1;
  const linePrefix = originalContent.slice(lineStart, stanza.start);
  const indent = /^[ \t]*$/.test(linePrefix) ? linePrefix : "";
  const indented = snippet
    .split("\n")
    .map((line, idx) => (idx === 0 ? line : `${indent}${line}`))
    .join(eol);
  return originalContent.slice(0, stanza.start) + indented + originalContent.slice(stanza.end);
}

export function patchDevExsRepoConfig(
  devExsContent,
  { otpApp, repoModule, targetEngine, dbName = "demo_dev", defaultDbFile = null } = {}
) {
  if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
    return { ok: false, reason: "Unsupported target database engine" };
  }
  if (typeof devExsContent !== "string" || !devExsContent) {
    return { ok: false, reason: "config/dev.exs content is empty" };
  }
  const stanza = findConfigRepoStanza(devExsContent, otpApp, repoModule);
  if (!stanza) {
    return { ok: false, reason: "Could not locate an unambiguous Repo stanza in config/dev.exs" };
  }
  let snippet;
  try {
    snippet =
      targetEngine === "postgres"
        ? buildPostgresDevExsSnippet({ otpApp, repoModule, dbName })
        : buildSqliteDevExsSnippet({ otpApp, repoModule, defaultDbFile: defaultDbFile || `${otpApp}_dev.db` });
  } catch (err) {
    return { ok: false, reason: err?.message || "Invalid Repo config parameters" };
  }
  const content = applyStanzaReplacement(devExsContent, stanza, snippet);
  return { ok: true, content, changed: content !== devExsContent };
}

function deriveTestDbName(dbName) {
  const valid = validatePostgresDbName(dbName || "demo_dev");
  let base = valid.endsWith("_dev") ? valid.slice(0, -4) : valid;
  if (!base || !/^[a-z]/.test(base)) base = "demo";
  if (base.length + 5 > 63) base = base.slice(0, 58).replace(/_+$/, "") || "demo";
  return validatePostgresDbName(`${base}_test`);
}

function stanzaHasSandboxPool(stanzaText, otpApp, repoModule) {
  const poolEntry = getStanzaKeywordEntries(stanzaText, otpApp, repoModule).find((e) => e.key === "pool");
  return Boolean(poolEntry && poolEntry.valueText.trim() === "Ecto.Adapters.SQL.Sandbox");
}

export function patchTestExsRepoConfig(
  testExsContent,
  { otpApp, repoModule, targetEngine, dbName = "demo_dev" } = {}
) {
  if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
    return { ok: false, reason: "Unsupported target database engine" };
  }
  if (typeof testExsContent !== "string" || !testExsContent) {
    return { ok: true, content: testExsContent || "", changed: false };
  }
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
    return { ok: false, reason: "Invalid OTP application name" };
  }
  if (typeof repoModule !== "string" || !REPO_MODULE_RE.test(repoModule)) {
    return { ok: false, reason: "Invalid Ecto Repo module name" };
  }

  const stanza = findConfigRepoStanza(testExsContent, otpApp, repoModule);
  if (!stanza) return { ok: true, content: testExsContent, changed: false };

  const keepSandbox = stanzaHasSandboxPool(stanza.text, otpApp, repoModule);
  let snippet;
  try {
    const connLine =
      targetEngine === "postgres"
        ? `  url: "postgres://postgres:postgres@127.0.0.1:5432/${deriveTestDbName(dbName)}",`
        : `  database: Path.expand("../${otpApp}_test.db", __DIR__),`;
    const lines = [
      `config :${otpApp}, ${repoModule},`,
      connLine,
      `  pool_size: 5${keepSandbox ? "," : ""}`,
    ];
    if (keepSandbox) lines.push("  pool: Ecto.Adapters.SQL.Sandbox");
    snippet = lines.join("\n");
  } catch (err) {
    return { ok: false, reason: err?.message || "Invalid test Repo config parameters" };
  }

  const content = applyStanzaReplacement(testExsContent, stanza, snippet);
  return { ok: true, content, changed: content !== testExsContent };
}

export function detectWorkspaceDbConfig({
  mixExsContent = "",
  hasMixExs = false,
  devExsContent = "",
  hasDevExs = false,
  testExsContent = "",
  hasTestExs = false,
  rawRepoCandidates = [],
} = {}) {
  const sortedCandidates = [...rawRepoCandidates].sort((a, b) =>
    a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0
  );

  const mixOtpApp = hasMixExs ? parseMixAppName(mixExsContent) : null;
  const parsedRepos = [];
  for (const cand of sortedCandidates) {
    const checkPath = validateRelativeUploadPath(cand.relPath);
    if (!checkPath.ok || checkPath.path !== cand.relPath || !checkPath.path.startsWith("lib/") || !checkPath.path.endsWith(".ex")) {
      continue;
    }
    const parsed = parseRepoModule(cand.content);
    if (parsed) parsedRepos.push({ relPath: checkPath.path, content: cand.content, ...parsed });
  }

  const soleRepo = parsedRepos.length === 1 ? parsedRepos[0] : null;
  const otpApp = mixOtpApp || soleRepo?.otpApp || null;
  const repoOtpApp = soleRepo?.otpApp || null;
  const repoModule = soleRepo?.moduleName || null;
  const adapter = soleRepo?.adapter || null;
  const devStanza = hasDevExs && otpApp && repoModule ? findConfigRepoStanza(devExsContent, otpApp, repoModule) : null;
  const devConfigDbName = devStanza && otpApp && repoModule ? extractPostgresDbNameFromConfig(devExsContent, otpApp, repoModule) : null;
  const devConfigUsesEnv = devStanza ? stanzaReferencesDbEnvVar(devStanza.text) : false;

  let canAutoSwitch = false;
  let reason = null;
  if (!hasMixExs || !mixOtpApp) reason = "Could not detect OTP application name in mix.exs";
  else if (parsedRepos.length === 0) reason = "Could not locate an Ecto.Repo module under lib";
  else if (parsedRepos.length > 1) reason = "Multiple Ecto.Repo modules detected under lib";
  else if (soleRepo.otpApp !== mixOtpApp) reason = "Repo otp_app does not match mix.exs application name";
  else if (soleRepo.adapter !== "sqlite" && soleRepo.adapter !== "postgres") reason = "Repo uses an unsupported or dynamic Ecto adapter";
  else if (!hasDevExs) reason = "config/dev.exs was not found in workspace";
  else if (!devStanza) reason = "Could not locate an unambiguous Repo configuration stanza in config/dev.exs";
  else canAutoSwitch = true;

  return {
    otpApp,
    mixOtpApp,
    repoOtpApp,
    repoFile: soleRepo?.relPath || null,
    repoFiles: parsedRepos.map((r) => r.relPath),
    repoModule,
    adapter,
    hasMixExs,
    hasDevExs,
    hasTestExs,
    hasDevRepoStanza: Boolean(devStanza),
    devConfigDbName,
    devConfigUsesEnv,
    canAutoSwitch,
    reason,
    mixExsContent,
    repoExContent: soleRepo?.content || "",
    devExsContent,
    testExsContent,
  };
}
