#!/usr/bin/env node
// ============================================================================
// phx.page Operator Abuse Control CLI (Zero External Dependencies)
//
// Commands
//   node scripts/abuse_ctl.mjs ban <cluster|room> <id> [--reason "..."] [--ref "..."]
//   node scripts/abuse_ctl.mjs unban <cluster|room> <id>
//   node scripts/abuse_ctl.mjs status <cluster|room> <id>
//   node scripts/abuse_ctl.mjs list
//
// Reads ABUSE_KV_NAMESPACE_ID, ADMIN_REVOKE_SECRET, and optional
// SIGNAL_ADMIN_URL (default https://signal.phx.page) from process.env or
// git-excluded .local-ops/abuse_admin.env.
// ============================================================================

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const KV_NAMESPACE_ID_RE = /^[0-9a-f]{32}$/i;
export const DEFAULT_SIGNAL_ADMIN_URL = "https://signal.phx.page";

const ENV_KEY_RE = /^[A-Z][A-Z0-9_]*$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const MAX_REASON_LEN = 256;
const MAX_REF_LEN = 128;
const MIN_ADMIN_SECRET_LEN = 32;
const KV_MISSING_KEY_RE = /\b10009\b|key not found|value not found/i;
const KV_AMBIGUOUS_404_RE = /\/values\/[^\s]+\s*-\s*404:\s*Not Found|\b404:\s*Not Found\b/i;
const KV_FATAL_ERROR_RE = /\b10013\b|namespace\s+not\s+found|invalid\s+namespace|unknown\s+namespace|could not find namespace|command not found|not recognized|\bENOENT\b|\b401\b|\b403\b/i;
const CF_ACCOUNT_PATH_RE = /\/accounts\/[0-9a-f]{32}\//gi;
const CMD_FAILED_LINE_RE = /^Command failed:[^\n]*(?:\n|$)/;

function redactSecret(message, secret) {
  let text = String(message ?? "").replace(CF_ACCOUNT_PATH_RE, "/accounts/[REDACTED]/");
  if (typeof secret !== "string" || secret.length === 0) return text;
  const trimmed = secret.trim();
  const candidates = [];
  if (secret.length > 0) candidates.push(secret);
  if (trimmed.length > 0 && trimmed !== secret) candidates.push(trimmed);
  candidates.sort((a, b) => b.length - a.length);
  for (const candidate of candidates) {
    text = text.split(candidate).join("[REDACTED]");
  }
  return text;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..");
export const DEFAULT_ENV_FILE = path.join(REPO_ROOT, ".local-ops", "abuse_admin.env");

export function validateTargetId(kind, id) {
  if (typeof id !== "string" || !id) {
    throw new Error("Target identifier is required");
  }
  if (kind === "cluster") {
    if (!CLUSTER_ID_RE.test(id)) {
      throw new Error("Invalid cluster ID (expected 26 lowercase base32 chars a-z and 2-7)");
    }
    return id;
  }
  if (kind === "room") {
    if (!ROOM_ID_RE.test(id)) {
      throw new Error("Invalid room ID (expected 12 to 64 URL-safe characters)");
    }
    return id;
  }
  throw new Error('Target kind must be "cluster" or "room"');
}

export function validateSignalAdminUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || DEFAULT_SIGNAL_ADMIN_URL).trim());
  } catch {
    throw new Error("Invalid SIGNAL_ADMIN_URL");
  }
  const isLocal =
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !(isLocal && parsed.protocol === "http:")) {
    throw new Error("SIGNAL_ADMIN_URL must use https (or http on localhost for testing)");
  }
  if (parsed.username || parsed.password) {
    throw new Error("SIGNAL_ADMIN_URL must not embed credentials");
  }
  return parsed.origin;
}

export function parseEnvFileContent(raw) {
  const out = {};
  if (typeof raw !== "string") return out;
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const withoutExport = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed;
    const eqIdx = withoutExport.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = withoutExport.slice(0, eqIdx).trim();
    if (!ENV_KEY_RE.test(key)) continue;
    let val = withoutExport.slice(eqIdx + 1).trim();
    if (
      val.length >= 2 &&
      ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))
    ) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

export function loadAbuseConfig({ env = process.env, envFilePath = DEFAULT_ENV_FILE } = {}) {
  let fileVars = {};
  if (envFilePath && fs.existsSync(envFilePath)) {
    fileVars = parseEnvFileContent(fs.readFileSync(envFilePath, "utf8"));
  }
  const pick = (name) => {
    if (typeof env?.[name] === "string" && env[name].trim() !== "") {
      return env[name].trim();
    }
    if (typeof fileVars[name] === "string" && fileVars[name].trim() !== "") {
      return fileVars[name].trim();
    }
    return "";
  };

  return {
    namespaceId: pick("ABUSE_KV_NAMESPACE_ID"),
    adminRevokeSecret: pick("ADMIN_REVOKE_SECRET"),
    signalAdminUrl: validateSignalAdminUrl(pick("SIGNAL_ADMIN_URL") || DEFAULT_SIGNAL_ADMIN_URL),
  };
}

export function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv.map(String) : [];
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help") {
    return { command: "help" };
  }

  const command = args[0];
  if (command === "list") {
    if (args.length !== 1) {
      throw new Error("Unexpected arguments for list command");
    }
    return { command: "list" };
  }

  if (command === "unban" || command === "status") {
    if (args.length !== 3) {
      throw new Error(`Expected syntax "${command} <cluster|room> <id>"`);
    }
    const kind = args[1];
    const id = validateTargetId(kind, args[2]);
    return { command, kind, id, key: `${kind}:${id}` };
  }

  if (command === "ban") {
    if (args.length < 3) {
      throw new Error('Expected syntax "ban <cluster|room> <id> [--reason "..."] [--ref "..."]"');
    }
    const kind = args[1];
    const id = validateTargetId(kind, args[2]);
    let reason = "";
    let ref = "";
    for (let i = 3; i < args.length; i++) {
      const flag = args[i];
      if (flag === "--reason") {
        if (i + 1 >= args.length) throw new Error("Missing value after --reason");
        reason = args[++i].trim();
        if (!reason || reason.length > MAX_REASON_LEN || CONTROL_CHAR_RE.test(reason)) {
          throw new Error("Invalid --reason value (1 to 256 printable chars)");
        }
      } else if (flag === "--ref") {
        if (i + 1 >= args.length) throw new Error("Missing value after --ref");
        ref = args[++i].trim();
        if (!ref || ref.length > MAX_REF_LEN || CONTROL_CHAR_RE.test(ref)) {
          throw new Error("Invalid --ref value (1 to 128 printable chars)");
        }
      } else {
        throw new Error(`Unknown option "${flag}"`);
      }
    }
    return {
      command: "ban",
      kind,
      id,
      key: `${kind}:${id}`,
      reason: reason || "Acceptable Use Policy violation",
      ref: ref || null,
    };
  }

  throw new Error(`Unknown command "${command}"`);
}

export function buildWranglerKvArgs(action, { namespaceId, key = null, value = null, prefix = null }) {
  if (!KV_NAMESPACE_ID_RE.test(String(namespaceId || ""))) {
    throw new Error("ABUSE_KV_NAMESPACE_ID must be a 32-character hex Cloudflare KV namespace ID");
  }
  const base = ["wrangler", "kv", "key", action, "--remote", "--namespace-id", namespaceId];
  if (action === "list") {
    if (prefix !== null && prefix !== undefined) {
      if (typeof prefix !== "string" || !/^(?:cluster:[a-z2-7]{26}|room:[A-Za-z0-9_-]{12,64})$/.test(prefix)) {
        throw new Error("Invalid KV abuse blocklist prefix");
      }
      return [...base, "--prefix", prefix];
    }
    return base;
  }
  if (typeof key !== "string" || !/^(?:cluster:[a-z2-7]{26}|room:[A-Za-z0-9_-]{12,64})$/.test(key)) {
    throw new Error("Invalid KV abuse blocklist key");
  }
  if (action === "put") {
    if (typeof value !== "string" || !value) {
      throw new Error("KV put requires a non-empty value");
    }
    return [...base, key, value];
  }
  if (action === "get" || action === "delete") {
    return [...base, key];
  }
  throw new Error(`Unsupported KV action "${action}"`);
}

export async function runAbuseCommand(
  parsed,
  config,
  {
    execFileSyncImpl = execFileSync,
    fetchImpl = globalThis.fetch,
    nowIso = () => new Date().toISOString(),
  } = {}
) {
  if (parsed.command === "help") {
    return {
      ok: true,
      output: [
        "Usage",
        '  node scripts/abuse_ctl.mjs ban <cluster|room> <id> [--reason "..."] [--ref "..."]',
        "  node scripts/abuse_ctl.mjs unban <cluster|room> <id>",
        "  node scripts/abuse_ctl.mjs status <cluster|room> <id>",
        "  node scripts/abuse_ctl.mjs list",
      ].join("\n"),
    };
  }

  const rawSecret = typeof config?.adminRevokeSecret === "string" ? config.adminRevokeSecret : "";

  const runWrangler = (action, opts = {}) => {
    const args = buildWranglerKvArgs(action, { namespaceId: config.namespaceId, ...opts });
    try {
      return execFileSyncImpl("npx", args, {
        cwd: REPO_ROOT,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        shell: false,
      });
    } catch (err) {
      const wrapped = new Error(redactSecret(err?.message || String(err), rawSecret));
      if (err?.stderr !== undefined) wrapped.stderr = redactSecret(err.stderr, rawSecret);
      if (err?.stdout !== undefined) wrapped.stdout = redactSecret(err.stdout, rawSecret);
      if (err?.code !== undefined) wrapped.code = err.code;
      throw wrapped;
    }
  };

  if (parsed.command === "list") {
    const stdout = runWrangler("list");
    return { ok: true, action: "list", raw: stdout };
  }

  if (parsed.command === "status") {
    try {
      const stdout = runWrangler("get", { key: parsed.key });
      return { ok: true, action: "status", blocked: true, key: parsed.key, value: stdout.trim() };
    } catch (err) {
      if (err?.code === "ENOENT") {
        throw err;
      }
      const cleanedMessage = String(err?.message || "").replace(CMD_FAILED_LINE_RE, "");
      const combined = `${err?.stderr || ""}\n${err?.stdout || ""}\n${cleanedMessage}`;
      if (KV_FATAL_ERROR_RE.test(combined)) {
        throw err;
      }
      if (KV_MISSING_KEY_RE.test(combined)) {
        return { ok: true, action: "status", blocked: false, key: parsed.key, value: null };
      }
      if (KV_AMBIGUOUS_404_RE.test(combined)) {
        // Wrangler v4 returns a bare "404: Not Found" for both missing keys and invalid namespaces.
        // Confirm the namespace exists (fail-closed) via a prefix-scoped key list before returning unblocked.
        const listStdout = runWrangler("list", { prefix: parsed.key });
        let entries;
        try {
          entries = JSON.parse(listStdout.trim() || "[]");
        } catch {
          throw err;
        }
        if (Array.isArray(entries) && !entries.some((entry) => entry?.name === parsed.key)) {
          return { ok: true, action: "status", blocked: false, key: parsed.key, value: null };
        }
      }
      throw err;
    }
  }

  if (parsed.command === "unban") {
    runWrangler("delete", { key: parsed.key });
    return { ok: true, action: "unban", key: parsed.key };
  }

  if (parsed.command === "ban") {
    const trimmedSecret = rawSecret.trim();
    if (trimmedSecret.length < MIN_ADMIN_SECRET_LEN) {
      throw new Error("ADMIN_REVOKE_SECRET must be configured with at least 32 characters");
    }
    const payload = {
      kind: parsed.kind,
      id: parsed.id,
      reason: parsed.reason,
      ...(parsed.ref ? { ref: parsed.ref } : {}),
      bannedAt: nowIso(),
    };
    runWrangler("put", { key: parsed.key, value: JSON.stringify(payload) });

    const revokeUrl = `${validateSignalAdminUrl(config.signalAdminUrl)}/__admin/revoke`;
    let res;
    try {
      res = await fetchImpl(revokeUrl, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${trimmedSecret}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          kind: parsed.kind,
          id: parsed.id,
          reason: parsed.reason,
        }),
      });
    } catch (err) {
      const safeErr = redactSecret(err?.message || String(err), rawSecret);
      throw new Error(
        `KV blocklist entry saved for ${parsed.key}, so edge and new connections are blocked, but live socket revoke failed (${safeErr})`
      );
    }
    let text;
    try {
      text = await res.text();
    } catch (err) {
      const safeErr = redactSecret(err?.message || String(err), rawSecret);
      throw new Error(
        `KV blocklist entry saved for ${parsed.key}, so edge and new connections are blocked, but reading live socket revoke response failed (${safeErr})`
      );
    }
    let revokeBody = null;
    try {
      revokeBody = JSON.parse(text);
    } catch {
      revokeBody = { raw: text };
    }
    if (!res.ok) {
      const safeText = redactSecret(text, rawSecret);
      throw new Error(
        `KV blocklist entry saved for ${parsed.key}, so edge and new connections are blocked, but live socket revoke failed with HTTP ${res.status} (${safeText})`
      );
    }
    return {
      ok: true,
      action: "ban",
      key: parsed.key,
      kvPayload: payload,
      revoke: revokeBody,
    };
  }

  throw new Error(`Unsupported command "${parsed.command}"`);
}

async function main() {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.command === "help") {
    const res = await runAbuseCommand(parsed, {});
    console.log(res.output);
    return;
  }
  const config = loadAbuseConfig();
  const result = await runAbuseCommand(parsed, config);
  console.log(JSON.stringify(result, null, 2));
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectEntry) {
  main().catch((err) => {
    const envSecret = process.env.ADMIN_REVOKE_SECRET || "";
    console.error(redactSecret(err?.message || String(err), envSecret));
    process.exit(1);
  });
}
