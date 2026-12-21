#!/usr/bin/env node
// ============================================================================
// Idempotent Cloudflare DNS hardening tool for phx.page and custom domains.
// Defaults to read-only --dry-run mode. Use --apply to write changes or
// --verify for token-free live DoH inspection.
// ============================================================================
import { pathToFileURL } from "node:url";

export const DEFAULT_SITE_DOMAIN = "phx.page";
export const DEFAULT_CLUSTER_DOMAIN = "phx.direct";
export const DESIRED_DMARC = "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;";
export const DESIRED_SPF = "v=spf1 -all";
export const DESIRED_NULL_DKIM = "v=DKIM1; p=";
export const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";
export const CLOUDFLARE_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";

export const CLOUDFLARE_CAA_RECORDS = Object.freeze([
  Object.freeze({ flags: 0, tag: "issue", value: "letsencrypt.org" }),
  Object.freeze({ flags: 0, tag: "issue", value: "pki.goog; cansignhttpexchanges=yes" }),
  Object.freeze({ flags: 0, tag: "issue", value: "ssl.com" }),
  Object.freeze({ flags: 0, tag: "issuewild", value: "letsencrypt.org" }),
  Object.freeze({ flags: 0, tag: "issuewild", value: "pki.goog; cansignhttpexchanges=yes" }),
  Object.freeze({ flags: 0, tag: "issuewild", value: "ssl.com" }),
]);

const DOMAIN_REGEX =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const CONTROL_CHAR_REGEX = /[\u0000-\u001f\u007f]/;
const PSL_PR_REGEX = /^[1-9][0-9]*$/;
const DNS_TYPE_NUM = Object.freeze({
  MX: 15,
  TXT: 16,
  CAA: 257,
});

export const USAGE_TEXT = [
  "Cloudflare DNS hardening tool for phx.page and custom domains",
  "",
  "Usage",
  "  node infra/site/apply_dns_hardening.mjs [options]",
  "",
  "Modes",
  "  --dry-run                 Read-only plan preview via Cloudflare API (default)",
  "  --apply                   Write planned DNS changes via Cloudflare API",
  "  --verify                  Read-only live DNS check via Cloudflare DoH (no token required)",
  "",
  "Options",
  "  --site-domain <domain>    Primary site domain (default PHX_SITE_DOMAIN or phx.page, or none)",
  "  --cluster-domain <domain> Cluster domain (default PHX_CLUSTER_DOMAIN or phx.direct, or none)",
  "  --domains <d1,d2>         Comma-separated list of arbitrary domains to target",
  "  --force-null-mx           Apply Null MX, strict SPF, and Null DKIM even when active MX exists",
  "  --psl-pr <integer>        Upsert _psl.<cluster-domain> TXT pointing to the PSL PR number",
  "  -h, --help                Show this help text",
  "",
  "Environment variables",
  "  CLOUDFLARE_API_TOKEN      Required for --dry-run and --apply, not needed for --verify",
  "  PHX_SITE_DOMAIN           Optional default override for --site-domain",
  "  PHX_CLUSTER_DOMAIN        Optional default override for --cluster-domain",
  "",
  "Minimum scoped Cloudflare API Token permissions",
  "  Zone / Zone / Read        Limited to the target zones",
  "  Zone / DNS / Edit         Limited to the target zones (DNS Read is enough for --dry-run)",
].join("\n");

export function normalizeDomain(input) {
  if (typeof input !== "string" || input.length === 0) {
    throw new Error("Domain must be a non-empty string");
  }
  if (CONTROL_CHAR_REGEX.test(input)) {
    throw new Error("Domain must not contain control characters");
  }
  if (/\s/.test(input)) {
    throw new Error(`Domain must not contain whitespace (${input})`);
  }
  if (input.endsWith(".")) {
    throw new Error(`Domain must not end with a trailing dot (${input})`);
  }
  const normalized = input.toLowerCase();
  if (normalized.length > 253 || !DOMAIN_REGEX.test(normalized)) {
    throw new Error(`Invalid domain name (${input})`);
  }
  return normalized;
}

export function validatePslPr(raw) {
  const text = typeof raw === "number" && Number.isInteger(raw) ? String(raw) : raw;
  if (typeof text !== "string" || !PSL_PR_REGEX.test(text)) {
    throw new Error(
      `Invalid --psl-pr value (${String(raw)}), expected a positive integer without slashes`
    );
  }
  return text;
}

export function buildPslTxtValue(pslPr) {
  const validated = validatePslPr(pslPr);
  return `https://github.com/publicsuffix/list/pull/${validated}`;
}

export function normalizeRecordName(name) {
  if (typeof name !== "string") return "";
  return name.trim().toLowerCase().replace(/\.$/, "");
}

export function normalizeTxtContent(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"')) {
    return trimmed;
  }

  let index = 0;
  let combined = "";
  let segmentCount = 0;

  while (index < trimmed.length) {
    while (index < trimmed.length && /\s/.test(trimmed[index])) {
      index += 1;
    }
    if (index >= trimmed.length) break;
    if (trimmed[index] !== '"') {
      return trimmed;
    }
    index += 1;
    let segment = "";
    let closed = false;
    while (index < trimmed.length) {
      const ch = trimmed[index];
      if (ch === "\\" && index + 1 < trimmed.length) {
        segment += trimmed[index + 1];
        index += 2;
        continue;
      }
      if (ch === '"') {
        closed = true;
        index += 1;
        break;
      }
      segment += ch;
      index += 1;
    }
    if (!closed) {
      return trimmed;
    }
    combined += segment;
    segmentCount += 1;
  }

  return segmentCount > 0 ? combined : trimmed;
}

function normalizeCaaValue(value) {
  if (typeof value !== "string") return "";
  return normalizeTxtContent(value)
    .trim()
    .replace(/\s*;\s*/g, "; ")
    .toLowerCase();
}

function parseCaaHexWire(raw) {
  const match = raw.match(/^\\#\s+(\d+)\s+([0-9a-fA-F\s]+)$/);
  if (!match) return null;
  const expectedLen = Number(match[1]);
  const hex = match[2].replace(/\s+/g, "");
  if (hex.length !== expectedLen * 2 || expectedLen < 2) return null;
  const bytes = Buffer.from(hex, "hex");
  const flags = bytes[0];
  const tagLen = bytes[1];
  if (2 + tagLen > bytes.length) return null;
  const tag = bytes.subarray(2, 2 + tagLen).toString("ascii").toLowerCase();
  const value = bytes.subarray(2 + tagLen).toString("ascii");
  return { flags, tag, value: normalizeCaaValue(value) };
}

export function extractCaaTuple(record) {
  if (!record || typeof record !== "object") return null;
  if (record.data && typeof record.data === "object" && record.data.tag !== undefined) {
    return {
      flags: Number(record.data.flags ?? 0),
      tag: String(record.data.tag).trim().toLowerCase(),
      value: normalizeCaaValue(String(record.data.value ?? "")),
    };
  }
  const raw = typeof record.content === "string" ? record.content.trim() : "";
  if (!raw) return null;
  const wire = parseCaaHexWire(raw);
  if (wire) return wire;
  const match = raw.match(/^(\d+)\s+([a-zA-Z0-9]+)\s+(.+)$/);
  if (!match) return null;
  return {
    flags: Number(match[1]),
    tag: match[2].toLowerCase(),
    value: normalizeCaaValue(match[3]),
  };
}

function caaKey(tuple) {
  return `${tuple.flags}|${tuple.tag}|${tuple.value}`;
}

export function isNullMxRecord(record) {
  if (!record || String(record.type ?? "").toUpperCase() !== "MX") return false;
  const target = String(record.content ?? "").trim();
  return target === "." || target === "";
}

function isCustomDkimValue(content) {
  const normalized = normalizeTxtContent(content);
  return /\bp=[^;\s]+/i.test(normalized);
}

function normalizeMxTarget(target) {
  const trimmed = String(target ?? "").trim();
  if (trimmed === "." || trimmed === "") return ".";
  return trimmed.toLowerCase().replace(/\.$/, "");
}

function redactSecrets(message, token) {
  let text = String(message ?? "");
  if (typeof token !== "string" || token.length === 0) return text;
  const trimmed = token.trim();
  const candidates = [];
  if (token.length > 0) candidates.push(token);
  if (trimmed.length > 0 && trimmed !== token) candidates.push(trimmed);
  candidates.sort((a, b) => b.length - a.length);
  for (const candidate of candidates) {
    text = text.split(candidate).join("[REDACTED]");
  }
  return text;
}

function readOptionValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next.startsWith("-")) {
    throw new Error(`Missing value for ${flagName}`);
  }
  return next;
}

function parseDomainOrNone(raw, label) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error(`Missing value for ${label}`);
  }
  if (CONTROL_CHAR_REGEX.test(raw)) {
    throw new Error(`Invalid control characters in ${label}`);
  }
  if (raw.toLowerCase() === "none") {
    return null;
  }
  return normalizeDomain(raw);
}

function appendUnique(list, value) {
  if (value && !list.includes(value)) {
    list.push(value);
  }
}

export function parseArgs(argv = [], env = process.env) {
  let help = false;
  let apply = false;
  let explicitDryRun = false;
  let verify = false;
  let forceNullMx = false;
  let explicitSiteDomain;
  let explicitClusterDomain;
  let explicitDomainsRaw;
  let pslPrRaw;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
      continue;
    }
    if (arg === "--apply") {
      apply = true;
      continue;
    }
    if (arg === "--dry-run") {
      explicitDryRun = true;
      continue;
    }
    if (arg === "--verify") {
      verify = true;
      continue;
    }
    if (arg === "--force-null-mx") {
      forceNullMx = true;
      continue;
    }
    if (arg === "--site-domain") {
      explicitSiteDomain = readOptionValue(argv, i, "--site-domain");
      i += 1;
      continue;
    }
    if (arg.startsWith("--site-domain=")) {
      explicitSiteDomain = arg.slice("--site-domain=".length);
      continue;
    }
    if (arg === "--cluster-domain") {
      explicitClusterDomain = readOptionValue(argv, i, "--cluster-domain");
      i += 1;
      continue;
    }
    if (arg.startsWith("--cluster-domain=")) {
      explicitClusterDomain = arg.slice("--cluster-domain=".length);
      continue;
    }
    if (arg === "--domains") {
      explicitDomainsRaw = readOptionValue(argv, i, "--domains");
      i += 1;
      continue;
    }
    if (arg.startsWith("--domains=")) {
      explicitDomainsRaw = arg.slice("--domains=".length);
      continue;
    }
    if (arg === "--psl-pr") {
      pslPrRaw = readOptionValue(argv, i, "--psl-pr");
      i += 1;
      continue;
    }
    if (arg.startsWith("--psl-pr=")) {
      pslPrRaw = arg.slice("--psl-pr=".length);
      continue;
    }
    throw new Error(`Unknown argument (${arg})`);
  }

  if (help) {
    return {
      help: true,
      apply: false,
      dryRun: true,
      verify: false,
      forceNullMx,
      siteDomain: null,
      clusterDomain: null,
      domains: [],
      pslPr: null,
    };
  }

  if (apply && explicitDryRun) {
    throw new Error("Cannot combine --apply with --dry-run");
  }
  if (apply && verify) {
    throw new Error("Cannot combine --apply with --verify");
  }
  if (explicitDryRun && verify) {
    throw new Error("Cannot combine --dry-run with --verify");
  }

  const domains = [];
  let siteDomain = null;
  let clusterDomain = null;

  if (explicitDomainsRaw !== undefined) {
    if (CONTROL_CHAR_REGEX.test(explicitDomainsRaw)) {
      throw new Error("Invalid control characters in --domains");
    }
    const parts = explicitDomainsRaw.split(",");
    if (parts.length === 0 || parts.some((part) => part.trim().length === 0)) {
      throw new Error("Invalid empty entry in --domains");
    }
    for (const part of parts) {
      appendUnique(domains, normalizeDomain(part.trim()));
    }
    if (explicitSiteDomain !== undefined) {
      siteDomain = parseDomainOrNone(explicitSiteDomain, "--site-domain");
      appendUnique(domains, siteDomain);
    }
    if (explicitClusterDomain !== undefined) {
      clusterDomain = parseDomainOrNone(explicitClusterDomain, "--cluster-domain");
      appendUnique(domains, clusterDomain);
    }
  } else {
    const rawSite =
      explicitSiteDomain !== undefined
        ? explicitSiteDomain
        : env.PHX_SITE_DOMAIN || DEFAULT_SITE_DOMAIN;
    const rawCluster =
      explicitClusterDomain !== undefined
        ? explicitClusterDomain
        : env.PHX_CLUSTER_DOMAIN || DEFAULT_CLUSTER_DOMAIN;

    siteDomain = parseDomainOrNone(rawSite, "--site-domain");
    clusterDomain = parseDomainOrNone(rawCluster, "--cluster-domain");
    appendUnique(domains, siteDomain);
    appendUnique(domains, clusterDomain);
  }

  if (domains.length === 0) {
    throw new Error("At least one target domain is required");
  }

  let pslPr = null;
  if (pslPrRaw !== undefined) {
    pslPr = validatePslPr(pslPrRaw);
    if (!clusterDomain) {
      throw new Error("--psl-pr requires a cluster domain via --cluster-domain");
    }
  }

  return {
    help: false,
    apply,
    dryRun: !apply && !verify,
    verify,
    forceNullMx,
    siteDomain,
    clusterDomain,
    domains,
    pslPr,
  };
}

export function planZoneChanges(domainInput, existingRecords = [], options = {}) {
  const domain = normalizeDomain(domainInput);
  const forceNullMx = Boolean(options.forceNullMx);
  const pslPr =
    options.pslPr !== undefined && options.pslPr !== null
      ? validatePslPr(options.pslPr)
      : null;

  const records = Array.isArray(existingRecords) ? existingRecords : [];
  const creates = [];
  const updates = [];
  const unchanged = [];
  const preserved = [];
  const notes = [];

  const dmarcName = `_dmarc.${domain}`;
  const dkimName = `*._domainkey.${domain}`;
  const pslName = `_psl.${domain}`;

  // 1. DMARC record at _dmarc.<domain>
  const dmarcTxtRecords = records.filter(
    (r) => String(r.type ?? "").toUpperCase() === "TXT" && normalizeRecordName(r.name) === dmarcName
  );
  const existingDmarcRecords = dmarcTxtRecords.filter((r) =>
    /^v=DMARC1\b/i.test(normalizeTxtContent(r.content))
  );
  const targetDmarc = existingDmarcRecords[0] ?? null;

  if (existingDmarcRecords.length > 1) {
    notes.push(
      `Multiple DMARC TXT records exist at ${dmarcName}; updating only the first record`
    );
  }

  if (!targetDmarc) {
    creates.push({
      key: "dmarc",
      reason: "Create strict DMARC reject policy",
      payload: {
        type: "TXT",
        name: dmarcName,
        content: DESIRED_DMARC,
        ttl: 1,
        proxied: false,
      },
    });
  } else if (normalizeTxtContent(targetDmarc.content) === DESIRED_DMARC) {
    unchanged.push({
      key: "dmarc",
      reason: "Strict DMARC policy already present",
      recordId: targetDmarc.id ?? null,
      type: "TXT",
      name: dmarcName,
    });
  } else {
    updates.push({
      key: "dmarc",
      reason: "Upgrade existing DMARC record to strict reject policy",
      recordId: targetDmarc.id,
      previous: normalizeTxtContent(targetDmarc.content),
      payload: {
        type: "TXT",
        name: dmarcName,
        content: DESIRED_DMARC,
        ttl: 1,
        proxied: false,
      },
    });
  }

  // 2. Cloudflare Universal SSL CAA records at <domain>
  const existingCaaRecords = records.filter(
    (r) => String(r.type ?? "").toUpperCase() === "CAA" && normalizeRecordName(r.name) === domain
  );
  const existingCaaMap = new Map();
  for (const record of existingCaaRecords) {
    const tuple = extractCaaTuple(record);
    if (tuple) {
      const key = caaKey(tuple);
      if (!existingCaaMap.has(key)) {
        existingCaaMap.set(key, record);
      }
    }
  }

  for (const desiredCaa of CLOUDFLARE_CAA_RECORDS) {
    const desiredTuple = {
      flags: desiredCaa.flags,
      tag: desiredCaa.tag.toLowerCase(),
      value: normalizeCaaValue(desiredCaa.value),
    };
    const match = existingCaaMap.get(caaKey(desiredTuple));
    const entryKey = `caa.${desiredCaa.tag}.${desiredCaa.value}`;
    if (match) {
      unchanged.push({
        key: entryKey,
        reason: "Cloudflare Universal SSL CAA record already present",
        recordId: match.id ?? null,
        type: "CAA",
        name: domain,
      });
    } else {
      creates.push({
        key: entryKey,
        reason: "Add Cloudflare Universal SSL CAA record",
        payload: {
          type: "CAA",
          name: domain,
          data: {
            flags: desiredCaa.flags,
            tag: desiredCaa.tag,
            value: desiredCaa.value,
          },
          ttl: 1,
          proxied: false,
        },
      });
    }
  }

  // 3. Detect active non-Null MX records at <domain>
  const apexMxRecords = records.filter(
    (r) => String(r.type ?? "").toUpperCase() === "MX" && normalizeRecordName(r.name) === domain
  );
  const nullMxRecords = apexMxRecords.filter((r) => isNullMxRecord(r));
  const activeMxRecords = apexMxRecords.filter((r) => !isNullMxRecord(r));
  const hasActiveMx = activeMxRecords.length > 0;
  const activeMxTargets = activeMxRecords.map((r) => normalizeMxTarget(r.content));

  // 4. Null MX handling
  if (hasActiveMx && !forceNullMx) {
    preserved.push({
      key: "mx",
      reason: "Active MX records detected and preserved",
      type: "MX",
      name: domain,
      records: activeMxTargets,
    });
  } else {
    if (hasActiveMx && forceNullMx) {
      notes.push(
        `Active MX records remain untouched on ${domain} because this script never deletes records`
      );
    }
    const existingNullMx = nullMxRecords[0] ?? null;
    if (!existingNullMx) {
      creates.push({
        key: "mx",
        reason: "Add RFC 7505 Null MX record",
        payload: {
          type: "MX",
          name: domain,
          content: ".",
          priority: 0,
          ttl: 1,
          proxied: false,
        },
      });
    } else if (Number(existingNullMx.priority) === 0 && isNullMxRecord(existingNullMx)) {
      unchanged.push({
        key: "mx",
        reason: "RFC 7505 Null MX record already present",
        recordId: existingNullMx.id ?? null,
        type: "MX",
        name: domain,
      });
    } else {
      updates.push({
        key: "mx",
        reason: "Normalize existing Null MX record priority to 0",
        recordId: existingNullMx.id,
        previous: `${existingNullMx.priority} ${existingNullMx.content}`,
        payload: {
          type: "MX",
          name: domain,
          content: ".",
          priority: 0,
          ttl: 1,
          proxied: false,
        },
      });
    }
  }

  // 5. Strict SPF at <domain> (never touch unrelated root TXT records)
  const existingSpfRecords = records.filter(
    (r) =>
      String(r.type ?? "").toUpperCase() === "TXT" &&
      normalizeRecordName(r.name) === domain &&
      /^v=spf1(?:\s|$)/i.test(normalizeTxtContent(r.content))
  );

  if (existingSpfRecords.length === 0) {
    creates.push({
      key: "spf",
      reason: "Add strict deny-all SPF record",
      payload: {
        type: "TXT",
        name: domain,
        content: DESIRED_SPF,
        ttl: 1,
        proxied: false,
      },
    });
  } else {
    const existingSpf = existingSpfRecords[0];
    const currentSpfValue = normalizeTxtContent(existingSpf.content);
    if (currentSpfValue === DESIRED_SPF) {
      unchanged.push({
        key: "spf",
        reason: "Strict SPF record already present",
        recordId: existingSpf.id ?? null,
        type: "TXT",
        name: domain,
      });
    } else if (forceNullMx) {
      updates.push({
        key: "spf",
        reason: "Override existing SPF record with strict deny-all policy",
        recordId: existingSpf.id,
        previous: currentSpfValue,
        payload: {
          type: "TXT",
          name: domain,
          content: DESIRED_SPF,
          ttl: 1,
          proxied: false,
        },
      });
    } else {
      preserved.push({
        key: "spf",
        reason: "Existing SPF record preserved",
        type: "TXT",
        name: domain,
        records: existingSpfRecords.map((r) => normalizeTxtContent(r.content)),
      });
    }
  }

  // 6. Null DKIM wildcard at *._domainkey.<domain>
  if (hasActiveMx && !forceNullMx) {
    preserved.push({
      key: "dkim",
      reason: "Skipped Null DKIM because active MX records are preserved",
      type: "TXT",
      name: dkimName,
      records: [],
    });
  } else {
    const existingWildcardDkim = records.filter(
      (r) =>
        String(r.type ?? "").toUpperCase() === "TXT" &&
        normalizeRecordName(r.name) === dkimName &&
        /^v=DKIM1\b/i.test(normalizeTxtContent(r.content))
    );
    const targetDkim = existingWildcardDkim[0] ?? null;

    if (!targetDkim) {
      creates.push({
        key: "dkim",
        reason: "Add Null DKIM wildcard record",
        payload: {
          type: "TXT",
          name: dkimName,
          content: DESIRED_NULL_DKIM,
          ttl: 1,
          proxied: false,
        },
      });
    } else {
      const currentDkim = normalizeTxtContent(targetDkim.content);
      if (currentDkim === DESIRED_NULL_DKIM) {
        unchanged.push({
          key: "dkim",
          reason: "Null DKIM wildcard record already present",
          recordId: targetDkim.id ?? null,
          type: "TXT",
          name: dkimName,
        });
      } else if (isCustomDkimValue(currentDkim) && !forceNullMx) {
        preserved.push({
          key: "dkim",
          reason: "Custom DKIM record preserved",
          type: "TXT",
          name: dkimName,
          records: [currentDkim],
        });
      } else {
        updates.push({
          key: "dkim",
          reason: "Update Null DKIM wildcard record",
          recordId: targetDkim.id,
          previous: currentDkim,
          payload: {
            type: "TXT",
            name: dkimName,
            content: DESIRED_NULL_DKIM,
            ttl: 1,
            proxied: false,
          },
        });
      }
    }
  }

  // 7. Optional Public Suffix List verification TXT at _psl.<clusterDomain>
  if (pslPr !== null) {
    const desiredPsl = buildPslTxtValue(pslPr);
    const existingPslRecords = records.filter(
      (r) => String(r.type ?? "").toUpperCase() === "TXT" && normalizeRecordName(r.name) === pslName
    );
    const targetPsl = existingPslRecords[0] ?? null;

    if (!targetPsl) {
      creates.push({
        key: "psl",
        reason: "Add Public Suffix List pull request verification TXT",
        payload: {
          type: "TXT",
          name: pslName,
          content: desiredPsl,
          ttl: 1,
          proxied: false,
        },
      });
    } else if (normalizeTxtContent(targetPsl.content) === desiredPsl) {
      unchanged.push({
        key: "psl",
        reason: "Public Suffix List verification TXT already present",
        recordId: targetPsl.id ?? null,
        type: "TXT",
        name: pslName,
      });
    } else {
      updates.push({
        key: "psl",
        reason: "Update Public Suffix List pull request verification TXT",
        recordId: targetPsl.id,
        previous: normalizeTxtContent(targetPsl.content),
        payload: {
          type: "TXT",
          name: pslName,
          content: desiredPsl,
          ttl: 1,
          proxied: false,
        },
      });
    }
  }

  return {
    domain,
    hasActiveMx,
    activeMxRecords: activeMxTargets,
    creates,
    updates,
    unchanged,
    preserved,
    notes,
  };
}

async function cfApiRequest({
  url,
  method = "GET",
  apiToken,
  body,
  fetchImpl = globalThis.fetch,
}) {
  const rawToken = typeof apiToken === "string" ? apiToken : "";
  const trimmedToken = rawToken.trim();
  if (trimmedToken.length === 0) {
    throw new Error("Missing CLOUDFLARE_API_TOKEN environment variable");
  }
  if (typeof fetchImpl !== "function") {
    throw new Error("Fetch implementation is required");
  }

  const headers = {
    Authorization: `Bearer ${trimmedToken}`,
    Accept: "application/json",
  };
  const init = { method, headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetchImpl(url, init);
  } catch (err) {
    throw new Error(
      redactSecrets(`Cloudflare API network error (${err?.message || String(err)})`, rawToken)
    );
  }

  let json;
  try {
    json = await response.json();
  } catch {
    throw new Error(
      redactSecrets(`Cloudflare API returned invalid JSON (HTTP ${response.status})`, rawToken)
    );
  }

  if (!response.ok || json?.success === false) {
    const apiErrors = Array.isArray(json?.errors)
      ? json.errors
          .map((e) => `${e?.code ?? "unknown"} ${e?.message ?? "error"}`)
          .join("; ")
      : "";
    const detail = apiErrors ? ` (${apiErrors})` : "";
    throw new Error(
      redactSecrets(`Cloudflare API request failed with HTTP ${response.status}${detail}`, rawToken)
    );
  }

  return json;
}

function zoneLookupCandidates(domain) {
  const labels = normalizeDomain(domain).split(".");
  const candidates = [];
  for (let i = 0; i <= labels.length - 2; i += 1) {
    candidates.push(labels.slice(i).join("."));
  }
  return candidates;
}

export async function lookupZone(
  domainInput,
  { apiToken, fetchImpl = globalThis.fetch, apiBase = CLOUDFLARE_API_BASE } = {}
) {
  const domain = normalizeDomain(domainInput);
  const candidates = zoneLookupCandidates(domain);

  for (const candidate of candidates) {
    const url = `${apiBase}/zones?name=${encodeURIComponent(candidate)}&per_page=50`;
    const json = await cfApiRequest({ url, method: "GET", apiToken, fetchImpl });
    const zones = Array.isArray(json.result) ? json.result : [];
    const exact = zones.find(
      (z) => typeof z?.name === "string" && z.name.toLowerCase() === candidate
    );
    if (exact && exact.id) {
      return { id: exact.id, name: exact.name.toLowerCase() };
    }
  }

  throw new Error(
    `No accessible Cloudflare zone matched ${domain}; verify Zone / Zone / Read token scope`
  );
}

export async function listDnsRecords(
  zoneId,
  { apiToken, fetchImpl = globalThis.fetch, apiBase = CLOUDFLARE_API_BASE } = {}
) {
  if (typeof zoneId !== "string" || zoneId.trim().length === 0) {
    throw new Error("Missing zoneId for DNS record listing");
  }

  const allRecords = [];
  let page = 1;
  const maxPages = 1000;

  while (page <= maxPages) {
    const url = `${apiBase}/zones/${encodeURIComponent(zoneId)}/dns_records?per_page=100&page=${page}`;
    const json = await cfApiRequest({ url, method: "GET", apiToken, fetchImpl });
    const batch = Array.isArray(json.result) ? json.result : [];
    allRecords.push(...batch);

    const totalPages = Number(json.result_info?.total_pages ?? 1);
    if (!Number.isFinite(totalPages) || page >= totalPages || batch.length === 0) {
      break;
    }
    page += 1;
  }

  return allRecords;
}

export async function applyPlan(
  plan,
  {
    zoneId,
    apiToken,
    apply = false,
    fetchImpl = globalThis.fetch,
    apiBase = CLOUDFLARE_API_BASE,
  } = {}
) {
  if (!plan || typeof plan !== "object") {
    throw new Error("A valid zone plan object is required");
  }

  const plannedCreates = Array.isArray(plan.creates) ? plan.creates : [];
  const plannedUpdates = Array.isArray(plan.updates) ? plan.updates : [];

  if (!apply) {
    return {
      domain: plan.domain,
      zoneId: zoneId ?? null,
      applied: false,
      dryRun: true,
      created: [],
      updated: [],
      skippedWrites: plannedCreates.length + plannedUpdates.length,
      plan,
    };
  }

  if (typeof zoneId !== "string" || zoneId.trim().length === 0) {
    throw new Error("Missing zoneId for applying DNS changes");
  }

  const created = [];
  const updated = [];

  for (const item of plannedCreates) {
    const url = `${apiBase}/zones/${encodeURIComponent(zoneId)}/dns_records`;
    const json = await cfApiRequest({
      url,
      method: "POST",
      apiToken,
      body: item.payload,
      fetchImpl,
    });
    created.push({
      key: item.key,
      payload: item.payload,
      result: json.result ?? null,
    });
  }

  for (const item of plannedUpdates) {
    if (!item.recordId) {
      throw new Error(`Missing recordId for planned update (${item.key})`);
    }
    const url = `${apiBase}/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(item.recordId)}`;
    const json = await cfApiRequest({
      url,
      method: "PATCH",
      apiToken,
      body: item.payload,
      fetchImpl,
    });
    updated.push({
      key: item.key,
      recordId: item.recordId,
      payload: item.payload,
      result: json.result ?? null,
    });
  }

  return {
    domain: plan.domain,
    zoneId,
    applied: true,
    dryRun: false,
    created,
    updated,
    skippedWrites: 0,
    plan,
  };
}

async function queryDohRecords(
  name,
  type,
  { fetchImpl = globalThis.fetch, dohEndpoint = CLOUDFLARE_DOH_ENDPOINT } = {}
) {
  if (typeof fetchImpl !== "function") {
    throw new Error("Fetch implementation is required");
  }
  const url = `${dohEndpoint}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const response = await fetchImpl(url, {
    method: "GET",
    headers: { Accept: "application/dns-json" },
  });
  if (!response.ok) {
    throw new Error(`DoH query failed for ${name} ${type} with HTTP ${response.status}`);
  }
  const json = await response.json();
  const status = Number(json?.Status ?? -1);
  if (status !== 0 && status !== 3) {
    throw new Error(`DoH query returned DNS error status ${status} for ${name} ${type}`);
  }
  const expectedTypeNum = DNS_TYPE_NUM[type];
  const answers = Array.isArray(json.Answer) ? json.Answer : [];
  return answers.filter(
    (entry) =>
      Number(entry?.type) === expectedTypeNum ||
      String(entry?.type ?? "").toUpperCase() === type
  );
}

function parseDohMxAnswer(answer) {
  const raw = String(answer?.data ?? "").trim();
  const match = raw.match(/^(\d+)\s+(.+)$/);
  if (!match) return null;
  const priority = Number(match[1]);
  const target = normalizeMxTarget(match[2]);
  return { priority, target, isNull: target === "." };
}

export async function verifyZoneDns(
  domainInput,
  {
    fetchImpl = globalThis.fetch,
    dohEndpoint = CLOUDFLARE_DOH_ENDPOINT,
    forceNullMx = false,
    pslPr = null,
  } = {}
) {
  const domain = normalizeDomain(domainInput);
  const validatedPslPr =
    pslPr !== undefined && pslPr !== null ? validatePslPr(pslPr) : null;
  const dohOpts = { fetchImpl, dohEndpoint };

  const [dmarcAnswers, caaAnswers, mxAnswers, apexTxtAnswers] = await Promise.all([
    queryDohRecords(`_dmarc.${domain}`, "TXT", dohOpts),
    queryDohRecords(domain, "CAA", dohOpts),
    queryDohRecords(domain, "MX", dohOpts),
    queryDohRecords(domain, "TXT", dohOpts),
  ]);

  const checks = [];
  const missing = [];

  // 1. DMARC check
  const dmarcValues = dmarcAnswers.map((a) => normalizeTxtContent(String(a.data ?? "")));
  const dmarcMatched = dmarcValues.includes(DESIRED_DMARC);
  if (dmarcMatched) {
    checks.push({
      id: "dmarc",
      ok: true,
      status: "ok",
      expected: DESIRED_DMARC,
      actual: DESIRED_DMARC,
    });
  } else {
    const status = dmarcValues.length === 0 ? "missing" : "mismatch";
    checks.push({
      id: "dmarc",
      ok: false,
      status,
      expected: DESIRED_DMARC,
      actual: dmarcValues,
    });
    missing.push(
      dmarcValues.length === 0
        ? `TXT _dmarc.${domain} missing`
        : `TXT _dmarc.${domain} mismatch (${dmarcValues.join(", ")})`
    );
  }

  // 2. Cloudflare Universal SSL CAA check
  const presentCaaKeys = new Set();
  const presentCaaTuples = [];
  for (const answer of caaAnswers) {
    const tuple = extractCaaTuple({ content: String(answer.data ?? "") });
    if (tuple) {
      presentCaaKeys.add(caaKey(tuple));
      presentCaaTuples.push(tuple);
    }
  }
  const missingCaa = CLOUDFLARE_CAA_RECORDS.filter((desired) => {
    const tuple = {
      flags: desired.flags,
      tag: desired.tag.toLowerCase(),
      value: normalizeCaaValue(desired.value),
    };
    return !presentCaaKeys.has(caaKey(tuple));
  });
  if (missingCaa.length === 0) {
    checks.push({
      id: "caa",
      ok: true,
      status: "ok",
      present: presentCaaTuples,
      missing: [],
    });
  } else {
    checks.push({
      id: "caa",
      ok: false,
      status: "missing",
      present: presentCaaTuples,
      missing: missingCaa,
    });
    missing.push(
      `CAA ${domain} missing ${missingCaa.length} Cloudflare Universal SSL records`
    );
  }

  // 3. MX check
  const parsedMx = mxAnswers.map(parseDohMxAnswer).filter(Boolean);
  const activeMx = parsedMx.filter((m) => !m.isNull);
  const nullMx = parsedMx.find((m) => m.isNull && m.priority === 0);
  const hasActiveMx = activeMx.length > 0;

  if (hasActiveMx && !forceNullMx) {
    checks.push({
      id: "mx",
      ok: true,
      status: "preserved",
      records: activeMx.map((m) => m.target),
    });
  } else if (nullMx) {
    checks.push({
      id: "mx",
      ok: true,
      status: "ok",
      records: ["0 ."],
    });
  } else {
    checks.push({
      id: "mx",
      ok: false,
      status: "missing",
      records: parsedMx.map((m) => `${m.priority} ${m.target}`),
    });
    missing.push(`MX ${domain} missing Null MX (0 .)`);
  }

  // 4. SPF check
  const spfValues = apexTxtAnswers
    .map((a) => normalizeTxtContent(String(a.data ?? "")))
    .filter((v) => /^v=spf1(?:\s|$)/i.test(v));

  if (spfValues.includes(DESIRED_SPF)) {
    checks.push({
      id: "spf",
      ok: true,
      status: "ok",
      expected: DESIRED_SPF,
      actual: DESIRED_SPF,
    });
  } else if (spfValues.length > 0 && !forceNullMx) {
    checks.push({
      id: "spf",
      ok: true,
      status: "preserved",
      expected: DESIRED_SPF,
      actual: spfValues,
    });
  } else {
    const status = spfValues.length === 0 ? "missing" : "mismatch";
    checks.push({
      id: "spf",
      ok: false,
      status,
      expected: DESIRED_SPF,
      actual: spfValues,
    });
    missing.push(
      spfValues.length === 0
        ? `TXT ${domain} missing SPF (${DESIRED_SPF})`
        : `TXT ${domain} SPF mismatch (${spfValues.join(", ")})`
    );
  }

  // 5. DKIM check
  if (hasActiveMx && !forceNullMx) {
    checks.push({
      id: "dkim",
      ok: true,
      status: "skipped",
      expected: DESIRED_NULL_DKIM,
      actual: [],
    });
  } else {
    const dkimAnswers = await queryDohRecords(`*._domainkey.${domain}`, "TXT", dohOpts);
    const dkimValues = dkimAnswers.map((a) => normalizeTxtContent(String(a.data ?? "")));
    if (dkimValues.includes(DESIRED_NULL_DKIM)) {
      checks.push({
        id: "dkim",
        ok: true,
        status: "ok",
        expected: DESIRED_NULL_DKIM,
        actual: DESIRED_NULL_DKIM,
      });
    } else if (dkimValues.some((v) => /^v=DKIM1\b/i.test(v) && isCustomDkimValue(v)) && !forceNullMx) {
      checks.push({
        id: "dkim",
        ok: true,
        status: "preserved",
        expected: DESIRED_NULL_DKIM,
        actual: dkimValues,
      });
    } else {
      checks.push({
        id: "dkim",
        ok: false,
        status: dkimValues.length === 0 ? "missing" : "mismatch",
        expected: DESIRED_NULL_DKIM,
        actual: dkimValues,
      });
      missing.push(`TXT *._domainkey.${domain} missing Null DKIM (${DESIRED_NULL_DKIM})`);
    }
  }

  // 6. Optional PSL verification TXT check
  if (validatedPslPr !== null) {
    const expectedPsl = buildPslTxtValue(validatedPslPr);
    const pslAnswers = await queryDohRecords(`_psl.${domain}`, "TXT", dohOpts);
    const pslValues = pslAnswers.map((a) => normalizeTxtContent(String(a.data ?? "")));
    if (pslValues.includes(expectedPsl)) {
      checks.push({
        id: "psl",
        ok: true,
        status: "ok",
        expected: expectedPsl,
        actual: expectedPsl,
      });
    } else {
      checks.push({
        id: "psl",
        ok: false,
        status: pslValues.length === 0 ? "missing" : "mismatch",
        expected: expectedPsl,
        actual: pslValues,
      });
      missing.push(`TXT _psl.${domain} missing expected value (${expectedPsl})`);
    }
  }

  return {
    domain,
    ok: checks.every((c) => c.ok),
    hasActiveMx,
    checks,
    missing,
  };
}

function formatPayloadPreview(payload) {
  if (payload.type === "CAA" && payload.data) {
    return `${payload.data.flags} ${payload.data.tag} "${payload.data.value}"`;
  }
  if (payload.type === "MX") {
    return `${payload.priority} ${payload.content}`;
  }
  return `"${payload.content}"`;
}

function formatPlanReport(zoneName, result) {
  const { plan } = result;
  const lines = [`[zone] ${plan.domain} (cf-zone=${zoneName})`];
  if (plan.hasActiveMx) {
    lines.push(`  active MX detected (${plan.activeMxRecords.join(", ")})`);
  }
  for (const note of plan.notes) {
    lines.push(`  NOTE ${note}`);
  }
  for (const item of plan.preserved) {
    const detail = item.records.length > 0 ? ` (${item.records.join(", ")})` : "";
    lines.push(`  PRESERVE ${item.type} ${item.name}${detail}`);
  }
  for (const item of plan.creates) {
    lines.push(
      `  CREATE ${item.payload.type} ${item.payload.name} -> ${formatPayloadPreview(item.payload)}`
    );
  }
  for (const item of plan.updates) {
    lines.push(
      `  UPDATE ${item.payload.type} ${item.payload.name} -> ${formatPayloadPreview(item.payload)}`
    );
  }
  lines.push(
    `  summary creates=${plan.creates.length} updates=${plan.updates.length} unchanged=${plan.unchanged.length} preserved=${plan.preserved.length} applied=${result.applied}`
  );
  return lines.join("\n");
}

function formatVerifyReport(report) {
  const lines = [`[verify] ${report.domain} status=${report.ok ? "PASS" : "FAIL"}`];
  for (const check of report.checks) {
    const tag = check.ok ? "PASS" : "FAIL";
    if (check.id === "caa") {
      if (check.ok) {
        lines.push(`  [${tag}] caa ok (all ${CLOUDFLARE_CAA_RECORDS.length} records present)`);
      } else {
        const missingList = check.missing
          .map((r) => `${r.flags} ${r.tag} "${r.value}"`)
          .join(", ");
        lines.push(`  [${tag}] caa missing ${check.missing.length} records (${missingList})`);
      }
    } else if (check.id === "mx") {
      lines.push(`  [${tag}] mx ${check.status} (${check.records.join(", ") || "none"})`);
    } else if (check.status === "skipped") {
      lines.push(`  [${tag}] ${check.id} skipped (active MX preserved)`);
    } else if (
      check.id === "dmarc" ||
      check.id === "spf" ||
      check.id === "dkim" ||
      check.id === "psl"
    ) {
      const actualText = Array.isArray(check.actual)
        ? check.actual.length > 0
          ? check.actual.join(", ")
          : "none"
        : check.actual;
      const expectedSuffix =
        !check.ok && check.expected ? ` expected=${check.expected}` : "";
      lines.push(`  [${tag}] ${check.id} ${check.status} (actual=${actualText}${expectedSuffix})`);
    }
  }
  return lines.join("\n");
}

export async function runHardening(
  parsedArgs,
  {
    apiToken,
    fetchImpl = globalThis.fetch,
    apiBase = CLOUDFLARE_API_BASE,
    dohEndpoint = CLOUDFLARE_DOH_ENDPOINT,
    log = console.log,
  } = {}
) {
  if (parsedArgs.help) {
    log(USAGE_TEXT);
    return { mode: "help", ok: true, results: [] };
  }

  if (parsedArgs.verify) {
    log(
      `[dns-verify] endpoint=${dohEndpoint} domains=${parsedArgs.domains.join(",")}`
    );
    const results = [];
    for (const domain of parsedArgs.domains) {
      const domainPslPr =
        parsedArgs.pslPr && domain === parsedArgs.clusterDomain ? parsedArgs.pslPr : null;
      const report = await verifyZoneDns(domain, {
        fetchImpl,
        dohEndpoint,
        forceNullMx: parsedArgs.forceNullMx,
        pslPr: domainPslPr,
      });
      log(formatVerifyReport(report));
      results.push(report);
    }
    return { mode: "verify", ok: results.every((r) => r.ok), results };
  }

  const mode = parsedArgs.apply ? "apply" : "dry-run";
  log(`[dns-hardening] mode=${mode} domains=${parsedArgs.domains.join(",")}`);

  const results = [];
  for (const domain of parsedArgs.domains) {
    const zone = await lookupZone(domain, { apiToken, fetchImpl, apiBase });
    const existingRecords = await listDnsRecords(zone.id, { apiToken, fetchImpl, apiBase });
    const domainPslPr =
      parsedArgs.pslPr && domain === parsedArgs.clusterDomain ? parsedArgs.pslPr : null;
    const plan = planZoneChanges(domain, existingRecords, {
      forceNullMx: parsedArgs.forceNullMx,
      pslPr: domainPslPr,
    });
    const result = await applyPlan(plan, {
      zoneId: zone.id,
      apiToken,
      apply: parsedArgs.apply,
      fetchImpl,
      apiBase,
    });
    log(formatPlanReport(zone.name, result));
    results.push({ zone, ...result });
  }

  return { mode, ok: true, results };
}

export async function main(argv = process.argv.slice(2), env = process.env) {
  const parsed = parseArgs(argv, env);
  const outcome = await runHardening(parsed, {
    apiToken: env.CLOUDFLARE_API_TOKEN || "",
  });
  if (!outcome.ok) {
    process.exitCode = 1;
  }
  return outcome;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    const token = process.env.CLOUDFLARE_API_TOKEN || "";
    console.error(`[dns-hardening] error ${redactSecrets(err?.message || String(err), token)}`);
    process.exitCode = 1;
  });
}
