// Environment panel validation, reserved runtime key denylist, URL/secret masking,
// state normalization, and pure slot preview/status derivation.

import {
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  RESERVED_ENV_KEYS,
  isReservedRuntimeEnvKey,
} from "../shared/runtime_env_policy.js";

export {
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  RESERVED_ENV_KEYS,
  isReservedRuntimeEnvKey,
};

export const VALID_SLOTS = Object.freeze(["blue", "green", "canary"]);
export const SYSTEM_ENV_ORDER = Object.freeze([
  "DATABASE_URL",
  "PGHOST",
  "PGPORT",
  "PGDATABASE",
  "CLUSTER_SLOT",
]);
export const MAX_CUSTOM_ENV_VARS = 16;
export const MAX_CUSTOM_ENV_VAL_LEN = 512;

const ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const SENSITIVE_KEY_RE = /(SECRET|PASSWORD|TOKEN|KEY)/i;
const SENSITIVE_QUERY_PARAM_RE = /^(password|pass|pwd|secret|token|key|auth|apikey|api_key|access_token)$/i;
const URL_HOST_PORT_RE = /^(?:\[[^\]]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?)(?::\d{1,5})?$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

function redactSensitiveQueryParams(suffix) {
  if (typeof suffix !== "string" || !suffix) return "";
  const qIdx = suffix.indexOf("?");
  if (qIdx < 0) return suffix;
  const hashIdx = suffix.indexOf("#", qIdx + 1);
  const beforeQ = suffix.slice(0, qIdx);
  const query = hashIdx >= 0 ? suffix.slice(qIdx + 1, hashIdx) : suffix.slice(qIdx + 1);
  const frag = hashIdx >= 0 ? suffix.slice(hashIdx) : "";
  if (!query) return suffix;
  const redacted = query
    .split("&")
    .map((pair) => {
      if (!pair) return pair;
      const eqIdx = pair.indexOf("=");
      if (eqIdx < 0) return pair;
      const rawName = pair.slice(0, eqIdx);
      let decodedName = rawName;
      try {
        decodedName = decodeURIComponent(rawName);
      } catch {}
      if (SENSITIVE_QUERY_PARAM_RE.test(decodedName.trim())) {
        return `${rawName}=••••`;
      }
      return pair;
    })
    .join("&");
  return `${beforeQ}?${redacted}${frag}`;
}

/**
 * Masks the password segment and sensitive query parameters inside a URL such as
 * postgres://postgres:secret@127.0.0.1:15432/demo_dev ->
 * postgres://postgres:••••@127.0.0.1:15432/demo_dev
 */
export function maskDatabaseUrl(url) {
  if (typeof url !== "string" || !url) return "";
  const schemeIdx = url.indexOf("://");
  if (schemeIdx <= 0) return url;
  const scheme = url.slice(0, schemeIdx);
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*$/.test(scheme)) return url;

  const rest = url.slice(schemeIdx + 3);
  const stdDelimIdx = rest.search(/[/?#]/);
  const stdAuthorityEnd = stdDelimIdx < 0 ? rest.length : stdDelimIdx;
  const stdAuthority = rest.slice(0, stdAuthorityEnd);

  let authorityEnd = stdAuthorityEnd;
  let atIdx = stdAuthority.lastIndexOf("@");

  const firstColon = stdAuthority.indexOf(":");
  const firstStdAt = stdAuthority.indexOf("@");
  const canHavePassword = firstColon > 0 && (firstStdAt < 0 || firstColon < firstStdAt);

  if (canHavePassword) {
    const stdIsHostPort = atIdx < 0 && URL_HOST_PORT_RE.test(stdAuthority);
    for (let i = rest.lastIndexOf("@"); i > firstColon; i = rest.lastIndexOf("@", i - 1)) {
      const after = rest.slice(i + 1);
      const afterDelim = after.search(/[/?#]/);
      const hostPart = afterDelim < 0 ? after : after.slice(0, afterDelim);
      if (!URL_HOST_PORT_RE.test(hostPart)) continue;

      if (stdIsHostPort && i > stdAuthorityEnd) {
        const between = rest.slice(stdAuthorityEnd, i);
        if (between.startsWith("/") && (between.includes("?") || between.includes("#"))) {
          continue;
        }
        if (
          (between.startsWith("?") || between.startsWith("#")) &&
          !after.includes("/") &&
          !hostPart.includes(":")
        ) {
          continue;
        }
      }

      const before = rest.slice(0, i);
      let isQueryOrFragEmailAfterAuthority = false;
      const candidateLooksLikeHostAuthority = hostPart.includes(":") && after.includes("/");
      if (!candidateLooksLikeHostAuthority) {
        for (let j = before.lastIndexOf("@"); j > firstColon; j = before.lastIndexOf("@", j - 1)) {
          const betweenEarlierAndCur = before.slice(j + 1);
          const qfIdx = betweenEarlierAndCur.search(/[?#]/);
          if (qfIdx < 0) continue;
          const beforeQf = betweenEarlierAndCur.slice(0, qfIdx);
          const slashIdx = beforeQf.indexOf("/");
          const earlierHost = slashIdx < 0 ? beforeQf : beforeQf.slice(0, slashIdx);
          const earlierHasHostAndPath = slashIdx > 0 && URL_HOST_PORT_RE.test(earlierHost);
          const earlierHasHostAndPort =
            slashIdx < 0 && earlierHost.includes(":") && URL_HOST_PORT_RE.test(earlierHost);
          if (!earlierHasHostAndPath && !earlierHasHostAndPort) continue;
          const qfTail = betweenEarlierAndCur.slice(qfIdx);
          if (qfTail.startsWith("#") || (qfTail.startsWith("?") && qfTail.includes("="))) {
            isQueryOrFragEmailAfterAuthority = true;
            break;
          }
        }
      }
      if (isQueryOrFragEmailAfterAuthority) continue;

      atIdx = i;
      authorityEnd = i + 1 + hostPart.length;
      break;
    }
  }

  const suffix = redactSensitiveQueryParams(rest.slice(authorityEnd));
  if (atIdx <= 0) {
    return `${scheme}://${rest.slice(0, authorityEnd)}${suffix}`;
  }

  const userInfo = rest.slice(0, atIdx);
  const colonIdx = userInfo.indexOf(":");
  if (colonIdx < 0) {
    return `${scheme}://${rest.slice(0, authorityEnd)}${suffix}`;
  }

  const user = userInfo.slice(0, colonIdx);
  const hostPort = rest.slice(atIdx + 1, authorityEnd);
  return `${scheme}://${user}:••••@${hostPort}${suffix}`;
}

/**
 * Masks sensitive environment variable values (DATABASE_URL passwords/query secrets
 * and any key matching SECRET, PASSWORD, TOKEN, or KEY).
 */
export function maskEnvValue(key, value) {
  const str = value === null || value === undefined ? "" : String(value);
  const k = typeof key === "string" ? key.trim() : "";
  if (k.toUpperCase() === "DATABASE_URL") {
    return maskDatabaseUrl(str);
  }
  if (SENSITIVE_KEY_RE.test(k)) {
    return str ? "••••••••" : "";
  }
  const urlMasked = maskDatabaseUrl(str);
  if (urlMasked !== str) {
    return urlMasked;
  }
  return str;
}

export function isSensitiveEnvEntry(key, value) {
  const k = typeof key === "string" ? key.trim() : "";
  const str = value === null || value === undefined ? "" : String(value);
  if (k.toUpperCase() === "DATABASE_URL") return true;
  if (SENSITIVE_KEY_RE.test(k)) return true;
  return maskDatabaseUrl(str) !== str;
}

export function capitalizeSlot(slot) {
  const s = String(slot || "");
  return s ? s[0].toUpperCase() + s.slice(1) : "Local";
}

export function normalizeSlotConfig(rawSlot) {
  const envOut = {};
  if (rawSlot && rawSlot.env && typeof rawSlot.env === "object" && !Array.isArray(rawSlot.env)) {
    for (const [k, v] of Object.entries(rawSlot.env)) {
      if (typeof k === "string" && typeof v === "string") {
        envOut[k] = v;
      }
    }
  }
  const stagedEpoch = Number.isFinite(rawSlot?.stagedEpoch) ? rawSlot.stagedEpoch : 0;
  const appliedEpoch = Number.isFinite(rawSlot?.applyEpoch)
    ? rawSlot.applyEpoch
    : Number.isFinite(rawSlot?.appliedEpoch)
      ? rawSlot.appliedEpoch
      : 0;
  return {
    pgProviderNodeId:
      typeof rawSlot?.pgProviderNodeId === "string" ? rawSlot.pgProviderNodeId.trim() : "",
    env: envOut,
    stagedEpoch,
    appliedEpoch,
    applyEpoch: appliedEpoch,
  };
}

function parsePositiveInt(val) {
  const n = Number(val);
  return Number.isInteger(n) && n > 0 ? n : null;
}

export function normalizeState(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const dbRaw = src.dbInfo && typeof src.dbInfo === "object" ? src.dbInfo : {};
  const pgMajor = parsePositiveInt(dbRaw.remoteClusterPg?.pgMajor) || parsePositiveInt(dbRaw.pgMajor);
  const dbInfo = {
    engine: typeof dbRaw.engine === "string" ? dbRaw.engine : "sqlite",
    pgMajor,
    dbName: typeof dbRaw.dbName === "string" ? dbRaw.dbName : "",
    pathOrHost: typeof dbRaw.pathOrHost === "string" ? dbRaw.pathOrHost : "",
    postgresRunning: Boolean(dbRaw.postgresRunning),
    canUsePostgres: Boolean(dbRaw.canUsePostgres),
    busy: Boolean(dbRaw.busy),
    remoteClusterPg: dbRaw.remoteClusterPg || null,
  };

  const effectiveEnv = {};
  if (src.effectiveEnv && typeof src.effectiveEnv === "object" && !Array.isArray(src.effectiveEnv)) {
    for (const [k, v] of Object.entries(src.effectiveEnv)) {
      if (typeof k === "string" && v !== undefined && v !== null) {
        effectiveEnv[k] = String(v);
      }
    }
  }

  const effectiveSlot = VALID_SLOTS.includes(src.effectiveSlot) ? src.effectiveSlot : "";
  const clRaw = src.cluster && typeof src.cluster === "object" ? src.cluster : {};
  const rawSlots = clRaw.slotEnvConfig?.slots || {};
  const slots = {
    blue: normalizeSlotConfig(rawSlots.blue),
    green: normalizeSlotConfig(rawSlots.green),
    canary: normalizeSlotConfig(rawSlots.canary),
  };

  const nodes = Array.isArray(clRaw.nodes) ? clRaw.nodes.filter((n) => n && n.nodeId) : [];
  const pgProviders = Array.isArray(clRaw.pgProviders)
    ? clRaw.pgProviders.filter((p) => p && p.nodeId)
    : [];

  const selfNode = nodes.find((n) => n.nodeId === (clRaw.nodeId || "")) || null;
  const effectiveEnvEpoch = Number.isFinite(src.effectiveEnvEpoch)
    ? src.effectiveEnvEpoch
    : Number.isFinite(selfNode?.appliedEnvEpoch)
      ? selfNode.appliedEnvEpoch
      : 0;

  return {
    dbInfo,
    effectiveEnv,
    effectiveSlot,
    effectiveEnvEpoch,
    cluster: {
      active: Boolean(clRaw.active),
      connected: Boolean(clRaw.connected),
      isController: Boolean(clRaw.isController),
      clusterId: typeof clRaw.clusterId === "string" ? clRaw.clusterId : "",
      nodeId: typeof clRaw.nodeId === "string" ? clRaw.nodeId : "",
      role: typeof clRaw.role === "string" ? clRaw.role : "",
      nodes,
      pgProviders,
      slotEnvConfig: {
        epoch: Number.isFinite(clRaw.slotEnvConfig?.epoch) ? clRaw.slotEnvConfig.epoch : 0,
        slots,
      },
    },
  };
}

export function isSameEnvMap(a, b) {
  const keysA = Object.keys(a || {});
  const keysB = Object.keys(b || {});
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}

export function isDraftModified(draft, saved) {
  if (!draft || !saved) return false;
  if ((draft.pgProviderNodeId || "") !== (saved.pgProviderNodeId || "")) return true;
  return !isSameEnvMap(draft.env, saved.env);
}

export function resolvePreviewProvider(pgProviderNodeId, pgProviders) {
  const list = Array.isArray(pgProviders) ? pgProviders : [];
  if (pgProviderNodeId) {
    return list.find((p) => p && p.nodeId === pgProviderNodeId) || null;
  }
  const ctrl = list.find((p) => p && p.role === "control");
  if (ctrl) return ctrl;
  const db = list.find((p) => p && p.role === "db");
  if (db) return db;
  return list[0] || null;
}

export function getSlotNodes(nodes, slot) {
  const out = [];
  for (const n of nodes || []) {
    if (!n || !n.nodeId || n.role === "db") continue;
    const eff = VALID_SLOTS.includes(n.effectiveSlot)
      ? n.effectiveSlot
      : VALID_SLOTS.includes(n.variant)
        ? n.variant
        : "blue";
    if (eff === slot) out.push(n);
  }
  return out;
}

export function getStaleNodesInSlot(slotNodes, slotCfg) {
  const stagedEpoch = Number.isFinite(slotCfg?.stagedEpoch) ? slotCfg.stagedEpoch : 0;
  return slotNodes.filter((n) => {
    if (n.stale === true) return true;
    const applied = Number.isFinite(n.appliedEnvEpoch) ? n.appliedEnvEpoch : 0;
    return stagedEpoch > 0 && applied < stagedEpoch;
  });
}

export function validateCustomEnvEntry(rawKey, rawVal, existingEnv) {
  const key = String(rawKey || "").trim().toUpperCase();
  const value = String(rawVal ?? "");
  if (!key) {
    return { ok: false, error: "Enter a variable name such as FEATURE_FLAG." };
  }
  if (!ENV_KEY_RE.test(key)) {
    return {
      ok: false,
      error: "Key must start with A-Z and use only A-Z, 0-9, and underscore (max 64 chars).",
    };
  }
  if (isReservedRuntimeEnvKey(key)) {
    return {
      ok: false,
      error: `${key} is managed by the runtime and cannot be overridden here.`,
    };
  }
  if (value.length > MAX_CUSTOM_ENV_VAL_LEN) {
    return {
      ok: false,
      error: `Value must be ${MAX_CUSTOM_ENV_VAL_LEN} characters or fewer.`,
    };
  }
  if (CONTROL_CHAR_RE.test(value)) {
    return {
      ok: false,
      error: "Value cannot contain control or newline characters.",
    };
  }
  const hasExisting = Object.prototype.hasOwnProperty.call(existingEnv || {}, key);
  if (!hasExisting && Object.keys(existingEnv || {}).length >= MAX_CUSTOM_ENV_VARS) {
    return {
      ok: false,
      error: `Maximum ${MAX_CUSTOM_ENV_VARS} custom variables per slot.`,
    };
  }
  return { ok: true, key, value };
}

export function splitFirstEquals(raw) {
  const str = String(raw ?? "");
  const eqIdx = str.indexOf("=");
  if (eqIdx <= 0) return null;
  return {
    key: str.slice(0, eqIdx).trim().toUpperCase(),
    value: str.slice(eqIdx + 1),
  };
}

export function computeClusterScopeKey(st) {
  const cl = st?.cluster;
  return cl?.active ? `${cl.clusterId || ""}:${cl.nodeId || ""}` : "";
}

export function buildEffectiveRows(effectiveEnv) {
  const rows = [];
  const seen = new Set();
  for (const key of SYSTEM_ENV_ORDER) {
    if (Object.prototype.hasOwnProperty.call(effectiveEnv, key) && effectiveEnv[key] !== "") {
      rows.push([key, effectiveEnv[key]]);
      seen.add(key);
    }
  }
  const extraKeys = Object.keys(effectiveEnv)
    .filter((k) => !seen.has(k))
    .sort((a, b) => a.localeCompare(b));
  for (const k of extraKeys) {
    rows.push([k, effectiveEnv[k]]);
  }
  return rows;
}

export function buildSlotEnvEntries({ slot, draft, savedSlot, slotNodes, staleNodes, currentState }) {
  const isSelfSlot = slot === currentState.effectiveSlot;
  const keys = Object.keys(draft.env).sort((a, b) => a.localeCompare(b));
  return keys.map((k) => {
    const val = draft.env[k];
    const savedVal = savedSlot.env[k];
    const effVal = isSelfSlot ? currentState.effectiveEnv[k] : undefined;
    let status = "Staged";
    let statusCls = "is-staged";
    if (savedVal !== val) {
      status = "Modified";
      statusCls = "is-modified";
    } else if (isSelfSlot) {
      if (effVal === val) {
        status = "Effective";
        statusCls = "is-effective";
      } else if (effVal !== undefined && effVal !== val) {
        status = "Modified";
        statusCls = "is-modified";
      } else {
        status = "Staged";
        statusCls = "is-staged";
      }
    } else if (
      staleNodes.length === 0 &&
      slotNodes.length > 0 &&
      savedSlot.stagedEpoch > 0 &&
      savedSlot.appliedEpoch >= savedSlot.stagedEpoch
    ) {
      status = "Effective";
      statusCls = "is-effective";
    }
    return { key: k, val, status, statusCls };
  });
}

export function computeDbPreviewModel({
  st,
  slot,
  draft,
  savedSlot,
  slotNodes,
  staleNodes,
  isSelfStale,
  isRemotePg,
  isLocalPg,
  revealPreviewUrl,
}) {
  const cl = st.cluster;
  const db = st.dbInfo;
  const resolvedProv = resolvePreviewProvider(draft.pgProviderNodeId, cl.pgProviders);
  let rawPreviewUrl = "";
  let previewDisplay = "";
  let previewCanToggle = false;
  if (resolvedProv) {
    const previewDbName = resolvedProv.dbName || db.dbName || "demo_dev";
    const isSelfProv = Boolean(resolvedProv.isSelf || (cl.nodeId && resolvedProv.nodeId === cl.nodeId));
    const previewPort = isSelfProv ? 5432 : 15432;
    rawPreviewUrl = `postgres://postgres:postgres@127.0.0.1:${previewPort}/${previewDbName}`;
    previewDisplay = revealPreviewUrl ? rawPreviewUrl : maskDatabaseUrl(rawPreviewUrl);
    previewCanToggle = true;
  } else if (draft.pgProviderNodeId) {
    previewDisplay = "Selected provider offline";
  } else if (st.effectiveEnv.DATABASE_URL) {
    rawPreviewUrl = st.effectiveEnv.DATABASE_URL;
    previewCanToggle = maskDatabaseUrl(rawPreviewUrl) !== rawPreviewUrl;
    previewDisplay =
      previewCanToggle && !revealPreviewUrl ? maskDatabaseUrl(rawPreviewUrl) : rawPreviewUrl;
  } else {
    previewDisplay = "SQLite (no PostgreSQL provider online)";
  }

  let dbStatusText = "Effective";
  let dbStatusCls = "is-effective";
  if (draft.pgProviderNodeId !== savedSlot.pgProviderNodeId) {
    dbStatusText = "Modified";
    dbStatusCls = "is-modified";
  } else if (slot === st.effectiveSlot) {
    if (rawPreviewUrl && st.effectiveEnv.DATABASE_URL) {
      const effMasked = maskDatabaseUrl(st.effectiveEnv.DATABASE_URL);
      const prevMasked = maskDatabaseUrl(rawPreviewUrl);
      const resolvedIsSelf = Boolean(
        resolvedProv && (resolvedProv.isSelf || (cl.nodeId && resolvedProv.nodeId === cl.nodeId))
      );
      const providerMatches = !resolvedProv
        ? true
        : resolvedIsSelf
          ? !isRemotePg && isLocalPg
          : isRemotePg && resolvedProv.nodeId === st.dbInfo.remoteClusterPg?.providerNodeId;
      if (!isSelfStale && providerMatches && effMasked === prevMasked) {
        dbStatusText = "Effective";
        dbStatusCls = "is-effective";
      } else {
        dbStatusText = "Staged";
        dbStatusCls = "is-staged";
      }
    } else if (rawPreviewUrl || draft.pgProviderNodeId) {
      dbStatusText = "Staged";
      dbStatusCls = "is-staged";
    }
  } else if (
    (savedSlot.stagedEpoch > 0 &&
      (staleNodes.length > 0 ||
        savedSlot.appliedEpoch < savedSlot.stagedEpoch ||
        slotNodes.length === 0)) ||
    (savedSlot.pgProviderNodeId && slotNodes.length === 0)
  ) {
    dbStatusText = "Staged";
    dbStatusCls = "is-staged";
  }

  return { rawPreviewUrl, previewDisplay, previewCanToggle, dbStatusText, dbStatusCls };
}

export function buildProviderOptions(cl, draftPgProviderNodeId, defaultPgMajor = null) {
  const opts = [{ value: "", label: "Auto (follow primary)", shortLabel: "Auto (follow primary)" }];
  for (const p of cl.pgProviders) {
    const pMajor = parsePositiveInt(p.pgMajor) || parsePositiveInt(defaultPgMajor);
    const pgTag = pMajor ? `PG ${pMajor}` : "PG";
    const roleTag = p.role === "db" ? `Dedicated ${pgTag}` : `Co-located ${pgTag}`;
    const provLabel = p.label || p.nodeId;
    const isSelfProv = Boolean(p.isSelf || (cl.nodeId && p.nodeId === cl.nodeId));
    opts.push({
      value: p.nodeId,
      label: `${provLabel} (${roleTag})`,
      shortLabel: `${provLabel} (${roleTag})`,
      sub: p.dbName ? `${p.dbName} (${isSelfProv ? "local 5432" : "mesh 15432"})` : "",
    });
  }
  if (draftPgProviderNodeId && !opts.some((o) => o.value === draftPgProviderNodeId)) {
    opts.push({
      value: draftPgProviderNodeId,
      label: `${draftPgProviderNodeId} (Offline provider)`,
      shortLabel: `${draftPgProviderNodeId} (Offline)`,
    });
  }
  return opts;
}

export function computeTeachingFooterState({ cl, db, isRemotePg, isLocalPg, hasSwitchPg }) {
  const hasCtrlPg = cl.pgProviders.some((p) => p.role === "control");
  const dbProviders = cl.pgProviders.filter((p) => p.role === "db");
  const hasDbPg = dbProviders.length > 0;
  const isSqliteCluster = !isRemotePg && !isLocalPg && cl.pgProviders.length === 0;
  const greenTargetId = cl.slotEnvConfig.slots.green?.pgProviderNodeId || "";
  const greenUsesDbNode = dbProviders.some((p) => p.nodeId === greenTargetId);
  const pgMajor = parsePositiveInt(db.remoteClusterPg?.pgMajor) || parsePositiveInt(db.pgMajor);
  const pgFull = pgMajor ? `PostgreSQL ${pgMajor}` : "PostgreSQL";
  const switchCta = pgMajor ? `Switch to PG ${pgMajor}` : "Switch to PostgreSQL";

  if (isSqliteCluster) {
    return {
      hidden: false,
      text: `SQLite mode (demo tasks sync via primary). Switch to ${pgFull} for full multi-node database sharing.`,
      showSwitch: Boolean(cl.isController && db.canUsePostgres && hasSwitchPg),
      switchDisabled: Boolean(db.busy),
      switchLabel: db.busy ? "Switching..." : switchCta,
    };
  }
  if (hasCtrlPg && !hasDbPg) {
    return {
      hidden: false,
      text: `${pgFull} is co-hosted on control. Add a Database node in Cluster to separate Web and DB, then stage it for Green.`,
      showSwitch: false,
      switchDisabled: false,
      switchLabel: switchCta,
    };
  }
  if (hasDbPg && !greenUsesDbNode) {
    return {
      hidden: false,
      text: "Dedicated Database node ready. Stage it for Green, add Green nodes, then switch traffic with zero downtime.",
      showSwitch: false,
      switchDisabled: false,
      switchLabel: switchCta,
    };
  }
  return { hidden: true, text: "", showSwitch: false, switchDisabled: false, switchLabel: switchCta };
}
