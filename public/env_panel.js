// ============================================================================
// phx.page Environment Panel (Effective + Staged Per-Slot Cluster Env)
// ============================================================================
// Renders the dockable Env panel strictly via document.createElement and
// textContent with zero DOM XSS sinks and zero native select elements.
// Optimizations and safety invariants
//   - Skips DOM updates while hidden or when state fingerprint is unchanged.
//   - Keeps inputs and dropdown widgets mounted so typing never loses focus.
//   - Masks DATABASE_URL passwords and sensitive env keys by default with
//     explicit per-row Show/Hide toggles.

import { createDropdown, closeAllDropdowns } from "./ui_dropdown.js";

const VALID_SLOTS = Object.freeze(["blue", "green", "canary"]);
const SYSTEM_ENV_ORDER = Object.freeze([
  "DATABASE_URL",
  "PGHOST",
  "PGPORT",
  "PGDATABASE",
  "CLUSTER_SLOT",
]);
const ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const SENSITIVE_KEY_RE = /(SECRET|PASSWORD|TOKEN|KEY)/i;
const SENSITIVE_QUERY_PARAM_RE = /^(password|pass|pwd|secret|token|key|auth|apikey|api_key|access_token)$/i;
const URL_HOST_PORT_RE = /^(?:\[[^\]]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?)(?::\d{1,5})?$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const MAX_CUSTOM_ENV_VARS = 16;
const MAX_CUSTOM_ENV_VAL_LEN = 512;

export const RESERVED_RUNTIME_ENV_PREFIXES = Object.freeze([
  "LD_",
  "ERL_",
  "ELIXIR_",
  "MIX_",
  "HEX_",
  "REBAR_",
  "POSTGRES_",
  "OPENSSL_",
  "BASH_",
  "SSL_",
  "PHX_",
  "RELEASE_",
  "PG",
]);

export const RESERVED_RUNTIME_ENV_EXACT = Object.freeze(
  new Set([
    "PATH",
    "HOME",
    "SHELL",
    "USER",
    "IFS",
    "ENV",
    "PROMPT_COMMAND",
    "DATABASE_URL",
    "CLUSTER_SLOT",
    "NODE_OPTIONS",
    "BINDIR",
    "ROOTDIR",
    "EMU",
    "PROGNAME",
    "GCONV_PATH",
    "HOSTALIASES",
    "TMPDIR",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "ZDOTDIR",
    "FPATH",
    "MAIL",
    "MAILPATH",
    "TERM",
    "GLIBC_TUNABLES",
    "SSLKEYLOGFILE",
    "HEART_COMMAND",
  ])
);

export const RESERVED_ENV_KEYS = Object.freeze(
  new Set([
    ...RESERVED_RUNTIME_ENV_EXACT,
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "ERL_FLAGS",
    "ERL_AFLAGS",
    "ERL_ZFLAGS",
    "ERL_LIBS",
    "ELIXIR_ERL_OPTIONS",
    "ELIXIR_EDITOR",
    "MIX_ENV",
    "MIX_HOME",
    "HEX_HOME",
    "HEX_MIRROR",
    "BASH_ENV",
    "PHX_DB_PATH",
    "PGHOST",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PHX_PG_DATABASE",
    "POSTGRES_HOST",
    "POSTGRES_PORT",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "SSL_CERT_FILE",
    "PHX_SECRET_KEY_BASE",
  ])
);

export function isReservedRuntimeEnvKey(key) {
  if (typeof key !== "string") return true;
  const upper = key.trim().toUpperCase();
  if (!upper) return true;
  if (RESERVED_RUNTIME_ENV_EXACT.has(upper)) return true;
  for (const prefix of RESERVED_RUNTIME_ENV_PREFIXES) {
    if (upper.startsWith(prefix)) return true;
  }
  return false;
}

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

  // Scan candidate '@' boundaries right-to-left to handle passwords with '@', '/', '?', or '#'
  // while keeping passwordless host-port URLs with '@' in query or fragment untouched.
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

function isSensitiveEnvEntry(key, value) {
  const k = typeof key === "string" ? key.trim() : "";
  const str = value === null || value === undefined ? "" : String(value);
  if (k.toUpperCase() === "DATABASE_URL") return true;
  if (SENSITIVE_KEY_RE.test(k)) return true;
  return maskDatabaseUrl(str) !== str;
}

function capitalizeSlot(slot) {
  const s = String(slot || "");
  return s ? s[0].toUpperCase() + s.slice(1) : "Local";
}

const SVG_NS = "http://www.w3.org/2000/svg";
const COPY_FEEDBACK_MS = 1400;

function el(doc, tag, className = "", text = null) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function buildEnvIcon(doc, kind) {
  if (typeof doc.createElementNS !== "function") {
    return el(doc, "span", "env-icon-fallback", kind === "check" ? "OK" : "");
  }
  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "13");
  svg.setAttribute("height", "13");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const add = (tag, attrs) => {
    const n = doc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      n.setAttribute(k, String(v));
    }
    svg.appendChild(n);
  };

  if (kind === "copy") {
    svg.setAttribute("class", "env-copy-ic");
    svg.setAttribute("stroke-width", "1.45");
    add("rect", { x: "5.5", y: "5.5", width: "8", height: "8", rx: "1.5" });
    add("path", { d: "M10.5 5.5V4a1.5 1.5 0 0 0-1.5-1.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" });
  } else if (kind === "check") {
    svg.setAttribute("class", "env-check-ic hidden");
    svg.setAttribute("stroke-width", "1.85");
    add("path", { d: "M3.25 8.5L6.5 11.75L12.75 4.75" });
  } else if (kind === "eye") {
    svg.setAttribute("class", "env-btn-ic");
    svg.setAttribute("stroke-width", "1.45");
    add("path", { d: "M1.75 8s2.25-4 6.25-4 6.25 4 6.25 4-2.25 4-6.25 4-6.25-4-6.25-4z" });
    add("circle", { cx: "8", cy: "8", r: "1.75" });
  } else if (kind === "eye-off") {
    svg.setAttribute("class", "env-btn-ic");
    svg.setAttribute("stroke-width", "1.45");
    add("path", { d: "M2.25 2.25l11.5 11.5" });
    add("path", { d: "M6.5 4.2A6.5 6.5 0 0 1 8 4c4 0 6.25 4 6.25 4a11.3 11.3 0 0 1-1.9 2.35" });
    add("path", { d: "M9.6 11.75A6.6 6.6 0 0 1 8 12c-4 0-6.25-4-6.25-4a11.5 11.5 0 0 1 2.75-2.9" });
  } else if (kind === "remove") {
    svg.setAttribute("class", "env-btn-ic");
    svg.setAttribute("stroke-width", "1.55");
    add("path", { d: "M4.5 4.5l7 7M11.5 4.5l-7 7" });
  }
  return svg;
}

function clearChildren(node) {
  if (!node) return;
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

async function copyText(text, doc = typeof document !== "undefined" ? document : null) {
  const value = String(text ?? "");
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {}
  if (
    !doc ||
    typeof doc.createElement !== "function" ||
    !doc.body ||
    typeof doc.execCommand !== "function"
  ) {
    return false;
  }
  let ta = null;
  try {
    ta = doc.createElement("textarea");
    ta.value = value;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    ta.style.fontSize = "16px";
    doc.body.appendChild(ta);
    if (typeof ta.focus === "function") ta.focus();
    if (typeof ta.select === "function") ta.select();
    if (typeof ta.setSelectionRange === "function") ta.setSelectionRange(0, value.length);
    return Boolean(doc.execCommand("copy"));
  } catch {
    return false;
  } finally {
    if (ta) {
      try {
        ta.value = "";
      } catch {}
      if (ta.parentNode) {
        try {
          ta.parentNode.removeChild(ta);
        } catch {}
      }
    }
  }
}

function makeSelectWidget({
  doc,
  value = "",
  options = [],
  placeholder = "Select",
  ariaLabel = "",
  compact = false,
  align = "left",
  className = "",
  onChange = () => {},
} = {}) {
  const clsParts = ["cc-dd-wrap", "env-dd-wrap"];
  if (compact) clsParts.push("is-compact");
  if (className) clsParts.push(className);
  const wrap = el(doc, "div", clsParts.join(" "));

  const useRealDropdown =
    typeof globalThis.document !== "undefined" &&
    doc === globalThis.document &&
    typeof wrap.replaceChildren === "function";

  if (useRealDropdown) {
    const dd = createDropdown(wrap, {
      options,
      value,
      placeholder,
      align,
      onChange: (nextVal, opt) => onChange(nextVal, opt),
    });
    if (ariaLabel) {
      dd.trigger.setAttribute("aria-label", ariaLabel);
    }
    return {
      el: wrap,
      trigger: dd.trigger,
      menu: dd.menu,
      getValue: () => dd.getValue(),
      setValue: (v, silent = true) => dd.setValue(v, silent),
      setOptions: (nextOpts, nextVal) => dd.setOptions(nextOpts, nextVal),
      setDisabled(dis) {
        const d = Boolean(dis);
        dd.trigger.disabled = d;
        wrap.classList.toggle("is-disabled", d);
        if (d) dd.close();
      },
      close: () => dd.close(),
      destroy: () => dd.destroy(),
    };
  }

  let currentValue = value;
  let currentOptions = Array.isArray(options) ? options.slice() : [];
  let isDisabled = false;

  const trigger = el(doc, "button", "cdd-trigger");
  trigger.type = "button";
  trigger.setAttribute("aria-haspopup", "menu");
  trigger.setAttribute("aria-expanded", "false");
  if (ariaLabel) trigger.setAttribute("aria-label", ariaLabel);
  const labelEl = el(doc, "span", "cdd-label", "");
  trigger.appendChild(labelEl);

  const menu = el(doc, "div", "cdd-menu hidden");
  menu.setAttribute("role", "menu");
  wrap.appendChild(trigger);
  wrap.appendChild(menu);

  function renderLabel() {
    const match = currentOptions.find((o) => o && !o.divider && o.value === currentValue);
    labelEl.textContent = match ? (match.shortLabel || match.label) : (currentValue || placeholder);
  }

  function renderMenu() {
    clearChildren(menu);
    for (const opt of currentOptions) {
      if (!opt || opt.divider) continue;
      const item = el(doc, "button", `cdd-item${opt.value === currentValue ? " selected" : ""}`, opt.label);
      item.type = "button";
      item.setAttribute("role", "menuitem");
      item.dataset.value = String(opt.value ?? "");
      item.addEventListener("click", () => {
        if (isDisabled) return;
        const changed = currentValue !== opt.value;
        currentValue = opt.value;
        renderLabel();
        renderMenu();
        menu.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
        if (changed) onChange(currentValue, opt);
      });
      menu.appendChild(item);
    }
  }

  trigger.addEventListener("click", () => {
    if (isDisabled) return;
    const opening = menu.classList.contains("hidden");
    menu.classList.toggle("hidden", !opening);
    trigger.setAttribute("aria-expanded", opening ? "true" : "false");
  });

  renderLabel();
  renderMenu();

  return {
    el: wrap,
    trigger,
    menu,
    getValue: () => currentValue,
    setValue(v, silent = true) {
      const changed = currentValue !== v;
      currentValue = v;
      renderLabel();
      renderMenu();
      if (!silent && changed) onChange(currentValue);
    },
    setOptions(nextOpts, nextVal) {
      currentOptions = Array.isArray(nextOpts) ? nextOpts.slice() : [];
      if (nextVal !== undefined) currentValue = nextVal;
      renderLabel();
      renderMenu();
    },
    setDisabled(dis) {
      isDisabled = Boolean(dis);
      trigger.disabled = isDisabled;
      wrap.classList.toggle("is-disabled", isDisabled);
      if (isDisabled) {
        menu.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
      }
    },
    close() {
      menu.classList.add("hidden");
      trigger.setAttribute("aria-expanded", "false");
    },
    destroy() {
      menu.classList.add("hidden");
    },
  };
}

function normalizeSlotConfig(rawSlot) {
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

function normalizeState(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const dbRaw = src.dbInfo && typeof src.dbInfo === "object" ? src.dbInfo : {};
  const dbInfo = {
    engine: typeof dbRaw.engine === "string" ? dbRaw.engine : "sqlite",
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

function isSameEnvMap(a, b) {
  const keysA = Object.keys(a || {});
  const keysB = Object.keys(b || {});
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}

function isDraftModified(draft, saved) {
  if (!draft || !saved) return false;
  if ((draft.pgProviderNodeId || "") !== (saved.pgProviderNodeId || "")) return true;
  return !isSameEnvMap(draft.env, saved.env);
}

function resolvePreviewProvider(pgProviderNodeId, pgProviders) {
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

function getSlotNodes(nodes, slot) {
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

function getStaleNodesInSlot(slotNodes, slotCfg) {
  const stagedEpoch = Number.isFinite(slotCfg?.stagedEpoch) ? slotCfg.stagedEpoch : 0;
  return slotNodes.filter((n) => {
    if (n.stale === true) return true;
    const applied = Number.isFinite(n.appliedEnvEpoch) ? n.appliedEnvEpoch : 0;
    return stagedEpoch > 0 && applied < stagedEpoch;
  });
}

function validateCustomEnvEntry(rawKey, rawVal, existingEnv) {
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

export function createEnvPanel({
  containerEl,
  getState = () => ({}),
  onStageSlotEnv = null,
  onApplySlotEnv = null,
  onSwitchToPostgres = null,
  onOpenClusterConsole = null,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!doc || !containerEl) {
    throw new Error("createEnvPanel requires containerEl and doc");
  }

  let currentState = normalizeState(typeof getState === "function" ? getState() : {});
  let lastClusterScopeKey = currentState.cluster.active
    ? `${currentState.cluster.clusterId}:${currentState.cluster.nodeId}`
    : "";
  let selectedSlot = currentState.effectiveSlot || "blue";
  let userPickedSlot = false;
  let explicitVisible = null;
  let dirtyWhileHidden = false;
  let destroyed = false;
  let renderCount = 0;

  const revealedEffectiveKeys = new Set();
  const revealedStagedKeys = new Set();
  let revealPreviewUrl = false;
  let currentPreviewRawUrl = "";
  const inFlight = new Set();
  const copyFeedbackTimers = new Set();
  let noticeTimer = null;
  let noticeText = "";
  let noticeIsError = false;

  function createCopyIconButton(key, getRawValue) {
    const btn = el(doc, "button", "env-icon-btn env-copy-btn");
    btn.type = "button";
    btn.title = "Copy value";
    btn.setAttribute("aria-label", `Copy value for ${key}`);
    const copyIc = buildEnvIcon(doc, "copy");
    const checkIc = buildEnvIcon(doc, "check");
    btn.appendChild(copyIc);
    btn.appendChild(checkIc);

    let resetTimer = null;
    btn.addEventListener("click", async () => {
      const raw = typeof getRawValue === "function" ? getRawValue() : getRawValue;
      if (raw === null || raw === undefined) return;
      const ok = await copyText(raw, doc);
      if (!ok || destroyed) return;
      if (resetTimer) {
        clearTimeout(resetTimer);
        copyFeedbackTimers.delete(resetTimer);
      }
      btn.classList.add("is-copied");
      copyIc.classList.add("hidden");
      checkIc.classList.remove("hidden");
      btn.title = "Copied";
      resetTimer = setTimeout(() => {
        copyFeedbackTimers.delete(resetTimer);
        resetTimer = null;
        if (destroyed) return;
        btn.classList.remove("is-copied");
        copyIc.classList.remove("hidden");
        checkIc.classList.add("hidden");
        btn.title = "Copy value";
      }, COPY_FEEDBACK_MS);
      copyFeedbackTimers.add(resetTimer);
      resetTimer.unref?.();
    });
    return btn;
  }

  const drafts = {
    blue: { pgProviderNodeId: "", env: {}, dirty: false },
    green: { pgProviderNodeId: "", env: {}, dirty: false },
    canary: { pgProviderNodeId: "", env: {}, dirty: false },
  };

  let lastOverallFp = "";
  let lastEffectiveTableFp = "";
  let lastProviderDropdownFp = "";
  let lastCustomVarsFp = "";

  clearChildren(containerEl);

  const root = el(doc, "div", "env-root");
  containerEl.appendChild(root);

  // ==========================================================================
  // Section 1 Effective (This Tab)
  // ==========================================================================
  const effectiveSection = el(doc, "section", "env-section");
  const effectiveHead = el(doc, "div", "env-section-head");
  effectiveHead.appendChild(el(doc, "span", "env-section-title", "Effective (This Tab)"));

  const effectivePills = el(doc, "div", "env-section-pills");
  const effectiveSlotPill = el(doc, "span", "env-pill is-local", "Local");
  const effectiveDbPill = el(doc, "span", "env-pill is-sqlite", "SQLite");
  const effectiveStalePill = el(doc, "span", "env-pill is-stale hidden", "Stale");
  effectivePills.appendChild(effectiveSlotPill);
  effectivePills.appendChild(effectiveDbPill);
  effectivePills.appendChild(effectiveStalePill);
  effectiveHead.appendChild(effectivePills);
  effectiveSection.appendChild(effectiveHead);

  const effectiveTable = el(doc, "div", "env-table");
  effectiveSection.appendChild(effectiveTable);
  root.appendChild(effectiveSection);

  // ==========================================================================
  // Section 2 Staged (Cluster Slots)
  // ==========================================================================
  const stagedSection = el(doc, "section", "env-section");
  const stagedHead = el(doc, "div", "env-section-head");
  stagedHead.appendChild(el(doc, "span", "env-section-title", "Staged (Cluster Slots)"));
  const stagedEpochPill = el(doc, "span", "env-mono-pill hidden", "");
  stagedHead.appendChild(stagedEpochPill);
  stagedSection.appendChild(stagedHead);

  const noticeEl = el(doc, "div", "env-notice hidden");
  noticeEl.setAttribute("role", "status");
  noticeEl.setAttribute("aria-live", "polite");
  stagedSection.appendChild(noticeEl);

  // Empty state when not in a cluster
  const clusterEmptyCard = el(doc, "div", "env-cluster-empty hidden");
  const clusterEmptyCopy = el(
    doc,
    "span",
    "env-cluster-empty-text",
    "Staged per-slot environment variables activate when connected to a cluster."
  );
  const clusterEmptyActions = el(doc, "div", "env-cluster-empty-actions");
  const btnOpenCluster = el(doc, "button", "btn sm", "Open Cluster");
  btnOpenCluster.type = "button";
  btnOpenCluster.addEventListener("click", () => {
    onOpenClusterConsole?.();
  });
  const btnEmptySwitchPg = el(doc, "button", "btn sm hidden", "Switch to PG 17");
  btnEmptySwitchPg.type = "button";
  btnEmptySwitchPg.addEventListener("click", () => {
    if (btnEmptySwitchPg.disabled || typeof onSwitchToPostgres !== "function") return;
    void Promise.resolve(onSwitchToPostgres()).catch((err) => {
      setNotice(err?.message || "Failed to switch to PostgreSQL 17", true);
    });
  });
  clusterEmptyActions.appendChild(btnOpenCluster);
  clusterEmptyActions.appendChild(btnEmptySwitchPg);
  clusterEmptyCard.appendChild(clusterEmptyCopy);
  clusterEmptyCard.appendChild(clusterEmptyActions);
  stagedSection.appendChild(clusterEmptyCard);

  // Active cluster slot staging container
  const clusterStagedWrap = el(doc, "div", "env-staged-wrap hidden");

  // Slot segmented tabs (Blue / Green / Canary)
  const slotTabBar = el(doc, "div", "mp-seg env-slot-tabs");
  slotTabBar.setAttribute("role", "tablist");
  slotTabBar.setAttribute("aria-label", "Cluster Slots");
  const slotTabRefs = new Map();

  for (const slotKey of VALID_SLOTS) {
    const btn = el(doc, "button", "mp-seg-btn env-slot-tab");
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.dataset.slot = slotKey;
    const labelSpan = el(doc, "span", "env-slot-tab-label", capitalizeSlot(slotKey));
    const countSpan = el(doc, "span", "env-slot-count", "0");
    const staleSpan = el(doc, "span", "env-badge is-stale hidden", "");
    btn.appendChild(labelSpan);
    btn.appendChild(countSpan);
    btn.appendChild(staleSpan);
    btn.addEventListener("click", () => {
      if (selectedSlot === slotKey) return;
      selectedSlot = slotKey;
      userPickedSlot = true;
      clearFormError();
      render(true);
    });
    slotTabBar.appendChild(btn);
    slotTabRefs.set(slotKey, { btn, labelSpan, countSpan, staleSpan });
  }
  clusterStagedWrap.appendChild(slotTabBar);

  // Database Target sub-card
  const dbTargetBlock = el(doc, "div", "env-sub-block env-db-target");
  const dbTargetHead = el(doc, "div", "env-sub-head");
  dbTargetHead.appendChild(el(doc, "span", "env-sub-label", "Database Target"));
  dbTargetBlock.appendChild(dbTargetHead);

  const dbTargetRow = el(doc, "div", "env-db-target-row");
  const dbTargetDropdown = makeSelectWidget({
    doc,
    value: "",
    options: [{ value: "", label: "Auto (follow primary)", shortLabel: "Auto (follow primary)" }],
    placeholder: "Auto (follow primary)",
    ariaLabel: "Database target provider",
    className: "env-db-dd",
    onChange: (nextVal) => {
      const slot = selectedSlot;
      const saved = currentState.cluster.slotEnvConfig.slots[slot];
      drafts[slot].pgProviderNodeId = typeof nextVal === "string" ? nextVal : "";
      drafts[slot].dirty = isDraftModified(drafts[slot], saved);
      render(true);
    },
  });
  dbTargetRow.appendChild(dbTargetDropdown.el);
  dbTargetBlock.appendChild(dbTargetRow);

  const dbPreviewRow = el(doc, "div", "env-db-preview");
  dbPreviewRow.appendChild(el(doc, "span", "env-key", "DATABASE_URL"));
  const dbPreviewVal = el(doc, "span", "env-val", "");
  const dbPreviewActions = el(doc, "div", "env-row-actions");
  const dbPreviewBadge = el(doc, "span", "env-badge is-effective", "Effective");
  const btnPreviewReveal = el(doc, "button", "env-mini-btn", "Show");
  btnPreviewReveal.type = "button";
  btnPreviewReveal.setAttribute("aria-label", "Show DATABASE_URL");
  btnPreviewReveal.addEventListener("click", () => {
    revealPreviewUrl = !revealPreviewUrl;
    render(true);
  });
  const btnPreviewCopy = createCopyIconButton("DATABASE_URL", () => currentPreviewRawUrl);
  dbPreviewActions.appendChild(dbPreviewBadge);
  dbPreviewActions.appendChild(btnPreviewReveal);
  dbPreviewActions.appendChild(btnPreviewCopy);
  dbPreviewRow.appendChild(dbPreviewVal);
  dbPreviewRow.appendChild(dbPreviewActions);
  dbTargetBlock.appendChild(dbPreviewRow);
  clusterStagedWrap.appendChild(dbTargetBlock);

  // Custom Variables sub-card
  const customBlock = el(doc, "div", "env-sub-block env-custom-vars");
  const customHead = el(doc, "div", "env-sub-head");
  customHead.appendChild(el(doc, "span", "env-sub-label", "Custom Variables"));
  const customCountHint = el(doc, "span", "env-muted", "0 of 16");
  customHead.appendChild(customCountHint);
  customBlock.appendChild(customHead);

  const customVarsTable = el(doc, "div", "env-table env-custom-table");
  customBlock.appendChild(customVarsTable);

  // Compact add-row form (controller only, never destroyed across updates)
  const addFormWrap = el(doc, "div", "env-add-wrap");
  const addFormRow = el(doc, "div", "env-add-form");
  const keyInput = el(doc, "input", "ai-field-input env-input env-key-input");
  keyInput.type = "text";
  keyInput.maxLength = 64 + 1 + MAX_CUSTOM_ENV_VAL_LEN;
  keyInput.placeholder = "FEATURE_FLAG";
  keyInput.spellcheck = false;
  keyInput.autocomplete = "off";
  keyInput.setAttribute("aria-label", "Variable name");

  const valInput = el(doc, "input", "ai-field-input env-input env-val-input");
  valInput.type = "text";
  valInput.maxLength = MAX_CUSTOM_ENV_VAL_LEN;
  valInput.placeholder = "value";
  valInput.spellcheck = false;
  valInput.autocomplete = "off";
  valInput.setAttribute("aria-label", "Variable value");

  const btnAddVar = el(doc, "button", "btn sm", "Add");
  btnAddVar.type = "button";

  const formErrorEl = el(doc, "div", "env-form-error hidden");
  formErrorEl.setAttribute("role", "alert");

  function setFormError(msg) {
    if (!msg) {
      formErrorEl.textContent = "";
      formErrorEl.classList.add("hidden");
      return;
    }
    formErrorEl.textContent = msg;
    formErrorEl.classList.remove("hidden");
  }

  function clearFormError() {
    setFormError("");
  }

  function splitFirstEquals(raw) {
    const str = String(raw ?? "");
    const eqIdx = str.indexOf("=");
    if (eqIdx <= 0) return null;
    return {
      key: str.slice(0, eqIdx).trim().toUpperCase(),
      value: str.slice(eqIdx + 1),
    };
  }

  function handleAddVar() {
    if (!currentState.cluster.isController) return;
    const slot = selectedSlot;
    const draft = drafts[slot];
    let rawKey = keyInput.value;
    let rawVal = valInput.value;
    if (rawKey.includes("=") && !rawVal) {
      const parsed = splitFirstEquals(rawKey);
      if (parsed) {
        rawKey = parsed.key;
        rawVal = parsed.value;
      }
    }
    const check = validateCustomEnvEntry(rawKey, rawVal, draft.env);
    if (!check.ok) {
      setFormError(check.error);
      return;
    }
    clearFormError();
    draft.env = { ...draft.env, [check.key]: check.value };
    const saved = currentState.cluster.slotEnvConfig.slots[slot];
    draft.dirty = isDraftModified(draft, saved);
    keyInput.value = "";
    valInput.value = "";
    render(true);
    try {
      keyInput.focus();
    } catch {}
  }

  keyInput.addEventListener("paste", (ev) => {
    const pasted = ev?.clipboardData?.getData?.("text") ?? "";
    const parsed = splitFirstEquals(pasted);
    if (!parsed) return;
    if (typeof ev.preventDefault === "function") ev.preventDefault();
    keyInput.value = parsed.key.slice(0, 80);
    valInput.value = parsed.value.slice(0, MAX_CUSTOM_ENV_VAL_LEN + 16);
    clearFormError();
    try {
      valInput.focus();
    } catch {}
  });

  keyInput.addEventListener("input", () => {
    const raw = keyInput.value;
    const parsed = splitFirstEquals(raw);
    if (parsed) {
      keyInput.value = parsed.key.slice(0, 80);
      valInput.value = valInput.value
        ? (parsed.value + valInput.value).slice(0, MAX_CUSTOM_ENV_VAL_LEN + 16)
        : parsed.value.slice(0, MAX_CUSTOM_ENV_VAL_LEN + 16);
      if (!formErrorEl.classList.contains("hidden")) {
        clearFormError();
      }
      return;
    }
    const upper = raw.toUpperCase();
    if (upper !== raw) {
      const pos = typeof keyInput.selectionStart === "number" ? keyInput.selectionStart : null;
      keyInput.value = upper;
      if (pos !== null && typeof keyInput.setSelectionRange === "function") {
        try {
          keyInput.setSelectionRange(pos, pos);
        } catch {}
      }
    }
    if (!formErrorEl.classList.contains("hidden")) {
      clearFormError();
    }
  });

  valInput.addEventListener("input", () => {
    if (!formErrorEl.classList.contains("hidden")) {
      clearFormError();
    }
  });

  const onEnterAdd = (ev) => {
    if (ev && ev.key === "Enter") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      handleAddVar();
    }
  };
  keyInput.addEventListener("keydown", onEnterAdd);
  valInput.addEventListener("keydown", onEnterAdd);
  btnAddVar.addEventListener("click", handleAddVar);

  addFormRow.appendChild(keyInput);
  addFormRow.appendChild(valInput);
  addFormRow.appendChild(btnAddVar);
  addFormWrap.appendChild(addFormRow);
  addFormWrap.appendChild(formErrorEl);
  customBlock.appendChild(addFormWrap);
  clusterStagedWrap.appendChild(customBlock);

  // Action row (Controller) and Member Read-Only Note
  const actionRow = el(doc, "div", "env-actions-row");
  const btnSaveStaged = el(doc, "button", "btn sm", "Save Staged");
  btnSaveStaged.type = "button";
  btnSaveStaged.addEventListener("click", () => {
    if (btnSaveStaged.disabled || !currentState.cluster.isController) return;
    if (typeof onStageSlotEnv !== "function") return;
    const slot = selectedSlot;
    const payload = {
      pgProviderNodeId: drafts[slot].pgProviderNodeId,
      env: { ...drafts[slot].env },
    };
    void runExclusive(`stage:${slot}`, async () => {
      try {
        await onStageSlotEnv(slot, payload);
        drafts[slot].dirty = false;
        setNotice(`Saved staged config for ${capitalizeSlot(slot)}`);
        refreshFromGetter();
      } catch (err) {
        setNotice(err?.message || "Failed to save staged slot config", true);
      }
    });
  });

  const btnApplySlot = el(doc, "button", "btn sm primary hidden", "Apply");
  btnApplySlot.type = "button";
  btnApplySlot.addEventListener("click", () => {
    if (btnApplySlot.disabled || !currentState.cluster.isController) return;
    if (typeof onApplySlotEnv !== "function") return;
    const slot = selectedSlot;
    void runExclusive(`apply:${slot}`, async () => {
      try {
        await onApplySlotEnv(slot);
        setNotice(`Applied staged config to ${capitalizeSlot(slot)}`);
        refreshFromGetter();
      } catch (err) {
        setNotice(err?.message || "Failed to apply slot config", true);
      }
    });
  });

  actionRow.appendChild(btnSaveStaged);
  actionRow.appendChild(btnApplySlot);
  clusterStagedWrap.appendChild(actionRow);

  const memberNoteEl = el(
    doc,
    "p",
    "env-member-note hidden",
    "Read-only member view. Stage and apply slot changes from the control tab."
  );
  clusterStagedWrap.appendChild(memberNoteEl);

  // Restrained 1-line progressive teaching footer
  const teachingFooter = el(doc, "div", "env-teaching-footer hidden");
  const teachingText = el(doc, "span", "env-teaching-text", "");
  const btnTeachingSwitchPg = el(doc, "button", "btn sm hidden", "Switch to PG 17");
  btnTeachingSwitchPg.type = "button";
  btnTeachingSwitchPg.addEventListener("click", () => {
    if (btnTeachingSwitchPg.disabled || typeof onSwitchToPostgres !== "function") return;
    void Promise.resolve(onSwitchToPostgres()).catch((err) => {
      setNotice(err?.message || "Failed to switch to PostgreSQL 17", true);
    });
  });
  teachingFooter.appendChild(teachingText);
  teachingFooter.appendChild(btnTeachingSwitchPg);
  clusterStagedWrap.appendChild(teachingFooter);

  stagedSection.appendChild(clusterStagedWrap);
  root.appendChild(stagedSection);

  // ==========================================================================
  // Internal State & Rendering Helpers
  // ==========================================================================

  function setNotice(msg, isError = false) {
    if (noticeTimer) {
      clearTimeout(noticeTimer);
      noticeTimer = null;
    }
    noticeText = msg || "";
    noticeIsError = Boolean(isError);
    syncNoticeEl();
    if (noticeText && !noticeIsError) {
      noticeTimer = setTimeout(() => {
        noticeTimer = null;
        noticeText = "";
        noticeIsError = false;
        syncNoticeEl();
      }, 3600);
      noticeTimer.unref?.();
    }
  }

  function syncNoticeEl() {
    if (!noticeText) {
      noticeEl.textContent = "";
      noticeEl.classList.add("hidden");
      noticeEl.classList.remove("is-error", "is-ok");
      return;
    }
    noticeEl.textContent = noticeText;
    noticeEl.classList.remove("hidden", "is-error", "is-ok");
    noticeEl.classList.add(noticeIsError ? "is-error" : "is-ok");
  }

  async function runExclusive(key, fn) {
    if (inFlight.has(key)) return false;
    inFlight.add(key);
    render(true);
    try {
      await fn();
      return true;
    } finally {
      inFlight.delete(key);
      if (!destroyed) render(true);
    }
  }

  function isHidden() {
    if (destroyed) return true;
    if (explicitVisible === false) return true;
    if (containerEl.classList && containerEl.classList.contains("hidden")) return true;
    if (
      typeof globalThis.document !== "undefined" &&
      doc === globalThis.document &&
      typeof containerEl.closest === "function"
    ) {
      if (!containerEl.isConnected) return true;
      if (containerEl.closest(".hidden, .dock-park, .dock-hidden")) return true;
    }
    return false;
  }

  function computeClusterScopeKey(st) {
    const cl = st?.cluster;
    return cl?.active ? `${cl.clusterId || ""}:${cl.nodeId || ""}` : "";
  }

  function resetIfClusterScopeChanged() {
    const nextScope = computeClusterScopeKey(currentState);
    if (nextScope === lastClusterScopeKey) return false;
    lastClusterScopeKey = nextScope;
    for (const slot of VALID_SLOTS) {
      drafts[slot] = { pgProviderNodeId: "", env: {}, dirty: false };
    }
    revealedEffectiveKeys.clear();
    revealedStagedKeys.clear();
    revealPreviewUrl = false;
    userPickedSlot = false;
    selectedSlot = currentState.effectiveSlot || "blue";
    keyInput.value = "";
    valInput.value = "";
    clearFormError();
    setNotice("");
    dbTargetDropdown?.close?.();
    lastOverallFp = "";
    lastEffectiveTableFp = "";
    lastProviderDropdownFp = "";
    lastCustomVarsFp = "";
    return true;
  }

  function syncDraftsFromState() {
    for (const slot of VALID_SLOTS) {
      const saved = currentState.cluster.slotEnvConfig.slots[slot];
      if (!drafts[slot].dirty) {
        drafts[slot].pgProviderNodeId = saved.pgProviderNodeId;
        drafts[slot].env = { ...saved.env };
      }
    }
  }

  function buildEffectiveRows(effectiveEnv) {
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

  function renderEffectiveTable(effectiveEnv) {
    const rows = buildEffectiveRows(effectiveEnv);
    const revealedList = Array.from(revealedEffectiveKeys).sort();
    const fp = JSON.stringify({ rows, revealedList });
    if (fp === lastEffectiveTableFp) return;
    lastEffectiveTableFp = fp;

    clearChildren(effectiveTable);
    if (rows.length === 0) {
      effectiveTable.appendChild(
        el(doc, "div", "env-empty-row", "No active environment variables yet.")
      );
      return;
    }

    for (const [key, rawVal] of rows) {
      const sensitive = isSensitiveEnvEntry(key, rawVal);
      const isRevealed = revealedEffectiveKeys.has(key);
      const displayVal = sensitive && !isRevealed ? maskEnvValue(key, rawVal) : rawVal;

      const row = el(doc, "div", "env-row");
      const keyEl = el(doc, "span", "env-key", key);
      keyEl.title = key;
      const valEl = el(doc, "span", `env-val${sensitive && !isRevealed ? " is-masked" : ""}`, displayVal);
      if (!sensitive || isRevealed) {
        valEl.title = rawVal;
      }

      const actions = el(doc, "div", "env-row-actions");
      actions.appendChild(el(doc, "span", "env-badge is-live", "Live"));

      if (sensitive) {
        const btnToggle = el(doc, "button", "env-mini-btn env-reveal-btn");
        btnToggle.type = "button";
        btnToggle.title = isRevealed ? "Hide value" : "Show value";
        btnToggle.setAttribute("aria-label", `${isRevealed ? "Hide" : "Show"} ${key}`);
        btnToggle.appendChild(buildEnvIcon(doc, isRevealed ? "eye-off" : "eye"));
        btnToggle.appendChild(el(doc, "span", "env-btn-label", isRevealed ? "Hide" : "Show"));
        btnToggle.addEventListener("click", () => {
          if (revealedEffectiveKeys.has(key)) revealedEffectiveKeys.delete(key);
          else revealedEffectiveKeys.add(key);
          render(true);
        });
        actions.appendChild(btnToggle);
      }

      actions.appendChild(createCopyIconButton(key, rawVal));

      row.appendChild(keyEl);
      row.appendChild(valEl);
      row.appendChild(actions);
      effectiveTable.appendChild(row);
    }
  }

  function renderCustomVarsTable(slot, draft, savedSlot, slotNodes, staleNodes) {
    const isController = currentState.cluster.isController;
    const isSelfSlot = slot === currentState.effectiveSlot;
    const keys = Object.keys(draft.env).sort((a, b) => a.localeCompare(b));
    const entries = keys.map((k) => {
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

    const revealedList = Array.from(revealedStagedKeys).sort();
    const fp = JSON.stringify({
      slot,
      isController,
      entries,
      revealedList,
    });
    if (fp === lastCustomVarsFp) return;
    lastCustomVarsFp = fp;

    customCountHint.textContent = `${keys.length} of ${MAX_CUSTOM_ENV_VARS}`;
    clearChildren(customVarsTable);

    if (entries.length === 0) {
      customVarsTable.appendChild(
        el(doc, "div", "env-empty-row", `No custom variables staged for ${capitalizeSlot(slot)}.`)
      );
      return;
    }

    for (const item of entries) {
      const sensitive = isSensitiveEnvEntry(item.key, item.val);
      const revKey = `${slot}:${item.key}`;
      const isRevealed = revealedStagedKeys.has(revKey);
      const displayVal = sensitive && !isRevealed ? maskEnvValue(item.key, item.val) : item.val;

      const row = el(doc, "div", "env-row");
      const keyEl = el(doc, "span", "env-key", item.key);
      keyEl.title = item.key;
      const valEl = el(doc, "span", `env-val${sensitive && !isRevealed ? " is-masked" : ""}`, displayVal);
      if (!sensitive || isRevealed) {
        valEl.title = item.val;
      }

      const actions = el(doc, "div", "env-row-actions");
      actions.appendChild(el(doc, "span", `env-badge ${item.statusCls}`, item.status));

      if (sensitive) {
        const btnToggle = el(doc, "button", "env-mini-btn env-reveal-btn");
        btnToggle.type = "button";
        btnToggle.title = isRevealed ? "Hide value" : "Show value";
        btnToggle.setAttribute("aria-label", `${isRevealed ? "Hide" : "Show"} staged ${item.key}`);
        btnToggle.appendChild(buildEnvIcon(doc, isRevealed ? "eye-off" : "eye"));
        btnToggle.appendChild(el(doc, "span", "env-btn-label", isRevealed ? "Hide" : "Show"));
        btnToggle.addEventListener("click", () => {
          if (revealedStagedKeys.has(revKey)) revealedStagedKeys.delete(revKey);
          else revealedStagedKeys.add(revKey);
          render(true);
        });
        actions.appendChild(btnToggle);
      }

      actions.appendChild(createCopyIconButton(item.key, item.val));

      if (isController) {
        const btnRemove = el(doc, "button", "env-mini-btn env-remove-btn danger");
        btnRemove.type = "button";
        btnRemove.title = `Remove ${item.key}`;
        btnRemove.setAttribute("aria-label", `Remove ${item.key}`);
        btnRemove.appendChild(buildEnvIcon(doc, "remove"));
        btnRemove.appendChild(el(doc, "span", "env-btn-label", "Remove"));
        btnRemove.addEventListener("click", () => {
          const nextEnv = { ...drafts[slot].env };
          delete nextEnv[item.key];
          drafts[slot].env = nextEnv;
          drafts[slot].dirty = isDraftModified(
            drafts[slot],
            currentState.cluster.slotEnvConfig.slots[slot]
          );
          render(true);
        });
        actions.appendChild(btnRemove);
      }

      row.appendChild(keyEl);
      row.appendChild(valEl);
      row.appendChild(actions);
      customVarsTable.appendChild(row);
    }
  }

  function render(force = false) {
    if (destroyed) return;
    resetIfClusterScopeChanged();
    if (isHidden()) {
      dirtyWhileHidden = true;
      return;
    }
    dirtyWhileHidden = false;

    const st = currentState;
    const cl = st.cluster;
    const db = st.dbInfo;

    if (cl.active && !userPickedSlot && st.effectiveSlot) {
      selectedSlot = st.effectiveSlot;
    }

    syncDraftsFromState();

    const overallFp = JSON.stringify({
      st,
      selectedSlot,
      drafts,
      revealedEffective: Array.from(revealedEffectiveKeys).sort(),
      revealedStaged: Array.from(revealedStagedKeys).sort(),
      revealPreviewUrl,
      inFlight: Array.from(inFlight).sort(),
      noticeText,
      noticeIsError,
    });
    if (!force && overallFp === lastOverallFp) return;
    lastOverallFp = overallFp;
    renderCount += 1;

    // --- Section 1 Header Pills ---
    const slotClass = st.effectiveSlot ? `is-${st.effectiveSlot}` : "is-local";
    effectiveSlotPill.className = `env-pill ${slotClass}`;
    effectiveSlotPill.textContent = st.effectiveSlot ? capitalizeSlot(st.effectiveSlot) : "Local";

    const isRemotePg = Boolean(db.remoteClusterPg && db.remoteClusterPg.active !== false);
    const isLocalPg = !isRemotePg && (db.engine === "postgres" || db.postgresRunning);
    if (isRemotePg) {
      effectiveDbPill.className = "env-pill is-cluster-pg";
      effectiveDbPill.textContent = "Cluster PG 17";
    } else if (isLocalPg) {
      effectiveDbPill.className = "env-pill is-local-pg";
      effectiveDbPill.textContent = "Local PG 17";
    } else {
      effectiveDbPill.className = "env-pill is-sqlite";
      effectiveDbPill.textContent = "SQLite";
    }

    const mySlotCfg = st.effectiveSlot ? cl.slotEnvConfig.slots[st.effectiveSlot] : null;
    const myStagedEpoch = Number.isFinite(mySlotCfg?.stagedEpoch) ? mySlotCfg.stagedEpoch : 0;
    const selfNode = cl.nodes.find((n) => n.nodeId === cl.nodeId) || null;
    const isSelfStale = Boolean(
      cl.active &&
        ((myStagedEpoch > 0 && st.effectiveEnvEpoch < myStagedEpoch) || Boolean(selfNode?.stale))
    );
    effectiveStalePill.classList.toggle("hidden", !isSelfStale);

    renderEffectiveTable(st.effectiveEnv);

    // --- Section 2 Staged (Cluster Slots) ---
    syncNoticeEl();
    clusterEmptyCard.classList.toggle("hidden", cl.active);
    clusterStagedWrap.classList.toggle("hidden", !cl.active);

    if (!cl.active) {
      stagedEpochPill.classList.add("hidden");
      const showEmptySwitch = Boolean(
        !isRemotePg &&
          !isLocalPg &&
          db.canUsePostgres &&
          typeof onSwitchToPostgres === "function"
      );
      btnEmptySwitchPg.classList.toggle("hidden", !showEmptySwitch);
      btnEmptySwitchPg.disabled = Boolean(db.busy);
      btnEmptySwitchPg.textContent = db.busy ? "Switching..." : "Switch to PG 17";
      return;
    }

    if (cl.slotEnvConfig.epoch > 0) {
      stagedEpochPill.textContent = `Rev ${cl.slotEnvConfig.epoch}`;
      stagedEpochPill.classList.remove("hidden");
    } else {
      stagedEpochPill.classList.add("hidden");
    }

    // Slot segmented tabs
    for (const slotKey of VALID_SLOTS) {
      const ref = slotTabRefs.get(slotKey);
      if (!ref) continue;
      const isAct = slotKey === selectedSlot;
      const slotNodes = getSlotNodes(cl.nodes, slotKey);
      const slotCfg = cl.slotEnvConfig.slots[slotKey];
      const staleNodes = getStaleNodesInSlot(slotNodes, slotCfg);
      ref.btn.classList.toggle("active", isAct);
      ref.btn.setAttribute("aria-selected", isAct ? "true" : "false");
      ref.countSpan.textContent = String(slotNodes.length);
      if (staleNodes.length > 0) {
        ref.staleSpan.textContent = `${staleNodes.length} stale`;
        ref.staleSpan.classList.remove("hidden");
      } else {
        ref.staleSpan.textContent = "";
        ref.staleSpan.classList.add("hidden");
      }
    }

    const slot = selectedSlot;
    const savedSlot = cl.slotEnvConfig.slots[slot];
    const draft = drafts[slot];
    const slotNodes = getSlotNodes(cl.nodes, slot);
    const staleNodes = getStaleNodesInSlot(slotNodes, savedSlot);
    const isBusy = inFlight.has(`stage:${slot}`) || inFlight.has(`apply:${slot}`);

    // Database Target custom dropdown (fingerprint-diffed to preserve open menu)
    const providerOptions = [
      { value: "", label: "Auto (follow primary)", shortLabel: "Auto (follow primary)" },
    ];
    for (const p of cl.pgProviders) {
      const roleTag = p.role === "db" ? "Dedicated PG 17" : "Co-located PG 17";
      const provLabel = p.label || p.nodeId;
      const isSelfProv = Boolean(p.isSelf || (cl.nodeId && p.nodeId === cl.nodeId));
      providerOptions.push({
        value: p.nodeId,
        label: `${provLabel} (${roleTag})`,
        shortLabel: `${provLabel} (${roleTag})`,
        sub: p.dbName ? `${p.dbName} (${isSelfProv ? "local 5432" : "mesh 15432"})` : "",
      });
    }
    if (
      draft.pgProviderNodeId &&
      !providerOptions.some((o) => o.value === draft.pgProviderNodeId)
    ) {
      providerOptions.push({
        value: draft.pgProviderNodeId,
        label: `${draft.pgProviderNodeId} (Offline provider)`,
        shortLabel: `${draft.pgProviderNodeId} (Offline)`,
      });
    }

    const ddFp = JSON.stringify({
      slot,
      val: draft.pgProviderNodeId,
      opts: providerOptions.map((o) => [o.value, o.label, o.sub || ""]),
    });
    if (ddFp !== lastProviderDropdownFp) {
      lastProviderDropdownFp = ddFp;
      dbTargetDropdown.setOptions(providerOptions, draft.pgProviderNodeId);
    }
    dbTargetDropdown.setDisabled(!cl.isController || isBusy);

    // Database Target preview line
    const resolvedProv = resolvePreviewProvider(draft.pgProviderNodeId, cl.pgProviders);
    let rawPreviewUrl = "";
    let previewDisplay = "";
    let previewCanToggle = false;
    if (resolvedProv) {
      const previewDbName = resolvedProv.dbName || db.dbName || "demo_dev";
      const isSelfProv = Boolean(
        resolvedProv.isSelf || (cl.nodeId && resolvedProv.nodeId === cl.nodeId)
      );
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
      previewDisplay = "SQLite (no PostgreSQL 17 provider online)";
    }

    currentPreviewRawUrl = rawPreviewUrl;
    dbPreviewVal.textContent = previewDisplay;
    dbPreviewVal.classList.toggle("is-masked", previewCanToggle && !revealPreviewUrl);
    if (!previewCanToggle || revealPreviewUrl) {
      dbPreviewVal.title = rawPreviewUrl || previewDisplay;
    } else {
      dbPreviewVal.title = "";
    }
    btnPreviewReveal.classList.toggle("hidden", !previewCanToggle);
    btnPreviewReveal.textContent = revealPreviewUrl ? "Hide" : "Show";
    btnPreviewReveal.setAttribute(
      "aria-label",
      revealPreviewUrl ? "Hide DATABASE_URL" : "Show DATABASE_URL"
    );
    btnPreviewCopy.classList.toggle("hidden", !rawPreviewUrl);
    btnPreviewCopy.disabled = !rawPreviewUrl;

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
    dbPreviewBadge.className = `env-badge ${dbStatusCls}`;
    dbPreviewBadge.textContent = dbStatusText;

    // Custom Variables list & add form
    renderCustomVarsTable(slot, draft, savedSlot, slotNodes, staleNodes);
    addFormWrap.classList.toggle("hidden", !cl.isController);
    keyInput.disabled = !cl.isController || isBusy;
    valInput.disabled = !cl.isController || isBusy;
    btnAddVar.disabled = !cl.isController || isBusy;

    // Action row (controller only) & member read-only note
    actionRow.classList.toggle("hidden", !cl.isController);
    memberNoteEl.classList.toggle("hidden", cl.isController);
    if (cl.isController) {
      btnSaveStaged.disabled = isBusy || typeof onStageSlotEnv !== "function";
      btnSaveStaged.textContent = inFlight.has(`stage:${slot}`) ? "Saving..." : "Save Staged";

      const staleCount = staleNodes.length;
      btnApplySlot.classList.toggle("hidden", staleCount === 0);
      btnApplySlot.disabled = staleCount === 0 || isBusy || typeof onApplySlotEnv !== "function";
      btnApplySlot.textContent = inFlight.has(`apply:${slot}`)
        ? `Applying ${capitalizeSlot(slot)}...`
        : `Apply to ${capitalizeSlot(slot)} (${staleCount} stale)`;
      syncNoticeEl();
    }

    // Restrained 1-line progressive teaching footer
    const hasCtrlPg = cl.pgProviders.some((p) => p.role === "control");
    const dbProviders = cl.pgProviders.filter((p) => p.role === "db");
    const hasDbPg = dbProviders.length > 0;
    const isSqliteCluster = !isRemotePg && !isLocalPg && cl.pgProviders.length === 0;
    const greenTargetId = cl.slotEnvConfig.slots.green?.pgProviderNodeId || "";
    const greenUsesDbNode = dbProviders.some((p) => p.nodeId === greenTargetId);

    if (isSqliteCluster) {
      teachingFooter.classList.remove("hidden");
      teachingText.textContent =
        "SQLite mode (demo tasks sync via primary). Switch to PostgreSQL 17 for full multi-node database sharing.";
      const canShowSwitch = Boolean(
        cl.isController && db.canUsePostgres && typeof onSwitchToPostgres === "function"
      );
      btnTeachingSwitchPg.classList.toggle("hidden", !canShowSwitch);
      btnTeachingSwitchPg.disabled = Boolean(db.busy);
      btnTeachingSwitchPg.textContent = db.busy ? "Switching..." : "Switch to PG 17";
    } else if (hasCtrlPg && !hasDbPg) {
      teachingFooter.classList.remove("hidden");
      teachingText.textContent =
        "PostgreSQL 17 is co-hosted on control. Add a Database node in Cluster to separate Web and DB, then stage it for Green.";
      btnTeachingSwitchPg.classList.add("hidden");
    } else if (hasDbPg && !greenUsesDbNode) {
      teachingFooter.classList.remove("hidden");
      teachingText.textContent =
        "Dedicated Database node ready. Stage it for Green, add Green nodes, then switch traffic with zero downtime.";
      btnTeachingSwitchPg.classList.add("hidden");
    } else {
      teachingFooter.classList.add("hidden");
      teachingText.textContent = "";
      btnTeachingSwitchPg.classList.add("hidden");
    }
  }

  function refreshFromGetter() {
    if (destroyed) return;
    if (typeof getState === "function") {
      currentState = normalizeState(getState());
    }
    const scopeChanged = resetIfClusterScopeChanged();
    render(scopeChanged);
  }

  function updateState(nextState) {
    if (destroyed) return;
    if (nextState !== undefined) {
      currentState = normalizeState(nextState);
    } else if (typeof getState === "function") {
      currentState = normalizeState(getState());
    }
    const scopeChanged = resetIfClusterScopeChanged();
    render(scopeChanged);
  }

  function setVisible(visible) {
    if (destroyed) return;
    explicitVisible = Boolean(visible);
    if (explicitVisible && dirtyWhileHidden) {
      if (typeof getState === "function") {
        currentState = normalizeState(getState());
      }
      render(true);
    } else if (!explicitVisible) {
      dbTargetDropdown.close();
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    closeAllDropdowns();
    dbTargetDropdown.destroy();
    if (noticeTimer) {
      clearTimeout(noticeTimer);
      noticeTimer = null;
    }
    for (const timer of copyFeedbackTimers) {
      clearTimeout(timer);
    }
    copyFeedbackTimers.clear();
    clearChildren(containerEl);
  }

  render(true);

  return {
    updateState,
    setVisible,
    getSelectedSlot: () => selectedSlot,
    getRenderCount: () => renderCount,
    destroy,
  };
}
