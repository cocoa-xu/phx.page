// Dual-mode cluster share and node enrollment URL builders and parsers.
import { sha512 } from "../../../vendor/pqc_core.min.mjs";
import { SUPPORTED_PG_MAJORS } from "./db_charter.js";
import {
  CLUSTER_ID_RE,
  ENROLL_ID_RE,
  ROOM_ID_RE,
  SHA512_HEX_RE,
  CLUSTER_BASE_HOST_RE,
  VALID_VARIANTS,
  VALID_NODE_ROLES,
  MAX_NODE_LABEL_LEN,
  CONTROL_CHAR_RE,
  createCoreDerivers,
} from "./jcs_and_ids.js";

const { deriveEnrollmentIds } = createCoreDerivers({ sha512 });

const VALID_PG_DB_PARAMS = new Set(["pg", ...SUPPORTED_PG_MAJORS.map((m) => `pg${m}`)]);

function parseSupportedMajorVal(raw) {
  if (Number.isInteger(raw) && SUPPORTED_PG_MAJORS.includes(raw)) return raw;
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    const n = Number(raw.trim());
    if (SUPPORTED_PG_MAJORS.includes(n)) return n;
  }
  return null;
}

export function normalizeEnrollmentDbParam(db = null, pgMajor = null) {
  const major = parseSupportedMajorVal(pgMajor);
  if (typeof db === "string") {
    const clean = db.trim().toLowerCase();
    if (clean === "pg") return major ? `pg${major}` : "pg";
    if (VALID_PG_DB_PARAMS.has(clean)) return clean;
  }
  if (major) return `pg${major}`;
  return null;
}

export function parseEnrollmentDbParam(rawDb, rawPgMajor = null) {
  const clean = typeof rawDb === "string" ? rawDb.trim().toLowerCase() : "";
  if (!clean || !VALID_PG_DB_PARAMS.has(clean)) {
    return { wantsPg: false, db: null, pgMajor: null };
  }
  if (clean === "pg") {
    return { wantsPg: true, db: "pg", pgMajor: parseSupportedMajorVal(rawPgMajor) };
  }
  const major = Number(clean.slice(2));
  return { wantsPg: true, db: clean, pgMajor: major };
}

function normalizeLocationParts(locationLike) {
  if (typeof locationLike === "string") {
    const u = new URL(locationLike);
    return {
      hostname: u.hostname.toLowerCase(),
      pathname: u.pathname,
      search: u.search,
      hash: u.hash,
    };
  }
  if (locationLike instanceof URL) {
    return {
      hostname: locationLike.hostname.toLowerCase(),
      pathname: locationLike.pathname,
      search: locationLike.search,
      hash: locationLike.hash,
    };
  }
  if (locationLike && typeof locationLike === "object") {
    if (typeof locationLike.href === "string" && !locationLike.hostname && !locationLike.pathname) {
      const u = new URL(locationLike.href);
      return {
        hostname: u.hostname.toLowerCase(),
        pathname: u.pathname,
        search: u.search,
        hash: u.hash,
      };
    }
    let hostname = String(locationLike.hostname || "").toLowerCase();
    if (!hostname && typeof locationLike.host === "string") {
      hostname = locationLike.host.replace(/:\d+$/, "").toLowerCase();
    }
    if (!hostname && typeof locationLike.origin === "string") {
      try {
        hostname = new URL(locationLike.origin).hostname.toLowerCase();
      } catch {}
    }
    return {
      hostname,
      pathname: String(locationLike.pathname || "/"),
      search: String(locationLike.search || ""),
      hash: String(locationLike.hash || ""),
    };
  }
  throw new TypeError("Invalid location input");
}

export function buildClusterShareUrl(
  shareOrigin,
  clusterId,
  viewerKey = null,
  { useSubdomain = false, variant = null, includeKey = true } = {}
) {
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid clusterId");
  }
  const wantKey = includeKey !== false;
  if (
    wantKey &&
    (typeof viewerKey !== "string" || viewerKey.length < 16 || /[\s\u0000-\u001F\u007F]/.test(viewerKey))
  ) {
    throw new Error("Invalid viewerKey");
  }
  if (variant !== null && variant !== undefined && variant !== "" && !VALID_VARIANTS.includes(variant)) {
    throw new Error("Invalid routing variant");
  }

  const u = new URL(shareOrigin);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("Share origin must use http or https");
  }

  if (useSubdomain) {
    const lowerHost = u.hostname.toLowerCase();
    if (!lowerHost.startsWith(`${clusterId}.`)) {
      u.hostname = `${clusterId}.${lowerHost}`;
    }
    u.pathname = "/";
  } else {
    u.pathname = `/c/${clusterId}`;
  }

  u.search = "";
  if (variant) {
    u.searchParams.set("variant", variant);
  }
  u.hash = wantKey ? `k=${encodeURIComponent(viewerKey)}` : "";
  return u.toString();
}

export function parseClusterShareLocation(
  locationLike,
  { knownPathHosts = [], clusterShareBaseHost = "" } = {}
) {
  const { hostname, pathname, search, hash } = normalizeLocationParts(locationLike);
  const searchParams = new URLSearchParams(search);
  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  const viewerKey = (hashParams.get("k") || "").trim();

  const rawVariant = (searchParams.get("variant") || "").trim().toLowerCase();
  const requestedVariant = VALID_VARIANTS.includes(rawVariant) ? rawVariant : null;
  const clusterQuery = (searchParams.get("cluster") || "").trim();

  const knownSet = new Set(
    Array.isArray(knownPathHosts)
      ? knownPathHosts.map((h) => String(h || "").trim().toLowerCase()).filter(Boolean)
      : []
  );

  const rawBaseHost =
    typeof clusterShareBaseHost === "string" ? clusterShareBaseHost.trim().toLowerCase() : "";
  const normalizedBaseHost =
    rawBaseHost && rawBaseHost.length <= 220 && CLUSTER_BASE_HOST_RE.test(rawBaseHost)
      ? rawBaseHost
      : "";

  // 0. Strict 1-level configured base host match (<clusterId>.<clusterShareBaseHost>)
  if (normalizedBaseHost && hostname && !knownSet.has(hostname)) {
    if (hostname === normalizedBaseHost || hostname === `www.${normalizedBaseHost}`) {
      return {
        mode: "cluster",
        clusterId: "",
        roomId: "",
        viewerKey: "",
        requestedVariant: null,
        urlStyle: "none",
      };
    }
    if (hostname.endsWith(`.${normalizedBaseHost}`)) {
      const subLabel = hostname.slice(0, -(normalizedBaseHost.length + 1));
      const isForbiddenSubPath =
        pathname === "/s" ||
        pathname.startsWith("/s/") ||
        pathname === "/c" ||
        pathname.startsWith("/c/");
      if (
        !CLUSTER_ID_RE.test(subLabel) ||
        isForbiddenSubPath ||
        (clusterQuery && clusterQuery !== subLabel)
      ) {
        return {
          mode: "cluster",
          clusterId: "",
          roomId: "",
          viewerKey: "",
          requestedVariant: null,
          urlStyle: "none",
        };
      }
      return {
        mode: "cluster",
        clusterId: subLabel,
        roomId: "",
        viewerKey,
        requestedVariant,
        urlStyle: "subdomain",
      };
    }
  }

  // 1. Path-mode cluster URL (/c/<clusterId>#k=...)
  const clusterPathMatch = /^\/c\/([a-z2-7]{26})\/?$/.exec(pathname);
  if (clusterPathMatch) {
    return {
      mode: "cluster",
      clusterId: clusterPathMatch[1],
      roomId: "",
      viewerKey,
      requestedVariant,
      urlStyle: "path",
    };
  }

  // 2. Query-mode cluster URL (?cluster=<clusterId>#k=...)
  if (CLUSTER_ID_RE.test(clusterQuery)) {
    return {
      mode: "cluster",
      clusterId: clusterQuery,
      roomId: "",
      viewerKey,
      requestedVariant,
      urlStyle: "query",
    };
  }

  // 3. Fallback 1-level subdomain-mode cluster URL (<clusterId>.<host>/#k=...)
  if (hostname && !knownSet.has(hostname)) {
    const labels = hostname.split(".");
    const isSubdomainHost = labels.length === 3 || (labels.length === 2 && labels[1] === "localhost");
    if (isSubdomainHost && CLUSTER_ID_RE.test(labels[0])) {
      return {
        mode: "cluster",
        clusterId: labels[0],
        roomId: "",
        viewerKey,
        requestedVariant,
        urlStyle: "subdomain",
      };
    }
  }

  // 4. Legacy / single-host room URL (/s/<roomId>#k=... or ?room=<roomId>#k=...)
  let roomId = "";
  let urlStyle = "none";
  const roomPathMatch = /^\/s\/([^/?#]+)\/?$/.exec(pathname);
  if (roomPathMatch) {
    try {
      const decoded = decodeURIComponent(roomPathMatch[1]).trim();
      if (ROOM_ID_RE.test(decoded)) {
        roomId = decoded;
        urlStyle = "path";
      }
    } catch {}
  }
  if (!roomId) {
    const roomQuery = (searchParams.get("room") || "").trim();
    if (ROOM_ID_RE.test(roomQuery)) {
      roomId = roomQuery;
      urlStyle = "query";
    }
  }

  return {
    mode: "room",
    clusterId: "",
    roomId,
    viewerKey,
    requestedVariant: null,
    urlStyle,
  };
}

export function buildEnrollmentUrl(
  ideOrigin,
  { enrollId, enrollSecret, clusterId, rootPubHash, role, variant = "primary", label = "", db = null, pgMajor = null } = {}
) {
  if (typeof enrollSecret !== "string" || enrollSecret.length < 16 || /[\s\u0000-\u001F\u007F]/.test(enrollSecret)) {
    throw new Error("Invalid enrollSecret");
  }
  const derived = deriveEnrollmentIds(enrollSecret);
  const resolvedEnrollId = enrollId === undefined || enrollId === null ? derived.enrollId : enrollId;
  if (typeof resolvedEnrollId !== "string" || !ENROLL_ID_RE.test(resolvedEnrollId) || resolvedEnrollId !== derived.enrollId) {
    throw new Error("Enrollment enrollId does not match enrollSecret");
  }
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid enrollment clusterId");
  }
  if (typeof rootPubHash !== "string" || !SHA512_HEX_RE.test(rootPubHash.toLowerCase())) {
    throw new Error("Invalid enrollment rootPubHash");
  }
  if (!VALID_NODE_ROLES.includes(role)) {
    throw new Error("Invalid enrollment role");
  }
  const resolvedVariant = variant === undefined || variant === null || variant === "" ? "primary" : variant;
  if (!VALID_VARIANTS.includes(resolvedVariant)) {
    throw new Error("Invalid enrollment variant");
  }
  const resolvedLabel = label === undefined || label === null ? "" : String(label);
  if (resolvedLabel.length > MAX_NODE_LABEL_LEN || CONTROL_CHAR_RE.test(resolvedLabel)) {
    throw new Error("Invalid enrollment label");
  }

  const u = new URL(ideOrigin);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("IDE origin must use http or https");
  }

  u.search = "";
  u.searchParams.set("join", resolvedEnrollId);
  u.searchParams.set("role", role);
  u.searchParams.set("variant", resolvedVariant);
  if (resolvedLabel) {
    u.searchParams.set("label", resolvedLabel);
  }
  const dbParam = normalizeEnrollmentDbParam(db, pgMajor);
  if (dbParam) {
    u.searchParams.set("db", dbParam);
  }

  const hashParams = new URLSearchParams();
  hashParams.set("ek", enrollSecret);
  hashParams.set("cid", clusterId);
  hashParams.set("rpk", rootPubHash.toLowerCase());
  u.hash = hashParams.toString();
  return u.toString();
}

export function parseEnrollmentLocation(locationLike) {
  const { search, hash } = normalizeLocationParts(locationLike);
  const searchParams = new URLSearchParams(search);
  const rawJoin = searchParams.get("join");
  if (rawJoin === null) {
    return null;
  }

  const enrollId = rawJoin.trim();
  const role = (searchParams.get("role") || "").trim();
  const rawVariant = (searchParams.get("variant") || "").trim();
  const variant = rawVariant || "primary";
  const label = (searchParams.get("label") || "").trim();
  const parsedDb = parseEnrollmentDbParam(searchParams.get("db"), searchParams.get("pgMajor"));
  const db = parsedDb.db;
  const pgMajor = parsedDb.pgMajor;

  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  const enrollSecret = (hashParams.get("ek") || "").trim();
  const clusterId = (hashParams.get("cid") || "").trim();
  const rootPubHash = (hashParams.get("rpk") || "").trim().toLowerCase();

  if (!ENROLL_ID_RE.test(enrollId)) {
    return { ok: false, error: "Invalid enrollment join identifier" };
  }
  if (!enrollSecret || enrollSecret.length < 16 || /[\s\u0000-\u001F\u007F]/.test(enrollSecret)) {
    return { ok: false, error: "Missing or invalid enrollment secret" };
  }
  const derived = deriveEnrollmentIds(enrollSecret);
  if (derived.enrollId !== enrollId) {
    return { ok: false, error: "Enrollment secret does not match join identifier" };
  }
  if (!CLUSTER_ID_RE.test(clusterId)) {
    return { ok: false, error: "Missing or invalid clusterId in enrollment link" };
  }
  if (!SHA512_HEX_RE.test(rootPubHash)) {
    return { ok: false, error: "Missing or invalid rootPubHash in enrollment link" };
  }
  if (!VALID_NODE_ROLES.includes(role)) {
    return { ok: false, error: "Invalid role in enrollment link" };
  }
  if (!VALID_VARIANTS.includes(variant)) {
    return { ok: false, error: "Invalid variant in enrollment link" };
  }
  if (label.length > MAX_NODE_LABEL_LEN || CONTROL_CHAR_RE.test(label)) {
    return { ok: false, error: "Invalid label in enrollment link" };
  }

  return {
    ok: true,
    enrollId,
    enrollSecret,
    enrollKnockHash: derived.enrollKnockHash,
    clusterId,
    rootPubHash,
    role,
    variant,
    label,
    ...(db ? { db } : {}),
    ...(pgMajor ? { pgMajor } : {}),
  };
}
