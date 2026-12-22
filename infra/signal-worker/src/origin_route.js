// ============================================================================
// Origin allowlists, signaling route parsing, and abuse blocklist checks
// ============================================================================

import {
  isAbuseBlocked as _isAbuseBlocked,
  isAbuseBlockedByEnv,
} from "../../shared/abuse.js";
import {
  CLUSTER_ID_RE,
  ENROLL_ID_RE,
  ROOM_ID_RE,
  parseClusterSubdomainBaseHost,
} from "./cluster_verify.js";
import {
  ABUSE_SUSPENDED_MESSAGE,
  DEFAULT_ALLOWED_ORIGINS,
  DEFAULT_HOST_ALLOWED_ORIGINS,
} from "./constants.js";

export { isAbuseBlockedByEnv };

export function isAbuseBlocked(env, kind, id) {
  return _isAbuseBlocked(env, kind, id, {
    allowedKinds: ["cluster", "room", "enroll"],
    logPrefix: "[signal-worker]",
  });
}

export function suspendedForbiddenResponse(
  baseHeaders = { "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store" }
) {
  return new Response(ABUSE_SUSPENDED_MESSAGE, {
    status: 403,
    headers: {
      ...baseHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function hasClusterSubdomainBaseHostConfig(env) {
  return (
    typeof env?.CLUSTER_SUBDOMAIN_BASE_HOST === "string" &&
    env.CLUSTER_SUBDOMAIN_BASE_HOST.trim().length > 0
  );
}

export function isAllowedClusterViewerSubdomainOrigin(rawOrigin, clusterId, env) {
  if (typeof rawOrigin !== "string" || typeof clusterId !== "string") return false;
  if (!CLUSTER_ID_RE.test(clusterId)) return false;
  const baseHost = parseClusterSubdomainBaseHost(env?.CLUSTER_SUBDOMAIN_BASE_HOST);
  if (!baseHost) return false;
  // Require exact canonical lowercase origin string without port, path, userinfo, or extra labels.
  return rawOrigin.trim() === `https://${clusterId}.${baseHost}`;
}

export function parseCsvSet(val, fallback = []) {
  const raw = typeof val === "string" ? val : "";
  const items = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return new Set(items.length ? items : fallback);
}

export function getHostAllowedOrigins(env) {
  if (typeof env?.HOST_ALLOWED_ORIGINS === "string") {
    const items = env.HOST_ALLOWED_ORIGINS.split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    return new Set(items);
  }
  if (env?.HOST_ALLOWED_ORIGINS === undefined || env?.HOST_ALLOWED_ORIGINS === null) {
    if (env?.ALLOWED_ORIGINS !== undefined && env?.ALLOWED_ORIGINS !== null) {
      return new Set();
    }
    return new Set(DEFAULT_HOST_ALLOWED_ORIGINS);
  }
  return new Set();
}

export function parseIntEnv(val, fallback, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

export function parseSignalRoute(
  url,
  env,
  rawOrigin,
  baseHeaders = { "X-Robots-Tag": "noindex, nofollow" }
) {
  const origin = typeof rawOrigin === "string" ? rawOrigin.trim().toLowerCase() : "";
  const hasRoom = url.searchParams.has("room");
  const hasCluster = url.searchParams.has("cluster");
  const hasEnroll = url.searchParams.has("enroll");
  const modeCount = (hasRoom ? 1 : 0) + (hasCluster ? 1 : 0) + (hasEnroll ? 1 : 0);

  if (
    modeCount > 1 ||
    url.searchParams.getAll("room").length > 1 ||
    url.searchParams.getAll("cluster").length > 1 ||
    url.searchParams.getAll("enroll").length > 1 ||
    url.searchParams.getAll("role").length > 1
  ) {
    return {
      ok: false,
      response: new Response("Conflicting signaling query parameters", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }

  if (hasCluster) {
    const clusterId = (url.searchParams.get("cluster") || "").trim();
    if (!CLUSTER_ID_RE.test(clusterId)) {
      return {
        ok: false,
        response: new Response("Invalid cluster query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const rawRole = url.searchParams.get("role");
    const role = rawRole === null ? "" : rawRole.trim().toLowerCase();
    if (role !== "node" && role !== "viewer") {
      return {
        ok: false,
        response: new Response("Invalid cluster role query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    if (role === "node") {
      const hostAllowedOrigins = getHostAllowedOrigins(env);
      if (!hostAllowedOrigins.has(origin)) {
        return {
          ok: false,
          response: new Response("Forbidden host origin", {
            status: 403,
            headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
          }),
        };
      }
    } else if (hasClusterSubdomainBaseHostConfig(env)) {
      if (!isAllowedClusterViewerSubdomainOrigin(rawOrigin, clusterId, env)) {
        return {
          ok: false,
          response: new Response("Forbidden origin", {
            status: 403,
            headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
          }),
        };
      }
    }
    return { ok: true, mode: "cluster", clusterId, role, doName: `cluster:${clusterId}` };
  }

  if (hasEnroll) {
    const enrollId = (url.searchParams.get("enroll") || "").trim();
    if (!ENROLL_ID_RE.test(enrollId)) {
      return {
        ok: false,
        response: new Response("Invalid enroll query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const rawRole = url.searchParams.get("role");
    const role = rawRole === null ? "" : rawRole.trim().toLowerCase();
    if (role !== "controller" && role !== "joiner") {
      return {
        ok: false,
        response: new Response("Invalid enroll role query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const clusterIdParams = url.searchParams.getAll("clusterId");
    const clusterId = clusterIdParams.length === 1 ? clusterIdParams[0].trim() : "";
    if (clusterIdParams.length !== 1 || !CLUSTER_ID_RE.test(clusterId)) {
      return {
        ok: false,
        response: new Response("Missing or invalid clusterId query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    if (!hostAllowedOrigins.has(origin)) {
      return {
        ok: false,
        response: new Response("Forbidden host origin", {
          status: 403,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    return { ok: true, mode: "enroll", enrollId, role, clusterId, doName: `enroll:${enrollId}` };
  }

  const roomId = (url.searchParams.get("room") || "").trim();
  if (!ROOM_ID_RE.test(roomId)) {
    return {
      ok: false,
      response: new Response("Missing or invalid room query parameter", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }

  const rawRole = url.searchParams.get("role");
  const roleHint = rawRole === null || rawRole === "" ? null : rawRole.trim().toLowerCase();
  if (roleHint !== null && roleHint !== "host" && roleHint !== "viewer") {
    return {
      ok: false,
      response: new Response("Invalid role query parameter", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }
  if (roleHint === "host") {
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    if (!hostAllowedOrigins.has(origin)) {
      return {
        ok: false,
        response: new Response("Forbidden host origin", {
          status: 403,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
  }
  return { ok: true, mode: "room", roomId, roleHint, doName: roomId };
}

export function isAllowedSignalOrigin(url, env, rawOrigin) {
  const trimmedOrigin = typeof rawOrigin === "string" ? rawOrigin.trim() : "";
  if (!trimmedOrigin) return false;
  const originLower = trimmedOrigin.toLowerCase();
  const allowedOrigins = parseCsvSet(env?.ALLOWED_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  const useSubdomainClusterLock = hasClusterSubdomainBaseHostConfig(env);

  if (!useSubdomainClusterLock) {
    return allowedOrigins.has(originLower);
  }

  const hasRoom = url.searchParams.has("room");
  const hasCluster = url.searchParams.has("cluster");
  const hasEnroll = url.searchParams.has("enroll");
  const clusterParams = url.searchParams.getAll("cluster");
  const roleParams = url.searchParams.getAll("role");
  const rawRole = roleParams.length === 1 ? roleParams[0].trim().toLowerCase() : "";

  if (hasCluster && !hasRoom && !hasEnroll && roleParams.length === 1 && rawRole === "viewer") {
    if (clusterParams.length !== 1) return false;
    const rawClusterId = clusterParams[0];
    if (!CLUSTER_ID_RE.test(rawClusterId)) return false;
    // When CLUSTER_SUBDOMAIN_BASE_HOST is configured, cluster viewers MUST use
    // their exact cluster-bound subdomain origin and NEVER ALLOWED_ORIGINS.
    return isAllowedClusterViewerSubdomainOrigin(trimmedOrigin, rawClusterId, env);
  }

  return allowedOrigins.has(originLower);
}

export function isRouteAbuseBlockedByEnv(env, route) {
  return Boolean(
    (route.mode === "cluster" && isAbuseBlockedByEnv(env, "cluster", route.clusterId).blocked) ||
      (route.mode === "room" && isAbuseBlockedByEnv(env, "room", route.roomId).blocked) ||
      (route.mode === "enroll" &&
        (isAbuseBlockedByEnv(env, "cluster", route.clusterId).blocked ||
          isAbuseBlockedByEnv(env, "enroll", route.enrollId).blocked))
  );
}

export async function checkWorkerRouteAbuseBlock(env, route, baseHeaders) {
  if (route.mode === "cluster") {
    const blocked = await isAbuseBlocked(env, "cluster", route.clusterId);
    if (blocked.blocked) return suspendedForbiddenResponse(baseHeaders);
  } else if (route.mode === "room") {
    const blocked = await isAbuseBlocked(env, "room", route.roomId);
    if (blocked.blocked) return suspendedForbiddenResponse(baseHeaders);
  } else if (route.mode === "enroll") {
    const blockedCluster = await isAbuseBlocked(env, "cluster", route.clusterId);
    if (blockedCluster.blocked) return suspendedForbiddenResponse(baseHeaders);
    const blockedEnroll = await isAbuseBlocked(env, "enroll", route.enrollId);
    if (blockedEnroll.blocked) return suspendedForbiddenResponse(baseHeaders);
  }
  return null;
}

export function handleWorkerNonUpgrade(request, url, baseHeaders) {
  if ((url.pathname === "/" || url.pathname === "/health") && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(request.method === "HEAD" ? null : "phx.page WebRTC signaling service\n", {
      status: 200,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }
  if (url.pathname === "/__signal") {
    return new Response("Upgrade Required", {
      status: 426,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }
  return new Response("Not Found", {
    status: 404,
    headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
  });
}

export function validateRoomUpgradeRequest(request, url, env) {
  if (request.method !== "GET") {
    return {
      ok: false,
      response: new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "GET", "X-Robots-Tag": "noindex, nofollow" },
      }),
    };
  }
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return {
      ok: false,
      response: new Response("Upgrade Required", {
        status: 426,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      }),
    };
  }
  const rawOrigin = (request.headers.get("Origin") || "").trim();
  const origin = rawOrigin.toLowerCase();
  if (!isAllowedSignalOrigin(url, env, rawOrigin)) {
    return {
      ok: false,
      response: new Response("Forbidden origin", {
        status: 403,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      }),
    };
  }
  const route = parseSignalRoute(url, env, rawOrigin);
  if (!route.ok) return { ok: false, response: route.response };
  if (isRouteAbuseBlockedByEnv(env, route)) {
    return { ok: false, response: suspendedForbiddenResponse() };
  }
  return { ok: true, route, origin };
}

export async function validateWorkerUpgradeRequest(request, url, env, baseHeaders) {
  if (request.method !== "GET") {
    return {
      ok: false,
      response: new Response("Method Not Allowed", { status: 405, headers: { ...baseHeaders, Allow: "GET" } }),
    };
  }
  if (url.pathname !== "/__signal") {
    return {
      ok: false,
      response: new Response("Not Found", {
        status: 404,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }
  const rawOrigin = (request.headers.get("Origin") || "").trim();
  if (!isAllowedSignalOrigin(url, env, rawOrigin)) {
    return {
      ok: false,
      response: new Response("Forbidden origin", {
        status: 403,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }
  const route = parseSignalRoute(url, env, rawOrigin, baseHeaders);
  if (!route.ok) return { ok: false, response: route.response };
  const blockedResp = await checkWorkerRouteAbuseBlock(env, route, baseHeaders);
  if (blockedResp) return { ok: false, response: blockedResp };
  return { ok: true, route };
}
