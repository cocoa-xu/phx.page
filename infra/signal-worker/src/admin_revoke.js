// ============================================================================
// Admin revoke endpoint and internal DO revoke teardown handler
// ============================================================================

import { CLUSTER_ID_RE, ROOM_ID_RE } from "./cluster_verify.js";
import {
  ABUSE_SUSPENDED_CLOSE_CODE,
  ABUSE_SUSPENDED_MESSAGE,
  ADMIN_REVOKE_MAX_BODY_BYTES,
  ADMIN_REVOKE_SECRET_MIN_LEN,
  CONTROL_CHAR_RE,
} from "./constants.js";
import {
  readAttachment,
  safeJsonSend,
  utf8Decoder,
  utf8Encoder,
  writeAttachment,
} from "./do_sockets.js";
import { clearRoomTurnCache } from "./turn_cache.js";
import { clearClusterCaches } from "./cluster_room_state.js";
import { clearEnrollCache } from "./enroll_room.js";
import { clearLegacyRoomCache } from "./legacy_room.js";

export async function constantTimeEqualSecretSha256(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string") return false;
  const [aBuf, bBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", utf8Encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", utf8Encoder.encode(expected)),
  ]);
  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  if (a.length !== 32 || b.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function readRequestBytesWithCap(request, maxBytes) {
  const rawCl = request.headers.get("Content-Length");
  if (rawCl !== null) {
    const clNum = Number(rawCl.trim());
    if (Number.isFinite(clNum) && clNum > maxBytes) {
      return { ok: false, tooLarge: true };
    }
  }
  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || !value.byteLength) continue;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += chunk.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, tooLarge: true };
        }
        chunks.push(chunk);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {}
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    return { ok: true, bytes: merged };
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    return { ok: false, tooLarge: true };
  }
  return { ok: true, bytes: new Uint8Array(buf) };
}

export async function handleInternalRoomRevoke(ctx, request) {
  const jsonHeaders = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
  };
  let payload = null;
  try {
    payload = await request.json();
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "Invalid revoke payload" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }
  const kind = payload?.kind === "cluster" || payload?.kind === "room" ? payload.kind : null;
  const id = typeof payload?.id === "string" ? payload.id : null;
  if (
    !kind ||
    !id ||
    (kind === "cluster" && !CLUSTER_ID_RE.test(id)) ||
    (kind === "room" && !ROOM_ID_RE.test(id))
  ) {
    return new Response(JSON.stringify({ ok: false, error: "Invalid revoke target" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }

  let closedSockets = 0;
  const sockets = typeof ctx?.getWebSockets === "function" ? Array.from(ctx.getWebSockets()) : [];
  for (const ws of sockets) {
    const att = readAttachment(ws);
    const alreadyClosed = Boolean(att?.closed);
    try {
      writeAttachment(ws, {
        ...(att || {}),
        role: null,
        peerId: null,
        nodeId: null,
        targetNodeId: null,
        closed: true,
      });
    } catch {}
    if (!alreadyClosed) {
      safeJsonSend(ws, {
        type: "error",
        code: "suspended",
        message: ABUSE_SUSPENDED_MESSAGE,
      });
    }
    try {
      ws.close(ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE);
    } catch {}
    if (!alreadyClosed) {
      closedSockets += 1;
    }
  }

  clearRoomTurnCache(ctx);
  clearLegacyRoomCache(ctx);
  clearClusterCaches(ctx);
  clearEnrollCache(ctx);

  if (typeof ctx?.storage?.delete === "function") {
    const keysToDelete = [
      "turnCache",
      "hostAuthHash",
      "clusterRevocationList",
      "clusterRoutingPolicy",
      "clusterViewerKeyPolicy",
      "clusterViewerKnockHash",
      "clusterEphemeral",
      "clusterEphemeralIdleAt",
      "enrollState",
    ];
    await Promise.allSettled(keysToDelete.map((k) => ctx.storage.delete(k)));
  }
  if (typeof ctx?.storage?.deleteAlarm === "function") {
    try {
      await ctx.storage.deleteAlarm();
    } catch {}
  }

  return new Response(JSON.stringify({ ok: true, kind, id, closedSockets }), {
    status: 200,
    headers: jsonHeaders,
  });
}

export async function handleAdminRevoke(request, env, baseHeaders) {
  const configuredSecret =
    typeof env?.ADMIN_REVOKE_SECRET === "string" ? env.ADMIN_REVOKE_SECRET.trim() : "";
  if (
    configuredSecret.length < ADMIN_REVOKE_SECRET_MIN_LEN ||
    /\s/.test(configuredSecret) ||
    CONTROL_CHAR_RE.test(configuredSecret)
  ) {
    return new Response("Not Found", {
      status: 404,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: {
        ...baseHeaders,
        Allow: "POST",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  if (request.headers.has("Origin")) {
    return new Response("Forbidden", {
      status: 403,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const authHeader = (request.headers.get("Authorization") || "").trim();
  const bearerMatch = /^Bearer\s+(\S+)$/.exec(authHeader);
  if (!bearerMatch) {
    return new Response("Unauthorized", {
      status: 401,
      headers: {
        ...baseHeaders,
        "WWW-Authenticate": "Bearer",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  const secretOk = await constantTimeEqualSecretSha256(bearerMatch[1], configuredSecret);
  if (!secretOk) {
    return new Response("Unauthorized", {
      status: 401,
      headers: {
        ...baseHeaders,
        "WWW-Authenticate": "Bearer",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  const bodyRead = await readRequestBytesWithCap(request, ADMIN_REVOKE_MAX_BODY_BYTES);
  if (!bodyRead.ok) {
    return new Response("Payload Too Large", {
      status: 413,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(utf8Decoder.decode(bodyRead.bytes));
  } catch {
    return new Response("Invalid JSON body", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return new Response("Expected JSON object", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const allowedKeys = new Set(["kind", "id", "reason"]);
  for (const key of Object.keys(parsed)) {
    if (!allowedKeys.has(key)) {
      return new Response("Unexpected field in revoke payload", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  }

  const { kind, id, reason } = parsed;
  if (kind !== "cluster" && kind !== "room") {
    return new Response("Invalid kind field", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }
  if (
    typeof id !== "string" ||
    (kind === "cluster" && !CLUSTER_ID_RE.test(id)) ||
    (kind === "room" && !ROOM_ID_RE.test(id))
  ) {
    return new Response("Invalid target id", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }
  if (reason !== undefined && reason !== null) {
    if (typeof reason !== "string" || reason.length > 256 || CONTROL_CHAR_RE.test(reason)) {
      return new Response("Invalid reason field", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  }

  const doName = kind === "cluster" ? `cluster:${id}` : id;
  const doId = env.SIGNAL_ROOMS.idFromName(doName);
  const stub = env.SIGNAL_ROOMS.get(doId);
  const internalReq = new Request("https://internal.signal/__internal/revoke", {
    method: "POST",
    headers: {
      "X-Internal-Revoke": "1",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      kind,
      id,
      ...(typeof reason === "string" && reason ? { reason } : {}),
    }),
  });
  const doRes = await stub.fetch(internalReq);
  const respHeaders = new Headers(doRes.headers);
  for (const [k, v] of Object.entries(baseHeaders)) {
    respHeaders.set(k, v);
  }
  if (!respHeaders.has("Content-Type")) {
    respHeaders.set("Content-Type", "application/json; charset=utf-8");
  }
  return new Response(doRes.body, {
    status: doRes.status,
    headers: respHeaders,
  });
}
