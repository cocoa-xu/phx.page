// ============================================================================
// Cloudflare Calls TURN credential fetcher and per-DO WeakMap + storage cache
// ============================================================================

import { DEFAULT_ICE_SERVERS, TURN_CACHE_TTL_MS } from "./constants.js";

// Maps Durable Object ctx to { iceServers, expiresAt, inFlight }
const roomTurnCache = new WeakMap();

export function clearRoomTurnCache(ctx, { deleteStorage = false } = {}) {
  roomTurnCache.delete(ctx);
  if (deleteStorage && typeof ctx?.storage?.delete === "function") {
    try {
      void ctx.storage.delete("turnCache");
    } catch {}
  }
}

export async function getIceServers(env, fetchImpl = globalThis.fetch) {
  const tokenId = typeof env?.TURN_TOKEN_ID === "string" ? env.TURN_TOKEN_ID.trim() : "";
  const apiToken = typeof env?.TURN_API_TOKEN === "string" ? env.TURN_API_TOKEN.trim() : "";
  if (!tokenId || !apiToken || typeof fetchImpl !== "function") {
    return DEFAULT_ICE_SERVERS;
  }

  try {
    const init = {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ttl: 3600 }),
    };
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      init.signal = AbortSignal.timeout(4000);
    }
    const res = await fetchImpl(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(tokenId)}/credentials/generate-ice-servers`,
      init
    );
    if (!res.ok) {
      try {
        await res.body?.cancel?.();
      } catch {}
      return DEFAULT_ICE_SERVERS;
    }
    const data = await res.json();
    const list = Array.isArray(data?.iceServers)
      ? data.iceServers
      : data?.iceServers && typeof data.iceServers === "object"
        ? [data.iceServers]
        : [];
    return list.length ? [...DEFAULT_ICE_SERVERS, ...list] : DEFAULT_ICE_SERVERS;
  } catch {
    return DEFAULT_ICE_SERVERS;
  }
}

export async function getCachedRoomIceServers(ctx, env, fetchImpl, now = Date.now()) {
  const tokenId = typeof env?.TURN_TOKEN_ID === "string" ? env.TURN_TOKEN_ID.trim() : "";
  const apiToken = typeof env?.TURN_API_TOKEN === "string" ? env.TURN_API_TOKEN.trim() : "";
  if (!tokenId || !apiToken || typeof fetchImpl !== "function") {
    return DEFAULT_ICE_SERVERS;
  }
  const existing = roomTurnCache.get(ctx);
  if (existing && existing.iceServers && now < existing.expiresAt) {
    return existing.iceServers;
  }
  if (existing && existing.inFlight) {
    return await existing.inFlight;
  }
  if (typeof ctx?.storage?.get === "function") {
    try {
      const persisted = await ctx.storage.get("turnCache");
      if (
        persisted &&
        Array.isArray(persisted.iceServers) &&
        persisted.iceServers.length > DEFAULT_ICE_SERVERS.length &&
        typeof persisted.expiresAt === "number" &&
        now < persisted.expiresAt
      ) {
        roomTurnCache.set(ctx, {
          iceServers: persisted.iceServers,
          expiresAt: persisted.expiresAt,
          inFlight: null,
        });
        return persisted.iceServers;
      }
    } catch {}
  }
  const entry = { iceServers: null, expiresAt: 0, inFlight: null };
  entry.inFlight = getIceServers(env, fetchImpl)
    .then(async (servers) => {
      entry.inFlight = null;
      if (servers.length > DEFAULT_ICE_SERVERS.length) {
        entry.iceServers = servers;
        entry.expiresAt = now + TURN_CACHE_TTL_MS;
        if (typeof ctx?.storage?.put === "function") {
          try {
            await ctx.storage.put("turnCache", {
              iceServers: servers,
              expiresAt: entry.expiresAt,
            });
          } catch {}
        }
      } else {
        roomTurnCache.delete(ctx);
      }
      return servers;
    })
    .catch(() => {
      entry.inFlight = null;
      roomTurnCache.delete(ctx);
      return DEFAULT_ICE_SERVERS;
    });
  roomTurnCache.set(ctx, entry);
  return await entry.inFlight;
}
