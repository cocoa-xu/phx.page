// Single abuse blocklist module shared by infra/site/share-worker.js
// and infra/signal-worker/src/protocol.js.
import {
  CLUSTER_ID_RE,
  ENROLL_ID_RE,
  ROOM_ID_RE,
} from "../../public/__phx/cluster/core/jcs_and_ids.js";

export function parseBlockedCsv(raw, { lowercase = false } = {}) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const set = new Set();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    set.add(lowercase ? trimmed.toLowerCase() : trimmed);
  }
  return set.size > 0 ? set : null;
}

export function isAbuseBlockedByEnv(env, kind, id) {
  if (typeof id !== "string" || !id) return { blocked: false };
  if (kind === "cluster") {
    if (!CLUSTER_ID_RE.test(id)) return { blocked: false };
    const set = parseBlockedCsv(env?.BLOCKED_CLUSTER_IDS, { lowercase: true });
    if (set && set.has(id)) return { blocked: true, source: "env", key: `cluster:${id}` };
  } else if (kind === "room") {
    if (!ROOM_ID_RE.test(id)) return { blocked: false };
    const set = parseBlockedCsv(env?.BLOCKED_ROOM_IDS, { lowercase: false });
    if (set && set.has(id)) return { blocked: true, source: "env", key: `room:${id}` };
  } else if (kind === "enroll") {
    if (!ENROLL_ID_RE.test(id)) return { blocked: false };
    const set = parseBlockedCsv(env?.BLOCKED_ENROLL_IDS, { lowercase: false });
    if (set && set.has(id)) return { blocked: true, source: "env", key: `enroll:${id}` };
  }
  return { blocked: false };
}

export async function isAbuseBlocked(
  env,
  kind,
  id,
  { allowedKinds = ["cluster", "room", "enroll"], logPrefix = "[abuse]" } = {}
) {
  if (typeof id !== "string" || !id || !allowedKinds.includes(kind)) {
    return { blocked: false };
  }
  if (
    (kind === "cluster" && !CLUSTER_ID_RE.test(id)) ||
    (kind === "room" && !ROOM_ID_RE.test(id)) ||
    (kind === "enroll" && !ENROLL_ID_RE.test(id))
  ) {
    return { blocked: false };
  }

  const envHit = isAbuseBlockedByEnv(env, kind, id);
  if (envHit.blocked) return envHit;

  const kv = env?.ABUSE_BLOCKLIST;
  if (!kv || typeof kv.get !== "function") {
    return { blocked: false };
  }

  const key = `${kind}:${id}`;
  try {
    const val = await kv.get(key, { cacheTtl: 60 });
    if (val !== null && val !== undefined) {
      return { blocked: true, source: "kv", key };
    }
  } catch {
    console.error(`${logPrefix} abuse blocklist KV lookup failed`);
    return { blocked: false, error: true };
  }
  return { blocked: false };
}
