// ============================================================================
// phx.page Cluster Mesh Wire Codec, Port ACLs, and Slot Env Sanitization
// ============================================================================
// Pure constants, binary mesh frame codec, least-privilege port allowlist,
// Erlang node naming helpers, and runtime environment denylist/sanitizers.

import { NODE_ID_RE } from "./core/jcs_and_ids.js";
import {
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
} from "./code_sync_constants.js";

export const utf8Enc = new TextEncoder();
export const utf8Dec = new TextDecoder();

export const ERLANG_DIST_PORT = 9100;
export const POSTGRES_MESH_PORT = 5432;
export const POSTGRES_HA_APP_PORT = 5433;
export const POSTGRES_HA_REPL_PORT = 5434;
export const PG_TUNNEL_LOCAL_PORT = 15432;
export const PG_HA_REPL_LOCAL_PORT = 15434;
export const STREAM_INITIAL_CREDIT_BYTES = 512 * 1024;
export const STREAM_CREDIT_REFILL_THRESHOLD = 256 * 1024;
export const CREDIT_FLOW_PORTS = Object.freeze(new Set([POSTGRES_HA_APP_PORT, POSTGRES_HA_REPL_PORT]));
export const BULK_STREAM_PORTS = Object.freeze(new Set([POSTGRES_HA_REPL_PORT]));
export const MESH_RELAY_PORT_MIN = 19101;
export const MESH_RELAY_PORT_MAX = 19132;
export const PG_DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
export const RESERVED_PG_DB_NAMES = Object.freeze(new Set(["postgres", "template0", "template1"]));

export function isValidClusterPgDbName(name) {
  return typeof name === "string" && PG_DB_NAME_RE.test(name) && !RESERVED_PG_DB_NAMES.has(name);
}

export const CLUSTER_ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
export const MAX_SLOT_ENV_VARS = 16;
export const MAX_SLOT_ENV_VAL_LEN = 512;
export const MAX_MESH_PEERS = 32;
export const MAX_UNKNOWN_PENDING_PEERS = 8;
export const MAX_STREAMS_PER_PEER = 32;
export const MAX_STREAM_WRITE_QUEUE_BYTES = 2 * 1024 * 1024;
export const STREAM_OPEN_TIMEOUT_MS = 10_000;
export const MAX_MESH_CHUNK_BYTES = 16 * 1024;
export const MAX_MESH_HANDSHAKE_FRAME_BYTES = 64 * 1024;
export const MAX_MESH_AEAD_FRAME_BYTES = 128 * 1024;
export const MESH_HANDSHAKE_TIMEOUT_MS = 12_000;
export const MESH_CONNECT_TIMEOUT_MS = 15_000;
export const TIDEWAVE_RPC_TIMEOUT_MS = 15_000;
export const MESH_RECONNECT_DELAYS_MS = Object.freeze([1500, 3000, 6000, 12000]);

export const DC_FRAME_JSON = 0x31;
export const DC_FRAME_AEAD = 0x32;

export const MESH_MSG_OPEN = 0x01;
export const MESH_MSG_OPEN_OK = 0x02;
export const MESH_MSG_DATA = 0x03;
export const MESH_MSG_CLOSE = 0x04;
export const MESH_MSG_OPEN_ERR = 0x05;
export const MESH_MSG_BEAM_READY = 0x06;
export const MESH_MSG_PG_ANNOUNCE = 0x07;
export const MESH_MSG_SLOT_ENV = 0x08;
export const MESH_MSG_NODE_ENV_STATE = 0x09;

export const MESH_MSG_GUEST_ACCESS = 0x20;
export const MESH_MSG_GUEST_ROSTER = 0x21;
export const MESH_MSG_GUEST_DECISION = 0x22;
export const MESH_MSG_ENROLL_PENDING = 0x23;
export const MESH_MSG_ENROLL_DECISION = 0x24;
export const MESH_MSG_ADMIN_CMD = 0x25;
export const MESH_MSG_ADMIN_ACK = 0x26;
export const MESH_MSG_STREAM_CREDIT = 0x27;
export const MESH_MSG_AGENT_PRESENCE = 0x28;
export const MESH_MSG_WRITE_LEASE_REQ = 0x29;
export const MESH_MSG_WRITE_LEASE_ACK = 0x2A;

export const MESH_MSG_DB_STATUS = 0x30;
export const MESH_MSG_DB_REPL_SECRET = 0x31;
export const MESH_MSG_SQLITE_SNAP_REQ = 0x32;
export const MESH_MSG_SQLITE_SNAP_CHUNK = 0x33;
export const MESH_MSG_DB_EXTERNAL_SECRET = 0x34;

const MESH_HEADER_BYTES = 7;

export const TAG_CODE_LANE_HIGH_WATER = 256 * 1024;
export const TAG_CODE_LANE_LOW_WATER = 64 * 1024;
export const MAX_TAG_CODE_LANE_QUEUE = 128;
export const TAG_CODE_BULK_TYPES = new Set([
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
]);

export const PAIR_COOKIE_RE = /^c_[0-9a-f]{64}$/;
export const BEAM_ROLES = new Set(["control", "web", "worker"]);
export const VALID_MESH_ROLES = new Set(["control", "web", "worker", "db"]);
export const VALID_ENV_SLOTS = Object.freeze(["blue", "green", "canary"]);
export const MAX_TIMER_DELAY_MS = 2_147_483_647;
export const MAX_SLOT_ENV_EPOCH = 1_000_000_000;
const MAX_SLOT_ENV_EPOCH_TAG_LEN = 128;

export function sanitizeSlotEnvEpochTag(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_SLOT_ENV_EPOCH_TAG_LEN) return "";
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return "";
  return trimmed;
}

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

export function sanitizeClusterSlotEnv(rawEnv) {
  const out = {};
  if (!rawEnv || typeof rawEnv !== "object" || Array.isArray(rawEnv)) return out;
  let count = 0;
  for (const [k, v] of Object.entries(rawEnv)) {
    if (count >= MAX_SLOT_ENV_VARS) break;
    if (typeof k !== "string" || !CLUSTER_ENV_KEY_RE.test(k)) continue;
    if (isReservedRuntimeEnvKey(k)) continue;
    if (typeof v !== "string") continue;
    if (v.length > MAX_SLOT_ENV_VAL_LEN || /[\u0000-\u001f\u007f]/.test(v)) continue;
    out[k] = v;
    count += 1;
  }
  return out;
}

export function sanitizeSlotEnvConfig(rawConfig) {
  const epoch =
    Number.isSafeInteger(rawConfig?.epoch) && rawConfig.epoch >= 0 ? rawConfig.epoch : 0;
  const slots = {
    blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
    green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
    canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
  };
  const srcSlots = rawConfig?.slots;
  if (srcSlots && typeof srcSlots === "object") {
    for (const slot of VALID_ENV_SLOTS) {
      const entry = srcSlots[slot];
      if (!entry || typeof entry !== "object") continue;
      const rawProv = typeof entry.pgProviderNodeId === "string" ? entry.pgProviderNodeId.trim() : "";
      const stagedEpoch =
        Number.isSafeInteger(entry.stagedEpoch) && entry.stagedEpoch >= 0
          ? entry.stagedEpoch
          : 0;
      const applyEpoch =
        Number.isSafeInteger(entry.applyEpoch) && entry.applyEpoch >= 0
          ? entry.applyEpoch
          : 0;
      slots[slot] = {
        pgProviderNodeId: rawProv && NODE_ID_RE.test(rawProv) ? rawProv : "",
        env: sanitizeClusterSlotEnv(entry.env),
        stagedEpoch,
        applyEpoch,
      };
    }
  }
  return { epoch, slots };
}

export function envMapsEqual(a, b) {
  const ka = Object.keys(a || {});
  const kb = Object.keys(b || {});
  if (ka.length !== kb.length) return false;
  for (const k of ka) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}

export function encodeMeshFrame(msgType, streamId, port = 0, payload = null) {
  const body =
    payload instanceof Uint8Array
      ? payload
      : payload instanceof ArrayBuffer
        ? new Uint8Array(payload)
        : ArrayBuffer.isView(payload)
          ? new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength)
          : new Uint8Array(0);
  const out = new Uint8Array(MESH_HEADER_BYTES + body.byteLength);
  const view = new DataView(out.buffer);
  out[0] = msgType & 0xff;
  view.setUint32(1, streamId >>> 0, false);
  view.setUint16(5, port & 0xffff, false);
  if (body.byteLength > 0) {
    out.set(body, MESH_HEADER_BYTES);
  }
  return out;
}

export function decodeMeshFrame(rawBytes) {
  const bytes =
    rawBytes instanceof Uint8Array
      ? rawBytes
      : rawBytes instanceof ArrayBuffer
        ? new Uint8Array(rawBytes)
        : ArrayBuffer.isView(rawBytes)
          ? new Uint8Array(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength)
          : null;
  if (!bytes || bytes.byteLength < MESH_HEADER_BYTES) {
    throw new Error("Truncated mesh frame");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const msgType = bytes[0];
  const streamId = view.getUint32(1, false);
  const port = view.getUint16(5, false);
  const payload = bytes.subarray(MESH_HEADER_BYTES);
  return { msgType, streamId, port, payload };
}

export function isMeshPortAllowedForPeer(
  localRole,
  peerCertPayload,
  targetPort,
  opts = undefined
) {
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return false;
  }
  const peerRole = peerCertPayload?.role;
  if (targetPort === ERLANG_DIST_PORT) {
    return BEAM_ROLES.has(localRole) && BEAM_ROLES.has(peerRole);
  }
  if (targetPort === POSTGRES_MESH_PORT) {
    const pgShared =
      opts && opts.localPgShared !== undefined ? Boolean(opts.localPgShared) : localRole === "db";
    const providerAllowed = (localRole === "db" || localRole === "control") && pgShared;
    const allowed = Array.isArray(peerCertPayload?.allowedPorts)
      ? peerCertPayload.allowedPorts
      : [];
    return providerAllowed && BEAM_ROLES.has(peerRole) && allowed.includes(POSTGRES_MESH_PORT);
  }
  if (targetPort === POSTGRES_HA_APP_PORT) {
    if (!opts?.localHaAppAllowed || !VALID_MESH_ROLES.has(peerRole)) return false;
    const allowed = Array.isArray(peerCertPayload?.allowedPorts) ? peerCertPayload.allowedPorts : [];
    return Boolean(opts.charterAllowsAppPeer) || allowed.includes(POSTGRES_HA_APP_PORT) || allowed.includes(POSTGRES_MESH_PORT);
  }
  if (targetPort === POSTGRES_HA_REPL_PORT) {
    if (!opts?.localHaReplAllowed || !VALID_MESH_ROLES.has(peerRole)) return false;
    const allowed = Array.isArray(peerCertPayload?.allowedPorts) ? peerCertPayload.allowedPorts : [];
    return Boolean(opts.charterAllowsReplPeer) && (allowed.includes(POSTGRES_HA_REPL_PORT) || peerRole === "db" || peerRole === "control" || peerRole === "web");
  }
  return false;
}

export function isValidRelayPort(port) {
  return (
    Number.isInteger(port) &&
    ((port >= MESH_RELAY_PORT_MIN && port <= MESH_RELAY_PORT_MAX) ||
      port === PG_TUNNEL_LOCAL_PORT ||
      port === PG_HA_REPL_LOCAL_PORT)
  );
}

export function erlNodeShortName(nodeId) {
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
    throw new Error("Invalid cluster nodeId");
  }
  return `n_${nodeId}`;
}

export function erlNodeFullName(nodeId) {
  return `${erlNodeShortName(nodeId)}@127.0.0.1`;
}
