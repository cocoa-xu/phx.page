// ============================================================================
// Pure signaling protocol constants and stateless role predicates
// ============================================================================

export const MAX_SIGNAL_BYTES = 64 * 1024;
export const DEFAULT_MAX_VIEWERS_PER_ROOM = 10;
export const MAX_VIEWERS_PER_NODE = DEFAULT_MAX_VIEWERS_PER_ROOM;
export const MAX_CLUSTER_NODES = 16;
export const MAX_VIEWERS_PER_CLUSTER = 40;
export const MAX_CLUSTER_PENDING_SOCKETS = 24;
export const CLUSTER_AUTH_TIMEOUT_MS = 10_000;
export const MAX_MLDSA_VERIFIES_PER_WINDOW = 20;
export const MLDSA_RATE_WINDOW_MS = 10_000;
export const CONTROL_PLANE_RATE_MAX_FRAMES = 10;
export const ENROLL_MIN_TTL_MS = 10_000;
export const ENROLL_MAX_TTL_MS = 300_000;
export const ENROLL_DEFAULT_TTL_MS = 300_000;
export const MAX_PENDING_SOCKETS = 4;
export const PENDING_SOCKET_TTL_MS = 5_000;
export const PENDING_ALARM_DELAY_MS = 10_000;
export const EPHEMERAL_IDLE_CLEANUP_MS = 2 * 60 * 60 * 1000;
export const SIGNAL_RATE_WINDOW_MS = 10_000;
export const SIGNAL_RATE_MAX_FRAMES = 60;
export const ROOM_JOIN_RATE_WINDOW_MS = 60_000;
export const ROOM_JOIN_RATE_MAX = 25;
export const TURN_CACHE_TTL_MS = 15 * 60 * 1000;
export const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
export const ADMIN_REVOKE_MAX_BODY_BYTES = 1024;
export const ADMIN_REVOKE_SECRET_MIN_LEN = 32;
export const ABUSE_SUSPENDED_CLOSE_CODE = 4403;
export const ABUSE_SUSPENDED_MESSAGE = "Suspended for policy violation";
export const VIEWER_SEED_HEX_RE = /^[0-9a-fA-F]{16,128}$/;
export const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export const ALLOWED_SIGNAL_PAYLOAD_TYPES = new Set(["offer", "answer", "candidate"]);
export const HOST_ONLY_SIGNAL_PAYLOAD_TYPES = new Set(["approval-pending", "approval-denied"]);
export const ALLOWED_APPROVAL_DENIED_REASONS = new Set(["declined", "timeout", "capacity", "reroute"]);

export const DEFAULT_ALLOWED_ORIGINS = [
  "https://staging.phx.page",
  "https://live-staging.phx.page",
];

export const DEFAULT_HOST_ALLOWED_ORIGINS = [
  "https://staging.phx.page",
];

export const DEFAULT_ICE_SERVERS = [
  {
    urls: [
      "stun:stun.cloudflare.com:3478",
      "stun:stun.l.google.com:19302",
    ],
  },
];

export function canServeWebRole(role) {
  return role === "web" || role === "control";
}
