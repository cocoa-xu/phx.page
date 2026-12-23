// ============================================================================
// phx.page Post-Quantum Node-to-Node Mesh & Distributed BEAM Bridge
// ============================================================================
// Thin facade re-exporting the orthogonal cluster mesh modules under
// ./__phx/cluster/. Establishes MLKEM1024-P384 + ML-DSA-87 + AES-256-GCM
// WebRTC DataChannels, guest BEAM VirtualEpmd, PostgreSQL 17 tunneling,
// per-slot env sync, and tag code-sync framing.

export {
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  MESH_MSG_TAG_CODE_CRDT,
  TAG_CODE_PORT,
} from "./__phx/cluster/code_sync_constants.js";

export {
  ERLANG_DIST_PORT,
  POSTGRES_MESH_PORT,
  PG_TUNNEL_LOCAL_PORT,
  MESH_RELAY_PORT_MIN,
  MESH_RELAY_PORT_MAX,
  PG_DB_NAME_RE,
  RESERVED_PG_DB_NAMES,
  isValidClusterPgDbName,
  CLUSTER_ENV_KEY_RE,
  MAX_SLOT_ENV_VARS,
  MAX_SLOT_ENV_VAL_LEN,
  MAX_MESH_PEERS,
  MAX_UNKNOWN_PENDING_PEERS,
  MAX_STREAMS_PER_PEER,
  MAX_STREAM_WRITE_QUEUE_BYTES,
  STREAM_OPEN_TIMEOUT_MS,
  MAX_MESH_CHUNK_BYTES,
  MAX_MESH_HANDSHAKE_FRAME_BYTES,
  MAX_MESH_AEAD_FRAME_BYTES,
  MESH_HANDSHAKE_TIMEOUT_MS,
  MESH_CONNECT_TIMEOUT_MS,
  TIDEWAVE_RPC_TIMEOUT_MS,
  MESH_RECONNECT_DELAYS_MS,
  MESH_MSG_OPEN,
  MESH_MSG_OPEN_OK,
  MESH_MSG_DATA,
  MESH_MSG_CLOSE,
  MESH_MSG_OPEN_ERR,
  MESH_MSG_BEAM_READY,
  MESH_MSG_PG_ANNOUNCE,
  MESH_MSG_SLOT_ENV,
  MESH_MSG_NODE_ENV_STATE,
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  isReservedRuntimeEnvKey,
  sanitizeClusterSlotEnv,
  sanitizeSlotEnvConfig,
  encodeMeshFrame,
  decodeMeshFrame,
  isMeshPortAllowedForPeer,
  erlNodeShortName,
  erlNodeFullName,
} from "./__phx/cluster/mesh_codec.js";

export { buildGuestMeshBootstrapElixir } from "./__phx/cluster/beam_elixir_templates.js";

export { createLightTidewaveEval } from "./__phx/cluster/beam_bootstrap.js";

export { createClusterMesh } from "./__phx/cluster/mesh_transport.js";
