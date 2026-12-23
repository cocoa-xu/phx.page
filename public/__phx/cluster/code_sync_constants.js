import {
  TAG_RE,
  BUILTIN_TAGS,
  RESERVED_TAGS,
  isValidTag,
  VALID_NODE_SLOTS,
} from "./core/jcs_and_ids.js";

export { TAG_RE, BUILTIN_TAGS, RESERVED_TAGS, isValidTag, VALID_NODE_SLOTS };

export const CODE_SYNC_ROLES = Object.freeze(new Set(["control", "web", "worker"]));

export const EMPTY_CODE_HASH =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export const SYNC_STALL_MS = 30_000;

export const MAX_SYNC_FILES = 2000;
export const MAX_SYNC_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_SYNC_TOTAL_BYTES = 32 * 1024 * 1024;
export const MAX_SYNC_PATH_LEN = 512;
export const MAX_SYNC_DEPTH = 12;
export const SYNC_CHUNK_BYTES = 48 * 1024;

export const TC_VERSION = 0x01;
export const TC_HDR_BYTES = 8;
export const TC_JSON_MAX = 8 * 1024;
export const TC_BODY_MAX = 48 * 1024;
export const TC_PLAINTEXT_MAX = 7 + TC_HDR_BYTES + TC_JSON_MAX + TC_BODY_MAX;

export const TC_FLAG_DEFLATE_RAW = 0x01;
export const TC_FLAG_FINAL = 0x02;
export const TC_FLAG_ERROR = 0x04;

export const MESH_MSG_TAG_CODE_ANNOUNCE = 0x0a;
export const MESH_MSG_TAG_CODE_DELTA = 0x0b;
export const MESH_MSG_TAG_CODE_MANIFEST_REQ = 0x0c;
export const MESH_MSG_TAG_CODE_MANIFEST_RES = 0x0d;
export const MESH_MSG_TAG_CODE_FILES_REQ = 0x0e;
export const MESH_MSG_TAG_CODE_FILES_CHUNK = 0x0f;
export const MESH_MSG_TAG_CODE_REBASE_CMD = 0x10;
export const MESH_MSG_TAG_CODE_CRDT = 0x11;

export const TAG_CODE_PORT = 0;
export const LOCAL_DEBOUNCE_MS = 150;
export const LOCAL_MAX_WAIT_MS = 2000;

export const HEX64_RE = /^[0-9a-f]{64}$/;
export const NODE_ID_SYNC_RE = /^[a-zA-Z0-9._-]{1,64}$/;
export const MAX_CODE_EPOCH = 1e12;
export const MAX_REBASE_EPOCH = 1e12;
export const MAX_FILES_REQ_WANT = 96;
export const MAX_DELTA_OPS = 64;
