// ============================================================================
// phx.page Generic Tag-Scoped Multi-Tab Code Sync & Blue/Green Release Engine
// ============================================================================
// Thin facade re-exporting the orthogonal code-sync modules under
// ./__phx/cluster/code_sync_*.js and ./__phx/ide/editor/sync_conflict.js.

export {
  TAG_RE,
  BUILTIN_TAGS,
  RESERVED_TAGS,
  isValidTag,
  VALID_NODE_SLOTS,
  CODE_SYNC_ROLES,
  EMPTY_CODE_HASH,
  SYNC_STALL_MS,
  MAX_SYNC_FILES,
  MAX_SYNC_FILE_BYTES,
  MAX_SYNC_TOTAL_BYTES,
  MAX_SYNC_PATH_LEN,
  MAX_SYNC_DEPTH,
  SYNC_CHUNK_BYTES,
  TC_VERSION,
  TC_HDR_BYTES,
  TC_JSON_MAX,
  TC_BODY_MAX,
  TC_PLAINTEXT_MAX,
  TC_FLAG_DEFLATE_RAW,
  TC_FLAG_FINAL,
  TC_FLAG_ERROR,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  TAG_CODE_PORT,
  LOCAL_DEBOUNCE_MS,
  LOCAL_MAX_WAIT_MS,
  MAX_CODE_EPOCH,
  MAX_REBASE_EPOCH,
  MAX_FILES_REQ_WANT,
} from "./__phx/cluster/code_sync_constants.js";

export {
  isSyncablePath,
  validateBatch,
  compareUtf8Bytes,
  compareCodeVersion,
  computeCodeHash,
  diffManifests,
  classifyPostApply,
  isFallbackOnlyDevExsDiff,
  isDepsOnlyMixExsDiff,
  resolveSmartPostApplyPlan,
  shouldMigrate,
  liveTagsOf,
  deriveTagReleaseStatus,
} from "./__phx/cluster/code_sync_paths.js";

export {
  encodeTagCodeFrame,
  decodeTagCodeFrame,
  encodeManifestBinary,
  decodeManifestBinary,
} from "./__phx/cluster/code_sync_codec.js";

export {
  buildManifestScanCommand,
  parseManifestScanOutput,
  buildGuestPathGuardSh,
} from "./__phx/cluster/code_sync_scan.js";

export { createCodeSyncEngine } from "./__phx/cluster/code_sync_engine.js";

export {
  applyOpfsGuardAfterCodeSync,
  createEditorCodeSyncConflictHelper,
} from "./__phx/ide/editor/sync_conflict.js";
