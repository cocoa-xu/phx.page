// ============================================================================
// phx.page - OPFS Persistent Workspace Sync, SQLite + PostgreSQL 17 Lifecycle,
//            Templates, Phoenix Server Restart / mix deps.get, & Drag-and-Drop
//
// Thin facade re-exporting the orthogonal Elixir and workspace sub-modules
// under ./__phx/ide/elixir/ and ./__phx/ide/workspace/.
// Zero forbidden DOM sinks (no unsafe markup injection anywhere).
// ============================================================================

export {
  DEFAULT_PROJECT,
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  isReservedRuntimeEnvKey,
  sanitizeSlug,
  slugToDbName,
  validatePostgresDbName,
  validateRelativeUploadPath,
  detectNifCompilerError,
} from "./__phx/ide/workspace/validators.js";

export {
  parseMixAppName,
  ensureMixDep,
} from "./__phx/ide/elixir/mix_exs_parser.js";

export {
  parseRepoModule,
  findConfigRepoStanza,
  extractPostgresDbNameFromConfig,
  buildPostgresDevExsSnippet,
  buildSqliteDevExsSnippet,
  patchRepoExAdapter,
  patchDevExsRepoConfig,
  patchTestExsRepoConfig,
} from "./__phx/ide/elixir/config_patcher.js";

export { collectDroppedEntries } from "./__phx/ide/workspace/drop_collector.js";

export { WORKSPACE_SYNC_HELPERS_SH } from "./__phx/ide/workspace/posix_sync_sh.js";

export {
  buildBlankDevExs,
  buildBlankRootHeex,
  buildBlankHomeLiveEx,
} from "./__phx/ide/workspace/project_templates.js";

export { createWorkspaceDbController } from "./__phx/ide/workspace/controller.js";
