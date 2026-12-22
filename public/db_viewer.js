// Thin top-level facade for the Real-Time Database Viewer & SQL Console.
// Preserves 100% export parity while delegating to modular IDE components.

export {
  quoteSqlIdent,
  escapeElixirString,
  isMutatingSql,
  formatCellValue,
  tokenizeSql,
} from "./__phx/ide/db/sql_tokenizer.js";

export {
  parseMcpHttpBody,
  parseMcpEvalResponse,
  createDbMcpClient,
} from "./__phx/ide/db/elixir_queries.js";

export { createDatabaseViewer } from "./__phx/ide/db/viewer_ui.js";
