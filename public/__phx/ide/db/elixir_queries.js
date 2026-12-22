// Tidewave MCP JSON-RPC query adapter for Database Viewer queries.
// Delegates HTTP/SSE transport, timeout, and session retry to shared/tidewave_mcp.js.

import {
  DEFAULT_TIDEWAVE_MCP_ENDPOINT as DEFAULT_MCP_ENDPOINT,
  createTidewaveMcpClient,
  parseMcpEvalResponse,
  parseMcpHttpBody,
} from "../shared/tidewave_mcp.js";
import {
  DEFAULT_PAGE_SIZE,
  MAX_PAGE_SIZE,
  SQL_ROW_CAP,
  buildOverviewElixir,
  buildTableDataElixir,
  buildTableSchemaElixir,
  buildRunSqlElixir,
} from "./elixir_templates.js";

export {
  DEFAULT_MCP_ENDPOINT,
  DEFAULT_PAGE_SIZE,
  MAX_PAGE_SIZE,
  SQL_ROW_CAP,
  buildOverviewElixir,
  buildTableDataElixir,
  buildTableSchemaElixir,
  buildRunSqlElixir,
  parseMcpHttpBody,
  parseMcpEvalResponse,
};

const MCP_RPC_TIMEOUT_MS = 30000;

/**
 * Creates a lightweight Tidewave MCP client scoped to Database Viewer queries.
 * Handles automatic MCP session initialization and single automatic retry on
 * session invalidation (e.g. after Phoenix reload / VM restart).
 */
export function createDbMcpClient({
  mcpEndpoint = DEFAULT_MCP_ENDPOINT,
  fetchImpl = null,
  onLog = null,
} = {}) {
  const mcp = createTidewaveMcpClient({
    endpoint: mcpEndpoint,
    fetchImpl,
    timeoutMs: MCP_RPC_TIMEOUT_MS,
    clientInfo: { name: "phx-page-db-viewer", version: "0.1.0" },
    onLog: typeof onLog === "function" ? (msg) => onLog(`[db] ${msg}`) : null,
  });

  async function callProjectEval(code) {
    return mcp.callProjectEval(code, { json: true, retryOnSessionReset: true });
  }

  async function fetchOverview() {
    const t0 = performance.now();
    const data = await callProjectEval(buildOverviewElixir());
    const clientMs = Math.max(0, Math.round(performance.now() - t0));
    const tables = Array.isArray(data?.tables)
      ? data.tables.map((t) => ({
          name: String(t?.name ?? ""),
          rows: Number(t?.rows) || 0,
        }))
      : [];
    return {
      ok: Boolean(data?.ok),
      engine: data?.engine === "postgres" ? "postgres" : "sqlite",
      dbLabel: typeof data?.dbLabel === "string" ? data.dbLabel : "",
      tables,
      ms: typeof data?.ms === "number" ? data.ms : clientMs,
      notInitialized: Boolean(data?.notInitialized),
      error: data?.error ? String(data.error) : null,
    };
  }

  async function fetchTableData(
    tableName,
    { page = 0, pageSize = DEFAULT_PAGE_SIZE, sortCol = null, sortDir = "asc" } = {}
  ) {
    const t0 = performance.now();
    const data = await callProjectEval(
      buildTableDataElixir(tableName, { page, pageSize, sortCol, sortDir })
    );
    const clientMs = Math.max(0, Math.round(performance.now() - t0));
    return {
      ok: data?.ok !== false,
      table: tableName,
      engine: data?.engine === "postgres" ? "postgres" : "sqlite",
      columns: Array.isArray(data?.columns) ? data.columns.map(String) : [],
      columnTypes: Array.isArray(data?.columnTypes) ? data.columnTypes.map(String) : [],
      rows: Array.isArray(data?.rows) ? data.rows : [],
      totalRows: Number(data?.totalRows) || 0,
      page: Number(data?.page) || 0,
      pageSize: Number(data?.pageSize) || pageSize,
      ms: typeof data?.ms === "number" ? data.ms : clientMs,
      notInitialized: Boolean(data?.notInitialized),
      error: data?.error ? String(data.error) : null,
    };
  }

  async function fetchTableSchema(tableName) {
    const t0 = performance.now();
    const data = await callProjectEval(buildTableSchemaElixir(tableName));
    const clientMs = Math.max(0, Math.round(performance.now() - t0));
    const columns = Array.isArray(data?.columns)
      ? data.columns.map((c) => ({
          name: String(c?.name ?? ""),
          type: String(c?.type ?? ""),
          nullable: Boolean(c?.nullable),
          pk: Boolean(c?.pk),
          defaultVal:
            c?.defaultVal === null || c?.defaultVal === undefined ? null : String(c.defaultVal),
        }))
      : [];
    return {
      ok: data?.ok !== false,
      table: tableName,
      engine: data?.engine === "postgres" ? "postgres" : "sqlite",
      columns,
      createSql: typeof data?.createSql === "string" ? data.createSql : null,
      ms: typeof data?.ms === "number" ? data.ms : clientMs,
      notInitialized: Boolean(data?.notInitialized),
      error: data?.error ? String(data.error) : null,
    };
  }

  async function runSql(sql) {
    if (typeof sql !== "string" || !sql.trim()) {
      return {
        ok: false,
        columns: [],
        rows: [],
        numRows: 0,
        truncated: false,
        ms: 0,
        error: "Enter a SQL statement to run.",
      };
    }
    const t0 = performance.now();
    const data = await callProjectEval(buildRunSqlElixir(sql, SQL_ROW_CAP));
    const clientMs = Math.max(0, Math.round(performance.now() - t0));
    return {
      ok: Boolean(data?.ok),
      columns: Array.isArray(data?.columns) ? data.columns.map(String) : [],
      rows: Array.isArray(data?.rows) ? data.rows : [],
      numRows: Number(data?.numRows) || 0,
      truncated: Boolean(data?.truncated),
      ms: typeof data?.ms === "number" ? data.ms : clientMs,
      notInitialized: Boolean(data?.notInitialized),
      error: data?.error ? String(data.error) : null,
    };
  }

  return {
    fetchOverview,
    fetchTableData,
    fetchTableSchema,
    runSql,
    resetSession: () => mcp.resetSession(),
    ensureSession: () => mcp.ensureSession(),
    getSessionId: () => mcp.sessionId,
  };
}
