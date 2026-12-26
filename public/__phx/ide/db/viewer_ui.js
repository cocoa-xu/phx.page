// Live Database Viewer & SQL Console controller and lifecycle.

import { isMutatingSql, defaultSqlForTable } from "./sql_tokenizer.js";
import {
  DEFAULT_MCP_ENDPOINT,
  DEFAULT_PAGE_SIZE,
  SQL_ROW_CAP,
  createDbMcpClient,
} from "./elixir_queries.js";
import {
  renderDataView as renderDataViewGrid,
  renderSchemaView as renderSchemaViewGrid,
  renderSqlView as renderSqlViewGrid,
} from "./table_grid.js";
import {
  buildViewerDomShell,
  renderTopbar as renderTopbarDom,
  renderEmptyOrBody as renderEmptyOrBodyDom,
  renderSidebar as renderSidebarDom,
  renderModeChrome as renderModeChromeDom,
  isMobileTouchViewport,
} from "./viewer_dom.js";
import { createSqlScrollController, createAutoWatchController } from "./viewer_polling.js";

function parsePgMajor(val) {
  if (typeof val === "number" && Number.isInteger(val) && val > 0) return val;
  if (typeof val === "string") {
    const m = /\b(\d{1,3})\b/.exec(val);
    if (m) {
      const n = Number(m[1]);
      if (Number.isInteger(n) && n > 0) return n;
    }
  }
  return null;
}

/**
 * Mounts the live Database Viewer & SQL Console inside `containerEl`.
 * Returns `{ refresh, setVisible, setPgMajor, resetSession, destroy, runQuery, getState }`.
 */
export function createDatabaseViewer(
  containerEl,
  {
    onDownloadDb = null,
    onResetDb = null,
    onDeleteDb = null,
    onLog = null,
    getPgMajor = null,
    mcpEndpoint = DEFAULT_MCP_ENDPOINT,
    fetchImpl = null,
  } = {}
) {
  if (!containerEl) {
    throw new Error("createDatabaseViewer requires a valid container element");
  }

  const client = createDbMcpClient({ mcpEndpoint, fetchImpl, onLog });
  const hasDownload = typeof onDownloadDb === "function";
  const hasReset = typeof onResetDb === "function";
  const hasDelete = typeof onDeleteDb === "function";

  const state = {
    engine: "sqlite",
    pgMajor: parsePgMajor(typeof getPgMajor === "function" ? getPgMajor() : null),
    dbLabel: "",
    status: "loading", // "loading" | "ready" | "not_initialized" | "offline"
    statusError: "",
    tables: [],
    activeTable: null,
    mode: "data", // "data" | "schema" | "sql"
    sidebarOpen: true,
    visible: true,
    autoWatch: false,
    busyOverview: false,
    busyAction: false,
    page: 0,
    pageSize: DEFAULT_PAGE_SIZE,
    sortCol: null,
    sortDir: "asc",
    tableData: null,
    tableDataError: null,
    tableSchema: null,
    tableSchemaError: null,
    sqlText: "",
    sqlDirty: false,
    sqlRunning: false,
    sqlResult: null,
    sqlError: null,
    lastMs: null,
  };

  let destroyed = false;
  let overviewSeq = 0;
  let tableSeq = 0;
  let schemaSeq = 0;
  let sqlSeq = 0;
  let lastLoggedState = null;
  let lastDataGridFingerprint = null;

  const dom = buildViewerDomShell({
    initialMode: state.mode,
    hasDownload,
    hasReset,
    hasDelete,
  });
  containerEl.replaceChildren(dom.root);

  const sqlScroll = createSqlScrollController({
    dom,
    state,
    isDestroyed: () => destroyed,
  });

  function updateTimingBadge(ms) {
    state.lastMs = typeof ms === "number" ? ms : null;
    if (state.lastMs === null) {
      dom.timingBadge.classList.add("hidden");
      dom.timingBadge.textContent = "";
    } else {
      dom.timingBadge.classList.remove("hidden");
      dom.timingBadge.textContent = `${state.lastMs} ms`;
    }
  }

  function renderTopbar() {
    renderTopbarDom({ state, dom, hasDownload, hasReset, hasDelete });
  }

  function renderEmptyOrBody() {
    renderEmptyOrBodyDom({ state, dom, hasReset });
  }

  function renderSidebar() {
    renderSidebarDom({ state, dom, onSelectTable: selectTable });
  }

  function renderModeChrome() {
    renderModeChromeDom({ state, dom });
  }

  function renderDataView(opts = {}) {
    lastDataGridFingerprint = renderDataViewGrid({
      state,
      dom,
      lastDataGridFingerprint,
      onSort: toggleSort,
      preserveScroll: Boolean(opts.preserveScroll),
      skipIfUnchanged: Boolean(opts.skipIfUnchanged),
    });
  }

  function renderSchemaView() {
    renderSchemaViewGrid({ state, dom });
  }

  function renderSqlView() {
    renderSqlViewGrid({ state, dom, sqlRowCap: SQL_ROW_CAP });
  }

  function syncDefaultSqlForActiveTable() {
    if (!state.sqlDirty && state.activeTable) {
      const nextSql = defaultSqlForTable(state.activeTable, state.engine);
      state.sqlText = nextSql;
      dom.sqlInput.value = nextSql;
      sqlScroll.syncSqlHighlight();
    }
  }

  async function loadTableData({ silent = false, preserveScroll = false } = {}) {
    if (destroyed || !state.activeTable) return null;
    const reqId = ++tableSeq;
    const targetTable = state.activeTable;

    if (!silent && !state.tableData) {
      renderDataView();
    }

    try {
      const res = await client.fetchTableData(targetTable, {
        page: state.page,
        pageSize: state.pageSize,
        sortCol: state.sortCol,
        sortDir: state.sortDir,
      });
      if (destroyed || reqId !== tableSeq) return null;

      if (!res.ok) {
        if (res.notInitialized) {
          state.status = "not_initialized";
          state.statusError = res.error || "Database not initialized";
          renderTopbar();
          renderEmptyOrBody();
          return res;
        }
        state.tableDataError = res.error || `Failed to load table ${targetTable}`;
        renderDataView();
        return res;
      }

      const maxPage = Math.max(0, Math.ceil(res.totalRows / res.pageSize) - 1);
      if (state.page > maxPage) {
        state.page = maxPage;
        return loadTableData({ silent, preserveScroll: false });
      }

      state.tableData = res;
      state.tableDataError = null;
      if (state.mode === "data") updateTimingBadge(res.ms);
      renderDataView({ preserveScroll, skipIfUnchanged: Boolean(silent) });
      return res;
    } catch (err) {
      if (destroyed || reqId !== tableSeq) return null;
      state.tableDataError = err?.message || String(err);
      renderDataView();
      return null;
    }
  }

  async function loadTableSchema({ silent = false } = {}) {
    if (destroyed || !state.activeTable) return null;
    const reqId = ++schemaSeq;
    const targetTable = state.activeTable;

    if (!silent && !state.tableSchema) {
      renderSchemaView();
    }

    try {
      const res = await client.fetchTableSchema(targetTable);
      if (destroyed || reqId !== schemaSeq) return null;

      if (!res.ok) {
        state.tableSchemaError = res.error || `Failed to load schema for ${targetTable}`;
        renderSchemaView();
        return res;
      }

      state.tableSchema = res;
      state.tableSchemaError = null;
      if (state.mode === "schema") updateTimingBadge(res.ms);
      renderSchemaView();
      return res;
    } catch (err) {
      if (destroyed || reqId !== schemaSeq) return null;
      state.tableSchemaError = err?.message || String(err);
      renderSchemaView();
      return null;
    }
  }

  async function refreshOverview({ silent = false, loadActiveView = true } = {}) {
    if (destroyed) return null;
    if (silent && state.busyOverview) return null;

    const reqId = ++overviewSeq;
    state.busyOverview = true;
    if (!silent) renderTopbar();

    try {
      const ov = await client.fetchOverview();
      if (destroyed || reqId !== overviewSeq) return null;

      state.busyOverview = false;
      state.engine = ov.engine;
      const resolvedMajor =
        parsePgMajor(ov.pgMajor) ||
        parsePgMajor(ov.pgVersion) ||
        parsePgMajor(typeof getPgMajor === "function" ? getPgMajor() : null);
      if (resolvedMajor) state.pgMajor = resolvedMajor;
      state.dbLabel = ov.dbLabel;

      if (!ov.ok) {
        state.tables = [];
        state.activeTable = null;
        state.tableData = null;
        state.tableSchema = null;
        state.status = ov.notInitialized ? "not_initialized" : "offline";
        state.statusError = ov.error || "Database unavailable";
        updateTimingBadge(null);
        renderTopbar();
        renderEmptyOrBody();
        return ov;
      }

      const pgLabel = state.pgMajor ? `PostgreSQL ${state.pgMajor}` : "PostgreSQL";
      const prevStateKey = `${ov.engine}:${state.pgMajor || ""}:${ov.dbLabel}`;
      if (lastLoggedState !== prevStateKey) {
        lastLoggedState = prevStateKey;
        onLog?.(
          `[db] Connected to ${ov.engine === "postgres" ? pgLabel : "SQLite"} (${ov.dbLabel || "repo"}, ${ov.tables.length} table${ov.tables.length === 1 ? "" : "s"})`
        );
      }

      state.status = "ready";
      state.statusError = "";
      state.tables = ov.tables;

      const exists = state.activeTable && ov.tables.some((t) => t.name === state.activeTable);
      if (!exists) {
        const preferred =
          ov.tables.find((t) => t.name !== "schema_migrations") || ov.tables[0] || null;
        state.activeTable = preferred ? preferred.name : null;
        state.page = 0;
        state.sortCol = null;
        state.sortDir = "asc";
        state.tableData = null;
        state.tableSchema = null;
      }

      syncDefaultSqlForActiveTable();
      renderTopbar();
      renderEmptyOrBody();
      renderSidebar();
      renderModeChrome();

      if (loadActiveView && state.activeTable) {
        if (state.mode === "data") {
          await loadTableData({ silent, preserveScroll: silent });
        } else if (state.mode === "schema") {
          await loadTableSchema({ silent });
        }
      } else if (!state.activeTable) {
        updateTimingBadge(ov.ms);
        renderDataView();
        renderSchemaView();
      }

      return ov;
    } catch (err) {
      if (destroyed || reqId !== overviewSeq) return null;
      state.busyOverview = false;
      const msg = err?.message || String(err);
      if (state.status === "loading" || !silent || state.status !== "ready") {
        state.status = "offline";
        state.statusError = msg;
        renderTopbar();
        renderEmptyOrBody();
      }
      return null;
    }
  }

  function selectTable(tableName, { openDataMode = true } = {}) {
    if (destroyed) return;
    const changed = state.activeTable !== tableName;
    state.activeTable = tableName;
    if (changed) {
      state.page = 0;
      state.sortCol = null;
      state.sortDir = "asc";
      state.tableData = null;
      state.tableDataError = null;
      state.tableSchema = null;
      state.tableSchemaError = null;
    }
    if (openDataMode) state.mode = "data";
    syncDefaultSqlForActiveTable();
    renderSidebar();
    renderModeChrome();
    if (state.mode === "data") void loadTableData();
    else if (state.mode === "schema") void loadTableSchema();
  }

  function setMode(nextMode) {
    if (destroyed || !["data", "schema", "sql"].includes(nextMode)) return;
    state.mode = nextMode;
    renderModeChrome();
    if (nextMode === "data") {
      if (state.tableData?.ms !== undefined) updateTimingBadge(state.tableData.ms);
      void loadTableData();
    } else if (nextMode === "schema") {
      if (state.tableSchema?.ms !== undefined) updateTimingBadge(state.tableSchema.ms);
      void loadTableSchema();
    } else if (nextMode === "sql") {
      if (!dom.sqlInput.value.trim() && state.activeTable) {
        state.sqlDirty = false;
        syncDefaultSqlForActiveTable();
      }
      if (state.sqlResult?.ms !== undefined) updateTimingBadge(state.sqlResult.ms);
      sqlScroll.syncSqlHighlight();
      renderSqlView();
      if (!isMobileTouchViewport()) dom.sqlInput.focus();
      sqlScroll.scheduleSqlScrollSync();
    }
  }

  function toggleSort(colName) {
    if (destroyed) return;
    if (state.sortCol !== colName) {
      state.sortCol = colName;
      state.sortDir = "asc";
    } else if (state.sortDir === "asc") {
      state.sortDir = "desc";
    } else {
      state.sortCol = null;
      state.sortDir = "asc";
    }
    state.page = 0;
    void loadTableData();
  }

  async function executeSql(overrideSql) {
    if (destroyed) return null;
    const sql = typeof overrideSql === "string" ? overrideSql : dom.sqlInput.value;
    if (typeof overrideSql === "string") {
      dom.sqlInput.value = overrideSql;
      state.sqlText = overrideSql;
      state.sqlDirty = true;
      sqlScroll.syncSqlHighlight();
    }

    const trimmed = sql.trim();
    if (!trimmed) {
      state.sqlError = "Enter a SQL statement to run.";
      state.sqlResult = null;
      renderSqlView();
      return null;
    }

    const reqId = ++sqlSeq;
    state.sqlRunning = true;
    state.sqlError = null;
    renderSqlView();

    try {
      const res = await client.runSql(trimmed);
      if (destroyed || reqId !== sqlSeq) return null;

      state.sqlRunning = false;
      state.sqlResult = res;
      state.sqlError = res.ok ? null : res.error || "SQL query failed";
      updateTimingBadge(res.ms);
      renderSqlView();

      if (res.ok && isMutatingSql(trimmed)) {
        state.tableData = null;
        state.tableSchema = null;
        void refreshOverview({ silent: true, loadActiveView: false });
      }
      return res;
    } catch (err) {
      if (destroyed || reqId !== sqlSeq) return null;
      state.sqlRunning = false;
      state.sqlResult = null;
      state.sqlError = err?.message || String(err);
      renderSqlView();
      return null;
    }
  }

  async function runUserAction(label, callback, { refreshAfter = false, resetMcpAfter = false } = {}) {
    if (destroyed || state.busyAction || typeof callback !== "function") return;
    state.busyAction = true;
    renderTopbar();
    renderEmptyOrBody();
    try {
      await callback({ engine: state.engine, dbLabel: state.dbLabel });
      if (destroyed) return;
      if (resetMcpAfter) client.resetSession();
      if (refreshAfter) {
        state.tableData = null;
        state.tableSchema = null;
        await refreshOverview({ silent: false, loadActiveView: true });
      }
    } catch (err) {
      onLog?.(`[db] ${label} failed (${err?.message || err})`);
    } finally {
      if (!destroyed) {
        state.busyAction = false;
        renderTopbar();
        renderEmptyOrBody();
      }
    }
  }

  const autoWatch = createAutoWatchController({
    root: dom.root,
    state,
    isDestroyed: () => destroyed,
    onRefreshTick: () => {
      void refreshOverview({
        silent: true,
        loadActiveView: state.mode === "data" || state.mode === "schema",
      });
    },
  });

  dom.btnSidebar.addEventListener("click", () => {
    state.sidebarOpen = !state.sidebarOpen;
    dom.root.dataset.sidebarOpen = state.sidebarOpen ? "true" : "false";
    dom.btnSidebar.setAttribute("aria-pressed", state.sidebarOpen ? "true" : "false");
  });

  dom.btnRefresh.addEventListener("click", () => {
    void refreshOverview({ silent: false, loadActiveView: true });
  });

  dom.btnAuto.addEventListener("click", () => {
    state.autoWatch = !state.autoWatch;
    renderTopbar();
    autoWatch.sync();
  });

  dom.btnDownload.addEventListener("click", () => void runUserAction("Download DB", onDownloadDb));
  dom.btnReset.addEventListener("click", () =>
    void runUserAction("Reset DB", onResetDb, { refreshAfter: true, resetMcpAfter: true })
  );
  dom.btnDelete.addEventListener("click", () =>
    void runUserAction("Delete DB", onDeleteDb, { refreshAfter: true, resetMcpAfter: true })
  );
  dom.btnEmptyReset.addEventListener("click", () =>
    void runUserAction("Reset / Create DB", onResetDb, { refreshAfter: true, resetMcpAfter: true })
  );
  dom.btnEmptyRetry.addEventListener("click", () => {
    client.resetSession();
    void refreshOverview({ silent: false, loadActiveView: true });
  });

  for (const [key, btn] of Object.entries(dom.modeButtons)) {
    btn.addEventListener("click", () => setMode(key));
  }

  dom.btnPrev.addEventListener("click", () => {
    if (state.page > 0) {
      state.page -= 1;
      void loadTableData();
    }
  });

  dom.btnNext.addEventListener("click", () => {
    const d = state.tableData;
    if (!d) return;
    const totalPages = Math.max(1, Math.ceil(d.totalRows / d.pageSize));
    if (state.page < totalPages - 1) {
      state.page += 1;
      void loadTableData();
    }
  });

  dom.btnCopyDdl.addEventListener("click", async () => {
    const ddl = state.tableSchema?.createSql;
    if (!ddl) return;
    try {
      await navigator.clipboard?.writeText(ddl);
      dom.copyDdlText.textContent = "Copied";
      setTimeout(() => {
        if (!destroyed) dom.copyDdlText.textContent = "Copy";
      }, 1500);
    } catch {
      onLog?.("[db] Clipboard copy unavailable");
    }
  });

  dom.sqlInput.addEventListener("input", () => {
    state.sqlText = dom.sqlInput.value;
    state.sqlDirty = true;
    sqlScroll.syncSqlHighlight();
  });

  dom.sqlInput.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      void executeSql();
    }
  });

  dom.btnSqlRun.addEventListener("click", () => void executeSql());
  dom.btnSqlClear.addEventListener("click", () => {
    dom.sqlInput.value = "";
    state.sqlText = "";
    state.sqlDirty = true;
    state.sqlResult = null;
    state.sqlError = null;
    sqlScroll.syncSqlHighlight();
    renderSqlView();
    dom.sqlInput.focus();
  });

  renderTopbar();
  renderEmptyOrBody();
  renderModeChrome();
  autoWatch.sync();

  return {
    refresh: () => refreshOverview({ silent: false, loadActiveView: true }),

    setVisible(bool) {
      if (destroyed) return;
      const next = Boolean(bool);
      const becameVisible = !state.visible && next;
      state.visible = next;
      autoWatch.sync();
      if (next && state.mode === "sql") sqlScroll.scheduleSqlScrollSync();
      if (becameVisible) {
        void refreshOverview({
          silent: state.status === "ready",
          loadActiveView: state.mode === "data" || state.mode === "schema",
        });
      }
    },

    setPgMajor(major) {
      if (destroyed) return;
      const next = parsePgMajor(major);
      if (next === state.pgMajor) return;
      state.pgMajor = next;
      if (state.engine === "postgres") renderTopbar();
    },

    resetSession() {
      client.resetSession();
    },

    runQuery: (sql) => executeSql(sql),

    getState() {
      return {
        engine: state.engine,
        pgMajor: state.pgMajor,
        dbLabel: state.dbLabel,
        status: state.status,
        tables: state.tables.map((t) => ({ ...t })),
        activeTable: state.activeTable,
        mode: state.mode,
        visible: state.visible,
        autoWatch: state.autoWatch,
        page: state.page,
        pageSize: state.pageSize,
        sortCol: state.sortCol,
        sortDir: state.sortDir,
      };
    },

    destroy() {
      if (destroyed) return;
      destroyed = true;
      autoWatch.destroy();
      sqlScroll.destroy();
      client.resetSession();
      containerEl.replaceChildren();
    },
  };
}
