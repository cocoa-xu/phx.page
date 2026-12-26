// Static DOM shell construction and chrome render helpers for the Database Viewer.

import { el, buildIcon, formatNumber } from "./table_grid.js";

export function buildViewerDomShell({
  initialMode,
  hasDownload,
  hasReset,
  hasDelete,
}) {
  const root = el("div", "dbv-root");
  root.dataset.engine = "offline";
  root.dataset.mode = initialMode;
  root.dataset.sidebarOpen = "true";

  // Top Bar
  const topbar = el("div", "dbv-topbar");
  const topLeft = el("div", "dbv-topbar-left");
  const topRight = el("div", "dbv-topbar-right");

  const btnSidebar = el("button", "dbv-icon-btn dbv-sidebar-toggle");
  btnSidebar.type = "button";
  btnSidebar.title = "Toggle tables sidebar";
  btnSidebar.setAttribute("aria-label", "Toggle tables sidebar");
  btnSidebar.setAttribute("aria-pressed", "true");
  btnSidebar.append(buildIcon("sidebar", 13));

  const enginePill = el("span", "dbv-engine-pill dbv-engine-offline");
  const engineDot = el("span", "dbv-engine-dot");
  engineDot.setAttribute("aria-hidden", "true");
  const engineLabel = el("span", "dbv-engine-label", "Connecting...");
  enginePill.append(engineDot, engineLabel);

  const dbLabelEl = el("span", "dbv-db-label", "");

  topLeft.append(btnSidebar, enginePill, dbLabelEl);

  const btnRefresh = el("button", "dbv-icon-btn dbv-refresh-btn");
  btnRefresh.type = "button";
  btnRefresh.title = "Refresh tables and rows";
  btnRefresh.setAttribute("aria-label", "Refresh database");
  btnRefresh.append(buildIcon("refresh", 13));

  const btnAuto = el("button", "dbv-btn dbv-auto-btn");
  btnAuto.type = "button";
  btnAuto.title = "Auto-refresh every 4s while visible";
  btnAuto.setAttribute("aria-label", "Toggle auto-refresh");
  btnAuto.setAttribute("aria-pressed", "false");
  const autoDot = el("span", "dbv-auto-dot");
  autoDot.setAttribute("aria-hidden", "true");
  btnAuto.append(autoDot, el("span", "dbv-auto-label", "Auto"));

  const divider = el("span", "dbv-divider");
  divider.setAttribute("aria-hidden", "true");

  const actionsWrap = el("div", "dbv-actions");

  const btnDownload = el("button", "dbv-btn dbv-action-download");
  btnDownload.type = "button";
  btnDownload.title = hasDownload ? "Download database" : "Download unavailable";
  btnDownload.setAttribute("aria-label", "Download database");
  btnDownload.disabled = !hasDownload;
  btnDownload.append(buildIcon("download", 12), el("span", "dbv-action-label", "Download"));

  const btnReset = el("button", "dbv-btn dbv-action-reset");
  btnReset.type = "button";
  btnReset.title = hasReset ? "Reset and re-seed database" : "Reset unavailable";
  btnReset.setAttribute("aria-label", "Reset database");
  btnReset.disabled = !hasReset;
  btnReset.append(buildIcon("reset", 12), el("span", "dbv-action-label", "Reset"));

  const btnDelete = el("button", "dbv-btn dbv-btn-danger dbv-action-delete");
  btnDelete.type = "button";
  btnDelete.title = hasDelete ? "Delete database" : "Delete unavailable";
  btnDelete.setAttribute("aria-label", "Delete database");
  btnDelete.disabled = !hasDelete;
  btnDelete.append(buildIcon("delete", 12), el("span", "dbv-action-label", "Delete"));

  actionsWrap.append(btnDownload, btnReset, btnDelete);
  topRight.append(btnRefresh, btnAuto, divider, actionsWrap);
  topbar.append(topLeft, topRight);

  // Empty / Offline / Deleted DB State
  const emptyState = el("div", "dbv-empty-state hidden");
  const emptyIconWrap = el("div", "dbv-empty-icon");
  emptyIconWrap.append(buildIcon("database", 24));
  const emptyTitle = el("div", "dbv-empty-title", "Waiting for database...");
  const emptyDesc = el("div", "dbv-empty-desc", "Connecting to Demo.Repo over Tidewave MCP.");
  const emptyActions = el("div", "dbv-empty-actions");
  const btnEmptyReset = el("button", "dbv-btn dbv-btn-primary dbv-empty-reset", "Reset / Create DB");
  btnEmptyReset.type = "button";
  const btnEmptyRetry = el("button", "dbv-btn dbv-empty-retry", "Retry");
  btnEmptyRetry.type = "button";
  emptyActions.append(btnEmptyReset, btnEmptyRetry);
  emptyState.append(emptyIconWrap, emptyTitle, emptyDesc, emptyActions);

  // Two-Pane Body
  const body = el("div", "dbv-body");

  // Left Mini Sidebar
  const sidebar = el("aside", "dbv-sidebar");
  const sidebarHead = el("div", "dbv-sidebar-head");
  const sidebarTitle = el("span", "dbv-sidebar-title", "TABLES");
  const sidebarCount = el("span", "dbv-sidebar-count", "0");
  sidebarHead.append(sidebarTitle, sidebarCount);

  const tableListEl = el("div", "dbv-table-list");
  tableListEl.setAttribute("role", "listbox");
  tableListEl.setAttribute("aria-label", "Database tables");
  sidebar.append(sidebarHead, tableListEl);

  // Right Main Area
  const main = el("section", "dbv-main");

  const mainBar = el("div", "dbv-main-bar");
  const mainBarLeft = el("div", "dbv-main-bar-left");
  const mainBarRight = el("div", "dbv-main-bar-right");

  const activeTableLabel = el("span", "dbv-active-table", "");

  const modeTabs = el("div", "dbv-mode-tabs");
  modeTabs.setAttribute("role", "tablist");
  modeTabs.setAttribute("aria-label", "Database view mode");

  const modeButtons = {};
  for (const [key, label] of [
    ["data", "Data"],
    ["schema", "Schema"],
    ["sql", "SQL"],
  ]) {
    const btn = el("button", "dbv-mode-tab", label);
    btn.type = "button";
    btn.dataset.mode = key;
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", key === initialMode ? "true" : "false");
    if (key === initialMode) btn.classList.add("is-active");
    modeButtons[key] = btn;
    modeTabs.append(btn);
  }

  const timingBadge = el("span", "dbv-timing-badge hidden", "");
  mainBarLeft.append(activeTableLabel, modeTabs);
  mainBarRight.append(timingBadge);
  mainBar.append(mainBarLeft, mainBarRight);

  // Content Viewport
  const content = el("div", "dbv-content");

  // Data View
  const dataView = el("div", "dbv-data-view");
  const dataGridWrap = el("div", "dbv-grid-wrap");
  const pager = el("div", "dbv-pager");
  const pagerInfo = el("span", "dbv-pager-info", "0 of 0");
  const pagerControls = el("div", "dbv-pager-controls");
  const btnPrev = el("button", "dbv-btn dbv-pager-prev", "Prev");
  btnPrev.type = "button";
  const pagerPage = el("span", "dbv-pager-page", "Page 1 / 1");
  const btnNext = el("button", "dbv-btn dbv-pager-next", "Next");
  btnNext.type = "button";
  pagerControls.append(btnPrev, pagerPage, btnNext);
  pager.append(pagerInfo, pagerControls);
  dataView.append(dataGridWrap, pager);

  // Schema View
  const schemaView = el("div", "dbv-schema-view hidden");
  const schemaTableWrap = el("div", "dbv-schema-table-wrap");
  const ddlSection = el("div", "dbv-ddl-section hidden");
  const ddlHead = el("div", "dbv-ddl-head");
  const ddlLabel = el("span", "dbv-ddl-title", "CREATE TABLE DDL");
  const btnCopyDdl = el("button", "dbv-btn dbv-ddl-copy");
  btnCopyDdl.type = "button";
  const copyDdlText = el("span", null, "Copy");
  btnCopyDdl.append(buildIcon("copy", 12), copyDdlText);
  ddlHead.append(ddlLabel, btnCopyDdl);
  const ddlPre = el("pre", "dbv-ddl-code");
  const ddlCode = el("code");
  ddlPre.append(ddlCode);
  ddlSection.append(ddlHead, ddlPre);
  schemaView.append(schemaTableWrap, ddlSection);

  // SQL Console View
  const sqlView = el("div", "dbv-sql-view hidden");
  const sqlEditorWrap = el("div", "dbv-sql-editor-wrap");
  const sqlCodeStage = el("div", "dbv-sql-code-stage");
  const sqlHighlightPre = el("pre", "dbv-sql-highlight");
  sqlHighlightPre.setAttribute("aria-hidden", "true");
  const sqlHighlightCode = el("code");
  sqlHighlightPre.append(sqlHighlightCode);
  const sqlInput = el("textarea", "dbv-sql-input");
  sqlInput.rows = 4;
  sqlInput.spellcheck = false;
  sqlInput.autocomplete = "off";
  sqlInput.setAttribute("autocapitalize", "off");
  sqlInput.setAttribute("autocorrect", "off");
  sqlInput.setAttribute("wrap", "soft");
  sqlInput.placeholder = "SELECT * FROM tasks LIMIT 50;";
  sqlInput.setAttribute("aria-label", "SQL query editor");
  sqlCodeStage.append(sqlHighlightPre, sqlInput);

  const isMacSql =
    typeof navigator !== "undefined" &&
    /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");
  const sqlRunKey = isMacSql ? "Cmd+Enter" : "Ctrl+Enter";
  const sqlToolbar = el("div", "dbv-sql-toolbar");
  const sqlMeta = el("span", "dbv-sql-meta", "Press Cmd+Enter or Ctrl+Enter to execute");
  const sqlToolbarBtns = el("div", "dbv-sql-toolbar-btns");
  const btnSqlClear = el("button", "dbv-btn dbv-sql-clear", "Clear");
  btnSqlClear.type = "button";
  const btnSqlRun = el("button", "dbv-btn dbv-btn-primary dbv-sql-run");
  btnSqlRun.type = "button";
  btnSqlRun.title = `Run SQL query (${sqlRunKey})`;
  btnSqlRun.setAttribute("aria-label", "Run SQL query");
  const runMainLabel = el("span", "dbv-sql-run-label", "Run");
  const runKbdHint = el("span", "dbv-kbd-hint", ` (${sqlRunKey})`);
  btnSqlRun.append(buildIcon("play", 11), runMainLabel, runKbdHint);
  sqlToolbarBtns.append(btnSqlClear, btnSqlRun);
  sqlToolbar.append(sqlMeta, sqlToolbarBtns);
  sqlEditorWrap.append(sqlCodeStage, sqlToolbar);

  const sqlErrorBanner = el("div", "dbv-sql-error hidden");
  sqlErrorBanner.setAttribute("role", "alert");
  const sqlErrorText = el("pre", "dbv-sql-error-text");
  sqlErrorBanner.append(buildIcon("alert", 14), sqlErrorText);

  const sqlTruncBanner = el("div", "dbv-sql-truncated hidden");
  const sqlResultsWrap = el("div", "dbv-sql-results");

  sqlView.append(sqlEditorWrap, sqlErrorBanner, sqlTruncBanner, sqlResultsWrap);

  content.append(dataView, schemaView, sqlView);
  main.append(mainBar, content);
  body.append(sidebar, main);

  root.append(topbar, emptyState, body);

  return {
    root,
    btnSidebar,
    enginePill,
    engineLabel,
    dbLabelEl,
    btnRefresh,
    btnAuto,
    btnDownload,
    btnReset,
    btnDelete,
    emptyState,
    emptyTitle,
    emptyDesc,
    btnEmptyReset,
    btnEmptyRetry,
    body,
    sidebarCount,
    tableListEl,
    activeTableLabel,
    modeButtons,
    timingBadge,
    dataView,
    dataGridWrap,
    pagerInfo,
    pagerPage,
    btnPrev,
    btnNext,
    schemaView,
    schemaTableWrap,
    ddlSection,
    btnCopyDdl,
    copyDdlText,
    ddlCode,
    sqlView,
    sqlEditorWrap,
    sqlCodeStage,
    sqlHighlightPre,
    sqlHighlightCode,
    sqlInput,
    sqlMeta,
    btnSqlClear,
    btnSqlRun,
    runMainLabel,
    runKbdHint,
    sqlErrorBanner,
    sqlErrorText,
    sqlTruncBanner,
    sqlResultsWrap,
  };
}

function formatPostgresLabel(pgMajor) {
  const n = Number(pgMajor);
  return Number.isInteger(n) && n > 0 ? `PostgreSQL ${n}` : "PostgreSQL";
}

export function renderTopbar({ state, dom, hasDownload, hasReset, hasDelete }) {
  const { root, enginePill, engineLabel, dbLabelEl, btnRefresh, btnAuto, btnDownload, btnReset, btnDelete } = dom;
  enginePill.classList.remove("dbv-engine-sqlite", "dbv-engine-postgres", "dbv-engine-offline");
  if (state.status === "ready") {
    root.dataset.engine = state.engine;
    if (state.engine === "postgres") {
      enginePill.classList.add("dbv-engine-postgres");
      engineLabel.textContent = formatPostgresLabel(state.pgMajor);
    } else {
      enginePill.classList.add("dbv-engine-sqlite");
      engineLabel.textContent = "SQLite";
    }
    dbLabelEl.textContent = state.dbLabel;
    dbLabelEl.title = state.dbLabel;
  } else if (state.status === "not_initialized") {
    root.dataset.engine = state.engine || "offline";
    enginePill.classList.add("dbv-engine-offline");
    engineLabel.textContent = state.engine === "postgres" ? formatPostgresLabel(state.pgMajor) : "SQLite";
    dbLabelEl.textContent = state.dbLabel || "Not initialized";
    dbLabelEl.title = state.statusError || "Database not initialized";
  } else if (state.status === "loading") {
    root.dataset.engine = "offline";
    enginePill.classList.add("dbv-engine-offline");
    engineLabel.textContent = "Connecting...";
    dbLabelEl.textContent = "";
    dbLabelEl.title = "";
  } else {
    root.dataset.engine = "offline";
    enginePill.classList.add("dbv-engine-offline");
    engineLabel.textContent = "Offline";
    dbLabelEl.textContent = "";
    dbLabelEl.title = state.statusError || "Waiting for Phoenix VM";
  }

  btnRefresh.classList.toggle("is-loading", state.busyOverview);
  btnAuto.classList.toggle("is-active", state.autoWatch);
  btnAuto.setAttribute("aria-pressed", state.autoWatch ? "true" : "false");

  const disableActions = state.busyAction;
  btnDownload.disabled = disableActions || !hasDownload || state.status !== "ready";
  btnReset.disabled = disableActions || !hasReset;
  btnDelete.disabled = disableActions || !hasDelete || state.status !== "ready";
}

export function renderEmptyOrBody({ state, dom, hasReset }) {
  const { emptyState, body, emptyTitle, emptyDesc, btnEmptyReset, btnEmptyRetry } = dom;
  if (state.status === "ready") {
    emptyState.classList.add("hidden");
    body.classList.remove("hidden");
    return;
  }

  body.classList.add("hidden");
  emptyState.classList.remove("hidden");

  if (state.status === "not_initialized") {
    emptyTitle.textContent = "Database not initialized";
    emptyDesc.textContent =
      state.statusError || "The database has not been created yet or was deleted.";
    btnEmptyReset.classList.toggle("hidden", !hasReset);
    btnEmptyReset.disabled = state.busyAction;
    btnEmptyRetry.classList.remove("hidden");
  } else if (state.status === "loading") {
    emptyTitle.textContent = "Connecting to database...";
    emptyDesc.textContent = "Waiting for Demo.Repo over Tidewave MCP.";
    btnEmptyReset.classList.add("hidden");
    btnEmptyRetry.classList.add("hidden");
  } else {
    emptyTitle.textContent = "Database offline";
    emptyDesc.textContent =
      state.statusError || "Waiting for the Phoenix VM and Tidewave MCP endpoint to become ready.";
    btnEmptyReset.classList.add("hidden");
    btnEmptyRetry.classList.remove("hidden");
  }
}

export function renderSidebar({ state, dom, onSelectTable }) {
  const { sidebarCount, tableListEl } = dom;
  sidebarCount.textContent = String(state.tables.length);
  const frag = document.createDocumentFragment();

  if (state.tables.length === 0) {
    frag.append(el("div", "dbv-sidebar-empty", "No tables yet"));
  } else {
    for (const tbl of state.tables) {
      const item = el("button", "dbv-table-item");
      item.type = "button";
      item.setAttribute("role", "option");
      const isActive = tbl.name === state.activeTable;
      if (isActive) item.classList.add("is-active");
      item.setAttribute("aria-selected", isActive ? "true" : "false");
      item.dataset.table = tbl.name;

      const icon = buildIcon("table", 12);
      icon.classList.add("dbv-table-icon");
      const nameEl = el("span", "dbv-table-name", tbl.name);
      nameEl.title = tbl.name;
      const countEl = el("span", "dbv-table-count", formatNumber(tbl.rows));

      item.append(icon, nameEl, countEl);
      item.addEventListener("click", () => onSelectTable(tbl.name, { openDataMode: true }));
      frag.append(item);
    }
  }

  tableListEl.replaceChildren(frag);
}

export function renderModeChrome({ state, dom }) {
  const { root, activeTableLabel, modeButtons, dataView, schemaView, sqlView } = dom;
  root.dataset.mode = state.mode;
  activeTableLabel.textContent = state.activeTable || (state.mode === "sql" ? "SQL Console" : "No table");
  activeTableLabel.title = activeTableLabel.textContent;

  for (const [key, btn] of Object.entries(modeButtons)) {
    const active = key === state.mode;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }

  dataView.classList.toggle("hidden", state.mode !== "data");
  schemaView.classList.toggle("hidden", state.mode !== "schema");
  sqlView.classList.toggle("hidden", state.mode !== "sql");
}

export function isMobileTouchViewport() {
  const hasMobileMode = Boolean(
    typeof document !== "undefined" && document.body?.classList?.contains?.("mobile-mode")
  );
  if (hasMobileMode) return true;
  return Boolean(
    typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(hover: none) and (pointer: coarse)")?.matches
  );
}

export function ensureSqlEditorVisibleInBody(body, sqlEditorWrap, sqlView) {
  if (
    typeof body.getBoundingClientRect !== "function" ||
    typeof sqlEditorWrap.getBoundingClientRect !== "function"
  ) {
    return;
  }
  const bodyRect = body.getBoundingClientRect();
  const wrapRect = sqlEditorWrap.getBoundingClientRect();
  if (!bodyRect || !wrapRect || bodyRect.height <= 0 || wrapRect.height <= 0) return;
  const relTop = wrapRect.top - bodyRect.top + (Number(body.scrollTop) || 0);
  const relBottom = wrapRect.bottom - bodyRect.top + (Number(body.scrollTop) || 0);
  if (wrapRect.top < bodyRect.top) {
    body.scrollTop = Math.max(0, Math.floor(relTop));
  } else if (wrapRect.bottom > bodyRect.bottom) {
    const maxTop = Math.max(0, Math.floor(relTop));
    const target = Math.max(0, Math.ceil(relBottom - (Number(body.clientHeight) || bodyRect.height)));
    body.scrollTop = Math.min(maxTop, target);
  }
  if (typeof sqlView.scrollTop === "number" && sqlView.scrollTop > 0) {
    sqlView.scrollTop = 0;
  }
}
