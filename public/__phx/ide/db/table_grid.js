// Safe DOM builders for Database Viewer icons, data grid, schema view, and SQL results.
// Uses createElement / createElementNS / textContent exclusively with zero raw HTML string sinks.

import { formatCellValue, tokenizeSql } from "./sql_tokenizer.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

export function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

export function buildIcon(kind, size = 13) {
  const svg = svgEl("svg", {
    viewBox: "0 0 16 16",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.5,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
    class: "dbv-svg-icon",
  });

  if (kind === "sidebar") {
    svg.append(
      svgEl("rect", { x: 2, y: 2.5, width: 12, height: 11, rx: 2 }),
      svgEl("path", { d: "M6 2.5v11" })
    );
  } else if (kind === "refresh") {
    svg.append(
      svgEl("path", { d: "M13 8a5 5 0 1 1-1.3-3.4" }),
      svgEl("path", { d: "M13 2.5v2.6h-2.6" })
    );
  } else if (kind === "download") {
    svg.append(
      svgEl("path", { d: "M8 2.5v7.5" }),
      svgEl("path", { d: "M5 7.5 8 10.5l3-3" }),
      svgEl("path", { d: "M3 11.5v1.5a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-1.5" })
    );
  } else if (kind === "reset") {
    svg.append(
      svgEl("path", { d: "M3 8a5 5 0 1 0 1.3-3.4" }),
      svgEl("path", { d: "M3 2.5v2.6h2.6" })
    );
  } else if (kind === "delete") {
    svg.append(
      svgEl("path", { d: "M3.5 4.5h9" }),
      svgEl("path", { d: "M6 4.5V3h4v1.5" }),
      svgEl("path", { d: "M5 4.5l.6 8.5h4.8l.6-8.5" })
    );
  } else if (kind === "table") {
    svg.append(
      svgEl("rect", { x: 2.25, y: 2.75, width: 11.5, height: 10.5, rx: 1.5 }),
      svgEl("path", { d: "M2.25 6.25h11.5M6.25 6.25v7" })
    );
  } else if (kind === "play") {
    svg.append(svgEl("path", { d: "M4.5 3.25 12.25 8 4.5 12.75V3.25Z", fill: "currentColor", stroke: "none" }));
  } else if (kind === "database") {
    svg.append(
      svgEl("ellipse", { cx: 8, cy: 4, rx: 5, ry: 2 }),
      svgEl("path", { d: "M3 4v8c0 1.1 2.24 2 5 2s5-.9 5-2V4" }),
      svgEl("path", { d: "M3 8c0 1.1 2.24 2 5 2s5-.9 5-2" })
    );
  } else if (kind === "copy") {
    svg.append(
      svgEl("rect", { x: 5.5, y: 5.5, width: 8, height: 8, rx: 1.5 }),
      svgEl("path", { d: "M10.5 5.5V3.75A1.25 1.25 0 0 0 9.25 2.5h-5.5A1.25 1.25 0 0 0 2.5 3.75v5.5a1.25 1.25 0 0 0 1.25 1.25H5.5" })
    );
  } else if (kind === "alert") {
    svg.append(
      svgEl("circle", { cx: 8, cy: 8, r: 5.75 }),
      svgEl("path", { d: "M8 5.25v3.25" }),
      svgEl("circle", { cx: 8, cy: 11, r: 0.65, fill: "currentColor", stroke: "none" })
    );
  }
  return svg;
}

export function formatNumber(n) {
  const num = Number(n) || 0;
  return num.toLocaleString("en-US");
}

export function renderCellNode(val) {
  const formatted = formatCellValue(val);
  const td = el("td", `dbv-td dbv-td-${formatted.kind}`);

  if (formatted.kind === "null") {
    const badge = el("span", "dbv-null-badge", "NULL");
    badge.title = "SQL NULL";
    td.append(badge);
  } else if (formatted.kind === "blob") {
    const badge = el("span", "dbv-blob-badge", formatted.text);
    badge.title = formatted.title;
    td.append(badge);
  } else if (formatted.kind === "json") {
    const span = el("span", "dbv-json-val", formatted.text);
    if (formatted.truncated) span.classList.add("is-truncated");
    span.title = formatted.title;
    td.append(span);
  } else if (formatted.kind === "boolean") {
    const span = el("span", "dbv-bool-val", formatted.text);
    span.dataset.value = formatted.text;
    td.append(span);
  } else if (formatted.kind === "number") {
    td.append(el("span", "dbv-num-val", formatted.text));
  } else {
    const span = el("span", "dbv-str-val", formatted.text);
    if (formatted.truncated) span.classList.add("is-truncated");
    if (formatted.title) span.title = formatted.title;
    td.append(span);
  }

  return td;
}

export function renderSqlTokensInto(targetCodeEl, sqlText, { trailingLinePad = false } = {}) {
  const raw = String(sqlText ?? "");
  const tokens = tokenizeSql(raw);
  const makeText = (t) =>
    typeof document.createTextNode === "function" ? document.createTextNode(t) : t;
  const frag =
    typeof document.createDocumentFragment === "function"
      ? document.createDocumentFragment()
      : null;
  const nodes = [];
  for (const tok of tokens) {
    if (tok.type === "plain") {
      const node = makeText(tok.value);
      if (frag) frag.append(node);
      else nodes.push(node);
    } else {
      const span = document.createElement("span");
      span.className = `dbv-tok-${tok.type}`;
      span.textContent = tok.value;
      if (frag) frag.append(span);
      else nodes.push(span);
    }
  }
  if (trailingLinePad && raw.endsWith("\n")) {
    const pad = makeText("\u200b");
    if (frag) frag.append(pad);
    else nodes.push(pad);
  }
  if (frag) targetCodeEl.replaceChildren(frag);
  else targetCodeEl.replaceChildren(...nodes);
}

export function buildDataTable(
  columns,
  columnTypes,
  rows,
  { sortable = false, sortCol = null, sortDir = "asc", onSort = null } = {}
) {
  const table = el("table", "dbv-grid");
  const thead = el("thead", "dbv-grid-head");
  const headRow = el("tr", "dbv-tr-head");

  for (let i = 0; i < columns.length; i++) {
    const colName = columns[i];
    const colType = columnTypes?.[i] || "";
    const th = el("th", "dbv-th");
    th.scope = "col";

    if (sortable) {
      const isSorted = sortCol === colName;
      if (isSorted) {
        th.classList.add("is-sorted");
        th.setAttribute("aria-sort", sortDir === "desc" ? "descending" : "ascending");
      } else {
        th.setAttribute("aria-sort", "none");
      }

      const thBtn = el("button", "dbv-th-btn");
      thBtn.type = "button";
      thBtn.title = colType ? `${colName} (${colType}), click to sort` : `${colName}, click to sort`;
      thBtn.append(el("span", "dbv-th-name", colName));
      if (colType) {
        thBtn.append(el("span", "dbv-th-type", colType));
      }
      const sortGlyph = isSorted ? (sortDir === "desc" ? "▼" : "▲") : "";
      thBtn.append(el("span", "dbv-th-sort", sortGlyph));
      if (typeof onSort === "function") {
        thBtn.addEventListener("click", () => onSort(colName));
      }
      th.append(thBtn);
    } else {
      const thInner = el("div", "dbv-th-static");
      thInner.append(el("span", "dbv-th-name", colName));
      if (colType) thInner.append(el("span", "dbv-th-type", colType));
      th.append(thInner);
    }

    headRow.append(th);
  }

  thead.append(headRow);

  const tbody = el("tbody", "dbv-grid-body");
  for (const row of rows) {
    const tr = el("tr", "dbv-tr");
    const cells = Array.isArray(row) ? row : [];
    for (let i = 0; i < columns.length; i++) {
      tr.append(renderCellNode(i < cells.length ? cells[i] : null));
    }
    tbody.append(tr);
  }

  table.append(thead, tbody);
  return table;
}

export function computeDataGridFingerprint(tableName, data, sortCol, sortDir) {
  if (!tableName || !data) return null;
  try {
    return JSON.stringify([
      tableName,
      data.page,
      data.pageSize,
      sortCol,
      sortDir,
      data.totalRows,
      data.columns,
      data.columnTypes,
      data.rows,
    ]);
  } catch {
    return null;
  }
}

export function renderDataView({
  state,
  dom,
  lastDataGridFingerprint,
  onSort,
  preserveScroll = false,
  skipIfUnchanged = false,
}) {
  const { dataGridWrap, pagerInfo, pagerPage, btnPrev, btnNext } = dom;

  if (!state.activeTable) {
    dataGridWrap.replaceChildren(el("div", "dbv-empty-rows", "Select a table from the sidebar to browse rows."));
    pagerInfo.textContent = "0 of 0";
    pagerPage.textContent = "Page 1 / 1";
    btnPrev.disabled = true;
    btnNext.disabled = true;
    return null;
  }

  if (state.tableDataError) {
    const errBox = el("div", "dbv-inline-error");
    errBox.append(buildIcon("alert", 14), el("span", null, state.tableDataError));
    dataGridWrap.replaceChildren(errBox);
    return null;
  }

  const d = state.tableData;
  if (!d) {
    dataGridWrap.replaceChildren(el("div", "dbv-loading-msg", "Loading rows..."));
    return null;
  }

  const nextFingerprint = computeDataGridFingerprint(state.activeTable, d, state.sortCol, state.sortDir);
  if (skipIfUnchanged && nextFingerprint !== null && nextFingerprint === lastDataGridFingerprint) {
    return lastDataGridFingerprint;
  }

  const prevTop = preserveScroll ? dataGridWrap.scrollTop : 0;
  const prevLeft = preserveScroll ? dataGridWrap.scrollLeft : 0;

  if (d.columns.length === 0) {
    dataGridWrap.replaceChildren(el("div", "dbv-empty-rows", `No columns found in ${state.activeTable}.`));
  } else if (d.rows.length === 0) {
    const wrap = document.createDocumentFragment();
    wrap.append(
      buildDataTable(d.columns, d.columnTypes, [], {
        sortable: true,
        sortCol: state.sortCol,
        sortDir: state.sortDir,
        onSort,
      })
    );
    wrap.append(el("div", "dbv-empty-rows", `0 rows in ${state.activeTable}`));
    dataGridWrap.replaceChildren(wrap);
  } else {
    dataGridWrap.replaceChildren(
      buildDataTable(d.columns, d.columnTypes, d.rows, {
        sortable: true,
        sortCol: state.sortCol,
        sortDir: state.sortDir,
        onSort,
      })
    );
  }

  if (preserveScroll) {
    dataGridWrap.scrollTop = prevTop;
    dataGridWrap.scrollLeft = prevLeft;
  }

  const total = d.totalRows;
  const totalPages = Math.max(1, Math.ceil(total / d.pageSize));
  const currentPage = Math.min(d.page, totalPages - 1);
  const startRow = total === 0 ? 0 : currentPage * d.pageSize + 1;
  const endRow = total === 0 ? 0 : Math.min(total, currentPage * d.pageSize + d.rows.length);

  pagerInfo.textContent =
    total === 0 ? "0 of 0" : `${formatNumber(startRow)} to ${formatNumber(endRow)} of ${formatNumber(total)}`;
  pagerPage.textContent = `Page ${currentPage + 1} / ${totalPages}`;
  btnPrev.disabled = currentPage <= 0;
  btnNext.disabled = currentPage >= totalPages - 1;

  return nextFingerprint;
}

export function renderSchemaView({ state, dom }) {
  const { schemaTableWrap, ddlSection, ddlCode } = dom;

  if (!state.activeTable) {
    schemaTableWrap.replaceChildren(el("div", "dbv-empty-rows", "Select a table to inspect its schema."));
    ddlSection.classList.add("hidden");
    return;
  }

  if (state.tableSchemaError) {
    const errBox = el("div", "dbv-inline-error");
    errBox.append(buildIcon("alert", 14), el("span", null, state.tableSchemaError));
    schemaTableWrap.replaceChildren(errBox);
    ddlSection.classList.add("hidden");
    return;
  }

  const s = state.tableSchema;
  if (!s) {
    schemaTableWrap.replaceChildren(el("div", "dbv-loading-msg", "Loading schema..."));
    ddlSection.classList.add("hidden");
    return;
  }

  const table = el("table", "dbv-grid dbv-schema-grid");
  const thead = el("thead", "dbv-grid-head");
  const headRow = el("tr", "dbv-tr-head");
  for (const label of ["Column", "Type", "Nullable", "PK", "Default"]) {
    const th = el("th", "dbv-th", label);
    th.scope = "col";
    headRow.append(th);
  }
  thead.append(headRow);

  const tbody = el("tbody", "dbv-grid-body");
  for (const col of s.columns) {
    const tr = el("tr", "dbv-tr");

    const tdName = el("td", "dbv-td dbv-schema-col-name", col.name);

    const tdType = el("td", "dbv-td");
    tdType.append(el("span", "dbv-type-pill", col.type || "ANY"));

    const tdNull = el("td", "dbv-td");
    const nullBadge = el(
      "span",
      `dbv-nullable-badge ${col.nullable ? "is-yes" : "is-no"}`,
      col.nullable ? "YES" : "NO"
    );
    tdNull.append(nullBadge);

    const tdPk = el("td", "dbv-td");
    if (col.pk) {
      tdPk.append(el("span", "dbv-pk-badge", "PK"));
    } else {
      tdPk.append(el("span", "dbv-dim-dash", "-"));
    }

    const tdDef = el("td", "dbv-td");
    if (col.defaultVal === null) {
      tdDef.append(el("span", "dbv-null-badge", "NULL"));
    } else {
      const defSpan = el("span", "dbv-default-val", col.defaultVal);
      defSpan.title = col.defaultVal;
      tdDef.append(defSpan);
    }

    tr.append(tdName, tdType, tdNull, tdPk, tdDef);
    tbody.append(tr);
  }

  table.append(thead, tbody);
  schemaTableWrap.replaceChildren(table);

  if (s.createSql) {
    renderSqlTokensInto(ddlCode, s.createSql);
    ddlSection.classList.remove("hidden");
  } else {
    ddlCode.replaceChildren();
    ddlSection.classList.add("hidden");
  }
}

export function renderSqlView({ state, dom, sqlRowCap }) {
  const {
    btnSqlRun,
    runMainLabel,
    runKbdHint,
    sqlErrorBanner,
    sqlErrorText,
    sqlTruncBanner,
    sqlResultsWrap,
    sqlMeta,
  } = dom;

  btnSqlRun.disabled = state.sqlRunning;
  runMainLabel.textContent = state.sqlRunning ? "Running..." : "Run";
  runKbdHint.classList.toggle("hidden", state.sqlRunning);

  if (state.sqlError) {
    sqlErrorBanner.classList.remove("hidden");
    sqlErrorText.textContent = state.sqlError;
  } else {
    sqlErrorBanner.classList.add("hidden");
    sqlErrorText.textContent = "";
  }

  const r = state.sqlResult;
  if (!r) {
    sqlTruncBanner.classList.add("hidden");
    sqlResultsWrap.replaceChildren();
    if (!state.sqlError) {
      sqlMeta.textContent = "Press Cmd+Enter or Ctrl+Enter to execute";
    }
    return;
  }

  if (r.truncated) {
    sqlTruncBanner.classList.remove("hidden");
    sqlTruncBanner.textContent = `Showing first ${sqlRowCap} rows of ${formatNumber(r.numRows)} (capped to keep UI responsive).`;
  } else {
    sqlTruncBanner.classList.add("hidden");
    sqlTruncBanner.textContent = "";
  }

  if (!r.ok) {
    sqlMeta.textContent = `Error, ${r.ms} ms`;
    sqlResultsWrap.replaceChildren();
    return;
  }

  if (r.columns.length > 0) {
    const countText = r.truncated
      ? `${r.rows.length} shown (${formatNumber(r.numRows)} total)`
      : `${formatNumber(r.rows.length)} row${r.rows.length === 1 ? "" : "s"}`;
    sqlMeta.textContent = `${countText}, ${r.ms} ms`;

    const wrap = el("div", "dbv-grid-wrap");
    if (r.rows.length === 0) {
      wrap.append(buildDataTable(r.columns, [], [], { sortable: false }));
      wrap.append(el("div", "dbv-empty-rows", "Query returned 0 rows."));
    } else {
      wrap.append(buildDataTable(r.columns, [], r.rows, { sortable: false }));
    }
    sqlResultsWrap.replaceChildren(wrap);
  } else {
    const affected = `${formatNumber(r.numRows)} row${r.numRows === 1 ? "" : "s"} affected`;
    sqlMeta.textContent = `OK, ${affected}, ${r.ms} ms`;
    sqlResultsWrap.replaceChildren(
      el("div", "dbv-sql-notice", `Query OK, ${affected}, ${r.ms} ms`)
    );
  }
}
