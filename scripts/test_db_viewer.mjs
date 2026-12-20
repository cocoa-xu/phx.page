#!/usr/bin/env node
// ============================================================================
// Unit & Mock-MCP Integration Tests for public/db_viewer.js
//
// Verifies:
//   1. Zero forbidden DOM / dynamic code execution sinks in public/db_viewer.js
//   2. quoteSqlIdent() — SQLite & Postgres quoting, SQL injection & NUL rejection
//   3. escapeElixirString() — quotes, backslashes, #{interpolation} prevention
//   4. formatCellValue() — NULL badges, JSON previews, blob & string truncation
//   5. isMutatingSql() — SELECT vs DML/DDL/CTE detection
//   6. parseMcpHttpBody() & parseMcpEvalResponse() — JSON, SSE, Tidewave envelopes
//   7. createDbMcpClient() — full SQLite & PostgreSQL 17 mock MCP flows +
//      automatic session-reset retry after Phoenix restart
//   8. createDatabaseViewer() — lifecycle (refresh, setVisible, resetSession, destroy)
// ============================================================================

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  quoteSqlIdent,
  escapeElixirString,
  formatCellValue,
  isMutatingSql,
  tokenizeSql,
  parseMcpHttpBody,
  parseMcpEvalResponse,
  createDbMcpClient,
  createDatabaseViewer,
} from "../public/db_viewer.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_VIEWER_PATH = path.resolve(__dirname, "../public/db_viewer.js");

let passed = 0;
async function runTest(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    console.error(`  FAIL  ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

console.log("Running db_viewer.js test suite...\n");

// ---- 1. Static Security Audit ----------------------------------------------

await runTest("Static audit: zero forbidden DOM or dynamic eval sinks", () => {
  const src = fs.readFileSync(DB_VIEWER_PATH, "utf8");
  const forbidden = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /(?<![A-Za-z0-9_])eval(?![A-Za-z0-9_])/,
  ];
  for (const rx of forbidden) {
    assert.equal(rx.test(src), false, `Forbidden pattern matched in db_viewer.js: ${rx}`);
  }
});

// ---- 2. quoteSqlIdent() ----------------------------------------------------

await runTest("quoteSqlIdent: valid SQLite & PostgreSQL identifiers", () => {
  assert.equal(quoteSqlIdent("tasks", "sqlite"), '"tasks"');
  assert.equal(quoteSqlIdent("tasks", "postgres"), '"tasks"');
  assert.equal(quoteSqlIdent("schema_migrations"), '"schema_migrations"');
  assert.equal(quoteSqlIdent("My Table 123", "postgres"), '"My Table 123"');
  assert.equal(quoteSqlIdent("a".repeat(128), "sqlite"), `"${"a".repeat(128)}"`);
});

await runTest("quoteSqlIdent: doubles internal quotes and neutralizes SQL injection", () => {
  assert.equal(quoteSqlIdent('my"table', "sqlite"), '"my""table"');
  const injected = 'tasks"; DROP TABLE tasks; --';
  const quoted = quoteSqlIdent(injected, "postgres");
  assert.equal(quoted, '"tasks""; DROP TABLE tasks; --"');
  // Strip outer quotes and verify NO unescaped single double-quote remains inside
  const inner = quoted.slice(1, -1);
  assert.equal(inner.replace(/""/g, "").includes('"'), false);
});

await runTest("quoteSqlIdent: rejects NUL, control chars, >128 length, empty, invalid types/engines", () => {
  assert.throws(() => quoteSqlIdent("tasks\x00; DROP TABLE tasks", "sqlite"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("\x00", "postgres"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("tasks\nDROP TABLE x", "sqlite"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("tasks\r\n--", "postgres"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("tasks\tbad", "sqlite"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("tasks\x7f", "sqlite"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("tasks\u2028line", "postgres"), /control|NUL/i);
  assert.throws(() => quoteSqlIdent("a".repeat(129), "sqlite"), /maximum length/i);
  assert.throws(() => quoteSqlIdent("", "sqlite"), /empty/i);
  assert.throws(() => quoteSqlIdent("   ", "postgres"), /empty/i);
  assert.throws(() => quoteSqlIdent(null, "sqlite"), TypeError);
  assert.throws(() => quoteSqlIdent(42, "postgres"), TypeError);
  assert.throws(() => quoteSqlIdent("tasks", "mysql"), /Unsupported SQL engine/i);
});

// ---- 3. escapeElixirString() -----------------------------------------------

await runTest("escapeElixirString: escapes quotes, backslashes, and #{interpolation} attacks", () => {
  assert.equal(escapeElixirString("hello"), '"hello"');
  assert.equal(escapeElixirString('a"b'), '"a\\"b"');
  assert.equal(escapeElixirString("a\\b"), '"a\\\\b"');
  assert.equal(escapeElixirString("a\\\\b"), '"a\\\\\\\\b"');

  // Direct Elixir interpolation attempt
  const interp = escapeElixirString('#{System.cmd("id", [])}');
  assert.equal(interp, '"\\#{System.cmd(\\"id\\", [])}"');
  assert.equal(/(?<!\\)#\{/.test(interp), false);

  // Backslash-preceded interpolation bypass attempt: \#{1+1} MUST become \\\#{1+1}
  const bypass = escapeElixirString("\\#{1 + 1}");
  assert.equal(bypass, '"\\\\\\#{1 + 1}"');
  // Every '#' in the escaped literal must be preceded by an odd number of backslashes
  for (const m of bypass.matchAll(/(\\*)(#)/g)) {
    assert.equal(m[1].length % 2, 1, `Unescaped # detected in ${bypass}`);
  }

  // Control characters & NUL
  assert.equal(escapeElixirString("a\nb\rc\td\x00e"), '"a\\nb\\rc\\td\\u{0000}e"');

  // Valid UTF-8 emoji preserved, lone surrogates replaced safely
  assert.equal(escapeElixirString("🚀 café"), '"🚀 café"');
  assert.equal(escapeElixirString("\uD800"), '"\\u{FFFD}"');

  assert.throws(() => escapeElixirString(123), TypeError);
});

// ---- 4. formatCellValue() --------------------------------------------------

await runTest("formatCellValue: NULL vs string 'NULL', booleans, numbers", () => {
  const n1 = formatCellValue(null);
  assert.deepEqual(n1, { text: "NULL", title: "NULL", kind: "null", isNull: true, truncated: false });

  const n2 = formatCellValue(undefined);
  assert.equal(n2.isNull, true);
  assert.equal(n2.kind, "null");

  // Literal string "NULL" must NOT be flagged as SQL NULL
  const sNull = formatCellValue("NULL");
  assert.equal(sNull.isNull, false);
  assert.equal(sNull.kind, "string");
  assert.equal(sNull.text, "NULL");

  assert.equal(formatCellValue(true).kind, "boolean");
  assert.equal(formatCellValue(false).text, "false");
  assert.equal(formatCellValue(42).kind, "number");
  assert.equal(formatCellValue(3.14).text, "3.14");
});

await runTest("formatCellValue: JSON objects/arrays with pretty hover tooltip", () => {
  const obj = { role: "admin", tags: ["phoenix", "ecto"] };
  const f = formatCellValue(obj);
  assert.equal(f.kind, "json");
  assert.equal(f.isNull, false);
  assert.equal(f.text, JSON.stringify(obj));
  assert.equal(f.title, JSON.stringify(obj, null, 2));

  // Long array gets truncated in cell text while keeping pretty tooltip
  const big = Array.from({ length: 40 }, (_, i) => ({ id: i, label: `item-${i}` }));
  const fb = formatCellValue(big, 40);
  assert.equal(fb.truncated, true);
  assert.ok(fb.text.endsWith("…"));
  assert.ok(fb.text.length <= 40);
  assert.ok(fb.title.includes("\n"));
});

await runTest("formatCellValue: long strings, multiline strings, and binary blobs", () => {
  const longStr = "x".repeat(200);
  const fl = formatCellValue(longStr, 50);
  assert.equal(fl.kind, "string");
  assert.equal(fl.truncated, true);
  assert.equal(fl.text.length, 50);
  assert.ok(fl.text.endsWith("…"));
  assert.equal(fl.title, longStr);

  const multi = "line1\nline2\nline3";
  const fm = formatCellValue(multi);
  assert.equal(fm.text, "line1 ↵ line2 ↵ line3");
  assert.equal(fm.title, multi);
  assert.equal(fm.truncated, true);

  // Elixir-normalized blob object
  const blobObj = {
    __dbv_blob: true,
    bytes: 128,
    hex: "deadbeef".repeat(16),
    truncated: true,
  };
  const fBlob = formatCellValue(blobObj);
  assert.equal(fBlob.kind, "blob");
  assert.equal(fBlob.truncated, true);
  assert.ok(fBlob.text.startsWith("BLOB (128 B) 0xdeadbeef"));
  assert.ok(fBlob.title.includes("128 bytes"));

  // Raw Uint8Array blob
  const rawBlob = new Uint8Array([0xca, 0xfe, 0xba, 0xbe]);
  const fRaw = formatCellValue(rawBlob);
  assert.equal(fRaw.kind, "blob");
  assert.equal(fRaw.text, "BLOB (4 B) 0xcafebabe");
});

// ---- 5. isMutatingSql() ----------------------------------------------------

await runTest("isMutatingSql: distinguishes read vs write SQL statements", () => {
  assert.equal(isMutatingSql("SELECT * FROM tasks LIMIT 50;"), false);
  assert.equal(isMutatingSql("SELECT 'DELETE FROM tasks' AS msg;"), false);
  assert.equal(isMutatingSql('PRAGMA table_info("tasks");'), false);
  assert.equal(isMutatingSql("INSERT INTO tasks (title) VALUES ('hi');"), true);
  assert.equal(isMutatingSql("  -- note\n  UPDATE tasks SET done = true;"), true);
  assert.equal(isMutatingSql("/* cmt */ DELETE FROM tasks WHERE id = 1;"), true);
  assert.equal(isMutatingSql("CREATE TABLE notes (id INTEGER PRIMARY KEY);"), true);
  assert.equal(isMutatingSql("DROP TABLE notes;"), true);
  assert.equal(isMutatingSql("ALTER TABLE tasks ADD COLUMN priority INTEGER;"), true);
  assert.equal(isMutatingSql("WITH old AS (SELECT id FROM tasks) DELETE FROM tasks WHERE id IN (SELECT id FROM old);"), true);
});

// ---- 6. MCP HTTP & Eval Response Parsing -----------------------------------

await runTest("parseMcpHttpBody: handles plain JSON, SSE event-stream, and RPC errors", () => {
  const plain = parseMcpHttpBody(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: 1 } }));
  assert.deepEqual(plain, { ok: 1 });

  const sse = [
    "event: message",
    'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}',
    "",
    "event: message",
    'data: {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{}"}]}}',
    "",
  ].join("\r\n");
  const parsedSse = parseMcpHttpBody(sse);
  assert.deepEqual(parsedSse, { content: [{ type: "text", text: "{}" }] });

  assert.throws(
    () => parseMcpHttpBody(JSON.stringify({ jsonrpc: "2.0", id: 3, error: { code: -32000, message: "Invalid session" } })),
    /Invalid session/
  );
});

await runTest("parseMcpEvalResponse: unwraps Tidewave json:true, inspect-string, direct JSON, and error shapes", () => {
  const payload = { ok: true, engine: "sqlite", tables: [{ name: "tasks", rows: 3 }] };

  // Shape A: Tidewave json:true with JSON-encoded Elixir string result
  const envA = {
    content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify(payload) }) }],
  };
  assert.deepEqual(parseMcpEvalResponse(envA), payload);

  // Shape B: Tidewave json:true with direct map result
  const envB = {
    content: [{ type: "text", text: JSON.stringify({ success: true, result: payload }) }],
  };
  assert.deepEqual(parseMcpEvalResponse(envB), payload);

  // Shape C: Non-json mode where inspect() double-quoted the JSON string
  const envC = {
    content: [{ type: "text", text: JSON.stringify(JSON.stringify(payload)) }],
  };
  assert.deepEqual(parseMcpEvalResponse(envC), payload);

  // Shape D: Direct JSON text
  const envD = {
    content: [{ type: "text", text: JSON.stringify(payload) }],
  };
  assert.deepEqual(parseMcpEvalResponse(envD), payload);

  // Error envelope: success: false
  assert.throws(
    () =>
      parseMcpEvalResponse({
        content: [{ type: "text", text: JSON.stringify({ success: false, error: "CompileError" }) }],
      }),
    /CompileError/
  );

  // Error envelope: isError: true
  assert.throws(
    () =>
      parseMcpEvalResponse({
        isError: true,
        content: [{ type: "text", text: "Repo crashed" }],
      }),
    /Repo crashed/
  );
});

// ---- 7. End-to-End Mock MCP Client (SQLite + PostgreSQL 17 + Session Reset)

await runTest("createDbMcpClient: SQLite overview, browse, schema, SQL console & Elixir injection safety", async () => {
  const seenCalls = [];
  const mockFetch = async (url, init) => {
    assert.equal(url, "/__vm/4000/tidewave/mcp");
    const body = JSON.parse(init.body);
    seenCalls.push({ method: body.method, sid: init.headers["Mcp-Session-Id"] || null, params: body.params });

    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": "tw-sqlite-1" }),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-03-26" } }),
      };
    }

    assert.equal(body.method, "tools/call");
    assert.equal(body.params.name, "project_eval");
    assert.equal(body.params.arguments.json, true);
    const code = body.params.arguments.code;

    let payload;
    if (code.includes("information_schema.tables")) {
      payload = {
        ok: true,
        engine: "sqlite",
        dbLabel: "example_task_board_dev.db",
        tables: [
          { name: "schema_migrations", rows: 2 },
          { name: "tasks", rows: 3 },
        ],
        ms: 2,
      };
    } else if (code.includes("LIMIT ? OFFSET ?")) {
      assert.ok(code.includes('table_name = "tasks"'));
      assert.ok(code.includes('sort_col = "id"'));
      assert.ok(code.includes('sort_dir = "DESC"'));
      payload = {
        ok: true,
        table: "tasks",
        engine: "sqlite",
        columns: ["id", "title", "blob_col"],
        columnTypes: ["INTEGER", "TEXT", "BLOB"],
        rows: [
          [3, "Third", null],
          [2, "Second", { __dbv_blob: true, bytes: 4, hex: "deadbeef", truncated: false }],
        ],
        totalRows: 3,
        page: 0,
        pageSize: 50,
        ms: 3,
      };
    } else if (code.includes("PRAGMA table_info")) {
      payload = {
        ok: true,
        table: "tasks",
        engine: "sqlite",
        columns: [
          { name: "id", type: "INTEGER", nullable: false, pk: true, defaultVal: null },
          { name: "title", type: "TEXT", nullable: false, pk: false, defaultVal: null },
        ],
        createSql: 'CREATE TABLE "tasks" ("id" INTEGER PRIMARY KEY, "title" TEXT NOT NULL)',
        ms: 1,
      };
    } else {
      // SQL console query — verify Elixir interpolation was escaped!
      assert.ok(code.includes('\\#{System.cmd(\\"id\\", [])}'));
      assert.equal(/(?<!\\)#\{/.test(code), false, "Unescaped #{} interpolation found in generated Elixir!");
      payload = {
        ok: true,
        columns: ["x"],
        rows: [['#{System.cmd("id", [])}']],
        numRows: 250,
        truncated: true,
        ms: 2,
        error: null,
      };
    }

    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify(payload) }) }],
          },
        }),
    };
  };

  const client = createDbMcpClient({ fetchImpl: mockFetch });
  const ov = await client.fetchOverview();
  assert.equal(ov.ok, true);
  assert.equal(ov.engine, "sqlite");
  assert.equal(ov.dbLabel, "example_task_board_dev.db");
  assert.equal(ov.tables.length, 2);

  const data = await client.fetchTableData("tasks", { page: 0, pageSize: 50, sortCol: "id", sortDir: "desc" });
  assert.equal(data.ok, true);
  assert.equal(data.totalRows, 3);
  assert.deepEqual(data.columnTypes, ["INTEGER", "TEXT", "BLOB"]);

  const schema = await client.fetchTableSchema("tasks");
  assert.equal(schema.ok, true);
  assert.equal(schema.columns[0].pk, true);
  assert.ok(schema.createSql.includes("CREATE TABLE"));

  const sqlRes = await client.runSql(`SELECT '#{System.cmd("id", [])}' AS x;`);
  assert.equal(sqlRes.ok, true);
  assert.equal(sqlRes.truncated, true);
  assert.equal(sqlRes.numRows, 250);

  // Confirm initialize was called ONCE and Mcp-Session-Id was sent on subsequent calls
  assert.equal(seenCalls.filter((c) => c.method === "initialize").length, 1);
  assert.equal(seenCalls[1].sid, "tw-sqlite-1");
  assert.equal(seenCalls[4].sid, "tw-sqlite-1");
});

await runTest("createDbMcpClient: PostgreSQL 17 SSE responses, JSONB/schema shapes & session-reset auto-retry", async () => {
  let sessionCounter = 0;
  let forceSessionExpiry = false;

  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === "initialize") {
      sessionCounter++;
      const sid = `tw-pg-${sessionCounter}`;
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": sid }),
        text: async () =>
          `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-03-26" } })}\n\n`,
      };
    }

    if (forceSessionExpiry && init.headers["Mcp-Session-Id"] === "tw-pg-1") {
      forceSessionExpiry = false;
      return {
        ok: false,
        status: 404,
        headers: new Headers(),
        text: async () => "Session not found",
      };
    }

    const code = body.params.arguments.code;
    let payload;
    if (code.includes("information_schema.tables")) {
      payload = {
        ok: true,
        engine: "postgres",
        dbLabel: "example_task_board_dev",
        tables: [{ name: "tasks", rows: 42 }],
        ms: 4,
      };
    } else if (code.includes("table_constraints")) {
      payload = {
        ok: true,
        table: "tasks",
        engine: "postgres",
        columns: [
          { name: "id", type: "bigint", nullable: false, pk: true, defaultVal: "nextval('tasks_id_seq'::regclass)" },
          { name: "meta", type: "jsonb", nullable: true, pk: false, defaultVal: "'{}'::jsonb" },
        ],
        createSql: 'CREATE TABLE "public"."tasks" (\n  "id" bigint NOT NULL,\n  "meta" jsonb,\n  PRIMARY KEY ("id")\n);',
        ms: 3,
      };
    } else {
      payload = {
        ok: false,
        columns: [],
        rows: [],
        numRows: 0,
        truncated: false,
        ms: 2,
        error: 'ERROR 42P01 (undefined_table) relation "nope" does not exist',
      };
    }

    // Respond via SSE stream wrapping Tidewave JSON envelope
    const sse = `event: message\ndata: ${JSON.stringify({
      jsonrpc: "2.0",
      id: body.id,
      result: {
        content: [{ type: "text", text: JSON.stringify({ success: true, result: payload }) }],
      },
    })}\n\n`;

    return {
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "text/event-stream" }),
      text: async () => sse,
    };
  };

  const logs = [];
  const client = createDbMcpClient({ fetchImpl: mockFetch, onLog: (m) => logs.push(m) });

  const ov = await client.fetchOverview();
  assert.equal(ov.ok, true);
  assert.equal(ov.engine, "postgres");
  assert.equal(ov.dbLabel, "example_task_board_dev");
  assert.equal(client.getSessionId(), "tw-pg-1");

  // Simulate Phoenix restart invalidating tw-pg-1 -> client auto-reinitializes to tw-pg-2 and succeeds!
  forceSessionExpiry = true;
  const schema = await client.fetchTableSchema("tasks");
  assert.equal(schema.ok, true);
  assert.equal(schema.engine, "postgres");
  assert.equal(schema.columns[1].type, "jsonb");
  assert.equal(client.getSessionId(), "tw-pg-2");
  assert.equal(sessionCounter, 2);
  assert.ok(logs.some((l) => l.includes("session reset")));

  // SQL error propagates cleanly as { ok: false, error }
  const errRes = await client.runSql("SELECT * FROM nope;");
  assert.equal(errRes.ok, false);
  assert.ok(errRes.error.includes("undefined_table"));
});

// ---- 8. createDatabaseViewer() Lifecycle Smoke Test ------------------------

await runTest("createDatabaseViewer: mounts via safe DOM APIs, refreshes, switches states & destroys cleanly", async () => {
  // Minimal DOM stub verifying ZERO innerHTML/outerHTML usage and full lifecycle
  class FakeClassList {
    constructor(el) {
      this._el = el;
      this._set = new Set();
    }
    _sync(str) {
      this._set = new Set(String(str || "").split(/\s+/).filter(Boolean));
    }
    add(...cls) { cls.forEach((c) => this._set.add(c)); }
    remove(...cls) { cls.forEach((c) => this._set.delete(c)); }
    toggle(c, force) {
      if (force === undefined) {
        if (this._set.has(c)) this._set.delete(c);
        else this._set.add(c);
      } else if (force) this._set.add(c);
      else this._set.delete(c);
    }
    contains(c) { return this._set.has(c); }
  }

  class FakeNode {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.children = [];
      this.attrs = {};
      this.dataset = {};
      this.listeners = {};
      this.textContent = "";
      this.value = "";
      this.title = "";
      this.disabled = false;
      this.isConnected = true;
      this.scrollTop = 0;
      this.scrollLeft = 0;
      this.classList = new FakeClassList(this);
    }
    get className() { return Array.from(this.classList._set).join(" "); }
    set className(v) { this.classList._sync(v); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    append(...nodes) {
      for (const n of nodes) {
        if (n && n.tagName === "#FRAGMENT") this.children.push(...n.children);
        else if (n) this.children.push(n);
      }
    }
    replaceChildren(...nodes) {
      this.children = [];
      this.append(...nodes);
    }
    addEventListener(ev, fn) {
      (this.listeners[ev] ||= []).push(fn);
    }
    closest() { return null; }
    focus() {}
  }

  const docListeners = {};
  globalThis.document = {
    visibilityState: "visible",
    createElement: (tag) => new FakeNode(tag),
    createElementNS: (_ns, tag) => new FakeNode(tag),
    createDocumentFragment: () => new FakeNode("#FRAGMENT"),
    addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); },
    removeEventListener: (ev, fn) => {
      if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
    },
  };

  try {
    const mockFetch = async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "ui-s1" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      const code = body.params.arguments.code;
      const payload = code.includes("information_schema.tables")
        ? {
            ok: true,
            engine: "sqlite",
            dbLabel: "demo_dev.db",
            tables: [
              { name: "schema_migrations", rows: 1 },
              { name: "tasks", rows: 2 },
            ],
            ms: 1,
          }
        : {
            ok: true,
            table: "tasks",
            engine: "sqlite",
            columns: ["id", "title"],
            columnTypes: ["INTEGER", "TEXT"],
            rows: [
              [1, "First"],
              [2, "Second"],
            ],
            totalRows: 2,
            page: 0,
            pageSize: 50,
            ms: 1,
          };
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ success: true, result: payload }) }] },
          }),
      };
    };

    const container = new FakeNode("div");
    const viewer = createDatabaseViewer(container, {
      fetchImpl: mockFetch,
      onDownloadDb: () => {},
      onResetDb: () => {},
      onDeleteDb: () => {},
    });

    assert.equal(container.children.length, 1);
    assert.ok(container.children[0].classList.contains("dbv-root"));

    await viewer.refresh();
    const st = viewer.getState();
    assert.equal(st.status, "ready");
    assert.equal(st.engine, "sqlite");
    assert.equal(st.dbLabel, "demo_dev.db");
    // Prefers non-schema_migrations table automatically
    assert.equal(st.activeTable, "tasks");
    assert.equal(st.tables.length, 2);

    viewer.setVisible(false);
    assert.equal(viewer.getState().visible, false);
    viewer.setVisible(true);
    assert.equal(viewer.getState().visible, true);

    viewer.resetSession();
    viewer.destroy();
    assert.equal(container.children.length, 0);
    assert.equal((docListeners.visibilitychange || []).length, 0);
  } finally {
    delete globalThis.document;
  }
});

await runTest("createDbMcpClient: reports deleted/not-initialized database cleanly", async () => {
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": "tw-empty-1" }),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
      };
    }
    const payload = {
      ok: false,
      engine: "sqlite",
      dbLabel: "demo_dev.db",
      tables: [],
      notInitialized: true,
      error: "Database file does not exist",
      ms: 1,
    };
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify(payload) }) }] },
        }),
    };
  };

  const client = createDbMcpClient({ fetchImpl: mockFetch });
  const ov = await client.fetchOverview();
  assert.equal(ov.ok, false);
  assert.equal(ov.notInitialized, true);
  assert.equal(ov.tables.length, 0);
  assert.equal(ov.error, "Database file does not exist");
});

await runTest("createDbMcpClient: guards non-finite page/pageSize (Infinity, -Infinity, NaN) from reaching Elixir", async () => {
  const seenCode = [];
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": "tw-fin-1" }),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
      };
    }
    const code = body.params.arguments.code;
    seenCode.push(code);
    const payload = {
      ok: true,
      table: "tasks",
      engine: "sqlite",
      columns: ["id"],
      columnTypes: ["INTEGER"],
      rows: [],
      totalRows: 0,
      page: 0,
      pageSize: 50,
      ms: 1,
    };
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify(payload) }) }] },
        }),
    };
  };

  const client = createDbMcpClient({ fetchImpl: mockFetch });
  for (const badOpts of [
    { page: Infinity, pageSize: Infinity },
    { page: -Infinity, pageSize: -Infinity },
    { page: Number.NaN, pageSize: Number.NaN },
    { page: "Infinity", pageSize: "NaN" },
    { page: -5, pageSize: 0 },
  ]) {
    await client.fetchTableData("tasks", badOpts);
    const code = seenCode.at(-1);
    assert.equal(code.includes("Infinity"), false, `Elixir code must not contain Infinity: ${JSON.stringify(badOpts)}`);
    assert.equal(code.includes("NaN"), false, `Elixir code must not contain NaN: ${JSON.stringify(badOpts)}`);
    assert.ok(/\bpage = 0\b/.test(code), `Expected page = 0 for ${JSON.stringify(badOpts)}`);
    assert.ok(/\bpage_size = (?:1|50)\b/.test(code), `Expected safe finite page_size for ${JSON.stringify(badOpts)}`);
  }
});

await runTest("tokenizeSql: highlights SQLite & PostgreSQL 17 syntax losslessly in linear time", () => {
  const sample =
    "-- list tasks\nSELECT COUNT(*), payload->>'tag', id::bigint FROM \"tasks\" WHERE id = $1 AND status = 'done' /* /* nested */ */ LIMIT 50; SELECT $$hello$$;";
  const toks = tokenizeSql(sample);
  assert.equal(toks.map((t) => t.value).join(""), sample, "Tokens must round-trip losslessly");
  assert.ok(toks.some((t) => t.type === "comment" && t.value === "-- list tasks"));
  assert.ok(toks.some((t) => t.type === "comment" && t.value === "/* /* nested */ */"));
  assert.ok(toks.some((t) => t.type === "keyword" && t.value === "SELECT"));
  assert.ok(toks.some((t) => t.type === "func" && t.value === "COUNT"));
  assert.ok(toks.some((t) => t.type === "op" && t.value === "->>"));
  assert.ok(toks.some((t) => t.type === "op" && t.value === "::"));
  assert.ok(toks.some((t) => t.type === "type" && t.value === "bigint"));
  assert.ok(toks.some((t) => t.type === "ident" && t.value === '"tasks"'));
  assert.ok(toks.some((t) => t.type === "param" && t.value === "$1"));
  assert.ok(toks.some((t) => t.type === "string" && t.value === "'done'"));
  assert.ok(toks.some((t) => t.type === "string" && t.value === "$$hello$$"));
  assert.ok(toks.some((t) => t.type === "number" && t.value === "50"));

  // Large input cap returns plain lossless token without stalling
  const huge = "SELECT 1;\n".repeat(10000);
  const t0 = performance.now();
  const hugeToks = tokenizeSql(huge);
  assert.equal(hugeToks.length, 1);
  assert.equal(hugeToks[0].type, "plain");
  assert.equal(hugeToks[0].value, huge);
  assert.ok(performance.now() - t0 < 50);
});

console.log(`\n${passed} tests passed.`);
if (process.exitCode && process.exitCode !== 0) {
  process.exit(process.exitCode);
}
