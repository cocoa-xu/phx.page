// ============================================================================
// Real-Time Database Viewer & SQL Console (SQLite + PostgreSQL 17)
//
// Powered live by the running Ecto Repo inside the Phoenix VM over the
// host-only Tidewave MCP JSON-RPC endpoint (/__vm/4000/tidewave/mcp).
// Zero external Wasm runtime, ~3ms latency, live WAL visibility.
// 100% safe DOM construction via createElement / createElementNS / textContent.
// ============================================================================

const SVG_NS = "http://www.w3.org/2000/svg";
const DEFAULT_MCP_ENDPOINT = "/__vm/4000/tidewave/mcp";
const DEFAULT_PAGE_SIZE = 50;
const MAX_PAGE_SIZE = 200;
const SQL_ROW_CAP = 200;
const AUTO_WATCH_INTERVAL_MS = 4000;
const MCP_RPC_TIMEOUT_MS = 30000;
const MAX_IDENT_LEN = 128;
const MAX_CELL_DISPLAY_CHARS = 120;
const MAX_TOOLTIP_CHARS = 4000;

const RESERVED_SQL_WORDS = new Set([
  "all", "alter", "and", "as", "asc", "between", "by", "case", "check",
  "column", "constraint", "create", "cross", "default", "delete", "desc",
  "distinct", "drop", "else", "end", "exists", "false", "from", "full",
  "group", "having", "in", "index", "inner", "insert", "into", "is", "join",
  "key", "left", "like", "limit", "not", "null", "offset", "on", "or",
  "order", "outer", "primary", "references", "right", "select", "set",
  "table", "then", "to", "true", "union", "unique", "update", "user",
  "values", "when", "where", "with",
]);

const VALID_ENGINES = new Set(["sqlite", "sqlite3", "postgres", "postgresql"]);

// ---- Safe SQL Identifier Quoting & Elixir Literal Escaping -----------------

/**
 * Validates and double-quote escapes a SQL identifier for SQLite / PostgreSQL.
 * Rejects non-strings, empty/blank strings, length > 128, NUL and control chars.
 */
export function quoteSqlIdent(name, engine = "sqlite") {
  if (engine !== undefined && engine !== null) {
    if (typeof engine !== "string" || !VALID_ENGINES.has(engine.toLowerCase())) {
      throw new Error(`Unsupported SQL engine (${String(engine)})`);
    }
  }
  if (typeof name !== "string") {
    throw new TypeError("SQL identifier must be a string");
  }
  if (name.length === 0 || name.trim().length === 0) {
    throw new Error("SQL identifier must not be empty");
  }
  if (name.length > MAX_IDENT_LEN) {
    throw new Error(`SQL identifier exceeds maximum length of ${MAX_IDENT_LEN}`);
  }
  // Reject NUL, C0/DEL/C1 control characters, and Unicode line/paragraph separators
  if (/[\u0000-\u001F\u007F-\u009F\u2028\u2029]/.test(name)) {
    throw new Error("SQL identifier contains forbidden control or NUL characters");
  }
  return `"${name.replace(/"/g, '""')}"`;
}

/**
 * Escapes any JavaScript string into a safe Elixir double-quoted binary literal.
 * Single-pass escaping prevents quote breakout, backslash-preceded attacks,
 * and `#{...}` Elixir string interpolation injection.
 */
export function escapeElixirString(value) {
  if (typeof value !== "string") {
    throw new TypeError("escapeElixirString expects a string");
  }
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += value[i] + value[i + 1];
        i++;
      } else {
        out += "\\u{FFFD}";
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      out += "\\u{FFFD}";
      continue;
    }
    if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x23) {
      out += "\\#";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20 || code === 0x7f) {
      out += `\\u{${code.toString(16).toUpperCase().padStart(4, "0")}}`;
    } else {
      out += value[i];
    }
  }
  out += '"';
  return out;
}

/**
 * Detects whether a SQL statement performs data/schema mutation so the UI
 * automatically refreshes table list & row counts after execution.
 */
export function isMutatingSql(sql) {
  if (typeof sql !== "string") return false;
  const cleaned = sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ")
    .replace(/'(?:''|[^'])*'/g, "''")
    .trim();
  if (!cleaned) return false;
  if (
    /^(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|TRUNCATE|VACUUM|ATTACH|DETACH|MERGE|REINDEX)\b/i.test(
      cleaned
    )
  ) {
    return true;
  }
  return /^WITH\b/i.test(cleaned) && /\b(?:INSERT|UPDATE|DELETE|MERGE)\b/i.test(cleaned);
}

function bytesToHex(bytes, maxBytes = 64) {
  const len = Math.min(bytes.length, maxBytes);
  let hex = "";
  for (let i = 0; i < len; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function capTooltip(str) {
  if (str.length <= MAX_TOOLTIP_CHARS) return str;
  return `${str.slice(0, MAX_TOOLTIP_CHARS)}… (${str.length} chars)`;
}

/**
 * Formats a SQL cell value into a structured display representation:
 * - SQL NULL -> kind: "null", isNull: true, text: "NULL"
 * - Blobs (__dbv_blob / Uint8Array / ArrayBuffer) -> concise hex badge + tooltip
 * - Objects / Arrays -> compact preview + pretty JSON tooltip
 * - Long / multiline strings -> single-line truncated preview + full tooltip
 */
export function formatCellValue(val, maxLen = MAX_CELL_DISPLAY_CHARS) {
  const parsedLimit = Number(maxLen);
  const limit = Number.isFinite(parsedLimit)
    ? Math.max(16, Math.floor(parsedLimit))
    : MAX_CELL_DISPLAY_CHARS;

  if (val === null || val === undefined) {
    return {
      text: "NULL",
      title: "NULL",
      kind: "null",
      isNull: true,
      truncated: false,
    };
  }

  if (typeof val === "boolean") {
    const s = val ? "true" : "false";
    return { text: s, title: s, kind: "boolean", isNull: false, truncated: false };
  }

  if (typeof val === "number" || typeof val === "bigint") {
    const s = String(val);
    return { text: s, title: s, kind: "number", isNull: false, truncated: false };
  }

  if (val instanceof Uint8Array || val instanceof ArrayBuffer) {
    const bytes = val instanceof Uint8Array ? val : new Uint8Array(val);
    const hex = bytesToHex(bytes, 64);
    const previewHex = hex.length > 24 ? `${hex.slice(0, 24)}…` : hex;
    const isTrunc = bytes.length > 12;
    const text = hex ? `BLOB (${bytes.length} B) 0x${previewHex}` : `BLOB (${bytes.length} B)`;
    const title = hex
      ? `Binary BLOB (${bytes.length} bytes)\n0x${hex}${bytes.length > 64 ? "…" : ""}`
      : `Binary BLOB (${bytes.length} bytes)`;
    return { text, title, kind: "blob", isNull: false, truncated: isTrunc };
  }

  if (typeof val === "object") {
    if (val.__dbv_blob === true) {
      const byteCount = Number(val.bytes) || 0;
      const hex = typeof val.hex === "string" ? val.hex : "";
      const previewHex = hex.length > 24 ? `${hex.slice(0, 24)}…` : hex;
      const isTrunc = Boolean(val.truncated || hex.length > 24);
      const text = hex ? `BLOB (${byteCount} B) 0x${previewHex}` : `BLOB (${byteCount} B)`;
      const title = hex
        ? `Binary BLOB (${byteCount} bytes)\n0x${hex}${val.truncated ? "…" : ""}`
        : `Binary BLOB (${byteCount} bytes)`;
      return { text, title, kind: "blob", isNull: false, truncated: isTrunc };
    }

    let compact;
    let pretty;
    try {
      compact = JSON.stringify(val);
      pretty = JSON.stringify(val, null, 2);
    } catch {
      compact = String(val);
      pretty = compact;
    }
    const isTrunc = compact.length > limit;
    const text = isTrunc ? `${compact.slice(0, limit - 1)}…` : compact;
    return {
      text,
      title: capTooltip(pretty),
      kind: "json",
      isNull: false,
      truncated: isTrunc,
    };
  }

  const raw = String(val);
  const singleLine = raw.replace(/\r?\n/g, " ↵ ");
  const hasNewlines = singleLine !== raw;
  const isTrunc = singleLine.length > limit;
  const text = isTrunc ? `${singleLine.slice(0, limit - 1)}…` : singleLine;
  return {
    text,
    title: capTooltip(raw),
    kind: "string",
    isNull: false,
    truncated: isTrunc || hasNewlines,
  };
}

// ---- Lightweight Pure-DOM SQL Syntax Tokenizer (SQLite + PostgreSQL 17) ----

const SQL_KEYWORDS = new Set([
  "ADD", "ALL", "ALTER", "ANALYZE", "AND", "AS", "ASC", "AUTOINCREMENT",
  "BEGIN", "BETWEEN", "BY", "CASCADE", "CASE", "CAST", "CHECK", "COLLATE",
  "COLUMN", "COMMIT", "CONFLICT", "CONSTRAINT", "CREATE", "CROSS", "CURRENT",
  "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "DATABASE", "DEFAULT",
  "DEFERRABLE", "DEFERRED", "DELETE", "DESC", "DISTINCT", "DO", "DROP",
  "EACH", "ELSE", "END", "ESCAPE", "EXCEPT", "EXCLUDE", "EXISTS", "EXPLAIN",
  "EXTENSION", "FALSE", "FETCH", "FILTER", "FIRST", "FOLLOWING", "FOR",
  "FOREIGN", "FROM", "FULL", "GENERATED", "GLOB", "GRANT", "GROUP", "GROUPS",
  "HAVING", "IDENTITY", "IF", "ILIKE", "IMMEDIATE", "IN", "INDEX", "INITIALLY",
  "INNER", "INSERT", "INSTEAD", "INTERSECT", "INTO", "IS", "ISNULL", "JOIN",
  "KEY", "LAST", "LATERAL", "LEFT", "LIKE", "LIMIT", "MATCH", "MATERIALIZED",
  "NATURAL", "NO", "NOT", "NOTHING", "NOTNULL", "NULL", "NULLS", "OF",
  "OFFSET", "ON", "ONLY", "OR", "ORDER", "OTHERS", "OUTER", "OVER",
  "PARTITION", "PLAN", "PRAGMA", "PRECEDING", "PRIMARY", "QUERY", "RAISE",
  "RANGE", "RECURSIVE", "REFERENCES", "REGEXP", "REINDEX", "RELEASE", "RENAME",
  "REPLACE", "RESTRICT", "RETURNING", "REVOKE", "RIGHT", "ROLLBACK", "ROW",
  "ROWS", "SAVEPOINT", "SCHEMA", "SELECT", "SET", "SIMILAR", "SOME", "TABLE",
  "TEMP", "TEMPORARY", "THEN", "TIES", "TO", "TRANSACTION", "TRIGGER", "TRUE",
  "TRUNCATE", "UNBOUNDED", "UNION", "UNIQUE", "UPDATE", "USING", "VACUUM",
  "VALUES", "VIEW", "VIRTUAL", "WHEN", "WHERE", "WINDOW", "WITH", "WITHOUT",
]);

const SQL_TYPES = new Set([
  "ARRAY", "BIGINT", "BIGSERIAL", "BIT", "BLOB", "BOOL", "BOOLEAN", "BYTEA",
  "CHAR", "CHARACTER", "CIDR", "CITEXT", "CLOB", "DATE", "DATETIME", "DEC",
  "DECIMAL", "DOUBLE", "FLOAT", "FLOAT4", "FLOAT8", "INET", "INT", "INT2",
  "INT4", "INT8", "INTEGER", "INTERVAL", "JSON", "JSONB", "MACADDR", "MONEY",
  "NCHAR", "NUMERIC", "NVARCHAR", "OID", "PRECISION", "REAL", "REGCLASS",
  "SERIAL", "SERIAL4", "SERIAL8", "SMALLINT", "SMALLSERIAL", "TEXT", "TIME",
  "TIMESTAMP", "TIMESTAMPTZ", "TIMETZ", "TSQUERY", "TSVECTOR", "UUID",
  "VARBIT", "VARCHAR", "VARYING", "VECTOR", "XML",
]);

const MAX_SQL_HIGHLIGHT_CHARS = 65536;

/**
 * Single-pass linear-time SQL lexer supporting SQLite and PostgreSQL 17 syntax.
 * Returns an array of `{ type, value }` tokens whose concatenated values equal `sql`.
 *
 * @param {string} source
 * @returns {Array<{ type: string, value: string }>}
 */
export function tokenizeSql(source) {
  const sql = String(source ?? "");
  if (!sql) return [];
  if (sql.length > MAX_SQL_HIGHLIGHT_CHARS) {
    return [{ type: "plain", value: sql }];
  }

  const tokens = [];
  const push = (type, value) => {
    if (!value) return;
    if (tokens.length > 0 && tokens[tokens.length - 1].type === type && type === "plain") {
      tokens[tokens.length - 1].value += value;
    } else {
      tokens.push({ type, value });
    }
  };

  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : "";

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      let j = i + 1;
      while (j < len && (sql[j] === " " || sql[j] === "\t" || sql[j] === "\n" || sql[j] === "\r")) {
        j += 1;
      }
      push("plain", sql.slice(i, j));
      i = j;
      continue;
    }

    // Line comment: -- ...
    if (ch === "-" && next === "-") {
      let j = i + 2;
      while (j < len && sql[j] !== "\n") j += 1;
      push("comment", sql.slice(i, j));
      i = j;
      continue;
    }

    // Block comment: /* ... */ (supports PostgreSQL nested block comments)
    if (ch === "/" && next === "*") {
      let j = i + 2;
      let depth = 1;
      while (j < len && depth > 0) {
        if (sql[j] === "/" && j + 1 < len && sql[j + 1] === "*") {
          depth += 1;
          j += 2;
        } else if (sql[j] === "*" && j + 1 < len && sql[j + 1] === "/") {
          depth -= 1;
          j += 2;
        } else {
          j += 1;
        }
      }
      push("comment", sql.slice(i, j));
      i = j;
      continue;
    }

    // Single-quoted string literal ('...' with '' escape)
    if (ch === "'") {
      let j = i + 1;
      while (j < len) {
        if (sql[j] === "'") {
          if (j + 1 < len && sql[j + 1] === "'") {
            j += 2;
            continue;
          }
          j += 1;
          break;
        }
        j += 1;
      }
      push("string", sql.slice(i, j));
      i = j;
      continue;
    }

    // Double-quoted or backtick-quoted identifier
    if (ch === '"' || ch === "`") {
      const q = ch;
      let j = i + 1;
      while (j < len) {
        if (sql[j] === q) {
          if (j + 1 < len && sql[j + 1] === q) {
            j += 2;
            continue;
          }
          j += 1;
          break;
        }
        j += 1;
      }
      push("ident", sql.slice(i, j));
      i = j;
      continue;
    }

    // PostgreSQL dollar-quoted string ($tag$...$tag$) or positional parameter ($1)
    if (ch === "$") {
      if (next >= "0" && next <= "9") {
        let j = i + 2;
        while (j < len && sql[j] >= "0" && sql[j] <= "9") j += 1;
        push("param", sql.slice(i, j));
        i = j;
        continue;
      }
      let tagEnd = i + 1;
      if (tagEnd < len && (sql[tagEnd] === "$" || /[A-Za-z_]/.test(sql[tagEnd]))) {
        while (tagEnd < len && sql[tagEnd] !== "$" && /[A-Za-z0-9_]/.test(sql[tagEnd])) {
          tagEnd += 1;
        }
        if (tagEnd < len && sql[tagEnd] === "$") {
          const tag = sql.slice(i, tagEnd + 1);
          const closeIdx = sql.indexOf(tag, tagEnd + 1);
          const j = closeIdx === -1 ? len : closeIdx + tag.length;
          push("string", sql.slice(i, j));
          i = j;
          continue;
        }
      }
    }

    // Named parameter (:name) vs PostgreSQL type cast (::)
    if (ch === ":") {
      if (next === ":") {
        push("op", "::");
        i += 2;
        continue;
      }
      if (/[A-Za-z_]/.test(next)) {
        let j = i + 2;
        while (j < len && /[A-Za-z0-9_]/.test(sql[j])) j += 1;
        push("param", sql.slice(i, j));
        i = j;
        continue;
      }
    }

    // Positional placeholder (?)
    if (ch === "?") {
      push("param", "?");
      i += 1;
      continue;
    }

    // Numeric literal (0x..., integer, float, scientific)
    if ((ch >= "0" && ch <= "9") || (ch === "." && next >= "0" && next <= "9")) {
      let j = i;
      if (ch === "0" && (next === "x" || next === "X")) {
        j += 2;
        while (j < len && /[0-9A-Fa-f]/.test(sql[j])) j += 1;
      } else {
        while (j < len && sql[j] >= "0" && sql[j] <= "9") j += 1;
        if (j < len && sql[j] === ".") {
          j += 1;
          while (j < len && sql[j] >= "0" && sql[j] <= "9") j += 1;
        }
        if (j < len && (sql[j] === "e" || sql[j] === "E")) {
          let k = j + 1;
          if (k < len && (sql[k] === "+" || sql[k] === "-")) k += 1;
          if (k < len && sql[k] >= "0" && sql[k] <= "9") {
            j = k + 1;
            while (j < len && sql[j] >= "0" && sql[j] <= "9") j += 1;
          }
        }
      }
      push("number", sql.slice(i, j));
      i = j;
      continue;
    }

    // Word: keyword, SQL/PG type, function call, or plain identifier
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(sql[j])) j += 1;
      const word = sql.slice(i, j);
      const upper = word.toUpperCase();
      // Check if immediately followed by '(' (ignoring spaces/tabs) for function calls
      let k = j;
      while (k < len && (sql[k] === " " || sql[k] === "\t")) k += 1;
      const isCall = k < len && sql[k] === "(";
      if (SQL_KEYWORDS.has(upper)) {
        push("keyword", word);
      } else if (SQL_TYPES.has(upper)) {
        push("type", word);
      } else if (isCall) {
        push("func", word);
      } else {
        push("plain", word);
      }
      i = j;
      continue;
    }

    // Multi-character SQL / PostgreSQL operators
    const three = sql.slice(i, i + 3);
    if (three === "->>" || three === "#>>") {
      push("op", three);
      i += 3;
      continue;
    }
    const two = ch + next;
    if (
      two === "!=" ||
      two === "<>" ||
      two === "<=" ||
      two === ">=" ||
      two === "||" ||
      two === "->" ||
      two === "#>" ||
      two === "@>" ||
      two === "<@" ||
      two === "~*" ||
      two === "!~"
    ) {
      push("op", two);
      i += 2;
      continue;
    }

    // Single-character operators and punctuation
    if ("=<>+-*/%~&|^!@#".includes(ch)) {
      push("op", ch);
      i += 1;
      continue;
    }
    if (",;().".includes(ch)) {
      push("punct", ch);
      i += 1;
      continue;
    }

    push("plain", ch);
    i += 1;
  }

  return tokens;
}

// ---- MCP JSON-RPC & Tidewave Response Parsing ------------------------------

/**
 * Parses an MCP HTTP response body supporting both plain JSON and SSE
 * (`text/event-stream` `data:` frames).
 */
export function parseMcpHttpBody(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("{")) {
    const json = JSON.parse(trimmed);
    if (json.error) {
      const msg =
        typeof json.error === "object" && json.error.message
          ? json.error.message
          : JSON.stringify(json.error);
      const err = new Error(`MCP error (${msg})`);
      err.rpcError = json.error;
      throw err;
    }
    return json.result;
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("data:"));

  for (let i = lines.length - 1; i >= 0; i--) {
    const payload = lines[i].slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    try {
      const json = JSON.parse(payload);
      if (json.error) {
        const msg =
          typeof json.error === "object" && json.error.message
            ? json.error.message
            : JSON.stringify(json.error);
        const err = new Error(`MCP error (${msg})`);
        err.rpcError = json.error;
        throw err;
      }
      return "result" in json ? json.result : json;
    } catch (e) {
      if (e && e.rpcError) throw e;
    }
  }

  return { raw: trimmed };
}

function tryParseNestedJson(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  try {
    const first = JSON.parse(trimmed);
    if (typeof first === "string") {
      try {
        return JSON.parse(first);
      } catch {
        return first;
      }
    }
    return first;
  } catch {
    const match = /\{[\s\S]*\}/.exec(trimmed);
    if (match) {
      try {
        return JSON.parse(match[0]);
      } catch {
        try {
          return JSON.parse(match[0].replace(/\\"/g, '"'));
        } catch {
          return null;
        }
      }
    }
    return null;
  }
}

/**
 * Unwraps a Tidewave `project_eval` tool response across all envelope formats:
 * - Tidewave `json: true` envelope: `{ success: true, result: <json string | obj> }`
 * - Direct JSON text block or Elixir `inspect`-quoted JSON string
 * - Tidewave error envelopes (`success: false` or `isError: true`)
 */
export function parseMcpEvalResponse(toolResult) {
  if (toolResult === null || toolResult === undefined) {
    throw new Error("Empty MCP response");
  }

  const res =
    typeof toolResult === "object" && "jsonrpc" in toolResult && "result" in toolResult
      ? toolResult.result
      : toolResult;

  let rawText;
  if (typeof res === "string") {
    rawText = res;
  } else if (Array.isArray(res?.content)) {
    rawText = res.content
      .filter((p) => p && typeof p.text === "string")
      .map((p) => p.text)
      .join("\n");
  } else if (res && typeof res === "object" && ("ok" in res || "engine" in res || "tables" in res)) {
    return res;
  } else {
    rawText = JSON.stringify(res);
  }

  const parsed = tryParseNestedJson(rawText);

  if (parsed && typeof parsed === "object") {
    if (parsed.success === false) {
      const detail = parsed.error || parsed.stderr || parsed.result || "Elixir query failed";
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    if ("result" in parsed) {
      let inner = parsed.result;
      if (typeof inner === "string") {
        const decoded = tryParseNestedJson(inner);
        if (decoded !== null && typeof decoded === "object") {
          inner = decoded;
        }
      }
      if (res?.isError) {
        const msg =
          typeof inner === "string"
            ? inner
            : inner?.error || rawText || "Elixir query failed";
        throw new Error(String(msg));
      }
      return inner;
    }
    if (res?.isError && parsed.ok !== false) {
      throw new Error(parsed.error || rawText || "Elixir query failed");
    }
    return parsed;
  }

  if (res?.isError) {
    throw new Error(rawText || "Elixir query failed");
  }

  throw new Error(`Failed to parse JSON from Tidewave output (${String(rawText).slice(0, 240)})`);
}

// ---- Elixir Query Builders (SQLite + PostgreSQL 17) ------------------------

const ELIXIR_PRELUDE = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end

quote_ident = fn name ->
  "\\"" <> String.replace(to_string(name), "\\"", "\\"\\"") <> "\\""
end

find_repo = fn ->
  case Application.get_env(:demo, :ecto_repos, []) do
    [r | _] ->
      r
    _ ->
      if Code.ensure_loaded?(Demo.Repo) do
        Demo.Repo
      else
        Enum.find_value(Application.loaded_applications(), fn {app, _, _} ->
          case Application.get_env(app, :ecto_repos, []) do
            [r | _] -> r
            _ -> nil
          end
        end)
      end
  end
end

detect_engine = fn repo ->
  adapter =
    try do
      repo.__adapter__()
    rescue
      _ -> nil
    end
  case adapter do
    Ecto.Adapters.Postgres -> "postgres"
    Ecto.Adapters.SQLite3 -> "sqlite"
    other ->
      if String.contains?(inspect(other), "Postgres"), do: "postgres", else: "sqlite"
  end
end

db_info = fn repo, engine ->
  cfg =
    try do
      repo.config()
    rescue
      _ -> []
    end
  raw_db = Keyword.get(cfg, :database)
  label =
    cond do
      is_binary(raw_db) and raw_db != "" and engine == "sqlite" -> Path.basename(raw_db)
      is_binary(raw_db) and raw_db != "" -> raw_db
      true -> inspect(repo)
    end
  sqlite_missing =
    engine == "sqlite" and is_binary(raw_db) and raw_db != "" and raw_db != ":memory:" and
      not File.exists?(raw_db)
  {label, sqlite_missing}
end

norm = fn self, v ->
  cond do
    is_nil(v) or is_boolean(v) or is_integer(v) or is_float(v) ->
      v
    is_binary(v) ->
      if String.valid?(v) do
        if byte_size(v) > 16_384 do
          String.slice(v, 0, 8_192) <> "… [truncated, " <> Integer.to_string(byte_size(v)) <> " bytes]"
        else
          v
        end
      else
        preview_len = min(byte_size(v), 64)
        %{
          "__dbv_blob" => true,
          "bytes" => byte_size(v),
          "hex" => Base.encode16(binary_part(v, 0, preview_len), case: :lower),
          "truncated" => byte_size(v) > 64
        }
      end
    is_atom(v) ->
      Atom.to_string(v)
    is_struct(v) ->
      if String.Chars.impl_for(v) != nil do
        to_string(v)
      else
        inspect(v, limit: 50, printable_limit: 512)
      end
    is_map(v) ->
      Map.new(v, fn {k, val} ->
        key =
          cond do
            is_binary(k) and String.valid?(k) -> k
            is_atom(k) -> Atom.to_string(k)
            is_integer(k) -> Integer.to_string(k)
            true -> inspect(k, limit: 20, printable_limit: 128)
          end
        {key, self.(self, val)}
      end)
    is_list(v) ->
      try do
        Enum.map(v, fn elem -> self.(self, elem) end)
      rescue
        _ -> inspect(v, limit: 50, printable_limit: 512)
      end
    true ->
      inspect(v, limit: 50, printable_limit: 512)
  end
end

format_err = fn err ->
  if is_exception(err), do: Exception.message(err), else: inspect(err)
end
`;

function buildOverviewElixir() {
  return `
${ELIXIR_PRELUDE}
t0 = System.monotonic_time(:millisecond)
repo = find_repo.()

payload =
  if is_nil(repo) do
    %{ok: false, engine: "sqlite", dbLabel: "No Repo", tables: [], notInitialized: true, error: "No Ecto repo configured", ms: 0}
  else
    engine = detect_engine.(repo)
    {db_label, sqlite_missing} = db_info.(repo, engine)
    cond do
      sqlite_missing ->
        %{ok: false, engine: engine, dbLabel: db_label, tables: [], notInitialized: true, error: "Database file does not exist", ms: System.monotonic_time(:millisecond) - t0}
      is_nil(Process.whereis(repo)) ->
        %{ok: false, engine: engine, dbLabel: db_label, tables: [], notInitialized: true, error: "Database repo is not started", ms: System.monotonic_time(:millisecond) - t0}
      true ->
        try do
          list_sql =
            if engine == "postgres" do
              "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name"
            else
              "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            end
          case Ecto.Adapters.SQL.query(repo, list_sql, []) do
            {:ok, %{rows: rows}} ->
              tables =
                Enum.map(rows || [], fn [tname | _] ->
                  name_str = to_string(tname)
                  cnt_sql =
                    if engine == "postgres" do
                      "SELECT COUNT(*) FROM \\"public\\"." <> quote_ident.(name_str)
                    else
                      "SELECT COUNT(*) FROM " <> quote_ident.(name_str)
                    end
                  row_count =
                    case Ecto.Adapters.SQL.query(repo, cnt_sql, []) do
                      {:ok, %{rows: [[n | _] | _]}} when is_integer(n) -> n
                      {:ok, %{rows: [[n | _] | _]}} ->
                        case Integer.parse(to_string(n)) do
                          {i, _} -> i
                          _ -> 0
                        end
                      _ -> 0
                    end
                  %{name: name_str, rows: row_count}
                end)
              %{ok: true, engine: engine, dbLabel: db_label, tables: tables, ms: System.monotonic_time(:millisecond) - t0}
            {:error, err} ->
              msg = format_err.(err)
              not_init = String.contains?(msg, "does not exist") or String.contains?(msg, "no such") or String.contains?(msg, "connection") or String.contains?(msg, "refused")
              %{ok: false, engine: engine, dbLabel: db_label, tables: [], notInitialized: not_init, error: msg, ms: System.monotonic_time(:millisecond) - t0}
          end
        rescue
          e ->
            msg = format_err.(e)
            not_init = String.contains?(msg, "does not exist") or String.contains?(msg, "connection") or String.contains?(msg, "refused") or String.contains?(msg, "not started")
            %{ok: false, engine: engine, dbLabel: db_label, tables: [], notInitialized: not_init, error: msg, ms: System.monotonic_time(:millisecond) - t0}
        catch
          kind, reason ->
            %{ok: false, engine: engine, dbLabel: db_label, tables: [], notInitialized: true, error: inspect({kind, reason}), ms: System.monotonic_time(:millisecond) - t0}
        end
    end
  end

encode_json.(payload)
`;
}

function buildTableDataElixir(tableName, { page = 0, pageSize = DEFAULT_PAGE_SIZE, sortCol = null, sortDir = "asc" } = {}) {
  // Validate identifiers on JS side BEFORE generating Elixir code
  quoteSqlIdent(tableName, "sqlite");
  const parsedPage = Number(page);
  const safePage = Number.isFinite(parsedPage) ? Math.max(0, Math.floor(parsedPage)) : 0;
  const parsedPageSize = Number(pageSize);
  const safePageSize = Number.isFinite(parsedPageSize)
    ? Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(parsedPageSize)))
    : DEFAULT_PAGE_SIZE;
  const safeSortDir = String(sortDir || "asc").toLowerCase() === "desc" ? "DESC" : "ASC";
  let sortColLiteral = "nil";
  if (typeof sortCol === "string" && sortCol.length > 0) {
    quoteSqlIdent(sortCol, "sqlite");
    sortColLiteral = escapeElixirString(sortCol);
  }
  const tableLiteral = escapeElixirString(tableName);

  return `
${ELIXIR_PRELUDE}
t0 = System.monotonic_time(:millisecond)
table_name = ${tableLiteral}
page = ${safePage}
page_size = ${safePageSize}
sort_col = ${sortColLiteral}
sort_dir = ${escapeElixirString(safeSortDir)}
repo = find_repo.()

payload =
  if is_nil(repo) or is_nil(Process.whereis(repo)) do
    %{ok: false, columns: [], columnTypes: [], rows: [], totalRows: 0, page: page, pageSize: page_size, ms: 0, error: "Database repo is not started"}
  else
    engine = detect_engine.(repo)
    {_db_label, sqlite_missing} = db_info.(repo, engine)
    if sqlite_missing do
      %{ok: false, columns: [], columnTypes: [], rows: [], totalRows: 0, page: page, pageSize: page_size, ms: 0, notInitialized: true, error: "Database file does not exist"}
    else
      try do
        q_table = quote_ident.(table_name)
        from_target = if engine == "postgres", do: "\\"public\\"." <> q_table, else: q_table

        {schema_cols, type_map} =
          if engine == "postgres" do
            case Ecto.Adapters.SQL.query(
                   repo,
                   "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
                   [table_name]
                 ) do
              {:ok, %{rows: cols}} ->
                pairs = Enum.map(cols || [], fn [cn, dt | _] -> {to_string(cn), to_string(dt || "")} end)
                {Enum.map(pairs, &elem(&1, 0)), Map.new(pairs)}
              _ -> {[], %{}}
            end
          else
            case Ecto.Adapters.SQL.query(repo, "PRAGMA table_info(" <> q_table <> ")", []) do
              {:ok, %{rows: cols}} ->
                pairs = Enum.map(cols || [], fn [_cid, cn, dt | _] -> {to_string(cn), to_string(dt || "")} end)
                {Enum.map(pairs, &elem(&1, 0)), Map.new(pairs)}
              _ -> {[], %{}}
            end
          end

        total_rows =
          case Ecto.Adapters.SQL.query(repo, "SELECT COUNT(*) FROM " <> from_target, []) do
            {:ok, %{rows: [[n | _] | _]}} when is_integer(n) -> n
            {:ok, %{rows: [[n | _] | _]}} ->
              case Integer.parse(to_string(n)) do
                {i, _} -> i
                _ -> 0
              end
            {:error, err} -> raise format_err.(err)
            _ -> 0
          end

        order_clause =
          if is_binary(sort_col) and (schema_cols == [] or Enum.member?(schema_cols, sort_col)) do
            dir = if sort_dir == "DESC", do: "DESC", else: "ASC"
            " ORDER BY " <> quote_ident.(sort_col) <> " " <> dir
          else
            ""
          end

        offset = page * page_size
        data_sql =
          if engine == "postgres" do
            "SELECT * FROM " <> from_target <> order_clause <> " LIMIT $1 OFFSET $2"
          else
            "SELECT * FROM " <> from_target <> order_clause <> " LIMIT ? OFFSET ?"
          end

        case Ecto.Adapters.SQL.query(repo, data_sql, [page_size, offset]) do
          {:ok, res} ->
            raw_cols = Enum.map(res.columns || [], &to_string/1)
            cols = if raw_cols != [], do: raw_cols, else: schema_cols
            col_types = Enum.map(cols, fn c -> Map.get(type_map, c, "") end)
            norm_rows = Enum.map(res.rows || [], fn row -> Enum.map(row, &norm.(norm, &1)) end)
            %{
              ok: true,
              table: table_name,
              engine: engine,
              columns: cols,
              columnTypes: col_types,
              rows: norm_rows,
              totalRows: total_rows,
              page: page,
              pageSize: page_size,
              ms: System.monotonic_time(:millisecond) - t0
            }
          {:error, err} ->
            %{
              ok: false,
              table: table_name,
              engine: engine,
              columns: [],
              columnTypes: [],
              rows: [],
              totalRows: 0,
              page: page,
              pageSize: page_size,
              ms: System.monotonic_time(:millisecond) - t0,
              error: format_err.(err)
            }
        end
      rescue
        e ->
          %{ok: false, table: table_name, engine: engine, columns: [], columnTypes: [], rows: [], totalRows: 0, page: page, pageSize: page_size, ms: System.monotonic_time(:millisecond) - t0, error: format_err.(e)}
      catch
        kind, reason ->
          %{ok: false, table: table_name, engine: engine, columns: [], columnTypes: [], rows: [], totalRows: 0, page: page, pageSize: page_size, ms: System.monotonic_time(:millisecond) - t0, error: inspect({kind, reason})}
      end
    end
  end

encode_json.(payload)
`;
}

function buildTableSchemaElixir(tableName) {
  quoteSqlIdent(tableName, "sqlite");
  const tableLiteral = escapeElixirString(tableName);

  return `
${ELIXIR_PRELUDE}
t0 = System.monotonic_time(:millisecond)
table_name = ${tableLiteral}
repo = find_repo.()

payload =
  if is_nil(repo) or is_nil(Process.whereis(repo)) do
    %{ok: false, columns: [], createSql: nil, ms: 0, error: "Database repo is not started"}
  else
    engine = detect_engine.(repo)
    {_db_label, sqlite_missing} = db_info.(repo, engine)
    if sqlite_missing do
      %{ok: false, columns: [], createSql: nil, ms: 0, notInitialized: true, error: "Database file does not exist"}
    else
      try do
        q_table = quote_ident.(table_name)
        if engine == "postgres" do
          cols_res =
            Ecto.Adapters.SQL.query(
              repo,
              "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
              [table_name]
            )
          pk_set =
            case Ecto.Adapters.SQL.query(
                   repo,
                   "SELECT kcu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = 'public' AND tc.table_name = $1",
                   [table_name]
                 ) do
              {:ok, %{rows: pk_rows}} -> MapSet.new(pk_rows || [], fn [c | _] -> to_string(c) end)
              _ -> MapSet.new()
            end
          case cols_res do
            {:ok, %{rows: rows}} ->
              columns =
                Enum.map(rows || [], fn [cname, dtype, is_null, dflt | _] ->
                  name_s = to_string(cname)
                  %{
                    name: name_s,
                    type: to_string(dtype || ""),
                    nullable: String.upcase(to_string(is_null || "YES")) == "YES",
                    pk: MapSet.member?(pk_set, name_s),
                    defaultVal: if(is_nil(dflt), do: nil, else: to_string(dflt))
                  }
                end)
              cols_ddl =
                Enum.map(columns, fn c ->
                  parts = [
                    "  " <> quote_ident.(c.name),
                    c.type,
                    if(c.nullable, do: nil, else: "NOT NULL"),
                    if(c.defaultVal != nil, do: "DEFAULT " <> c.defaultVal, else: nil)
                  ]
                  parts |> Enum.reject(&is_nil/1) |> Enum.join(" ")
                end)
              pk_cols = columns |> Enum.filter(& &1.pk) |> Enum.map(&quote_ident.(&1.name))
              ddl_lines =
                if pk_cols != [] do
                  cols_ddl ++ ["  PRIMARY KEY (" <> Enum.join(pk_cols, ", ") <> ")"]
                else
                  cols_ddl
                end
              create_sql =
                if columns != [] do
                  "CREATE TABLE \\"public\\"." <> q_table <> " (\\n" <> Enum.join(ddl_lines, ",\\n") <> "\\n);"
                else
                  nil
                end
              %{ok: true, table: table_name, engine: engine, columns: columns, createSql: create_sql, ms: System.monotonic_time(:millisecond) - t0}
            {:error, err} ->
              %{ok: false, table: table_name, engine: engine, columns: [], createSql: nil, ms: System.monotonic_time(:millisecond) - t0, error: format_err.(err)}
          end
        else
          case Ecto.Adapters.SQL.query(repo, "PRAGMA table_info(" <> q_table <> ")", []) do
            {:ok, %{rows: rows}} ->
              columns =
                Enum.map(rows || [], fn [_cid, cname, dtype, notnull, dflt, pk | _] ->
                  %{
                    name: to_string(cname),
                    type: to_string(dtype || ""),
                    nullable: notnull == 0 or notnull == false or is_nil(notnull),
                    pk: pk != 0 and pk != false and not is_nil(pk),
                    defaultVal: if(is_nil(dflt), do: nil, else: to_string(dflt))
                  }
                end)
              create_sql =
                case Ecto.Adapters.SQL.query(repo, "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", [table_name]) do
                  {:ok, %{rows: [[ddl | _] | _]}} when is_binary(ddl) -> ddl
                  _ -> nil
                end
              %{ok: true, table: table_name, engine: engine, columns: columns, createSql: create_sql, ms: System.monotonic_time(:millisecond) - t0}
            {:error, err} ->
              %{ok: false, table: table_name, engine: engine, columns: [], createSql: nil, ms: System.monotonic_time(:millisecond) - t0, error: format_err.(err)}
          end
        end
      rescue
        e ->
          %{ok: false, table: table_name, engine: engine, columns: [], createSql: nil, ms: System.monotonic_time(:millisecond) - t0, error: format_err.(e)}
      catch
        kind, reason ->
          %{ok: false, table: table_name, engine: engine, columns: [], createSql: nil, ms: System.monotonic_time(:millisecond) - t0, error: inspect({kind, reason})}
      end
    end
  end

encode_json.(payload)
`;
}

function buildRunSqlElixir(sql, maxRows = SQL_ROW_CAP) {
  const parsedCap = Number(maxRows);
  const safeCap = Number.isFinite(parsedCap)
    ? Math.min(500, Math.max(1, Math.floor(parsedCap)))
    : SQL_ROW_CAP;
  const sqlLiteral = escapeElixirString(sql);

  return `
${ELIXIR_PRELUDE}
t0 = System.monotonic_time(:millisecond)
sql = ${sqlLiteral}
row_cap = ${safeCap}
repo = find_repo.()

payload =
  if is_nil(repo) or is_nil(Process.whereis(repo)) do
    %{ok: false, columns: [], rows: [], numRows: 0, truncated: false, ms: 0, error: "Database repo is not started"}
  else
    engine = detect_engine.(repo)
    {_db_label, sqlite_missing} = db_info.(repo, engine)
    if sqlite_missing do
      %{ok: false, columns: [], rows: [], numRows: 0, truncated: false, ms: 0, notInitialized: true, error: "Database file does not exist"}
    else
      try do
        case Ecto.Adapters.SQL.query(repo, sql, []) do
          {:ok, res} ->
            ms = System.monotonic_time(:millisecond) - t0
            all_rows = res.rows || []
            total_returned = length(all_rows)
            truncated = total_returned > row_cap
            capped =
              all_rows
              |> Enum.take(row_cap)
              |> Enum.map(fn row -> Enum.map(row, &norm.(norm, &1)) end)
            num_rows =
              case Map.get(res, :num_rows) do
                n when is_integer(n) -> n
                _ -> total_returned
              end
            %{
              ok: true,
              columns: Enum.map(res.columns || [], &to_string/1),
              rows: capped,
              numRows: num_rows,
              truncated: truncated,
              ms: ms,
              error: nil
            }
          {:error, err} ->
            %{
              ok: false,
              columns: [],
              rows: [],
              numRows: 0,
              truncated: false,
              ms: System.monotonic_time(:millisecond) - t0,
              error: format_err.(err)
            }
        end
      rescue
        e ->
          %{ok: false, columns: [], rows: [], numRows: 0, truncated: false, ms: System.monotonic_time(:millisecond) - t0, error: format_err.(e)}
      catch
        kind, reason ->
          %{ok: false, columns: [], rows: [], numRows: 0, truncated: false, ms: System.monotonic_time(:millisecond) - t0, error: inspect({kind, reason})}
      end
    end
  end

encode_json.(payload)
`;
}

// ---- Internal Tidewave MCP Query Client ------------------------------------

function isSessionResetError(err) {
  if (!err) return false;
  if (err.httpStatus === 400 || err.httpStatus === 404 || err.httpStatus === 410) {
    return true;
  }
  const msg = String(err.message || "").toLowerCase();
  return (
    msg.includes("session") ||
    msg.includes("not initialized") ||
    msg.includes("invalid session") ||
    msg.includes("unknown session")
  );
}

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
  let reqSeq = 1;
  let sessionId = null;
  let initialized = false;
  let initPromise = null;

  function getFetch() {
    const fn = fetchImpl || globalThis.fetch;
    if (typeof fn !== "function") {
      throw new Error("fetch is not available in this environment");
    }
    return fn;
  }

  function resetSession() {
    sessionId = null;
    initialized = false;
    initPromise = null;
  }

  async function rpc(method, params = {}) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (sessionId) {
      headers["Mcp-Session-Id"] = sessionId;
    }

    const doFetch = getFetch();
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let timedOut = false;
    const timeoutId = controller
      ? setTimeout(() => {
          timedOut = true;
          try {
            controller.abort();
          } catch {}
        }, MCP_RPC_TIMEOUT_MS)
      : null;

    try {
      const fetchInit = {
        method: "POST",
        headers,
        redirect: "error",
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: reqSeq++,
          method,
          params,
        }),
      };
      if (controller) {
        fetchInit.signal = controller.signal;
      }
      const res = await doFetch(mcpEndpoint, fetchInit);

      const sid = res.headers?.get?.("mcp-session-id");
      if (sid) sessionId = sid;

      const text = await res.text();
      if (!res.ok) {
        const err = new Error(`Tidewave MCP HTTP ${res.status} (${text.slice(0, 300)})`);
        err.httpStatus = res.status;
        throw err;
      }

      return parseMcpHttpBody(text);
    } catch (err) {
      if (timedOut) {
        throw new Error(
          `Tidewave MCP request timed out after ${Math.round(MCP_RPC_TIMEOUT_MS / 1000)} seconds`
        );
      }
      throw err;
    } finally {
      if (timeoutId !== null) clearTimeout(timeoutId);
    }
  }

  async function ensureSession() {
    if (initialized) return sessionId;
    if (initPromise) return initPromise;

    initPromise = (async () => {
      try {
        await rpc("initialize", {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "phx-page-db-viewer", version: "0.1.0" },
        });
        initialized = true;
        return sessionId;
      } catch (err) {
        sessionId = null;
        initialized = false;
        throw err;
      } finally {
        initPromise = null;
      }
    })();

    return initPromise;
  }

  async function callProjectEval(code) {
    const hadSession = initialized || Boolean(sessionId);
    await ensureSession();

    const invoke = async () => {
      const toolRes = await rpc("tools/call", {
        name: "project_eval",
        arguments: { code, json: true },
      });
      return parseMcpEvalResponse(toolRes);
    };

    try {
      return await invoke();
    } catch (err) {
      if (hadSession && isSessionResetError(err)) {
        onLog?.("[db] Tidewave MCP session reset; re-initializing...");
        resetSession();
        await ensureSession();
        return await invoke();
      }
      throw err;
    }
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
          defaultVal: c?.defaultVal === null || c?.defaultVal === undefined ? null : String(c.defaultVal),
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
    resetSession,
    ensureSession,
    getSessionId: () => sessionId,
  };
}

// ---- Safe DOM & SVG Helpers (Zero HTML String Sinks) -----------------------

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function buildIcon(kind, size = 13) {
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

function defaultSqlForTable(tableName, engine) {
  if (!tableName) return "SELECT 1;";
  const isSimple =
    /^[a-z_][a-z0-9_]*$/.test(tableName) && !RESERVED_SQL_WORDS.has(tableName.toLowerCase());
  const ident = isSimple ? tableName : quoteSqlIdent(tableName, engine || "sqlite");
  return `SELECT * FROM ${ident} LIMIT 50;`;
}

function formatNumber(n) {
  const num = Number(n) || 0;
  return num.toLocaleString("en-US");
}

function renderCellNode(val) {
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

// ---- Main Database Viewer Panel Factory ------------------------------------

/**
 * Mounts the live Database Viewer & SQL Console inside `containerEl`.
 * Returns `{ refresh, setVisible, resetSession, destroy, runQuery, getState }`.
 */
export function createDatabaseViewer(
  containerEl,
  {
    onDownloadDb = null,
    onResetDb = null,
    onDeleteDb = null,
    onLog = null,
    mcpEndpoint = DEFAULT_MCP_ENDPOINT,
    fetchImpl = null,
  } = {}
) {
  if (!containerEl) {
    throw new Error("createDatabaseViewer requires a valid container element");
  }

  const client = createDbMcpClient({ mcpEndpoint, fetchImpl, onLog });

  const state = {
    engine: "sqlite",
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
    // Data view state
    page: 0,
    pageSize: DEFAULT_PAGE_SIZE,
    sortCol: null,
    sortDir: "asc",
    tableData: null,
    tableDataError: null,
    // Schema view state
    tableSchema: null,
    tableSchemaError: null,
    // SQL console state
    sqlText: "",
    sqlDirty: false,
    sqlRunning: false,
    sqlResult: null,
    sqlError: null,
    // Timing
    lastMs: null,
  };

  let destroyed = false;
  let watchTimer = null;
  let overviewSeq = 0;
  let tableSeq = 0;
  let schemaSeq = 0;
  let sqlSeq = 0;
  let lastLoggedState = null;
  let lastDataGridFingerprint = null;

  // ---- Build Static DOM Shell (100% createElement) -------------------------

  const root = el("div", "dbv-root");
  root.dataset.engine = "offline";
  root.dataset.mode = state.mode;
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
  btnDownload.title = typeof onDownloadDb === "function" ? "Download database" : "Download unavailable";
  btnDownload.setAttribute("aria-label", "Download database");
  btnDownload.disabled = typeof onDownloadDb !== "function";
  btnDownload.append(buildIcon("download", 12), el("span", "dbv-action-label", "Download"));

  const btnReset = el("button", "dbv-btn dbv-action-reset");
  btnReset.type = "button";
  btnReset.title = typeof onResetDb === "function" ? "Reset and re-seed database" : "Reset unavailable";
  btnReset.setAttribute("aria-label", "Reset database");
  btnReset.disabled = typeof onResetDb !== "function";
  btnReset.append(buildIcon("reset", 12), el("span", "dbv-action-label", "Reset"));

  const btnDelete = el("button", "dbv-btn dbv-btn-danger dbv-action-delete");
  btnDelete.type = "button";
  btnDelete.title = typeof onDeleteDb === "function" ? "Delete database" : "Delete unavailable";
  btnDelete.setAttribute("aria-label", "Delete database");
  btnDelete.disabled = typeof onDeleteDb !== "function";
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
    btn.setAttribute("aria-selected", key === state.mode ? "true" : "false");
    if (key === state.mode) btn.classList.add("is-active");
    modeButtons[key] = btn;
    modeTabs.append(btn);
  }

  const timingBadge = el("span", "dbv-timing-badge hidden", "");
  mainBarLeft.append(activeTableLabel, modeTabs);
  mainBarRight.append(timingBadge);
  mainBar.append(mainBarLeft, mainBarRight);

  // Content Viewport
  const content = el("div", "dbv-content");

  // --- Data View ---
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

  // --- Schema View ---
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

  // --- SQL Console View ---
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

  function renderSqlTokensInto(targetCodeEl, sqlText, { trailingLinePad = false } = {}) {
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

  let sqlScrollSyncRaf = 0;

  function syncSqlScroll() {
    if (sqlHighlightPre.style) {
      const clientW = Number(sqlInput.clientWidth);
      const offsetW = Number(sqlInput.offsetWidth);
      if (Number.isFinite(clientW) && Number.isFinite(offsetW) && clientW > 0 && offsetW - clientW > 0) {
        sqlHighlightPre.style.width = `${clientW}px`;
      } else if (sqlHighlightPre.style.width !== "") {
        sqlHighlightPre.style.width = "";
      }
    }
    sqlHighlightPre.scrollTop = sqlInput.scrollTop;
    sqlHighlightPre.scrollLeft = sqlInput.scrollLeft;
  }

  function scheduleSqlScrollSync() {
    if (destroyed) return;
    syncSqlScroll();
    if (sqlScrollSyncRaf) return;
    if (typeof globalThis.requestAnimationFrame === "function") {
      sqlScrollSyncRaf = globalThis.requestAnimationFrame(() => {
        sqlScrollSyncRaf = 0;
        if (!destroyed) syncSqlScroll();
      });
    }
  }

  function syncSqlHighlight() {
    renderSqlTokensInto(sqlHighlightCode, sqlInput.value, { trailingLinePad: true });
    scheduleSqlScrollSync();
  }

  function isMobileTouchViewport() {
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

  function ensureSqlEditorVisibleInBody() {
    if (destroyed || state.mode !== "sql") return;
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
  containerEl.replaceChildren(root);

  // ---- Render Helpers ------------------------------------------------------

  function updateTimingBadge(ms) {
    state.lastMs = typeof ms === "number" ? ms : null;
    if (state.lastMs === null) {
      timingBadge.classList.add("hidden");
      timingBadge.textContent = "";
    } else {
      timingBadge.classList.remove("hidden");
      timingBadge.textContent = `${state.lastMs} ms`;
    }
  }

  function renderTopbar() {
    enginePill.classList.remove("dbv-engine-sqlite", "dbv-engine-postgres", "dbv-engine-offline");
    if (state.status === "ready") {
      root.dataset.engine = state.engine;
      if (state.engine === "postgres") {
        enginePill.classList.add("dbv-engine-postgres");
        engineLabel.textContent = "PostgreSQL 17";
      } else {
        enginePill.classList.add("dbv-engine-sqlite");
        engineLabel.textContent = "SQLite";
      }
      dbLabelEl.textContent = state.dbLabel;
      dbLabelEl.title = state.dbLabel;
    } else if (state.status === "not_initialized") {
      root.dataset.engine = state.engine || "offline";
      enginePill.classList.add("dbv-engine-offline");
      engineLabel.textContent = state.engine === "postgres" ? "PostgreSQL 17" : "SQLite";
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
    btnDownload.disabled = disableActions || typeof onDownloadDb !== "function" || state.status !== "ready";
    btnReset.disabled = disableActions || typeof onResetDb !== "function";
    btnDelete.disabled = disableActions || typeof onDeleteDb !== "function" || state.status !== "ready";
  }

  function renderEmptyOrBody() {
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
      btnEmptyReset.classList.toggle("hidden", typeof onResetDb !== "function");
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

  function renderSidebar() {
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
        item.addEventListener("click", () => selectTable(tbl.name, { openDataMode: true }));
        frag.append(item);
      }
    }

    tableListEl.replaceChildren(frag);
  }

  function renderModeChrome() {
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

  function buildDataTable(columns, columnTypes, rows, { sortable = false } = {}) {
    const table = el("table", "dbv-grid");
    const thead = el("thead", "dbv-grid-head");
    const headRow = el("tr", "dbv-tr-head");

    for (let i = 0; i < columns.length; i++) {
      const colName = columns[i];
      const colType = columnTypes?.[i] || "";
      const th = el("th", "dbv-th");
      th.scope = "col";

      if (sortable) {
        const isSorted = state.sortCol === colName;
        if (isSorted) {
          th.classList.add("is-sorted");
          th.setAttribute("aria-sort", state.sortDir === "desc" ? "descending" : "ascending");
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
        const sortGlyph = isSorted ? (state.sortDir === "desc" ? "▼" : "▲") : "";
        thBtn.append(el("span", "dbv-th-sort", sortGlyph));
        thBtn.addEventListener("click", () => toggleSort(colName));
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

  function computeDataGridFingerprint(tableName, data) {
    if (!tableName || !data) return null;
    try {
      return JSON.stringify([
        tableName,
        data.page,
        data.pageSize,
        state.sortCol,
        state.sortDir,
        data.totalRows,
        data.columns,
        data.columnTypes,
        data.rows,
      ]);
    } catch {
      return null;
    }
  }

  function renderDataView({ preserveScroll = false, skipIfUnchanged = false } = {}) {
    if (!state.activeTable) {
      lastDataGridFingerprint = null;
      dataGridWrap.replaceChildren(el("div", "dbv-empty-rows", "Select a table from the sidebar to browse rows."));
      pagerInfo.textContent = "0 of 0";
      pagerPage.textContent = "Page 1 / 1";
      btnPrev.disabled = true;
      btnNext.disabled = true;
      return;
    }

    if (state.tableDataError) {
      lastDataGridFingerprint = null;
      const errBox = el("div", "dbv-inline-error");
      errBox.append(buildIcon("alert", 14), el("span", null, state.tableDataError));
      dataGridWrap.replaceChildren(errBox);
      return;
    }

    const d = state.tableData;
    if (!d) {
      lastDataGridFingerprint = null;
      dataGridWrap.replaceChildren(el("div", "dbv-loading-msg", "Loading rows..."));
      return;
    }

    const nextFingerprint = computeDataGridFingerprint(state.activeTable, d);
    if (skipIfUnchanged && nextFingerprint !== null && nextFingerprint === lastDataGridFingerprint) {
      return;
    }

    const prevTop = preserveScroll ? dataGridWrap.scrollTop : 0;
    const prevLeft = preserveScroll ? dataGridWrap.scrollLeft : 0;

    if (d.columns.length === 0) {
      dataGridWrap.replaceChildren(el("div", "dbv-empty-rows", `No columns found in ${state.activeTable}.`));
    } else if (d.rows.length === 0) {
      const wrap = document.createDocumentFragment();
      wrap.append(buildDataTable(d.columns, d.columnTypes, [], { sortable: true }));
      wrap.append(el("div", "dbv-empty-rows", `0 rows in ${state.activeTable}`));
      dataGridWrap.replaceChildren(wrap);
    } else {
      dataGridWrap.replaceChildren(buildDataTable(d.columns, d.columnTypes, d.rows, { sortable: true }));
    }

    lastDataGridFingerprint = nextFingerprint;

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
  }

  function renderSchemaView() {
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

  function renderSqlView() {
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
      sqlTruncBanner.textContent = `Showing first ${SQL_ROW_CAP} rows of ${formatNumber(r.numRows)} (capped to keep UI responsive).`;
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
      const countText =
        r.truncated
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

  // ---- Data Loading & State Transitions ------------------------------------

  function syncDefaultSqlForActiveTable() {
    if (!state.sqlDirty && state.activeTable) {
      const nextSql = defaultSqlForTable(state.activeTable, state.engine);
      state.sqlText = nextSql;
      sqlInput.value = nextSql;
      syncSqlHighlight();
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

      // Clamp page if rows were deleted externally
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

      const prevStateKey = `${ov.engine}:${ov.dbLabel}`;
      if (lastLoggedState !== prevStateKey) {
        lastLoggedState = prevStateKey;
        onLog?.(
          `[db] Connected to ${ov.engine === "postgres" ? "PostgreSQL 17" : "SQLite"} (${ov.dbLabel || "repo"}, ${ov.tables.length} table${ov.tables.length === 1 ? "" : "s"})`
        );
      }

      state.status = "ready";
      state.statusError = "";
      state.tables = ov.tables;

      // Keep activeTable if it still exists; otherwise pick first app table (preferring non-schema_migrations)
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
      if (state.status === "loading" || !silent) {
        state.status = "offline";
        state.statusError = msg;
        renderTopbar();
        renderEmptyOrBody();
      } else if (state.status !== "ready") {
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
    if (openDataMode) {
      state.mode = "data";
    }
    syncDefaultSqlForActiveTable();
    renderSidebar();
    renderModeChrome();
    if (state.mode === "data") {
      void loadTableData();
    } else if (state.mode === "schema") {
      void loadTableSchema();
    }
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
      if (!sqlInput.value.trim() && state.activeTable) {
        state.sqlDirty = false;
        syncDefaultSqlForActiveTable();
      }
      if (state.sqlResult?.ms !== undefined) {
        updateTimingBadge(state.sqlResult.ms);
      }
      syncSqlHighlight();
      renderSqlView();
      if (!isMobileTouchViewport()) {
        sqlInput.focus();
      }
      scheduleSqlScrollSync();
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
    const sql = typeof overrideSql === "string" ? overrideSql : sqlInput.value;
    if (typeof overrideSql === "string") {
      sqlInput.value = overrideSql;
      state.sqlText = overrideSql;
      state.sqlDirty = true;
      syncSqlHighlight();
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
        // Invalidate cached Data/Schema and refresh table row counts in sidebar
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
      if (resetMcpAfter) {
        client.resetSession();
      }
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

  // ---- Auto-Watch Polling (Pauses When Hidden or Tab Inactive) -------------

  function isEffectivelyVisible() {
    if (destroyed || !state.visible || !root.isConnected) return false;
    if (typeof document !== "undefined" && (document.hidden || document.visibilityState !== "visible")) {
      return false;
    }
    if (typeof root.closest === "function" && root.closest(".hidden, [hidden]")) {
      return false;
    }
    if (typeof globalThis.getComputedStyle === "function") {
      try {
        const cs = globalThis.getComputedStyle(root);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      } catch {}
    }
    return true;
  }

  function hasActiveViewerSelection() {
    if (typeof globalThis.window === "undefined") return false;
    try {
      const sel = globalThis.window.getSelection?.();
      const selectedText = sel?.toString?.();
      if (!selectedText) return false;
      if (typeof root.contains === "function" && sel.anchorNode) {
        return root.contains(sel.anchorNode) || (sel.focusNode ? root.contains(sel.focusNode) : false);
      }
      return true;
    } catch {
      return false;
    }
  }

  function stopAutoWatchTimer() {
    if (watchTimer !== null) {
      clearInterval(watchTimer);
      watchTimer = null;
    }
  }

  function syncAutoWatchTimer() {
    stopAutoWatchTimer();
    if (destroyed || !state.autoWatch || !state.visible) return;
    watchTimer = setInterval(() => {
      if (
        (typeof document !== "undefined" && document.hidden) ||
        !isEffectivelyVisible() ||
        hasActiveViewerSelection() ||
        state.busyOverview ||
        state.busyAction ||
        state.sqlRunning
      ) {
        return;
      }
      // In SQL mode, silently refresh table counts without clobbering SQL editor/results
      const loadActive = state.mode === "data" || state.mode === "schema";
      void refreshOverview({ silent: true, loadActiveView: loadActive });
    }, AUTO_WATCH_INTERVAL_MS);
  }

  function handleDocVisibilityChange() {
    if (destroyed) return;
    if (document.visibilityState === "visible" && state.autoWatch && isEffectivelyVisible()) {
      void refreshOverview({
        silent: true,
        loadActiveView: state.mode === "data" || state.mode === "schema",
      });
    }
  }

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", handleDocVisibilityChange);
  }

  // ---- Wire Event Listeners ------------------------------------------------

  btnSidebar.addEventListener("click", () => {
    state.sidebarOpen = !state.sidebarOpen;
    root.dataset.sidebarOpen = state.sidebarOpen ? "true" : "false";
    btnSidebar.setAttribute("aria-pressed", state.sidebarOpen ? "true" : "false");
  });

  btnRefresh.addEventListener("click", () => {
    void refreshOverview({ silent: false, loadActiveView: true });
  });

  btnAuto.addEventListener("click", () => {
    state.autoWatch = !state.autoWatch;
    renderTopbar();
    syncAutoWatchTimer();
  });

  btnDownload.addEventListener("click", () => {
    void runUserAction("Download DB", onDownloadDb);
  });

  btnReset.addEventListener("click", () => {
    void runUserAction("Reset DB", onResetDb, { refreshAfter: true, resetMcpAfter: true });
  });

  btnDelete.addEventListener("click", () => {
    void runUserAction("Delete DB", onDeleteDb, { refreshAfter: true, resetMcpAfter: true });
  });

  btnEmptyReset.addEventListener("click", () => {
    void runUserAction("Reset / Create DB", onResetDb, { refreshAfter: true, resetMcpAfter: true });
  });

  btnEmptyRetry.addEventListener("click", () => {
    client.resetSession();
    void refreshOverview({ silent: false, loadActiveView: true });
  });

  for (const [key, btn] of Object.entries(modeButtons)) {
    btn.addEventListener("click", () => setMode(key));
  }

  btnPrev.addEventListener("click", () => {
    if (state.page > 0) {
      state.page -= 1;
      void loadTableData();
    }
  });

  btnNext.addEventListener("click", () => {
    const d = state.tableData;
    if (!d) return;
    const totalPages = Math.max(1, Math.ceil(d.totalRows / d.pageSize));
    if (state.page < totalPages - 1) {
      state.page += 1;
      void loadTableData();
    }
  });

  btnCopyDdl.addEventListener("click", async () => {
    const ddl = state.tableSchema?.createSql;
    if (!ddl) return;
    try {
      await navigator.clipboard?.writeText(ddl);
      copyDdlText.textContent = "Copied";
      setTimeout(() => {
        if (!destroyed) copyDdlText.textContent = "Copy";
      }, 1500);
    } catch {
      onLog?.("[db] Clipboard copy unavailable");
    }
  });

  sqlInput.addEventListener("input", () => {
    state.sqlText = sqlInput.value;
    state.sqlDirty = true;
    syncSqlHighlight();
  });

  let sqlFocusRaf = 0;

  function handleSqlMobileFocus() {
    if (destroyed || !isMobileTouchViewport()) return;
    ensureSqlEditorVisibleInBody();
    if (typeof globalThis.requestAnimationFrame === "function") {
      if (sqlFocusRaf) {
        if (typeof globalThis.cancelAnimationFrame === "function") {
          globalThis.cancelAnimationFrame(sqlFocusRaf);
        }
        sqlFocusRaf = 0;
      }
      sqlFocusRaf = globalThis.requestAnimationFrame(() => {
        sqlFocusRaf = 0;
        if (!destroyed) ensureSqlEditorVisibleInBody();
      });
    }
  }

  sqlInput.addEventListener("scroll", syncSqlScroll);
  sqlInput.addEventListener("focus", scheduleSqlScrollSync);
  sqlInput.addEventListener("focus", handleSqlMobileFocus);
  sqlInput.addEventListener("blur", scheduleSqlScrollSync);
  sqlInput.addEventListener("keyup", syncSqlScroll);
  sqlInput.addEventListener("click", syncSqlScroll);
  sqlInput.addEventListener("select", syncSqlScroll);
  sqlInput.addEventListener("mouseup", syncSqlScroll);
  sqlInput.addEventListener("touchend", scheduleSqlScrollSync);

  let sqlStageResizeObserver = null;
  if (typeof globalThis.ResizeObserver === "function" && typeof sqlCodeStage.getBoundingClientRect === "function") {
    try {
      sqlStageResizeObserver = new globalThis.ResizeObserver(() => {
        if (!destroyed && state.mode === "sql") {
          scheduleSqlScrollSync();
          if (
            isMobileTouchViewport() &&
            typeof document !== "undefined" &&
            document.activeElement === sqlInput
          ) {
            ensureSqlEditorVisibleInBody();
          }
        }
      });
      sqlStageResizeObserver.observe(sqlCodeStage);
      sqlStageResizeObserver.observe(body);
    } catch {
      sqlStageResizeObserver = null;
    }
  }

  sqlInput.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      void executeSql();
    }
  });

  btnSqlRun.addEventListener("click", () => {
    void executeSql();
  });

  btnSqlClear.addEventListener("click", () => {
    sqlInput.value = "";
    state.sqlText = "";
    state.sqlDirty = true;
    state.sqlResult = null;
    state.sqlError = null;
    syncSqlHighlight();
    renderSqlView();
    sqlInput.focus();
  });

  // Initial render + kick off watch timer
  renderTopbar();
  renderEmptyOrBody();
  renderModeChrome();
  syncAutoWatchTimer();

  // ---- Public Instance API -------------------------------------------------

  return {
    refresh: () => refreshOverview({ silent: false, loadActiveView: true }),

    setVisible(bool) {
      if (destroyed) return;
      const next = Boolean(bool);
      const becameVisible = !state.visible && next;
      state.visible = next;
      syncAutoWatchTimer();
      if (next && state.mode === "sql") {
        scheduleSqlScrollSync();
      }
      if (becameVisible) {
        void refreshOverview({
          silent: state.status === "ready",
          loadActiveView: state.mode === "data" || state.mode === "schema",
        });
      }
    },

    resetSession() {
      client.resetSession();
    },

    runQuery: (sql) => executeSql(sql),

    getState() {
      return {
        engine: state.engine,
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
      stopAutoWatchTimer();
      if (sqlScrollSyncRaf && typeof globalThis.cancelAnimationFrame === "function") {
        globalThis.cancelAnimationFrame(sqlScrollSyncRaf);
        sqlScrollSyncRaf = 0;
      }
      if (sqlFocusRaf) {
        if (typeof globalThis.cancelAnimationFrame === "function") {
          globalThis.cancelAnimationFrame(sqlFocusRaf);
        }
        sqlFocusRaf = 0;
      }
      sqlInput.removeEventListener?.("focus", handleSqlMobileFocus);
      if (sqlStageResizeObserver) {
        try {
          sqlStageResizeObserver.disconnect();
        } catch {}
        sqlStageResizeObserver = null;
      }
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleDocVisibilityChange);
      }
      client.resetSession();
      containerEl.replaceChildren();
    },
  };
}
