// Pure SQL identifier quoting, Elixir string escaping, cell value formatting,
// statement mutation detection, and single-pass SQLite / PostgreSQL 17 lexer.

const MAX_IDENT_LEN = 128;
const MAX_CELL_DISPLAY_CHARS = 120;
const MAX_TOOLTIP_CHARS = 4000;
const MAX_SQL_HIGHLIGHT_CHARS = 65536;

export const RESERVED_SQL_WORDS = new Set([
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

/**
 * Single-pass linear-time SQL lexer supporting SQLite and PostgreSQL 17 syntax.
 * Returns an array of `{ type, value }` tokens whose concatenated values equal `sql`.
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

    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      let j = i + 1;
      while (j < len && (sql[j] === " " || sql[j] === "\t" || sql[j] === "\n" || sql[j] === "\r")) {
        j += 1;
      }
      push("plain", sql.slice(i, j));
      i = j;
      continue;
    }

    if (ch === "-" && next === "-") {
      let j = i + 2;
      while (j < len && sql[j] !== "\n") j += 1;
      push("comment", sql.slice(i, j));
      i = j;
      continue;
    }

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

    if (ch === "?") {
      push("param", "?");
      i += 1;
      continue;
    }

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

    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(sql[j])) j += 1;
      const word = sql.slice(i, j);
      const upper = word.toUpperCase();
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

export function defaultSqlForTable(tableName, engine) {
  if (!tableName) return "SELECT 1;";
  const isSimple =
    /^[a-z_][a-z0-9_]*$/.test(tableName) && !RESERVED_SQL_WORDS.has(tableName.toLowerCase());
  const ident = isSimple ? tableName : quoteSqlIdent(tableName, engine || "sqlite");
  return `SELECT * FROM ${ident} LIMIT 50;`;
}
