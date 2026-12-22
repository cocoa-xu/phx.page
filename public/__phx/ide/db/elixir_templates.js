// Elixir Ecto query templates for SQLite and PostgreSQL 17 introspection
// executed inside the running Phoenix VM over Tidewave MCP.

import { quoteSqlIdent, escapeElixirString } from "./sql_tokenizer.js";

export const DEFAULT_PAGE_SIZE = 50;
export const MAX_PAGE_SIZE = 200;
export const SQL_ROW_CAP = 200;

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

export function buildOverviewElixir() {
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

export function buildTableDataElixir(
  tableName,
  { page = 0, pageSize = DEFAULT_PAGE_SIZE, sortCol = null, sortDir = "asc" } = {}
) {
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

export function buildTableSchemaElixir(tableName) {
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

export function buildRunSqlElixir(sql, maxRows = SQL_ROW_CAP) {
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
