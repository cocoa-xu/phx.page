// Lightweight Tidewave MCP `project_eval` client, live Demo.Repo pause/resume/
// checkpoint controls, and BEAM CSPRNG + secret_key_base rotation.

import {
  isMcpSessionResetError,
  parseMcpEvalResponse,
  parseMcpHttpBody,
} from "../shared/tidewave_mcp.js";
import {
  MCP_REQUEST_TIMEOUT_MS,
  escapeElixirString,
  shQuote,
  validatePostgresDbName,
} from "./validators.js";

const DEFAULT_SNAPSHOT_SECRET_KEY_BASE =
  "phx_browser_poc_dev_secret_key_base_0123456789abcdef0123456789abcdef";
export const SAFE_SESSION_SECRET_RE = /^[A-Za-z0-9_-]{64,256}$/;
export const SAFE_ENTROPY_B64_RE = /^[A-Za-z0-9+/=]{32,256}$/;

export function parseMcpEvalResultLite(toolRes) {
  if (toolRes === null || toolRes === undefined) return null;
  try {
    return parseMcpEvalResponse(toolRes);
  } catch (err) {
    return { ok: false, error: err?.message || "Elixir execution failed" };
  }
}

export function createTidewaveMcp(ctx) {
  let mcpReqSeq = 1;
  let mcpSessionId = null;
  let mcpInitialized = false;

  function resetMcpSession() {
    mcpSessionId = null;
    mcpInitialized = false;
  }

  async function postMcpRpc(method, params = {}, { timeoutMs = MCP_REQUEST_TIMEOUT_MS } = {}) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (mcpSessionId) {
      headers["Mcp-Session-Id"] = mcpSessionId;
    }

    const ac = typeof AbortController === "function" ? new AbortController() : null;
    let timer = null;
    if (ac && timeoutMs > 0) {
      timer = setTimeout(() => ac.abort(), timeoutMs);
      timer.unref?.();
    }

    const init = {
      method: "POST",
      headers,
      redirect: "error",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: mcpReqSeq++,
        method,
        params,
      }),
      ...(ac ? { signal: ac.signal } : {}),
    };

    try {
      ctx.assertNotDisposed("postMcpRpc");
      let res = null;
      if (typeof ctx.fetchImpl === "function") {
        res = await ctx.fetchImpl(ctx.mcpEndpoint, init);
      } else if (typeof ctx.fetchInVm === "function") {
        res = await ctx.runFetchInVm("http://127.0.0.1:4000/tidewave/mcp", init, "postMcpRpc");
      } else if (
        typeof globalThis.fetch === "function" &&
        typeof globalThis.location?.origin === "string" &&
        globalThis.location.origin !== "null"
      ) {
        res = await globalThis.fetch(ctx.mcpEndpoint, init);
      } else {
        return { unavailable: true };
      }

      ctx.assertNotDisposed("postMcpRpc");
      if (!res) return { unavailable: true };
      const sid = res.headers?.get?.("mcp-session-id");
      if (sid) mcpSessionId = sid;

      const text = typeof res.text === "function" ? await res.text() : "";
      ctx.assertNotDisposed("postMcpRpc");
      if (!res.ok) {
        const err = new Error(`Tidewave MCP HTTP ${res.status}`);
        err.httpStatus = res.status;
        throw err;
      }
      return { unavailable: false, result: parseMcpHttpBody(text) };
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async function evalViaTidewave(code, { timeoutMs = MCP_REQUEST_TIMEOUT_MS } = {}) {
    const runOnce = async () => {
      if (!mcpInitialized) {
        const initRes = await postMcpRpc(
          "initialize",
          {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "phx-page-workspace-db", version: "0.1.0" },
          },
          { timeoutMs }
        );
        if (initRes.unavailable) return { ok: false, unavailable: true };
        mcpInitialized = true;
      }
      const callRes = await postMcpRpc(
        "tools/call",
        {
          name: "project_eval",
          arguments: { code, json: true },
        },
        { timeoutMs }
      );
      if (callRes.unavailable) return { ok: false, unavailable: true };
      const parsed = parseMcpEvalResultLite(callRes.result);
      if (parsed && typeof parsed === "object") {
        return parsed;
      }
      return { ok: false, error: "Unparseable Tidewave project_eval response" };
    };

    const hadSession = mcpInitialized || Boolean(mcpSessionId);
    try {
      return await runOnce();
    } catch (err) {
      if (hadSession && isMcpSessionResetError(err)) {
        resetMcpSession();
        try {
          return await runOnce();
        } catch (retryErr) {
          resetMcpSession();
          return { ok: false, error: retryErr?.message || String(retryErr) };
        }
      }
      resetMcpSession();
      return { ok: false, error: err?.message || String(err) };
    }
  }

  async function pauseDemoRepo() {
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
payload =
  if is_nil(Process.whereis(Demo.Supervisor)) do
    %{ok: false, reason: "no_supervisor"}
  else
    if Code.ensure_loaded?(Demo.Repo) and not is_nil(Process.whereis(Demo.Repo)) do
      adapter = try do Demo.Repo.__adapter__() rescue _ -> nil end
      if adapter == Ecto.Adapters.SQLite3 do
        try do
          Ecto.Adapters.SQL.query(Demo.Repo, "PRAGMA wal_checkpoint(TRUNCATE)", [])
        rescue
          _ -> :ok
        catch
          _, _ -> :ok
        end
      end
    end
    case Supervisor.terminate_child(Demo.Supervisor, Demo.Repo) do
      :ok -> %{ok: true, status: "terminated"}
      {:error, reason} -> %{ok: false, reason: inspect(reason)}
    end
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function resumeDemoRepo(sqlitePath = null) {
    const hasPath = typeof sqlitePath === "string" && sqlitePath.length > 0;
    const pathLiteral = hasPath ? escapeElixirString(sqlitePath) : "nil";
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
sqlite_path = ${pathLiteral}
payload =
  if is_nil(Process.whereis(Demo.Supervisor)) do
    %{ok: false, reason: "no_supervisor"}
  else
    if is_binary(sqlite_path) and sqlite_path != "" do
      cfg = Application.get_env(:demo, Demo.Repo, [])
      Application.put_env(:demo, Demo.Repo, Keyword.put(cfg, :database, sqlite_path))
    end
    case Supervisor.restart_child(Demo.Supervisor, Demo.Repo) do
      {:ok, _pid} -> %{ok: true, status: "restarted", database: sqlite_path}
      {:ok, _pid, _info} -> %{ok: true, status: "restarted", database: sqlite_path}
      {:error, :running} ->
        _ = Supervisor.terminate_child(Demo.Supervisor, Demo.Repo)
        case Supervisor.restart_child(Demo.Supervisor, Demo.Repo) do
          {:ok, _pid} -> %{ok: true, status: "restarted", database: sqlite_path}
          {:ok, _pid, _info} -> %{ok: true, status: "restarted", database: sqlite_path}
          other -> %{ok: false, reason: inspect(other)}
        end
      other -> %{ok: false, reason: inspect(other)}
    end
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function resumeDemoRepoPg(dbName, opts = {}) {
    const safeDb = validatePostgresDbName(dbName);
    const host = opts?.host === "127.0.0.1" ? "127.0.0.1" : "127.0.0.1";
    const port = Number(opts?.port) === 15432 ? 15432 : 5432;
    const runMigrations = opts?.runMigrations !== false;
    const slot = typeof opts?.slot === "string" ? opts.slot : null;
    const pgUrl = `postgres://postgres:postgres@${host}:${port}/${safeDb}`;
    const urlLiteral = escapeElixirString(pgUrl);
    const dbLiteral = escapeElixirString(safeDb);
    const slotExpr = slot === null ? "nil" : escapeElixirString(slot);
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
pg_url = ${urlLiteral}
pg_db = ${dbLiteral}
pg_port = "${port}"
cluster_slot = ${slotExpr}
payload =
  (fn ->
    otp_app = try do Mix.Project.config()[:app] rescue _ -> :demo end || :demo
    repos = Application.get_env(otp_app, :ecto_repos, [Demo.Repo])
    repo_mod = List.first(repos) || Demo.Repo
    sup_mod =
      [Module.concat([Macro.camelize(to_string(otp_app)), "Supervisor"]), Demo.Supervisor]
      |> Enum.find(&(not is_nil(Process.whereis(&1))))
    if is_nil(sup_mod) or not Code.ensure_loaded?(repo_mod) do
      %{ok: false, reason: "no_supervisor"}
    else
      adapter = try do repo_mod.__adapter__() rescue _ -> nil end
      if adapter != Ecto.Adapters.Postgres do
        %{ok: false, reason: "wrong_adapter"}
      else
        System.put_env("DATABASE_URL", pg_url)
        System.put_env("PGHOST", "127.0.0.1")
        System.put_env("PGPORT", pg_port)
        System.put_env("PGDATABASE", pg_db)
        System.put_env("PHX_PG_DATABASE", pg_db)
        System.put_env("POSTGRES_HOST", "127.0.0.1")
        System.put_env("POSTGRES_PORT", pg_port)
        System.put_env("POSTGRES_DB", pg_db)
        cond do
          is_binary(cluster_slot) and cluster_slot != "" -> System.put_env("PHX_CLUSTER_SLOT", cluster_slot)
          cluster_slot == "" -> System.delete_env("PHX_CLUSTER_SLOT")
          true -> :ok
        end
        cfg = Application.get_env(otp_app, repo_mod, [])
        next_cfg =
          cfg
          |> Keyword.delete(:database)
          |> Keyword.delete(:hostname)
          |> Keyword.delete(:port)
          |> Keyword.delete(:username)
          |> Keyword.delete(:password)
          |> Keyword.put(:url, pg_url)
        Application.put_env(otp_app, repo_mod, next_cfg)
        _ = Supervisor.terminate_child(sup_mod, repo_mod)
        run_migs = fn ->
          ${
            runMigrations
              ? `migrations_dir = Path.join(to_string(:code.priv_dir(otp_app)), "repo/migrations")
          if File.dir?(migrations_dir) do
            try do Ecto.Migrator.run(repo_mod, migrations_dir, :up, all: true) rescue _ -> :ok end
          end`
              : ":ok"
          }
        end
        after_start = fn ->
          ${
            port === 15432
              ? `ping = fn self, left ->
            case (try do Ecto.Adapters.SQL.query(repo_mod, "SELECT 1", []) rescue e -> {:error, e} end) do
              {:ok, _} -> run_migs.(); %{ok: true, status: "restarted", url: pg_url}
              {:error, _} when left > 1 -> Process.sleep(150); self.(self, left - 1)
              {:error, err} -> %{ok: false, reason: inspect(err)}
            end
          end
          ping.(ping, 4)`
              : `run_migs.()
          %{ok: true, status: "restarted", url: pg_url}`
          }
        end
        case Supervisor.restart_child(sup_mod, repo_mod) do
          {:ok, _pid} -> after_start.()
          {:ok, _pid, _info} -> after_start.()
          {:error, reason} -> %{ok: false, reason: inspect(reason)}
        end
      end
    end
  end).()
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function checkpointSqliteViaRepo() {
    const code = `
encode_json = fn data ->
  cond do
    Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) -> JSON.encode!(data)
    Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode!, 1) -> Jason.encode!(data)
    true -> raise "No JSON encoder available"
  end
end
payload =
  if Code.ensure_loaded?(Demo.Repo) and not is_nil(Process.whereis(Demo.Repo)) do
    adapter = try do Demo.Repo.__adapter__() rescue _ -> nil end
    if adapter == Ecto.Adapters.SQLite3 do
      case Ecto.Adapters.SQL.query(Demo.Repo, "PRAGMA wal_checkpoint(TRUNCATE)", []) do
        {:ok, _} -> %{ok: true}
        {:error, err} -> %{ok: false, reason: inspect(err)}
      end
    else
      %{ok: false, reason: "not_sqlite"}
    end
  else
    %{ok: false, reason: "repo_not_running"}
  end
encode_json.(payload)
`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok), ...res };
  }

  async function rotateBeamEntropyAndSecret({ secretKeyBase = "", seedWords = null } = {}) {
    const effectiveSecret =
      typeof secretKeyBase === "string" && SAFE_SESSION_SECRET_RE.test(secretKeyBase)
        ? secretKeyBase
        : ctx.state.activeSessionSecretKeyBase;
    let w = null;
    if (
      Array.isArray(seedWords) &&
      seedWords.length === 3 &&
      seedWords.every((n) => Number.isInteger(n) && n >= 1 && n <= 0x7fffffff)
    ) {
      w = seedWords;
    } else if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      const u32 = new Uint32Array(3);
      crypto.getRandomValues(u32);
      w = [
        Math.max(1, u32[0] & 0x7fffffff),
        Math.max(1, u32[1] & 0x7fffffff),
        Math.max(1, u32[2] & 0x7fffffff),
      ];
    } else {
      w = [1, 2, 3];
    }
    const secretExpr = effectiveSecret ? `"${effectiveSecret}"` : "nil";
    const code = `
<<k1::unsigned-32, k2::unsigned-32, k3::unsigned-32, _::binary>> = :crypto.strong_rand_bytes(64)
:rand.seed(:exsss, {Bitwise.bxor(k1, ${w[0]}) + 1, Bitwise.bxor(k2, ${w[1]}) + 1, Bitwise.bxor(k3, ${w[2]}) + 1})
secret = ${secretExpr}
rotated =
  if is_binary(secret) and byte_size(secret) >= 64 do
    cfg = Application.get_env(:demo, DemoWeb.Endpoint, [])
    cur_secret = if is_list(cfg), do: Keyword.get(cfg, :secret_key_base), else: nil
    cond do
      cur_secret == secret ->
        true
      is_list(cfg) and cur_secret in [nil, "${DEFAULT_SNAPSHOT_SECRET_KEY_BASE}"] ->
        new_cfg = Keyword.put(cfg, :secret_key_base, secret)
        Application.put_env(:demo, DemoWeb.Endpoint, new_cfg)
        if Code.ensure_loaded?(DemoWeb.Endpoint) and function_exported?(DemoWeb.Endpoint, :config_change, 2) do
          DemoWeb.Endpoint.config_change([{DemoWeb.Endpoint, new_cfg}], [])
        end
        true
      true ->
        false
    end
  else
    false
  end
~s({"ok":true,"rotated":) <> (if rotated, do: "true", else: "false") <> "}"
`;
    const res = await evalViaTidewave(code, { timeoutMs: 2500 }).catch(() => ({ ok: false }));
    return { ok: Boolean(res?.ok), rotated: Boolean(res?.rotated) };
  }

  async function _reseedSessionEntropyInternal({
    entropyB64 = "",
    secretKeyBase = "",
    seedWords = null,
    skipBeam = false,
  } = {}) {
    ctx.assertNotDisposed("reseedSessionEntropy");
    if (typeof secretKeyBase === "string" && SAFE_SESSION_SECRET_RE.test(secretKeyBase)) {
      ctx.state.activeSessionSecretKeyBase = secretKeyBase;
    }
    let kernelMixed = false;
    if (typeof entropyB64 === "string" && SAFE_ENTROPY_B64_RE.test(entropyB64)) {
      const mixRes = await ctx
        .runExec(
          `if [ -w /dev/urandom ] && printf '%s' ${shQuote(entropyB64)} | base64 -d > /dev/urandom 2>/dev/null; then echo KERNEL_MIXED=1; fi`,
          "reseedSessionEntropy"
        )
        .catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
          return { code: 1, stdout: "" };
        });
      kernelMixed = mixRes?.code === 0 && String(mixRes?.stdout || "").includes("KERNEL_MIXED=1");
    }
    let beamRes = { ok: false, rotated: false };
    if (!skipBeam) {
      beamRes = await rotateBeamEntropyAndSecret({
        secretKeyBase: ctx.state.activeSessionSecretKeyBase,
        seedWords,
      });
    }
    return {
      ok: kernelMixed || beamRes.ok,
      kernelMixed,
      beamReseeded: beamRes.ok,
      secretRotated: beamRes.rotated,
    };
  }

  async function setClusterSlotInBeam(slot = "") {
    const clean = typeof slot === "string" ? slot : "";
    const expr = clean
      ? `System.put_env("PHX_CLUSTER_SLOT", ${escapeElixirString(clean)})`
      : `System.delete_env("PHX_CLUSTER_SLOT")`;
    const code = `${expr}\n"{\\"ok\\":true}"`;
    const res = await evalViaTidewave(code);
    return { ok: Boolean(res?.ok) };
  }

  return {
    resetMcpSession,
    postMcpRpc,
    evalViaTidewave,
    pauseDemoRepo,
    resumeDemoRepo,
    resumeDemoRepoPg,
    setClusterSlotInBeam,
    checkpointSqliteViaRepo,
    rotateBeamEntropyAndSecret,
    _reseedSessionEntropyInternal,
  };
}
