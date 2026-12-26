// Inline blank Phoenix LiveView template generators (SQLite & PostgreSQL)
// and legacy HomeLive patcher for phx.page.

import {
  ECTO_SQLITE3_DEP_REQ,
  POSTGREX_DEP_REQ,
  buildPostgresDevExsSnippet,
  buildSqliteDevExsSnippet,
} from "../elixir/config_patcher.js";
import { validatePostgresDbName } from "./validators.js";

export function buildBlankMixExs({ dbEngine }) {
  const dbDep =
    dbEngine === "postgres"
      ? `      {:postgrex, "${POSTGREX_DEP_REQ}"},`
      : `      {:ecto_sqlite3, "${ECTO_SQLITE3_DEP_REQ}"},`;

  return `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [
      app: :demo,
      version: "0.1.0",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      consolidate_protocols: Mix.env() != :dev,
      aliases: aliases(),
      deps: deps(),
      listeners: [Phoenix.CodeReloader]
    ]
  end

  def application do
    [
      mod: {Demo.Application, []},
      extra_applications: [:logger, :runtime_tools]
    ]
  end

  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:phoenix_ecto, "~> 4.5"},
      {:ecto_sql, "~> 3.12"},
${dbDep}
      {:phoenix_html, "~> 4.2"},
      {:phoenix_live_reload, "~> 1.5", only: :dev},
      {:phoenix_live_view, "~> 1.2.0"},
      {:bandit, "~> 1.5"},
      {:jason, "~> 1.4"},
      {:live_debugger, "~> 1.0", only: :dev},
      {:tidewave, "~> 0.9", only: :dev},
      {:req_llm, "~> 1.33"}
    ]
  end

  defp aliases do
    [
      setup: ["deps.get", "ecto.setup"],
      "ecto.setup": ["ecto.create", "ecto.migrate"],
      "ecto.reset": ["ecto.drop", "ecto.setup"]
    ]
  end
end
`;
}

export function buildBlankDevExs({ dbEngine, dbName }) {
  const safeDbName = dbEngine === "postgres" ? validatePostgresDbName(dbName) : dbName;
  const repoBlock =
    dbEngine === "postgres"
      ? buildPostgresDevExsSnippet({ otpApp: "demo", repoModule: "Demo.Repo", dbName: safeDbName })
      : buildSqliteDevExsSnippet({ otpApp: "demo", repoModule: "Demo.Repo", defaultDbFile: "demo_dev.db" });

  return `import Config

${repoBlock}

config :demo, DemoWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4000],
  check_origin: false,
  code_reloader: true,
  debug_errors: true,
  secret_key_base:
    System.get_env("PHX_SECRET_KEY_BASE") ||
      "phx_browser_poc_dev_secret_key_base_0123456789abcdef0123456789abcdef",
  watchers: [],
  live_reload: [
    dirs: ["lib", "priv/static"],
    patterns: [
      ~r"priv/static/(?!uploads/).*(js|css|png|jpeg|jpg|gif|svg)$",
      ~r"lib/demo_web/(?:controllers|live|components|router)/?.*\\.(ex|heex)$"
    ]
  ]

config :phoenix, :stacktrace_depth, 20
config :phoenix, :plug_init_mode, :runtime

config :phoenix_live_view,
  debug_heex_annotations: true,
  debug_attributes: true,
  enable_expensive_runtime_checks: true

config :live_debugger,
  ip: {127, 0, 0, 1},
  port: 4007,
  secret_key_base: "live_debugger_browser_poc_secret_key_base_0123456789abcdef0123456789",
  signing_salt: "ld_poc_salt",
  browser_features?: false,
  update_checks?: false,
  api_module: Demo.FastLiveDebuggerModuleAPI,
  tracer_max_heap_size: 0.25,
  trace_handler_max_heap_size: 0.25
`;
}

export function buildBlankRepoEx({ dbEngine }) {
  const adapter =
    dbEngine === "postgres" ? "Ecto.Adapters.Postgres" : "Ecto.Adapters.SQLite3";
  return `defmodule Demo.Repo do
  use Ecto.Repo,
    otp_app: :demo,
    adapter: ${adapter}
end
`;
}

export function buildBlankApplicationEx() {
  return `defmodule Demo.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children = [
      Demo.Repo,
      {Phoenix.PubSub, name: Demo.PubSub},
      DemoWeb.Endpoint
    ]

    opts = [strategy: :one_for_one, name: Demo.Supervisor]
    Supervisor.start_link(children, opts)
  end

  @impl true
  def config_change(changed, _new, removed) do
    DemoWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
`;
}

export function buildBlankRootHeex(projectName) {
  const safeTitle = String(projectName || "phx.page App").replace(/[<>&"{}]/g, "");
  return `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="csrf-token" content={get_csrf_token()} />
    <title>${safeTitle}</title>
    <script src="/assets/tailwind.js"></script>
    <script defer src="/assets/phoenix.min.js"></script>
    <script defer src="/assets/phoenix_live_view.min.js"></script>
    <script defer src="/assets/app.js"></script>
  </head>
  <body class="bg-[#08080b] text-zinc-100 antialiased min-h-screen selection:bg-sky-500/25 selection:text-sky-100">
    {@inner_content}
  </body>
</html>
`;
}

export function buildBlankHomeLiveEx({ dbEngine, projectName } = {}) {
  const safeTitle = String(projectName || "Blank LiveView App").replace(/["\\#{}<>]/g, "");
  void dbEngine;

  return `defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  @impl true
  def mount(_params, _session, socket) do
    {db_label, db_probe_query} =
      case Demo.Repo.__adapter__() do
        Ecto.Adapters.Postgres -> {"PostgreSQL", "SELECT version()"}
        _ -> {"SQLite3", "SELECT sqlite_version()"}
      end

    db_status =
      case Ecto.Adapters.SQL.query(Demo.Repo, db_probe_query, []) do
        {:ok, %{rows: [[ver | _] | _]}} -> String.slice(to_string(ver), 0, 48)
        {:error, reason} -> "Error (" <> inspect(reason) <> ")"
      end

    {:ok,
     socket
     |> assign(:count, 0)
     |> assign(:db_label, db_label)
     |> assign(:db_status, db_status)}
  end

  @impl true
  def handle_event("inc", _params, socket) do
    {:noreply, update(socket, :count, &(&1 + 1))}
  end

  @impl true
  def handle_event("reset", _params, socket) do
    {:noreply, assign(socket, :count, 0)}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <header class="flex items-center justify-between border-b border-white/[0.08] pb-5">
        <div>
          <h1 class="text-2xl font-semibold tracking-tight text-zinc-100">${safeTitle}</h1>
          <p class="mt-1 text-sm text-zinc-400">
            Edit <code class="text-sky-400">lib/demo_web/live/home_live.ex</code> and save to live-reload.
          </p>
        </div>
        <span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
          {@db_label}
        </span>
      </header>

      <section class="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6 space-y-4">
        <div class="flex items-center justify-between">
          <div>
            <div class="text-xs uppercase tracking-wider text-zinc-500">LiveView Counter</div>
            <div class="mt-1 text-3xl font-semibold tabular-nums text-zinc-100">{@count}</div>
          </div>
          <div class="flex items-center gap-2">
            <button
              phx-click="inc"
              class="rounded-lg bg-sky-500 px-4 py-2 text-sm font-medium text-zinc-950 hover:bg-sky-400 transition"
            >
              Increment
            </button>
            <button
              phx-click="reset"
              class="rounded-lg border border-white/[0.1] px-3 py-2 text-sm text-zinc-300 hover:bg-white/[0.05] transition"
            >
              Reset
            </button>
          </div>
        </div>
        <div class="border-t border-white/[0.06] pt-3 text-xs text-zinc-500 font-mono truncate">
          DB {@db_status}
        </div>
      </section>
    </div>
    """
  end
end
`;
}

export function patchLegacyBlankHomeLive(content) {
  if (typeof content !== "string" || !content) {
    return { changed: false, content: content || "" };
  }
  const legacyMountRe =
    /def mount\(_params, _session, socket\) do\r?\n([ \t]+)db_status =\r?\n\1  case Ecto\.Adapters\.SQL\.query\(Demo\.Repo, "(?:SELECT sqlite_version\(\)|SELECT version\(\))", \[\]\) do\r?\n\1    \{:ok, %\{rows: \[\[ver \| _\] \| _\]\}\} -> String\.slice\(to_string\(ver\), 0, 48\)\r?\n\1    \{:error, reason\} -> "Error \(" <> inspect\(reason\) <> "\)"\r?\n\1  end\r?\n\r?\n\1\{:ok,\r?\n\1 socket\r?\n\1 \|> assign\(:count, 0\)\r?\n\1 \|> assign\(:db_label, "(?:SQLite3|PostgreSQL 17|PostgreSQL)"\)\r?\n\1 \|> assign\(:db_status, db_status\)\}\r?\n([ \t]+)end/;

  const match = legacyMountRe.exec(content);
  if (!match) {
    return { changed: false, content };
  }
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const bodyIndent = match[1];
  const endIndent = match[2];
  const replacement = [
    `def mount(_params, _session, socket) do`,
    `${bodyIndent}{db_label, db_probe_query} =`,
    `${bodyIndent}  case Demo.Repo.__adapter__() do`,
    `${bodyIndent}    Ecto.Adapters.Postgres -> {"PostgreSQL", "SELECT version()"}`,
    `${bodyIndent}    _ -> {"SQLite3", "SELECT sqlite_version()"}`,
    `${bodyIndent}  end`,
    ``,
    `${bodyIndent}db_status =`,
    `${bodyIndent}  case Ecto.Adapters.SQL.query(Demo.Repo, db_probe_query, []) do`,
    `${bodyIndent}    {:ok, %{rows: [[ver | _] | _]}} -> String.slice(to_string(ver), 0, 48)`,
    `${bodyIndent}    {:error, reason} -> "Error (" <> inspect(reason) <> ")"`,
    `${bodyIndent}  end`,
    ``,
    `${bodyIndent}{:ok,`,
    `${bodyIndent} socket`,
    `${bodyIndent} |> assign(:count, 0)`,
    `${bodyIndent} |> assign(:db_label, db_label)`,
    `${bodyIndent} |> assign(:db_status, db_status)}`,
    `${endIndent}end`,
  ].join(eol);

  const nextContent =
    content.slice(0, match.index) + replacement + content.slice(match.index + match[0].length);
  return { changed: nextContent !== content, content: nextContent };
}
