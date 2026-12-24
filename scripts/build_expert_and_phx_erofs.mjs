#!/usr/bin/env node
// Build unified phx-poc.erofs containing:
//   1. Patched expert-lsp/expert plain OTP release (include_erts: false, #1060 timeout, no 62d GC, .prebuilt_stamp)
//   2. Pre-warmed Expert engine cache (/opt/phx/expert_cache) with .prebuilt_stamp
//   3. Phoenix 1.8.19 + LiveView 1.2.18 + SQLite + Postgrex + LiveDebugger + Tidewave + ReqLLM app (/opt/phx/app)
//   4. Pre-indexed Expert workspace (/opt/phx/expert_workspace) warmed at exact runtime path /workspace/app
//   5. Bundled inotifywait + libinotifytools + C llm-vsock-relay + phx-server-loop + wrappers (/opt/phx/bin, /opt/phx/lib)
//   6. Clean Obsidian starter templates (/opt/phx/templates/blank-sqlite, /opt/phx/templates/blank-postgres)
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const DIST_DIR = path.join(POC_DIR, "dist");
const CACHE_DIR = path.join(POC_DIR, ".build/cache");
const EXPERT_SRC = path.join(POC_DIR, ".build/expert-src");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");

function b64(text) {
  return Buffer.from(text, "utf8").toString("base64");
}

const PHX_SERVER_LOOP_SH = `#!/bin/sh
# Phoenix dev server supervisor loop matching public/workspace_db.js restart contract:
#   - Tracks supervisor PID in /tmp/phx_supervisor.pid and child PID in /tmp/phx_server.pid
#   - Pauses cleanly (0.2s poll) while /tmp/phx_restarting exists (e.g. mix deps.get && mix compile)
#   - Sources /tmp/phx_env.sh on every iteration when present (PHX_DB_PATH, DATABASE_URL, HEX_*, MIX_*)
#   - Runs mix phx.server (removing /tmp/phx_need_compile) when compile flag exists, else --no-compile

echo $$ > /tmp/phx_supervisor.pid
CHILD_PID=""

cleanup() {
  if [ -n "$CHILD_PID" ]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
  fi
  rm -f /tmp/phx_server.pid /tmp/phx_supervisor.pid
  exit 0
}
trap cleanup TERM INT

while true; do
  if [ -f /tmp/phx_restarting ]; then
    sleep 0.2
    continue
  fi

  export PATH="/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export LD_LIBRARY_PATH="/opt/phx/lib"
  export ELIXIR_ERL_OPTIONS="+fnu +MBas aobf +MHas aobf +MBlmbcs 512 +MHlmbcs 512 +MBsmbcs 128 +MHsmbcs 128"
  export ERL_COMPILER_OPTIONS="\${ERL_COMPILER_OPTIONS:-[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]}"
  export MIX_ENV="dev"
  export ELIXIR_EDITOR="true"
  export HEX_MIRROR="http://127.0.0.1:4098/hex"

  if [ -d /data/mix ] && [ -n "$(ls -A /data/mix 2>/dev/null)" ]; then
    export MIX_HOME="/data/mix"
  else
    export MIX_HOME="/opt/phx/mix_home"
  fi
  if [ -d /data/hex ] && [ -n "$(ls -A /data/hex 2>/dev/null)" ]; then
    export HEX_HOME="/data/hex"
  else
    export HEX_HOME="/opt/phx/hex_home"
  fi

  if [ -r /tmp/phx_env.sh ]; then
    unset PHX_DB_PATH DATABASE_URL PHX_PG_DATABASE
    . /tmp/phx_env.sh
  fi

  cd /workspace/app || {
    sleep 0.5
    continue
  }

  if [ -f /tmp/phx_need_compile ]; then
    rm -f /tmp/phx_need_compile
    mix phx.server &
  else
    mix phx.server --no-compile &
  fi
  CHILD_PID=$!
  echo "$CHILD_PID" > /tmp/phx_server.pid
  wait "$CHILD_PID" || true
  CHILD_PID=""
  rm -f /tmp/phx_server.pid

  if [ ! -f /tmp/phx_restarting ]; then
    sleep 1
  fi
done
`;

const TPL_APPLICATION_EX = `defmodule Demo.Application do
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

const TPL_SQLITE_REPO_EX = `defmodule Demo.Repo do
  use Ecto.Repo,
    otp_app: :demo,
    adapter: Ecto.Adapters.SQLite3
end
`;

const TPL_POSTGRES_REPO_EX = `defmodule Demo.Repo do
  use Ecto.Repo,
    otp_app: :demo,
    adapter: Ecto.Adapters.Postgres
end
`;

const TPL_POSTGRES_DEV_EXS = `import Config

config :demo, Demo.Repo,
  url: System.get_env("DATABASE_URL") || "ecto://postgres:postgres@127.0.0.1:5432/demo_dev",
  pool_size: 5,
  stacktrace: true,
  show_sensitive_data_on_connection_error: true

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

const TPL_POSTGRES_TEST_EXS = `import Config

config :demo, Demo.Repo,
  url: System.get_env("DATABASE_URL") || "ecto://postgres:postgres@127.0.0.1:5432/demo_test",
  pool_size: 5

config :demo, DemoWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base: "phx_browser_poc_test_secret_key_base_0123456789abcdef0123456789abcdef",
  server: false

config :logger, level: :warning

config :phoenix, :plug_init_mode, :runtime
`;

const TPL_SQLITE_ROOT_HEEX = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="csrf-token" content={get_csrf_token()} />
    <title>Phoenix LiveView (SQLite3)</title>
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

const TPL_POSTGRES_ROOT_HEEX = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="csrf-token" content={get_csrf_token()} />
    <title>Phoenix LiveView (PostgreSQL 17)</title>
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

const TPL_SQLITE_HOME_LIVE_EX = `defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  @impl true
  def mount(_params, _session, socket) do
    sqlite_version =
      try do
        case Ecto.Adapters.SQL.query(Demo.Repo, "SELECT sqlite_version()", []) do
          {:ok, %{rows: [[ver | _] | _]}} -> "SQLite " <> to_string(ver)
          {:error, reason} -> "SQLite unavailable (" <> inspect(reason) <> ")"
        end
      rescue
        err -> "SQLite unavailable (" <> Exception.message(err) <> ")"
      end

    {:ok,
     socket
     |> assign(:count, 0)
     |> assign(:sqlite_version, sqlite_version)}
  end

  @impl true
  def handle_event("inc", _params, socket) do
    {:noreply, update(socket, :count, &(&1 + 1))}
  end

  @impl true
  def handle_event("dec", _params, socket) do
    {:noreply, update(socket, :count, &(&1 - 1))}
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
          <h1 class="text-2xl font-semibold tracking-tight text-zinc-100">Phoenix LiveView</h1>
          <p class="mt-1 text-sm text-zinc-400">
            Edit <code class="text-sky-400">lib/demo_web/live/home_live.ex</code> and save to live-reload.
          </p>
        </div>
        <span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
          SQLite3 Ready
        </span>
      </header>

      <section class="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6 space-y-5">
        <div class="flex items-center justify-between gap-4">
          <div>
            <div class="text-xs uppercase tracking-wider text-zinc-500">Live Counter</div>
            <div class="mt-1 text-4xl font-semibold tabular-nums text-zinc-100">{@count}</div>
          </div>
          <div class="flex items-center gap-2">
            <button
              phx-click="dec"
              class="rounded-lg border border-white/[0.1] px-3 py-2 text-sm text-zinc-200 hover:bg-white/[0.06] transition"
            >
              -1
            </button>
            <button
              phx-click="inc"
              class="rounded-lg bg-sky-500 px-4 py-2 text-sm font-medium text-zinc-950 hover:bg-sky-400 transition"
            >
              +1 Increment
            </button>
            <button
              phx-click="reset"
              class="rounded-lg border border-white/[0.1] px-3 py-2 text-sm text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.05] transition"
            >
              Reset
            </button>
          </div>
        </div>

        <div class="border-t border-white/[0.06] pt-3 flex items-center justify-between text-xs text-zinc-500 font-mono">
          <span>Adapter Ecto.Adapters.SQLite3</span>
          <span class="truncate">{@sqlite_version}</span>
        </div>
      </section>
    </div>
    """
  end
end
`;

const TPL_POSTGRES_HOME_LIVE_EX = `defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  @impl true
  def mount(_params, _session, socket) do
    {pg_ok, pg_version} =
      try do
        case Ecto.Adapters.SQL.query(Demo.Repo, "SELECT version()", []) do
          {:ok, %{rows: [[ver | _] | _]}} -> {true, to_string(ver)}
          {:error, reason} -> {false, "Connection error (" <> inspect(reason) <> ")"}
        end
      rescue
        err -> {false, "Connection error (" <> Exception.message(err) <> ")"}
      end

    {:ok,
     socket
     |> assign(:count, 0)
     |> assign(:pg_ok, pg_ok)
     |> assign(:pg_version, pg_version)}
  end

  @impl true
  def handle_event("inc", _params, socket) do
    {:noreply, update(socket, :count, &(&1 + 1))}
  end

  @impl true
  def handle_event("dec", _params, socket) do
    {:noreply, update(socket, :count, &(&1 - 1))}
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
          <h1 class="text-2xl font-semibold tracking-tight text-zinc-100">PostgreSQL 17 Ready</h1>
          <p class="mt-1 text-sm text-zinc-400">
            Edit <code class="text-sky-400">lib/demo_web/live/home_live.ex</code> and save to live-reload.
          </p>
        </div>
        <span class={[
          "inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium",
          if(@pg_ok,
            do: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
            else: "border-amber-500/25 bg-amber-500/10 text-amber-300"
          )
        ]}>
          <span class={[
            "h-1.5 w-1.5 rounded-full",
            if(@pg_ok, do: "bg-emerald-400", else: "bg-amber-400")
          ]}>
          </span>
          {if @pg_ok, do: "PostgreSQL 17", else: "Waiting for PG"}
        </span>
      </header>

      <section class="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6 space-y-5">
        <div class="flex items-center justify-between gap-4">
          <div>
            <div class="text-xs uppercase tracking-wider text-zinc-500">Live Counter</div>
            <div class="mt-1 text-4xl font-semibold tabular-nums text-zinc-100">{@count}</div>
          </div>
          <div class="flex items-center gap-2">
            <button
              phx-click="dec"
              class="rounded-lg border border-white/[0.1] px-3 py-2 text-sm text-zinc-200 hover:bg-white/[0.06] transition"
            >
              -1
            </button>
            <button
              phx-click="inc"
              class="rounded-lg bg-sky-500 px-4 py-2 text-sm font-medium text-zinc-950 hover:bg-sky-400 transition"
            >
              +1 Increment
            </button>
            <button
              phx-click="reset"
              class="rounded-lg border border-white/[0.1] px-3 py-2 text-sm text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.05] transition"
            >
              Reset
            </button>
          </div>
        </div>

        <div class="rounded-lg border border-white/[0.06] bg-black/40 px-3.5 py-2.5 text-xs font-mono text-zinc-300 break-all">
          {@pg_version}
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1 text-xs">
          <div class="rounded-lg border border-white/[0.06] bg-white/[0.015] p-3">
            <div class="font-medium text-zinc-200">Oban Jobs</div>
            <p class="mt-1 text-zinc-400">Add <code class="text-sky-400">:oban</code> for transactional Postgres job queues.</p>
          </div>
          <div class="rounded-lg border border-white/[0.06] bg-white/[0.015] p-3">
            <div class="font-medium text-zinc-200">Native jsonb</div>
            <p class="mt-1 text-zinc-400">Store & index structured maps with GIN indexes and Ecto embeds.</p>
          </div>
          <div class="rounded-lg border border-white/[0.06] bg-white/[0.015] p-3">
            <div class="font-medium text-zinc-200">pgvector</div>
            <p class="mt-1 text-zinc-400">Run <code class="text-sky-400">CREATE EXTENSION vector</code> for embeddings search.</p>
          </div>
        </div>
      </section>
    </div>
    """
  end
end
`;

const TPL_SQLITE_AGENTS_MD = `# AGENTS.md

This project runs Phoenix 1.8.19, Phoenix LiveView 1.2, Ecto SQLite3, LiveDebugger, Tidewave MCP, and ReqLLM.

## Conventions
- Prefer \`~H"""..."""\` HEEx templates with Tailwind v4 utility classes.
- Use \`Demo.Repo\` (\`Ecto.Adapters.SQLite3\`) for local SQLite persistence; generate migrations with \`mix ecto.gen.migration\`.
- Prefer Tidewave MCP tools (\`project_eval\`, \`execute_sql_query\`, \`get_docs\`, \`get_logs\`) and LiveDebugger runtime inspection before guessing runtime state.
`;

const TPL_POSTGRES_AGENTS_MD = `# AGENTS.md

This project runs Phoenix 1.8.19, Phoenix LiveView 1.2, Ecto + Postgrex (PostgreSQL 17), LiveDebugger, Tidewave MCP, and ReqLLM.

## Conventions
- Prefer \`~H"""..."""\` HEEx templates with Tailwind v4 utility classes.
- Use \`Demo.Repo\` (\`Ecto.Adapters.Postgres\`) backed by local PostgreSQL 17 on \`127.0.0.1:5432\` (supports Oban, \`jsonb\`, full-text search, and \`pgvector\`).
- Prefer Tidewave MCP tools (\`project_eval\`, \`execute_sql_query\`, \`get_docs\`, \`get_logs\`) and LiveDebugger runtime inspection before guessing runtime state.
`;

fs.mkdirSync(DIST_DIR, { recursive: true });
fs.mkdirSync(CACHE_DIR, { recursive: true });
const { createKernel, nodeFs } = await import(pathToFileURL(UNKERNEL_NODE).href);

const t0 = performance.now();
console.log("[expert+phx] Booting builder VM (8 vCPU, 2048 MiB)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  disks: [{ kind: "file", path: path.join(DISTRO_DIR, "livemd-runtime.erofs"), readOnly: true }],
  cpus: 8,
  memoryMiB: 2048,
  shm: true,
  net: { kind: "net", backend: { kind: "direct" } },
  mounts: {
    "/mnt/app": nodeFs(path.join(POC_DIR, "app")),
    "/mnt/relay": nodeFs(path.join(POC_DIR, "scripts")),
    "/mnt/expert_src": nodeFs(EXPERT_SRC),
    "/mnt/cache": nodeFs(CACHE_DIR),
    "/mnt/dist": nodeFs(DIST_DIR),
  },
});

async function run(label, cmd) {
  const s = performance.now();
  const r = await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 900000 });
  const dt = ((performance.now() - s) / 1000).toFixed(1);
  console.log(`\n=== ${label} (exit=${r.exitCode ?? r.code}, ${dt}s) ===`);
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write("[stderr]\n" + r.stderr);
  if ((r.exitCode ?? r.code) !== 0) {
    vm.stop();
    process.exit(1);
  }
}

await run("Mount /opt/livemd & install build tools (gcc, make, erofs-utils, inotify-tools, python3)", `
set -e
mkdir -p /opt/livemd
mount -t erofs -o ro /dev/wdb /opt/livemd
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends erofs-utils inotify-tools gcc libc6-dev make ca-certificates git python3
`);

await run("1/4 Build patched expert-lsp/expert plain OTP release (include_erts: false)", `
set -e
export PATH="/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export ELIXIR_ERL_OPTIONS="+fnu"
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"
mkdir -p /opt/phx/bin /opt/phx/lib /opt/phx/mix_home /opt/phx/hex_home

mix local.hex --force
mix local.rebar --force

rm -rf /opt/phx/expert
if [ -f /mnt/cache/expert-plain/bin/start_expert ]; then
  echo "[expert] Using cached plain release from /mnt/cache/expert-plain"
  cp -a /mnt/cache/expert-plain /opt/phx/expert
else
  rm -rf /tmp/expert_build
  cp -a /mnt/expert_src /tmp/expert_build
  (cd /tmp/expert_build/apps/engine && MIX_ENV=prod mix deps.get --only prod)
  (cd /tmp/expert_build/apps/expert && MIX_ENV=prod mix deps.get --only prod && sed -i 's/,ssh//g' deps/hex_core/src/hex_core.app.src && MIX_ENV=prod mix release plain --overwrite)
  cp -a /tmp/expert_build/apps/expert/_build/prod/rel/plain /opt/phx/expert
  rm -rf /mnt/cache/expert-plain
  cp -a /tmp/expert_build/apps/expert/_build/prod/rel/plain /mnt/cache/expert-plain
  rm -rf /tmp/expert_build
fi
chmod +x /opt/phx/expert/bin/*
ls -la /opt/phx/expert/bin/
du -sh /opt/phx/expert
`);

await run("2/4 Build Phoenix 1.8.19 + LiveView 1.2.18 + SQLite + Postgrex + LiveDebugger + Tidewave + ReqLLM at /workspace/app", `
set -e
export PATH="/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export ELIXIR_ERL_OPTIONS="+fnu"
export MIX_ENV=dev
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"

# Compile memory-safe single-threaded poll() TCP:<port> <-> AF_VSOCK(2, <port>) relay
gcc -O2 -Wall -Wextra -Werror -o /opt/phx/bin/llm-vsock-relay /mnt/relay/llm_vsock_relay.c
chmod +x /opt/phx/bin/llm-vsock-relay
ls -lh /opt/phx/bin/llm-vsock-relay
# Sanity-check updated CLI accepts [tcp_port [vsock_port]]
/opt/phx/bin/llm-vsock-relay invalid 2>&1 | grep -q 'tcp_port'

# Bundle inotifywait + libinotifytools
cp -a $(which inotifywait) /opt/phx/bin/inotifywait
for lib in /usr/lib/aarch64-linux-gnu/libinotifytools.so*; do
  [ -e "$lib" ] && cp -a "$lib" /opt/phx/lib/
done

# Strict allowlist staging helper so host _build, deps, test, or *.db files NEVER leak into guest EROFS
stage_app_allowlist() {
  rm -rf /workspace/app/config /workspace/app/lib /workspace/app/priv /workspace/app/test
  rm -f /workspace/app/mix.exs /workspace/app/mix.lock /workspace/app/AGENTS.md /workspace/app/*.db /workspace/app/*.db-*
  mkdir -p /workspace/app/config /workspace/app/lib /workspace/app/priv
  cp -a /mnt/app/mix.exs /workspace/app/mix.exs
  [ -f /mnt/app/mix.lock ] && cp -a /mnt/app/mix.lock /workspace/app/mix.lock
  cp -a /mnt/app/config/. /workspace/app/config/
  cp -a /mnt/app/lib/. /workspace/app/lib/
  cp -a /mnt/app/priv/. /workspace/app/priv/
  [ -f /mnt/app/AGENTS.md ] && cp -a /mnt/app/AGENTS.md /workspace/app/AGENTS.md
  # Zero-leak assertions before compiling
  if [ -e /workspace/app/test ]; then
    echo "ERROR: host test/ directory leaked into /workspace/app" >&2
    exit 1
  fi
  if ls /workspace/app/*.db /workspace/app/*.db-* >/dev/null 2>&1; then
    echo "ERROR: host SQLite *.db files leaked into /workspace/app" >&2
    exit 1
  fi
}

# Build directly at /workspace/app so Expert SQLite & manifest absolute paths match runtime 100%!
rm -rf /workspace/app
mkdir -p /workspace
if [ -f /mnt/cache/phx-app/_build/dev/lib/demo/ebin/Elixir.Demo.FastLiveDebuggerModuleAPI.beam ]; then
  echo "[phx] Using cached Phoenix app build from /mnt/cache/phx-app"
  cp -a /mnt/cache/phx-app /workspace/app
  if [ -d /mnt/cache/mix_home ]; then cp -a /mnt/cache/mix_home/. /opt/phx/mix_home/; fi
  if [ -d /mnt/cache/hex_home ]; then cp -a /mnt/cache/hex_home/. /opt/phx/hex_home/; fi

  DEPS_DIRTY=0
  if ! cmp -s /mnt/cache/phx-app/mix.exs /mnt/app/mix.exs || [ ! -f /workspace/app/_build/dev/lib/postgrex/ebin/Elixir.Postgrex.beam ]; then
    DEPS_DIRTY=1
    echo "[phx] mix.exs changed or postgrex missing, fetching & compiling delta deps..."
  fi
  if [ -f /mnt/app/mix.lock ] && ! cmp -s /mnt/cache/phx-app/mix.lock /mnt/app/mix.lock; then
    DEPS_DIRTY=1
    echo "[phx] mix.lock changed, fetching & compiling delta deps..."
  fi

  # Preserve compiled JS assets copied from deps into priv/static/assets and existing dev DB across clean allowlist staging
  mkdir -p /tmp/phx_preserve
  [ -f /workspace/app/priv/static/assets/phoenix.min.js ] && cp -a /workspace/app/priv/static/assets/phoenix.min.js /tmp/phx_preserve/
  [ -f /workspace/app/priv/static/assets/phoenix_live_view.min.js ] && cp -a /workspace/app/priv/static/assets/phoenix_live_view.min.js /tmp/phx_preserve/
  for dbfile in /workspace/app/demo_dev.db /workspace/app/demo_dev.db-wal /workspace/app/demo_dev.db-shm; do
    [ -f "$dbfile" ] && cp -a "$dbfile" /tmp/phx_preserve/
  done

  stage_app_allowlist
  [ -f /tmp/phx_preserve/phoenix.min.js ] && cp -a /tmp/phx_preserve/phoenix.min.js /workspace/app/priv/static/assets/
  [ -f /tmp/phx_preserve/phoenix_live_view.min.js ] && cp -a /tmp/phx_preserve/phoenix_live_view.min.js /workspace/app/priv/static/assets/
  for dbfile in /tmp/phx_preserve/demo_dev.db /tmp/phx_preserve/demo_dev.db-wal /tmp/phx_preserve/demo_dev.db-shm; do
    [ -f "$dbfile" ] && cp -a "$dbfile" /workspace/app/
  done
  rm -rf /tmp/phx_preserve

  cd /workspace/app
  if [ "$DEPS_DIRTY" = "1" ]; then
    mix deps.get
    mix deps.compile
  fi
  mix deps.compile live_debugger --force
  rm -rf /workspace/app/_build/dev/lib/demo
  mix compile --force --warnings-as-errors
  test -f /workspace/app/_build/dev/lib/demo/ebin/Elixir.Demo.FastLiveDebuggerModuleAPI.beam
  test -f /workspace/app/_build/dev/lib/postgrex/ebin/Elixir.Postgrex.beam

  if [ ! -f /workspace/app/demo_dev.db ]; then
    mix ecto.create
    mix ecto.migrate
    mix run priv/repo/seeds.exs
  else
    mix ecto.migrate
  fi

  if [ "$DEPS_DIRTY" = "1" ]; then
    rm -rf /mnt/cache/phx-app /mnt/cache/mix_home /mnt/cache/hex_home
    cp -a /workspace/app /mnt/cache/phx-app
    cp -a /opt/phx/mix_home /mnt/cache/mix_home
    cp -a /opt/phx/hex_home /mnt/cache/hex_home
  else
    rm -rf /mnt/cache/phx-app/config /mnt/cache/phx-app/lib /mnt/cache/phx-app/priv/repo
    mkdir -p /mnt/cache/phx-app/config /mnt/cache/phx-app/lib /mnt/cache/phx-app/priv/repo
    cp -a /workspace/app/config/. /mnt/cache/phx-app/config/
    cp -a /workspace/app/lib/. /mnt/cache/phx-app/lib/
    cp -a /workspace/app/priv/repo/. /mnt/cache/phx-app/priv/repo/
    rm -f /mnt/cache/phx-app/demo_dev.db /mnt/cache/phx-app/demo_dev.db-wal /mnt/cache/phx-app/demo_dev.db-shm
    cp -a /workspace/app/demo_dev.db* /mnt/cache/phx-app/
    rm -rf /mnt/cache/phx-app/_build/dev/lib/demo
    cp -a /workspace/app/_build/dev/lib/demo /mnt/cache/phx-app/_build/dev/lib/demo
  fi
else
  if [ -d /mnt/cache/mix_home ]; then cp -a /mnt/cache/mix_home/. /opt/phx/mix_home/; fi
  if [ -d /mnt/cache/hex_home ]; then cp -a /mnt/cache/hex_home/. /opt/phx/hex_home/; fi
  mkdir -p /workspace/app
  stage_app_allowlist
  if [ -d /workspace/app/_build ] || [ -d /workspace/app/deps ]; then
    echo "ERROR: host _build/ or deps/ leaked into cold /workspace/app" >&2
    exit 1
  fi
  cd /workspace/app

  mix deps.get
  if [ -f deps/phoenix/priv/static/phoenix.min.js ]; then
    cp deps/phoenix/priv/static/phoenix.min.js priv/static/assets/phoenix.min.js
  else
    cp deps/phoenix/priv/static/phoenix.js priv/static/assets/phoenix.min.js
  fi
  if [ -f deps/phoenix_live_view/priv/static/phoenix_live_view.min.js ]; then
    cp deps/phoenix_live_view/priv/static/phoenix_live_view.min.js priv/static/assets/phoenix_live_view.min.js
  else
    cp deps/phoenix_live_view/priv/static/phoenix_live_view.js priv/static/assets/phoenix_live_view.min.js
  fi

  mix deps.compile
  mix deps.compile live_debugger --force
  mix compile --warnings-as-errors
  test -f /workspace/app/_build/dev/lib/demo/ebin/Elixir.Demo.FastLiveDebuggerModuleAPI.beam
  test -f /workspace/app/_build/dev/lib/postgrex/ebin/Elixir.Postgrex.beam
  mix ecto.create
  mix ecto.migrate
  mix run priv/repo/seeds.exs

  rm -rf /mnt/cache/phx-app /mnt/cache/mix_home /mnt/cache/hex_home
  cp -a /workspace/app /mnt/cache/phx-app
  cp -a /opt/phx/mix_home /mnt/cache/mix_home
  cp -a /opt/phx/hex_home /mnt/cache/hex_home
fi

# Install /opt/phx/bin/phx-server-loop supervisor script
printf '%s' '${b64(PHX_SERVER_LOOP_SH)}' | base64 -d > /opt/phx/bin/phx-server-loop
chmod +x /opt/phx/bin/phx-server-loop
sh -n /opt/phx/bin/phx-server-loop

# Prepare wrapper scripts for Expert Engine (bounded schedulers) and IDE launcher (PGID clean kill)
cat > /opt/phx/bin/expert-elixir-wrapper <<'SH'
#!/bin/sh
export PATH="/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export MIX_HOME="\${MIX_HOME:-/opt/phx/mix_home}"
export HEX_HOME="\${HEX_HOME:-/opt/phx/hex_home}"
SCHED="\${EXPERT_ENGINE_SCHEDULERS:-2:2}"
exec /opt/livemd/elixir/bin/elixir --erl "+S \${SCHED} +SDcpu 1:1 +SDio 2 +MBas aobf +MBlmbcs 512" "$@"
SH
chmod +x /opt/phx/bin/expert-elixir-wrapper

cat > /opt/phx/bin/start-expert-ide <<'SH'
#!/bin/sh
unset SHELL
export PATH="/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export LD_LIBRARY_PATH="/opt/phx/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export HOME="\${HOME:-/root}"
export XDG_CACHE_HOME="\${XDG_CACHE_HOME:-/opt/expert_cache}"
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"
echo $$ > /run/expert.pgid
exec /opt/phx/expert/bin/start_expert --stdio
SH
chmod +x /opt/phx/bin/start-expert-ide

# Bake clean starter templates: /opt/phx/templates/{blank-sqlite,blank-postgres}
rm -rf /opt/phx/templates
for tpl in blank-sqlite blank-postgres; do
  TDIR="/opt/phx/templates/$tpl"
  mkdir -p \
    "$TDIR/config" \
    "$TDIR/lib/demo" \
    "$TDIR/lib/demo_web/components/layouts" \
    "$TDIR/lib/demo_web/controllers" \
    "$TDIR/lib/demo_web/live" \
    "$TDIR/priv/repo/migrations" \
    "$TDIR/priv/static"

  cp -a /workspace/app/mix.exs "$TDIR/mix.exs"
  cp -a /workspace/app/mix.lock "$TDIR/mix.lock"
  cp -a /workspace/app/config/config.exs "$TDIR/config/config.exs"
  cp -a /workspace/app/lib/demo/fast_live_debugger_module_api.ex "$TDIR/lib/demo/fast_live_debugger_module_api.ex"
  cp -a /workspace/app/lib/demo_web.ex "$TDIR/lib/demo_web.ex"
  cp -a /workspace/app/lib/demo_web/endpoint.ex "$TDIR/lib/demo_web/endpoint.ex"
  cp -a /workspace/app/lib/demo_web/fast_dev_checks.ex "$TDIR/lib/demo_web/fast_dev_checks.ex"
  cp -a /workspace/app/lib/demo_web/router.ex "$TDIR/lib/demo_web/router.ex"
  cp -a /workspace/app/lib/demo_web/controllers/. "$TDIR/lib/demo_web/controllers/"
  cp -a /workspace/app/lib/demo_web/components/layouts.ex "$TDIR/lib/demo_web/components/layouts.ex"
  cp -a /workspace/app/lib/demo_web/components/task_components.ex "$TDIR/lib/demo_web/components/task_components.ex"
  cp -a /workspace/app/lib/demo_web/components/layouts/app.html.heex "$TDIR/lib/demo_web/components/layouts/app.html.heex"
  cp -a /workspace/app/priv/static/assets "$TDIR/priv/static/assets"
  printf '%s' '${b64(TPL_APPLICATION_EX)}' | base64 -d > "$TDIR/lib/demo/application.ex"
done

# blank-sqlite template specifics
cp -a /workspace/app/config/dev.exs /opt/phx/templates/blank-sqlite/config/dev.exs
cp -a /workspace/app/config/test.exs /opt/phx/templates/blank-sqlite/config/test.exs
printf '%s' '${b64(TPL_SQLITE_REPO_EX)}' | base64 -d > /opt/phx/templates/blank-sqlite/lib/demo/repo.ex
printf '%s' '${b64(TPL_SQLITE_ROOT_HEEX)}' | base64 -d > /opt/phx/templates/blank-sqlite/lib/demo_web/components/layouts/root.html.heex
printf '%s' '${b64(TPL_SQLITE_HOME_LIVE_EX)}' | base64 -d > /opt/phx/templates/blank-sqlite/lib/demo_web/live/home_live.ex
printf '%s' '${b64(TPL_SQLITE_AGENTS_MD)}' | base64 -d > /opt/phx/templates/blank-sqlite/AGENTS.md

# blank-postgres template specifics
printf '%s' '${b64(TPL_POSTGRES_DEV_EXS)}' | base64 -d > /opt/phx/templates/blank-postgres/config/dev.exs
printf '%s' '${b64(TPL_POSTGRES_TEST_EXS)}' | base64 -d > /opt/phx/templates/blank-postgres/config/test.exs
printf '%s' '${b64(TPL_POSTGRES_REPO_EX)}' | base64 -d > /opt/phx/templates/blank-postgres/lib/demo/repo.ex
printf '%s' '${b64(TPL_POSTGRES_ROOT_HEEX)}' | base64 -d > /opt/phx/templates/blank-postgres/lib/demo_web/components/layouts/root.html.heex
printf '%s' '${b64(TPL_POSTGRES_HOME_LIVE_EX)}' | base64 -d > /opt/phx/templates/blank-postgres/lib/demo_web/live/home_live.ex
printf '%s' '${b64(TPL_POSTGRES_AGENTS_MD)}' | base64 -d > /opt/phx/templates/blank-postgres/AGENTS.md

# Compile-check BOTH starter templates with --warnings-as-errors against precompiled deps!
for tpl in blank-sqlite blank-postgres; do
  echo "[templates] Compile-checking /opt/phx/templates/$tpl..."
  CHECK_DIR="/tmp/tpl_check_$tpl"
  rm -rf "$CHECK_DIR"
  cp -a "/opt/phx/templates/$tpl" "$CHECK_DIR"
  ln -s /workspace/app/deps "$CHECK_DIR/deps"
  mkdir -p "$CHECK_DIR/_build/dev/lib"
  for d in /workspace/app/_build/dev/lib/*; do
    base="$(basename "$d")"
    [ "$base" = "demo" ] && continue
    ln -s "$d" "$CHECK_DIR/_build/dev/lib/$base"
  done
  (cd "$CHECK_DIR" && mix compile --no-deps-check --warnings-as-errors)
  rm -rf "$CHECK_DIR"
done
echo "[templates] Both blank-sqlite and blank-postgres compiled cleanly with zero warnings!"
`);

await run("3/4 Pre-warm Expert engine cache & /workspace/app/.expert SQLite index via live LSP handshake", `
set -e
export PATH="/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export LD_LIBRARY_PATH="/opt/phx/lib"
export XDG_CACHE_HOME="/opt/expert_cache"
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"
mkdir -p /opt/expert_cache /workspace/app/.expert

# Restore cached namespaced engine build if available so retries are fast
if [ -d /mnt/cache/expert-engine-cache/expert ]; then
  echo "[prewarm] Restoring cached Expert engine build from /mnt/cache/expert-engine-cache"
  cp -a /mnt/cache/expert-engine-cache/. /opt/expert_cache/
  find /opt/expert_cache -maxdepth 7 -type d -name "*_ns" | while read -r ns_dir; do
    echo "prebuilt" > "$ns_dir/.prebuilt_stamp"
    # Pre-populate tooling/mix_home & tooling/mix_archives with hex+rebar3 for offline browser boots
    tooling_dir="$(dirname "$(dirname "$ns_dir")")/tooling"
    mkdir -p "$tooling_dir/mix_home" "$tooling_dir/mix_archives"
    cp -a /opt/phx/mix_home/. "$tooling_dir/mix_home/" 2>/dev/null || true
    if [ -d /opt/phx/mix_home/archives ]; then
      cp -a /opt/phx/mix_home/archives/. "$tooling_dir/mix_archives/" 2>/dev/null || true
    fi
  done
fi

# Ensure /root/.mix and /root/.hex point to /opt/phx/{mix,hex}_home when Expert.Port scrubs MIX_HOME
ln -sfn /opt/phx/mix_home /root/.mix
ln -sfn /opt/phx/hex_home /root/.hex

# Pre-populate .expert/deps via hardlinks + copy mix.lock so Expert compiles offline with 0 extra disk blocks
rm -rf /workspace/app/.expert/deps
cp -al /workspace/app/deps /workspace/app/.expert/deps
cp -a /workspace/app/mix.lock /workspace/app/.expert/mix.lock
cp -a /workspace/app/mix.lock /workspace/app/.expert/project.mix.lock

# Drive Expert over stdio to pre-build namespaced engine, compile .expert/build, index SQLite, and verify hover+definition!
set +e
python3 - <<'PY'
import json, os, re, select, subprocess, time

env = dict(os.environ)
env.pop("SHELL", None)
env["XDG_CACHE_HOME"] = "/opt/expert_cache"
env["EXPERT_ENGINE_SCHEDULERS"] = "8:8"

proc = subprocess.Popen(
    ["/opt/phx/expert/bin/start_expert", "--stdio"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    cwd="/workspace/app",
    env=env,
)

def send(obj):
    data = json.dumps(obj).encode("utf-8")
    msg = f"Content-Length: {len(data)}\\r\\n\\r\\n".encode("ascii") + data
    proc.stdin.write(msg)
    proc.stdin.flush()

def read_msg(timeout=1.0):
    r, _, _ = select.select([proc.stdout], [], [], timeout)
    if not r:
        return None
    headers = {}
    while True:
        line = proc.stdout.readline()
        if not line:
            return "EOF"
        if line in (b"\\r\\n", b"\\n"):
            break
        k, _, v = line.decode("ascii", "replace").partition(":")
        headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    body = proc.stdout.read(length)
    return json.loads(body.decode("utf-8"))

home_path = "/workspace/app/lib/demo_web/live/home_live.ex"
home_uri = "file://" + home_path
home_text = open(home_path, "r", encoding="utf-8").read()

send({
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {
        "processId": None,
        "rootUri": "file:///workspace/app",
        "workspaceFolders": [{"uri": "file:///workspace/app", "name": "app"}],
        "capabilities": {
            "window": {"workDoneProgress": True},
            "textDocument": {
                "hover": {"contentFormat": ["markdown", "plaintext"]},
                "definition": {"linkSupport": True},
                "publishDiagnostics": {}
            }
        }
    }
})

active_progress = set()
ever_saw_progress = False
progress_idle_since = None
init_ok = False
hover_ok = False
hover_extra_ok = False
def_ok = False
hover_result = None
hover_extra_result = None
def_result = None
next_req_id = 10
pending_hover_id = None
pending_hover_assign_id = None
pending_hover_extra_id = None
pending_def_id = None
hover_assign_ok = False
project_hover_null_count = 0
last_query_time = 0.0
t0 = time.time()
deadline = t0 + 600

lines = home_text.splitlines()
target_line = next((i for i, l in enumerate(lines) if "Tasks.list_tasks()" in l), 9)
target_col = lines[target_line].index("list_tasks") + 2
assign_line = next((i for i, l in enumerate(lines) if re.search(r"\\bassign\\(", l)), target_line)
m = re.search(r"\\bassign\\(", lines[assign_line])
assign_col = m.start() + 2 if m else 0
enum_line = next((i for i, l in enumerate(lines) if "Enum.filter(" in l), 21)
enum_col = lines[enum_line].index("filter") + 2

def maybe_send_queries(now):
    global next_req_id, pending_hover_id, pending_hover_assign_id, pending_hover_extra_id, pending_def_id, last_query_time
    if not init_ok or (hover_ok and hover_assign_ok and hover_extra_ok and def_ok):
        return
    if pending_hover_id is not None or pending_hover_assign_id is not None or pending_hover_extra_id is not None or pending_def_id is not None:
        return
    if now - last_query_time < 4.0:
        return
    ready_after_progress = ever_saw_progress and (not active_progress) and progress_idle_since is not None and (now - progress_idle_since >= 2.5)
    fallback_ready = (not active_progress) and (now - t0 >= 45.0)
    if not (ready_after_progress or fallback_ready):
        return
    print(f"[prewarm] Querying hover+definition after {now-t0:.1f}s...", flush=True)
    if not hover_ok:
        pending_hover_id = next_req_id
        next_req_id += 1
        send({"jsonrpc": "2.0", "id": pending_hover_id, "method": "textDocument/hover", "params": {"textDocument": {"uri": home_uri}, "position": {"line": target_line, "character": target_col}}})
    if not hover_assign_ok:
        pending_hover_assign_id = next_req_id
        next_req_id += 1
        send({"jsonrpc": "2.0", "id": pending_hover_assign_id, "method": "textDocument/hover", "params": {"textDocument": {"uri": home_uri}, "position": {"line": assign_line, "character": assign_col}}})
    if not hover_extra_ok:
        pending_hover_extra_id = next_req_id
        next_req_id += 1
        send({"jsonrpc": "2.0", "id": pending_hover_extra_id, "method": "textDocument/hover", "params": {"textDocument": {"uri": home_uri}, "position": {"line": enum_line, "character": enum_col}}})
    if not def_ok:
        pending_def_id = next_req_id
        next_req_id += 1
        send({"jsonrpc": "2.0", "id": pending_def_id, "method": "textDocument/definition", "params": {"textDocument": {"uri": home_uri}, "position": {"line": target_line, "character": target_col}}})
    last_query_time = now

while time.time() < deadline:
    # Drain stderr non-blockingly so pipes never stall
    while select.select([proc.stderr], [], [], 0)[0]:
        err_line = proc.stderr.readline()
        if not err_line:
            break
        print(f"[expert stderr] {err_line.decode('utf-8', 'replace').rstrip()}", flush=True)
    msg = read_msg(0.5)
    now = time.time()
    if msg == "EOF":
        print("Expert stdout EOF!", flush=True)
        break
    if not msg:
        maybe_send_queries(now)
        continue

    if "method" in msg and "id" in msg:
        # Auto-ack server requests (window/workDoneProgress/create, client/registerCapability, etc.)
        send({"jsonrpc": "2.0", "id": msg["id"], "result": None})
        continue

    if msg.get("id") == 1 and not init_ok:
        init_ok = True
        print(f"[prewarm] initialize OK in {now-t0:.1f}s", flush=True)
        send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
        send({
            "jsonrpc": "2.0", "method": "workspace/didChangeConfiguration",
            "params": {"settings": {
                "elixirExecutablePath": "/opt/phx/bin/expert-elixir-wrapper",
                "erlangExecutablePath": "/opt/livemd/erlang/bin/erl",
                "autoFetchDependencies": False,
                "compileOnType": False,
                "logLevel": "info",
                "fileLogLevel": "info"
            }}
        })
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": home_uri, "languageId": "elixir", "version": 1, "text": home_text}}
        })
    elif msg.get("method") == "$/progress":
        val = msg.get("params", {}).get("value", {})
        tok = msg.get("params", {}).get("token")
        kind = val.get("kind")
        if kind == "begin":
            ever_saw_progress = True
            active_progress.add(tok)
            progress_idle_since = None
            print(f"[progress begin] {val.get('title')} {val.get('message','')}", flush=True)
        elif kind == "report":
            print(f"[progress report] {tok} {val.get('message','')}", flush=True)
        elif kind == "end":
            active_progress.discard(tok)
            if not active_progress:
                progress_idle_since = now
            print(f"[progress end] {tok} {val.get('message','')} (remaining={len(active_progress)})", flush=True)
    elif msg.get("method") in ("window/logMessage", "window/showMessage"):
        p = msg.get("params", {})
        print(f"[{msg.get('method')}] type={p.get('type')} {str(p.get('message',''))[:400]}", flush=True)
    elif msg.get("method") == "textDocument/publishDiagnostics":
        p = msg.get("params", {})
        diags = p.get("diagnostics", [])
        if diags:
            print(f"[diagnostics] {p.get('uri')}: {len(diags)} -> {str(diags)[:400]}", flush=True)
    elif pending_hover_id is not None and msg.get("id") == pending_hover_id:
        pending_hover_id = None
        res = msg.get("result")
        print(f"[prewarm] hover(Tasks.list_tasks) response: {str(res)[:400]}", flush=True)
        if res:
            hover_ok = True
            hover_result = res
        elif hover_extra_ok and def_ok:
            project_hover_null_count += 1
            if project_hover_null_count >= 12:
                print("[prewarm] hover(Tasks.list_tasks) still None after 12 attempts while Enum hover & def succeeded; breaking to inspect logs.", flush=True)
                break
        if hover_ok and hover_assign_ok and hover_extra_ok and def_ok:
            break
    elif pending_hover_assign_id is not None and msg.get("id") == pending_hover_assign_id:
        pending_hover_assign_id = None
        res = msg.get("result")
        print(f"[prewarm] hover(assign) response: {str(res)[:400]}", flush=True)
        if res:
            hover_assign_ok = True
        if hover_ok and hover_assign_ok and hover_extra_ok and def_ok:
            break
    elif pending_hover_extra_id is not None and msg.get("id") == pending_hover_extra_id:
        pending_hover_extra_id = None
        res = msg.get("result")
        print(f"[prewarm] hover(Enum.filter) response: {str(res)[:400]}", flush=True)
        if res:
            hover_extra_ok = True
            hover_extra_result = res
        if hover_ok and hover_assign_ok and hover_extra_ok and def_ok:
            break
    elif pending_def_id is not None and msg.get("id") == pending_def_id:
        pending_def_id = None
        res = msg.get("result")
        print(f"[prewarm] definition(Tasks.list_tasks) response: {str(res)[:400]}", flush=True)
        if res:
            def_ok = True
            def_result = res
        if hover_ok and hover_assign_ok and hover_extra_ok and def_ok:
            break

# Drain any remaining stderr before shutdown
while select.select([proc.stderr], [], [], 0.1)[0]:
    err_line = proc.stderr.readline()
    if not err_line:
        break
    print(f"[expert stderr] {err_line.decode('utf-8', 'replace').rstrip()}", flush=True)

send({"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None})
time.sleep(0.5)
send({"jsonrpc": "2.0", "method": "exit", "params": None})
time.sleep(0.5)
proc.kill()
print(f"[prewarm] Finished in {time.time()-t0:.1f}s (init={init_ok}, hover_project={hover_ok}, hover_assign={hover_assign_ok}, hover_enum={hover_extra_ok}, def={def_ok})", flush=True)
if not (init_ok and hover_ok and hover_assign_ok and hover_extra_ok and def_ok):
    print("[prewarm] ERROR: did not get all expected hover AND definition responses!", flush=True)
    raise SystemExit(1)
PY
PY_RC=$?
set -e

# Kill any lingering expert engine processes safely (bracket trick prevents matching our own sh -c!)
pkill -9 -f "[e]xpert-project-" 2>/dev/null || true
pkill -9 -f "[x]p_expert" 2>/dev/null || true
sleep 0.3

# Persist built namespaced engine cache to host even if prewarm failed so retries are instant!
if find /opt/expert_cache -maxdepth 7 -type d -name "*_ns" | grep -q .; then
  rm -rf /mnt/cache/expert-engine-cache
  cp -a /opt/expert_cache /mnt/cache/expert-engine-cache
fi

if [ "$PY_RC" -ne 0 ]; then
  echo "=== Expert prewarm diagnostics (PY_RC=$PY_RC) ==="
  ls -la /workspace/app/.expert/ /workspace/app/.expert/build/ 2>/dev/null || true
  find /workspace/app/.expert/build -maxdepth 5 2>/dev/null | head -n 40 || true
  for f in /workspace/app/.expert/*.log; do
    [ -f "$f" ] && echo "--- $f (tail -n 250) ---" && tail -n 250 "$f"
  done
  exit "$PY_RC"
fi

# Drop .prebuilt_stamp into every *_ns directory so future starts skip Mix compile!
find /opt/expert_cache -maxdepth 7 -type d -name "*_ns" | while read -r ns_dir; do
  echo "prebuilt" > "$ns_dir/.prebuilt_stamp"
  echo "Wrote stamp: $ns_dir/.prebuilt_stamp"
  tooling_dir="$(dirname "$(dirname "$ns_dir")")/tooling"
  mkdir -p "$tooling_dir/mix_home" "$tooling_dir/mix_archives"
  cp -a /opt/phx/mix_home/. "$tooling_dir/mix_home/" 2>/dev/null || true
  if [ -d /opt/phx/mix_home/archives ]; then
    cp -a /opt/phx/mix_home/archives/. "$tooling_dir/mix_archives/" 2>/dev/null || true
  fi
done

echo "--- .prebuilt_stamp files ---"
find /opt/expert_cache -name ".prebuilt_stamp" -ls
echo "--- SQLite index files ---"
find /workspace/app/.expert -type f \\( -name "*.db*" -o -name "*.sqlite*" \\) -ls

# Remove verbose logs from pre-warmed .expert before packing
rm -f /workspace/app/.expert/*.log
ls -la /workspace/app/.expert/ /workspace/app/.expert/indexes/sqlite/*/* 2>/dev/null || true
`);

await run("4/4 Assemble /opt/phx and pack ZSTD-9 phx-poc.erofs", `
set -e
rm -rf /opt/phx/app /opt/phx/expert_workspace /opt/phx/expert_cache
mv /workspace/app/.expert /opt/phx/expert_workspace
mv /workspace/app /opt/phx/app
mv /opt/expert_cache /opt/phx/expert_cache

# Remove hex package tarballs cache (keeps hex archive + rebar3, saves ~10-15 MB!)
rm -rf /opt/phx/hex_home/packages /opt/phx/hex_home/cache.ets 2>/dev/null || true

du -sh /opt/phx /opt/phx/*
rm -f /mnt/dist/phx-poc.erofs
mkfs.erofs -zzstd,9 -C 65536 --workers=8 -L phxpoc /mnt/dist/phx-poc.erofs /opt/phx
ls -lh /mnt/dist/phx-poc.erofs
`);

vm.stop();
console.log(`\n[expert+phx] DONE in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
process.exit(0);
