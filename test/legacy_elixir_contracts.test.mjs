// Holding suite for legacy string-based app/ Elixir contracts.
// Retired in Wave 7 ONLY after real `mix test` coverage passes.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { buildPlaygroundExs } from "../public/export_import.js";
import { parseMixDeps } from "../public/hex_picker.js";
import {
  buildBlankRootHeex,
  parseMixAppName,
  parseRepoModule,
  findConfigRepoStanza,
} from "../public/workspace_db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BANNED_PUNCTUATION_RE = /[\u2014\u2013\u00b7\uff1a]/;

test("Demo app/mix.exs, repo.ex, config/dev.exs, and config/test.exs baseline contracts", () => {
  const mixSrc = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const repoSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "repo.ex"), "utf8");
  const devSrc = fs.readFileSync(path.join(ROOT, "app", "config", "dev.exs"), "utf8");
  const testSrc = fs.readFileSync(path.join(ROOT, "app", "config", "test.exs"), "utf8");

  assert.equal(parseMixAppName(mixSrc), "demo");
  const deps = parseMixDeps(mixSrc);
  assert.equal(deps.get("phoenix"), "~> 1.8.0");
  assert.equal(deps.get("ecto_sqlite3"), "~> 0.27.0");
  assert.equal(deps.get("postgrex"), ">= 0.0.0");
  assert.equal(deps.get("phoenix_live_reload"), "~> 1.5");
  assert.equal(deps.get("live_debugger"), "~> 1.0");
  assert.equal(deps.get("req_llm"), "~> 1.33");
  assert.equal(deps.size, 13);

  assert.deepEqual(parseRepoModule(repoSrc), {
    moduleName: "Demo.Repo",
    otpApp: "demo",
    adapter: "sqlite",
  });

  const devStanza = findConfigRepoStanza(devSrc, "demo", "Demo.Repo");
  assert.ok(devStanza && devStanza.text.startsWith("config :demo, Demo.Repo,"));
  const testStanza = findConfigRepoStanza(testSrc, "demo", "Demo.Repo");
  assert.ok(testStanza && testStanza.text.includes('Path.expand("../demo_test.db", __DIR__)'));
});

test("buildPlaygroundExs multi-file warning header, Share menu ordering, and split-brain-safe Demo app with reactions", () => {
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const taskCardSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "task_card_component.ex"), "utf8");
  const tasksSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "tasks.ex"), "utf8");
  const boardStateSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "board_state.ex"), "utf8");
  const routerSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "router.ex"), "utf8");
  const reactionsMigSrc = fs.readFileSync(
    path.join(ROOT, "app", "priv", "repo", "migrations", "20261220000001_create_task_reactions.exs"),
    "utf8"
  );
  const countersMigSrc = fs.readFileSync(
    path.join(ROOT, "app", "priv", "repo", "migrations", "20261222000001_create_board_counters.exs"),
    "utf8"
  );
  const exportActionsSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "import", "export_actions.js"),
    "utf8"
  );
  const reproHexdocsSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "import", "repro_and_hexdocs.js"),
    "utf8"
  );
  const exportImportFacadeSrc = fs.readFileSync(
    path.join(ROOT, "public", "export_import.js"),
    "utf8"
  );

  // 1. buildPlaygroundExs prepends honest multi-file warning when project-local modules are referenced
  const demoExs = buildPlaygroundExs(homeLiveSrc);
  assert.ok(
    demoExs.startsWith("# Notice that this export contains only lib/demo_web/live/home_live.ex."),
    "buildPlaygroundExs must prepend warning banner for multi-file HomeLive"
  );
  assert.ok(
    demoExs.includes("Download Full Project (.zip)"),
    "buildPlaygroundExs warning banner must direct users to Download Full Project (.zip)"
  );
  assert.ok(demoExs.includes("PhoenixPlayground.start(live: DemoWeb.HomeLive)"));

  // Self-contained DemoWeb.HomeLive without other Demo.* or DemoWeb.* references gets NO warning header
  const standaloneSrc = `defmodule DemoWeb.HomeLive do\n  use Phoenix.LiveView\n  def render(assigns), do: ~H"<p>Hi</p>"\nend\n`;
  const standaloneExs = buildPlaygroundExs(standaloneSrc);
  assert.ok(
    standaloneExs.startsWith("Mix.install(["),
    "buildPlaygroundExs must omit multi-file warning for standalone DemoWeb.HomeLive"
  );
  assert.equal(standaloneExs.includes("Download Full Project (.zip)"), false);

  // Explicit Demo.* and DemoWeb.* checks beyond DemoWeb.HomeLive (including multi-alias syntax)
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias Demo.Tasks\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect Demo.* references"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  use DemoWeb, :live_view\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect use DemoWeb"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias DemoWeb.TaskCardComponent\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect DemoWeb.* references outside DemoWeb.HomeLive"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias Demo.{Tasks, BoardState}\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect multi-alias syntax alias Demo.{Tasks, BoardState}"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias DemoWeb.{TaskCardComponent, Layouts}\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect multi-alias syntax alias DemoWeb.{TaskCardComponent, Layouts}"
  );

  // 2. Share menu orders Download Full Project (.zip) above Export HomeLive Only (.exs) with honest descriptions
  const zipIdx = exportActionsSrc.indexOf('label: "Download Full Project (.zip)"');
  const exsIdx = exportActionsSrc.indexOf('label: "Export HomeLive Only (.exs)"');
  const reproIdx = exportActionsSrc.indexOf('label: "Share Bug Repro Link"');
  assert.ok(zipIdx > 0 && exsIdx > 0 && reproIdx > 0, "Share menu must expose zip, exs, and repro labels");
  assert.ok(zipIdx < exsIdx, "Download Full Project (.zip) must appear before Export HomeLive Only (.exs)");
  assert.ok(exportActionsSrc.includes('sub: "Complete Mix app, DB migrations, assets & config"'));
  assert.ok(exportActionsSrc.includes('sub: "Only home_live.ex (use .zip for multi-file or DB apps)"'));
  assert.ok(exportActionsSrc.includes('sub: "LiveView files only in URL hash, zero server"'));
  assert.ok(
    exportActionsSrc.includes(
      "Downloaded lib/demo_web/live/home_live.ex only as repro.exs (use Download Full Project (.zip) for multi-file or Ecto apps)."
    )
  );

  // 3. Migrations are portable across PostgreSQL 17 and SQLite 3
  assert.ok(reactionsMigSrc.includes("create table(:task_reactions, primary_key: false)"));
  assert.ok(reactionsMigSrc.includes("references(:tasks, on_delete: :delete_all), primary_key: true, null: false"));
  assert.ok(reactionsMigSrc.includes("add :actor_id, :string, primary_key: true, null: false"));
  assert.ok(reactionsMigSrc.includes("add :emoji, :string, primary_key: true, null: false"));
  assert.ok(countersMigSrc.includes("create table(:board_counters, primary_key: false)"));
  assert.ok(countersMigSrc.includes("add :name, :string, primary_key: true, null: false"));
  assert.ok(countersMigSrc.includes("add :value, :integer, null: false, default: 0"));

  // 4. Router assigns per-session reaction actor UUID
  assert.ok(routerSrc.includes("plug :ensure_reaction_actor"));
  assert.ok(routerSrc.includes("put_session(conn, :reaction_actor, Ecto.UUID.generate())"));

  // 5. Demo.Tasks is split-brain-safe with reactions and DB-backed counter
  assert.ok(tasksSrc.includes("def cluster_aware?, do: true"));
  assert.ok(tasksSrc.includes("def reactions, do: @reactions"));
  assert.ok(tasksSrc.includes("def reaction_counts(actor_id)"));
  assert.ok(tasksSrc.includes("def toggle_reaction(task_id, actor_id, emoji)"));
  assert.ok(tasksSrc.includes('Repo.insert_all("task_reactions", [reaction], on_conflict: :nothing)'));
  assert.ok(tasksSrc.includes("def get_counter"));
  assert.ok(tasksSrc.includes("def adjust_counter(delta)"));
  assert.ok(tasksSrc.includes("def fetch_board_snapshot(actor_id)"));
  assert.ok(tasksSrc.includes("{:error, :primary_unreachable}"));
  assert.equal(
    /\{:badrpc,\s*_reason\}\s*->\s*fallback_fn\.\(\)/.test(tasksSrc),
    false,
    "Demo.Tasks must NEVER silently fall back to local SQLite on badrpc"
  );

  // 6. Demo.BoardState delegates counter mutations to Demo.Tasks and broadcasts :board_reconciled
  assert.ok(boardStateSrc.includes("def cluster_aware?, do: true"));
  assert.ok(boardStateSrc.includes("Tasks.adjust_counter(delta)"));
  assert.ok(boardStateSrc.includes("broadcast_local(:board_reconciled)"));
  assert.equal(boardStateSrc.includes("peer_pn_state"), false, "BoardState must not keep divergent RAM PN-Counter state");

  // 7. HomeLive and TaskCardComponent integrate reactions and read-only partition state cleanly
  assert.ok(homeLiveSrc.includes("Primary database unreachable. Showing last synced view (read-only until reconnected)."));
  assert.ok(homeLiveSrc.includes("def handle_info(:board_reconciled, socket)"));
  assert.ok(homeLiveSrc.includes("def handle_info({:toggle_reaction, id, emoji}, socket)"));
  assert.ok(homeLiveSrc.includes("Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :reactions_updated)"));
  assert.ok(taskCardSrc.includes("Tasks.reactions()"));
  assert.ok(taskCardSrc.includes('aria-label="Choose a reaction"'));
  assert.ok(taskCardSrc.includes("read_only"));

  // 8. Zero banned punctuation in all Demo Elixir and export modules
  for (const [label, src] of [
    ["home_live.ex", homeLiveSrc],
    ["task_card_component.ex", taskCardSrc],
    ["tasks.ex", tasksSrc],
    ["board_state.ex", boardStateSrc],
    ["router.ex", routerSrc],
    ["20261220000001_create_task_reactions.exs", reactionsMigSrc],
    ["20261222000001_create_board_counters.exs", countersMigSrc],
    ["export_import.js", exportImportFacadeSrc],
    ["repro_and_hexdocs.js", reproHexdocsSrc],
    ["export_actions.js", exportActionsSrc],
  ]) {
    assert.equal(BANNED_PUNCTUATION_RE.test(src), false, `${label} must contain zero banned punctuation`);
  }
});

test("Demo Elixir partition resilience, FK race handling, missing-table fallbacks, and BoardState compatibility contracts", () => {
  const tasksSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "tasks.ex"), "utf8");
  const boardStateSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "board_state.ex"), "utf8");
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const taskCardSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "live", "task_card_component.ex"),
    "utf8"
  );

  // HIGH-3 and LOW-C: HomeLive schedules single bounded token-tagged retry timer while partitioned and renders Retry button
  assert.ok(homeLiveSrc.includes("assign(:reconcile_retry_timer, nil)"), "HomeLive must track :reconcile_retry_timer");
  assert.ok(
    homeLiveSrc.includes("token = make_ref()") &&
      homeLiveSrc.includes("Process.send_after(self(), {:reconcile_retry, token}, 2_000)") &&
      homeLiveSrc.includes("assign(socket, :reconcile_retry_timer, {ref, token})"),
    "HomeLive must schedule bounded 2s token-tagged {:reconcile_retry, token} timer while partitioned"
  );
  assert.ok(
    homeLiveSrc.includes("Process.cancel_timer(ref)"),
    "HomeLive must cancel pending retry timer when partition clears"
  );
  assert.ok(
    homeLiveSrc.includes("def handle_info({:reconcile_retry, token}, socket)") &&
      homeLiveSrc.includes("{_ref, ^token} ->") &&
      homeLiveSrc.includes('def handle_event("retry_connection", _params, socket)') &&
      homeLiveSrc.includes('phx-click="retry_connection"'),
    "HomeLive must handle token-tagged {:reconcile_retry, token} and expose Retry button inside partition banner"
  );

  // HIGH-4 and LOW-6: Demo.Tasks narrows db_unavailable_error?/1, handles FK race and missing tables, and raises in get_task!/1
  assert.equal(tasksSrc.includes("Ecto.QueryError"), false, "db_unavailable_error?/1 must NOT match Ecto.QueryError");
  assert.ok(tasksSrc.includes(":pending ->\n          :unreachable"), "primary_route/0 must treat :pending as :unreachable");
  assert.ok(
    tasksSrc.includes("@pg_unavailable_codes") &&
      tasksSrc.includes(":cannot_connect_now") &&
      tasksSrc.includes(":connection_failure") &&
      tasksSrc.includes(":read_only_sql_transaction") &&
      tasksSrc.includes("DBConnection.ConnectionError") &&
      tasksSrc.includes("postgres: nil") &&
      tasksSrc.includes("database is locked|database is busy"),
    "db_unavailable_error?/1 must narrow Postgrex and Exqlite errors to availability classes only"
  );
  assert.ok(
    tasksSrc.includes("fk_violation_error?(e) -> {:error, :task_not_found}") &&
      tasksSrc.includes("code: :foreign_key_violation") &&
      tasksSrc.includes("FOREIGN KEY constraint failed"),
    "toggle_reaction/3 must rescue PG and SQLite FK races as {:error, :task_not_found}"
  );
  assert.ok(
    homeLiveSrc.includes("{:error, :task_not_found} ->\n        {:noreply, refresh_tasks(socket)}"),
    "HomeLive must refresh_tasks(socket) when toggle_reaction returns {:error, :task_not_found}"
  );
  assert.ok(
    tasksSrc.includes("missing_table_error?(e), do: %{}") &&
      tasksSrc.includes("missing_table_error?(e), do: 0") &&
      tasksSrc.includes("code: :undefined_table") &&
      tasksSrc.includes("no such table"),
    "query_reaction_counts/1 and query_counter/0 must fall back cleanly on older unmigrated OPFS DBs"
  );
  assert.ok(
    tasksSrc.includes('raise RuntimeError, "Primary database unreachable"'),
    "get_task!/1 must raise RuntimeError when primary database is unreachable"
  );

  // LOW-7: HomeLive disables title input and priority button when partitioned, reconciles on inc/dec recovery, and has catch-all handle_info
  const titleInputMatch = homeLiveSrc.match(/<input[\s\S]*?name="title"[\s\S]*?\/>/);
  assert.ok(titleInputMatch && titleInputMatch[0].includes("disabled={@db_partitioned}"), "Title input must be disabled when partitioned");
  const prioBtnMatch = homeLiveSrc.match(/<button[\s\S]*?phx-click="toggle_priority"[\s\S]*?>/);
  assert.ok(prioBtnMatch && prioBtnMatch[0].includes("disabled={@db_partitioned}"), "Priority dropdown button must be disabled when partitioned");
  assert.ok(
    homeLiveSrc.includes("if socket.assigns.db_partitioned do\n            refresh_snapshot(socket)"),
    "inc/dec recovery while partitioned must trigger refresh_snapshot"
  );
  assert.ok(
    homeLiveSrc.includes("def handle_info(_msg, socket), do: {:noreply, socket}"),
    "HomeLive must define a catch-all handle_info/2"
  );

  // LOW-8: BoardState sends 5-tuple sync messages and broadcasts ONLY :board_reconciled on :nodeup/:nodedown
  assert.ok(
    boardStateSrc.includes("{:peer_sync_hello, node(), map_size(s.pids), %{}, %{}}") &&
      boardStateSrc.includes("{:peer_sync_ack, node(), map_size(s2.pids), %{}, %{}}"),
    "BoardState must send 5-tuple peer sync messages for older node compatibility"
  );
  assert.equal(
    boardStateSrc.includes("broadcast_local(:tasks_updated)"),
    false,
    "BoardState must broadcast ONLY :board_reconciled on :nodeup/:nodedown without duplicate :tasks_updated"
  );

  // LOW-9: TaskCardComponent preserves assigns on partial send_update
  assert.ok(
    taskCardSrc.includes("socket = assign(socket, assigns)") &&
      taskCardSrc.includes("case Map.get(socket.assigns, :reactions) do"),
    "TaskCardComponent.update/2 must preserve existing socket assigns and coerce nil reactions to %{}"
  );

  // LOW-D: adjust_counter rescues missing_table_error?/1 without showing a fake partition banner
  const adjustMatch = tasksSrc.match(/def adjust_counter\(delta\)[\s\S]*?def list_tasks do/);
  assert.ok(adjustMatch, "Demo.Tasks.adjust_counter/1 must exist");
  assert.ok(
    adjustMatch[0].includes("missing_table_error?(e), do: {:error, :table_missing}"),
    "Demo.Tasks.adjust_counter/1 must rescue missing_table_error?/1 as {:error, :table_missing}"
  );
  assert.ok(
    boardStateSrc.includes("{:error, _reason} = err ->"),
    "Demo.BoardState.adjust_counter/1 must forward {:error, :table_missing}"
  );
  const incDecMatch = homeLiveSrc.match(/def handle_event\("inc"[\s\S]*?def handle_event\("filter"/);
  assert.ok(incDecMatch, "HomeLive inc and dec handlers must exist");
  const errorFallbacks = incDecMatch[0].match(/\{:error,\s*_\}\s*->\s*\{:noreply,\s*socket\}/g) || [];
  assert.equal(errorFallbacks.length, 2, "Both inc and dec handlers must ignore {:error, :table_missing} without setting partition banner");
});

test("Demo HomeLive and root.html.heex mobile input anti-zoom and Expert LSP prewarm line anchors", () => {
  const homeLivePath = path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex");
  const homeLiveSrc = fs.readFileSync(homeLivePath, "utf8");
  const rootHeexSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "components", "layouts", "root.html.heex"),
    "utf8"
  );
  const blankRootSrc = buildBlankRootHeex("Test App");

  // Demo Task Board input uses 16px on mobile and coarse pointers while keeping desktop 14px
  assert.match(
    homeLiveSrc,
    /placeholder="Add a task\.\.\."[\s\S]{0,180}text-base sm:text-sm pointer-coarse:text-base/,
    "home_live.ex Add a task input must use text-base sm:text-sm pointer-coarse:text-base"
  );

  // Manual pinch-to-zoom remains enabled in Demo and Blank layouts
  for (const [label, src] of [
    ["root.html.heex", rootHeexSrc],
    ["buildBlankRootHeex", blankRootSrc],
  ]) {
    assert.match(
      src,
      /<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1(?:\.0)?(?:,\s*viewport-fit=cover)?"\s*\/>/i,
      `${label} must keep zoomable viewport meta`
    );
    assert.equal(/maximum-scale\s*=\s*1\b/i.test(src), false, `${label} must NEVER disable pinch zoom with maximum-scale=1`);
    assert.equal(/user-scalable\s*=\s*(?:no|0)\b/i.test(src), false, `${label} must NEVER disable pinch zoom with user-scalable=no`);
  }

  // Expert LSP pre-warm Python snippet resolves target_line, assign_line, and enum_line cleanly against real home_live.ex
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const pyBlockMatch = erofsSrc.match(
    /lines = home_text\.splitlines\(\)[\s\S]*?enum_col = lines\[enum_line\]\.index\("filter"\) \+ 2/
  );
  assert.ok(pyBlockMatch, "Step 3/4 Python position lookup block must be present in build_expert_and_phx_erofs.mjs");
  const emittedLookupPy = vm.runInNewContext("`" + pyBlockMatch[0] + "`");
  const pyScript = [
    "import json, re, sys",
    "home_text = open(sys.argv[1], 'r', encoding='utf-8').read()",
    emittedLookupPy,
    "print(json.dumps({",
    "  'target_line': target_line, 'target_col': target_col, 'target_text': lines[target_line],",
    "  'assign_line': assign_line, 'assign_col': assign_col, 'assign_text': lines[assign_line],",
    "  'enum_line': enum_line, 'enum_col': enum_col, 'enum_text': lines[enum_line]",
    "}))",
  ].join("\n");
  const pyRes = spawnSync("python3", ["-c", pyScript, homeLivePath], { encoding: "utf8" });
  assert.equal(pyRes.status, 0, `Python position lookup failed (${pyRes.stderr})`);
  const resolved = JSON.parse(pyRes.stdout.trim());
  assert.notEqual(resolved.assign_line, resolved.target_line, "assign_line must resolve independently of target_line");
  assert.ok(resolved.target_text.includes("Tasks.list_tasks()"), "target_line must contain Tasks.list_tasks()");
  assert.equal(resolved.target_text.slice(resolved.target_col - 2, resolved.target_col - 2 + 10), "list_tasks");
  assert.ok(/\bassign\(/.test(resolved.assign_text), "assign_line must contain assign(");
  assert.equal(resolved.assign_text.slice(resolved.assign_col - 2, resolved.assign_col - 2 + 7), "assign(");
  assert.ok(resolved.enum_text.includes("Enum.filter("), "enum_line must contain Enum.filter(");
  assert.equal(resolved.enum_text.slice(resolved.enum_col - 2, resolved.enum_col - 2 + 6), "filter");
});
