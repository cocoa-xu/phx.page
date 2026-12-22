import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  computeRequirement,
  isLikelyNifPackage,
  searchHexPackages,
  parseMixDeps,
  addDepToMixExs,
} from "../../public/hex_picker.js";

import {
  buildBlankDevExs,
  buildBlankHomeLiveEx,
  parseMixAppName,
  parseRepoModule,
  findConfigRepoStanza,
  extractPostgresDbNameFromConfig,
  buildPostgresDevExsSnippet,
  buildSqliteDevExsSnippet,
  patchRepoExAdapter,
  patchDevExsRepoConfig,
  patchTestExsRepoConfig,
  ensureMixDep,
} from "../../public/workspace_db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

test("computeRequirement converts SemVer versions accurately and rejects injection", () => {
  assert.equal(computeRequirement("1.4.4"), "~> 1.4");
  assert.equal(computeRequirement("0.12.3"), "~> 0.12");
  assert.equal(computeRequirement("0.0.5"), "~> 0.0.5");
  assert.equal(computeRequirement("2.0.0-rc.1"), "~> 2.0.0-rc.1");
  assert.equal(computeRequirement("v3.2.1+build.9"), "~> 3.2");
  assert.equal(computeRequirement("1.4"), "~> 1.4");
  assert.throws(() => computeRequirement('1.0.0", System.cmd("id", [])'));
  assert.throws(() => computeRequirement("#{evil}"));
  assert.throws(() => computeRequirement(""));
});

test("isLikelyNifPackage flags known NIFs and descriptions without misflagging pure Elixir", () => {
  assert.equal(isLikelyNifPackage("bcrypt_elixir", "Bcrypt password hashing"), true);
  assert.equal(isLikelyNifPackage("argon2_elixir", ""), true);
  assert.equal(isLikelyNifPackage("explorer", "Dataframes"), true);
  assert.equal(isLikelyNifPackage("nx", ""), true);
  assert.equal(isLikelyNifPackage("exla", ""), true);
  assert.equal(isLikelyNifPackage("evision", ""), true);
  assert.equal(isLikelyNifPackage("rustler", ""), true);
  assert.equal(isLikelyNifPackage("vix", ""), true);
  assert.equal(isLikelyNifPackage("membrane_core", "Multimedia framework"), true);
  assert.equal(isLikelyNifPackage("esqlite", ""), true);
  assert.equal(isLikelyNifPackage("rambo", ""), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Fast NIF wrapper for zlib"), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Built with Rustler"), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Thin C binding to libfoo"), true);
  assert.equal(isLikelyNifPackage("custom_lib", "Uses native library bindings"), true);

  // Pure Elixir packages must NOT trigger NIF warning
  assert.equal(isLikelyNifPackage("jason", "A blazing fast JSON parser in pure Elixir"), false);
  assert.equal(isLikelyNifPackage("req", "Batteries-included HTTP client for Elixir"), false);
  assert.equal(isLikelyNifPackage("timex", "Native Elixir date/time library"), false);
  assert.equal(isLikelyNifPackage("oban", "Robust job processing in Elixir"), false);
});

test("searchHexPackages normalizes and caps results at 20", async () => {
  const raw = Array.from({ length: 25 }, (_, idx) => ({
    name: idx === 0 ? "bcrypt_elixir" : `pkg_${idx}`,
    latest_stable_version: `1.${idx}.0`,
    meta: { description: idx === 0 ? "Bcrypt password hashing NIF" : `Package ${idx}` },
    downloads: { all: 10000 - idx },
    html_url: `https://hex.pm/packages/${idx === 0 ? "bcrypt_elixir" : `pkg_${idx}`}`,
    docs_html_url: `https://hexdocs.pm/${idx === 0 ? "bcrypt_elixir" : `pkg_${idx}`}`,
  }));

  let seenUrl = "";
  const mockFetch = async (url) => {
    seenUrl = url;
    return { ok: true, status: 200, json: async () => raw };
  };

  const results = await searchHexPackages("bcrypt", { fetchImpl: mockFetch });
  assert.equal(
    seenUrl,
    "https://hex.pm/api/packages?search=bcrypt&sort=downloads&page=1"
  );
  assert.equal(results.length, 20);
  assert.deepEqual(results[0], {
    name: "bcrypt_elixir",
    version: "1.0.0",
    description: "Bcrypt password hashing NIF",
    downloads: 10000,
    htmlUrl: "https://hex.pm/packages/bcrypt_elixir",
    docsUrl: "https://hexdocs.pm/bcrypt_elixir",
    isLikelyNif: true,
  });
  assert.equal(results[1].isLikelyNif, false);

  assert.deepEqual(await searchHexPackages("   ", { fetchImpl: mockFetch }), []);
});

test("parseMixDeps parses real app/mix.exs accurately", () => {
  const realMixExs = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const deps = parseMixDeps(realMixExs);
  assert.equal(deps.get("phoenix"), "~> 1.8.0");
  assert.equal(deps.get("ecto_sqlite3"), "~> 0.27.0");
  assert.equal(deps.get("postgrex"), "~> 0.23.0");
  assert.equal(deps.get("phoenix_live_reload"), "~> 1.5");
  assert.equal(deps.get("lazy_html"), ">= 0.1.0");
  assert.equal(deps.get("live_debugger"), "~> 1.0");
  assert.equal(deps.get("req_llm"), "~> 1.33");
  assert.equal(deps.size, 14);
});

test("addDepToMixExs inserts cleanly into real app/mix.exs and rejects duplicates", () => {
  const realMixExs = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const beforeCount = parseMixDeps(realMixExs).size;

  const dup = addDepToMixExs(realMixExs, "jason", "~> 1.4");
  assert.equal(dup.changed, false);
  assert.equal(dup.alreadyPresent, true);
  assert.equal(dup.content, realMixExs);

  const added = addDepToMixExs(realMixExs, "timex", "~> 3.7");
  assert.equal(added.changed, true);
  assert.equal(added.alreadyPresent, false);
  assert.ok(added.content.includes('      {:timex, "~> 3.7"}\n    ]'));

  const reparsed = parseMixDeps(added.content);
  assert.equal(reparsed.get("timex"), "~> 3.7");
  assert.equal(reparsed.size, beforeCount + 1);
});

test("addDepToMixExs handles nested only: [:dev, :test], comments, trailing commas, and CRLF", () => {
  const tricky = [
    "defmodule Tricky.MixProject do",
    "  # Fake commented out block:",
    '  # defp deps do [{:fake_dep, "~> 0.1"}] end',
    '  @note "defp deps do [{:str_dep, \\"~> 0.1\\"}] end"',
    "  defp deps do",
    "    [",
    '      {:phoenix, "~> 1.8.0"},',
    '      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},',
    '      {:my_local, path: "../my_local"},',
    '      {:decimal, "~> 2.1"} # keep this inline comment!',
    '      # {:commented_out, "~> 0.9"},',
    "    ]",
    "  end",
    "end",
    "",
  ].join("\n");

  const parsed = parseMixDeps(tricky);
  assert.equal(parsed.has("fake_dep"), false);
  assert.equal(parsed.has("str_dep"), false);
  assert.equal(parsed.has("commented_out"), false);
  assert.equal(parsed.get("credo"), "~> 1.7");
  assert.equal(parsed.get("decimal"), "~> 2.1");
  assert.equal(parsed.has("my_local"), true);

  const res = addDepToMixExs(tricky, "oban", "~> 2.19");
  assert.equal(res.changed, true);
  // Comma MUST be placed BEFORE the inline comment
  assert.ok(res.content.includes('{:decimal, "~> 2.1"}, # keep this inline comment!'));
  assert.ok(res.content.includes('      {:oban, "~> 2.19"}\n    ]'));
  assert.equal(parseMixDeps(res.content).get("oban"), "~> 2.19");

  // Already has trailing comma -> must NOT produce `,,`
  const withComma = [
    "defmodule A do",
    "  defp deps do",
    "    [",
    '      {:jason, "~> 1.4"},',
    "    ]",
    "  end",
    "end",
  ].join("\r\n");
  const resComma = addDepToMixExs(withComma, "req", "~> 0.5");
  assert.equal(resComma.content.includes(",,"), false);
  assert.ok(resComma.content.includes('{:jason, "~> 1.4"},\r\n      {:req, "~> 0.5"}\r\n    ]'));

  // Empty and single-line lists
  const emptyList = "defmodule E do\n  defp deps do\n    []\n  end\nend\n";
  const resEmpty = addDepToMixExs(emptyList, "jason", "~> 1.4");
  assert.equal(parseMixDeps(resEmpty.content).get("jason"), "~> 1.4");

  const inlineList = 'defmodule I do\n  defp deps, do: [{:phoenix, "~> 1.8"}]\nend\n';
  const resInline = addDepToMixExs(inlineList, "jason", "~> 1.4");
  assert.ok(resInline.content.includes('[{:phoenix, "~> 1.8"}, {:jason, "~> 1.4"}]'));
});

test("addDepToMixExs blocks package name and version injection payloads", () => {
  const base = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");

  const badNames = [
    "",
    "Jason",
    "123abc",
    "foo-bar",
    'foo", System.cmd("id", [])',
    "foo\nbar",
    "foo;bar",
    "a".repeat(65),
  ];
  for (const name of badNames) {
    assert.throws(() => addDepToMixExs(base, name, "~> 1.0"), `Should reject pkgName: ${name}`);
  }

  const badSpecs = [
    "",
    '~> 1.4", System.cmd("id", [])',
    '~> 1.4\n{:evil, "~> 0.1"}',
    '~> 1.4#{System.cmd("id", [])}',
    "~> 1.4\\",
    "~> 1.4'",
    "~> 1.4\x00",
    "not a semver",
    "~> " + "1".repeat(65),
  ];
  for (const spec of badSpecs) {
    assert.throws(() => addDepToMixExs(base, "safe_pkg", spec), `Should reject spec: ${spec}`);
  }
});

test("17.1 Pure Elixir parsers: parseMixAppName, parseRepoModule, findConfigRepoStanza, extractPostgresDbNameFromConfig", () => {
  const realMix = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const realRepo = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "repo.ex"), "utf8");
  const realDev = fs.readFileSync(path.join(ROOT, "app", "config", "dev.exs"), "utf8");
  const realTest = fs.readFileSync(path.join(ROOT, "app", "config", "test.exs"), "utf8");

  // parseMixAppName
  assert.equal(parseMixAppName(realMix), "demo");
  assert.equal(
    parseMixAppName(`
      # app: :commented_app
      defmodule MyBlog.MixProject do
        @note "app: :string_app"
        def project do
          [
            otp_app: :ignored_otp_app,
            app: :my_blog_2,
            version: "0.1.0"
          ]
        end
      end
    `),
    "my_blog_2"
  );
  assert.equal(parseMixAppName("defmodule X do def project, do: [app: :BadUpper] end"), null);
  assert.equal(parseMixAppName("defmodule X do def project, do: [app: :123bad] end"), null);
  assert.equal(parseMixAppName(""), null);

  // parseRepoModule
  assert.deepEqual(parseRepoModule(realRepo), {
    moduleName: "Demo.Repo",
    otpApp: "demo",
    adapter: "sqlite",
  });
  assert.deepEqual(
    parseRepoModule(`
      defmodule MyApp.Custom.Repo do
        @moduledoc """
        use Ecto.Repo, otp_app: :fake, adapter: Ecto.Adapters.SQLite3
        """
        # use Ecto.Repo, otp_app: :fake2, adapter: Ecto.Adapters.SQLite3
        use Ecto.Repo,
          adapter: Ecto.Adapters.Postgres,
          otp_app: :my_app,
          read_only: false
      end
    `),
    { moduleName: "MyApp.Custom.Repo", otpApp: "my_app", adapter: "postgres" }
  );
  assert.deepEqual(
    parseRepoModule(`
      defmodule MyApp.Repo do
        use Ecto.Repo, otp_app: :my_app, adapter: Ecto.Adapters.MyXQL
      end
    `),
    { moduleName: "MyApp.Repo", otpApp: "my_app", adapter: null }
  );
  assert.equal(parseRepoModule("defmodule NotARepo do def hi, do: :ok end"), null);
  assert.equal(
    parseRepoModule(`
      defmodule bad_mod do
        use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres
      end
    `),
    null
  );
  assert.equal(
    parseRepoModule(`
      defmodule A.Repo do
        use Ecto.Repo, otp_app: :a, adapter: Ecto.Adapters.Postgres
      end
      defmodule B.Repo do
        use Ecto.Repo, otp_app: :b, adapter: Ecto.Adapters.SQLite3
      end
    `),
    null,
    "Multiple Ecto.Repo definitions in one file must be rejected as ambiguous"
  );

  // findConfigRepoStanza on real config/dev.exs and config/test.exs
  const devStanza = findConfigRepoStanza(realDev, "demo", "Demo.Repo");
  assert.ok(devStanza);
  assert.ok(devStanza.text.startsWith("config :demo, Demo.Repo,"));
  assert.ok(devStanza.text.endsWith("show_sensitive_data_on_connection_error: true"));
  assert.equal(devStanza.text.includes("DemoWeb.Endpoint"), false);

  const testStanza = findConfigRepoStanza(realTest, "demo", "Demo.Repo");
  assert.ok(testStanza);
  assert.ok(testStanza.text.includes('Path.expand("../demo_test.db", __DIR__)'));
  assert.equal(testStanza.text.includes("DemoWeb.Endpoint"), false);

  // Complex Elixir syntax: comments, strings, charlists, heredocs, sigils, nested ()/[]/{}, continuations
  const complexConfig = `import Config

# config :my_app, MyApp.Repo, database: "commented_fake"
@doc """
config :my_app, MyApp.Repo,
  database: "heredoc_fake"
"""
_ = ~s(config :my_app, MyApp.Repo, database: "sigil_fake")
_ = 'config :my_app, MyApp.Repo, database: "charlist_fake"'
_ = "config :my_app, MyApp.Repo, database: \\"str_fake\\""

config :my_app, MyApp.Repo.ReadOnly,
  database: "read_only_dev"

config :my_app, MyApp.Repo,
  url:
    System.get_env("DATABASE_URL") ||
      "postgres://postgres:postgres@127.0.0.1:5432/complex_pg_dev",
  parameters: [
    search_path: "public,ext",
    nested: {:ok, [1, 2, %{a: ~r"foo/bar"i}]}
  ],
  # comment inside stanza
  pool_size:
    "POOL_SIZE"
    |> System.get_env("5")
    |> String.to_integer()

config :my_app, MyAppWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4000]
`;
  const complexStanza = findConfigRepoStanza(complexConfig, "my_app", "MyApp.Repo");
  assert.ok(complexStanza, "Should find complex Repo stanza while ignoring fakes and sibling Repo.ReadOnly");
  assert.ok(complexStanza.text.includes("complex_pg_dev"));
  assert.ok(complexStanza.text.endsWith("String.to_integer()"));
  assert.equal(complexStanza.text.includes("MyAppWeb.Endpoint"), false);
  assert.equal(complexStanza.text.includes("ReadOnly"), false);
  assert.equal(
    extractPostgresDbNameFromConfig(complexConfig, "my_app", "MyApp.Repo"),
    "complex_pg_dev"
  );

  // Bracketed and parenthesized config stanzas
  const bracketed = `import Config\nconfig(:my_app, MyApp.Repo, [\n  database: "bracketed_dev",\n  pool_size: 5\n])\nconfig :logger, level: :info\n`;
  const brStanza = findConfigRepoStanza(bracketed, "my_app", "MyApp.Repo");
  assert.ok(brStanza && brStanza.text.endsWith("])"));
  assert.equal(extractPostgresDbNameFromConfig(bracketed, "my_app", "MyApp.Repo"), "bracketed_dev");

  // Multi-stanza ambiguity rejection
  const ambiguous = `import Config\nconfig :demo, Demo.Repo, database: "one"\nconfig :demo, Demo.Repo, pool_size: 10\n`;
  assert.equal(findConfigRepoStanza(ambiguous, "demo", "Demo.Repo"), null);

  // extractPostgresDbNameFromConfig dynamic env expressions and validation
  const dynamicOnly = `import Config\nconfig :demo, Demo.Repo,\n  database: System.get_env("PGDATABASE"),\n  url: System.get_env("DATABASE_URL")\n`;
  assert.equal(extractPostgresDbNameFromConfig(dynamicOnly, "demo", "Demo.Repo"), null);

  const envWithDefault = `import Config\nconfig :demo, Demo.Repo,\n  database: System.get_env("PGDATABASE", "fallback_pg_dev")\n`;
  assert.equal(extractPostgresDbNameFromConfig(envWithDefault, "demo", "Demo.Repo"), "fallback_pg_dev");

  const interpolated = `import Config\nconfig :demo, Demo.Repo,\n  database: "app_#{Mix.env()}"\n`;
  assert.equal(extractPostgresDbNameFromConfig(interpolated, "demo", "Demo.Repo"), null);

  const invalidDb = `import Config\nconfig :demo, Demo.Repo,\n  database: "BAD; DROP DATABASE postgres"\n`;
  assert.equal(extractPostgresDbNameFromConfig(invalidDb, "demo", "Demo.Repo"), null);
});

test("17.2 Pure Elixir patchers and snippet builders: patchRepoExAdapter, patchDevExsRepoConfig, patchTestExsRepoConfig, ensureMixDep, buildBlank*", () => {
  const realMix = fs.readFileSync(path.join(ROOT, "app", "mix.exs"), "utf8");
  const realRepo = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "repo.ex"), "utf8");
  const realDev = fs.readFileSync(path.join(ROOT, "app", "config", "dev.exs"), "utf8");
  const realTest = fs.readFileSync(path.join(ROOT, "app", "config", "test.exs"), "utf8");

  // buildPostgresDevExsSnippet and buildSqliteDevExsSnippet validation
  const pgSnippet = buildPostgresDevExsSnippet({
    otpApp: "my_app",
    repoModule: "MyApp.Repo",
    dbName: "my_app_dev",
  });
  assert.ok(pgSnippet.includes('url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/my_app_dev"'));
  assert.equal(pgSnippet.includes("ecto://"), false);
  assert.throws(() => buildPostgresDevExsSnippet({ otpApp: "BadApp" }));
  assert.throws(() => buildPostgresDevExsSnippet({ repoModule: "bad.repo" }));
  assert.throws(() => buildPostgresDevExsSnippet({ dbName: "bad;drop" }));

  const sqSnippet = buildSqliteDevExsSnippet({
    otpApp: "my_app",
    repoModule: "MyApp.Repo",
    defaultDbFile: "my_app_dev.db",
  });
  assert.ok(sqSnippet.includes('database: System.get_env("PHX_DB_PATH") || Path.expand("../my_app_dev.db", __DIR__)'));
  assert.throws(() => buildSqliteDevExsSnippet({ defaultDbFile: "../escape.db" }));

  // buildBlankDevExs uses postgres:// and buildBlankHomeLiveEx uses Demo.Repo.__adapter__()
  const blankPgDev = buildBlankDevExs({ dbEngine: "postgres", dbName: "demo_dev" });
  assert.ok(blankPgDev.includes("postgres://postgres:postgres@127.0.0.1:5432/demo_dev"));
  assert.equal(blankPgDev.includes("ecto://"), false);

  const blankHomeLive = buildBlankHomeLiveEx({ dbEngine: "sqlite", projectName: "My Starter" });
  assert.ok(blankHomeLive.includes("case Demo.Repo.__adapter__() do"));
  assert.ok(blankHomeLive.includes('Ecto.Adapters.Postgres -> {"PostgreSQL 17", "SELECT version()"}'));
  assert.ok(blankHomeLive.includes('_ -> {"SQLite3", "SELECT sqlite_version()"}'));

  // patchRepoExAdapter round-trip
  const toPg = patchRepoExAdapter(realRepo, "postgres");
  assert.equal(toPg.ok, true);
  assert.equal(toPg.changed, true);
  assert.ok(toPg.content.includes("adapter: Ecto.Adapters.Postgres"));
  assert.equal(toPg.content.includes("SQLite3"), false);

  const toPgAgain = patchRepoExAdapter(toPg.content, "postgres");
  assert.equal(toPgAgain.ok, true);
  assert.equal(toPgAgain.changed, false);

  const backSq = patchRepoExAdapter(toPg.content, "sqlite");
  assert.equal(backSq.ok, true);
  assert.equal(backSq.changed, true);
  assert.equal(backSq.content, realRepo);

  const unsupportedRepo = patchRepoExAdapter(
    "defmodule A.Repo do use Ecto.Repo, otp_app: :a, adapter: Ecto.Adapters.MyXQL end",
    "postgres"
  );
  assert.equal(unsupportedRepo.ok, false);

  // patchDevExsRepoConfig preserves everything around stanza
  const devToPg = patchDevExsRepoConfig(realDev, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "task_board_dev",
  });
  assert.equal(devToPg.ok, true);
  assert.equal(devToPg.changed, true);
  assert.ok(devToPg.content.includes("postgres://postgres:postgres@127.0.0.1:5432/task_board_dev"));
  assert.ok(devToPg.content.includes("config :demo, DemoWeb.Endpoint,"));
  assert.ok(devToPg.content.includes("config :live_debugger,"));
  assert.equal(findConfigRepoStanza(devToPg.content, "demo", "Demo.Repo") !== null, true);

  const devBackSq = patchDevExsRepoConfig(devToPg.content, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "sqlite",
  });
  assert.equal(devBackSq.ok, true);
  assert.equal(devBackSq.changed, true);
  assert.equal(devBackSq.content, realDev);

  // patchTestExsRepoConfig preserves Ecto.Adapters.SQL.Sandbox and derives <=63 char test DB name
  const testWithSandbox = `import Config\n\nconfig :demo, Demo.Repo,\n  database: Path.expand("../demo_test.db", __DIR__),\n  pool: Ecto.Adapters.SQL.Sandbox,\n  pool_size: 10\n\nconfig :logger, level: :warning\n`;
  const testToPg = patchTestExsRepoConfig(testWithSandbox, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: `${"a".repeat(59)}_dev`,
  });
  assert.equal(testToPg.ok, true);
  assert.equal(testToPg.changed, true);
  assert.ok(testToPg.content.includes("pool: Ecto.Adapters.SQL.Sandbox"));
  assert.ok(testToPg.content.includes("config :logger, level: :warning"));
  assert.equal(testToPg.content.includes("DATABASE_URL"), false, "config/test.exs MUST NOT read DATABASE_URL (prevents tests targeting dev DB)");
  const derivedTestDb = extractPostgresDbNameFromConfig(testToPg.content, "demo", "Demo.Repo");
  assert.ok(derivedTestDb && derivedTestDb.endsWith("_test") && derivedTestDb.length <= 63);

  const testNoStanza = patchTestExsRepoConfig("import Config\nconfig :logger, level: :warning\n", {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "demo_dev",
  });
  assert.equal(testNoStanza.ok, true);
  assert.equal(testNoStanza.changed, false);

  const realTestPg = patchTestExsRepoConfig(realTest, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "example_task_board_dev",
  });
  assert.equal(realTestPg.ok, true);
  assert.equal(realTestPg.changed, true);
  assert.ok(realTestPg.content.includes('url: "postgres://postgres:postgres@127.0.0.1:5432/example_task_board_test"'));
  assert.equal(realTestPg.content.includes("DATABASE_URL"), false, "config/test.exs MUST NOT read DATABASE_URL");
  assert.ok(realTestPg.content.includes("pool: Ecto.Adapters.SQL.Sandbox"));

  const testWithoutSandbox = `import Config\n\nconfig :demo, Demo.Repo,\n  database: Path.expand("../demo_test.db", __DIR__),\n  pool_size: 5\n`;
  const testNoSandboxPg = patchTestExsRepoConfig(testWithoutSandbox, {
    otpApp: "demo",
    repoModule: "Demo.Repo",
    targetEngine: "postgres",
    dbName: "example_task_board_dev",
  });
  assert.equal(testNoSandboxPg.ok, true);
  assert.equal(testNoSandboxPg.content.includes("Sandbox"), false);

  // ensureMixDep: already present vs insert after :ecto_sql vs insert after `[` vs reject injection
  const alreadyPg = ensureMixDep(realMix, "postgrex", "~> 0.23.0");
  assert.equal(alreadyPg.ok, true);
  assert.equal(alreadyPg.changed, false);
  assert.equal(alreadyPg.content, realMix);

  const sqliteOnlyMix = realMix.replace('      {:postgrex, "~> 0.23.0"},\n', "");
  const addedPg = ensureMixDep(sqliteOnlyMix, "postgrex", "~> 0.23.0");
  assert.equal(addedPg.ok, true);
  assert.equal(addedPg.changed, true);
  assert.ok(
    addedPg.content.includes('      {:ecto_sql, "~> 3.12"},\n      {:postgrex, "~> 0.23.0"},\n      {:ecto_sqlite3, "~> 0.27.0"},'),
    `Expected postgrex inserted cleanly right after :ecto_sql, got:\n${addedPg.content}`
  );

  const noEctoSqlMix = `defmodule Mini.MixProject do\n  defp deps do\n    [\n      {:phoenix, "~> 1.8.0"}\n    ]\n  end\nend\n`;
  const addedTop = ensureMixDep(noEctoSqlMix, "postgrex", ">= 0.0.0");
  assert.equal(addedTop.ok, true);
  assert.equal(addedTop.changed, true);
  assert.ok(addedTop.content.includes('[\n      {:postgrex, ">= 0.0.0"},\n      {:phoenix, "~> 1.8.0"}'));

  const badDep = ensureMixDep(realMix, 'bad", System.cmd("id", [])', ">= 0.0.0");
  assert.equal(badDep.ok, false);
  const badReq = ensureMixDep(realMix, "postgrex", '>= 0.0.0", System.cmd("id", [])');
  assert.equal(badReq.ok, false);
});

test("18.5 Elixir lexer/parser/patcher hardening: ensureMixDep edge cases, findConfigRepoStanza blockDepth, O(n^2) fail-fast, ~S\"\\\" sigil, deep interpolation, and hex_picker interpolation/triple-quoted sigils", () => {
  // 1. ensureMixDep: closing `]` on same line as ecto_sql (multi-line list)
  const sameLineBracket = `defmodule A.MixProject do\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"}]\n  end\nend\n`;
  const resBracket = ensureMixDep(sameLineBracket, "postgrex", ">= 0.0.0");
  assert.equal(resBracket.ok, true);
  assert.equal(resBracket.changed, true);
  assert.ok(
    resBracket.content.indexOf('{:postgrex, ">= 0.0.0"}') < resBracket.content.indexOf("]"),
    `New dep must be strictly before closing ]: ${resBracket.content}`
  );
  const parsedBracket = parseMixDeps(resBracket.content);
  assert.equal(parsedBracket.get("ecto_sql"), "~> 3.12");
  assert.equal(parsedBracket.get("postgrex"), ">= 0.0.0");

  // 2. ensureMixDep: two tuples on the same line
  const twoOnLine = `defmodule B.MixProject do\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"}, {:phoenix, "~> 1.8.0"}\n    ]\n  end\nend\n`;
  const resTwo = ensureMixDep(twoOnLine, "postgrex", ">= 0.0.0");
  assert.equal(resTwo.ok, true);
  assert.ok(
    resTwo.content.includes('{:ecto_sql, "~> 3.12"}, {:postgrex, ">= 0.0.0"}, {:phoenix, "~> 1.8.0"}'),
    `Two-on-one-line tuples must stay valid: ${resTwo.content}`
  );
  const parsedTwo = parseMixDeps(resTwo.content);
  assert.equal(parsedTwo.get("ecto_sql"), "~> 3.12");
  assert.equal(parsedTwo.get("postgrex"), ">= 0.0.0");
  assert.equal(parsedTwo.get("phoenix"), "~> 1.8.0");

  // 3. ensureMixDep: inline comment on last ecto_sql line
  const inlineComment = `defmodule C.MixProject do\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"} # core ecto\n    ]\n  end\nend\n`;
  const resComment = ensureMixDep(inlineComment, "postgrex", ">= 0.0.0");
  assert.equal(resComment.ok, true);
  assert.ok(resComment.content.includes('{:ecto_sql, "~> 3.12"}, # core ecto'));
  assert.equal(parseMixDeps(resComment.content).get("postgrex"), ">= 0.0.0");

  // 4. findConfigRepoStanza rejects stanzas inside if/case/fn/inline-do blocks
  const conditionalIf = `import Config\nif System.get_env("USE_PG") do\n  config :demo, Demo.Repo, database: "cond_dev"\nend\n`;
  assert.equal(findConfigRepoStanza(conditionalIf, "demo", "Demo.Repo"), null);

  const conditionalCase = `import Config\ncase Mix.env() do\n  :dev ->\n    config :demo, Demo.Repo, database: "case_dev"\nend\n`;
  assert.equal(findConfigRepoStanza(conditionalCase, "demo", "Demo.Repo"), null);

  const conditionalInlineDo = `import Config\nif System.get_env("USE_PG"), do: config :demo, Demo.Repo, database: "inline_dev"\n`;
  assert.equal(findConfigRepoStanza(conditionalInlineDo, "demo", "Demo.Repo"), null);

  // Top-level stanza AFTER a closed if ... do ... end block MUST still match
  const afterClosedIf = `import Config\nif false do\n  config :logger, level: :debug\nend\nconfig :demo, Demo.Repo,\n  database: "top_level_dev"\n`;
  const topStanza = findConfigRepoStanza(afterClosedIf, "demo", "Demo.Repo");
  assert.ok(topStanza && topStanza.text.includes("top_level_dev"));

  // 5. parseMixAppName strictly scoped to `def project` (ignores `app:` in other functions)
  const leakedAppOutsideProject = `defmodule Leak.MixProject do\n  def application, do: [app: :leaked_app]\n  def other, do: [app: :other_app]\nend\n`;
  assert.equal(parseMixAppName(leakedAppOutsideProject), null);

  // 6. Fail-fast on unbalanced EOF (zero O(n^2) hang)
  const t0 = Date.now();
  assert.equal(parseMixAppName("def project do [".repeat(4000)), null);
  assert.equal(parseRepoModule("use(Ecto.Repo, (".repeat(4000)), null);
  assert.equal(parseRepoModule("use Ecto.Repo, (".repeat(4000)), null);
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 500, `Unbalanced EOF inputs must fail fast (<500ms), took ${elapsedMs}ms`);

  // 7. Uppercase sigil ~S"\" does NOT escape closing delimiter and swallow rest of file
  const withUpperSigil = `import Config\n_ = ~S"\\"\nconfig :demo, Demo.Repo,\n  database: "after_sigil_dev"\n`;
  const sigilStanza = findConfigRepoStanza(withUpperSigil, "demo", "Demo.Repo");
  assert.ok(sigilStanza && sigilStanza.text.includes("after_sigil_dev"), 'Uppercase sigil ~S"\\" must close at second quote');

  // 8. Deeply nested interpolation does NOT throw RangeError stack overflow
  const deepInterp = '"'.concat("#{".repeat(300), '"x"', "}".repeat(300), '"');
  assert.equal(findConfigRepoStanza(deepInterp, "demo", "Demo.Repo"), null);
  assert.equal(parseMixAppName(deepInterp), null);
  assert.equal(parseRepoModule(deepInterp), null);
  assert.equal(parseMixDeps(deepInterp).size, 0);

  // 9. hex_picker.js parseMixDeps and addDepToMixExs handle #{...} interpolation and triple-quoted sigils cleanly
  const mixWithInterpAndTripleSigils = [
    "defmodule LexerEdge.MixProject do",
    "  use Mix.Project",
    '  @interpolated "banner #{inspect([{:fake_interp_dep, "~> 0.1"}])} end"',
    '  @nested_interp "outer #{if true, do: "inner #{inspect({:fake_nested_dep, "~> 0.2"})}"} tail"',
    '  @raw_sigil ~S"\\"',
    '  @triple_upper ~S"""',
    "  defp deps do",
    '    [{:fake_upper_heredoc_dep, "~> 0.3"}]',
    "  end",
    '  """',
    "  @triple_single ~S'''",
    '  defp deps do [{:fake_single_heredoc_dep, "~> 0.3"}] end',
    "  '''",
    '  @triple_lower ~s"""',
    '  #{inspect("defp deps do [{:fake_lower_interp_dep, \\"~> 0.4\\"}] end")}',
    '  defp deps do [{:fake_lower_heredoc_dep, "~> 0.4"}] end',
    '  """',
    '  @heex_sigil ~H"""',
    '  <span>defp deps do [{:fake_heex_dep, "~> 0.5"}] end</span>',
    '  """',
    '  @multi_sigil ~SQL"""',
    '  SELECT \'defp deps do [{:fake_sql_dep, "~> 0.6"}] end\'',
    '  """',
    "  defp deps do",
    "    [",
    '      {:phoenix, "~> 1.8.0"},',
    '      {:req, "~> 0.5"}',
    "    ]",
    "  end",
    "end",
    "",
  ].join("\n");

  const parsedEdges = parseMixDeps(mixWithInterpAndTripleSigils);
  assert.equal(parsedEdges.size, 2);
  assert.equal(parsedEdges.get("phoenix"), "~> 1.8.0");
  assert.equal(parsedEdges.get("req"), "~> 0.5");
  for (const fake of [
    "fake_interp_dep",
    "fake_nested_dep",
    "fake_upper_heredoc_dep",
    "fake_single_heredoc_dep",
    "fake_lower_interp_dep",
    "fake_lower_heredoc_dep",
    "fake_heex_dep",
    "fake_sql_dep",
  ]) {
    assert.equal(parsedEdges.has(fake), false, `hex_picker must ignore ${fake} inside interpolation or triple-quoted sigil`);
  }

  const addedEdge = addDepToMixExs(mixWithInterpAndTripleSigils, "oban", "~> 2.19");
  assert.equal(addedEdge.changed, true);
  assert.equal(addedEdge.alreadyPresent, false);
  const reparsedEdge = parseMixDeps(addedEdge.content);
  assert.equal(reparsedEdge.size, 3);
  assert.equal(reparsedEdge.get("oban"), "~> 2.19");
  assert.ok(addedEdge.content.includes('      {:req, "~> 0.5"},\n      {:oban, "~> 2.19"}\n    ]'));
});

test("20.3 Linear-time parser performance (<100ms) on crafted 490 KB parseRepoModule and 400k-newline findConfigRepoStanza inputs", () => {
  const craftedRepo1 = "defmodule A do ".repeat(16500) + "use Ecto.Repo,a:1\n".repeat(13500);
  const t0 = performance.now();
  const r1 = parseRepoModule(craftedRepo1);
  const d1 = performance.now() - t0;
  assert.equal(r1, null, "Deeply nested or ambiguous crafted repo must return null");
  assert.ok(d1 < 100, `parseRepoModule crafted 490 KB input took ${d1.toFixed(1)}ms (expected <100ms)`);

  // Also verify under-nesting-cap (60 nested) + 13500 repeated `use Ecto.Repo` short-circuits immediately
  const craftedRepo2 =
    "defmodule A do ".repeat(60) + "use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres\n".repeat(13500);
  const t1 = performance.now();
  const r2 = parseRepoModule(craftedRepo2);
  const d2 = performance.now() - t1;
  assert.equal(r2, null, "Ambiguous multiple Ecto.Repo file must short-circuit to null");
  assert.ok(d2 < 100, `parseRepoModule 60-nested + 13500 use input took ${d2.toFixed(1)}ms (expected <100ms)`);

  // 400,000-newline leading continuation input for findConfigRepoStanza
  const craftedCfg = "config :demo, Demo.Repo, a: 1" + "\n".repeat(400000) + "|> foo";
  const t2 = performance.now();
  const stanza = findConfigRepoStanza(craftedCfg, "demo", "Demo.Repo");
  const d3 = performance.now() - t2;
  assert.ok(stanza, "400k-newline continuation stanza must parse cleanly");
  assert.equal(stanza.start, 0);
  assert.equal(stanza.end, craftedCfg.length);
  assert.ok(d3 < 100, `findConfigRepoStanza 400k-newline input took ${d3.toFixed(1)}ms (expected <100ms)`);
});
