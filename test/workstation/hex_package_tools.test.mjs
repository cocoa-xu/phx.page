import test from "node:test";
import assert from "node:assert/strict";

import {
  computeRequirement,
  fetchHexPackageInfo,
  isLikelyNifPackage,
  searchHexPackages,
} from "../../public/hex_picker.js";
import {
  PROTECTED_CORE_DEPS,
  runHexAddPackages,
  runHexListDeps,
  runHexRemovePackages,
  runHexSearchPackages,
} from "../../public/__phx/ide/shared/hex_package_tools.js";
import { LOCAL_FILE_TOOLS } from "../../public/__phx/ide/shared/local_tools.js";
import { formatToolSummaryHint } from "../../public/__phx/ide/ai/tool_hints.js";
import { runAgentTurn } from "../../public/__phx/ide/ai/agent_step_loop.js";
import { TOOL_TIER_MAP, getToolTier } from "../../public/__phx/mcp/mcp_policy.js";
import {
  HEX_INSTALLED_PAGE_SIZE,
  filterAndPaginateDeps,
} from "../../public/__phx/ide/ui/hex_installed_view.js";
import { ALL_MCP_TOOLS } from "../../public/__phx/mcp/mcp_schemas.js";

const SAMPLE_MIX_EXS = `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [app: :demo, version: "0.1.0", deps: deps()]
  end

  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:bandit, "~> 1.5"},
      {:jason, "~> 1.4"},
      {:req_llm, "~> 1.33"}
    ]
  end
end
`;

test("fetchHexPackageInfo resolves exact package metadata, handles 404, and rejects invalid names", async () => {
  const seenUrls = [];
  const fakeFetch = async (url) => {
    seenUrls.push(url);
    if (url.endsWith("/ash")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          name: "ash",
          latest_stable_version: "3.5.12",
          meta: { description: "A declarative, resource-oriented application development framework" },
          downloads: { all: 4200000 },
          html_url: "https://hex.pm/packages/ash",
          docs_html_url: "https://hexdocs.pm/ash/",
        }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  const info = await fetchHexPackageInfo("Ash", { fetchImpl: fakeFetch });
  assert.equal(seenUrls[0], "https://hex.pm/api/packages/ash");
  assert.equal(info.name, "ash");
  assert.equal(info.version, "3.5.12");
  assert.equal(info.requirement, "~> 3.5");
  assert.equal(info.isLikelyNif, false);

  await assert.rejects(() => fetchHexPackageInfo("nonexistent_pkg", { fetchImpl: fakeFetch }), /not found on hex\.pm/i);
  await assert.rejects(() => fetchHexPackageInfo("../bad", { fetchImpl: fakeFetch }), /Invalid Hex package name/);
});

test("runHexSearchPackages and runHexListDeps return structured Hex metadata with installed flags", async () => {
  const fakeFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => [
      {
        name: "jason",
        latest_stable_version: "1.4.4",
        meta: { description: "Blazing fast JSON parser" },
        downloads: { all: 99000000 },
      },
      {
        name: "exqlite",
        latest_stable_version: "0.27.3",
        meta: { description: "SQLite3 NIF bindings" },
        downloads: { all: 5000000 },
      },
    ],
  });

  const searchRes = await runHexSearchPackages({
    query: "json",
    limit: 5,
    readMixExs: async () => SAMPLE_MIX_EXS,
    hexMod: { searchHexPackages, computeRequirement },
    fetchImpl: fakeFetch,
  });
  assert.equal(searchRes.count, 2);
  assert.equal(searchRes.packages[0].name, "jason");
  assert.equal(searchRes.packages[0].already_installed, true);
  assert.equal(searchRes.packages[1].name, "exqlite");
  assert.equal(searchRes.packages[1].already_installed, false);
  assert.equal(searchRes.packages[1].is_likely_nif, true);

  const listRes = await runHexListDeps({ readMixExs: async () => SAMPLE_MIX_EXS });
  assert.equal(listRes.count, 4);
  assert.deepEqual(
    listRes.deps.map((d) => d.name),
    ["phoenix", "bandit", "jason", "req_llm"]
  );
});

test("runHexAddPackages batches edits atomically into mix.exs, runs one install/restart, and blocks injection", async () => {
  let diskMix = SAMPLE_MIX_EXS;
  const writes = [];
  const restarts = [];
  const fakeHexMod = {
    isLikelyNifPackage,
    fetchHexPackageInfo: async (name) => {
      if (name === "ash") {
        return { name: "ash", version: "3.5.12", requirement: "~> 3.5", isLikelyNif: false };
      }
      if (name === "exqlite") {
        return { name: "exqlite", version: "0.27.3", requirement: "~> 0.27", isLikelyNif: true };
      }
      throw new Error(`Unexpected fetch ${name}`);
    },
  };

  const res = await runHexAddPackages({
    packages: [{ name: "ash" }, { name: "ash_sqlite", version: "~> 0.2" }, "jason", "exqlite"],
    install: true,
    readMixExs: async () => diskMix,
    writeMixExs: async (next) => {
      writes.push(next);
      diskMix = next;
      return { path: "mix.exs", revision: "rev_1", changed_ranges: [{ fromLine: 13, toLine: 16 }] };
    },
    hexMod: fakeHexMod,
    restartPhoenixServer: async (opts) => {
      restarts.push(opts);
      return { ok: true, ms: 1234 };
    },
  });

  assert.equal(res.ok, true);
  assert.equal(writes.length, 1, "Batch add must write mix.exs only once");
  assert.equal(restarts.length, 1, "Batch add must trigger only one mix deps.get + restart");
  assert.equal(restarts[0].fetchDeps, true);
  assert.equal(restarts[0].forceDepsGet, true);
  assert.equal(restarts[0].needCompile, true);
  assert.deepEqual(res.added.map((a) => a.name), ["ash", "ash_sqlite", "exqlite"]);
  assert.deepEqual(res.already_present.map((a) => a.name), ["jason"]);
  assert.equal(res.nif_warnings.length, 1);
  assert.match(diskMix, /\{:ash, "~> 3\.5"\}/);
  assert.match(diskMix, /\{:ash_sqlite, "~> 0\.2"\}/);
  assert.match(diskMix, /\{:exqlite, "~> 0\.27"\}/);

  // Security: reject git:/path: or Elixir interpolation injection
  await assert.rejects(
    () =>
      runHexAddPackages({
        packages: [{ name: "evil", version: 'git: "https://evil.example/repo.git"' }],
        readMixExs: async () => diskMix,
        writeMixExs: async () => {},
        hexMod: fakeHexMod,
        restartPhoenixServer: async () => ({ ok: true }),
      }),
    /Invalid Hex version requirement|Unsafe version requirement/
  );
  await assert.rejects(
    () =>
      runHexAddPackages({
        packages: [{ name: "evil", version: '#{System.cmd("id", [])}' }],
        readMixExs: async () => diskMix,
        writeMixExs: async () => {},
        hexMod: fakeHexMod,
        restartPhoenixServer: async () => ({ ok: true }),
      }),
    /Unsafe version requirement/
  );
});

test("runHexRemovePackages protects core deps unless forced and cleans unused deps cleanly", async () => {
  assert.equal(PROTECTED_CORE_DEPS.has("phoenix"), true);
  assert.equal(PROTECTED_CORE_DEPS.has("bandit"), true);

  let diskMix = SAMPLE_MIX_EXS;
  const restarts = [];

  await assert.rejects(
    () =>
      runHexRemovePackages({
        packages: ["phoenix"],
        readMixExs: async () => diskMix,
        writeMixExs: async () => {},
        restartPhoenixServer: async () => ({ ok: true }),
      }),
    /Refusing to remove core runtime package/
  );

  const res = await runHexRemovePackages({
    packages: ["req_llm", "not_installed_pkg"],
    cleanAndRestart: true,
    readMixExs: async () => diskMix,
    writeMixExs: async (next) => {
      diskMix = next;
      return { path: "mix.exs", revision: "rev_2", changed_ranges: [{ fromLine: 12, toLine: 13 }] };
    },
    restartPhoenixServer: async (opts) => {
      restarts.push(opts);
      return { ok: true, ms: 900 };
    },
  });

  assert.equal(res.ok, true);
  assert.deepEqual(res.removed, ["req_llm"]);
  assert.deepEqual(res.not_found, ["not_installed_pkg"]);
  assert.equal(res.cleaned, true);
  assert.equal(restarts.length, 1);
  assert.equal(restarts[0].cleanUnusedDeps, true);
  assert.equal(diskMix.includes(":req_llm"), false);
  assert.equal(diskMix.includes(":jason"), true);
});

test("Hex package tools are registered cleanly in LOCAL_FILE_TOOLS, MCP policy/schemas, and tool_hints without oneOf", () => {
  const names = LOCAL_FILE_TOOLS.map((t) => t.name);
  for (const expected of ["hex_search_packages", "hex_list_deps", "hex_add_packages", "hex_remove_packages"]) {
    assert.ok(names.includes(expected), `Missing ${expected} in LOCAL_FILE_TOOLS`);
    assert.ok(Object.hasOwn(TOOL_TIER_MAP, expected), `Missing ${expected} in TOOL_TIER_MAP`);
  }
  assert.equal(getToolTier("hex_search_packages"), "inspect");
  assert.equal(getToolTier("hex_list_deps"), "inspect");
  assert.equal(getToolTier("hex_add_packages"), "dev");
  assert.equal(getToolTier("hex_remove_packages"), "dev");

  for (const tool of ALL_MCP_TOOLS) {
    assert.equal(JSON.stringify(tool.inputSchema).includes('"oneOf"'), false, `${tool.name} must not use oneOf`);
  }

  assert.equal(
    formatToolSummaryHint("hex_add_packages", { packages: [{ name: "ash" }, { name: "ash_sqlite" }] }),
    "ash, ash_sqlite"
  );
  assert.equal(
    formatToolSummaryHint("hex_remove_packages", { packages: ["req_llm"] }),
    "req_llm"
  );
});

test("runAgentTurn executes hex_list_deps, hex_search_packages, hex_add_packages, and hex_remove_packages and syncs Expert LSP", async () => {
  const lspSynced = [];
  const toolResults = [];
  let turnStep = 0;

  const fakeFetch = async () => {
    turnStep += 1;
    const payload = turnStep === 1
      ? {
          choices: [
            {
              message: {
                role: "assistant",
                content: null,
                tool_calls: [
                  { id: "c1", type: "function", function: { name: "hex_list_deps", arguments: "{}" } },
                  { id: "c2", type: "function", function: { name: "hex_search_packages", arguments: '{"query":"ash","limit":2}' } },
                  { id: "c3", type: "function", function: { name: "hex_add_packages", arguments: '{"packages":[{"name":"ash"}]}' } },
                  { id: "c4", type: "function", function: { name: "hex_remove_packages", arguments: '{"packages":["req_llm"]}' } },
                ],
              },
            },
          ],
        }
      : {
          choices: [{ message: { role: "assistant", content: "Updated Hex packages cleanly." } }],
        };
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  await runAgentTurn({
    provider: "openai",
    apiFormat: "openai_chat",
    baseUrl: "http://127.0.0.1:11434/v1",
    apiKey: "",
    model: "test-model",
    userPrompt: "Add ash and remove req_llm",
    expertLsp: { syncExternalWrites: (entries) => lspSynced.push(...entries) },
    hexTools: {
      listDeps: async () => ({ count: 2, deps: [{ name: "phoenix", spec: "~> 1.8.0" }, { name: "req_llm", spec: "~> 1.33" }] }),
      searchPackages: async (args) => ({ query: args.query, count: 1, packages: [{ name: "ash", version: "3.5.12", requirement: "~> 3.5" }] }),
      addPackages: async () => ({ ok: true, added: [{ name: "ash", requirement: "~> 3.5" }], installed: true, restarted: true, mix_write: { path: "mix.exs", content: "added_mix" } }),
      removePackages: async () => ({ ok: true, removed: ["req_llm"], cleaned: true, restarted: true, mix_write: { path: "mix.exs", content: "removed_mix" } }),
    },
    fetchImpl: fakeFetch,
    onEvent: (ev) => {
      if (ev.type === "tool_result") toolResults.push(ev);
    },
  });

  assert.equal(toolResults.length, 4);
  assert.ok(toolResults.every((r) => r.ok === true));
  // mix_write must be stripped from LLM payload while forwarded to Expert LSP
  assert.equal(toolResults[2].result.includes("mix_write"), false);
  assert.equal(toolResults[3].result.includes("mix_write"), false);
  assert.deepEqual(lspSynced, [
    { path: "mix.exs", content: "added_mix" },
    { path: "mix.exs", content: "removed_mix" },
  ]);
});

test("filterAndPaginateDeps filters by name or spec, clamps pages, and tags protected core deps", () => {
  const deps = new Map([
    ["phoenix", "~> 1.8.0"],
    ["bandit", "~> 1.5"],
    ["ecto_sql", "~> 3.12"],
    ["ecto_sqlite3", "~> 0.27.0"],
    ["postgrex", "~> 0.23.0"],
    ["jason", "~> 1.4"],
    ["ash", "~> 3.5"],
    ["ash_sqlite", "~> 0.2"],
  ]);

  const p1 = filterAndPaginateDeps(deps, "", 1, HEX_INSTALLED_PAGE_SIZE);
  assert.equal(p1.total, 8);
  assert.equal(p1.filteredTotal, 8);
  assert.equal(p1.totalPages, 2);
  assert.equal(p1.page, 1);
  assert.equal(p1.items.length, 6);
  assert.equal(p1.items[0].name, "phoenix");
  assert.equal(p1.items[0].isCore, true);
  assert.equal(p1.items[1].name, "bandit");
  assert.equal(p1.items[1].isCore, true);
  assert.equal(p1.items[2].isCore, false);

  // Page clamping beyond end
  const pOver = filterAndPaginateDeps(deps, "", 99, HEX_INSTALLED_PAGE_SIZE);
  assert.equal(pOver.page, 2);
  assert.deepEqual(
    pOver.items.map((d) => d.name),
    ["ash", "ash_sqlite"]
  );

  // Case-insensitive search by name
  const ashFiltered = filterAndPaginateDeps(deps, "ASH", 1, HEX_INSTALLED_PAGE_SIZE);
  assert.equal(ashFiltered.filteredTotal, 2);
  assert.equal(ashFiltered.totalPages, 1);
  assert.deepEqual(
    ashFiltered.items.map((d) => d.name),
    ["ash", "ash_sqlite"]
  );

  // Search by version spec
  const specFiltered = filterAndPaginateDeps(deps, "0.27", 1, HEX_INSTALLED_PAGE_SIZE);
  assert.deepEqual(
    specFiltered.items.map((d) => d.name),
    ["ecto_sqlite3"]
  );

  // Empty result
  const none = filterAndPaginateDeps(deps, "nonexistent", 1, HEX_INSTALLED_PAGE_SIZE);
  assert.equal(none.filteredTotal, 0);
  assert.equal(none.items.length, 0);
  assert.equal(none.totalPages, 1);
});
