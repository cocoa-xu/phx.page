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
import { TOOL_TIER_MAP, getToolTier } from "../../public/__phx/mcp/mcp_policy.js";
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
