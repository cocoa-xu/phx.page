import test from "node:test";
import assert from "node:assert/strict";

import { parseMixProgressLine } from "../../public/__phx/ide/vm/phoenix_lifecycle.js";
import { runHexAddPackages, runHexRemovePackages } from "../../public/__phx/ide/shared/hex_package_tools.js";
import { createMcpDispatcher } from "../../public/__phx/mcp/mcp_dispatcher.js";
import {
  MAX_HISTORY_ENTRIES,
  MAX_HISTORY_TOTAL_BYTES,
  MAX_SINGLE_CHANGESET_BYTES,
  createBoundedChangesetHistory,
  executeBoundedChangesetUndo,
  formatRamBudget,
} from "../../public/__phx/mcp/mcp_changeset_history.js";
import { filterCommandPaletteItems } from "../../public/__phx/ide/ui/command_palette.js";
import { QUICK_TOUR_STEPS, resolveAvailableTourSteps } from "../../public/__phx/ide/ui/quick_tour.js";

const SAMPLE_MIX = `defmodule Demo.MixProject do
  use Mix.Project
  def project, do: [app: :demo, version: "0.1.0", deps: deps()]
  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:bandit, "~> 1.5"},
      {:jason, "~> 1.4"}
    ]
  end
end
`;

test("Wave 2.1 parseMixProgressLine and Hex tools emit throttled progress milestones over MCP", async () => {
  assert.equal(parseMixProgressLine("Resolving Hex dependencies..."), "Resolving Hex dependencies");
  assert.equal(parseMixProgressLine("  Fetching ash 3.5.12"), "Fetching ash 3.5.12");
  assert.equal(parseMixProgressLine("==> ash_sqlite"), "Compiling ash_sqlite");
  assert.equal(parseMixProgressLine("Compiling 42 files (.ex)"), "Compiling 42 files (.ex)");
  assert.equal(parseMixProgressLine("Generated ash app"), "Compiled ash");
  assert.equal(parseMixProgressLine("Unlocking unused dependencies..."), "Unlocking unused dependencies");
  assert.equal(parseMixProgressLine("random debug output"), null);

  let diskMix = SAMPLE_MIX;
  const progressEvents = [];
  const addRes = await runHexAddPackages({
    packages: [{ name: "bunt" }],
    install: true,
    readMixExs: async () => diskMix,
    writeMixExs: async (next) => {
      diskMix = next;
      return { path: "mix.exs", revision: "rev_a", changed_ranges: [{ fromLine: 8, toLine: 9 }] };
    },
    hexMod: {
      isLikelyNifPackage: () => false,
      fetchHexPackageInfo: async () => ({ name: "bunt", version: "1.0.0", requirement: "~> 1.0", isLikelyNif: false }),
    },
    restartPhoenixServer: async (opts) => {
      opts.onProgress?.(3, undefined, "Compiling bunt");
      return { ok: true, ms: 900 };
    },
    onProgress: (progress, total, message) => progressEvents.push({ progress, total, message }),
  });

  assert.equal(addRes.ok, true);
  assert.ok(progressEvents.some((e) => e.message.includes("Resolving bunt")));
  assert.ok(progressEvents.some((e) => e.message.includes("Updating mix.exs")));
  assert.ok(progressEvents.some((e) => e.message.includes("Compiling bunt")));

  const rmEvents = [];
  const rmRes = await runHexRemovePackages({
    packages: ["bunt"],
    cleanAndRestart: true,
    readMixExs: async () => diskMix,
    writeMixExs: async (next) => {
      diskMix = next;
      return { path: "mix.exs", revision: "rev_b", changed_ranges: [{ fromLine: 8, toLine: 8 }] };
    },
    restartPhoenixServer: async (opts) => {
      opts.onProgress?.(2, undefined, "Unlocking unused dependencies");
      return { ok: true, ms: 500 };
    },
    onProgress: (progress, total, message) => rmEvents.push({ progress, total, message }),
  });
  assert.equal(rmRes.ok, true);
  assert.ok(rmEvents.some((e) => e.message.includes("Updating mix.exs")));
  assert.ok(rmEvents.some((e) => e.message.includes("Unlocking unused dependencies")));

  // Dispatcher forwards onProgress directly into executor.execute
  const receivedInDispatcher = [];
  const dispatcher = createMcpDispatcher({
    executor: {
      execute: async (_name, _args, { onProgress }) => {
        onProgress?.(1, 2, "Compiling demo");
        return { kind: "json", source: "phoenix_restart", data: { ok: true } };
      },
    },
    getTrustState: () => ({ isSandboxOrigin: false, isSessionTainted: false }),
    getClusterSnapshot: () => ({}),
  });
  dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  const rpcRes = await dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "phoenix_restart", arguments: {} } },
    {
      callId: "c_prog",
      mcpSessionId: "s1",
      onProgress: (p, t, m) => receivedInDispatcher.push({ p, t, m }),
    }
  );
  assert.equal(rpcRes.result?.isError, undefined);
  assert.deepEqual(receivedInDispatcher, [{ p: 1, t: 2, m: "Compiling demo" }]);
});

test("Wave 2.2 createBoundedChangesetHistory enforces hard 8-entry / 1 MiB / 512 KiB RAM ceilings and conflict-checked undo", async () => {
  assert.equal(MAX_HISTORY_ENTRIES, 8);
  assert.equal(MAX_HISTORY_TOTAL_BYTES, 1024 * 1024);
  assert.equal(MAX_SINGLE_CHANGESET_BYTES, 512 * 1024);
  assert.equal(formatRamBudget(0), "0 B / 1 MB");
  assert.equal(formatRamBudget(20480), "20 KB / 1 MB");

  const hist = createBoundedChangesetHistory({
    maxEntries: 4,
    maxTotalBytes: 1000,
    maxSingleBytes: 600,
  });

  // 1. Oversized single changeset (>600 B) is recorded metadata-only with 0 stored bytes
  const big = hist.record({
    changesetId: "cs_big",
    agentName: "Codex",
    files: [{ path: "big.ex", existed: true, beforeRevision: "r0", afterRevision: "r1", beforeContent: "x".repeat(700) }],
  });
  assert.equal(big.canUndo, false);
  assert.equal(big.status, "too_large");
  assert.equal(hist.getSnapshot().totalBytes, 0);

  // 2. Two 450 B changesets fit (900 <= 1000); third 450 B evicts oldest payload to stay <= 1000 B!
  hist.record({
    changesetId: "cs_1",
    agentName: "Codex",
    files: [{ path: "a.ex", existed: true, beforeRevision: "r0", afterRevision: "r1", beforeContent: "a".repeat(450) }],
  });
  hist.record({
    changesetId: "cs_2",
    agentName: "Claude Code",
    files: [{ path: "b.ex", existed: true, beforeRevision: "r0", afterRevision: "r1", beforeContent: "b".repeat(450) }],
  });
  assert.equal(hist.getSnapshot().totalBytes, 900);

  hist.record({
    changesetId: "cs_3",
    agentName: "Codex",
    files: [{ path: "c.ex", existed: true, beforeRevision: "r0", afterRevision: "r1", beforeContent: "c".repeat(450) }],
  });
  assert.ok(hist.getSnapshot().totalBytes <= 1000, "Total RAM must stay strictly within budget");
  assert.equal(hist.getUndoEntry("cs_1").ok, false, "Oldest snapshot must be evicted to stay within RAM cap");
  assert.equal(hist.getUndoEntry("cs_3").ok, true);

  // 3. Conflict-checked undo refuses cleanly without marking undone when safeRollbackFiles reports conflict
  const recentCommits = new Map([["c.ex", [{ fromRevision: "r0" }]]]);
  const writeGuard = {
    withWriteGuard: async ({ runLocalCommit }) => (await runLocalCommit()).result,
  };
  const conflictRes = await executeBoundedChangesetUndo({
    changesetId: "cs_3",
    historyStore: hist,
    writeGuard,
    runExclusive: (_name, fn) => fn(),
    safeRollbackFiles: async () => ({
      ok: false,
      conflicts: [{ path: "c.ex", reason: "modified_after_changeset" }],
      rollbackFailed: [],
    }),
    recentCommitsByPath: recentCommits,
  });
  assert.equal(conflictRes.ok, false);
  assert.match(conflictRes.error, /modified_after_changeset/);
  assert.equal(hist.getUndoEntry("cs_3").ok, true, "Failed conflict undo must keep snapshot intact");

  // 4. Clean undo succeeds, clears beforeContent from RAM immediately, and prevents double-undo
  const okRes = await executeBoundedChangesetUndo({
    changesetId: "cs_3",
    historyStore: hist,
    writeGuard,
    runExclusive: (_name, fn) => fn(),
    safeRollbackFiles: async () => ({ ok: true, conflicts: [], rollbackFailed: [], postRollbackCompiled: true }),
    recentCommitsByPath: recentCommits,
  });
  assert.equal(okRes.ok, true);
  assert.deepEqual(okRes.restoredFiles, ["c.ex"]);
  assert.equal(recentCommits.has("c.ex"), false);
  assert.equal(hist.getUndoEntry("cs_3").ok, false);
  assert.equal(hist.getSnapshot().totalBytes, 450, "Undoing cs_3 must release its 450 B snapshot immediately");

  hist.clear();
  assert.equal(hist.getSnapshot().entries.length, 0);
  assert.equal(hist.getSnapshot().totalBytes, 0);
});

test("Wave 2.3 filterCommandPaletteItems ranks matches cleanly and resolveAvailableTourSteps skips hidden elements", () => {
  const catalog = [
    { id: "hex", group: "Packages", title: "Search Hex.pm Packages", keywords: "ash oban" },
    { id: "preset8", group: "Compute", title: "Switch VM to 8C / 2G", keywords: "ash faster cpu" },
    { id: "hidden", group: "Hidden", title: "Hidden Item", available: () => false },
    { id: "tour", group: "Help", title: "Take a 30-Second Quick Tour", keywords: "guide onboarding" },
  ];

  const all = filterCommandPaletteItems(catalog, "");
  assert.equal(all.length, 3, "Unavailable items must be excluded");

  const hexSearch = filterCommandPaletteItems(catalog, "hex");
  assert.equal(hexSearch.length, 1);
  assert.equal(hexSearch[0].id, "hex");

  const ashMatches = filterCommandPaletteItems(catalog, "ash");
  assert.equal(ashMatches.length, 2);

  const visibleSteps = resolveAvailableTourSteps(QUICK_TOUR_STEPS, (step) =>
    step.id === "mcp" ? null : { id: step.id }
  );
  assert.equal(visibleSteps.length, QUICK_TOUR_STEPS.length - 1);
  assert.equal(visibleSteps.some((s) => s.id === "mcp"), false);
});
