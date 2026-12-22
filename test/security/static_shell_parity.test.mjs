import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import {
  RESERVED_PHX_PREFIX,
  STATIC_SHELL_EXACT_PATHS,
  STATIC_ASSET_PREFIXES,
  INTERNAL_ROUTE_PREFIXES,
  SHARE_ROOM_PATH_RE,
  SHARE_CLUSTER_PATH_RE,
} from "../../public/__phx/shared/static_shell_manifest.js";
import {
  STATIC_SHELL_EXACT_PATHS as PREVIEW_EXACT_PATHS,
  isBlockedPreviewPathname,
  normalizePreviewRouteInput,
} from "../../public/preview_nav.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function extractQuotedSet(blockSrc) {
  return [...blockSrc.matchAll(/"(\/[^"]+)"/g)].map((m) => m[1]);
}

function loadSwInVm() {
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  const listeners = new Map();
  const sandbox = {
    URL,
    Response,
    Headers,
    Request,
    AbortController,
    MessageChannel,
    TextEncoder,
    TextDecoder,
    crypto: globalThis.crypto,
    setTimeout,
    clearTimeout,
    console,
    fetch: async () => new Response("network", { status: 200 }),
    self: {
      location: { origin: "https://phx.page", href: "https://phx.page/sw.js" },
      skipWaiting: () => Promise.resolve(),
      clients: {
        claim: () => Promise.resolve(),
        matchAll: async () => [],
        get: async () => null,
      },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
    },
  };
  vm.runInNewContext(`${swSrc}\nself.__exports = { isStaticShellPath, isShareShellPath };`, sandbox, {
    filename: "public/sw.js",
  });
  return sandbox.self.__exports;
}

test("sw.js exact paths and STATIC_ASSET_PREFIXES match static_shell_manifest.js", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  const fnStart = swSrc.indexOf("function matchesStaticShellNormalized(");
  const fnEnd = swSrc.indexOf("function isStaticShellPath(", fnStart);
  assert.ok(fnStart >= 0 && fnEnd > fnStart, "Could not locate matchesStaticShellNormalized in sw.js");
  const fnBody = swSrc.slice(fnStart, fnEnd);

  const swExact = [...fnBody.matchAll(/pathname === "(\/[^"]+)"/g)].map((m) => m[1]);
  const swPrefixes = [...fnBody.matchAll(/pathname\.startsWith\("(\/[^"]+)"\)/g)].map((m) => m[1]);

  assert.deepEqual(
    [...swExact].sort(),
    [...STATIC_SHELL_EXACT_PATHS].sort(),
    "sw.js exact shell paths must stay in 100% parity with static_shell_manifest.js"
  );
  assert.deepEqual(
    [...swPrefixes].sort(),
    [...STATIC_ASSET_PREFIXES].sort(),
    "sw.js static asset prefixes must stay in 100% parity with STATIC_ASSET_PREFIXES"
  );
  assert.ok(swPrefixes.includes(`${RESERVED_PHX_PREFIX}/`), "sw.js must include /__phx/ prefix");
});

test("ws_shim.js exact paths and INTERNAL_ROUTE_PREFIXES match static_shell_manifest.js", () => {
  const shimSrc = fs.readFileSync(path.join(ROOT, "public/ws_shim.js"), "utf8");
  const exactStart = shimSrc.indexOf("const BLOCKED_FORM_EXACT_PATHS = new Set([");
  const exactEnd = shimSrc.indexOf("]);", exactStart);
  assert.ok(exactStart >= 0 && exactEnd > exactStart);
  const shimExact = extractQuotedSet(shimSrc.slice(exactStart, exactEnd));

  const prefStart = shimSrc.indexOf("const BLOCKED_FORM_PREFIXES = [");
  const prefEnd = shimSrc.indexOf("];", prefStart);
  assert.ok(prefStart >= 0 && prefEnd > prefStart);
  const shimPrefixes = extractQuotedSet(shimSrc.slice(prefStart, prefEnd));

  assert.deepEqual(
    [...shimExact].sort(),
    [...STATIC_SHELL_EXACT_PATHS].sort(),
    "ws_shim.js blocked exact paths must match static_shell_manifest.js"
  );
  assert.deepEqual(
    [...shimPrefixes].sort(),
    [...INTERNAL_ROUTE_PREFIXES].sort(),
    "ws_shim.js blocked prefixes must match INTERNAL_ROUTE_PREFIXES"
  );
  assert.ok(shimPrefixes.includes(RESERVED_PHX_PREFIX), "ws_shim.js must include /__phx prefix");
});

test("preview_nav.js matches manifest, blocks /__phx + /s/ + /c/, and does not shadow guest routes", () => {
  assert.deepEqual([...PREVIEW_EXACT_PATHS], [...STATIC_SHELL_EXACT_PATHS]);

  for (const exactPath of STATIC_SHELL_EXACT_PATHS) {
    assert.equal(isBlockedPreviewPathname(exactPath), true, `preview_nav must block ${exactPath}`);
    assert.equal(normalizePreviewRouteInput(exactPath).ok, false);
  }
  for (const prefix of INTERNAL_ROUTE_PREFIXES) {
    assert.equal(isBlockedPreviewPathname(prefix), true, `preview_nav must block bare ${prefix}`);
    assert.equal(isBlockedPreviewPathname(`${prefix}/nested/file.js`), true);
  }

  // Share paths pre-blocked in preview_nav.js for UX parity with sw.js and ws_shim.js
  assert.equal(SHARE_ROOM_PATH_RE.test("/s/abcdefghijkl12"), true);
  assert.equal(SHARE_CLUSTER_PATH_RE.test("/c/abcdefghijklmnopqrstuvwxyz"), true);
  assert.equal(isBlockedPreviewPathname("/s/abcdefghijkl12"), true);
  assert.equal(isBlockedPreviewPathname("/s/abcdefghijkl12/"), true);
  assert.equal(isBlockedPreviewPathname("/c/abcdefghijklmnopqrstuvwxyz"), true);
  assert.equal(isBlockedPreviewPathname("/%73/abcdefghijkl12"), true);
  assert.equal(isBlockedPreviewPathname("/%63/abcdefghijklmnopqrstuvwxyz"), true);

  // Reserved /__phx/ namespace must NOT shadow common guest Phoenix routes
  for (const guestRoute of [
    "/share/42",
    "/styles/app.css",
    "/cluster/nodes",
    "/ide/projects",
    "/shared/assets/logo.png",
    "/p2p/status",
    "/tasks",
  ]) {
    assert.equal(isBlockedPreviewPathname(guestRoute), false, `Guest route shadowed (${guestRoute})`);
    assert.equal(normalizePreviewRouteInput(guestRoute).ok, true, `Guest route rejected (${guestRoute})`);
  }
});

test("sw.js runtime classifies /__phx/* as static shell without shadowing guest Phoenix routes", () => {
  const { isStaticShellPath, isShareShellPath } = loadSwInVm();
  assert.equal(isStaticShellPath("/__phx/shared/static_shell_manifest.js"), true);
  assert.equal(isStaticShellPath("/__phx/ide/core/runtime_env.js"), true);
  assert.equal(isStaticShellPath("/%5f%5fphx/styles/01-base.css", { failClosed: true }), true);
  assert.equal(isShareShellPath("/s/abcdefghijkl12", { failClosed: true }), true);
  assert.equal(isShareShellPath("/c/abcdefghijklmnopqrstuvwxyz", { failClosed: true }), true);

  for (const guestRoute of [
    "/share/42",
    "/styles/app.css",
    "/cluster/nodes",
    "/ide/projects",
    "/shared/assets/logo.png",
    "/p2p/status",
  ]) {
    assert.equal(isStaticShellPath(guestRoute), false, `sw.js shadowed guest route (${guestRoute})`);
  }
});
