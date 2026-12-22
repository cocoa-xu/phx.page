import test from "node:test";
import assert from "node:assert/strict";
import {
  createRuntimeEnv,
  normalizeCodeFontSizePref,
  CODE_FONT_SIZE_STEPS,
  SW_CLAIM_RELOAD_KEY,
} from "../../public/__phx/ide/core/runtime_env.js";
import { createStorageStore } from "../../public/__phx/ide/core/storage_store.js";
import { createTrustStore } from "../../public/__phx/ide/core/trust_store.js";
import { createDbStore, LAST_DB_ENGINE_PREF_KEY } from "../../public/__phx/ide/core/db_store.js";
import { createFileBus } from "../../public/__phx/ide/core/file_bus.js";

function makeMemStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    clear: () => map.clear(),
    _map: map,
  };
}

test("runtime_env scrubs storage on dedicated sandbox origin while preserving SW reload guard", () => {
  const ls = makeMemStorage({ leaked_pref: "1", phx_poc_last_db_engine: "postgres" });
  const ss = makeMemStorage({ [SW_CLAIM_RELOAD_KEY]: "1700000000", stale_share: "abc" });
  const sandboxWin = {
    __PHX_CONFIG__: { isSandboxOrigin: true, primaryOrigin: "https://staging.phx.page" },
    location: {
      href: "https://sandbox-staging.phx.page/?repo=foo/bar",
      origin: "https://sandbox-staging.phx.page",
      hostname: "sandbox-staging.phx.page",
      host: "sandbox-staging.phx.page",
      protocol: "https:",
    },
    localStorage: ls,
    sessionStorage: ss,
  };
  const env = createRuntimeEnv(sandboxWin);
  assert.equal(env.IS_DEDICATED_SANDBOX_ORIGIN, true);
  assert.equal(ls._map.size, 0, "localStorage must be scrubbed on dedicated sandbox origin");
  assert.equal(ss._map.size, 1, "sessionStorage must drop unrelated keys");
  assert.equal(ss.getItem(SW_CLAIM_RELOAD_KEY), "1700000000", "SW reload loop guard must be preserved");
  assert.equal(env.writePref("test", "1"), false, "writePref must no-op on dedicated sandbox origin");
  assert.equal(env.readPref("test"), null);
  assert.equal(env.getCrossOriginSandboxBase(), null);

  assert.equal(normalizeCodeFontSizePref("13.2"), 13);
  assert.equal(normalizeCodeFontSizePref("999"), CODE_FONT_SIZE_STEPS.at(-1));
  assert.equal(normalizeCodeFontSizePref(""), 12.5);
});

test("storage_store P1 fix: showing busy or retry banner NEVER resets opfsUnavailableInSession", () => {
  const store = createStorageStore({ opfsLockSupported: true });
  store.markOpfsUnavailable(true);
  assert.equal(store.getState().opfsUnavailableInSession, true);

  // Showing transient banners must NOT clobber opfsUnavailableInSession
  store.setTempBannerMode("busy");
  assert.equal(store.getState().tempBannerMode, "busy");
  assert.equal(
    store.getState().opfsUnavailableInSession,
    true,
    "P1 regression: setTempBannerMode('busy') must NOT reset opfsUnavailableInSession"
  );

  store.setTempBannerMode("retry");
  assert.equal(
    store.getState().opfsUnavailableInSession,
    true,
    "P1 regression: setTempBannerMode('retry') must NOT reset opfsUnavailableInSession"
  );

  // Explicit sandbox banner cannot be dismissed while sandbox is locked
  store.setTempBannerMode("sandbox");
  store.hideTempBanner({ isSandboxLocked: true });
  assert.equal(store.getState().tempBannerMode, "sandbox");
  store.hideTempBanner({ isSandboxLocked: false });
  assert.equal(store.getState().tempBannerMode, null);

  // Persistent OPFS requires lock + persistent disk + mounted VM and no sandbox lock
  store.markOpfsLockAcquired();
  store.patch({ vmDataDiskPersistent: true, opfsMountedInVm: true });
  assert.equal(store.isPersistentOpfsActive({ sandboxStorageLocked: false }), true);
  assert.equal(store.isPersistentOpfsActive({ sandboxStorageLocked: true }), false);

  store.markOpfsLockExternallyStolen();
  assert.equal(store.getState().storageLostToOtherTab, true);
  assert.equal(store.isPersistentOpfsActive(), false);
});

test("trust_store enforces monotonic sandbox, taint, and API-key locks plus coupled permissions", () => {
  const trust = createTrustStore({ isDedicatedSandboxOrigin: false });
  assert.equal(trust.isSandboxLocked(), false);
  assert.equal(trust.isApiKeysLocked(), false);

  // Vault and API keys couple strictly to allowStorage
  const noStorage = trust.normalizeRequestedPolicy({
    mode: "trust",
    allowStorage: false,
    allowApiKeys: true,
    allowVault: true,
  });
  assert.equal(noStorage.mode, "sandbox");
  assert.equal(noStorage.effectiveAllowStorage, false);
  assert.equal(noStorage.effectiveAllowApiKeys, false);
  assert.equal(noStorage.effectiveAllowVault, false);

  // Locking API keys is monotonic
  trust.lockApiKeys();
  assert.equal(trust.isApiKeysLocked(), true);
  const afterKeyLock = trust.normalizeRequestedPolicy({
    mode: "trust",
    allowStorage: true,
    allowApiKeys: true,
    allowVault: true,
  });
  assert.equal(afterKeyLock.effectiveAllowStorage, true);
  assert.equal(afterKeyLock.effectiveAllowApiKeys, false);
  assert.equal(afterKeyLock.effectiveAllowVault, true);

  // Tainting session locks vault permanently
  trust.taintSession();
  const afterTaint = trust.normalizeRequestedPolicy({
    mode: "trust",
    allowStorage: true,
    allowApiKeys: false,
    allowVault: true,
  });
  assert.equal(afterTaint.effectiveAllowVault, false);

  // Sandbox origin copy includes primary host and zero banned punctuation
  const dedicatedTrust = createTrustStore({
    isDedicatedSandboxOrigin: true,
    configuredPrimaryOrigin: "https://staging.phx.page",
  });
  assert.equal(dedicatedTrust.isSandboxLocked(), true);
  assert.equal(dedicatedTrust.isApiKeysLocked(), true);
  const copy = dedicatedTrust.getSandboxUiCopy();
  assert.ok(copy.bannerText.includes("staging.phx.page"));
  assert.equal(copy.buttonText, "Open my workspace");
});

test("db_store keeps prebootDbEngine distinct from live activeDbEngine and guards pref writes", () => {
  const written = [];
  const db = createDbStore({
    writePref: (k, v) => {
      written.push([k, v]);
      return true;
    },
  });

  db.setPrebootDbEngine("sqlite");
  db.updateLastDbInfo({ engine: "postgres", postgresRunning: true });
  assert.equal(db.getPrebootDbEngine(), "sqlite");
  assert.equal(db.getSnapshot().activeDbEngine, "postgres");

  // Guard refuses writes when sandboxed or OPFS not mounted
  assert.equal(db.persistLastDbEngine("postgres", { sandboxStorageLocked: true, opfsMountedInVm: true }), false);
  assert.equal(db.persistLastDbEngine("postgres", { sandboxStorageLocked: false, opfsMountedInVm: false }), false);
  assert.equal(written.length, 0);

  assert.equal(db.persistLastDbEngine("postgres", { sandboxStorageLocked: false, opfsMountedInVm: true }), true);
  assert.deepEqual(written, [[LAST_DB_ENGINE_PREF_KEY, "postgres"]]);

  db.resetForVmTeardown();
  assert.equal(db.getLastDbInfo().engine, "sqlite");
  assert.equal(db.getLastDbInfo().postgresRunning, false);
});

test("file_bus serializes exclusive mutations, evicts hash cache, and suppresses remote echoes", async () => {
  const notified = [];
  const bus = createFileBus({
    isSyncablePath: (p) => !p.startsWith("_build/"),
    onLocalCodeChange: (paths) => notified.push(paths),
  });

  const order = [];
  const p1 = bus.runWorkspaceExclusive("a", async () => {
    order.push("start-a");
    await new Promise((r) => setTimeout(r, 10));
    order.push("end-a");
  });
  const p2 = bus.runWorkspaceExclusive("b", async () => {
    order.push("start-b");
    order.push("end-b");
  });
  await Promise.all([p1, p2]);
  assert.deepEqual(order, ["start-a", "end-a", "start-b", "end-b"]);

  bus.codeSyncHashCache.set("lib/a.ex", "h1");
  bus.codeSyncHashCache.set("lib/b.ex", "h2");
  bus.evictCodeSyncCacheAndNotify("lib/a.ex");
  assert.equal(bus.codeSyncHashCache.has("lib/a.ex"), false);
  assert.deepEqual(notified, [["lib/a.ex"]]);

  bus.beginRemoteCodeSync();
  bus.evictCodeSyncCacheAndNotify("lib/b.ex");
  bus.endRemoteCodeSync();
  assert.equal(bus.suppressedLocalWritePaths.has("lib/b.ex"), true);
  assert.equal(notified.length, 1);
});
