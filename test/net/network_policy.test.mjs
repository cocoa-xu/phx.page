import test from "node:test";
import assert from "node:assert/strict";

import {
  BROWSER_FETCH_ROUTES,
  DEFAULT_WISP_URL,
  NETWORK_PREFS_STORAGE_KEY,
  OFFICIAL_PHX_ORIGINS,
  PUBLIC_WISP_HOST_RULES,
  buildKernelNetSpec,
  createBlockedToastDeduper,
  isIpLiteral,
  isOfficialPhxOrigin,
  isPrivateNetworkingBlocked,
  isPublicWispTargetAllowed,
  isSandboxHostOrigin,
  parseBlockedNetLog,
  parseHostRules,
  sanitizePersistedNetworkPrefs,
  serializePersistedNetworkPrefs,
  summarizeNetworkRouting,
  validateIrohOptions,
  validateTailscaleOptions,
  validateWispUrl,
} from "../../public/__phx/ide/net/network_policy.js";
import {
  IROH_PUBLIC_RELAY_PRESETS,
  matchIrohRelayPreset,
} from "../../public/__phx/ide/net/iroh_policy.js";
import {
  buildRouteModel,
  createNetworkTelemetry,
  formatBytes,
  formatRate,
  formatShortEndpointId,
  resolveNetworkUiStatus,
} from "../../public/__phx/ide/net/network_telemetry.js";
import { createTrustStore } from "../../public/__phx/ide/core/trust_store.js";
import { createNetworkController } from "../../public/__phx/ide/net/network_controller.js";
import { createNetworkModalUi } from "../../public/__phx/ide/net/network_modal_ui.js";
import { resolveBootPresetConfig } from "../../public/__phx/ide/vm/disk_specs.js";
import {
  basePrebootShellCommands,
  assertManifestByteBudget,
} from "../../scripts/lib/preboot_common.mjs";

test("PUBLIC_WISP_HOST_RULES has exact 62 valid rules matching wss://wisp.phx.page/ and enforces host/subdomain/port/IP boundaries", () => {
  assert.equal(DEFAULT_WISP_URL, "wss://wisp.phx.page/");
  assert.equal(PUBLIC_WISP_HOST_RULES.length, 62);
  const parsed = parseHostRules(PUBLIC_WISP_HOST_RULES);
  assert.equal(parsed.length, 62);

  // Allowed exact & wildcard public dev, AI, CDN, and managed DB targets
  const allowedTargets = [
    ["hex.pm", 443],
    ["repo.hex.pm", 443],
    ["builds.hex.pm", 443],
    ["elixir-lang.org", 443],
    ["docs.elixir-lang.org", 443],
    ["erlang.org", 443],
    ["www.erlang.org", 443],
    ["github.com", 443],
    ["API.GITHUB.COM.", 443],
    ["raw.githubusercontent.com", 443],
    ["deb.debian.org", 80],
    ["deb.debian.org", 443],
    ["security.debian.org", 80],
    ["ftp.debian.org", 443],
    ["registry.npmjs.org", 443],
    ["cdn.jsdelivr.net", 443],
    ["api.anthropic.com", 443],
    ["api.openai.com", 443],
    ["generativelanguage.googleapis.com", 443],
    ["api.deepseek.com", 443],
    ["openrouter.ai", 443],
    ["ep-demo-123.us-east-2.aws.neon.tech", 443],
    ["ep-demo-123.us-east-2.aws.neon.tech", 5432],
    ["ep-demo-123.us-east-2.aws.neon.tech", 6543],
    ["db.proj123.supabase.co", 5432],
    ["aws-0-us-west-1.pooler.supabase.com", 6543],
    ["free-tier.aws-us-east-1.cockroachlabs.cloud", 26257],
    ["aws.connect.psdb.cloud", 3306],
    ["aws.connect.psdb.cloud", 6432],
    ["mydb-org.turso.io", 443],
    ["dpg-123.oregon-postgres.render.com", 5432],
    ["pg-1.aivencloud.com", 5432],
    ["db.prisma.io", 5432],
    ["accelerate.prisma-data.net", 443],
    ["abc.tsdb.cloud.timescale.com", 5432],
    ["us-east-1.sql.xata.sh", 5432],
    ["wise-owl.upstash.io", 6379],
    ["my.db.postgresbridge.com", 5432],
    ["us-west-2.db.thenile.dev", 5432],
    ["org-inst.tembo.io", 5432],
    ["app-do-user.db.ondigitalocean.com", 25060],
    ["myserver.postgres.database.azure.com", 5432],
    ["mydb.abc123.us-east-1.rds.amazonaws.com", 5432],
  ];
  for (const [host, port] of allowedTargets) {
    assert.equal(isPublicWispTargetAllowed(host, port), true, `Expected ${host}:${port} allowed`);
  }

  // Subdomain boundary checks (wildcard must NOT match bare apex or suffix-spoofed domain)
  const boundaryBlocked = [
    ["neon.tech", 5432],
    ["supabase.co", 5432],
    ["supabase.com", 443],
    ["rds.amazonaws.com", 5432],
    ["upstash.io", 6379],
    ["evilneon.tech", 5432],
    ["not-hex.pm", 443],
    ["evilgithub.com", 443],
    ["fake.github.com", 443],
  ];
  for (const [host, port] of boundaryBlocked) {
    assert.equal(isPublicWispTargetAllowed(host, port), false, `Expected ${host}:${port} blocked`);
  }

  // Strict port binding checks
  const portBlocked = [
    ["hex.pm", 80],
    ["github.com", 22],
    ["api.openai.com", 5432],
    ["deb.debian.org", 22],
    ["mydb.us-east-1.rds.amazonaws.com", 443],
    ["dpg-123.oregon-postgres.render.com", 443],
    ["wise-owl.upstash.io", 5432],
    ["hex.pm", 0],
    ["hex.pm", 65536],
    ["hex.pm", -1],
  ];
  for (const [host, port] of portBlocked) {
    assert.equal(isPublicWispTargetAllowed(host, port), false, `Expected ${host}:${port} blocked`);
  }

  // Bare IP literals (IPv4, IPv6, hex, decimal, octal, cloud metadata) MUST ALWAYS be blocked
  const ipBlocked = [
    ["127.0.0.1", 443],
    ["169.254.169.254", 80],
    ["10.0.0.1", 5432],
    ["8.8.8.8", 443],
    ["[::1]", 443],
    ["::1", 443],
    ["fe80::1", 443],
    ["0x7f000001", 443],
    ["2130706433", 443],
    ["0177.0.0.1", 443],
    ["example.com", 443],
    ["internal.corp", 5432],
  ];
  for (const [host, port] of ipBlocked) {
    assert.equal(isPublicWispTargetAllowed(host, port), false, `Expected ${host}:${port} blocked`);
  }
  assert.equal(isIpLiteral("127.0.0.1"), true);
  assert.equal(isIpLiteral("[::1]"), true);
  assert.equal(isIpLiteral("0x7f000001"), true);
  assert.equal(isIpLiteral("hex.pm"), false);

  // Layer 2 CORS direct browser fetch() routes
  assert.deepEqual(Object.keys(BROWSER_FETCH_ROUTES).sort(), [
    "api.github.com",
    "cdn.jsdelivr.net",
    "esm.sh",
    "raw.githubusercontent.com",
    "registry.npmjs.org",
    "unpkg.com",
  ]);
});

test("validateWispUrl enforces wss:, loopback-only ws:, Wisp v1 trailing slash, and rejects credentials/fragments/control chars", () => {
  assert.deepEqual(validateWispUrl("wss://wisp.example.com", "https://phx.page"), {
    ok: true,
    url: "wss://wisp.example.com/",
  });
  assert.deepEqual(validateWispUrl("wss://wisp.example.com/relay", "https://phx.page"), {
    ok: true,
    url: "wss://wisp.example.com/relay/",
  });
  assert.deepEqual(validateWispUrl("wss://wisp.example.com/wisp?tok=1", "https://phx.page"), {
    ok: true,
    url: "wss://wisp.example.com/wisp/?tok=1",
  });
  assert.deepEqual(validateWispUrl("ws://localhost:8080", "https://phx.page"), {
    ok: true,
    url: "ws://localhost:8080/",
  });
  assert.deepEqual(validateWispUrl("ws://127.0.0.1:9000/wisp", "http://127.0.0.1:8080"), {
    ok: true,
    url: "ws://127.0.0.1:9000/wisp/",
  });

  const rejected = [
    "",
    "   ",
    null,
    "https://wisp.example.com/",
    "http://wisp.example.com/",
    "javascript:alert(1)",
    "ws://wisp.example.com/",
    "ws://10.0.0.5:8080/",
    "wss://user:pass@wisp.example.com/",
    "wss://user@wisp.example.com/",
    "wss://wisp.example.com/#frag",
    "wss://wisp.example.com/bad path",
    "wss://wisp.example.com/\r\nX-Inject: 1",
  ];
  for (const bad of rejected) {
    assert.equal(validateWispUrl(bad, "https://phx.page").ok, false, `Expected reject for ${JSON.stringify(bad)}`);
    assert.equal(validateWispUrl(bad, "http://127.0.0.1:8080").ok, false, `Expected reject on HTTP for ${JSON.stringify(bad)}`);
  }
});

test("validateTailscaleOptions validates HTTPS controlURL and persisted prefs strictly strip authKey and state", () => {
  assert.deepEqual(validateTailscaleOptions({ enabled: false }), { ok: true, spec: null });

  const valid = validateTailscaleOptions({
    enabled: true,
    controlURL: "https://headscale.example.com/",
    authKey: "demo-preauth-token-12345",
    exitNode: "100.64.0.1",
  });
  assert.equal(valid.ok, true);
  assert.deepEqual(valid.spec, {
    ephemeral: true,
    hostname: "phx-page",
    controlURL: "https://headscale.example.com",
    authKey: "demo-preauth-token-12345",
    exitNode: "100.64.0.1",
  });

  assert.equal(validateTailscaleOptions({ enabled: true, controlURL: "http://headscale.example.com" }).ok, false);
  assert.equal(validateTailscaleOptions({ enabled: true, controlURL: "https://u:p@headscale.example.com" }).ok, false);
  assert.equal(validateTailscaleOptions({ enabled: true, authKey: "bad key with space" }).ok, false);
  assert.equal(validateTailscaleOptions({ enabled: true, exitNode: "bad;rm -rf /" }).ok, false);

  // Session-only enforcement: authKey and state MUST NEVER be serialized or hydrated from localStorage
  const serialized = serializePersistedNetworkPrefs({
    mode: "custom",
    customWispUrl: "wss://relay.example.com/",
    tailscale: {
      enabled: true,
      controlURL: "https://headscale.example.com",
      authKey: "demo-preauth-TOP-SECRET",
      state: { privateKey: "SUPER-SECRET" },
      exitNode: "my-exit",
    },
  });
  assert.equal(serialized.includes("TOP-SECRET"), false);
  assert.equal(serialized.includes("SUPER-SECRET"), false);
  assert.equal(serialized.includes("authKey"), false);

  const hydrated = sanitizePersistedNetworkPrefs({
    mode: "public",
    tailscale: { enabled: true, authKey: "injected-from-storage", exitNode: "node1" },
  });
  assert.equal(hydrated.tailscale.authKey, "");
  assert.equal(hydrated.tailscale.exitNode, "node1");
});

test("buildKernelNetSpec handles manifestHasNet gating, official origins, local dev offline fallback, BYO Wisp, and Tailscale", () => {
  // Backwards-compatible pre-net snapshot MUST return undefined
  assert.equal(
    buildKernelNetSpec({ mode: "public" }, { pageOrigin: "https://phx.page", manifestHasNet: false }),
    undefined
  );
  assert.equal(
    buildKernelNetSpec(
      { mode: "custom", customWispUrl: "wss://wisp.example.com/", tailscale: { enabled: true } },
      { pageOrigin: "https://phx.page", manifestHasNet: false }
    ),
    undefined
  );

  // All 4 official phx.page origins get public Wisp relay + 62 hostRules + Layer 2 fetch routes
  for (const origin of OFFICIAL_PHX_ORIGINS) {
    assert.equal(isOfficialPhxOrigin(origin), true);
    const spec = buildKernelNetSpec({ mode: "public" }, { pageOrigin: origin, manifestHasNet: true });
    assert.equal(spec.kind, "net");
    assert.equal(spec.backend.kind, "wisp");
    assert.deepEqual(spec.backend.servers, [DEFAULT_WISP_URL]);
    assert.equal(spec.backend.hostRules.length, 62);
    assert.deepEqual(spec.backend.routes, BROWSER_FETCH_ROUTES);
    assert.equal(spec.tailscale, undefined);
  }

  // Local dev origins default to offline in "public" mode so tests never hit Origin 403
  for (const localOrigin of ["http://127.0.0.1:8080", "http://localhost:8080", "https://untrusted.example"]) {
    assert.equal(isOfficialPhxOrigin(localOrigin), false);
    const spec = buildKernelNetSpec({ mode: "public" }, { pageOrigin: localOrigin, manifestHasNet: true });
    assert.deepEqual(spec, { kind: "net", backend: { kind: "offline" } });
  }

  // Custom BYO Wisp mode works on localhost and official origins with NO hostRules restriction
  const customSpec = buildKernelNetSpec(
    {
      mode: "custom",
      customWispUrl: "wss://my-relay.example.com/wisp",
      tailscale: { enabled: true, authKey: "demo-preauth-1", exitNode: "exit-1" },
    },
    { pageOrigin: "http://127.0.0.1:8080", manifestHasNet: true }
  );
  assert.equal(customSpec.kind, "net");
  assert.equal(customSpec.backend.kind, "wisp");
  assert.deepEqual(customSpec.backend.servers, ["wss://my-relay.example.com/wisp/"]);
  assert.equal("hostRules" in customSpec.backend, false);
  assert.deepEqual(customSpec.backend.routes, BROWSER_FETCH_ROUTES);
  assert.equal(customSpec.tailscale.authKey, "demo-preauth-1");
  assert.equal(customSpec.tailscale.exitNode, "exit-1");

  // Offline mode with Tailscale
  const offlineTs = buildKernelNetSpec(
    { mode: "offline", tailscale: { enabled: true } },
    { pageOrigin: "https://phx.page", manifestHasNet: true }
  );
  assert.equal(offlineTs.backend.kind, "offline");
  assert.equal(offlineTs.tailscale.hostname, "phx-page");
});

test("parseBlockedNetLog and createBlockedToastDeduper parse logs and deduplicate within 30s cooldown", () => {
  assert.deepEqual(parseBlockedNetLog("[net] wisp blocked: example.com:443"), {
    host: "example.com",
    port: 443,
  });
  assert.deepEqual(parseBlockedNetLog("[net] wisp blocked: 169.254.169.254:80"), {
    host: "169.254.169.254",
    port: 80,
  });
  assert.deepEqual(parseBlockedNetLog("[net] wisp blocked: [::1]:5432"), {
    host: "[::1]",
    port: 5432,
  });
  assert.equal(parseBlockedNetLog("[net] wisp connected"), null);
  assert.equal(parseBlockedNetLog("[net] wisp blocked: bad:99999"), null);
  assert.equal(parseBlockedNetLog(""), null);

  let clock = 100_000;
  const deduper = createBlockedToastDeduper({ cooldownMs: 30_000, maxHistory: 3, now: () => clock });
  const r1 = deduper.record({ host: "example.com", port: 443 });
  assert.equal(r1.shouldToast, true);
  assert.equal(r1.entry.count, 1);

  clock += 5_000;
  const r2 = deduper.record({ host: "example.com", port: 443 });
  assert.equal(r2.shouldToast, false);
  assert.equal(r2.entry.count, 2);

  // Different port toasts independently
  const r3 = deduper.record({ host: "example.com", port: 8443 });
  assert.equal(r3.shouldToast, true);

  // After 30s cooldown elapses, same host:port toasts again
  clock += 26_000;
  const r4 = deduper.record({ host: "example.com", port: 443 });
  assert.equal(r4.shouldToast, true);
  assert.equal(r4.entry.count, 3);

  // Enforces maxHistory cap
  deduper.record({ host: "a.test", port: 80 });
  deduper.record({ host: "b.test", port: 80 });
  assert.equal(deduper.getHistory().length, 3);
  deduper.clear();
  assert.equal(deduper.getHistory().length, 0);
});

test("resolveBootPresetConfig propagates manifestHasNet and preboot commands/manifest stay within budget", () => {
  const sha = "a".repeat(64);
  const oldManifest = {
    images: { debian: { url: "/d" }, livemdRuntime: { url: "/r" }, phxPoc: { url: "/p" } },
    presets: { "4c-1g": { cpus: 4, memoryMiB: 1024, shm: true, url: "/s", rawSha256: sha, rawBytes: 100 } },
  };
  const oldPlan = resolveBootPresetConfig({ presetKey: "4c-1g", manifest: oldManifest, crossOriginIsolated: true });
  assert.equal(oldPlan.manifestHasNet, false);

  const newManifest = {
    version: "poc-0.4.0",
    defaultPreset: "4c-1g",
    net: true,
    images: {
      debian: { url: "/distros/debian.erofs", bytes: 77791232, sha256: sha, identity: "distro erofs size=77791232" },
      livemdRuntime: { url: "/distros/livemd-runtime.erofs", bytes: 61677568, sha256: sha },
      phxPoc: { url: "/dist/phx-poc.erofs", bytes: 118497280, sha256: sha },
      cdpHeadless: { url: "/dist/cdp-headless.erofs", device: "/dev/wde", bytes: 143818752, sha256: sha },
      postgres: { url: "/dist/postgres.erofs", device: "/dev/wdf", bytes: 30912512, sha256: sha },
    },
    presets: Object.fromEntries(
      ["1c-1g", "4c-1g", "8c-2g"].map((k) => [
        k,
        {
          cpus: 4,
          memoryMiB: 1024,
          shm: true,
          net: true,
          url: `/dist/phx-preboot-${k}.kwsnap.zst`,
          rawBytes: 200122912,
          rawSha256: sha,
          postgres: {
            url: `/dist/phx-preboot-pg-${k}.kwsnap.zst`,
            rawBytes: 201242214,
            rawSha256: sha,
            net: true,
          },
        },
      ])
    ),
  };
  const newPlan = resolveBootPresetConfig({ presetKey: "4c-1g", manifest: newManifest, crossOriginIsolated: true });
  assert.equal(newPlan.manifestHasNet, true);

  const manifestBytes = Buffer.byteLength(JSON.stringify(newManifest) + "\n", "utf8");
  assert.equal(assertManifestByteBudget(newManifest, manifestBytes), 3072);
  assert.ok(manifestBytes < 2600, `Expected net-enabled manifest well under 3072 bytes, got ${manifestBytes}`);

  const prebootSh = basePrebootShellCommands({ mountPostgres: false }).join("\n");
  assert.ok(prebootSh.includes("/sys/class/net/eth0"));
  assert.ok(prebootSh.includes("nameserver 10.0.2.3"));
});

test("createNetworkController handles blocked-host toast, Tailscale events, and session-only authKey storage", async () => {
  const prefs = new Map();
  const logs = [];
  const bootCalls = [];

  const makeEl = () => {
    const classes = new Set();
    const listeners = new Map();
    const attrs = new Map();
    return {
      textContent: "",
      title: "",
      className: "",
      children: [],
      classList: {
        add: (...cs) => cs.forEach((c) => classes.add(c)),
        remove: (...cs) => cs.forEach((c) => classes.delete(c)),
        contains: (c) => classes.has(c),
        toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
      },
      addEventListener: (ev, fn) => listeners.set(ev, fn),
      setAttribute: (k, v) => attrs.set(k, v),
      getAttribute: (k) => attrs.get(k),
      append: (...nodes) => {
        for (const n of nodes) if (n) listeners.set(`child_${Math.random()}`, n);
      },
      replaceChildren: (...nodes) => {
        attrs.set("__children", nodes);
      },
    };
  };

  const elements = {
    "btn-network-settings": makeEl(),
    "net-btn-dot": makeEl(),
    "net-btn-label": makeEl(),
    "network-settings-modal": makeEl(),
    "network-settings-root": makeEl(),
    "net-blocked-toast": makeEl(),
  };
  elements["network-settings-modal"].classList.add("hidden");
  elements["net-blocked-toast"].classList.add("hidden");

  const doc = { createElement: () => makeEl() };
  const actions = {
    logVm: (line) => logs.push(line),
    bootPreset: async (key, opts) => bootCalls.push({ key, opts }),
  };
  const ctx = {
    doc,
    win: { location: { origin: "https://phx.page" } },
    $: (id) => elements[id] || null,
    state: { bootGen: 1, currentPresetKey: "4c-1g", manifest: { net: true, defaultPreset: "4c-1g", presets: { "4c-1g": { net: true } } } },
    stores: {
      runtimeEnv: {
        readPref: (k) => prefs.get(k) ?? null,
        writePref: (k, v) => prefs.set(k, String(v)),
      },
      modalManager: { registerModal: () => {}, noteOpened: () => {}, noteClosed: () => {} },
    },
    actions,
    register: (m) => Object.assign(actions, m),
  };

  const ctrl = createNetworkController(ctx);
  const spec = ctrl.getKernelNetSpec({ manifestHasNet: true });
  assert.equal(spec.backend.kind, "wisp");
  assert.deepEqual(spec.backend.servers, [DEFAULT_WISP_URL]);

  // Blocked log triggers toast in public mode
  ctrl.handleKernelLog("[net] wisp blocked: secret.internal:5432", 1);
  assert.equal(elements["net-blocked-toast"].classList.contains("hidden"), false);
  assert.equal(ctrl.getNetworkSnapshot().blockedHistory.length, 1);

  // Tailscale authurl rejects javascript: and accepts https:
  ctrl.handleTailscaleEvent({ type: "authurl", url: "javascript:alert(1)" }, 1);
  assert.equal(ctrl.getNetworkSnapshot().tailscaleAuthUrl, "");
  ctrl.handleTailscaleEvent({ type: "authurl", url: "https://login.tailscale.com/a/abc123" }, 1);
  assert.equal(ctrl.getNetworkSnapshot().tailscaleAuthUrl, "https://login.tailscale.com/a/abc123");

  // Apply custom Wisp + Tailscale authKey -> persists Wisp URL, NEVER persists authKey, triggers bootPreset
  const applyRes = await ctrl.applyNetworkConfig({
    mode: "custom",
    customWispUrl: "wss://relay.example.com/wisp",
    tailscale: { enabled: true, authKey: "demo-preauth-RAM-ONLY", exitNode: "exit-1" },
  });
  assert.equal(applyRes.ok, true);
  assert.equal(bootCalls.length, 1);
  assert.equal(bootCalls[0].key, "4c-1g");
  assert.equal(prefs.has(NETWORK_PREFS_STORAGE_KEY), true);
  const persistedRaw = prefs.get(NETWORK_PREFS_STORAGE_KEY);
  assert.equal(persistedRaw.includes("wss://relay.example.com/wisp/"), true);
  assert.equal(persistedRaw.includes("RAM-ONLY"), false, "authKey MUST NEVER be persisted to localStorage");
  assert.equal(persistedRaw.includes("authKey"), false);

  // Next VM boot receives custom Wisp + RAM-only authKey
  const nextSpec = ctrl.getKernelNetSpec({ manifestHasNet: true });
  assert.equal(nextSpec.backend.kind, "wisp");
  assert.deepEqual(nextSpec.backend.servers, ["wss://relay.example.com/wisp/"]);
  assert.equal("hostRules" in nextSpec.backend, false);
  assert.equal(nextSpec.tailscale.authKey, "demo-preauth-RAM-ONLY");
  assert.equal(nextSpec.tailscale.exitNode, "exit-1");
  assert.ok(logs.some((l) => l.includes("secret.internal:5432")));
});

test("URL validators reject overlong URLs, backslashes, and malformed hostnames", () => {
  const longWisp = `wss://wisp.example.com/${"a".repeat(500)}/`;
  assert.equal(validateWispUrl(longWisp, "https://phx.page").ok, false);
  assert.equal(validateWispUrl("wss://wisp.example.com\\evil/", "https://phx.page").ok, false);
  assert.equal(validateWispUrl("wss://..example.com/", "https://phx.page").ok, false);
  assert.equal(validateWispUrl("wss://.example.com/", "https://phx.page").ok, false);
  assert.equal(validateWispUrl("wss://bad..example.com/", "https://phx.page").ok, false);

  const longControl = `https://headscale.example.com/${"a".repeat(500)}`;
  assert.equal(validateTailscaleOptions({ enabled: true, controlURL: longControl }).ok, false);
  assert.equal(
    validateTailscaleOptions({ enabled: true, controlURL: "https://headscale.example.com\\evil" }).ok,
    false
  );
  assert.equal(
    validateTailscaleOptions({ enabled: true, controlURL: "https://bad..example.com" }).ok,
    false
  );
});

test("createNetworkController forwards non-[net] diagnostics, matches exact TailscaleState values, redacts tooltip tokens, and confirms dirty edits before mutating state", async () => {
  const prefs = new Map();
  const logs = [];
  const bootCalls = [];
  const consoleWarns = [];
  const origConsoleWarn = console.warn;
  console.warn = (...args) => consoleWarns.push(args.join(" "));

  try {
    let dirtyFiles = ["lib/demo_web/live/home_live.ex"];
    let confirmResponse = false;
    let confirmCalls = 0;

    const makeEl = () => {
      const classes = new Set();
      const attrs = new Map();
      return {
        textContent: "",
        title: "",
        className: "",
        classList: {
          add: (...cs) => cs.forEach((c) => classes.add(c)),
          remove: (...cs) => cs.forEach((c) => classes.delete(c)),
          contains: (c) => classes.has(c),
          toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
        },
        addEventListener: () => {},
        setAttribute: (k, v) => attrs.set(k, v),
        getAttribute: (k) => attrs.get(k),
        append: () => {},
        replaceChildren: () => {},
      };
    };

    const elements = {
      "btn-network-settings": makeEl(),
      "net-btn-dot": makeEl(),
      "net-btn-label": makeEl(),
      "network-settings-modal": makeEl(),
      "network-settings-root": makeEl(),
      "net-blocked-toast": makeEl(),
    };
    elements["network-settings-modal"].classList.add("hidden");
    elements["net-blocked-toast"].classList.add("hidden");

    const actions = {
      logVm: (line) => logs.push(line),
      getDirtyEditorFiles: () => dirtyFiles,
      bootPreset: async (key, opts) => bootCalls.push({ key, opts }),
    };
    const ctx = {
      doc: { createElement: () => makeEl() },
      win: {
        location: { origin: "https://phx.page" },
        confirm: () => {
          confirmCalls += 1;
          return confirmResponse;
        },
      },
      $: (id) => elements[id] || null,
      state: {
        vm: { active: true },
        bootGen: 1,
        currentPresetKey: "4c-1g",
        manifest: { defaultPreset: "4c-1g", presets: { "4c-1g": { postgres: { net: true } } } },
      },
      stores: {
        runtimeEnv: {
          readPref: (k) => prefs.get(k) ?? null,
          writePref: (k, v) => prefs.set(k, String(v)),
        },
        modalManager: { registerModal: () => {}, noteOpened: () => {}, noteClosed: () => {} },
      },
      actions,
      register: (m) => Object.assign(actions, m),
    };

    const ctrl = createNetworkController(ctx);
    assert.equal(ctrl.getNetworkSnapshot().manifestHasNet, true);

    // Non-[net] diagnostics forward to console.warn; [tailscale] routes to logVm
    ctrl.handleKernelLog("[jit] compiled 42 blocks", 1);
    ctrl.handleKernelLog("[tailscale] starting derp session", 1);
    assert.deepEqual(consoleWarns, ["[jit] compiled 42 blocks"]);
    assert.ok(logs.includes("[tailscale] starting derp session"));

    // Declining dirty-editor confirmation MUST NOT mutate config or persist localStorage
    const cancelledRes = await ctrl.applyNetworkConfig({
      mode: "custom",
      customWispUrl: "wss://relay.example.com/wisp?token=SUPERSECRET",
      tailscale: { enabled: true, authKey: "demo-preauth-1" },
    });
    assert.equal(cancelledRes.ok, false);
    assert.equal(cancelledRes.cancelled, true);
    assert.equal(confirmCalls, 1);
    assert.equal(prefs.size, 0);
    assert.equal(bootCalls.length, 0);
    assert.equal(ctrl.getNetworkSnapshot().config.mode, "public");

    // Accepting dirty confirmation applies config and passes skipDirtyConfirm: true
    confirmResponse = true;
    const okRes = await ctrl.applyNetworkConfig({
      mode: "custom",
      customWispUrl: "wss://relay.example.com/wisp?token=SUPERSECRET",
      tailscale: { enabled: true, controlURL: "https://headscale.example.com", authKey: "demo-preauth-1" },
    });
    assert.equal(okRes.ok, true);
    assert.equal(bootCalls.length, 1);
    assert.equal(bootCalls[0].opts.skipDirtyConfirm, true);

    // Tooltip redacts query token from custom Wisp URL
    assert.equal(elements["btn-network-settings"].title.includes("SUPERSECRET"), false);
    assert.equal(elements["btn-network-settings"].title.includes("wss://relay.example.com/wisp/"), true);

    // Exact hyphenated TailscaleState transitions & authKey clearing after state established
    ctrl.handleTailscaleEvent({ type: "status", status: { state: "starting" } }, 1);
    assert.equal(ctrl.getNetworkSnapshot().uiStatus.dotClass, "is-connecting");
    ctrl.handleTailscaleEvent({ type: "status", status: { state: "needs-login" } }, 1);
    assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Tailscale login");
    ctrl.handleTailscaleEvent({ type: "status", status: { state: "needs-machine-auth" } }, 1);
    assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Tailscale login");
    ctrl.handleTailscaleEvent({ type: "state", state: { nodeKey: "ram-only" } }, 1);
    assert.equal(ctrl.getNetworkSnapshot().config.tailscale.authKey, "");
    ctrl.handleTailscaleEvent({ type: "status", status: { state: "running" } }, 1);
    assert.equal(ctrl.getNetworkSnapshot().uiStatus.dotClass, "is-live");
    assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Wisp + Tailscale");

    // Switching controlURL clears cached tailscaleSessionState
    dirtyFiles = [];
    await ctrl.applyNetworkConfig({
      mode: "custom",
      customWispUrl: "wss://relay.example.com/wisp/",
      tailscale: { enabled: true, controlURL: "https://other-headscale.example.com" },
    });
    const rebuiltSpec = ctrl.getKernelNetSpec({ manifestHasNet: true });
    assert.equal(rebuiltSpec.tailscale.state, undefined);
  } finally {
    console.warn = origConsoleWarn;
  }
});

test("createNetworkModalUi mounts and renders under strict DOM Node.appendChild enforcement", () => {
  class MockNode {
    constructor(tagName) {
      this.tagName = String(tagName).toUpperCase();
      this.className = "";
      this.id = "";
      this.value = "";
      this.checked = false;
      this.disabled = false;
      this.textContent = "";
      this.dataset = {};
      this.style = {};
      this.children = [];
      this.parentNode = null;
      this.attrs = new Map();
      this.listeners = new Map();
      this._classes = new Set();
      this.classList = {
        add: (...cs) => {
          for (const c of cs) if (c) this._classes.add(c);
          this.className = Array.from(this._classes).join(" ");
        },
        remove: (...cs) => {
          for (const c of cs) this._classes.delete(c);
          this.className = Array.from(this._classes).join(" ");
        },
        contains: (c) => this._classes.has(c),
        toggle: (c, force) => {
          const on = force === undefined ? !this._classes.has(c) : Boolean(force);
          if (on) this._classes.add(c);
          else this._classes.delete(c);
          this.className = Array.from(this._classes).join(" ");
          return on;
        },
      };
    }
    get firstChild() {
      return this.children[0] || null;
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        if (child && child.parentNode === this) child.parentNode = null;
      }
      return child;
    }
    remove() {
      if (this.parentNode) this.parentNode.removeChild(this);
    }
    appendChild(child) {
      if (!(child instanceof MockNode)) {
        throw new TypeError("Failed to execute 'appendChild' on 'Node': parameter 1 is not of type 'Node'.");
      }
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) {
        if (n === null || n === undefined) continue;
        this.appendChild(n);
      }
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
      if (k === "class") {
        this._classes = new Set(String(v).split(/\s+/).filter(Boolean));
        this.className = String(v);
      }
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    focus() {}
  }

  const doc = {
    createElement: (tag) => new MockNode(tag),
    createElementNS: (_ns, tag) => new MockNode(tag),
  };
  const rootEl = new MockNode("div");
  const snapshot = {
    config: {
      mode: "public",
      customWispUrl: "",
      tailscale: { enabled: false, controlURL: "", authKey: "", exitNode: "" },
      iroh: {
        enabled: true,
        relayURL: "https://relay.example.com",
        exitProxyTicket: `endpoint${"a".repeat(60)}`,
        services: [
          { alias: "db", ticket: `endpoint${"b".repeat(60)}`, protocol: "dumbpipe", alpn: "" },
          { alias: "raw", ticket: `endpoint${"c".repeat(60)}`, protocol: "raw", alpn: "custom/v1" },
        ],
      },
    },
    pageOrigin: "https://phx.page",
    isOfficialOrigin: true,
    manifestHasNet: true,
    uiStatus: { dotClass: "is-live", pillText: "Iroh", title: "Iroh connected" },
    tailscaleAuthUrl: "https://login.tailscale.com/a/test",
    tailscaleStatus: { state: "needs-login", addresses: ["100.64.0.2"] },
    irohStatus: {
      state: "running",
      endpointId: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      relayURL: "https://use1-1.relay.n0.iroh.link/",
      serviceCount: 2,
      hasExitProxy: true,
    },
    blockedHistory: [{ key: "example.com:443", host: "example.com", port: 443, count: 2 }],
  };

  const ui = createNetworkModalUi({
    ctx: { doc },
    rootEl,
    getSnapshot: () => snapshot,
    onApplyAndRestart: async () => ({ ok: true }),
    onClearBlocked: () => {},
    onClose: () => {},
  });

  // Opening and rendering with blocked history + Tailscale status MUST succeed with zero Node TypeErrors
  ui.open();
  ui.open({ focusCustomOrTailscale: true });

  const findNodesByClass = (node, cls, out = []) => {
    if (node.className && node.className.split(/\s+/).includes(cls)) out.push(node);
    for (const c of node.children) findNodesByClass(c, cls, out);
    return out;
  };
  const aliasInputsBefore = findNodesByClass(rootEl, "net-iroh-alias");
  assert.equal(aliasInputsBefore.length, 2);
  // Re-rendering on background status events MUST reconcile in place (same DOM input references!)
  ui.render();
  const aliasInputsAfter = findNodesByClass(rootEl, "net-iroh-alias");
  assert.equal(aliasInputsAfter.length, 2);
  assert.equal(aliasInputsAfter[0], aliasInputsBefore[0], "Re-render must preserve Iroh alias input node identity");
  assert.equal(aliasInputsAfter[1], aliasInputsBefore[1], "Re-render must preserve second Iroh alias input node identity");

  const collectText = (node) => {
    const parts = [];
    if (node.textContent) parts.push(node.textContent);
    for (const c of node.children) parts.push(collectText(c));
    return parts.join("\n");
  };
  const allText = collectText(rootEl);
  assert.ok(allText.includes("Network Settings"), "Header title must render inside DOM node");
  assert.ok(allText.includes("Overview"), "Overview tab must render");
  assert.ok(allText.includes("Where Traffic Goes"), "Human-readable Where Traffic Goes panel must render");
  assert.ok(allText.includes("Package mirrors"), "Package mirrors label must render");
  assert.ok(allText.includes("All other internet"), "All other internet routing rule must render");
  assert.ok(allText.includes("012345...cdef"), "Iroh status must mask middle of EndpointId showing first 6 and last 4");
  assert.ok(allText.includes("Wisp Relay"), "Peer-level Wisp Relay card title must render");
  assert.ok(allText.includes("Wisp Relay URL"), "Custom Wisp label must render");
  assert.ok(allText.includes("Tailscale"), "Peer-level Tailscale card title must render");
  assert.ok(allText.includes("Control URL (optional)"), "Tailscale Control URL label must render");
  assert.ok(allText.includes("Pre-auth Key (optional)"), "Tailscale Pre-auth Key label must render");
  assert.ok(allText.includes("Exit Node (optional)"), "Tailscale Exit Node label must render");
  assert.ok(allText.includes("Open Tailscale Login"), "Tailscale login link text must render");
  assert.ok(allText.includes("Iroh"), "Peer-level Iroh card title must render");
  assert.ok(allText.includes("P2P QUIC"), "Peer-level Iroh badge must render");
  assert.ok(allText.includes("Internet -> Iroh Upstream Proxy | *.iroh -> Iroh"), "Dynamic routing summary must render");
  assert.ok(allText.includes("P2P Relay (rendezvous)"), "Iroh P2P Relay label must render");
  assert.ok(allText.includes("Auto (n0 global)"), "Iroh Auto n0 global preset chip must render");
  assert.ok(allText.includes("Asia Pacific"), "Iroh Asia Pacific preset chip must render");
  assert.ok(!allText.includes("staging-relay"), "Iroh staging test relays must not appear in presets");
  const headerBadgeDots = findNodesByClass(rootEl, "p2p-status-badge")[0]?.children || [];
  assert.ok(
    headerBadgeDots.some((c) => c.className.includes("p2p-status-dot") && c.className.includes("state-live")),
    "Header status dot inside live badge must carry state-live class (never grey)"
  );
  const infoTips = findNodesByClass(rootEl, "net-iroh-info-tip");
  assert.equal(infoTips.length, 1, "Iroh relay disclaimer hover tip icon must render");
  assert.ok(
    (infoTips[0].getAttribute("data-phx-tip") || "").includes("not affiliated with phx.page"),
    "Iroh hover tip must carry the independent n0 computer disclaimer"
  );
  assert.ok(
    allText.includes("Upstream Proxy Endpoint (general internet, iroh-http-proxy/1)"),
    "Iroh Upstream Proxy label must render"
  );
  assert.ok(
    allText.includes("Run your own Upstream Proxy"),
    "Local collapsible Upstream Proxy guide must render under Upstream Proxy input"
  );
  assert.ok(
    allText.includes("Run dumbpipe for a local port"),
    "Local collapsible dumbpipe guide must render under Service Tunnels"
  );
  assert.ok(allText.includes("Service Tunnels (*.iroh)"), "Iroh Service Tunnels label must render");
  assert.ok(allText.includes("Iroh running"), "Iroh live status must render");
  assert.ok(allText.includes("example.com:443"), "Blocked host history row must render");
});

test("validateIrohOptions, buildKernelNetSpec, and createNetworkController support peer-level Iroh alongside Tailscale with RAM-only keys", async () => {
  const sampleTicketA = `endpoint${"a".repeat(60)}`;
  const sampleTicketB = `endpoint${"b".repeat(60)}`;

  // Production n0 public relay presets (zero staging relays) + matcher
  assert.equal(IROH_PUBLIC_RELAY_PRESETS.length, 5);
  assert.ok(IROH_PUBLIC_RELAY_PRESETS.every((p) => !p.url.includes("staging-relay")));
  assert.equal(matchIrohRelayPreset(""), "auto");
  assert.equal(matchIrohRelayPreset("https://aps1-1.relay.n0.iroh.link/"), "aps1");
  assert.equal(matchIrohRelayPreset("HTTPS://USE1-1.RELAY.N0.IROH.LINK"), "use1");
  assert.equal(matchIrohRelayPreset("https://relay.my-company.com/"), "custom");

  // summarizeNetworkRouting accurately explains all 3-way combinations + offline
  assert.deepEqual(
    summarizeNetworkRouting({ mode: "offline", tailscale: { enabled: false }, iroh: { enabled: false } }, true),
    { offline: true, text: "All transports off. VM runs offline (local preview, OPFS, and P2P Cluster stay active)." }
  );
  assert.deepEqual(
    summarizeNetworkRouting({ mode: "public", tailscale: { enabled: false }, iroh: { enabled: false } }, true),
    { offline: false, text: "Internet -> Built-in Wisp (62 hosts)" }
  );
  assert.deepEqual(
    summarizeNetworkRouting(
      {
        mode: "public",
        tailscale: { enabled: true, exitNode: "" },
        iroh: { enabled: true, exitProxyTicket: "", services: [{ alias: "db", ticket: sampleTicketA }] },
      },
      true
    ),
    { offline: false, text: "Internet -> Built-in Wisp (62 hosts) | *.ts.net -> Tailscale | *.iroh -> Iroh" }
  );
  assert.deepEqual(
    summarizeNetworkRouting(
      {
        mode: "public",
        tailscale: { enabled: true, exitNode: "exit-1" },
        iroh: { enabled: true, exitProxyTicket: sampleTicketA, services: [{ alias: "db", ticket: sampleTicketB }] },
      },
      true
    ),
    { offline: false, text: "Internet -> Tailscale Exit Node | *.ts.net -> Tailscale | *.iroh -> Iroh" }
  );

  // Empty enabled Iroh (neither Upstream Proxy nor Service Tunnel) must fail validation with clear guidance
  const emptyEnabled = validateIrohOptions({ enabled: true, relayURL: "https://aps1-1.relay.n0.iroh.link" });
  assert.equal(emptyEnabled.ok, false);
  assert.ok(emptyEnabled.error.includes("Upstream Proxy Endpoint"));

  // Disabled returns null spec
  assert.deepEqual(validateIrohOptions({ enabled: false }), { ok: true, spec: null });

  // Valid custom relay + exit proxy + dumbpipe & raw services
  const valid = validateIrohOptions({
    enabled: true,
    relayURL: "https://relay.example.com/",
    exitProxyTicket: sampleTicketA,
    services: [
      { alias: "DB.iroh", ticket: sampleTicketA, protocol: "dumbpipe" },
      { alias: "api", ticket: sampleTicketB, protocol: "raw", alpn: "my-proto/1" },
      { alias: "", ticket: "", protocol: "dumbpipe" }, // empty draft row ignored cleanly
    ],
  });
  assert.equal(valid.ok, true);
  assert.deepEqual(valid.spec, {
    relayURL: "https://relay.example.com",
    exitProxyTicket: sampleTicketA,
    services: [
      { alias: "db", ticket: sampleTicketA, protocol: "dumbpipe" },
      { alias: "api", ticket: sampleTicketB, protocol: "raw", alpn: "my-proto/1" },
    ],
  });

  // Security rejections: non-HTTPS relay, backslash, credentials, bad alias, duplicate alias, bad ticket, missing/bad ALPN
  assert.equal(validateIrohOptions({ enabled: true, relayURL: "http://relay.example.com" }).ok, false);
  assert.equal(validateIrohOptions({ enabled: true, relayURL: "https://u:p@relay.example.com" }).ok, false);
  assert.equal(validateIrohOptions({ enabled: true, relayURL: "https://relay.example.com\\evil" }).ok, false);
  assert.equal(validateIrohOptions({ enabled: true, exitProxyTicket: "short" }).ok, false);
  assert.equal(validateIrohOptions({ enabled: true, exitProxyTicket: "endpoint bad space" }).ok, false);
  assert.equal(
    validateIrohOptions({
      enabled: true,
      services: [{ alias: "bad_alias!", ticket: sampleTicketA, protocol: "dumbpipe" }],
    }).ok,
    false
  );
  assert.equal(
    validateIrohOptions({
      enabled: true,
      services: [
        { alias: "db", ticket: sampleTicketA, protocol: "dumbpipe" },
        { alias: "db.iroh", ticket: sampleTicketB, protocol: "dumbpipe" },
      ],
    }).ok,
    false
  );
  assert.equal(
    validateIrohOptions({
      enabled: true,
      services: [{ alias: "raw", ticket: sampleTicketA, protocol: "raw", alpn: "" }],
    }).ok,
    false
  );
  // Stray ALPN on blank row must be rejected, and legacy short node... ticket rejected
  assert.equal(
    validateIrohOptions({
      enabled: true,
      services: [{ alias: "", ticket: "", protocol: "raw", alpn: "custom/v1" }],
    }).ok,
    false
  );
  assert.equal(validateIrohOptions({ enabled: true, exitProxyTicket: "node123456789012345678901234567890" }).ok, false);

  // Coexistence: buildKernelNetSpec supports BOTH tailscale and iroh simultaneously
  const bothSpec = buildKernelNetSpec(
    {
      mode: "offline",
      tailscale: { enabled: true, exitNode: "exit-1" },
      iroh: {
        enabled: true,
        relayURL: "https://relay.example.com",
        exitProxyTicket: sampleTicketA,
        services: [{ alias: "db", ticket: sampleTicketB, protocol: "dumbpipe" }],
      },
    },
    { pageOrigin: "https://phx.page", manifestHasNet: true }
  );
  assert.equal(bothSpec.backend.kind, "offline");
  assert.equal(bothSpec.tailscale.exitNode, "exit-1");
  assert.equal(bothSpec.iroh.relayURL, "https://relay.example.com");
  assert.equal(bothSpec.iroh.exitProxyTicket, sampleTicketA);
  assert.equal(bothSpec.iroh.services.length, 1);

  // Persisted prefs NEVER store secretKeyHex
  const serialized = serializePersistedNetworkPrefs({
    mode: "public",
    iroh: {
      enabled: true,
      relayURL: "https://relay.example.com",
      secretKeyHex: "f".repeat(64),
      services: [{ alias: "db", ticket: sampleTicketA, protocol: "dumbpipe" }],
    },
  });
  assert.equal(serialized.includes("secretKeyHex"), false);
  assert.equal(serialized.includes("f".repeat(64)), false);

  // Controller peer-level status: Iroh alone, Tailscale + Iroh together, and RAM-only secretKeyHex injection
  const prefs = new Map();
  const logs = [];
  const makeEl = () => {
    const classes = new Set();
    return {
      textContent: "",
      title: "",
      className: "",
      classList: {
        add: (...cs) => cs.forEach((c) => classes.add(c)),
        remove: (...cs) => cs.forEach((c) => classes.delete(c)),
        contains: (c) => classes.has(c),
        toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
      },
      addEventListener: () => {},
      setAttribute: () => {},
      append: () => {},
      replaceChildren: () => {},
    };
  };
  const elements = {
    "btn-network-settings": makeEl(),
    "net-btn-dot": makeEl(),
    "net-btn-label": makeEl(),
    "network-settings-modal": makeEl(),
    "network-settings-root": makeEl(),
    "net-blocked-toast": makeEl(),
  };
  elements["network-settings-modal"].classList.add("hidden");
  elements["net-blocked-toast"].classList.add("hidden");

  const actions = { logVm: (l) => logs.push(l), bootPreset: async () => {} };
  const ctx = {
    doc: { createElement: () => makeEl() },
    win: { location: { origin: "https://phx.page" }, crypto: globalThis.crypto },
    $: (id) => elements[id] || null,
    state: { bootGen: 1, currentPresetKey: "4c-1g", manifest: { net: true, defaultPreset: "4c-1g", presets: { "4c-1g": { net: true } } } },
    stores: {
      runtimeEnv: { readPref: (k) => prefs.get(k) ?? null, writePref: (k, v) => prefs.set(k, String(v)) },
      modalManager: { registerModal: () => {}, noteOpened: () => {}, noteClosed: () => {} },
    },
    actions,
    register: (m) => Object.assign(actions, m),
  };

  const ctrl = createNetworkController(ctx);
  await ctrl.applyNetworkConfig({
    mode: "public",
    tailscale: { enabled: true },
    iroh: { enabled: true, services: [{ alias: "db", ticket: sampleTicketA, protocol: "dumbpipe" }] },
  });
  const spec = ctrl.getKernelNetSpec({ manifestHasNet: true });
  assert.match(spec.iroh.secretKeyHex, /^[0-9a-f]{64}$/);
  assert.equal(prefs.get(NETWORK_PREFS_STORAGE_KEY).includes(spec.iroh.secretKeyHex), false);

  ctrl.handleIrohEvent({ type: "status", status: { state: "connecting", endpointId: "abc1234567890", relayURL: "" } }, 1);
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.dotClass, "is-connecting");
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Iroh");

  ctrl.handleIrohEvent({ type: "status", status: { transportId: 2, state: "running", endpointId: "abc1234567890", relayURL: "https://use1-1.relay.n0.iroh.link/" } }, 1);
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.dotClass, "is-live");
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Wisp + Iroh");

  // Superseded older transportId "stopped" event MUST NOT clobber newer live status
  ctrl.handleIrohEvent({ type: "status", status: { transportId: 1, state: "stopped", endpointId: "old", relayURL: "" } }, 1);
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.dotClass, "is-live");
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Wisp + Iroh");

  ctrl.handleTailscaleEvent({ type: "status", status: { state: "running" } }, 1);
  assert.equal(ctrl.getNetworkSnapshot().uiStatus.pillText, "Wisp + Tailscale + Iroh");

  ctrl.handleKernelLog("[iroh] Connected via relay", 1);
  assert.ok(logs.includes("[iroh] Connected via relay"));

  // Telemetry byte/rate formatter, combined eth0 + pkg_proxy delta computation, and human routing rules
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(644), "644 B");
  assert.equal(formatRate(2048), "2.0 KB/s");
  assert.equal(
    formatShortEndpointId("249c01089771abcdef0123456789abcdef0123456789abcdef01234567898f4a"),
    "249c01...8f4a"
  );
  let fakeNow = 1000;
  let fakeNet = { rxBytes: 1000, txBytes: 500, tcpOpened: 2, udpOpened: 0, dns: 3 };
  let fakePkg = { bytesIn: 4000, bytesOut: 200, requests: 1 };
  const tel = createNetworkTelemetry({
    getVmStats: () => ({ net: fakeNet }),
    getPkgStats: () => fakePkg,
    now: () => fakeNow,
  });
  const s1 = tel.getSnapshot();
  assert.equal(s1.totalInBytes, 5000);
  assert.equal(s1.ethInBytes, 1000);
  assert.equal(s1.pkgInBytes, 4000);
  fakeNow = 2000;
  fakeNet = { rxBytes: 3048, txBytes: 1524, tcpOpened: 4, udpOpened: 1, dns: 5 };
  fakePkg = { bytesIn: 14240, bytesOut: 400, requests: 3 };
  const s2 = tel.getSnapshot();
  assert.equal(Math.round(s2.inBps), 12288);
  assert.equal(Math.round(s2.outBps), 1224);
  assert.equal(s2.pkgRequests, 3);
  const rm = buildRouteModel(
    { mode: "public", iroh: { enabled: true, exitProxyTicket: sampleTicketA, services: [] } },
    { pageOrigin: "https://phx.page", isOfficialOrigin: true, manifestHasNet: true }
  );
  assert.deepEqual(rm.hops, ["Guest", "Browser", "Iroh Upstream Proxy", "Internet"]);
  assert.equal(rm.routingRules[0].target, "Package mirrors");
  assert.equal(rm.routingRules[1].via, "Iroh Upstream Proxy (Wisp standby)");
  assert.equal(rm.transports[0].state, "standby");
  assert.equal(rm.transports[0].detail, "Standby (Iroh active)");
  assert.ok(rm.routingRules.every((r) => r.target !== "Plain HTTP CDNs"), "Iroh Upstream Proxy must not falsely claim Wisp HTTP CDN fallback");
  tel.destroy();
});

test("sandbox origins and trustStore sandbox/taint locks hard-block Tailscale, Iroh, and Custom Wisp across policy, controller, and loader", async () => {
  const sampleTicket = "a".repeat(64);
  assert.equal(isSandboxHostOrigin("https://sandbox.phx.page"), true);
  assert.equal(isSandboxHostOrigin("https://sandbox-staging.phx.page"), true);
  assert.equal(isSandboxHostOrigin("https://phx.page"), false);
  assert.equal(isPrivateNetworkingBlocked({ pageOrigin: "https://sandbox.phx.page", isSandboxLocked: false }), true);
  assert.equal(isPrivateNetworkingBlocked({ pageOrigin: "https://phx.page", isSandboxLocked: true }), true);
  assert.equal(isPrivateNetworkingBlocked({ pageOrigin: "https://phx.page", isSandboxLocked: false }), false);

  const aggressiveCfg = {
    mode: "custom",
    customWispUrl: "wss://private-relay.example.com/",
    tailscale: { enabled: true, authKey: "demo-preauth-sandbox", exitNode: "home-exit" },
    iroh: { enabled: true, exitProxyTicket: sampleTicket, services: [{ alias: "db", ticket: sampleTicket, protocol: "dumbpipe" }] },
  };

  // Dedicated sandbox origin strips private networking and downgrades custom Wisp to built-in Public Wisp
  const sandboxSpec = buildKernelNetSpec(aggressiveCfg, {
    pageOrigin: "https://sandbox.phx.page",
    manifestHasNet: true,
    isSandboxLocked: false,
  });
  assert.equal(sandboxSpec.backend.kind, "wisp");
  assert.deepEqual(sandboxSpec.backend.servers, [DEFAULT_WISP_URL]);
  assert.equal(sandboxSpec.backend.hostRules.length, 62);
  assert.equal(sandboxSpec.tailscale, undefined);
  assert.equal(sandboxSpec.iroh, undefined);

  // In-tab sandbox lock on main phx.page strips private networking and preserves offline mode when selected
  const offlineSandboxSpec = buildKernelNetSpec(
    { ...aggressiveCfg, mode: "offline" },
    { pageOrigin: "https://phx.page", manifestHasNet: true, isSandboxLocked: true }
  );
  assert.equal(offlineSandboxSpec.backend.kind, "offline");
  assert.equal(offlineSandboxSpec.tailscale, undefined);
  assert.equal(offlineSandboxSpec.iroh, undefined);

  const sandboxRoute = buildRouteModel(aggressiveCfg, {
    pageOrigin: "https://sandbox.phx.page",
    isOfficialOrigin: true,
    manifestHasNet: true,
    isSandboxLocked: true,
  });
  assert.equal(sandboxRoute.transports[1].detail, "Disabled (sandbox)");
  assert.equal(sandboxRoute.transports[1].locked, true);
  assert.equal(sandboxRoute.transports[2].detail, "Disabled (sandbox)");
  assert.equal(sandboxRoute.transports[2].locked, true);

  const sandboxStatus = resolveNetworkUiStatus({
    config: aggressiveCfg,
    pageOrigin: "https://sandbox.phx.page",
    manifestHasNet: true,
    isSandboxLocked: true,
  });
  assert.equal(sandboxStatus.pillText, "Public Wisp");

  const summary = summarizeNetworkRouting(aggressiveCfg, true, { isSandboxLocked: true });
  assert.equal(summary.text, "Internet -> Built-in Wisp (62 hosts)");

  // Controller runtime test: starts trusted on phx.page with Tailscale + Iroh, then trustStore taints
  const prefs = new Map();
  const makeEl = () => ({
    className: "",
    textContent: "",
    title: "",
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      contains(c) { return this._set.has(c); },
    },
    setAttribute() {},
    removeAttribute() {},
    addEventListener() {},
    replaceChildren() {},
  });
  const elements = {
    "btn-network-settings": makeEl(),
    "net-btn-dot": makeEl(),
    "net-btn-label": makeEl(),
    "network-settings-modal": makeEl(),
    "network-settings-root": makeEl(),
    "net-blocked-toast": makeEl(),
  };
  const trustStore = createTrustStore({ isDedicatedSandboxOrigin: false });
  const actions = { logVm: () => {}, bootPreset: async () => {} };
  const ctx = {
    doc: { createElement: () => makeEl() },
    win: { location: { origin: "https://phx.page" }, crypto: globalThis.crypto },
    $: (id) => elements[id] || null,
    state: { bootGen: 1, currentPresetKey: "4c-1g", manifest: { net: true, defaultPreset: "4c-1g", presets: { "4c-1g": { net: true } } } },
    stores: {
      trustStore,
      runtimeEnv: {
        IS_DEDICATED_SANDBOX_ORIGIN: false,
        readPref: (k) => prefs.get(k) ?? null,
        writePref: (k, v) => prefs.set(k, String(v)),
      },
      modalManager: { registerModal: () => {}, noteOpened: () => {}, noteClosed: () => {} },
    },
    actions,
    register: (m) => Object.assign(actions, m),
  };

  const ctrl = createNetworkController(ctx);
  const applyOk = await ctrl.applyNetworkConfig(
    {
      mode: "public",
      tailscale: { enabled: true, authKey: "demo-preauth-live" },
      iroh: { enabled: true, exitProxyTicket: sampleTicket, services: [] },
    },
    { confirmedPrivateNet: true }
  );
  assert.equal(applyOk.ok, true);
  const bootedSpec = ctrl.getKernelNetSpec({ manifestHasNet: true });
  assert.ok(bootedSpec.tailscale);
  assert.ok(bootedSpec.iroh);
  assert.equal(ctrl.hasActivePrivateNetworking(), true);
  assert.deepEqual(ctrl.getNetworkSnapshot().confirmedTransports.sort(), ["iroh", "tailscale"]);

  // External import detach reports needsVmReboot and clears confirmations
  const detachRes = ctrl.detachPrivateNetworking({ clearSaved: true });
  assert.equal(detachRes.hadActive, true);
  assert.equal(detachRes.needsVmReboot, true);
  assert.deepEqual(ctrl.getNetworkSnapshot().confirmedTransports, []);
  const cleanSpec = ctrl.getKernelNetSpec({ manifestHasNet: true });
  assert.equal(cleanSpec.tailscale, undefined);
  assert.equal(cleanSpec.iroh, undefined);
  assert.equal(ctrl.hasActivePrivateNetworking(), false);

  // Monotonic sandbox taint blocks re-enabling private networking and blocks Iroh WASM loader
  trustStore.taintSession();
  assert.equal(ctrl.isPrivateNetworkingLocked(), true);
  const deniedTs = await ctrl.applyNetworkConfig({ mode: "public", tailscale: { enabled: true } });
  assert.equal(deniedTs.ok, false);
  const deniedIroh = await ctrl.applyNetworkConfig({ mode: "public", iroh: { enabled: true, exitProxyTicket: sampleTicket } });
  assert.equal(deniedIroh.ok, false);
  const deniedCustom = await ctrl.applyNetworkConfig({ mode: "custom", customWispUrl: "wss://relay.example.com/" });
  assert.equal(deniedCustom.ok, false);
  await assert.rejects(() => ctrl.getIrohLoader()({}, {}), /disabled in isolated sandbox mode/i);
});

test("createNetworkModalUi shows restrained first-connect confirmation on trusted origin and disables private transports in sandbox", () => {
  const sampleTicket = "b".repeat(64);
  const makeNode = (tag) => {
    const attrs = new Map();
    const listeners = new Map();
    const classSet = new Set();
    const node = {
      tagName: String(tag).toUpperCase(),
      id: "",
      type: "",
      value: "",
      checked: false,
      disabled: false,
      title: "",
      tabIndex: 0,
      textContent: "",
      children: [],
      parentNode: null,
      style: {},
      classList: {
        add(...cs) { cs.forEach((c) => c && classSet.add(c)); },
        remove(...cs) { cs.forEach((c) => classSet.delete(c)); },
        toggle(c, force) {
          const on = force === undefined ? !classSet.has(c) : Boolean(force);
          if (on) classSet.add(c);
          else classSet.delete(c);
        },
        contains(c) { return classSet.has(c); },
      },
      get className() { return Array.from(classSet).join(" "); },
      set className(v) {
        classSet.clear();
        String(v || "").split(/\s+/).filter(Boolean).forEach((c) => classSet.add(c));
      },
      setAttribute(k, v) { attrs.set(k, String(v)); if (k === "id") this.id = String(v); },
      getAttribute(k) { return attrs.get(k) ?? null; },
      removeAttribute(k) { attrs.delete(k); },
      addEventListener(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      dispatch(ev) {
        for (const fn of listeners.get(ev) || []) fn({ target: this, preventDefault() {}, stopPropagation() {} });
      },
      appendChild(child) {
        if (!child) return child;
        child.parentNode = this;
        this.children.push(child);
        return child;
      },
      append(...nodes) { for (const n of nodes) this.appendChild(n); },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) this.children.splice(idx, 1);
        child.parentNode = null;
      },
      replaceChildren(...nodes) {
        this.children.length = 0;
        for (const n of nodes) this.appendChild(n);
      },
      remove() { this.parentNode?.removeChild(this); },
      focus() {},
    };
    return node;
  };
  const doc = {
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
  };
  const findAll = (root, pred, out = []) => {
    if (!root) return out;
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  };

  let snap = {
    config: { mode: "public", customWispUrl: "", tailscale: { enabled: false, controlURL: "", authKey: "", exitNode: "" }, iroh: { enabled: false, relayURL: "", exitProxyTicket: "", services: [] } },
    pageOrigin: "https://phx.page",
    isOfficialOrigin: true,
    isPrivateNetLocked: false,
    isDedicatedSandboxOrigin: false,
    confirmedTransports: [],
    manifestHasNet: true,
    uiStatus: { dotClass: "is-live", pillText: "Public Wisp", title: "Public Wisp" },
    tailscaleAuthUrl: "",
    tailscaleStatus: null,
    irohStatus: null,
    blockedHistory: [],
  };

  const applyCalls = [];
  const rootEl = makeNode("div");
  const ui = createNetworkModalUi({
    ctx: { doc },
    rootEl,
    telemetry: null,
    getSnapshot: () => snap,
    onApplyAndRestart: async (draft, opts) => {
      applyCalls.push({ draft: JSON.parse(JSON.stringify(draft)), opts });
      if (opts?.confirmedPrivateNet && draft.tailscale?.enabled) {
        snap = { ...snap, confirmedTransports: ["tailscale"] };
      }
      return { ok: true };
    },
    onClearBlocked: () => {},
    onClose: () => {},
  });

  ui.open({ tab: "tailscale" });
  const tsSwitch = findAll(rootEl, (n) => n.getAttribute("aria-label") === "Enable Tailscale")[0];
  tsSwitch.checked = true;
  tsSwitch.dispatch("change");

  const btnApply = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Apply & Restart VM")[0];
  btnApply.dispatch("click");

  // First time enabling Tailscale must open restrained confirmation instead of calling apply immediately
  assert.equal(applyCalls.length, 0);
  const confirmPane = findAll(rootEl, (n) => n.id === "net-private-confirm")[0];
  assert.equal(confirmPane.classList.contains("hidden"), false);
  const confirmTitle = findAll(confirmPane, (n) => n.id === "net-confirm-title")[0];
  assert.equal(confirmTitle.textContent, "Connect this VM to your tailnet?");
  assert.equal(/[\u2013\u2014\u00b7\uff1a]/.test(confirmTitle.textContent), false);

  // Clicking Connect & Restart VM applies with confirmedPrivateNet: true
  const btnConnect = findAll(confirmPane, (n) => n.tagName === "BUTTON" && n.textContent === "Connect & Restart VM")[0];
  btnConnect.dispatch("click");
  assert.equal(applyCalls.length, 1);
  assert.equal(applyCalls[0].opts.confirmedPrivateNet, true);

  // Sandbox lock disables Tailscale and Iroh switches and hides confirmation
  snap = {
    ...snap,
    isPrivateNetLocked: true,
    isDedicatedSandboxOrigin: true,
    config: { ...snap.config, iroh: { enabled: true, relayURL: "", exitProxyTicket: sampleTicket, services: [] } },
  };
  ui.open({ tab: "iroh" });
  const irohSwitch = findAll(rootEl, (n) => n.getAttribute("aria-label") === "Enable Iroh")[0];
  assert.equal(irohSwitch.disabled, true);
  assert.equal(irohSwitch.checked, false);
  assert.equal(tsSwitch.disabled, true);
});
