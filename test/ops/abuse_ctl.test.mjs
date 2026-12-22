import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  parseCliArgs,
  validateTargetId,
  validateSignalAdminUrl,
  parseEnvFileContent,
  loadAbuseConfig,
  buildWranglerKvArgs,
  runAbuseCommand,
} from "../../scripts/abuse_ctl.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

test("abuse_ctl.mjs validation, safe env loading, KV and revoke orchestration, and policy path parity", async () => {
  const VALID_CLUSTER = "abcdef234567abcdef234567ab";
  const VALID_ROOM = "room_test_1234567890";
  const VALID_NS_ID = "0123456789abcdef0123456789abcdef";
  const VALID_SECRET = "k".repeat(40);

  // 1. Strict CLI argument parsing and ID validation
  assert.deepEqual(parseCliArgs(["list"]), { command: "list" });
  assert.deepEqual(parseCliArgs(["--help"]), { command: "help" });
  assert.deepEqual(parseCliArgs(["unban", "cluster", VALID_CLUSTER]), {
    command: "unban",
    kind: "cluster",
    id: VALID_CLUSTER,
    key: `cluster:${VALID_CLUSTER}`,
  });
  assert.deepEqual(parseCliArgs(["status", "room", VALID_ROOM]), {
    command: "status",
    kind: "room",
    id: VALID_ROOM,
    key: `room:${VALID_ROOM}`,
  });
  assert.deepEqual(
    parseCliArgs(["ban", "cluster", VALID_CLUSTER, "--reason", "Phishing lure", "--ref", "INC-42"]),
    {
      command: "ban",
      kind: "cluster",
      id: VALID_CLUSTER,
      key: `cluster:${VALID_CLUSTER}`,
      reason: "Phishing lure",
      ref: "INC-42",
    }
  );

  for (const badArgs of [
    ["unknown"],
    ["list", "extra"],
    ["ban", "enroll", "enr_123456789012"],
    ["ban", "cluster", "NOT_VALID_CLUSTER_ID"],
    ["ban", "cluster", `${VALID_CLUSTER};rm -rf /`],
    ["ban", "room", "short"],
    ["ban", "room", "room_bad;id"],
    ["ban", "cluster", VALID_CLUSTER, "--reason"],
    ["ban", "cluster", VALID_CLUSTER, "--reason", "bad\nline"],
    ["ban", "cluster", VALID_CLUSTER, "--unknown", "x"],
    ["unban", "cluster"],
  ]) {
    assert.throws(() => parseCliArgs(badArgs), `Expected parseCliArgs to reject ${JSON.stringify(badArgs)}`);
  }

  assert.throws(() => validateTargetId("cluster", "BAD"));
  assert.throws(() => validateSignalAdminUrl("http://signal.phx.page"));
  assert.throws(() => validateSignalAdminUrl("https://user:pass@signal.phx.page"));
  assert.equal(validateSignalAdminUrl("https://signal.phx.page/"), "https://signal.phx.page");
  assert.equal(validateSignalAdminUrl("http://127.0.0.1:8787"), "http://127.0.0.1:8787");

  // 2. Safe env file parser and process.env precedence
  const parsedEnv = parseEnvFileContent(
    [
      "# comment line",
      `ABUSE_KV_NAMESPACE_ID="${VALID_NS_ID}"`,
      `export ADMIN_REVOKE_SECRET='${VALID_SECRET}'`,
      "SIGNAL_ADMIN_URL=https://signal-staging.phx.page",
      "invalid_lowercase=ignored",
    ].join("\n")
  );
  assert.equal(parsedEnv.ABUSE_KV_NAMESPACE_ID, VALID_NS_ID);
  assert.equal(parsedEnv.ADMIN_REVOKE_SECRET, VALID_SECRET);
  assert.equal(parsedEnv.SIGNAL_ADMIN_URL, "https://signal-staging.phx.page");
  assert.equal(parsedEnv.invalid_lowercase, undefined);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-abuse-ctl-"));
  try {
    const envFile = path.join(tmpDir, "abuse_admin.env");
    fs.writeFileSync(
      envFile,
      `ABUSE_KV_NAMESPACE_ID=${VALID_NS_ID}\nADMIN_REVOKE_SECRET=${VALID_SECRET}\n`
    );
    const loaded = loadAbuseConfig({
      env: { SIGNAL_ADMIN_URL: "https://signal.phx.page" },
      envFilePath: envFile,
    });
    assert.equal(loaded.namespaceId, VALID_NS_ID);
    assert.equal(loaded.adminRevokeSecret, VALID_SECRET);
    assert.equal(loaded.signalAdminUrl, "https://signal.phx.page");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. Wrangler arg builder prevents namespace flag injection
  assert.throws(() => buildWranglerKvArgs("list", { namespaceId: "--evil" }));
  assert.deepEqual(
    buildWranglerKvArgs("put", {
      namespaceId: VALID_NS_ID,
      key: `cluster:${VALID_CLUSTER}`,
      value: '{"ok":true}',
    }),
    [
      "wrangler",
      "kv",
      "key",
      "put",
      "--remote",
      "--namespace-id",
      VALID_NS_ID,
      `cluster:${VALID_CLUSTER}`,
      '{"ok":true}',
    ]
  );

  // 4. End-to-end mocked runAbuseCommand (ban, status, unban, list) with zero shell interpolation
  const execCalls = [];
  const fetchCalls = [];
  let kvNotFound = false;
  const mockExec = (bin, args, opts) => {
    execCalls.push({ bin, args, opts });
    if (args.includes("get")) {
      if (kvNotFound) {
        const err = new Error("key not found");
        err.stderr = "404 key not found";
        throw err;
      }
      return JSON.stringify({ kind: "cluster", id: VALID_CLUSTER });
    }
    if (args.includes("list")) {
      return JSON.stringify([{ name: `cluster:${VALID_CLUSTER}` }]);
    }
    return "Success";
  };
  const mockFetch = async (url, init) => {
    fetchCalls.push({ url, init });
    return new Response(
      JSON.stringify({ ok: true, kind: "cluster", id: VALID_CLUSTER, closedSockets: 2 }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  const cfg = {
    namespaceId: VALID_NS_ID,
    adminRevokeSecret: VALID_SECRET,
    signalAdminUrl: "https://signal.phx.page",
  };

  const banRes = await runAbuseCommand(
    parseCliArgs(["ban", "cluster", VALID_CLUSTER, "--reason", "Phishing", "--ref", "R-1"]),
    cfg,
    {
      execFileSyncImpl: mockExec,
      fetchImpl: mockFetch,
      nowIso: () => "2026-12-22T00:00:00.000Z",
    }
  );
  assert.equal(banRes.ok, true);
  assert.equal(banRes.revoke.closedSockets, 2);
  assert.equal(execCalls[0].bin, "npx");
  assert.equal(execCalls[0].opts.shell, false);
  assert.equal(execCalls[0].args[3], "put");
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].url, "https://signal.phx.page/__admin/revoke");
  assert.equal(fetchCalls[0].init.headers.Authorization, `Bearer ${VALID_SECRET}`);
  assert.equal(fetchCalls[0].init.headers.Origin, undefined);

  const statusHit = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(statusHit.blocked, true);

  kvNotFound = true;
  const statusMiss = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(statusMiss.blocked, false);

  const status10009 = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: () => {
      const err = new Error(
        `Command failed: npx wrangler kv key get --remote --namespace-id ${VALID_NS_ID} cluster:${VALID_CLUSTER}`
      );
      err.stderr = `A request to the Cloudflare API (/accounts/acct/storage/kv/namespaces/${VALID_NS_ID}/values/cluster:${VALID_CLUSTER}) failed. get key not found [code 10009]`;
      throw err;
    },
  });
  assert.equal(status10009.blocked, false);

  const room401 = "room-demo-401-session-id";
  const statusRoom401 = await runAbuseCommand(parseCliArgs(["status", "room", room401]), cfg, {
    execFileSyncImpl: () => {
      const err = new Error(
        `Command failed: npx wrangler kv key get --remote --namespace-id ${VALID_NS_ID} room:${room401}`
      );
      err.stderr = "ERROR [code: 10009] key not found";
      throw err;
    },
  });
  assert.equal(statusRoom401.blocked, false);

  const fakeAcctId = "fedcba9876543210fedcba9876543210";
  const v4Calls = [];
  const statusV4Miss = await runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: (_bin, args) => {
      v4Calls.push(args);
      if (args.includes("get")) {
        const err = new Error(
          `Failed to fetch https://api.cloudflare.com/client/v4/accounts/${fakeAcctId}/storage/kv/namespaces/${VALID_NS_ID}/values/cluster%3A${VALID_CLUSTER} - 404: Not Found`
        );
        err.stderr = err.message;
        throw err;
      }
      if (args.includes("list")) {
        assert.ok(args.includes("--prefix"));
        assert.ok(args.includes(`cluster:${VALID_CLUSTER}`));
        return "[]\n";
      }
      throw new Error("unexpected call");
    },
  });
  assert.equal(statusV4Miss.blocked, false);
  assert.equal(v4Calls.length, 2);

  await assert.rejects(
    () =>
      runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
        execFileSyncImpl: (_bin, args) => {
          if (args.includes("get")) {
            const err = new Error(
              `Failed to fetch https://api.cloudflare.com/client/v4/accounts/${fakeAcctId}/storage/kv/namespaces/${VALID_NS_ID}/values/cluster%3A${VALID_CLUSTER} - 404: Not Found`
            );
            err.stderr = err.message;
            throw err;
          }
          const listErr = new Error(
            `A request to the Cloudflare API (/accounts/${fakeAcctId}/storage/kv/namespaces/${VALID_NS_ID}/keys) failed. get namespace: 'namespace not found' [code: 10013]`
          );
          listErr.stderr = listErr.message;
          throw listErr;
        },
      }),
    (err) => {
      assert.ok(err.message.includes("10013"));
      assert.ok(!err.message.includes(fakeAcctId), "Account ID must be redacted from Wrangler errors");
      assert.ok(err.message.includes("/accounts/[REDACTED]/"));
      return true;
    }
  );

  for (const fatalStderr of [
    "namespace not found",
    "wrangler: command not found",
    "spawnSync npx ENOENT",
    "HTTP 401 Unauthorized key not found",
    "HTTP 403 Forbidden key not found",
    "npx is not recognized as an internal or external command",
  ]) {
    await assert.rejects(
      () =>
        runAbuseCommand(parseCliArgs(["status", "cluster", VALID_CLUSTER]), cfg, {
          execFileSyncImpl: () => {
            const err = new Error(fatalStderr);
            err.stderr = fatalStderr;
            throw err;
          },
        }),
      `Expected status to throw on fatal error (${fatalStderr})`
    );
  }

  await assert.rejects(
    () =>
      runAbuseCommand(parseCliArgs(["ban", "cluster", VALID_CLUSTER]), cfg, {
        execFileSyncImpl: mockExec,
        fetchImpl: async () => {
          throw new Error(`TLS handshake failed carrying ${VALID_SECRET}`);
        },
      }),
    (err) => {
      assert.ok(err.message.includes("KV blocklist entry saved"));
      assert.ok(!err.message.includes(VALID_SECRET));
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );
  await assert.rejects(
    () =>
      runAbuseCommand(parseCliArgs(["ban", "cluster", VALID_CLUSTER]), cfg, {
        execFileSyncImpl: mockExec,
        fetchImpl: async () => new Response(`echo ${VALID_SECRET}`, { status: 500 }),
      }),
    (err) => {
      assert.ok(err.message.includes("KV blocklist entry saved"));
      assert.ok(err.message.includes("HTTP 500"));
      assert.ok(!err.message.includes(VALID_SECRET));
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );

  const unbanRes = await runAbuseCommand(parseCliArgs(["unban", "cluster", VALID_CLUSTER]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(unbanRes.ok, true);
  assert.equal(execCalls.at(-1).args[3], "delete");

  const listRes = await runAbuseCommand(parseCliArgs(["list"]), cfg, {
    execFileSyncImpl: mockExec,
  });
  assert.equal(listRes.ok, true);
  assert.equal(execCalls.at(-1).args[3], "list");

  // 5. Parity for /privacy, /abuse, /robots.txt, and /.well-known/security.txt across sw.js, ws_shim.js, preview_nav.js
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const { STATIC_SHELL_EXACT_PATHS: previewShellPaths } = await import(
    pathToFileURL(path.join(ROOT, "public", "preview_nav.js")).href
  );
  for (const p of ["/privacy", "/abuse", "/robots.txt", "/.well-known/security.txt"]) {
    assert.ok(swSrc.includes(`pathname === "${p}"`), `sw.js missing static shell path ${p}`);
    assert.ok(shimSrc.includes(`"${p}"`), `ws_shim.js missing blocked form path ${p}`);
    assert.ok(previewShellPaths.includes(p), `preview_nav.js missing static shell path ${p}`);
  }

  // 6. Wrangler run_worker_first and .gitignore checks
  const prodWrangler = fs.readFileSync(path.join(ROOT, "infra/site/wrangler.prod.jsonc"), "utf8");
  const stagingWrangler = fs.readFileSync(path.join(ROOT, "infra/site/wrangler.staging.jsonc"), "utf8");
  const gitignoreSrc = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");
  for (const route of ["/.well-known/security.txt", "/robots.txt", "/privacy", "/abuse"]) {
    assert.ok(prodWrangler.includes(`"${route}"`), `wrangler.prod.jsonc missing ${route}`);
    assert.ok(stagingWrangler.includes(`"${route}"`), `wrangler.staging.jsonc missing ${route}`);
  }
  assert.ok(gitignoreSrc.includes(".local-ops/"), ".gitignore must exclude .local-ops/");
});
