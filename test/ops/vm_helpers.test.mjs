import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  sha256Buf,
  sha256File,
  createSparseFile,
  parseMemInfo,
  parseSseOrJson,
  tidewaveRpc,
  extractMcpText,
  redactSecret,
  copyLddDepsShellSnippet,
  resolveUnkernelNode,
} from "../../scripts/lib/vm_helpers.mjs";
import {
  PRESETS,
  SMP_CMDLINE,
  writeJsonAtomic,
  assertManifestByteBudget,
  basePrebootShellCommands,
} from "../../scripts/lib/preboot_common.mjs";

test("vm_helpers hashes, parses meminfo/SSE, redacts secrets, and generates ldd shell snippet", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-vm-helpers-"));
  try {
    const f = path.join(tmpDir, "sample.bin");
    fs.writeFileSync(f, Buffer.from("hello-world"));
    assert.equal(sha256File(f), sha256Buf(Buffer.from("hello-world")));

    const sparse = path.join(tmpDir, "sparse.img");
    createSparseFile(sparse, 4096);
    assert.equal(fs.statSync(sparse).size, 4096);

    const mem = parseMemInfo("MemTotal:       1048576 kB\nMemAvailable:    512000 kB\n");
    assert.deepEqual(mem, { MemTotal: 1048576, MemAvailable: 512000 });

    assert.deepEqual(parseSseOrJson('{"ok":true}'), { ok: true });
    assert.deepEqual(parseSseOrJson('event: message\ndata: {"a":1}\ndata: {"a":2}\n'), { a: 2 });
    assert.equal(parseSseOrJson("   "), null);

    const mockVm = {
      async fetch(_url, init) {
        assert.equal(init.headers.Accept, "application/json, text/event-stream");
        return {
          status: 200,
          headers: new Headers({ "mcp-session-id": "sess-1" }),
          text: async () =>
            'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok-val"}]}}\n',
        };
      },
    };
    const rpc = await tidewaveRpc(mockVm, 1, "tools/call", {});
    assert.equal(rpc.sessionId, "sess-1");
    assert.equal(extractMcpText(rpc), "ok-val");

    const redacted = redactSecret(
      "err /accounts/0123456789abcdef0123456789abcdef/kv token=topsecret",
      "topsecret"
    );
    assert.ok(!redacted.includes("topsecret"));
    assert.ok(!redacted.includes("0123456789abcdef0123456789abcdef"));
    assert.ok(redacted.includes("/accounts/[REDACTED]/kv"));

    const snippet = copyLddDepsShellSnippet("/tmp/pg_root/lib", ["/tmp/pg_root/ext"]);
    assert.ok(snippet.includes("copy_ldd_deps() {"));
    assert.ok(snippet.includes('[ -e "/tmp/pg_root/ext/$base" ] && continue'));

    assert.ok(resolveUnkernelNode("/tmp/demo").endsWith("dist/node.mjs"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("preboot_common writes atomic JSON, validates manifest budgets, and builds shell boot commands", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-preboot-common-"));
  try {
    assert.equal(PRESETS.length, 3);
    assert.ok(SMP_CMDLINE.includes("kw_fork_local=0"));

    const outPath = path.join(tmpDir, "manifest.json");
    const bytes = writeJsonAtomic(outPath, { presets: { "4c-1g": {} } });
    assert.equal(bytes, fs.statSync(outPath).size);
    assert.equal(assertManifestByteBudget({ presets: { "4c-1g": {} } }, bytes), 1843);
    assert.equal(
      assertManifestByteBudget({ presets: { "4c-1g": { postgres: { url: "/x" } } } }, 2000),
      3072
    );
    assert.throws(() => assertManifestByteBudget({ presets: { "4c-1g": {} } }, 2000));

    const sqliteCmds = basePrebootShellCommands({ mountPostgres: false }).join("\n");
    assert.ok(!sqliteCmds.includes("mount -t erofs -o ro /dev/wdf /opt/postgres"));
    assert.ok(
      sqliteCmds.includes(
        'export ERL_COMPILER_OPTIONS="${ERL_COMPILER_OPTIONS:-[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]}"'
      )
    );
    const pgCmds = basePrebootShellCommands({ mountPostgres: true }).join("\n");
    assert.ok(pgCmds.includes("mount -t erofs -o ro /dev/wdf /opt/postgres"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
