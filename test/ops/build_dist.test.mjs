import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  parseStaticImports,
  verifyModuleGraph,
  verifySignalWorkerVendor,
  injectModulePreloads,
} from "../../infra/site/module_graph.mjs";
import {
  ENVIRONMENTS,
  parseEnvArg,
  renderSiteHeaders,
  renderShareHeaders,
  renderSiteRuntimeConfig,
  renderShareRuntimeConfig,
  buildDist,
} from "../../infra/site/build_dist.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function makeFixtureRepo(files) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "phx-build-dist-test-"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(tmp, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return tmp;
}

test("parseStaticImports extracts multiline imports and ignores comments and templates", () => {
  const sample = [
    '// import { fake } from "./commented.js";',
    '/* export * from "./block_commented.js"; */',
    'const tmpl = `import foo from "./inside_template.js"; ${"ok"}`;',
    'import { a, b } from "./real_one.js";',
    'export {\n  c,\n  d,\n} from "../real_two.js";',
    'export * as ns from "./real_three.js";',
    'import "./side_effect.js";',
  ].join("\n");
  assert.deepEqual(parseStaticImports(sample), [
    "./real_one.js",
    "./side_effect.js",
    "../real_two.js",
    "./real_three.js",
  ]);
});

test("verifyModuleGraph and verifySignalWorkerVendor pass on real repository", () => {
  const res = verifyModuleGraph(ROOT);
  assert.equal(res.ok, true, `Real repo module graph errors\n${res.errors.join("\n")}`);
  assert.ok(res.shareClosureFiles.includes("share_viewer.js"));
  assert.ok(res.shareClosureFiles.includes("p2p_protocol.js"));
  assert.ok(res.shareClosureFiles.includes("cluster_crypto.js"));
  assert.ok(res.shareClosureFiles.includes("vendor/pqc_core.min.mjs"));

  const vendorRes = verifySignalWorkerVendor(ROOT);
  assert.equal(vendorRes.ok, true, `Signal worker vendor errors\n${vendorRes.errors.join("\n")}`);
});

test("verifyModuleGraph catches root-absolute imports, layer inversions, cycles, LOC ceiling, and IDE leak", () => {
  const tmp = makeFixtureRepo({
    "public/share_viewer.js": 'import { x } from "./__phx/share/v.js"; export { x };\n',
    "public/__phx/share/v.js": 'import { leak } from "../ide/bad.js"; export const x = leak;\n',
    "public/__phx/ide/bad.js": 'import { a } from "/__phx/shared/a.js"; export const leak = a;\n',
    "public/__phx/shared/a.js": 'import { b } from "./b.js"; export const a = b;\n',
    "public/__phx/shared/b.js": 'import { a } from "./a.js"; export const b = a;\n',
    "public/__phx/shared/huge.js": "export const x = 1;\n".repeat(660),
    "infra/signal-worker/src/bad.js": 'import { sha512 } from "../../../public/vendor/pqc_core.min.mjs"; export { sha512 };\n',
  });
  try {
    const res = verifyModuleGraph(tmp);
    assert.equal(res.ok, false);
    const joined = res.errors.join("\n");
    assert.match(joined, /Root-absolute import forbidden/);
    assert.match(joined, /Forbidden layer import/);
    assert.match(joined, /Circular ES module import detected/);
    assert.match(joined, /exceeds 650-LOC ceiling/);
    assert.match(joined, /Live Share bundle closure reached IDE module/);

    const vendorRes = verifySignalWorkerVendor(tmp);
    assert.equal(vendorRes.ok, false);
    assert.match(vendorRes.errors.join("\n"), /never pqc_core/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("renderSiteHeaders, renderShareHeaders, and runtime_config preserve staging vs prod contracts", () => {
  assert.equal(parseEnvArg(["--env", "staging"]), "staging");
  assert.equal(parseEnvArg(["--env=prod"]), "prod");
  assert.throws(() => parseEnvArg(["--env", "invalid"]));

  const stHeaders = renderSiteHeaders({ noindex: true });
  assert.ok(stHeaders.includes("X-Robots-Tag: noindex, nofollow"));
  assert.ok(stHeaders.includes("X-Frame-Options: SAMEORIGIN"));
  assert.ok(stHeaders.includes("frame-ancestors 'self'"));
  assert.ok(stHeaders.includes("! Cross-Origin-Resource-Policy\n  Cross-Origin-Resource-Policy: cross-origin"));

  const prodHeaders = renderSiteHeaders({ noindex: false });
  assert.equal(prodHeaders.includes("X-Robots-Tag"), false);
  assert.ok(renderShareHeaders().includes("X-Robots-Tag: noindex, nofollow"));

  const prodSiteCfg = renderSiteRuntimeConfig(ENVIRONMENTS.prod);
  const prodShareCfg = renderShareRuntimeConfig(ENVIRONMENTS.prod);
  assert.ok(prodSiteCfg.includes('clusterShareBaseHost: "phx.direct"'));
  assert.ok(prodShareCfg.includes('clusterShareBaseHost: "phx.direct"'));
  assert.ok(prodSiteCfg.includes('mcpRelayUrl: "https://mcp.phx.page"'));
  assert.equal(prodSiteCfg.includes("mcp-staging.phx.page"), false);
  assert.equal(prodShareCfg.includes("mcpRelayUrl"), false);

  const stSiteCfg = renderSiteRuntimeConfig(ENVIRONMENTS.staging);
  const stShareCfg = renderShareRuntimeConfig(ENVIRONMENTS.staging);
  assert.equal(stSiteCfg.includes("clusterShareBaseHost"), false);
  assert.equal(stShareCfg.includes("clusterShareBaseHost"), false);
  assert.ok(stSiteCfg.includes('mcpRelayUrl: "https://mcp-staging.phx.page"'), "Staging runtime_config must expose mcpRelayUrl");

  const preloaded = injectModulePreloads(
    '<head><link rel="modulepreload" href="/app.js" /></head>',
    ["app.js", "bridge.js", "__phx/shared/static_shell_manifest.js"]
  );
  assert.equal((preloaded.match(/href="\/app\.js"/g) || []).length, 1);
  assert.ok(preloaded.includes('<link rel="modulepreload" href="/bridge.js" />'));
  assert.ok(preloaded.includes('<link rel="modulepreload" href="/__phx/shared/static_shell_manifest.js" />'));
});

test("buildDist builds staging and prod bundles with import-closure live dist and modulepreloads", () => {
  const outParent = fs.mkdtempSync(path.join(os.tmpdir(), "phx-dist-out-"));
  try {
    for (const envName of ["staging", "prod"]) {
      const res = buildDist(envName, { repoRoot: ROOT, outParent });
      assert.ok(fs.existsSync(path.join(res.siteOutDir, "index.html")));
      assert.ok(fs.existsSync(path.join(res.siteOutDir, "__phx/shared/static_shell_manifest.js")));
      assert.equal(fs.existsSync(path.join(res.siteOutDir, "share_viewer.js")), false);
      assert.equal(fs.existsSync(path.join(res.siteOutDir, "__phx/share")), false);

      const indexHtml = fs.readFileSync(path.join(res.siteOutDir, "index.html"), "utf8");
      assert.ok(indexHtml.includes('<link rel="modulepreload" href="/__phx/shared/static_shell_manifest.js" />'));
      assert.ok(indexHtml.includes('src="/runtime_config.js"'));

      assert.ok(fs.existsSync(path.join(res.shareOutDir, "share.html")));
      assert.ok(fs.existsSync(path.join(res.shareOutDir, "share_viewer.js")));
      assert.ok(fs.existsSync(path.join(res.shareOutDir, "vendor/pqc_core.min.mjs")));
      assert.equal(fs.existsSync(path.join(res.shareOutDir, "index.html")), false);
      assert.equal(fs.existsSync(path.join(res.shareOutDir, "app.js")), false);
    }
  } finally {
    fs.rmSync(outParent, { recursive: true, force: true });
  }
});
