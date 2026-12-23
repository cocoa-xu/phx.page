import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

function walkJs(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkJs(full, out);
    else if (entry.isFile() && /\.(?:m?js)$/.test(entry.name)) out.push(full);
  }
  return out.sort();
}

test("all public/__phx/** and infra/{shared,signal-worker/src,images-worker/src} modules have zero XSS sinks and zero banned punctuation", () => {
  const dirs = [
    path.join(ROOT, "public/__phx"),
    path.join(ROOT, "infra/shared"),
    path.join(ROOT, "infra/signal-worker/src"),
    path.join(ROOT, "infra/images-worker/src"),
    path.join(ROOT, "infra/mcp-worker/src"),
  ];
  const files = dirs.flatMap((d) => walkJs(d)).filter((p) => !p.includes(`${path.sep}vendor${path.sep}`));
  assert.ok(files.length >= 25, `Expected >= 25 modular JS files, got ${files.length}`);

  const forbiddenDomSinks = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\bnew\s+Function\b/,
    /(?<![A-Za-z0-9_.$])eval\s*\(/,
  ];
  const bannedPunct = /[\u2013\u2014\u00b7\uff1a]/;
  const nodeBuiltinImport = /\bfrom\s+["']node:/;

  for (const file of files) {
    const rel = path.relative(ROOT, file);
    const src = fs.readFileSync(file, "utf8");
    for (const re of forbiddenDomSinks) {
      assert.equal(re.test(src), false, `Forbidden DOM/eval sink (${re}) in ${rel}`);
    }
    assert.equal(bannedPunct.test(src), false, `Banned punctuation in ${rel}`);
    if (rel.startsWith("public/")) {
      assert.equal(nodeBuiltinImport.test(src), false, `Node builtin import in browser module ${rel}`);
    }
  }
});
