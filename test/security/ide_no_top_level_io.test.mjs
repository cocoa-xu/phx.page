import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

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

test("every public/__phx/ide/** module imports cleanly with zero top-level storage or DOM I/O", async () => {
  const ideDir = path.join(ROOT, "public/__phx/ide");
  const files = walkJs(ideDir);
  assert.ok(files.length >= 6, `Expected >= 6 IDE modules under public/__phx/ide, got ${files.length}`);

  const throwingStorage = new Proxy(
    {},
    {
      get(_target, prop) {
        throw new Error(`Forbidden top-level storage access (.${String(prop)}) during IDE module import`);
      },
    }
  );
  const throwingDocument = new Proxy(
    {},
    {
      get(_target, prop) {
        throw new Error(`Forbidden top-level document access (.${String(prop)}) during IDE module import`);
      },
    }
  );

  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevLocalStorage = globalThis.localStorage;
  const prevSessionStorage = globalThis.sessionStorage;
  const prevIndexedDb = globalThis.indexedDB;

  globalThis.window = {
    location: {
      href: "https://phx.page/",
      origin: "https://phx.page",
      hostname: "phx.page",
      host: "phx.page",
      protocol: "https:",
    },
    localStorage: throwingStorage,
    sessionStorage: throwingStorage,
    indexedDB: throwingStorage,
    document: throwingDocument,
  };
  globalThis.document = throwingDocument;
  globalThis.localStorage = throwingStorage;
  globalThis.sessionStorage = throwingStorage;
  globalThis.indexedDB = throwingStorage;

  try {
    for (const file of files) {
      const url = `${pathToFileURL(file).href}?no_io_probe=${Date.now()}`;
      const mod = await import(url);
      assert.ok(mod && typeof mod === "object", `Failed to import ${path.relative(ROOT, file)}`);
    }
  } finally {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevDocument === undefined) delete globalThis.document;
    else globalThis.document = prevDocument;
    if (prevLocalStorage === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = prevLocalStorage;
    if (prevSessionStorage === undefined) delete globalThis.sessionStorage;
    else globalThis.sessionStorage = prevSessionStorage;
    if (prevIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = prevIndexedDb;
  }
});
