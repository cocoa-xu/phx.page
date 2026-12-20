#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_VENDOR = path.join(ROOT, "public/vendor");
const WORKER_VENDOR = path.join(ROOT, "infra/signal-worker/src/vendor");

fs.mkdirSync(PUBLIC_VENDOR, { recursive: true });
fs.mkdirSync(WORKER_VENDOR, { recursive: true });

const CORE_OUT = path.join(PUBLIC_VENDOR, "pqc_core.min.mjs");
const VERIFY_OUT = path.join(WORKER_VENDOR, "pqc_verify.min.mjs");

// 1. Browser + Node PQC core bundle (CNSA 2.0: ML-DSA-87, MLKEM1024-P384, SHA-512, SHA3-256, HKDF, AES-256-GCM, scrypt)
await build({
  stdin: {
    contents: `
      export { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
      export { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
      export { sha512 } from "@noble/hashes/sha2.js";
      export { sha3_256 } from "@noble/hashes/sha3.js";
      export { hkdf } from "@noble/hashes/hkdf.js";
      export { scrypt } from "@noble/hashes/scrypt.js";
      export { gcm } from "@noble/ciphers/aes.js";
    `,
    resolveDir: ROOT,
    loader: "js",
  },
  bundle: true,
  minify: true,
  treeShaking: true,
  format: "esm",
  platform: "browser",
  target: ["es2022"],
  outfile: CORE_OUT,
});

// 2. Ultra-minimal Cloudflare Workers verifier bundle (ONLY ML-DSA-87 + SHA-512)
await build({
  stdin: {
    contents: `
      export { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
      export { sha512 } from "@noble/hashes/sha2.js";
    `,
    resolveDir: ROOT,
    loader: "js",
  },
  bundle: true,
  minify: true,
  treeShaking: true,
  format: "esm",
  platform: "browser",
  target: ["es2022"],
  outfile: VERIFY_OUT,
});

for (const outPath of [CORE_OUT, VERIFY_OUT]) {
  const rel = path.relative(ROOT, outPath);
  const raw = fs.readFileSync(outPath);
  const gz = zlib.gzipSync(raw, { level: 9 });
  console.log(
    `${rel} | ${(raw.length / 1024).toFixed(2)} KB (${raw.length} B) raw | ${(gz.length / 1024).toFixed(2)} KB (${gz.length} B) gzip`
  );
}
