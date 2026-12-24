#!/usr/bin/env node
// Build crates/phx-iroh-wasm -> public/vendor/iroh/{phx_iroh_wasm.js,phx_iroh_wasm_bg.wasm}
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CRATE_DIR = path.join(ROOT, "crates/phx-iroh-wasm");
const TMP_OUT = path.join(CRATE_DIR, "pkg");
const VENDOR_OUT = path.join(ROOT, "public/vendor/iroh");

const llvmBin = "/opt/homebrew/opt/llvm/bin";
const hasHomebrewLlvm = fs.existsSync(path.join(llvmBin, "clang"));
const env = {
  ...process.env,
  PATH: `/opt/homebrew/opt/rustup/bin:${process.env.HOME}/.cargo/bin:/opt/homebrew/bin:${process.env.PATH || ""}`,
  ...(hasHomebrewLlvm
    ? {
        CC_wasm32_unknown_unknown: path.join(llvmBin, "clang"),
        AR_wasm32_unknown_unknown: path.join(llvmBin, "llvm-ar"),
      }
    : {}),
};

fs.rmSync(TMP_OUT, { recursive: true, force: true });
execFileSync("wasm-pack", ["build", "--target", "web", "--release", "--out-dir", TMP_OUT], {
  cwd: CRATE_DIR,
  env,
  stdio: "inherit",
});

fs.mkdirSync(VENDOR_OUT, { recursive: true });
const jsSrc = path.join(TMP_OUT, "phx_iroh_wasm.js");
const wasmSrc = path.join(TMP_OUT, "phx_iroh_wasm_bg.wasm");
const jsDst = path.join(VENDOR_OUT, "phx_iroh_wasm.js");
const wasmDst = path.join(VENDOR_OUT, "phx_iroh_wasm_bg.wasm");

fs.copyFileSync(jsSrc, jsDst);
fs.copyFileSync(wasmSrc, wasmDst);

const jsBytes = fs.statSync(jsDst).size;
const wasmBuf = fs.readFileSync(wasmDst);
const brBuf = zlib.brotliCompressSync(wasmBuf, {
  params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 6 },
});
console.log(
  `[build_iroh_wasm] OK js=${(jsBytes / 1024).toFixed(1)} KiB | wasm=${(wasmBuf.length / 1024).toFixed(1)} KiB (br=${(brBuf.length / 1024).toFixed(1)} KiB)`
);
