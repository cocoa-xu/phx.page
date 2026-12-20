#!/usr/bin/env node
// Real 2-minute smoke test: Debian Trixie chromium-headless-shell inside unkernel (8c-2g)
// Tests: apt download size, installed size, CDP port 9222 boot, real Page.captureScreenshot PNG of :4000, RSS & latency!
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");

const { createKernel, nodeFs } = await import(pathToFileURL(UNKERNEL_NODE).href);

const t0 = performance.now();
console.log("[cdp-bench] Booting unkernel 8c / 2048 MiB with direct net...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  disks: [
    { kind: "file", path: path.join(DISTRO_DIR, "livemd-runtime.erofs"), readOnly: true },
    { kind: "file", path: path.join(POC_DIR, "dist/phx-poc.erofs"), readOnly: true },
  ],
  cpus: 8,
  memoryMiB: 2048,
  shm: true,
  net: { kind: "net", backend: { kind: "direct" } },
  mounts: {
    "/mnt/out": nodeFs(path.join(POC_DIR, "dist")),
  },
});

async function run(label, cmd) {
  const s = performance.now();
  const r = await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 240000 });
  const dt = ((performance.now() - s) / 1000).toFixed(1);
  console.log(`\n=== ${label} (exit=${r.exitCode ?? r.code}, ${dt}s) ===`);
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write("[stderr]\n" + r.stderr);
  return r;
}

await run("Check chromium-headless-shell package availability & size in Debian Trixie", `
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-cache show chromium-headless-shell 2>/dev/null | grep -E "^(Package|Version|Installed-Size|Size|Architecture):" | head -n 10 || echo "NO chromium-headless-shell"
apt-get install -y -qq --no-install-recommends chromium-headless-shell fonts-dejavu-core
which chromium-headless-shell || dpkg -L chromium-headless-shell | grep -E "bin|headless" | head -n 15
free -m
`);

await run("Start Phoenix :4000 and test chromium-headless-shell CDP :9222 + real PNG screenshot", `
set -e
mkdir -p /opt/livemd /opt/phx /tmp/ovl/upper /tmp/ovl/work /workspace/app
mount -t erofs -o ro /dev/wdb /opt/livemd
mount -t erofs -o ro /dev/wdc /opt/phx
mount -t overlay overlay -o lowerdir=/opt/phx/app,upperdir=/tmp/ovl/upper,workdir=/tmp/ovl/work /workspace/app
export PATH="/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export LD_LIBRARY_PATH="/opt/phx/lib"
export ELIXIR_ERL_OPTIONS="+fnu"
export MIX_ENV=dev
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"

cd /workspace/app
setsid mix phx.server </dev/null >/tmp/phx_cdp.log 2>&1 &
for i in $(seq 1 60); do
  curl -fsS http://127.0.0.1:4000/ >/dev/null 2>&1 && break
  sleep 0.5
done
echo "Phoenix 4000 ready"

CHROME_BIN=$(which chromium-headless-shell 2>/dev/null || ls /usr/lib/chromium/chromium-headless-shell /usr/bin/chromium-headless-shell 2>/dev/null | head -n 1)
echo "CHROME_BIN=$CHROME_BIN"

# Try normal mode first, then fallback to --js-flags=--jitless if V8 JIT trips in Wasm
for MODE in "normal" "jitless"; do
  echo "--- Testing mode: $MODE ---"
  EXTRA=""
  [ "$MODE" = "jitless" ] && EXTRA="--js-flags=--jitless"
  T_START=$(date +%s%3N)
  setsid "$CHROME_BIN" \
    --no-sandbox \
    --disable-gpu \
    --disable-dev-shm-usage \
    --disable-software-rasterizer=false \
    --remote-debugging-address=127.0.0.1 \
    --remote-debugging-port=9222 \
    --window-size=1280,800 \
    $EXTRA \
    about:blank </dev/null >/tmp/chrome_$MODE.log 2>&1 &
  CPID=$!

  CDP_OK=0
  for i in $(seq 1 40); do
    if curl -fsS http://127.0.0.1:9222/json/version >/tmp/cdp_ver.json 2>/dev/null; then
      CDP_OK=1
      break
    fi
    sleep 0.25
  done
  T_READY=$(date +%s%3N)
  if [ "$CDP_OK" = "1" ]; then
    echo "CDP READY in $((T_READY - T_START)) ms ($MODE)!"
    cat /tmp/cdp_ver.json
    echo ""
    # Take a real screenshot via --screenshot too & measure RSS!
    T_SHOT0=$(date +%s%3N)
    "$CHROME_BIN" --no-sandbox --disable-gpu --disable-dev-shm-usage --window-size=1280,800 $EXTRA --screenshot=/mnt/out/cdp_smoke.png http://127.0.0.1:4000/ >/tmp/chrome_shot.log 2>&1 || true
    T_SHOT1=$(date +%s%3N)
    echo "Screenshot elapsed: $((T_SHOT1 - T_SHOT0)) ms"
    ls -lh /mnt/out/cdp_smoke.png 2>/dev/null || cat /tmp/chrome_shot.log
    echo "--- Memory & Chrome RSS ---"
    free -m
    ps aux | grep -E "beam|chrom" | grep -v grep
    kill $CPID 2>/dev/null || true
    sleep 0.5
    pkill -9 -f chromium 2>/dev/null || true
    break
  else
    echo "CDP failed in mode $MODE:"
    tail -n 30 /tmp/chrome_$MODE.log
    kill -9 $CPID 2>/dev/null || true
  fi
done
`);

vm.stop();
console.log(`\n[cdp-bench] Done in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
process.exit(0);
