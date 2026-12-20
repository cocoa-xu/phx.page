#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");
const DIST_DIR = path.join(POC_DIR, "dist");

fs.mkdirSync(DIST_DIR, { recursive: true });

const { createKernel, nodeFs } = await import(pathToFileURL(UNKERNEL_NODE).href);

const t0 = performance.now();
console.log("[poc-build] Booting unkernel builder VM (8 vCPU, 2048 MiB)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  disks: [{ kind: "file", path: path.join(DISTRO_DIR, "livemd-runtime.erofs"), readOnly: true }],
  cpus: 8,
  memoryMiB: 2048,
  net: { kind: "net", backend: { kind: "direct" } },
  mounts: {
    "/mnt/app": nodeFs(path.join(POC_DIR, "app")),
    "/mnt/dist": nodeFs(DIST_DIR),
  },
});
console.log(`[poc-build] Booted in ${Math.round(performance.now() - t0)} ms`);

async function run(label, cmd) {
  const s = performance.now();
  const r = await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 600000 });
  const dt = ((performance.now() - s) / 1000).toFixed(1);
  console.log(`\n=== ${label} (exit=${r.exitCode ?? r.code}, ${dt}s) ===`);
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write("[stderr]\n" + r.stderr);
  if ((r.exitCode ?? r.code) !== 0) {
    vm.stop();
    process.exit(1);
  }
}

await run("Inspect kernel capabilities & mount /opt/livemd", `
set -e
uname -a
cat /proc/filesystems
mkdir -p /opt/livemd
mount -t erofs -o ro /dev/wdb /opt/livemd
export PATH="/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
elixir -v
`);

await run("Install build tools (gcc, make, erofs-utils, inotify-tools, ca-certificates)", `
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends erofs-utils inotify-tools gcc libc6-dev make ca-certificates
which inotifywait
ldd $(which inotifywait)
`);

await run("Fetch & compile Phoenix 1.8 + LiveView + SQLite + LiveDebugger + Tidewave + ReqLLM", `
set -e
export PATH="/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export ELIXIR_ERL_OPTIONS="+fnu"
export MIX_ENV=dev
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"
mkdir -p /opt/phx/bin /opt/phx/lib /opt/phx/mix_home /opt/phx/hex_home /opt/phx/app

# Bundle inotifywait + its shared library so runtime needs zero apt-get
cp -a $(which inotifywait) /opt/phx/bin/inotifywait
for lib in /usr/lib/aarch64-linux-gnu/libinotifytools.so*; do
  [ -e "$lib" ] && cp -a "$lib" /opt/phx/lib/
done

# Copy project source into /opt/phx/app
cp -a /mnt/app/. /opt/phx/app/
cd /opt/phx/app

mix local.hex --force
mix local.rebar --force
mix deps.get
echo "--- Static JS files in phoenix & live_view ---"
ls -la deps/phoenix/priv/static/ deps/phoenix_live_view/priv/static/

# Copy pre-bundled Phoenix & LiveView UMD JS into priv/static/assets
if [ -f deps/phoenix/priv/static/phoenix.min.js ]; then
  cp deps/phoenix/priv/static/phoenix.min.js priv/static/assets/phoenix.min.js
else
  cp deps/phoenix/priv/static/phoenix.js priv/static/assets/phoenix.min.js
fi
if [ -f deps/phoenix_live_view/priv/static/phoenix_live_view.min.js ]; then
  cp deps/phoenix_live_view/priv/static/phoenix_live_view.min.js priv/static/assets/phoenix_live_view.min.js
else
  cp deps/phoenix_live_view/priv/static/phoenix_live_view.js priv/static/assets/phoenix_live_view.min.js
fi

echo "--- Checking Tidewave & LiveDebugger options ---"
grep -n "allow_remote_access\|def init\|def call" deps/tidewave/lib/tidewave.ex 2>/dev/null | head -n 20 || true
grep -n "external_url\|browser_features\|port\|ip" deps/live_debugger/lib/live_debugger/env.ex 2>/dev/null | head -n 25 || true

mix deps.compile
mix compile
mix ecto.create
mix ecto.migrate
mix run priv/repo/seeds.exs
ls -lh demo_dev.db
du -sh /opt/phx /opt/phx/* /opt/phx/app/* /opt/phx/app/_build/dev/lib/* | sort -h | tail -n 30
`);

await run("Quick smoke test: boot Phoenix + Tidewave MCP + LiveDebugger + HEEx annotations", `
set -e
export PATH="/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"
export LD_LIBRARY_PATH="/opt/phx/lib"
export ELIXIR_ERL_OPTIONS="+fnu"
export MIX_ENV=dev
export MIX_HOME="/opt/phx/mix_home"
export HEX_HOME="/opt/phx/hex_home"
cd /opt/phx/app

setsid mix phx.server </dev/null >/tmp/phx_smoke.log 2>&1 &
PHX_PID=$!
echo "Started mix phx.server pid=$PHX_PID"

READY=0
for i in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:4000/ >/tmp/home.html 2>/dev/null; then
    READY=1
    echo "Phoenix 4000 ready after \${i}x0.5s"
    break
  fi
  sleep 0.5
done
if [ "$READY" != "1" ]; then
  echo "FAILED to start Phoenix:"
  cat /tmp/phx_smoke.log
  exit 1
fi

echo "--- Checking HEEx debug annotations ---"
grep -o '@caller[^-]*' /tmp/home.html | head -n 5 || true
grep -o 'data-phx-loc="[0-9]*"' /tmp/home.html | head -n 5 || true

echo "--- Checking LiveDebugger on port 4007 ---"
curl -sS -o /tmp/ld.html -w "LiveDebugger HTTP %{http_code}, %{size_download} bytes\n" http://127.0.0.1:4007/ || true

echo "--- Checking Tidewave MCP on /tidewave/mcp ---"
curl -sS -i -X POST http://127.0.0.1:4000/tidewave/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"poc","version":"0.1"}}}' | head -n 30 || true

echo "--- Checking Tidewave tools/list ---"
curl -sS -X POST http://127.0.0.1:4000/tidewave/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | head -c 1000 || true
echo ""

echo "--- Memory footprint (free -m & beam.smp RSS) ---"
free -m
ps aux | grep beam | grep -v grep

echo "--- Server log ---"
cat /tmp/phx_smoke.log | tail -n 30

kill $PHX_PID 2>/dev/null || true
sleep 1
kill -9 $PHX_PID 2>/dev/null || true
`);

await run("Pack ZSTD-22 phx-poc.erofs", `
set -e
rm -f /mnt/dist/phx-poc.erofs
mkfs.erofs -zzstd,22 -C 65536 --workers=8 -L phxpoc /mnt/dist/phx-poc.erofs /opt/phx
ls -lh /mnt/dist/phx-poc.erofs
`);

vm.stop();
console.log(`\n[poc-build] DONE in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
process.exit(0);
