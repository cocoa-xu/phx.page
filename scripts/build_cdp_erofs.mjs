#!/usr/bin/env node
// Build standalone optional lazy-loadable cdp-headless.erofs (~70-95 MB)
// Contains Debian Trixie chromium-headless-shell + runtime shared libs + fonts.
// Mounted on-demand at /opt/cdp ONLY when the user enables Headless Chromium CDP.
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const DIST_DIR = path.join(POC_DIR, "dist");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");

fs.mkdirSync(DIST_DIR, { recursive: true });
const { createKernel, nodeFs } = await import(pathToFileURL(UNKERNEL_NODE).href);

const t0 = performance.now();
console.log("[cdp-erofs] Booting builder VM (8 vCPU, 2048 MiB)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  cpus: 8,
  memoryMiB: 2048,
  net: { kind: "net", backend: { kind: "direct" } },
  mounts: { "/mnt/dist": nodeFs(DIST_DIR) },
});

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

await run("Install chromium-headless-shell, fonts-dejavu-core, erofs-utils", `
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends erofs-utils chromium-headless-shell fonts-dejavu-core ca-certificates
`);

await run("Collect self-contained /opt/cdp tree (chromium-headless-shell + needed shared libs + fonts)", `
set -e
rm -rf /tmp/cdp_root
mkdir -p /tmp/cdp_root/bin /tmp/cdp_root/lib /tmp/cdp_root/chromium /tmp/cdp_root/fonts /tmp/cdp_root/etc

# Copy chromium-headless-shell payload
cp -a /usr/lib/chromium/* /tmp/cdp_root/chromium/
# Remove desktop-only locales except en-US and debug-only Vulkan validation layers to save space
if [ -d /tmp/cdp_root/chromium/locales ]; then
  find /tmp/cdp_root/chromium/locales -type f ! -name 'en-US*' -delete
fi
rm -f /tmp/cdp_root/chromium/libVkLayer_khronos_validation.so \
      /tmp/cdp_root/chromium/libVkICD_mock_icd.so \
      /tmp/cdp_root/chromium/libvulkan.so.1.TOC

# Copy fonts + dereferenced fontconfig pointing directly to /opt/cdp/fonts
cp -a /usr/share/fonts/truetype/dejavu/* /tmp/cdp_root/fonts/ 2>/dev/null || true
mkdir -p /tmp/cdp_root/etc/fonts/conf.d
cp -L /etc/fonts/fonts.conf /tmp/cdp_root/etc/fonts/fonts.conf
for f in /etc/fonts/conf.d/*; do
  [ -f "$f" ] && cp -L "$f" /tmp/cdp_root/etc/fonts/conf.d/
done
cat > /tmp/cdp_root/etc/fonts/local.conf <<'XML'
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>/opt/cdp/fonts</dir>
</fontconfig>
XML

# Collect all non-base shared libraries required by chromium-headless-shell & its .so files
mkdir -p /tmp/cdp_root/lib /tmp/cdp_root/lib/nss

# Copy dlopen'd NSS crypto libs (Debian Trixie ships them directly in /usr/lib/aarch64-linux-gnu/
# via libnss3, while older Debian used /usr/lib/aarch64-linux-gnu/nss/)
if [ -d /usr/lib/aarch64-linux-gnu/nss ]; then
  cp -L /usr/lib/aarch64-linux-gnu/nss/*.so* /tmp/cdp_root/lib/nss/ 2>/dev/null || true
  cp -L /usr/lib/aarch64-linux-gnu/nss/*.chk /tmp/cdp_root/lib/nss/ 2>/dev/null || true
fi
dpkg -L libnss3 2>/dev/null | grep -E '[.](so([.][0-9]+)*|chk)$' | while read -r nss_file; do
  [ -f "$nss_file" ] || continue
  cp -L "$nss_file" "/tmp/cdp_root/lib/$(basename "$nss_file")" 2>/dev/null || true
done

copy_ldd_deps() {
  for bin in "$@"; do
    [ -f "$bin" ] || continue
    ldd "$bin" 2>/dev/null | grep '=> /' | awk '{print $3}'
  done | sort -u | while read -r lib; do
    [ -f "$lib" ] || continue
    base=$(basename "$lib")
    # Skip core glibc / libstdc++ / ld-linux already guaranteed in debian.erofs
    case "$base" in
      libc.so*|libm.so*|libdl.so*|librt.so*|libpthread.so*|libresolv.so*|libgcc_s.so*|libstdc++.so*|ld-linux*) continue ;;
    esac
    [ -e "/tmp/cdp_root/chromium/$base" ] && continue
    [ -e "/tmp/cdp_root/lib/nss/$base" ] && continue
    [ -e "/tmp/cdp_root/lib/$base" ] && continue
    cp -L "$lib" "/tmp/cdp_root/lib/$base" 2>/dev/null || true
  done
}

# Pass 1: chromium-headless-shell binary, bundled chromium .so files, and NSS modules
copy_ldd_deps /tmp/cdp_root/chromium/chromium-headless-shell /tmp/cdp_root/chromium/*.so* /tmp/cdp_root/lib/*.so* /tmp/cdp_root/lib/nss/*.so*
# Pass 2 & 3: transitive shared library closure over /tmp/cdp_root/lib/*.so*
copy_ldd_deps /tmp/cdp_root/lib/*.so*
copy_ldd_deps /tmp/cdp_root/lib/*.so*

LIB_COUNT=$(ls /tmp/cdp_root/lib/*.so* 2>/dev/null | wc -l)
NSS_CHK_COUNT=$(ls /tmp/cdp_root/lib/*.chk /tmp/cdp_root/lib/nss/*.so* 2>/dev/null | wc -l)
echo "Collected $LIB_COUNT shared libs (including NSS modules; $NSS_CHK_COUNT chk/subdir files)"
test "$LIB_COUNT" -gt 10
test -f /tmp/cdp_root/lib/libsoftokn3.so -o -f /tmp/cdp_root/lib/nss/libsoftokn3.so

# Create clean wrapper script
cat > /tmp/cdp_root/bin/cdp-chrome <<'SH'
#!/bin/sh
export LD_LIBRARY_PATH="/opt/cdp/lib:/opt/cdp/lib/nss:/opt/cdp/chromium\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export FONTCONFIG_PATH="/opt/cdp/etc/fonts"
export FONTCONFIG_FILE="/opt/cdp/etc/fonts/fonts.conf"
export XDG_CONFIG_HOME="/tmp/cdp_cfg"
export XDG_CACHE_HOME="/tmp/cdp_cache"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
exec /opt/cdp/chromium/chromium-headless-shell \\
  --no-sandbox \\
  --disable-gpu \\
  --disable-dev-shm-usage \\
  --disable-software-rasterizer=false \\
  --no-first-run \\
  --disable-background-networking \\
  --remote-allow-origins=* \\
  "$@"
SH
chmod +x /tmp/cdp_root/bin/cdp-chrome
cat /tmp/cdp_root/bin/cdp-chrome

# Self-test the standalone /opt/cdp tree via symlink before packing!
ln -sfn /tmp/cdp_root /opt/cdp
/opt/cdp/bin/cdp-chrome --version
du -sh /tmp/cdp_root /tmp/cdp_root/*
`);

await run("Pack ZSTD-9 cdp-headless.erofs", `
set -e
rm -f /mnt/dist/cdp-headless.erofs
mkfs.erofs -zzstd,9 -C 65536 --workers=8 -L phxcdp /mnt/dist/cdp-headless.erofs /tmp/cdp_root
ls -lh /mnt/dist/cdp-headless.erofs
`);

vm.stop();
console.log(`\n[cdp-erofs] DONE in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
process.exit(0);
