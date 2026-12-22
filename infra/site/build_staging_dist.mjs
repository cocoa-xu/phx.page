#!/usr/bin/env node
// ============================================================================
// Build self-contained Cloudflare Workers Assets staging bundles:
//   1. infra/site/.dist-staging/       -> staging.phx.page (phx-page-staging)
//   2. infra/site/.dist-live-staging/  -> live-staging.phx.page (phx-page-live-staging)
// ============================================================================
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(siteDir, "../..");
const publicDir = path.join(repoRoot, "public");
const unkernelDir =
  process.env.UNKERNEL_DIR ||
  (fs.existsSync(path.join(repoRoot, "node_modules/unkernel"))
    ? path.join(repoRoot, "node_modules/unkernel")
    : path.resolve(repoRoot, "../unkernel"));
const unkernelDistDir = path.join(unkernelDir, "dist");

const stagingOutDir = path.join(siteDir, ".dist-staging");
const shareOutDir = path.join(siteDir, ".dist-live-staging");

const STAGING_MANIFEST_URL = "https://images-staging.phx.page/staging/manifest.json";
const STAGING_SIGNAL_URL = "wss://signal-staging.phx.page/__signal";
const STAGING_SHARE_ORIGIN = "https://live-staging.phx.page";
const STAGING_SANDBOX_ORIGIN = "https://sandbox-staging.phx.page";
const STAGING_PRIMARY_ORIGIN = "https://staging.phx.page";
const STAGING_PKG_MIRROR_BASE = "https://images-staging.phx.page/__pkg";
const STAGING_GIT_MIRROR_BASE = "https://images-staging.phx.page/__git";

const ROBOTS_TXT = "User-agent: *\nDisallow: /\n";

const STAGING_HEADERS = `/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Embedder-Policy: require-corp
  Cross-Origin-Resource-Policy: same-origin
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'
  Referrer-Policy: strict-origin-when-cross-origin
  X-Robots-Tag: noindex, nofollow

/
  Cache-Control: no-cache

/index.html
  Cache-Control: no-cache

/terms
  Cache-Control: no-cache

/terms/
  Cache-Control: no-cache

/terms.html
  Cache-Control: no-cache

/privacy
  Cache-Control: no-cache

/privacy/
  Cache-Control: no-cache

/abuse
  Cache-Control: no-cache

/abuse/
  Cache-Control: no-cache

/sw.js
  Cache-Control: no-cache

/runtime_config.js
  Cache-Control: no-cache

/og-image.png
  ! Cross-Origin-Resource-Policy
  Cross-Origin-Resource-Policy: cross-origin
  Cache-Control: public, max-age=86400
`;

const SHARE_STAGING_HEADERS = `/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  X-Robots-Tag: noindex, nofollow
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'
  Referrer-Policy: strict-origin-when-cross-origin

/
  Cache-Control: no-cache

/share.html
  Cache-Control: no-cache

/terms
  Cache-Control: no-cache

/terms/
  Cache-Control: no-cache

/terms.html
  Cache-Control: no-cache

/privacy
  Cache-Control: no-cache

/privacy/
  Cache-Control: no-cache

/abuse
  Cache-Control: no-cache

/abuse/
  Cache-Control: no-cache

/sw.js
  Cache-Control: no-cache

/runtime_config.js
  Cache-Control: no-cache

/og-image.png
  Cross-Origin-Resource-Policy: cross-origin
  Cache-Control: public, max-age=86400
`;

const STAGING_RUNTIME_CONFIG = `window.__PHX_CONFIG__ = {
  manifestUrl: ${JSON.stringify(STAGING_MANIFEST_URL)},
  signalUrl: ${JSON.stringify(STAGING_SIGNAL_URL)},
  shareOrigin: ${JSON.stringify(STAGING_SHARE_ORIGIN)},
  sandboxOrigin: ${JSON.stringify(STAGING_SANDBOX_ORIGIN)},
  primaryOrigin: ${JSON.stringify(STAGING_PRIMARY_ORIGIN)},
  pkgMirrorBase: ${JSON.stringify(STAGING_PKG_MIRROR_BASE)},
  gitMirrorBase: ${JSON.stringify(STAGING_GIT_MIRROR_BASE)},
};
`;

const SHARE_RUNTIME_CONFIG = `window.__PHX_CONFIG__ = {
  signalUrl: ${JSON.stringify(STAGING_SIGNAL_URL)},
};
`;

const EXCLUDED_PUBLIC_FROM_STAGING = new Set([
  "ide.html",
  "share.html",
  "share_viewer.js",
]);

const EXCLUDED_UNKERNEL_REL_PATHS = new Set([
  "cli.mjs",
  "node.mjs",
  "_chunks/node.mjs",
  "_chunks/cli-imports.mjs",
]);

const SHARE_BUNDLE_FILES = [
  "favicon.svg",
  "og-image.png",
  "terms.html",
  "share_viewer.js",
  "p2p_protocol.js",
  "cluster_crypto.js",
  "vendor/pqc_core.min.mjs",
  "sw.js",
  "ws_shim.js",
];

function isJunkEntry(name) {
  return (
    name === ".git" ||
    name === ".DS_Store" ||
    name.endsWith(".map") ||
    name.endsWith(".d.ts") ||
    name.endsWith(".d.mts") ||
    name.endsWith(".tsbuildinfo")
  );
}

function copyFilteredDir(
  srcDir,
  dstDir,
  { excludeTopLevel = new Set(), excludeRelPaths = new Set(), relPrefix = "" } = {}
) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    if (
      isJunkEntry(entry.name) ||
      (!relPrefix && excludeTopLevel.has(entry.name)) ||
      excludeRelPaths.has(relPath)
    ) {
      continue;
    }
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyFilteredDir(srcPath, dstPath, {
        excludeRelPaths,
        relPrefix: relPath,
      });
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function ensureRuntimeConfigScript(html) {
  if (/runtime_config\.js/.test(html)) {
    return html;
  }
  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, '  <script src="/runtime_config.js"></script>\n</head>');
  }
  return `<script src="/runtime_config.js"></script>\n${html}`;
}

function prepareStagingIndexHtml(rawHtml) {
  let html = rawHtml;
  // Point the manifest preload link at the staging R2 manifest so it never 404s on staging.phx.page.
  html = html.replace(
    /(<link\s+[^>]*href=["'])\/dist\/manifest\.json(["'][^>]*>)/i,
    `$1${STAGING_MANIFEST_URL}$2`
  );
  html = html.replaceAll("https://phx.page/", "https://staging.phx.page/");
  html = ensureRuntimeConfigScript(html);
  return html;
}

function prepareStagingShareHtml(rawHtml) {
  let html = rawHtml.replaceAll("https://live.phx.page/", "https://live-staging.phx.page/");
  html = ensureRuntimeConfigScript(html);
  return html;
}

function walkStats(dir) {
  let files = 0;
  let bytes = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const sub = walkStats(p);
      files += sub.files;
      bytes += sub.bytes;
    } else if (entry.isFile()) {
      files += 1;
      bytes += fs.statSync(p).size;
    }
  }
  return { files, bytes };
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function main() {
  if (!fs.existsSync(publicDir)) {
    throw new Error(`Missing public directory: ${publicDir}`);
  }
  if (!fs.existsSync(unkernelDistDir)) {
    throw new Error(`Missing unkernel/dist directory: ${unkernelDistDir} (override with UNKERNEL_DIR)`);
  }

  // ---- 1. Build .dist-staging/ (staging.phx.page) ----
  fs.rmSync(stagingOutDir, { recursive: true, force: true });
  fs.mkdirSync(stagingOutDir, { recursive: true });

  copyFilteredDir(publicDir, stagingOutDir, {
    excludeTopLevel: EXCLUDED_PUBLIC_FROM_STAGING,
  });

  const ideHtmlPath = path.join(publicDir, "ide.html");
  if (!fs.existsSync(ideHtmlPath)) {
    throw new Error(`Missing ${ideHtmlPath}`);
  }
  const stagingIndexHtml = prepareStagingIndexHtml(fs.readFileSync(ideHtmlPath, "utf8"));
  fs.writeFileSync(path.join(stagingOutDir, "index.html"), stagingIndexHtml);

  const stagingUnkernelDst = path.join(stagingOutDir, "unkernel", "dist");
  copyFilteredDir(unkernelDistDir, stagingUnkernelDst, {
    excludeRelPaths: EXCLUDED_UNKERNEL_REL_PATHS,
  });

  fs.writeFileSync(path.join(stagingOutDir, "runtime_config.js"), STAGING_RUNTIME_CONFIG);
  fs.writeFileSync(path.join(stagingOutDir, "robots.txt"), ROBOTS_TXT);
  fs.writeFileSync(path.join(stagingOutDir, "_headers"), STAGING_HEADERS);

  // ---- 2. Build .dist-live-staging/ (live-staging.phx.page) ----
  fs.rmSync(shareOutDir, { recursive: true, force: true });
  fs.mkdirSync(shareOutDir, { recursive: true });

  const shareHtmlSrcPath = path.join(publicDir, "share.html");
  if (!fs.existsSync(shareHtmlSrcPath)) {
    throw new Error(`Missing ${shareHtmlSrcPath}`);
  }
  const shareHtml = prepareStagingShareHtml(fs.readFileSync(shareHtmlSrcPath, "utf8"));
  // Do NOT emit redundant index.html: share-worker.js serves / and /s/<roomId> directly from /share.html.
  fs.writeFileSync(path.join(shareOutDir, "share.html"), shareHtml);

  for (const file of SHARE_BUNDLE_FILES) {
    const src = path.join(publicDir, file);
    if (!fs.existsSync(src)) {
      throw new Error(`Missing required share viewer file (${src})`);
    }
    const dst = path.join(shareOutDir, file);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }

  fs.writeFileSync(path.join(shareOutDir, "runtime_config.js"), SHARE_RUNTIME_CONFIG);
  fs.writeFileSync(path.join(shareOutDir, "robots.txt"), ROBOTS_TXT);
  fs.writeFileSync(path.join(shareOutDir, "_headers"), SHARE_STAGING_HEADERS);

  for (const requiredOut of [
    path.join(stagingOutDir, "og-image.png"),
    path.join(shareOutDir, "og-image.png"),
  ]) {
    if (!fs.existsSync(requiredOut) || fs.statSync(requiredOut).size === 0) {
      throw new Error(`Post-build check failed: missing required asset ${requiredOut}`);
    }
  }

  const stagingStats = walkStats(stagingOutDir);
  const shareStats = walkStats(shareOutDir);
  console.log(
    `[build_staging_dist] .dist-staging: ${stagingStats.files} files (${formatBytes(stagingStats.bytes)}) -> ${stagingOutDir}`
  );
  console.log(
    `[build_staging_dist] .dist-live-staging: ${shareStats.files} files (${formatBytes(shareStats.bytes)}) -> ${shareOutDir}`
  );
}

main();
