#!/usr/bin/env node
// Build self-contained Cloudflare Workers Assets bundles for staging or prod.
//   staging -> .dist-staging/ + .dist-live-staging/
//   prod    -> .dist-prod/    + .dist-live-prod/
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeImportClosure,
  injectModulePreloads,
  verifyModuleGraph,
  verifySignalWorkerVendor,
} from "./module_graph.mjs";

const siteDir = path.dirname(fileURLToPath(import.meta.url));
const defaultRepoRoot = path.resolve(siteDir, "../..");

export const ENVIRONMENTS = Object.freeze({
  staging: Object.freeze({
    envName: "staging",
    siteOutName: ".dist-staging",
    shareOutName: ".dist-live-staging",
    manifestUrl: "https://images-staging.phx.page/staging/manifest.json",
    signalUrl: "wss://signal-staging.phx.page/__signal",
    mcpRelayUrl: "https://mcp-staging.phx.page",
    shareOrigin: "https://live-staging.phx.page",
    sandboxOrigin: "https://sandbox-staging.phx.page",
    primaryOrigin: "https://staging.phx.page",
    clusterShareBaseHost: null,
    pkgMirrorBase: "https://images-staging.phx.page/__pkg",
    gitMirrorBase: "https://images-staging.phx.page/__git",
    siteNoindex: true,
    siteRobotsTxt: "User-agent: *\nDisallow: /\n",
    shareRobotsTxt: "User-agent: *\nDisallow: /\n",
    rewriteSiteOrigin: Object.freeze(["https://phx.page/", "https://staging.phx.page/"]),
    rewriteShareOrigin: Object.freeze(["https://live.phx.page/", "https://live-staging.phx.page/"]),
  }),
  prod: Object.freeze({
    envName: "prod",
    siteOutName: ".dist-prod",
    shareOutName: ".dist-live-prod",
    manifestUrl: "https://images.phx.page/v1/manifest.json",
    signalUrl: "wss://signal.phx.page/__signal",
    mcpRelayUrl: "https://mcp.phx.page",
    shareOrigin: "https://live.phx.page",
    sandboxOrigin: "https://sandbox.phx.page",
    primaryOrigin: "https://phx.page",
    clusterShareBaseHost: "phx.direct",
    pkgMirrorBase: "https://images.phx.page/__pkg",
    gitMirrorBase: "https://images.phx.page/__git",
    siteNoindex: false,
    siteRobotsTxt: "User-agent: *\nAllow: /\nDisallow: /__vm/\n",
    shareRobotsTxt: "User-agent: *\nDisallow: /\n",
    rewriteSiteOrigin: null,
    rewriteShareOrigin: null,
  }),
});

export const EXCLUDED_PUBLIC_TOP_LEVEL = new Set(["ide.html", "share.html", "share_viewer.js"]);
export const EXCLUDED_PUBLIC_REL_PREFIXES = ["__phx/share"];
export const EXCLUDED_UNKERNEL_REL_PATHS = new Set([
  "cli.mjs",
  "node.mjs",
  "_chunks/node.mjs",
  "_chunks/cli-imports.mjs",
]);
export const SHARE_STATIC_ASSETS = Object.freeze([
  "favicon.svg",
  "og-image.png",
  "terms.html",
  "sw.js",
  "ws_shim.js",
]);

const NO_CACHE_SHARED_ROUTES = [
  "/",
  "/terms",
  "/terms/",
  "/terms.html",
  "/privacy",
  "/privacy/",
  "/abuse",
  "/abuse/",
  "/sw.js",
  "/runtime_config.js",
];

export function renderSiteHeaders({ noindex }) {
  const topLines = [
    "/*",
    "  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    "  Cross-Origin-Opener-Policy: same-origin",
    "  Cross-Origin-Embedder-Policy: require-corp",
    "  Cross-Origin-Resource-Policy: same-origin",
    "  X-Content-Type-Options: nosniff",
    "  X-Frame-Options: SAMEORIGIN",
    "  Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
    "  Referrer-Policy: strict-origin-when-cross-origin",
  ];
  if (noindex) topLines.push("  X-Robots-Tag: noindex, nofollow");

  const routes = ["/", "/index.html", ...NO_CACHE_SHARED_ROUTES.slice(1)];
  const routeBlocks = routes.map((r) => `${r}\n  Cache-Control: no-cache`).join("\n\n");
  const ogBlock = [
    "/og-image.png",
    "  ! Cross-Origin-Resource-Policy",
    "  Cross-Origin-Resource-Policy: cross-origin",
    "  Cache-Control: public, max-age=86400",
  ].join("\n");
  return `${topLines.join("\n")}\n\n${routeBlocks}\n\n${ogBlock}\n`;
}

export function renderShareHeaders() {
  const topLines = [
    "/*",
    "  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    "  X-Robots-Tag: noindex, nofollow",
    "  X-Content-Type-Options: nosniff",
    "  X-Frame-Options: SAMEORIGIN",
    "  Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
    "  Referrer-Policy: strict-origin-when-cross-origin",
  ];
  const routes = ["/", "/share.html", ...NO_CACHE_SHARED_ROUTES.slice(1)];
  const routeBlocks = routes.map((r) => `${r}\n  Cache-Control: no-cache`).join("\n\n");
  const ogBlock = [
    "/og-image.png",
    "  Cross-Origin-Resource-Policy: cross-origin",
    "  Cache-Control: public, max-age=86400",
  ].join("\n");
  return `${topLines.join("\n")}\n\n${routeBlocks}\n\n${ogBlock}\n`;
}

export function renderSiteRuntimeConfig(cfg) {
  const lines = [
    "window.__PHX_CONFIG__ = {",
    `  manifestUrl: ${JSON.stringify(cfg.manifestUrl)},`,
    `  signalUrl: ${JSON.stringify(cfg.signalUrl)},`,
    `  shareOrigin: ${JSON.stringify(cfg.shareOrigin)},`,
    `  sandboxOrigin: ${JSON.stringify(cfg.sandboxOrigin)},`,
    `  primaryOrigin: ${JSON.stringify(cfg.primaryOrigin)},`,
  ];
  if (cfg.clusterShareBaseHost) {
    lines.push(`  clusterShareBaseHost: ${JSON.stringify(cfg.clusterShareBaseHost)},`);
  }
  if (cfg.mcpRelayUrl) {
    lines.push(`  mcpRelayUrl: ${JSON.stringify(cfg.mcpRelayUrl)},`);
  }
  lines.push(`  pkgMirrorBase: ${JSON.stringify(cfg.pkgMirrorBase)},`);
  lines.push(`  gitMirrorBase: ${JSON.stringify(cfg.gitMirrorBase)},`);
  lines.push("};");
  return `${lines.join("\n")}\n`;
}

export function renderShareRuntimeConfig(cfg) {
  const lines = [
    "window.__PHX_CONFIG__ = {",
    `  signalUrl: ${JSON.stringify(cfg.signalUrl)},`,
  ];
  if (cfg.clusterShareBaseHost) {
    lines.push(`  clusterShareBaseHost: ${JSON.stringify(cfg.clusterShareBaseHost)},`);
  }
  lines.push("};");
  return `${lines.join("\n")}\n`;
}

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

function isExcludedRelPath(relPath, excludeRelPaths, excludeRelPrefixes) {
  if (excludeRelPaths.has(relPath)) return true;
  for (const prefix of excludeRelPrefixes) {
    if (relPath === prefix || relPath.startsWith(`${prefix}/`)) return true;
  }
  return false;
}

export function copyFilteredDir(
  srcDir,
  dstDir,
  {
    excludeTopLevel = new Set(),
    excludeRelPaths = new Set(),
    excludeRelPrefixes = [],
    relPrefix = "",
  } = {}
) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    if (
      isJunkEntry(entry.name) ||
      (!relPrefix && excludeTopLevel.has(entry.name)) ||
      isExcludedRelPath(relPath, excludeRelPaths, excludeRelPrefixes)
    ) {
      continue;
    }
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyFilteredDir(srcPath, dstPath, {
        excludeRelPaths,
        excludeRelPrefixes,
        relPrefix: relPath,
      });
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function ensureRuntimeConfigScript(html) {
  if (/runtime_config\.js/.test(html)) return html;
  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, '  <script src="/runtime_config.js"></script>\n</head>');
  }
  return `<script src="/runtime_config.js"></script>\n${html}`;
}

function prepareSiteIndexHtml(rawHtml, cfg, appClosureFiles) {
  let html = rawHtml.replace(
    /(<link\s+[^>]*href=["'])\/dist\/manifest\.json(["'][^>]*>)/i,
    `$1${cfg.manifestUrl}$2`
  );
  if (cfg.rewriteSiteOrigin) {
    html = html.replaceAll(cfg.rewriteSiteOrigin[0], cfg.rewriteSiteOrigin[1]);
  }
  html = injectModulePreloads(html, appClosureFiles);
  html = ensureRuntimeConfigScript(html);
  return html;
}

function prepareShareHtml(rawHtml, cfg) {
  let html = rawHtml;
  if (cfg.rewriteShareOrigin) {
    html = html.replaceAll(cfg.rewriteShareOrigin[0], cfg.rewriteShareOrigin[1]);
  }
  return ensureRuntimeConfigScript(html);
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

export function parseEnvArg(argv) {
  let envName = "";
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--env" && i + 1 < argv.length) {
      envName = argv[++i];
    } else if (arg.startsWith("--env=")) {
      envName = arg.slice("--env=".length);
    } else if (arg === "staging" || arg === "prod") {
      envName = arg;
    }
  }
  if (!Object.prototype.hasOwnProperty.call(ENVIRONMENTS, envName)) {
    throw new Error(`Expected --env staging|prod (got ${JSON.stringify(envName)})`);
  }
  return envName;
}

export function buildDist(envName, options = {}) {
  const cfg = ENVIRONMENTS[envName];
  if (!cfg) throw new Error(`Unknown build environment (${envName})`);

  const repoRoot = options.repoRoot || defaultRepoRoot;
  const outParent = options.outParent || path.join(repoRoot, "infra", "site");
  const publicDir = path.join(repoRoot, "public");
  const unkernelDir =
    options.unkernelDir ||
    process.env.UNKERNEL_DIR ||
    (fs.existsSync(path.join(repoRoot, "node_modules/unkernel"))
      ? path.join(repoRoot, "node_modules/unkernel")
      : path.resolve(repoRoot, "../unkernel"));
  const unkernelDistDir = path.join(unkernelDir, "dist");

  if (!fs.existsSync(publicDir)) throw new Error(`Missing public directory (${publicDir})`);
  if (!fs.existsSync(unkernelDistDir)) {
    throw new Error(`Missing unkernel/dist directory (${unkernelDistDir})`);
  }

  const graphRes = verifyModuleGraph(repoRoot);
  if (!graphRes.ok) {
    throw new Error(`Module graph verification failed\n${graphRes.errors.join("\n")}`);
  }
  const vendorRes = verifySignalWorkerVendor(repoRoot);
  if (!vendorRes.ok) {
    throw new Error(`Signal worker vendor verification failed\n${vendorRes.errors.join("\n")}`);
  }

  const appClosure = computeImportClosure(publicDir, "app.js", { allowRootAbsolute: true });
  if (appClosure.errors.length > 0) {
    throw new Error(`app.js import closure failed\n${appClosure.errors.join("\n")}`);
  }

  const siteOutDir = path.join(outParent, cfg.siteOutName);
  const shareOutDir = path.join(outParent, cfg.shareOutName);

  // 1. Build IDE static site bundle
  fs.rmSync(siteOutDir, { recursive: true, force: true });
  fs.mkdirSync(siteOutDir, { recursive: true });
  copyFilteredDir(publicDir, siteOutDir, {
    excludeTopLevel: EXCLUDED_PUBLIC_TOP_LEVEL,
    excludeRelPrefixes: cfg.mcpRelayUrl
      ? EXCLUDED_PUBLIC_REL_PREFIXES
      : [...EXCLUDED_PUBLIC_REL_PREFIXES, "__phx/mcp"],
  });

  const ideHtmlPath = path.join(publicDir, "ide.html");
  if (!fs.existsSync(ideHtmlPath)) throw new Error(`Missing ${ideHtmlPath}`);
  const indexHtml = prepareSiteIndexHtml(fs.readFileSync(ideHtmlPath, "utf8"), cfg, appClosure.files);
  fs.writeFileSync(path.join(siteOutDir, "index.html"), indexHtml);

  copyFilteredDir(unkernelDistDir, path.join(siteOutDir, "unkernel", "dist"), {
    excludeRelPaths: EXCLUDED_UNKERNEL_REL_PATHS,
  });

  fs.writeFileSync(path.join(siteOutDir, "runtime_config.js"), renderSiteRuntimeConfig(cfg));
  fs.writeFileSync(path.join(siteOutDir, "robots.txt"), cfg.siteRobotsTxt);
  fs.writeFileSync(path.join(siteOutDir, "_headers"), renderSiteHeaders({ noindex: cfg.siteNoindex }));

  // 2. Build live share bundle from exact static import closure of share_viewer.js
  fs.rmSync(shareOutDir, { recursive: true, force: true });
  fs.mkdirSync(shareOutDir, { recursive: true });

  const shareHtmlSrcPath = path.join(publicDir, "share.html");
  if (!fs.existsSync(shareHtmlSrcPath)) throw new Error(`Missing ${shareHtmlSrcPath}`);
  // Do NOT emit index.html because share-worker.js serves / and /s/<roomId> directly from /share.html.
  fs.writeFileSync(
    path.join(shareOutDir, "share.html"),
    prepareShareHtml(fs.readFileSync(shareHtmlSrcPath, "utf8"), cfg)
  );

  const shareBundleFiles = Array.from(new Set([...SHARE_STATIC_ASSETS, ...graphRes.shareClosureFiles]));
  for (const relFile of shareBundleFiles) {
    const src = path.join(publicDir, relFile);
    if (!fs.existsSync(src)) throw new Error(`Missing required share bundle file (${src})`);
    const dst = path.join(shareOutDir, relFile);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }

  fs.writeFileSync(path.join(shareOutDir, "runtime_config.js"), renderShareRuntimeConfig(cfg));
  fs.writeFileSync(path.join(shareOutDir, "robots.txt"), cfg.shareRobotsTxt);
  fs.writeFileSync(path.join(shareOutDir, "_headers"), renderShareHeaders());

  for (const requiredOut of [
    path.join(siteOutDir, "og-image.png"),
    path.join(shareOutDir, "og-image.png"),
  ]) {
    if (!fs.existsSync(requiredOut) || fs.statSync(requiredOut).size === 0) {
      throw new Error(`Post-build check failed, missing required asset (${requiredOut})`);
    }
  }

  return {
    envName,
    siteOutDir,
    shareOutDir,
    shareBundleFiles,
    appPreloadFiles: appClosure.files,
    siteStats: walkStats(siteOutDir),
    shareStats: walkStats(shareOutDir),
  };
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  const envName = parseEnvArg(process.argv.slice(2));
  const res = buildDist(envName);
  console.log(
    `[build_dist:${envName}] ${path.basename(res.siteOutDir)} ${res.siteStats.files} files (${formatBytes(res.siteStats.bytes)}) -> ${res.siteOutDir}`
  );
  console.log(
    `[build_dist:${envName}] ${path.basename(res.shareOutDir)} ${res.shareStats.files} files (${formatBytes(res.shareStats.bytes)}) -> ${res.shareOutDir}`
  );
}
