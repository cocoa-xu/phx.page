// Canonical static shell path and prefix manifest shared by preview_nav.js
// and verified by test/security/static_shell_parity.test.mjs against sw.js and ws_shim.js.

export const RESERVED_PHX_PREFIX = "/__phx";

export const STATIC_SHELL_EXACT_PATHS = Object.freeze([
  "/ide.html",
  "/index.html",
  "/favicon.svg",
  "/og-image.png",
  "/app.js",
  "/app.css",
  "/bridge.js",
  "/browser_fs.js",
  "/annotator.js",
  "/agent.js",
  "/ui_dropdown.js",
  "/dock_layout.js",
  "/editor_workbench.js",
  "/tm_highlight.js",
  "/live_debugger_bridge.js",
  "/ld_bridge.js",
  "/expert_lsp.js",
  "/cdp_client.js",
  "/export_import.js",
  "/llm_bridge.js",
  "/opfs_snap_cache.js",
  "/zstd_worker.js",
  "/ws_shim.js",
  "/sw.js",
  "/share",
  "/share.html",
  "/terms",
  "/terms.html",
  "/privacy",
  "/abuse",
  "/robots.txt",
  "/.well-known/security.txt",
  "/share_viewer.js",
  "/p2p_protocol.js",
  "/p2p_host.js",
  "/qr_svg.js",
  "/runtime_config.js",
  "/terminal_panel.js",
  "/hex_picker.js",
  "/workspace_db.js",
  "/pkg_proxy.js",
  "/db_viewer.js",
  "/preview_nav.js",
  "/cluster_crypto.js",
  "/cluster_store.js",
  "/cluster_manager.js",
  "/cluster_mesh.js",
  "/cluster_code_sync.js",
  "/cluster_console.js",
  "/env_panel.js",
  "/vendor/pqc_core.min.mjs",
]);

// Trailing-slash static asset prefixes matched by sw.js isStaticShellPath.
export const STATIC_ASSET_PREFIXES = Object.freeze([
  "/__phx/",
  "/unkernel/",
  "/vendor/",
  "/dist/",
  "/distros/",
]);

// Bare-or-slash internal route prefixes blocked by ws_shim.js and preview_nav.js.
export const INTERNAL_ROUTE_PREFIXES = Object.freeze([
  "/__phx",
  "/__vm",
  "/__signal",
  "/__pkg",
  "/__git",
  "/unkernel",
  "/vendor",
  "/dist",
  "/distros",
]);

export const SHARE_ROOM_PATH_RE = /^\/s\/[a-z0-9_-]{12,64}\/?$/;
export const SHARE_CLUSTER_PATH_RE = /^\/c\/[a-z2-7]{26}\/?$/;
