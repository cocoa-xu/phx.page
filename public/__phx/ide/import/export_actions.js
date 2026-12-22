// Zero-lock-in project export actions (full ZIP, single-file Playground .exs,
// shareable hash Repro URL), external URL/repro validators, URL param cleanup,
// and Share/Export dropdown wiring.

import { validateEndpointUrl } from "../ai/provider_catalog.js";
import { isExternalLoopbackOrLocalHost } from "../shared/url_ssrf.js";
import { safeWorkspacePath } from "../shared/workspace_paths.js";
import { copyTextWithFallback, triggerBlobDownload } from "../../shared/clipboard_download.js";

export const ZIP_ROOT_DIR = "phx-page-app";
export const ZIP_FILENAME = "phx-page-app.zip";
export const MAX_REPRO_FILES = 20;
export const MAX_REPRO_BYTES = 512 * 1024;

export function validateExternalHttpsUrl(rawUrl, options = {}) {
  const origin =
    options?.selfOrigin !== undefined
      ? options.selfOrigin
      : typeof window !== "undefined" && window?.location?.origin
        ? window.location.origin
        : typeof location !== "undefined" && location?.origin
          ? location.origin
          : null;
  const trimmed = String(rawUrl || "").trim();
  const check = validateEndpointUrl(trimmed, origin ? { selfOrigin: origin } : {});
  if (!check.ok) {
    throw new Error(check.error);
  }
  const parsed = check.parsed;
  if (parsed.protocol !== "https:") {
    throw new Error(
      `Blocked disallowed import URL scheme ${parsed.protocol} (only https:// is permitted)`
    );
  }
  if (origin && parsed.origin === origin) {
    throw new Error("Blocked same-origin import URL");
  }
  if (check.isLoopback || isExternalLoopbackOrLocalHost(parsed.hostname)) {
    throw new Error("Blocked loopback, private, or local import URL host");
  }
  return parsed.href;
}

export function validateReproFiles(files) {
  if (!files || typeof files !== "object" || Array.isArray(files)) {
    throw new Error("Invalid repro payload format");
  }
  const entries = Object.entries(files);
  if (entries.length === 0) throw new Error("Repro payload contains no files");
  if (entries.length > MAX_REPRO_FILES) {
    throw new Error(`Repro payload exceeds maximum of ${MAX_REPRO_FILES} files`);
  }
  const enc = new TextEncoder();
  const validated = [];
  let totalBytes = 0;
  for (const [rawPath, content] of entries) {
    if (typeof content !== "string") {
      throw new Error(`Invalid file content for ${rawPath}`);
    }
    const abs = safeWorkspacePath(rawPath, { allowLocalMount: false });
    if (!abs.startsWith("/workspace/app/lib/")) {
      throw new Error(`Untrusted repro imports may only target lib/ (rejected ${rawPath})`);
    }
    const rel = abs.slice("/workspace/app/".length);
    const size = enc.encode(content).byteLength;
    totalBytes += size;
    if (totalBytes > MAX_REPRO_BYTES) {
      throw new Error("Repro payload exceeds 512 KiB total decompressed limit");
    }
    validated.push({ path: rel, content, bytes: size });
  }
  return { files: validated, totalBytes };
}

export function createExportActions(ctx, { createDropdown = null } = {}) {
  const trustStore = ctx.stores?.trustStore;

  function detectPendingExternalUrlImport(loc = ctx.win?.location) {
    if (trustStore?.getState?.().externalImportHandled) {
      return { hasPending: false, kind: null };
    }
    const hash = String(loc?.hash || "");
    if (hash.startsWith("#repro=") && hash.length > "#repro=".length) {
      return { hasPending: true, kind: "repro" };
    }
    let searchParams;
    try {
      searchParams = new URLSearchParams(String(loc?.search || ""));
    } catch {
      return { hasPending: false, kind: null };
    }
    if ((searchParams.get("repo") || "").trim()) {
      return { hasPending: true, kind: "repo" };
    }
    if ((searchParams.get("url") || "").trim()) {
      return { hasPending: true, kind: "url" };
    }
    return { hasPending: false, kind: null };
  }

  function stripExternalImportUrlParams() {
    try {
      const loc = ctx.win?.location;
      if (!loc?.href) return;
      const clean = new URL(loc.href);
      clean.searchParams.delete("url");
      clean.searchParams.delete("repo");
      clean.searchParams.delete("ref");
      clean.searchParams.delete("subdir");
      clean.searchParams.delete("join");
      clean.searchParams.delete("role");
      clean.searchParams.delete("variant");
      clean.searchParams.delete("label");
      if (clean.hash && (clean.hash.startsWith("#repro=") || clean.hash.startsWith("#ek="))) {
        clean.hash = "";
      }
      const nextUrl = `${clean.pathname}${clean.search}${clean.hash}`;
      ctx.win?.history?.replaceState?.(null, "", nextUrl);
    } catch {}
  }

  function recoverFromRejectedColdExternalUrlImport() {
    const wasCold = Boolean(trustStore?.getState?.().pendingColdExternalUrlBoot);
    trustStore?.setExternalImportHandled?.(true);
    trustStore?.setPendingColdExternalUrlBoot?.(false);
    stripExternalImportUrlParams();
    if (wasCold && !trustStore?.isSandboxLocked?.() && ctx.state.manifest) {
      void ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
        forceTemporary: false,
        skipDirtyConfirm: true,
      });
    }
  }

  async function exportFullZip() {
    if (!ctx.state.vm) throw new Error("VM is still starting, try again in a moment.");
    const vmFileOps = ctx.state.vmFileOps;
    const [exp, files] = await Promise.all([
      ctx.modules.getExportImport(),
      vmFileOps.listExportFiles(),
    ]);
    const fileSet = new Set(files);
    const entries = [];

    for (const rel of files) {
      const bytes = await vmFileOps.readFileBytes(rel, { allowLocalMount: false });
      entries.push({ name: `${ZIP_ROOT_DIR}/${rel}`, content: bytes });
    }

    const generatedDefaults = [
      ["config/prod.exs", exp.GRADUATE_PROD_EXS],
      ["config/runtime.exs", exp.GRADUATE_RUNTIME_EXS],
      ["lib/demo/release.ex", exp.GRADUATE_RELEASE_EX],
      ["README.md", exp.GRADUATE_README],
    ];
    for (const [rel, content] of generatedDefaults) {
      if (fileSet.has(rel)) continue;
      entries.push({ name: `${ZIP_ROOT_DIR}/${rel}`, content });
      fileSet.add(rel);
    }

    const blob = exp.createZipBlob(entries);
    triggerBlobDownload(blob, ZIP_FILENAME, {
      doc: ctx.doc,
      urlApi: ctx.win?.URL,
    });
    ctx.actions.addAgentLog?.(
      "status",
      `Exported ${entries.length} files to ${ZIP_FILENAME} (includes priv/static assets, prod/runtime config, Demo.Release & README.md).`
    );
    return { filename: ZIP_FILENAME, fileCount: entries.length };
  }

  async function exportPlaygroundExs() {
    const vmFileOps = ctx.state.vmFileOps;
    const [src, exp] = await Promise.all([
      vmFileOps.readFile("lib/demo_web/live/home_live.ex"),
      ctx.modules.getExportImport(),
    ]);
    const exs = exp.buildPlaygroundExs(src);
    triggerBlobDownload(exs, "repro.exs", {
      mimeType: "text/plain;charset=utf-8",
      doc: ctx.doc,
      urlApi: ctx.win?.URL,
    });
    ctx.actions.addAgentLog?.(
      "status",
      "Downloaded lib/demo_web/live/home_live.ex only as repro.exs (use Download Full Project (.zip) for multi-file or Ecto apps)."
    );
  }

  async function copyReproLink() {
    if (!ctx.state.vm) throw new Error("VM is still starting, try again in a moment.");
    const vmFileOps = ctx.state.vmFileOps;
    const [exp, allFiles] = await Promise.all([
      ctx.modules.getExportImport(),
      vmFileOps.listExportFiles().catch(() => []),
    ]);
    const liveFiles = allFiles.filter(
      (rel) => rel.startsWith("lib/demo_web/live/") && (rel.endsWith(".ex") || rel.endsWith(".heex"))
    );
    if (!liveFiles.includes("lib/demo_web/live/home_live.ex")) {
      liveFiles.unshift("lib/demo_web/live/home_live.ex");
    } else {
      liveFiles.sort((a, b) =>
        a === "lib/demo_web/live/home_live.ex"
          ? -1
          : b === "lib/demo_web/live/home_live.ex"
            ? 1
            : a.localeCompare(b)
      );
    }

    const payload = {};
    const enc = new TextEncoder();
    let totalBytes = 0;
    let count = 0;
    for (const rel of liveFiles) {
      if (count >= MAX_REPRO_FILES) break;
      let content = null;
      try {
        content = await vmFileOps.readFile(rel, { allowLocalMount: false });
      } catch {
        continue;
      }
      const size = enc.encode(content).byteLength;
      if (totalBytes + size > MAX_REPRO_BYTES) continue;
      payload[rel] = content;
      totalBytes += size;
      count += 1;
    }

    if (count === 0) {
      throw new Error("No LiveView files found under lib/demo_web/live/");
    }

    const token = await exp.encodeReproHash(payload);
    const loc = ctx.win?.location || { origin: "", pathname: "/" };
    const url = `${loc.origin}${loc.pathname}#repro=${token}`;
    await copyTextWithFallback(url, { nav: ctx.nav, doc: ctx.doc });
    ctx.actions.addAgentLog?.(
      "status",
      `Copied shareable Repro URL (${count} file${count === 1 ? "" : "s"}, ${url.length} chars, zero backend storage)\n${url}`
    );
  }

  function mountExportDropdown(factory) {
    const exportDropdownEl = ctx.$("export-dropdown");
    if (!exportDropdownEl || ctx.state.exportDropdown) return;
    ctx.state.exportDropdown = factory(exportDropdownEl, {
      value: "",
      staticLabel: "Share",
      actionMenu: true,
      variant: "ghost",
      align: "right",
      prefixIcon: "share",
      onOpen: () => {
        ctx.actions.closeMobileSheetsAndDrawer?.();
        ctx.actions.setMachinePopoverOpen?.(false);
        ctx.actions.hideLiveQrHoverPopover?.();
      },
      onOpenChange: (open) => {
        ctx.state.exportDropdownOpen = Boolean(open);
        ctx.actions.syncMobileBackdrop?.();
      },
      options: [
        {
          value: "p2p",
          label: "Live Preview",
          sub: "Temporary or permanent link and QR for this tab",
        },
        {
          value: "cluster",
          label: "Cluster Console",
          sub: "Multi-tab Blue/Green, A/B, and node enrollment",
        },
        { divider: true },
        {
          value: "zip",
          label: "Download Full Project (.zip)",
          sub: "Complete Mix app, DB migrations, assets & config",
        },
        {
          value: "exs",
          label: "Export HomeLive Only (.exs)",
          sub: "Only home_live.ex (use .zip for multi-file or DB apps)",
        },
        {
          value: "repro",
          label: "Share Bug Repro Link",
          sub: "LiveView files only in URL hash, zero server",
        },
        {
          value: "import",
          label: "Import Repo or .exs URL",
          sub: "GitHub, GitLab, or raw .exs Gist",
        },
        { divider: true },
        {
          value: "fly",
          label: "Deploy to Fly.io...",
          sub: "Graduate out of browser via fly launch",
        },
      ],
      onChange: (act) => {
        if (act === "p2p") void ctx.actions.openP2pShareModal?.({ autoStart: true });
        else if (act === "cluster") void ctx.actions.openClusterConsoleModal?.();
        else if (act === "repro") {
          copyReproLink().catch((err) => ctx.actions.addAgentLog?.("error", err.message));
        } else if (act === "exs") {
          exportPlaygroundExs().catch((err) => ctx.actions.addAgentLog?.("error", err.message));
        } else if (act === "zip") {
          exportFullZip().catch((err) => ctx.actions.addAgentLog?.("error", err.message));
        } else if (act === "fly") ctx.actions.openFlyGraduateModal?.();
        else if (act === "import") ctx.actions.openImportModal?.();
      },
    });
  }

  if (ctx.$("export-dropdown")) {
    const createDropdownFn =
      typeof createDropdown === "function"
        ? createDropdown
        : typeof ctx.createDropdown === "function"
          ? ctx.createDropdown
          : typeof ctx.ui?.createDropdown === "function"
            ? ctx.ui.createDropdown
            : typeof ctx.actions.createDropdown === "function"
              ? ctx.actions.createDropdown
              : null;
    if (createDropdownFn) {
      mountExportDropdown(createDropdownFn);
    } else if (ctx.doc && ctx.win) {
      void import("../../../ui_dropdown.js")
        .then((mod) => {
          if (typeof mod?.createDropdown === "function") {
            mountExportDropdown(mod.createDropdown);
          }
        })
        .catch(() => {});
    }
  }

  return {
    exportFullZip,
    exportPlaygroundExs,
    copyReproLink,
    detectPendingExternalUrlImport,
    stripExternalImportUrlParams,
    recoverFromRejectedColdExternalUrlImport,
  };
}
