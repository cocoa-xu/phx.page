// Unified Workspace Control Center popover, segmented compute preset control,
// CDP manifest config lookup, Explorer toolbar, upload picker, and project template menu.

import { normalizeWorkspaceRel } from "../shared/workspace_paths.js";

const DEFAULT_ENTRY_FILE = "lib/demo_web/live/home_live.ex";

export const PRESET_META = Object.freeze({
  "1c-1g": {
    trigger: "1C / 1G",
    title: "1 vCPU, 1 GiB RAM",
  },
  "4c-1g": {
    trigger: "4C / 1G",
    title: "4 vCPU, 1 GiB RAM",
  },
  "8c-2g": {
    trigger: "8C / 2G",
    title: "8 vCPU, 2 GiB RAM",
  },
});

export function createWorkstationChromeController(ctx, opts = {}) {
  const { dbStore, runtimeEnv } = ctx.stores;
  const doc = ctx.doc || null;
  const win = ctx.win || null;

  const machineControlEl = ctx.$("machine-control");
  const btnMachineControl = ctx.$("btn-machine-control");
  const machinePopoverEl = ctx.$("machine-popover");
  const machinePresetLabelEl = ctx.$("machine-preset-label");
  const presetSegmentedEl = ctx.$("preset-segmented");
  const mpPresetDescEl = ctx.$("mp-preset-desc");

  const btnNewFile = ctx.$("btn-new-file");
  const btnNewFolder = ctx.$("btn-new-folder");
  const btnUploadFiles = ctx.$("btn-upload-files");
  const btnOpenHex = ctx.$("btn-open-hex");
  const btnExplorerHex = ctx.$("btn-explorer-hex");
  const btnCollapseFiles = ctx.$("btn-collapse-files");
  const btnRefreshFiles = ctx.$("btn-refresh-files");
  const inpUploadFiles = ctx.$("inp-upload-files");
  const inpUploadFolder = ctx.$("inp-upload-folder");
  const projectMenuDropdownEl = ctx.$("project-menu-dropdown");
  const mountModal = ctx.$("mount-modal");

  let pendingUploadTargetDir = "";

  function getDirtyEditorFiles() {
    const wb = ctx.state.workbenchInstance;
    if (!wb) return [];
    if (typeof wb.getDirtyFiles === "function") {
      return wb.getDirtyFiles();
    }
    if (typeof wb.getOpenDocs === "function") {
      return wb
        .getOpenDocs()
        .filter((d) => d?.dirty)
        .map((d) => d.path);
    }
    return (wb.getAllFiles?.() || []).filter((f) => f && f.dirty);
  }

  function isMachinePopoverOpen() {
    return Boolean(machinePopoverEl && !machinePopoverEl.classList.contains("hidden"));
  }

  function setMachinePopoverOpen(open) {
    if (!machinePopoverEl || !machineControlEl || !btnMachineControl) return;
    const next = Boolean(open);
    if (next) {
      ctx.actions.closeAllDropdowns?.();
      ctx.actions.closeMobileSheetsAndDrawer?.();
      ctx.actions.hideLiveQrHoverPopover?.();
      ctx.actions.syncPanelToggleChips?.();
      ctx.actions.syncMobileLayoutControls?.();
      void ctx.actions.refreshStorageResilienceUi?.();
      if (ctx.state.vm && ctx.state.workspaceDbInstance) {
        ctx.state.workspaceDbInstance.inspectDatabase().catch(() => {});
        const dbInfo = dbStore.getLastDbInfo();
        if (dbInfo.engine === "postgres" || dbInfo.manualPostgresMode || dbInfo.postgresRunning) {
          void ctx.actions.prefetchDbConfigSnippet?.();
        }
      }
    }
    machinePopoverEl.classList.toggle("hidden", !next);
    machineControlEl.classList.toggle("open", next);
    btnMachineControl.setAttribute("aria-expanded", next ? "true" : "false");
    ctx.actions.syncMobileBackdrop?.();
  }

  btnMachineControl?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setMachinePopoverOpen(!isMachinePopoverOpen());
  });

  const onDocumentPointerDown = (ev) => {
    if (
      isMachinePopoverOpen() &&
      machineControlEl &&
      !machineControlEl.contains(ev.target) &&
      !ev.target?.closest?.("#btn-mobile-menu-machine")
    ) {
      setMachinePopoverOpen(false);
    }
  };
  doc?.addEventListener("pointerdown", onDocumentPointerDown);

  function renderPresetControl() {
    const canSmp = Boolean(win?.crossOriginIsolated);
    const currentPresetKey = ctx.state.currentPresetKey;
    const meta = PRESET_META[currentPresetKey] || {
      trigger: currentPresetKey,
      title: "Custom compute preset",
    };
    if (machinePresetLabelEl) machinePresetLabelEl.textContent = meta.trigger;
    if (mpPresetDescEl) {
      if (!canSmp) {
        mpPresetDescEl.textContent = "Single-core mode (SharedArrayBuffer unavailable)";
        mpPresetDescEl.classList.remove("hidden");
      } else {
        mpPresetDescEl.textContent = "";
        mpPresetDescEl.classList.add("hidden");
      }
    }
    if (presetSegmentedEl) {
      presetSegmentedEl.querySelectorAll(".mp-seg-btn").forEach((btn) => {
        const presetId = btn.dataset.preset;
        const requiresCoi = presetId === "4c-1g" || presetId === "8c-2g";
        const disabled = !canSmp && requiresCoi;
        const active = presetId === currentPresetKey;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-checked", active ? "true" : "false");
        btn.disabled = disabled;
        btn.title = disabled
          ? "Requires Cross-Origin Isolation / SharedArrayBuffer"
          : PRESET_META[presetId]?.title || "";
      });
    }
  }

  const presetDropdown = {
    getValue: () => ctx.state.currentPresetKey,
    setValue(val, silent = true) {
      if (!val) return;
      const effective = !win?.crossOriginIsolated && val !== "1c-1g" ? "1c-1g" : val;
      const changed = ctx.state.currentPresetKey !== effective;
      ctx.state.currentPresetKey = effective;
      renderPresetControl();
      if (!silent && changed && ctx.state.manifest) {
        ctx.actions.bootPreset?.(effective);
      }
    },
  };
  ctx.state.presetDropdown = presetDropdown;

  presetSegmentedEl?.querySelectorAll(".mp-seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      const val = btn.dataset.preset;
      if (!val || val === ctx.state.currentPresetKey) return;
      setMachinePopoverOpen(false);
      presetDropdown.setValue(val, false);
    });
  });
  renderPresetControl();

  function getCdpConfig() {
    const manifest = ctx.state.manifest;
    const top = manifest?.cdpHeadless || null;
    const img = manifest?.images?.cdpHeadless || null;
    if (!top && !img) return null;
    return {
      url: img?.url || top?.url || null,
      sha256: img?.sha256 || top?.sha256 || undefined,
      bytes: img?.bytes || top?.bytes || null,
      device: top?.device || img?.device || "/dev/wde",
    };
  }

  function buildMoreDotsSvg() {
    if (!doc) return null;
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "13");
    svg.setAttribute("height", "13");
    svg.setAttribute("fill", "currentColor");
    svg.setAttribute("aria-hidden", "true");
    for (const cx of ["3.5", "8", "12.5"]) {
      const c = doc.createElementNS(ns, "circle");
      c.setAttribute("cx", cx);
      c.setAttribute("cy", "8");
      c.setAttribute("r", "1.25");
      svg.appendChild(c);
    }
    return svg;
  }

  function triggerUploadPicker(targetDir = "", { directory = false } = {}) {
    pendingUploadTargetDir = normalizeWorkspaceRel(targetDir);
    const input = directory ? inpUploadFolder : inpUploadFiles;
    if (!input) return;
    input.value = "";
    input.click();
  }

  async function handleFileInputUpload(fileList, targetDir = "") {
    if (!ctx.state.vm || !fileList || fileList.length === 0) return;
    await ctx.modules.waitForOpfsWorkspaceReady();
    const { validateRelativeUploadPath } = await ctx.modules.loadWorkspaceDbModule();
    const MAX_FILES = 250;
    const MAX_BYTES = 32 * 1024 * 1024;
    const files = [];
    let skipped = 0;
    let totalBytes = 0;

    for (let i = 0; i < fileList.length; i += 1) {
      const f = fileList[i];
      if (!f) continue;
      const rawRel = String(f.webkitRelativePath || f.name || "");
      const check = validateRelativeUploadPath(rawRel);
      if (!check.ok) {
        skipped += 1;
        continue;
      }
      if (files.length + 1 > MAX_FILES) {
        throw new Error(`Upload limit exceeded (maximum ${MAX_FILES} files)`);
      }
      if (totalBytes + (Number(f.size) || 0) > MAX_BYTES) {
        throw new Error("Upload size limit exceeded (maximum 32 MiB)");
      }
      const bytes = new Uint8Array(await f.arrayBuffer());
      totalBytes += bytes.byteLength;
      if (totalBytes > MAX_BYTES) {
        throw new Error("Upload size limit exceeded (maximum 32 MiB)");
      }
      files.push({ relPath: check.path, bytes, size: bytes.byteLength });
    }

    if (files.length === 0) {
      ctx.actions.setSaveMetric?.("No supported files selected", "pending");
      return;
    }
    await ctx.state.vmFileOps.applyUploadedFiles(files, targetDir, skipped);
  }

  inpUploadFiles?.addEventListener("change", () => {
    const list = inpUploadFiles.files;
    const target = pendingUploadTargetDir;
    void handleFileInputUpload(list, target)
      .catch((err) => {
        ctx.actions.setSaveMetric?.(err.message, "err");
        ctx.actions.logVm?.(`[upload] ${err.message}`);
      })
      .finally(() => {
        inpUploadFiles.value = "";
      });
  });

  inpUploadFolder?.addEventListener("change", () => {
    const list = inpUploadFolder.files;
    const target = pendingUploadTargetDir;
    void handleFileInputUpload(list, target)
      .catch((err) => {
        ctx.actions.setSaveMetric?.(err.message, "err");
        ctx.actions.logVm?.(`[upload] ${err.message}`);
      })
      .finally(() => {
        inpUploadFolder.value = "";
      });
  });

  btnNewFile?.addEventListener("click", () => {
    ctx.modules
      .getWorkbench()
      .then((wb) => wb.startInlineCreate("", "file"))
      .catch((err) => ctx.actions.logVm?.(`New file failed (${err.message})`));
  });

  btnNewFolder?.addEventListener("click", () => {
    ctx.modules
      .getWorkbench()
      .then((wb) => wb.startInlineCreate("", "folder"))
      .catch((err) => ctx.actions.logVm?.(`New folder failed (${err.message})`));
  });

  btnUploadFiles?.addEventListener("click", () => {
    triggerUploadPicker("", { directory: false });
  });

  btnOpenHex?.addEventListener("click", () => {
    void ctx.actions.openHexPickerModal?.();
  });
  btnExplorerHex?.addEventListener("click", () => {
    void ctx.actions.openHexPickerModal?.();
  });

  btnCollapseFiles?.addEventListener("click", () => {
    ctx.modules
      .getWorkbench()
      .then((wb) => wb.collapseAll())
      .catch((err) => ctx.actions.logVm?.(`Collapse failed (${err.message})`));
  });

  btnRefreshFiles?.addEventListener("click", () => {
    ctx.actions
      .refreshFileTree?.({ defaultOpen: null })
      ?.catch?.((err) => ctx.actions.logVm?.(`File tree refresh failed (${err.message})`));
  });

  function getDefaultPgMajor() {
    const info = dbStore?.getLastDbInfo?.() || {};
    const candidate = Number(info.remoteClusterPg?.pgMajor || info.pgMajor || dbStore?.getLastPgMajor?.() || 19);
    return [19, 18, 17].includes(candidate) ? candidate : 19;
  }

  function getTemplateConfirmLabel(templateId) {
    const pgMajor = getDefaultPgMajor();
    const labelMap = {
      "example-sqlite": "Reset Example Project (Task Board, SQLite)",
      "blank-sqlite": "New Blank Skeleton (SQLite)",
      "blank-postgres": `New Blank Skeleton (PostgreSQL ${pgMajor})`,
    };
    return labelMap[templateId] || templateId;
  }

  async function applyProjectTemplate(templateId) {
    if (!ctx.state.vm || ctx.state.templateSwitchInFlightGen === ctx.state.bootGen) return;
    const label = getTemplateConfirmLabel(templateId);
    const ok =
      typeof win?.confirm === "function"
        ? win.confirm(`${label} will replace the current workspace source files and database. Continue?`)
        : true;
    if (!ok) return;

    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || ctx.state.templateSwitchInFlightGen === myGen) return;
    ctx.state.templateSwitchInFlightGen = myGen;
    ctx.actions.focusLogsPanel?.();
    ctx.actions.setSaveMetric?.("Applying template...", "pending");
    try {
      await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      if (myGen !== ctx.state.bootGen) return;
      await ctx.actions.stopP2pShare?.({ closeModal: true });
      ctx.actions.clearTabShareClusterIds?.();
      ctx.actions.maybeCheckStoragePressureBeforeSync?.();
      const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
      if (myGen !== ctx.state.bootGen) return;
      const res = await wdb.applyTemplate(templateId, {
        onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk),
      });
      if (myGen !== ctx.state.bootGen) return;
      ctx.actions.clearTabShareClusterIds?.(res?.project?.slug);
      void ctx.actions.onRealUserPersistAction?.();
      ctx.actions.hideMixDepsBanner?.();
      ctx.state.workbenchInstance?.clearCache?.();
      await ctx.actions.refreshFileTree?.({ defaultOpen: DEFAULT_ENTRY_FILE });
      if (myGen !== ctx.state.bootGen) return;
      const wb = await ctx.modules.getWorkbench();
      if (myGen !== ctx.state.bootGen) return;
      await wb.openFile(DEFAULT_ENTRY_FILE, { focus: true }).catch(() => {});
      if (myGen !== ctx.state.bootGen) return;
      ctx.actions.afterPhoenixServerReload?.(res.ok, res.restart?.error, res.restart?.nifHint);
      if (templateId === "blank-postgres") {
        runtimeEnv?.writePref?.("phx_pg_pref", "1");
        refreshProjectMenuOptions();
      } else if (templateId === "blank-sqlite" || templateId === "example-sqlite") {
        runtimeEnv?.writePref?.("phx_pg_pref", "0");
        refreshProjectMenuOptions();
      }
      ctx.actions.clearCachedDbConfigSnippet?.();
      if (res.db) ctx.actions.renderMachineDbStatus?.(res.db);
      ctx.state.dbViewerInstance?.resetSession?.();
      if (ctx.state.dbViewerInstance) {
        ctx.state.dbViewerInstance.refresh().catch(() => {});
      }
      ctx.actions.setSaveMetric?.(
        res.ok ? `Applied ${label}` : "Template applied with server error",
        res.ok ? "ok" : "err"
      );
    } catch (err) {
      if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return;
      const msg = err?.message || String(err);
      ctx.actions.logVm?.(`[template] Failed (${msg})`);
      ctx.actions.setSaveMetric?.(msg, "err");
      ctx.actions.addAgentLog?.("error", `Template switch failed (${msg})`);
    } finally {
      ctx.actions.flushStreamingVmLog?.();
      if (ctx.state.templateSwitchInFlightGen === myGen) {
        ctx.state.templateSwitchInFlightGen = 0;
      }
    }
  }

  function buildProjectMenuOptions() {
    const isSandboxed = ctx.isSandboxLocked();
    const preferPostgres = runtimeEnv?.readPref?.("phx_pg_pref") === "1";
    const pgMajor = getDefaultPgMajor();
    const blankSqliteOpt = {
      value: "tpl-blank-sqlite",
      label: "New Blank Skeleton (SQLite)",
      sub: "Minimal LiveView app with SQLite",
    };
    const blankPgOpt = {
      value: "tpl-blank-pg",
      label: `New Blank Skeleton (PostgreSQL ${pgMajor})`,
      sub: preferPostgres
        ? `Minimal LiveView app with PostgreSQL ${pgMajor} (last used)`
        : `Minimal LiveView app with PostgreSQL ${pgMajor}`,
    };
    const blankOptions = preferPostgres ? [blankPgOpt, blankSqliteOpt] : [blankSqliteOpt, blankPgOpt];
    const options = [
      {
        value: "tpl-example",
        label: "Reset Example Project (Task Board)",
        sub: "Restore Task Board with SQLite",
      },
      ...blankOptions,
      { divider: true },
      {
        value: "upload-folder",
        label: "Upload Folder...",
        sub: isSandboxed ? "Copy local folder into temporary VM" : "Copy local folder into browser OPFS",
      },
    ];
    if (!isSandboxed) {
      options.push({
        value: "mount-local",
        label: "Mount Local Folder...",
        sub: "Attach host directory at /mnt/local",
      });
    }
    return options;
  }

  function refreshProjectMenuOptions() {
    ctx.state.projectMenuDropdown?.setOptions?.(buildProjectMenuOptions());
  }

  function mountProjectMenuDropdown(createDropdownFn) {
    if (!projectMenuDropdownEl || typeof createDropdownFn !== "function") return null;
    ctx.state.projectMenuDropdown = createDropdownFn(projectMenuDropdownEl, {
      value: "",
      staticLabel: "Project",
      actionMenu: true,
      variant: "explorer-more",
      align: "right",
      prefixIcon: buildMoreDotsSvg(),
      onOpen: () => {
        setMachinePopoverOpen(false);
        refreshProjectMenuOptions();
      },
      options: buildProjectMenuOptions(),
      onChange: (act) => {
        if (act === "tpl-example") void applyProjectTemplate("example-sqlite");
        else if (act === "tpl-blank-sqlite") void applyProjectTemplate("blank-sqlite");
        else if (act === "tpl-blank-pg") void applyProjectTemplate("blank-postgres");
        else if (act === "upload-folder") triggerUploadPicker("", { directory: true });
        else if (act === "mount-local") {
          if (ctx.isSandboxLocked()) {
            ctx.actions.logVm?.("[mount] Blocked local folder mount from Project menu in isolated sandbox mode.");
            ctx.actions.addAgentLog?.(
              "status",
              runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN
                ? "Local folder mounting is disabled in the isolated sandbox origin."
                : "Reload this tab to leave isolated sandbox mode before mounting a local folder."
            );
            return;
          }
          if (typeof win?.showDirectoryPicker === "function") {
            if (typeof ctx.actions.openMountModal === "function") {
              ctx.actions.openMountModal();
            } else {
              setMachinePopoverOpen(false);
              ctx.actions.hideLiveQrHoverPopover?.();
              ctx.stores.modalManager?.noteOpened("mount");
              mountModal?.classList.remove("hidden");
            }
          } else {
            ctx.actions.setSaveMetric?.("Mount Local Folder requires Chromium", "pending");
          }
        }
      },
    });
    return ctx.state.projectMenuDropdown;
  }

  if (projectMenuDropdownEl) {
    const createDropdownFn =
      typeof opts?.createDropdown === "function"
        ? opts.createDropdown
        : typeof ctx.actions.createDropdown === "function"
          ? ctx.actions.createDropdown
          : null;
    if (createDropdownFn) {
      mountProjectMenuDropdown(createDropdownFn);
    } else if (doc && win) {
      void import("../../../ui_dropdown.js")
        .then((mod) => {
          if (!ctx.state.projectMenuDropdown && typeof mod?.createDropdown === "function") {
            mountProjectMenuDropdown(mod.createDropdown);
          }
        })
        .catch(() => {});
    }
  }

  function destroy() {
    doc?.removeEventListener("pointerdown", onDocumentPointerDown);
  }

  const api = {
    getDirtyEditorFiles,
    isMachinePopoverOpen,
    setMachinePopoverOpen,
    renderPresetControl,
    presetDropdown,
    getCdpConfig,
    buildMoreDotsSvg,
    triggerUploadPicker,
    handleFileInputUpload,
    applyProjectTemplate,
    buildProjectMenuOptions,
    refreshProjectMenuOptions,
  };

  ctx.register(api);
  return { ...api, destroy };
}
