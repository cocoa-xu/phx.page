// Lazy dynamic module loaders for zero tick-0 critical path bloat.
// All dynamic import specifiers are relative to public/__phx/ide/core/ so
// browser, Node test, and Wrangler esbuild resolve the exact same module graph.

export function createModuleRegistry(ctx) {
  let workbenchPromise = null;
  let annotatorPromise = null;
  let agentSuitePromise = null;
  let expertLspPromise = null;
  let cdpManagerPromise = null;
  let exportImportPromise = null;
  let browserFsPromise = null;
  let workspaceDbModule = null;
  let workspaceDbModulePromise = null;
  let dbViewerModulePromise = null;
  let envPanelModulePromise = null;
  let terminalModulePromise = null;
  let hexPickerModulePromise = null;
  let qrSvgModulePromise = null;
  let clusterModulesPromise = null;
  let mcpHostPromise = null;
  let networkModalPromise = null;

  function getTerminalModule() {
    if (!terminalModulePromise) {
      terminalModulePromise = import("../../../terminal_panel.js").catch((err) => {
        terminalModulePromise = null;
        throw err;
      });
    }
    return terminalModulePromise;
  }

  function getHexPickerModule() {
    if (!hexPickerModulePromise) {
      hexPickerModulePromise = import("../../../hex_picker.js").catch((err) => {
        hexPickerModulePromise = null;
        throw err;
      });
    }
    return hexPickerModulePromise;
  }

  function getDbViewerModule() {
    if (!dbViewerModulePromise) {
      dbViewerModulePromise = import("../../../db_viewer.js").catch((err) => {
        dbViewerModulePromise = null;
        throw err;
      });
    }
    return dbViewerModulePromise;
  }

  function getEnvPanelModule() {
    if (!envPanelModulePromise) {
      envPanelModulePromise = import("../../../env_panel.js").catch((err) => {
        envPanelModulePromise = null;
        throw err;
      });
    }
    return envPanelModulePromise;
  }

  function getQrSvgModule() {
    if (!qrSvgModulePromise) {
      qrSvgModulePromise = import("../../../qr_svg.js").catch((err) => {
        qrSvgModulePromise = null;
        throw err;
      });
    }
    return qrSvgModulePromise;
  }

  function getMcpHost() {
    if (!mcpHostPromise) {
      mcpHostPromise = import("../../mcp/mcp_modal_ui.js").catch((err) => {
        mcpHostPromise = null;
        throw err;
      });
    }
    return mcpHostPromise;
  }

  function getNetworkModal() {
    if (!networkModalPromise) {
      networkModalPromise = import("../net/network_modal_ui.js").catch((err) => {
        networkModalPromise = null;
        throw err;
      });
    }
    return networkModalPromise;
  }

  function getClusterModules() {
    if (!clusterModulesPromise) {
      clusterModulesPromise = Promise.all([
        import("../../../cluster_manager.js"),
        import("../../../cluster_console.js"),
      ]).catch((err) => {
        clusterModulesPromise = null;
        throw err;
      });
    }
    return clusterModulesPromise;
  }

  function loadWorkspaceDbModule() {
    if (workspaceDbModule) return Promise.resolve(workspaceDbModule);
    if (!workspaceDbModulePromise) {
      workspaceDbModulePromise = import("../../../workspace_db.js")
        .then((mod) => {
          workspaceDbModule = mod;
          return mod;
        })
        .catch((err) => {
          workspaceDbModulePromise = null;
          throw err;
        });
    }
    return workspaceDbModulePromise;
  }

  function disposeWorkspaceDbInstance() {
    if (ctx.state.workspaceDbInstance) {
      try {
        ctx.state.workspaceDbInstance.dispose?.();
      } catch {}
      ctx.state.workspaceDbInstance = null;
    }
    ctx.state.workspaceDbGen = 0;
    ctx.state.workspaceDbVm = null;
  }

  async function waitForOpfsWorkspaceReady(expectedGen = ctx.state.bootGen) {
    if (ctx.state.currentOpfsInitOnlyGen === expectedGen && ctx.state.currentOpfsInitOnlyPromise) {
      await ctx.state.currentOpfsInitOnlyPromise.catch(() => {});
    }
    if (expectedGen !== ctx.state.bootGen || !ctx.state.vm) {
      throw new Error("VM is not running");
    }
  }

  async function getWorkspaceDb(expectedGen = ctx.state.bootGen, expectedVm = ctx.state.vm) {
    if (!expectedVm || expectedGen !== ctx.state.bootGen || ctx.state.vm !== expectedVm) {
      throw new Error("VM is not running");
    }
    if (
      ctx.state.workspaceDbInstance &&
      ctx.state.workspaceDbGen === expectedGen &&
      ctx.state.workspaceDbVm === expectedVm
    ) {
      return ctx.state.workspaceDbInstance;
    }
    const mod = await loadWorkspaceDbModule();
    if (!expectedVm || expectedGen !== ctx.state.bootGen || ctx.state.vm !== expectedVm) {
      throw new Error("VM boot generation changed");
    }
    if (
      ctx.state.workspaceDbInstance &&
      ctx.state.workspaceDbGen === expectedGen &&
      ctx.state.workspaceDbVm === expectedVm
    ) {
      return ctx.state.workspaceDbInstance;
    }
    disposeWorkspaceDbInstance();
    const isStale = () =>
      !expectedVm || (ctx.state.vm !== expectedVm && ctx.state.teardownVm !== expectedVm);
    const assertActive = () => {
      if (isStale()) throw new Error("VM instance is no longer active");
    };
    ctx.state.workspaceDbInstance = mod.createWorkspaceDbController({
      isStale,
      isDataDiskPersistent: () => ctx.stores.storageStore.getState().vmDataDiskPersistent,
      sessionSecretKeyBase: ctx.state.currentSessionSecretKeyBase,
      prebootDbEngine: ctx.stores.dbStore.getPrebootDbEngine(),
      prebootPgMajor: ctx.stores.dbStore.getPrebootPgMajor?.(),
      execInVm: async (cmd) => {
        assertActive();
        const r = await expectedVm.exec("sh", ["-c", cmd], { user: "root" });
        assertActive();
        return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
      },
      spawnInVm: (file, args, opts) => {
        assertActive();
        return expectedVm.spawn(file, args, opts);
      },
      readFileBytes: (relPath, opts) => {
        assertActive();
        return ctx.state.vmFileOps.readFileBytes(relPath, opts);
      },
      fetchInVm: async (url, init) => {
        assertActive();
        return init !== undefined ? expectedVm.fetch(url, init) : expectedVm.fetch(url);
      },
      syncVm: async () => {
        if (isStale() || typeof expectedVm.sync !== "function") return false;
        return expectedVm.sync({ timeout: 2000 }).catch(() => false);
      },
      logVm: (line) => ctx.actions.logVm?.(line),
      onDbChange: (info) => {
        if (!isStale() && expectedGen === ctx.state.bootGen) {
          ctx.actions.renderMachineDbStatus?.(info);
        }
      },
      onServerState: (state, detail, meta) => {
        if (!isStale() && expectedGen === ctx.state.bootGen) {
          ctx.actions.handlePhoenixServerState?.(state, detail, meta);
        }
      },
    });
    ctx.state.workspaceDbGen = expectedGen;
    ctx.state.workspaceDbVm = expectedVm;
    return ctx.state.workspaceDbInstance;
  }

  function getWorkbench() {
    if (ctx.state.workbenchInstance) return Promise.resolve(ctx.state.workbenchInstance);
    if (!workbenchPromise) {
      workbenchPromise = import("../../../editor_workbench.js")
        .then(({ createEditorWorkbench }) => {
          const ops = ctx.state.vmFileOps;
          ctx.state.workbenchInstance = createEditorWorkbench({
            treeEl: ctx.$("file-tree"),
            dock: ctx.state.dock,
            readFile: (p) => ops.readFile(p),
            writeFile: (p, content, opts) =>
              ops.writeFile(p, content, {
                syncWorkbench: false,
                triggerReload: p !== "mix.exs" && p !== "mix.lock",
                notifyCodeSync: opts?.notifyCodeSync ?? true,
                onAfterDiskWrite: opts?.onAfterDiskWrite || null,
              }),
            onSaveMetric: (msg, cls) => ctx.actions.setSaveMetric?.(msg, cls),
            onDocOpened: (path, content) => ctx.state.expertLspInstance?.ensureDocOpened(path, content),
            onDocSaved: (path, content) => ctx.state.expertLspInstance?.notifyDidSave(path, content),
            onDocClosed: (path) => ctx.state.expertLspInstance?.notifyDidClose?.(path),
            onCrdtSaveFallback: (path) => ctx.stores.fileBus.evictCodeSyncCacheAndNotify([path]),
            onCreateFile: (relPath) => ops.createFile(relPath),
            onCreateFolder: (relPath) => ops.createFolder(relPath),
            onRenamePath: (oldPath, newPath, isDir) => ops.renamePath(oldPath, newPath, isDir),
            onDeletePath: (relPath, isDir) => ops.deletePath(relPath, isDir),
            onDuplicateFile: (relPath) => ops.duplicateFile(relPath),
            onDownloadPath: (relPath, isDir) => ops.downloadPath(relPath, isDir),
            onUploadToDir: (dirPath) => ctx.actions.triggerUploadPicker?.(dirPath),
            onDropEntries: (dt, targetDir) => ops.uploadDroppedEntries(dt, targetDir),
            renderStatusSlot: (relPath, slotEl) => {
              if (relPath !== "mix.exs" || !ctx.doc) return;
              const btn = ctx.doc.createElement("button");
              btn.type = "button";
              btn.className = "cm-dock-hex-btn";
              btn.title = "Search Hex.pm and add a dependency to mix.exs";
              btn.textContent = "Add Hex Package";
              btn.addEventListener("click", (ev) => {
                ev.stopPropagation();
                void ctx.actions.openHexPickerModal?.();
              });
              slotEl.appendChild(btn);
            },
          });
          ctx.actions.syncWorkbenchCrdtBridge?.(ctx.state.workbenchInstance);
          return ctx.state.workbenchInstance;
        })
        .catch((err) => {
          workbenchPromise = null;
          throw err;
        });
    }
    return workbenchPromise;
  }

  function getAnnotator() {
    if (ctx.state.annotatorInstance) return Promise.resolve(ctx.state.annotatorInstance);
    if (!annotatorPromise) {
      annotatorPromise = import("../../../annotator.js")
        .then(({ createPreviewAnnotator }) => {
          ctx.state.annotatorInstance = createPreviewAnnotator({
            iframe: ctx.$("preview-frame"),
            canvas: ctx.$("annot-canvas"),
            overlayLayer: ctx.$("overlay-layer"),
            hoverBox: ctx.$("hover-box"),
            hoverTip: ctx.$("hover-tip"),
            onChange: (payload) => ctx.actions.renderAnnotChips?.(payload),
            onJumpToSource: ({ file, line }) => {
              ctx.actions.focusEditorPanel?.();
              getWorkbench()
                .then((wb) => wb.revealLocation(file, line))
                .catch((err) => ctx.actions.logVm?.(`Jump error (${err.message})`));
              ctx.actions.setSaveMetric?.(`Jumped to ${file}:${line}`, "ok");
            },
            onAskAi: () => {
              ctx.actions.focusAgentPanel?.();
            },
          });
          if (ctx.state.pendingAnnotMode) {
            ctx.state.annotatorInstance.setMode(ctx.state.pendingAnnotMode);
            ctx.state.pendingAnnotMode = null;
          }
          return ctx.state.annotatorInstance;
        })
        .catch((err) => {
          annotatorPromise = null;
          throw err;
        });
    }
    return annotatorPromise;
  }

  function getAgentSuite() {
    if (!agentSuitePromise) {
      agentSuitePromise = Promise.all([
        import("../../../agent.js"),
        import("../../../live_debugger_bridge.js"),
      ])
        .then(([agentMod, ldMod]) => {
          ctx.state.tidewaveInstance = new agentMod.TidewaveMcpClient("/__vm/4000/tidewave/mcp");
          ctx.state.ldBridgeInstance = ldMod.createLiveDebuggerBridge(ctx.state.tidewaveInstance);
          return {
            tidewave: ctx.state.tidewaveInstance,
            ldBridge: ctx.state.ldBridgeInstance,
            runAgentTurn: agentMod.runAgentTurn,
          };
        })
        .catch((err) => {
          agentSuitePromise = null;
          throw err;
        });
    }
    return agentSuitePromise;
  }

  function getExpertLsp() {
    if (ctx.state.expertLspInstance) return Promise.resolve(ctx.state.expertLspInstance);
    if (!expertLspPromise) {
      expertLspPromise = Promise.all([import("../../../expert_lsp.js"), getWorkbench()])
        .then(([{ createExpertLspManager }, wb]) => {
          const btnLspPill = ctx.$("btn-lsp-pill");
          const lspPillText = ctx.$("lsp-pill-text");
          const lspErrorBox = ctx.$("lsp-error-box");
          const lspPopTitle = ctx.$("lsp-pop-title");
          const lspPopStderr = ctx.$("lsp-pop-stderr");
          const btnLspRestart = ctx.$("btn-lsp-restart");
          let lspAttached = false;
          ctx.state.expertLspInstance = createExpertLspManager({
            getVm: () => ctx.state.vm || ctx.state.teardownVm,
            execInVm: (cmd) => ctx.actions.execInVmOrTeardown(cmd),
            getPresetKey: () => ctx.state.presetDropdown?.getValue(),
            getOpenDocs: () => wb.getOpenDocs(),
            getViewsForPath: (p) => wb.getViewsForPath(p),
            onJumpToLocation: ({ file, line }) => {
              ctx.actions.focusEditorPanel?.();
              wb.revealLocation(file, line).catch((err) =>
                ctx.actions.logVm?.(`LSP jump error (${err.message})`)
              );
              ctx.actions.setSaveMetric?.(`LSP -> ${file}:${line}`, "ok");
            },
            onLog: (line) => ctx.actions.logVm?.(line),
            onStateChange: ({ state, message, errors, warnings, stderrTail }) => {
              const isOn = state === "starting" || state === "indexing" || state === "ready";
              if (btnLspPill) {
                btnLspPill.className = `mp-cc-tile lsp-${state}`;
                btnLspPill.setAttribute("aria-checked", isOn ? "true" : "false");
              }
              btnLspRestart?.classList.toggle("hidden", state !== "error");

              if (state === "off") {
                if (lspPillText) {
                  lspPillText.textContent = "Off";
                  lspPillText.className = "mp-cc-sub";
                }
                if (lspAttached) {
                  lspAttached = false;
                  wb.setLspExtensionFactory(null);
                }
              } else if (state === "starting") {
                if (lspPillText) {
                  lspPillText.textContent = "Starting";
                  lspPillText.className = "mp-cc-sub";
                }
              } else if (state === "indexing") {
                if (lspPillText) {
                  lspPillText.textContent = "Indexing";
                  lspPillText.className = "mp-cc-sub";
                }
              } else if (state === "ready") {
                const counts = errors || warnings ? ` (${errors}E ${warnings}W)` : "";
                if (lspPillText) {
                  lspPillText.textContent = `Ready${counts}`;
                  lspPillText.className = "mp-cc-sub";
                }
                if (!lspAttached) {
                  lspAttached = true;
                  wb.setLspExtensionFactory((path) =>
                    ctx.state.expertLspInstance.createCmExtensions(path)
                  );
                }
              } else {
                if (lspPillText) {
                  lspPillText.textContent = "Error";
                  lspPillText.className = "mp-cc-sub";
                }
                if (lspAttached) {
                  lspAttached = false;
                  wb.setLspExtensionFactory(null);
                }
              }

              const showErr = state === "error";
              if (lspPopTitle) {
                lspPopTitle.textContent = message ? `Expert LSP (${message})` : "Expert LSP Error";
              }
              if (lspPopStderr) {
                if (showErr && stderrTail) {
                  lspPopStderr.textContent = stderrTail;
                  lspPopStderr.classList.remove("hidden");
                } else {
                  lspPopStderr.textContent = "";
                  lspPopStderr.classList.add("hidden");
                }
              }
              lspErrorBox?.classList.toggle("hidden", !showErr);
            },
          });
          return ctx.state.expertLspInstance;
        })
        .catch((err) => {
          expertLspPromise = null;
          throw err;
        });
    }
    return expertLspPromise;
  }

  function getCdpManager() {
    if (ctx.state.cdpManagerInstance) return Promise.resolve(ctx.state.cdpManagerInstance);
    if (!cdpManagerPromise) {
      cdpManagerPromise = import("../../../cdp_client.js")
        .then(({ createHeadlessCdpManager }) => {
          const btnCdpPill = ctx.$("btn-cdp-pill");
          const cdpPillText = ctx.$("cdp-pill-text");
          const btnCdpShot = ctx.$("btn-cdp-shot");
          ctx.state.cdpManagerInstance = createHeadlessCdpManager({
            getVm: () => ctx.state.vm || ctx.state.teardownVm,
            execInVm: (cmd) => ctx.actions.execInVmOrTeardown(cmd),
            getCdpDevice: () => ctx.actions.getCdpConfig?.()?.device || "/dev/wde",
            getMemoryMiB: () => {
              const presetKey =
                ctx.state.activeBootedPresetKey ||
                ctx.state.presetDropdown?.getValue?.() ||
                ctx.state.currentPresetKey ||
                "";
              const presetCfg = presetKey && ctx.state.manifest?.presets?.[presetKey];
              const mem = Number(
                presetCfg?.memoryMiB || presetCfg?.ramMiB || ctx.state.lastVmRamTotalMiB || 1024
              );
              return Number.isFinite(mem) && mem > 0 ? mem : 1024;
            },
            onLog: (line) => ctx.actions.logVm?.(line),
            onStateChange: ({ state, message }) => {
              const isOn = state === "starting" || state === "ready";
              if (btnCdpPill) {
                btnCdpPill.className = `mp-cc-tile cdp-${state}`;
                btnCdpPill.setAttribute("aria-checked", isOn ? "true" : "false");
                btnCdpPill.title = message || "In-VM Headless Chromium CDP";
              }
              if (state === "off") {
                if (cdpPillText) {
                  cdpPillText.textContent = "Off";
                  cdpPillText.className = "mp-cc-sub";
                }
                btnCdpShot?.classList.add("hidden");
              } else if (state === "starting") {
                if (cdpPillText) {
                  cdpPillText.textContent = "Starting";
                  cdpPillText.className = "mp-cc-sub";
                }
                btnCdpShot?.classList.add("hidden");
              } else if (state === "ready") {
                if (cdpPillText) {
                  cdpPillText.textContent = "Ready";
                  cdpPillText.className = "mp-cc-sub";
                }
                btnCdpShot?.classList.remove("hidden");
              } else {
                if (cdpPillText) {
                  cdpPillText.textContent = "Error";
                  cdpPillText.className = "mp-cc-sub";
                }
                btnCdpShot?.classList.add("hidden");
              }
            },
          });
          return ctx.state.cdpManagerInstance;
        })
        .catch((err) => {
          cdpManagerPromise = null;
          throw err;
        });
    }
    return cdpManagerPromise;
  }

  function getExportImport() {
    if (!exportImportPromise) {
      exportImportPromise = import("../../../export_import.js").catch((err) => {
        exportImportPromise = null;
        throw err;
      });
    }
    return exportImportPromise;
  }

  function getBrowserFs() {
    if (!browserFsPromise) {
      browserFsPromise = import("../../../browser_fs.js")
        .then((m) => m.browserFs)
        .catch((err) => {
          browserFsPromise = null;
          throw err;
        });
    }
    return browserFsPromise;
  }

  function preloadUiModulesInBackground() {
    getWorkbench().catch(() => {});
    getAnnotator().catch(() => {});
    getAgentSuite().catch(() => {});
    getCdpManager().catch(() => {});
  }

  const registry = {
    getTerminalModule,
    getHexPickerModule,
    getDbViewerModule,
    getEnvPanelModule,
    getQrSvgModule,
    getClusterModules,
    getMcpHost,
    getNetworkModal,
    loadWorkspaceDbModule,
    disposeWorkspaceDbInstance,
    waitForOpfsWorkspaceReady,
    getWorkspaceDb,
    getWorkbench,
    getAnnotator,
    getAgentSuite,
    getExpertLsp,
    getCdpManager,
    getExportImport,
    getBrowserFs,
    preloadUiModulesInBackground,
  };
  ctx.modules = registry;
  return registry;
}
