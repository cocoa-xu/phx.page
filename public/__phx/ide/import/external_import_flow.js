// External Git repository, raw .exs URL, and hash repro import flows plus
// Import modal submit wiring.

import {
  ZIP_ROOT_DIR,
  ZIP_FILENAME,
  MAX_REPRO_FILES,
  MAX_REPRO_BYTES,
  validateExternalHttpsUrl,
  validateReproFiles,
  createExportActions,
} from "./export_actions.js";

export {
  ZIP_ROOT_DIR,
  ZIP_FILENAME,
  MAX_REPRO_FILES,
  MAX_REPRO_BYTES,
  validateExternalHttpsUrl,
  validateReproFiles,
};

export function createExternalImportController(ctx, { createDropdown = null } = {}) {
  const runtimeEnv = ctx.stores?.runtimeEnv;
  const storageStore = ctx.stores?.storageStore;
  const trustStore = ctx.stores?.trustStore;
  const {
    exportFullZip,
    exportPlaygroundExs,
    copyReproLink,
    detectPendingExternalUrlImport,
    stripExternalImportUrlParams,
    recoverFromRejectedColdExternalUrlImport,
  } = createExportActions(ctx, { createDropdown });

  const importModal = ctx.$("import-modal");
  const inpImportUrl = ctx.$("inp-import-url");
  const importModalError = ctx.$("import-modal-error");
  const btnImportConfirm = ctx.$("btn-import-confirm");

  let activeExternalImportPolicy = null;

  if (typeof ctx.state.externalImportFlowInFlight !== "boolean") {
    ctx.state.externalImportFlowInFlight = false;
  }

  const validateHttpsForTab = (rawUrl) =>
    validateExternalHttpsUrl(rawUrl, { selfOrigin: ctx.win?.location?.origin });

  async function awaitWorkspaceReadyForGen(activeGen) {
    await ctx.modules.waitForOpfsWorkspaceReady(activeGen);
    if (ctx.state.currentOpfsWorkspaceGen === activeGen && ctx.state.currentOpfsWorkspaceTask) {
      await ctx.state.currentOpfsWorkspaceTask.catch(() => {});
    }
    return activeGen === ctx.state.bootGen && Boolean(ctx.state.vm);
  }

  async function importGitRepository(spec, expectedGen = ctx.state.bootGen, trustPolicy = null) {
    if (!ctx.state.vm || expectedGen !== ctx.state.bootGen) return;
    const stInitial = storageStore.getState();
    if (
      (trustStore.isSandboxLocked() || (trustPolicy && !trustPolicy.allowStorage)) &&
      (stInitial.vmDataDiskPersistent || stInitial.opfsMountedInVm)
    ) {
      ctx.actions.addAgentLog?.(
        "error",
        "Blocked repository import because isolated sandbox mode was not active."
      );
      return;
    }
    if (
      ctx.state.repoImportInFlightGen === expectedGen ||
      ctx.state.templateSwitchInFlightGen === expectedGen
    ) {
      ctx.actions.addAgentLog?.(
        "status",
        "Another workspace import or template switch is already in progress."
      );
      return;
    }

    const myGen = expectedGen;
    ctx.state.repoImportInFlightGen = myGen;
    ctx.actions.setSaveMetric?.(`Downloading ${spec.displayLabel}...`, "pending");
    ctx.actions.addAgentLog?.(
      "status",
      `Downloading repository archive for ${spec.displayLabel}...`
    );
    try {
      await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      const exp = await ctx.modules.getExportImport();
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      const archiveUrl = exp.buildGitArchiveUrl(spec, runtimeEnv?.GIT_MIRROR_BASE);
      const gzipBytes = await exp.fetchGitArchive(archiveUrl, {
        maxBytes: exp.MAX_GIT_ARCHIVE_BYTES,
      });
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      ctx.actions.setSaveMetric?.(`Extracting ${spec.displayLabel}...`, "pending");
      const extracted = await exp.extractTarGzArchive(gzipBytes, {
        subdir: spec.subdir || undefined,
      });
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      const stWrite = storageStore.getState();
      if (
        (trustStore.isSandboxLocked() || (trustPolicy && !trustPolicy.allowStorage)) &&
        (stWrite.vmDataDiskPersistent || stWrite.opfsMountedInVm)
      ) {
        throw new Error("Refusing sandboxed repository write while persistent storage is attached");
      }
      if (ctx.actions.hasActivePrivateNetworking?.()) {
        throw new Error("Refusing external repository write while private networking is attached");
      }

      ctx.actions.setSaveMetric?.(
        `Writing ${extracted.files.length} files to project ${spec.projectSlug}...`,
        "pending"
      );
      ctx.actions.maybeCheckStoragePressureBeforeSync?.();
      const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      const importRes = await wdb.importExternalProject({
        slug: spec.projectSlug,
        name: spec.displayLabel,
        template: extracted.isPhoenix ? "git-phoenix" : "git-repo",
        files: extracted.files,
        isPhoenix: extracted.isPhoenix,
      });
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;
      await ctx.actions.stopP2pShare?.({ closeModal: true });
      ctx.actions.clearTabShareClusterIds?.(importRes?.project?.slug || spec.projectSlug);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;
      if (!trustStore.isSandboxLocked() && ctx.isPersistentOpfsActive()) {
        void ctx.actions.onRealUserPersistAction?.();
      }

      ctx.state.workbenchInstance?.clearCache();
      ctx.actions.clearCachedDbConfigSnippet?.();
      if (importRes.db) ctx.actions.renderMachineDbStatus?.(importRes.db);
      ctx.state.dbViewerInstance?.resetSession();
      ctx.actions.rebindAllTerminals?.();

      await ctx.actions.refreshFileTree?.({ defaultOpen: extracted.suggestedOpenFile || null });
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      if (extracted.suggestedOpenFile) {
        const wb = await ctx.modules.getWorkbench();
        if (myGen === ctx.state.bootGen) {
          await wb
            .openFile(extracted.suggestedOpenFile, { focus: extracted.isPhoenix })
            .catch(() => {});
        }
      }
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;

      const skipNote = extracted.skipped > 0 ? `, ${extracted.skipped} skipped` : "";
      if (extracted.isPhoenix) {
        ctx.actions.showMixDepsBanner?.("Repository imported, fetch deps and restart");
        ctx.actions.logVm?.(
          `[repo] Imported Phoenix repository ${spec.displayLabel} into project ${importRes.project.slug} (${extracted.files.length} files${skipNote})`
        );
        if (importRes.pgWarning) {
          ctx.actions.logVm?.(`[repo] PostgreSQL setup note (${importRes.pgWarning})`);
          ctx.actions.addAgentLog?.(
            "status",
            `Detected PostgreSQL in ${spec.displayLabel}. Start PostgreSQL 17 from the Workspace menu if needed.`
          );
        }
        ctx.actions.addAgentLog?.(
          "status",
          `Imported Phoenix repository ${spec.displayLabel} (${extracted.files.length} files). Fetching dependencies and starting Phoenix...`
        );
        const restartRes = await ctx.actions.restartPhoenixServer?.({
          fetchDeps: true,
          needCompile: true,
          skipStop: true,
          openLogs: true,
          reason: `Starting imported repository ${spec.displayLabel}`,
        });
        if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;
        if (restartRes?.ok) {
          ctx.actions.setSaveMetric?.(`Imported and started ${spec.displayLabel}`, "ok");
        } else {
          ctx.actions.showMixDepsBanner?.(
            restartRes?.nifHint || "Repository imported, install deps and restart Phoenix",
            { isError: Boolean(restartRes?.nifHint) }
          );
          ctx.actions.setSaveMetric?.(
            `Imported ${spec.displayLabel}, check Logs to finish setup`,
            "pending"
          );
        }
      } else {
        ctx.actions.hideMixDepsBanner?.();
        ctx.actions.resetPreviewBusyOverlay?.();
        const nonPhxMsg = `Imported ${spec.displayLabel}. Not a Phoenix project, so Live Preview is unavailable. Opened Terminal so you can inspect or run it directly.`;
        ctx.actions.setSaveMetric?.(`Imported ${spec.displayLabel} (opened Terminal)`, "ok");
        ctx.actions.logVm?.(`[repo] ${nonPhxMsg}`);
        ctx.actions.addAgentLog?.("status", nonPhxMsg);
        await ctx.actions.openOrFocusTerminal?.().catch(() => {});
      }
    } catch (err) {
      if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return;
      ctx.actions.resetPreviewBusyOverlay?.();
      const msg = err?.message || String(err);
      ctx.actions.logVm?.(`[repo] Repository import failed (${msg})`);
      ctx.actions.setSaveMetric?.(`Import failed (${msg})`, "err");
      ctx.actions.addAgentLog?.("error", `Repository import failed (${msg})`);
    } finally {
      if (ctx.state.repoImportInFlightGen === myGen) {
        ctx.state.repoImportInFlightGen = 0;
      }
    }
  }

  async function importExsUrl(rawUrl, expectedGen = ctx.state.bootGen) {
    try {
      if (expectedGen !== ctx.state.bootGen) return;
      const safeUrl = validateHttpsForTab(rawUrl);
      const fetchFn = ctx.win?.fetch ? ctx.win.fetch.bind(ctx.win) : fetch;
      const res = await fetchFn(safeUrl, { credentials: "omit", redirect: "error" });
      if (expectedGen !== ctx.state.bootGen) return;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      if (res.url) validateHttpsForTab(res.url);

      let buf;
      if (res.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (expectedGen !== ctx.state.bootGen) {
              try {
                await reader.cancel();
              } catch {}
              return;
            }
            if (done) break;
            if (value && value.byteLength > 0) {
              total += value.byteLength;
              if (total > MAX_REPRO_BYTES) {
                try {
                  await reader.cancel();
                } catch {}
                throw new Error("Imported .exs file exceeds 512 KiB limit");
              }
              chunks.push(value);
            }
          }
        } finally {
          try {
            reader.releaseLock();
          } catch {}
        }
        buf = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) {
          buf.set(c, off);
          off += c.byteLength;
        }
      } else {
        buf = new Uint8Array(await res.arrayBuffer());
        if (buf.byteLength > MAX_REPRO_BYTES) {
          throw new Error("Imported .exs file exceeds 512 KiB limit");
        }
      }

      const text = new TextDecoder().decode(buf);
      if (expectedGen !== ctx.state.bootGen) return;

      const policy = activeExternalImportPolicy || {
        allowStorage: false,
        allowApiKeys: false,
        allowVault: false,
      };
      const st = storageStore.getState();
      if (
        (trustStore.isSandboxLocked() || !policy.allowStorage) &&
        (st.vmDataDiskPersistent || st.opfsMountedInVm)
      ) {
        throw new Error("Refusing sandboxed .exs import while persistent storage is attached");
      }
      if (ctx.actions.hasActivePrivateNetworking?.()) {
        throw new Error("Refusing remote .exs import while private networking is attached");
      }

      if (!policy.allowVault) {
        trustStore.taintSession();
        await ctx.actions.stopP2pShare?.({ closeModal: true });
        ctx.actions.clearTabShareClusterIds?.();
        await ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
        const hadClusterVault = await ctx.actions.lockAndClearClusterVault?.();
        ctx.actions.setP2pApprovalMode?.("approval");
        if (hadClusterVault) {
          ctx.actions.addAgentLog?.(
            "status",
            "Locked cluster vault and cleared in-memory cluster keys before applying remote .exs import."
          );
        }
      } else {
        await ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
      }

      if (!policy.allowApiKeys) {
        trustStore.lockApiKeys();
        ctx.actions.detachLlmProxy?.();
        const hadKeys = Boolean(ctx.actions.hasInMemoryApiKeys?.());
        ctx.actions.clearAllInMemoryApiKeys?.();
        if (hadKeys) {
          ctx.actions.addAgentLog?.(
            "status",
            "Cleared in-memory AI API keys before applying remote .exs import. Reload this tab before re-entering API keys."
          );
        }
      }

      const hadMount = Boolean(ctx.state.activeMount || ctx.state.activeMountInfo);
      await ctx.actions.unmountLocalFolder?.({ refreshTree: false, throwOnError: true });
      if (expectedGen !== ctx.state.bootGen) return;
      if (hadMount) {
        ctx.actions.addAgentLog?.("status", "Unmounted /mnt/local before applying remote .exs import.");
      }

      await ctx.state.vmFileOps.writeFile("lib/demo_web/live/home_live.ex", text, {
        allowLocalMount: false,
      });
      if (expectedGen !== ctx.state.bootGen) return;
      ctx.state.expertLspInstance?.syncExternalWrites([
        { path: "lib/demo_web/live/home_live.ex", content: text },
      ]);
      const wb = await ctx.modules.getWorkbench();
      if (expectedGen !== ctx.state.bootGen) return;
      await wb.openFile("lib/demo_web/live/home_live.ex");
      ctx.actions.addAgentLog?.("status", `Imported ${safeUrl} into lib/demo_web/live/home_live.ex`);
    } catch (err) {
      if (expectedGen !== ctx.state.bootGen) return;
      ctx.actions.addAgentLog?.("error", `Import failed (${err.message})`);
    }
  }

  async function maybeImportFromUrlOrHash(myGen) {
    const isColdUrlBoot = Boolean(trustStore.getState().pendingColdExternalUrlBoot);
    const isDedicated = Boolean(runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN);
    const sterileSandboxPolicy = { allowStorage: false, allowApiKeys: false, allowVault: false };

    const runDirectDedicatedSandboxImport = async (onRun) => {
      trustStore.setExternalImportHandled(true);
      trustStore.setPendingColdExternalUrlBoot(false);
      trustStore.lockSandboxStorage();
      trustStore.taintSession();
      trustStore.lockApiKeys();
      ctx.actions.detachLlmProxy?.();
      ctx.actions.clearAllInMemoryApiKeys?.();
      const st = storageStore.getState();
      if (!ctx.state.vm || st.vmDataDiskPersistent || st.opfsMountedInVm) {
        throw new Error(
          "Isolated sandbox verification failed because persistent storage remained attached"
        );
      }
      await onRun(myGen, sterileSandboxPolicy);
    };

    const loc = ctx.win?.location;
    const hash = loc?.hash || "";
    if (hash.startsWith("#repro=")) {
      try {
        const exp = await ctx.modules.getExportImport();
        const rawFiles = await exp.decodeReproHash(hash.slice("#repro=".length), MAX_REPRO_BYTES);
        const { files, totalBytes } = validateReproFiles(rawFiles);
        if (myGen !== ctx.state.bootGen) return;

        const applyReproFiles = async (activeGen) => {
          if (!(await awaitWorkspaceReadyForGen(activeGen))) return;
          await ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
          const written = [];
          for (const f of files) {
            await ctx.state.vmFileOps.writeFile(f.path, f.content, { allowLocalMount: false });
            written.push({ path: f.path, content: f.content });
          }
          if (written.length > 0) ctx.state.expertLspInstance?.syncExternalWrites(written);
          await ctx.actions.refreshFileTree?.().catch(() => {});
          ctx.actions.addAgentLog?.(
            "status",
            `Imported ${files.length} file(s) from shareable Repro URL.`
          );
        };

        if (isDedicated) {
          await runDirectDedicatedSandboxImport(applyReproFiles);
          return;
        }

        const summaryLines = files.map((f) => `- ${f.path} (${(f.bytes / 1024).toFixed(1)} KiB)`);
        ctx.actions.showUntrustedImportConfirmation?.({
          title: "Confirm Shareable Repro Import (#repro=)",
          desc: `This link wants to write ${files.length} file(s) (${(totalBytes / 1024).toFixed(1)} KiB total) inside lib/`,
          summaryLines,
          sourceLabel: "shareable repro link",
          myGen,
          isColdUrlBoot,
          onConfirm: applyReproFiles,
        });
      } catch (err) {
        ctx.actions.addAgentLog?.("error", `Repro URL import rejected (${err.message})`);
        recoverFromRejectedColdExternalUrlImport();
      }
      return;
    }

    const searchParams = new URLSearchParams(loc?.search || "");
    const repoParam = searchParams.get("repo");
    if (repoParam) {
      try {
        const exp = await ctx.modules.getExportImport();
        const spec = exp.parseRepoImportSpec(repoParam, {
          ref: searchParams.get("ref") || undefined,
          subdir: searchParams.get("subdir") || undefined,
        });
        if (myGen !== ctx.state.bootGen) return;

        if (isDedicated) {
          await runDirectDedicatedSandboxImport(async (activeGen, policy) => {
            if (!(await awaitWorkspaceReadyForGen(activeGen))) return;
            await importGitRepository(spec, activeGen, policy);
          });
          return;
        }

        ctx.actions.requestRepoImportConfirmation?.(spec, {
          title: "Confirm Repository Import (?repo=)",
          desc: "This link wants to download a public repository archive into an isolated workspace project.",
          myGen,
          isColdUrlBoot,
        });
      } catch (err) {
        ctx.actions.addAgentLog?.("error", `Repository import rejected (${err.message})`);
        ctx.actions.setSaveMetric?.(`Repository import rejected (${err.message})`, "err");
        recoverFromRejectedColdExternalUrlImport();
      }
      return;
    }

    const urlParam = searchParams.get("url");
    if (urlParam) {
      try {
        const safeUrl = validateHttpsForTab(urlParam);
        if (myGen !== ctx.state.bootGen) return;

        const applyUrlImport = async (activeGen, policy) => {
          if (!(await awaitWorkspaceReadyForGen(activeGen))) return;
          activeExternalImportPolicy = policy;
          try {
            await importExsUrl(safeUrl, activeGen);
          } finally {
            activeExternalImportPolicy = null;
          }
        };

        if (isDedicated) {
          await runDirectDedicatedSandboxImport(applyUrlImport);
          return;
        }

        ctx.actions.showUntrustedImportConfirmation?.({
          title: "Confirm External .exs URL Import (?url=)",
          desc: "This link wants to fetch remote code and overwrite lib/demo_web/live/home_live.ex",
          summaryLines: [`URL ${safeUrl}`, "Target lib/demo_web/live/home_live.ex"],
          sourceLabel: safeUrl,
          myGen,
          isColdUrlBoot,
          onConfirm: applyUrlImport,
        });
      } catch (err) {
        ctx.actions.addAgentLog?.("error", `URL import rejected (${err.message})`);
        recoverFromRejectedColdExternalUrlImport();
      }
    }
  }

  async function prepareModalExternalImport(rawInput, policy, startGen) {
    const u = String(rawInput || "").trim();
    if (!u) {
      ctx.actions.setImportModalError?.(
        "Enter a public GitHub or GitLab repository, or a raw https:// .exs URL."
      );
      inpImportUrl?.focus();
      return { aborted: true };
    }
    ctx.actions.setImportModalError?.("");
    const exp = await ctx.modules.getExportImport();
    if (startGen !== ctx.state.bootGen) return { aborted: true };
    const isRepo = exp.isLikelyRepoImportInput(u);
    const spec = isRepo ? exp.parseRepoImportSpec(u) : null;
    const safeUrl = isRepo ? null : validateHttpsForTab(u);
    const sourceLabel = isRepo ? spec.displayLabel : safeUrl;

    if (policy.mode === "sandbox" || !policy.allowStorage) {
      const sandboxUrl = ctx.actions.buildDedicatedSandboxUrlFromModalInput?.({
        isRepo,
        spec,
        safeUrl,
      });
      if (sandboxUrl) {
        const opened = ctx.actions.openDedicatedSandboxTab?.(sandboxUrl, sourceLabel);
        if (opened) {
          ctx.actions.closeImportModal?.({ restoreFocus: false });
        } else if (importModalError && ctx.doc) {
          importModalError.textContent = "";
          importModalError.append("Popup blocked by browser. ");
          const link = ctx.doc.createElement("a");
          link.href = sandboxUrl;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = "Open in isolated sandbox";
          link.addEventListener("click", () => {
            ctx.actions.closeImportModal?.({ restoreFocus: false });
          });
          importModalError.append(link);
          importModalError.classList.remove("hidden");
        }
        return { aborted: false, handedOff: true };
      }
    }

    ctx.actions.closeImportModal?.({ restoreFocus: false });
    const policyRes = await ctx.actions.applyImportTrustPolicy?.({
      ...policy,
      sourceLabel,
    });
    return { aborted: false, handedOff: false, isRepo, spec, safeUrl, policyRes };
  }

  btnImportConfirm?.addEventListener("click", async () => {
    if (ctx.state.externalImportFlowInFlight) return;
    const policy = ctx.actions.readTrustPolicyFromControls?.("import") || {
      mode: "sandbox",
      allowStorage: false,
      allowApiKeys: false,
      allowVault: false,
    };
    let activeGen = ctx.state.bootGen;
    let trackBootGenForImport = false;
    ctx.state.externalImportFlowInFlight = true;
    try {
      const prep = await prepareModalExternalImport(inpImportUrl?.value || "", policy, activeGen);
      if (prep.aborted || prep.handedOff || !prep.policyRes?.ok) return;
      const myGen = prep.policyRes.activeGen;
      activeGen = myGen;
      trackBootGenForImport = true;
      if (!(await awaitWorkspaceReadyForGen(myGen))) return;
      if (prep.isRepo) {
        await importGitRepository(prep.spec, myGen, prep.policyRes.policy);
      } else {
        const safeUrl = prep.safeUrl;
        activeExternalImportPolicy = prep.policyRes.policy;
        try {
          await importExsUrl(safeUrl, myGen);
        } finally {
          activeExternalImportPolicy = null;
        }
      }
    } catch (err) {
      if (trackBootGenForImport && activeGen !== ctx.state.bootGen) return;
      const msg = err?.message || String(err);
      if (importModal && !importModal.classList.contains("hidden")) {
        ctx.actions.setImportModalError?.(msg);
      }
      ctx.actions.addAgentLog?.("error", `Import rejected (${msg})`);
      ctx.actions.setSaveMetric?.(`Import rejected (${msg})`, "err");
    } finally {
      ctx.state.externalImportFlowInFlight = false;
    }
  });

  inpImportUrl?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      btnImportConfirm?.click();
    }
  });

  const controller = {
    exportFullZip,
    exportPlaygroundExs,
    copyReproLink,
    validateExternalHttpsUrl: validateHttpsForTab,
    validateReproFiles,
    detectPendingExternalUrlImport,
    stripExternalImportUrlParams,
    recoverFromRejectedColdExternalUrlImport,
    importGitRepository,
    maybeImportFromUrlOrHash,
    importExsUrl,
    prepareModalExternalImport,
  };

  ctx.register(controller);
  return controller;
}
