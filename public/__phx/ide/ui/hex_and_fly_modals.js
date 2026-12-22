// Hex.pm package search modal (#hex-picker-modal) and Deploy to Fly.io
// graduation modal (#fly-graduate-modal) using safe DOM construction and
// shared clipboard copy fallback.

import { copyTextWithFallback } from "../../shared/clipboard_download.js";

export function createHexAndFlyModalsController(ctx) {
  const { modalManager } = ctx.stores;
  const doc = ctx.doc || null;
  const win = ctx.win || null;

  const hexPickerModal = ctx.$("hex-picker-modal");
  const btnHexModalClose = ctx.$("btn-hex-modal-close");
  const btnHexModalDone = ctx.$("btn-hex-modal-done");
  const btnHexInstallRestart = ctx.$("btn-hex-install-restart");
  const hexSearchInput = ctx.$("hex-search-input");
  const hexStatusMsg = ctx.$("hex-status-msg");
  const hexResultsList = ctx.$("hex-results-list");
  const hexFooterNote = ctx.$("hex-footer-note");

  const flyGraduateModal = ctx.$("fly-graduate-modal");
  const btnFlyModalClose = ctx.$("btn-fly-modal-close");
  const flyGraduateError = ctx.$("fly-graduate-error");
  const btnFlyDownload = ctx.$("btn-fly-download");
  const flyDownloadBadge = ctx.$("fly-download-badge");
  const flyLaunchCmdEl = ctx.$("fly-launch-cmd");
  const btnFlyCopyCmd = ctx.$("btn-fly-copy-cmd");

  let hexInstalledDeps = new Map();
  let hexSearchDebounce = null;
  let hexSearchAbort = null;
  let hexAddedAnyInSession = false;
  let hexAddInFlight = false;

  let flyCopyTimer = null;
  let flyExportInFlight = false;

  async function readLiveMixExs() {
    const wb = ctx.state.workbenchInstance;
    if (wb) {
      const views = wb.getViewsForPath?.("mix.exs");
      if (Array.isArray(views) && views.length > 0 && views[0]?.state?.doc) {
        return views[0].state.doc.toString();
      }
      const openDocs = wb.getOpenDocs?.();
      const mixDoc = Array.isArray(openDocs) ? openDocs.find((d) => d.path === "mix.exs") : null;
      if (mixDoc && typeof mixDoc.content === "string") {
        return mixDoc.content;
      }
    }
    return ctx.state.vmFileOps.readFile("mix.exs");
  }

  function isHexPickerModalOpen() {
    return Boolean(hexPickerModal && !hexPickerModal.classList.contains("hidden"));
  }

  function formatDownloadCount(n) {
    const num = Number(n) || 0;
    if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M downloads`;
    if (num >= 1_000) return `${(num / 1_000).toFixed(1)}K downloads`;
    return `${num} downloads`;
  }

  function setHexStatus(msg, { isError = false } = {}) {
    if (!hexStatusMsg) return;
    hexStatusMsg.textContent = msg;
    hexStatusMsg.classList.toggle("is-error", Boolean(isError));
  }

  function closeHexPickerModal({ restoreFocus = true } = {}) {
    const wasOpen = isHexPickerModalOpen();
    if (hexSearchDebounce) {
      clearTimeout(hexSearchDebounce);
      hexSearchDebounce = null;
    }
    if (hexSearchAbort) {
      try {
        hexSearchAbort.abort();
      } catch {}
      hexSearchAbort = null;
    }
    hexPickerModal?.classList.add("hidden");
    modalManager?.noteClosed("hexPicker", { restoreFocus: wasOpen && restoreFocus });
  }

  function renderHexResults(packages, hexMod) {
    if (!hexResultsList || !doc) return;
    const frag = doc.createDocumentFragment();
    if (!Array.isArray(packages) || packages.length === 0) {
      hexResultsList.replaceChildren();
      return;
    }

    for (const pkg of packages) {
      const row = doc.createElement("div");
      row.className = "hex-pkg-row";
      row.setAttribute("role", "listitem");

      const main = doc.createElement("div");
      main.className = "hex-pkg-main";

      const head = doc.createElement("div");
      head.className = "hex-pkg-head";

      const nameEl = doc.createElement("span");
      nameEl.className = "hex-pkg-name";
      nameEl.textContent = pkg.name;
      head.appendChild(nameEl);

      let reqSpec = "";
      try {
        reqSpec = pkg.version ? hexMod.computeRequirement(pkg.version) : "";
      } catch {
        reqSpec = pkg.version ? `~> ${pkg.version}` : "";
      }

      if (reqSpec) {
        const verEl = doc.createElement("span");
        verEl.className = "hex-pkg-ver";
        verEl.textContent = reqSpec;
        verEl.title = pkg.version ? `Latest ${pkg.version}` : reqSpec;
        head.appendChild(verEl);
      }

      if (pkg.downloads > 0) {
        const dlEl = doc.createElement("span");
        dlEl.className = "hex-pkg-dl";
        dlEl.textContent = formatDownloadCount(pkg.downloads);
        head.appendChild(dlEl);
      }

      if (pkg.isLikelyNif) {
        const nifTag = doc.createElement("span");
        nifTag.className = "hex-nif-tag";
        nifTag.textContent = "Native NIF";
        nifTag.title = "Requires a native C, C++, or Rust compiler and may not compile in browser";
        head.appendChild(nifTag);
      }

      main.appendChild(head);

      if (pkg.description) {
        const desc = doc.createElement("p");
        desc.className = "hex-pkg-desc";
        desc.textContent = pkg.description;
        desc.title = pkg.description;
        main.appendChild(desc);
      }

      const actions = doc.createElement("div");
      actions.className = "hex-pkg-actions";

      if (pkg.docsUrl) {
        const docsLink = doc.createElement("a");
        docsLink.className = "hex-docs-link";
        docsLink.href = pkg.docsUrl;
        docsLink.target = "_blank";
        docsLink.rel = "noopener noreferrer";
        docsLink.textContent = "Docs";
        docsLink.title = `Open HexDocs for ${pkg.name}`;
        actions.appendChild(docsLink);
      }

      const isInstalled = hexInstalledDeps.has(pkg.name);
      const addBtn = doc.createElement("button");
      addBtn.type = "button";
      addBtn.className = `btn sm hex-add-btn${isInstalled ? " is-installed" : " primary"}`;
      addBtn.textContent = isInstalled ? "Installed" : "Add";
      addBtn.disabled = isInstalled || !reqSpec;

      addBtn.addEventListener("click", async () => {
        if (!ctx.state.vm || addBtn.disabled || hexAddInFlight) return;
        hexAddInFlight = true;
        addBtn.disabled = true;
        addBtn.textContent = "Adding...";
        try {
          const curSrc = await readLiveMixExs();
          const req = hexMod.computeRequirement(pkg.version);
          const res = hexMod.addDepToMixExs(curSrc, pkg.name, req);
          if (res.changed) {
            await ctx.state.vmFileOps.writeFile("mix.exs", res.content, {
              syncWorkbench: true,
              triggerReload: false,
            });
            hexInstalledDeps.set(pkg.name, req);
            hexAddedAnyInSession = true;
            btnHexInstallRestart?.classList.remove("hidden");
            ctx.actions.showMixDepsBanner?.(`Added ${pkg.name} (${req}) to mix.exs`);
            setHexStatus(`Added ${pkg.name} (${req}) to mix.exs`);
          } else if (res.alreadyPresent) {
            hexInstalledDeps.set(pkg.name, req);
          }
          addBtn.className = "btn sm hex-add-btn is-installed";
          addBtn.textContent = "Installed";
        } catch (err) {
          addBtn.disabled = false;
          addBtn.className = "btn sm hex-add-btn primary";
          addBtn.textContent = "Add";
          setHexStatus(err?.message || "Failed to update mix.exs", { isError: true });
        } finally {
          hexAddInFlight = false;
        }
      });

      actions.appendChild(addBtn);
      row.append(main, actions);
      frag.appendChild(row);
    }

    hexResultsList.replaceChildren(frag);
  }

  async function runHexSearch(query) {
    const q = String(query || "").trim();
    if (hexSearchAbort) {
      try {
        hexSearchAbort.abort();
      } catch {}
      hexSearchAbort = null;
    }
    if (!q) {
      setHexStatus("Type a package name to search Hex.pm");
      hexResultsList?.replaceChildren();
      return;
    }
    const ac = new AbortController();
    hexSearchAbort = ac;
    setHexStatus(`Searching Hex.pm for "${q}"...`);
    try {
      const hexMod = await ctx.modules.getHexPickerModule();
      const results = await hexMod.searchHexPackages(q, { signal: ac.signal });
      if (hexSearchAbort !== ac) return;
      if (results.length === 0) {
        setHexStatus(`No Hex packages found for "${q}"`);
        hexResultsList?.replaceChildren();
      } else {
        setHexStatus(`Showing ${results.length} package${results.length === 1 ? "" : "s"}`);
        renderHexResults(results, hexMod);
      }
    } catch (err) {
      if (err?.name === "AbortError" || ac.signal.aborted) return;
      setHexStatus(err?.message || "Hex.pm search failed", { isError: true });
    }
  }

  async function openHexPickerModal() {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened("hexPicker");
    hexAddedAnyInSession = false;
    btnHexInstallRestart?.classList.add("hidden");
    hexPickerModal?.classList.remove("hidden");
    if (hexFooterNote) {
      hexFooterNote.textContent = "Pure-Elixir packages compile in browser";
    }

    try {
      const hexMod = await ctx.modules.getHexPickerModule();
      if (ctx.state.vm) {
        const mixSrc = await readLiveMixExs().catch(() => "");
        hexInstalledDeps = hexMod.parseMixDeps(mixSrc);
      } else {
        hexInstalledDeps = new Map();
      }
    } catch {
      hexInstalledDeps = new Map();
    }

    if (hexSearchInput) {
      hexSearchInput.focus();
      if (hexSearchInput.value.trim()) {
        void runHexSearch(hexSearchInput.value.trim());
      } else {
        setHexStatus("Type a package name to search Hex.pm");
        hexResultsList?.replaceChildren();
      }
    }
  }

  hexSearchInput?.addEventListener("input", () => {
    if (hexSearchDebounce) clearTimeout(hexSearchDebounce);
    const val = hexSearchInput.value;
    hexSearchDebounce = setTimeout(() => {
      hexSearchDebounce = null;
      void runHexSearch(val);
    }, 240);
  });

  btnHexModalClose?.addEventListener("click", () => closeHexPickerModal());
  btnHexModalDone?.addEventListener("click", () => closeHexPickerModal());
  hexPickerModal?.addEventListener("click", (ev) => {
    if (ev.target === hexPickerModal) closeHexPickerModal();
  });
  btnHexInstallRestart?.addEventListener("click", () => {
    closeHexPickerModal({ restoreFocus: false });
    void ctx.actions.restartPhoenixServer?.({ fetchDeps: true, needCompile: true, openLogs: true });
  });

  // Deploy to Fly.io Graduation Modal
  function isFlyGraduateModalOpen() {
    return Boolean(flyGraduateModal && !flyGraduateModal.classList.contains("hidden"));
  }

  function resetFlyCopyButton() {
    if (flyCopyTimer !== null) {
      clearTimeout(flyCopyTimer);
      flyCopyTimer = null;
    }
    if (btnFlyCopyCmd) btnFlyCopyCmd.textContent = "Copy";
  }

  function setFlyGraduateError(msg) {
    if (!flyGraduateError) return;
    if (msg) {
      flyGraduateError.textContent = msg;
      flyGraduateError.classList.remove("hidden");
    } else {
      flyGraduateError.textContent = "";
      flyGraduateError.classList.add("hidden");
    }
  }

  function closeFlyGraduateModal({ restoreFocus = true } = {}) {
    const wasOpen = isFlyGraduateModalOpen();
    resetFlyCopyButton();
    setFlyGraduateError("");
    flyGraduateModal?.classList.add("hidden");
    modalManager?.noteClosed("flyGraduate", { restoreFocus: wasOpen && restoreFocus });
  }

  function openFlyGraduateModal() {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.closeMobileSheetsAndDrawer?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened("flyGraduate");
    resetFlyCopyButton();
    setFlyGraduateError("");
    flyDownloadBadge?.classList.add("hidden");
    flyGraduateModal?.classList.remove("hidden");
    btnFlyDownload?.focus?.();
  }

  btnFlyModalClose?.addEventListener("click", () => closeFlyGraduateModal());
  flyGraduateModal?.addEventListener("click", (ev) => {
    if (ev.target === flyGraduateModal) closeFlyGraduateModal();
  });

  btnFlyDownload?.addEventListener("click", async () => {
    if (flyExportInFlight) return;
    flyExportInFlight = true;
    setFlyGraduateError("");
    if (btnFlyDownload) {
      btnFlyDownload.disabled = true;
      btnFlyDownload.textContent = "Exporting...";
    }
    try {
      if (typeof ctx.actions.exportFullZip !== "function") {
        throw new Error("Export controller is not ready");
      }
      const res = await ctx.actions.exportFullZip();
      if (flyDownloadBadge) {
        flyDownloadBadge.textContent = `Downloaded ${res.filename}`;
        flyDownloadBadge.classList.remove("hidden");
      }
    } catch (err) {
      const msg = err?.message || String(err);
      setFlyGraduateError(msg);
      ctx.actions.addAgentLog?.("error", msg);
    } finally {
      flyExportInFlight = false;
      if (btnFlyDownload) {
        btnFlyDownload.disabled = false;
        btnFlyDownload.textContent = "Download Fly-ready .zip";
      }
    }
  });

  btnFlyCopyCmd?.addEventListener("click", async () => {
    const cmd = flyLaunchCmdEl?.textContent?.trim() || "";
    if (!cmd) return;
    const copied = await copyTextWithFallback(cmd, { nav: ctx.nav, doc });
    if (!copied && flyLaunchCmdEl && win?.getSelection && doc?.createRange) {
      const range = doc.createRange();
      range.selectNodeContents(flyLaunchCmdEl);
      const sel = win.getSelection();
      sel?.removeAllRanges();
      sel?.addRange(range);
    }
    resetFlyCopyButton();
    if (btnFlyCopyCmd) btnFlyCopyCmd.textContent = copied ? "Copied" : "Selected";
    flyCopyTimer = setTimeout(() => {
      flyCopyTimer = null;
      if (btnFlyCopyCmd) btnFlyCopyCmd.textContent = "Copy";
    }, 1800);
  });

  const api = {
    readLiveMixExs,
    isHexPickerModalOpen,
    formatDownloadCount,
    setHexStatus,
    closeHexPickerModal,
    renderHexResults,
    runHexSearch,
    openHexPickerModal,
    isFlyGraduateModalOpen,
    resetFlyCopyButton,
    setFlyGraduateError,
    closeFlyGraduateModal,
    openFlyGraduateModal,
    getHexAddedAnyInSession: () => hexAddedAnyInSession,
  };

  ctx.register(api);
  return api;
}
