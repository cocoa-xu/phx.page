// Hex.pm package search + installed management modal (#hex-picker-modal) and
// Deploy to Fly.io graduation modal (#fly-graduate-modal) using safe DOM
// construction and shared clipboard copy fallback.

import { copyTextWithFallback } from "../../shared/clipboard_download.js";
import { removeMixDep } from "../elixir/mix_exs_parser.js";
import { PROTECTED_CORE_DEPS } from "../shared/hex_package_tools.js";
import {
  HEX_INSTALLED_PAGE_SIZE,
  renderInstalledDepsView,
  renderSearchResultsView,
} from "./hex_installed_view.js";

export function createHexAndFlyModalsController(ctx) {
  const { modalManager } = ctx.stores;
  const doc = ctx.doc || null;
  const win = ctx.win || null;

  const hexPickerModal = ctx.$("hex-picker-modal");
  const btnHexModalClose = ctx.$("btn-hex-modal-close");
  const btnHexModalDone = ctx.$("btn-hex-modal-done");
  const btnHexInstallRestart = ctx.$("btn-hex-install-restart");
  const btnHexTabSearch = ctx.$("btn-hex-tab-search");
  const btnHexTabInstalled = ctx.$("btn-hex-tab-installed");
  const hexInstalledCountEl = ctx.$("hex-installed-count");
  const hexPaneSearch = ctx.$("hex-pane-search");
  const hexPaneInstalled = ctx.$("hex-pane-installed");
  const hexSearchInput = ctx.$("hex-search-input");
  const hexStatusMsg = ctx.$("hex-status-msg");
  const hexResultsList = ctx.$("hex-results-list");
  const hexInstalledFilterInput = ctx.$("hex-installed-filter");
  const btnHexCleanUnused = ctx.$("btn-hex-clean-unused");
  const hexInstalledStatusMsg = ctx.$("hex-installed-status");
  const hexInstalledList = ctx.$("hex-installed-list");
  const hexInstalledPagination = ctx.$("hex-installed-pagination");
  const btnHexPagePrev = ctx.$("btn-hex-page-prev");
  const btnHexPageNext = ctx.$("btn-hex-page-next");
  const hexPageInfoEl = ctx.$("hex-page-info");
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
  let hexActiveTab = "search";
  let hexInstalledFilter = "";
  let hexInstalledPage = 1;
  let hexLastSearchResults = [];
  let hexLastSearchMod = null;
  let hexAddedAnyInSession = false;
  let hexRemovedAnyInSession = false;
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

  function setHexInstalledStatus(msg, { isError = false } = {}) {
    if (!hexInstalledStatusMsg) return;
    hexInstalledStatusMsg.textContent = msg;
    hexInstalledStatusMsg.classList.toggle("is-error", Boolean(isError));
  }

  function syncHexApplyButton() {
    if (!btnHexInstallRestart) return;
    const hasChanges = hexAddedAnyInSession || hexRemovedAnyInSession;
    btnHexInstallRestart.classList.toggle("hidden", !hasChanges);
    if (!hasChanges) return;
    if (hexAddedAnyInSession && hexRemovedAnyInSession) {
      btnHexInstallRestart.textContent = "Apply & Restart Phoenix";
    } else if (hexRemovedAnyInSession) {
      btnHexInstallRestart.textContent = "Clean & Restart Phoenix";
    } else {
      btnHexInstallRestart.textContent = "Install & Restart Phoenix";
    }
  }

  function renderHexInstalledTab() {
    const view = renderInstalledDepsView({
      doc,
      listEl: hexInstalledList,
      statusEl: hexInstalledStatusMsg,
      paginationEl: hexInstalledPagination,
      prevBtn: btnHexPagePrev,
      nextBtn: btnHexPageNext,
      pageInfoEl: hexPageInfoEl,
      countBadgeEl: hexInstalledCountEl,
      depsMap: hexInstalledDeps,
      filterQuery: hexInstalledFilter,
      page: hexInstalledPage,
      pageSize: HEX_INSTALLED_PAGE_SIZE,
      busy: hexAddInFlight || !ctx.state.vm,
      onRemoveDep: (depName, btnEl) => {
        void removeHexDepFromMix(depName, btnEl);
      },
    });
    hexInstalledPage = view.page;
    if (btnHexCleanUnused) {
      btnHexCleanUnused.disabled = hexAddInFlight || !ctx.state.vm;
    }
    return view;
  }

  function setHexActiveTab(tab, { focusInput = false } = {}) {
    hexActiveTab = tab === "installed" ? "installed" : "search";
    const isInstalled = hexActiveTab === "installed";
    btnHexTabSearch?.classList.toggle("is-active", !isInstalled);
    btnHexTabSearch?.setAttribute("aria-selected", isInstalled ? "false" : "true");
    btnHexTabInstalled?.classList.toggle("is-active", isInstalled);
    btnHexTabInstalled?.setAttribute("aria-selected", isInstalled ? "true" : "false");
    hexPaneSearch?.classList.toggle("hidden", isInstalled);
    hexPaneInstalled?.classList.toggle("hidden", !isInstalled);
    if (isInstalled) {
      renderHexInstalledTab();
      if (focusInput) hexInstalledFilterInput?.focus();
    } else {
      if (hexLastSearchResults.length > 0 && hexLastSearchMod) {
        renderHexResults(hexLastSearchResults, hexLastSearchMod);
      }
      if (focusInput) hexSearchInput?.focus();
    }
  }

  async function removeHexDepFromMix(depName, triggerBtn = null) {
    if (!ctx.state.vm || hexAddInFlight) return false;
    if (PROTECTED_CORE_DEPS.has(depName)) {
      const msg = `${depName} is required by phx.page runtime`;
      setHexInstalledStatus(msg, { isError: true });
      setHexStatus(msg, { isError: true });
      return false;
    }
    hexAddInFlight = true;
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Removing...";
    }
    try {
      const curSrc = await readLiveMixExs();
      const res = removeMixDep(curSrc, depName);
      if (!res.ok) {
        throw new Error(res.reason || `Failed to remove ${depName} from mix.exs`);
      }
      if (res.changed) {
        await ctx.state.vmFileOps.writeFile("mix.exs", res.content, {
          syncWorkbench: true,
          triggerReload: false,
        });
        hexInstalledDeps.delete(depName);
        hexRemovedAnyInSession = true;
        syncHexApplyButton();
        ctx.actions.showMixDepsBanner?.(`Removed ${depName} from mix.exs`);
        setHexStatus(`Removed ${depName} from mix.exs`);
      } else {
        hexInstalledDeps.delete(depName);
      }
      return true;
    } catch (err) {
      const msg = err?.message || "Failed to update mix.exs";
      setHexInstalledStatus(msg, { isError: true });
      setHexStatus(msg, { isError: true });
      return false;
    } finally {
      hexAddInFlight = false;
      renderHexInstalledTab();
      if (hexLastSearchResults.length > 0 && hexLastSearchMod) {
        renderHexResults(hexLastSearchResults, hexLastSearchMod);
      }
    }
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

  async function addHexDepToMix(pkg, hexMod, triggerBtn = null) {
    if (!ctx.state.vm || hexAddInFlight) return false;
    hexAddInFlight = true;
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Adding...";
    }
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
        syncHexApplyButton();
        ctx.actions.showMixDepsBanner?.(`Added ${pkg.name} (${req}) to mix.exs`);
        setHexStatus(`Added ${pkg.name} (${req}) to mix.exs`);
      } else if (res.alreadyPresent) {
        hexInstalledDeps.set(pkg.name, req);
      }
      return true;
    } catch (err) {
      setHexStatus(err?.message || "Failed to update mix.exs", { isError: true });
      return false;
    } finally {
      hexAddInFlight = false;
      renderHexInstalledTab();
      renderHexResults(hexLastSearchResults, hexMod);
    }
  }

  function renderHexResults(packages, hexMod) {
    hexLastSearchResults = Array.isArray(packages) ? packages : [];
    hexLastSearchMod = hexMod || hexLastSearchMod;
    renderSearchResultsView({
      doc,
      listEl: hexResultsList,
      packages: hexLastSearchResults,
      hexMod: hexLastSearchMod,
      installedDeps: hexInstalledDeps,
      formatDownloadCount,
      hasVm: Boolean(ctx.state.vm),
      busy: hexAddInFlight,
      onAddDep: (pkg, mod, btnEl) => {
        void addHexDepToMix(pkg, mod, btnEl);
      },
      onRemoveDep: (depName, btnEl) => {
        void removeHexDepFromMix(depName, btnEl);
      },
    });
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
      hexLastSearchResults = [];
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
        hexLastSearchResults = [];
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

  async function openHexPickerModal(initialTab = "search") {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened("hexPicker");
    hexAddedAnyInSession = false;
    hexRemovedAnyInSession = false;
    hexInstalledFilter = "";
    hexInstalledPage = 1;
    if (hexInstalledFilterInput) hexInstalledFilterInput.value = "";
    syncHexApplyButton();
    hexPickerModal?.classList.remove("hidden");
    if (hexFooterNote) {
      hexFooterNote.textContent = "Pure-Elixir packages compile in browser";
    }

    try {
      const hexMod = await ctx.modules.getHexPickerModule();
      hexLastSearchMod = hexMod;
      if (ctx.state.vm) {
        const mixSrc = await readLiveMixExs().catch(() => "");
        hexInstalledDeps = hexMod.parseMixDeps(mixSrc);
      } else {
        hexInstalledDeps = new Map();
      }
    } catch {
      hexInstalledDeps = new Map();
    }

    renderHexInstalledTab();
    setHexActiveTab(initialTab, { focusInput: true });

    if (hexActiveTab === "search" && hexSearchInput) {
      if (hexSearchInput.value.trim()) {
        void runHexSearch(hexSearchInput.value.trim());
      } else {
        hexLastSearchResults = [];
        setHexStatus("Type a package name to search Hex.pm");
        hexResultsList?.replaceChildren();
      }
    }
  }

  btnHexTabSearch?.addEventListener("click", () => setHexActiveTab("search", { focusInput: true }));
  btnHexTabInstalled?.addEventListener("click", () =>
    setHexActiveTab("installed", { focusInput: true })
  );

  hexInstalledFilterInput?.addEventListener("input", () => {
    hexInstalledFilter = hexInstalledFilterInput.value;
    hexInstalledPage = 1;
    renderHexInstalledTab();
  });

  btnHexPagePrev?.addEventListener("click", () => {
    if (hexInstalledPage > 1) {
      hexInstalledPage -= 1;
      renderHexInstalledTab();
    }
  });

  btnHexPageNext?.addEventListener("click", () => {
    hexInstalledPage += 1;
    renderHexInstalledTab();
  });

  btnHexCleanUnused?.addEventListener("click", () => {
    if (!ctx.state.vm || hexAddInFlight) return;
    closeHexPickerModal({ restoreFocus: false });
    void ctx.actions.restartPhoenixServer?.({
      fetchDeps: false,
      cleanUnusedDeps: true,
      needCompile: true,
      openLogs: true,
      reason: "Cleaning unused Hex dependencies",
    });
  });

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
    const fetchDeps = Boolean(hexAddedAnyInSession);
    const cleanUnusedDeps = Boolean(hexRemovedAnyInSession);
    closeHexPickerModal({ restoreFocus: false });
    void ctx.actions.restartPhoenixServer?.({
      fetchDeps,
      forceDepsGet: fetchDeps,
      cleanUnusedDeps,
      needCompile: true,
      openLogs: true,
    });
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
    setHexActiveTab,
    renderHexInstalledTab,
    removeHexDepFromMix,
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
    getHexRemovedAnyInSession: () => hexRemovedAnyInSession,
  };

  ctx.register(api);
  return api;
}
