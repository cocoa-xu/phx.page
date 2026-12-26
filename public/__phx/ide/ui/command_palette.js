// ============================================================================
// Obsidian Cmd+K Command Palette (#cmd-palette-modal)
// ============================================================================
// Instant keyboard-first launcher for Hex.pm packages, compute presets,
// database engines, networking, MCP, Cluster Console, and Quick Tour.
// Uses safe DOM construction exclusively (safe DOM nodes only).

/**
 * Pure case-insensitive multi-token filter and ranker for command palette items.
 * @param {Array<{ id: string, title: string, subtitle?: string, group: string, keywords?: string, available?: () => boolean }>} items
 * @param {string} query
 */
export function filterCommandPaletteItems(items, query = "") {
  const list = Array.isArray(items)
    ? items.filter((it) => it && (typeof it.available !== "function" || it.available()))
    : [];
  const raw = String(query || "").trim().toLowerCase();
  if (!raw) return list;

  const tokens = raw.split(/\s+/).filter(Boolean);
  const scored = [];
  for (const item of list) {
    const title = String(item.title || "").toLowerCase();
    const sub = String(item.subtitle || "").toLowerCase();
    const group = String(item.group || "").toLowerCase();
    const kw = String(item.keywords || "").toLowerCase();
    const hay = `${title} ${sub} ${group} ${kw}`;

    let matched = true;
    let score = 0;
    for (const tok of tokens) {
      if (!hay.includes(tok)) {
        matched = false;
        break;
      }
      if (title.startsWith(tok)) score += 30;
      else if (title.includes(tok)) score += 18;
      else if (kw.includes(tok)) score += 10;
      else score += 5;
    }
    if (matched) scored.push({ item, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.map((s) => s.item);
}

export function createCommandPaletteController(ctx) {
  const { modalManager } = ctx.stores;
  const doc = ctx.doc || null;
  const win = ctx.win || null;

  const modalEl = ctx.$("cmd-palette-modal");
  const inputEl = ctx.$("cmd-palette-input");
  const listEl = ctx.$("cmd-palette-list");
  const triggerBtn = ctx.$("btn-cmd-palette");
  const triggerKbdEl = ctx.$("cmd-palette-kbd");

  let filteredItems = [];
  let activeIndex = 0;

  function isMac() {
    return Boolean(ctx.actions.isMacPlatform?.());
  }

  function modSymbol() {
    return isMac() ? "\u2318" : "Ctrl+";
  }

  function buildCatalog() {
    const mod = modSymbol();
    const hasVm = () => Boolean(ctx.state.vm);
    const hasCoi = () => Boolean(win?.crossOriginIsolated);
    const hasMcpBtn = () => {
      const btn = ctx.$("btn-mcp-host");
      return Boolean(btn && !btn.classList.contains("hidden"));
    };
    const getDbSnap = () => ctx.stores?.dbStore?.getSnapshot?.() || {};
    const getLastDbInfo = () => ctx.stores?.dbStore?.getLastDbInfo?.() || getDbSnap().lastDbInfo || {};
    const isRemotePgActive = () => {
      const info = getLastDbInfo();
      return Boolean(info.remoteClusterPg && info.remoteClusterPg.active !== false);
    };
    const isPgActive = () => {
      const info = getLastDbInfo();
      return (
        isRemotePgActive() ||
        info.engine === "postgres" ||
        Boolean(info.manualPostgresMode) ||
        Boolean(info.postgresRunning)
      );
    };
    const getActivePgMajor = () => {
      const info = getLastDbInfo();
      const n = Number(info.remoteClusterPg?.pgMajor || info.pgMajor || ctx.stores?.dbStore?.getLastPgMajor?.() || 19);
      return [19, 18, 17].includes(n) ? n : 19;
    };
    const isPgMajorAvailable = (major) => {
      const btn = ctx.$(`btn-pg-v${major}`);
      if (btn && btn.disabled) return false;
      const info = getLastDbInfo();
      if (Array.isArray(info.availablePgMajors) && info.availablePgMajors.length > 0) {
        return info.availablePgMajors.map(Number).includes(major);
      }
      return true;
    };
    const triggerPgVersionSwitch = (major) => {
      if (typeof ctx.actions.requestSwitchPostgresVersion === "function") {
        ctx.actions.requestSwitchPostgresVersion(major);
      } else {
        ctx.$(`btn-pg-v${major}`)?.click();
      }
    };

    return [
      {
        id: "hex-search",
        group: "Packages",
        title: "Search Hex.pm Packages",
        subtitle: "Add Elixir libraries directly to mix.exs",
        keywords: "hex dep package install ash oban req timex",
        available: hasVm,
        run: () => void ctx.actions.openHexPickerModal?.("search"),
      },
      {
        id: "hex-installed",
        group: "Packages",
        title: "Manage Installed Hex Dependencies",
        subtitle: "Filter, remove packages, or clean unused transitive deps",
        keywords: "hex installed remove uninstall clean unused mix.exs",
        available: hasVm,
        run: () => void ctx.actions.openHexPickerModal?.("installed"),
      },
      {
        id: "hex-clean-unused",
        group: "Packages",
        title: "Clean Unused Hex Dependencies",
        subtitle: "Run mix deps.unlock and deps.clean --unused, then restart",
        keywords: "hex clean prune unlock unused deps",
        available: hasVm,
        run: () =>
          void ctx.actions.restartPhoenixServer?.({
            fetchDeps: false,
            cleanUnusedDeps: true,
            needCompile: true,
            openLogs: true,
            reason: "Cleaning unused Hex dependencies",
          }),
      },
      {
        id: "phoenix-restart",
        group: "Packages",
        title: "Restart Phoenix Server",
        subtitle: "Recompile and reboot the running Phoenix endpoint",
        keywords: "phoenix beam compile server reload restart",
        available: hasVm,
        run: () =>
          void ctx.actions.restartPhoenixServer?.({
            fetchDeps: false,
            needCompile: true,
            openLogs: true,
          }),
      },
      {
        id: "preset-8c",
        group: "Compute & Database",
        title: "Switch VM to 8C / 2G",
        subtitle: "8 vCPU, 2 GiB RAM for faster large compiles like Ash",
        keywords: "cpu ram memory preset 8c 2g ash faster compute",
        available: () => hasVm() && hasCoi() && ctx.state.currentPresetKey !== "8c-2g",
        run: () => ctx.state.presetDropdown?.setValue?.("8c-2g", false),
      },
      {
        id: "preset-4c",
        group: "Compute & Database",
        title: "Switch VM to 4C / 1G",
        subtitle: "Balanced default compute preset (4 vCPU, 1 GiB RAM)",
        keywords: "cpu ram memory preset 4c 1g compute",
        available: () => hasVm() && hasCoi() && ctx.state.currentPresetKey !== "4c-1g",
        run: () => ctx.state.presetDropdown?.setValue?.("4c-1g", false),
      },
      {
        id: "preset-1c",
        group: "Compute & Database",
        title: "Switch VM to 1C / 1G",
        subtitle: "Low-overhead single-core preset (1 vCPU, 1 GiB RAM)",
        keywords: "cpu ram memory preset 1c 1g compute",
        available: () => hasVm() && ctx.state.currentPresetKey !== "1c-1g",
        run: () => ctx.state.presetDropdown?.setValue?.("1c-1g", false),
      },
      {
        id: "db-postgres",
        group: "Compute & Database",
        title: "Switch Database to PostgreSQL",
        subtitle: `Run full native PostgreSQL ${getActivePgMajor()} inside this browser VM`,
        keywords: "postgres pg17 pg18 pg19 postgresql database ecto sql",
        available: () => hasVm() && getDbSnap().activeDbEngine !== "postgres" && !isRemotePgActive(),
        run: () => ctx.$("btn-db-postgres")?.click(),
      },
      {
        id: "db-pg-v19",
        group: "Compute & Database",
        title: "Switch PostgreSQL to 19 (Latest)",
        subtitle: "Switch or migrate local PostgreSQL cluster to version 19",
        keywords: "postgres pg19 postgresql 19 upgrade migrate version",
        available: () => hasVm() && isPgActive() && !isRemotePgActive() && getActivePgMajor() !== 19 && isPgMajorAvailable(19),
        run: () => triggerPgVersionSwitch(19),
      },
      {
        id: "db-pg-v18",
        group: "Compute & Database",
        title: "Switch PostgreSQL to 18",
        subtitle: "Switch or migrate local PostgreSQL cluster to version 18",
        keywords: "postgres pg18 postgresql 18 upgrade downgrade migrate version",
        available: () => hasVm() && isPgActive() && !isRemotePgActive() && getActivePgMajor() !== 18 && isPgMajorAvailable(18),
        run: () => triggerPgVersionSwitch(18),
      },
      {
        id: "db-pg-v17",
        group: "Compute & Database",
        title: "Switch PostgreSQL to 17",
        subtitle: "Switch or migrate local PostgreSQL cluster to version 17",
        keywords: "postgres pg17 postgresql 17 downgrade migrate version",
        available: () => hasVm() && isPgActive() && !isRemotePgActive() && getActivePgMajor() !== 17 && isPgMajorAvailable(17),
        run: () => triggerPgVersionSwitch(17),
      },
      {
        id: "db-sqlite",
        group: "Compute & Database",
        title: "Switch Database to SQLite",
        subtitle: "Switch active project database back to SQLite3",
        keywords: "sqlite sqlite3 database ecto",
        available: () => hasVm() && getDbSnap().activeDbEngine === "postgres" && !isRemotePgActive(),
        run: () => ctx.$("btn-db-sqlite")?.click(),
      },
      {
        id: "panel-database",
        group: "Compute & Database",
        title: "Open Database Explorer",
        subtitle: "Inspect tables, schemas, and run SQL queries",
        keywords: "db sql tables query inspect database",
        run: () => ctx.$("btn-mp-db-inspect")?.click(),
      },
      {
        id: "net-settings",
        group: "Network & Sharing",
        title: "Network Settings",
        subtitle: "Configure Wisp Relay, Tailscale Mesh, and Iroh P2P QUIC",
        keywords: "network wisp tailscale iroh quic proxy exit node traffic",
        run: () => ctx.$("btn-network-settings")?.click(),
      },
      {
        id: "mcp-modal",
        group: "Network & Sharing",
        title: "Browser-Tab MCP",
        subtitle: "Connect Codex or Claude Code directly to this browser tab",
        keywords: "mcp agent codex claude undo changeset",
        available: hasMcpBtn,
        run: () => ctx.$("btn-mcp-host")?.click(),
      },
      {
        id: "cluster-console",
        group: "Network & Sharing",
        title: "Cluster Console",
        subtitle: "Multi-tab distributed Erlang nodes, blue-green routing, and DB HA",
        keywords: "cluster erlang distributed p2p nodes traffic ha failover",
        run: () => ctx.$("btn-cluster-console")?.click(),
      },
      {
        id: "fly-deploy",
        group: "Network & Sharing",
        title: "Deploy to Fly.io",
        subtitle: "Export a clean Mix project .zip ready for fly launch",
        keywords: "deploy fly export zip download graduate",
        available: hasVm,
        run: () => ctx.actions.openFlyGraduateModal?.(),
      },
      {
        id: "open-terminal",
        group: "Workspace & Tools",
        title: "Open or Focus Linux Terminal",
        subtitle: "Interactive bash shell inside /workspace/app",
        shortcut: `${mod}J`,
        keywords: "terminal bash shell cli mix iex",
        run: () => void ctx.actions.openOrFocusTerminal?.(),
      },
      {
        id: "toggle-explorer",
        group: "Workspace & Tools",
        title: "Toggle File Explorer",
        subtitle: "Show or hide the project file tree sidebar",
        shortcut: `${mod}B`,
        keywords: "sidebar files tree explorer",
        run: () => ctx.actions.toggleExplorerSidebar?.(),
      },
      {
        id: "toggle-lsp",
        group: "Workspace & Tools",
        title: "Toggle Expert Elixir LSP",
        subtitle: "Hover docs, go-to-definition, diagnostics, and formatting",
        keywords: "lsp expert elixir autocomplete format diagnostics",
        available: hasVm,
        run: () => ctx.$("btn-lsp-pill")?.click(),
      },
      {
        id: "toggle-cdp",
        group: "Workspace & Tools",
        title: "Toggle Headless Chromium CDP",
        subtitle: "In-VM headless browser for screenshots and performance metrics",
        keywords: "cdp chromium screenshot browser headless",
        available: hasVm,
        run: () => ctx.$("btn-cdp-pill")?.click(),
      },
      {
        id: "ai-settings",
        group: "Workspace & Tools",
        title: "AI Provider Settings",
        subtitle: "Configure OpenAI, Anthropic, Gemini, DeepSeek, or local models",
        keywords: "ai llm api key claude gpt gemini deepseek ollama",
        run: () => ctx.actions.openAiSettingsModal?.(),
      },
      {
        id: "quick-tour",
        group: "Help",
        title: "Take a 30-Second Quick Tour",
        subtitle: "Guided walkthrough of Hex packages, 8C compute, Networking, and MCP",
        keywords: "tour guide onboarding help walkthrough intro",
        run: () => ctx.actions.startQuickTour?.(),
      },
      {
        id: "shortcuts",
        group: "Help",
        title: "Keyboard Shortcuts",
        subtitle: "View all workspace, editor, and preview shortcuts",
        shortcut: "?",
        keywords: "keys hotkeys shortcuts help",
        run: () => ctx.actions.openShortcutsModal?.(),
      },
    ];
  }

  function isCommandPaletteOpen() {
    return Boolean(modalEl && !modalEl.classList.contains("hidden"));
  }

  function renderList() {
    if (!listEl || !doc) return;
    if (filteredItems.length === 0) {
      const empty = doc.createElement("div");
      empty.className = "cmd-palette-empty";
      empty.textContent = "No matching commands";
      listEl.replaceChildren(empty);
      return;
    }

    if (activeIndex < 0) activeIndex = 0;
    if (activeIndex >= filteredItems.length) activeIndex = filteredItems.length - 1;

    const frag = doc.createDocumentFragment();
    let lastGroup = "";
    filteredItems.forEach((item, idx) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        const grpEl = doc.createElement("div");
        grpEl.className = "cmd-palette-group";
        grpEl.textContent = item.group;
        frag.appendChild(grpEl);
      }

      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = `cmd-palette-item${idx === activeIndex ? " is-selected" : ""}`;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", idx === activeIndex ? "true" : "false");

      const copy = doc.createElement("span");
      copy.className = "cmd-palette-copy";
      const titleEl = doc.createElement("span");
      titleEl.className = "cmd-palette-title";
      titleEl.textContent = item.title;
      copy.appendChild(titleEl);
      if (item.subtitle) {
        const subEl = doc.createElement("span");
        subEl.className = "cmd-palette-sub";
        subEl.textContent = item.subtitle;
        copy.appendChild(subEl);
      }
      btn.appendChild(copy);

      if (item.shortcut) {
        const kbd = doc.createElement("kbd");
        kbd.className = "kbd-cap cmd-palette-kbd";
        kbd.textContent = item.shortcut;
        btn.appendChild(kbd);
      }

      btn.addEventListener("mouseenter", () => {
        if (activeIndex !== idx) {
          activeIndex = idx;
          renderList();
        }
      });
      btn.addEventListener("click", () => {
        executeItem(item);
      });
      frag.appendChild(btn);
    });

    listEl.replaceChildren(frag);
    const selEl = listEl.querySelector(".cmd-palette-item.is-selected");
    selEl?.scrollIntoView?.({ block: "nearest" });
  }

  function refreshFilter() {
    filteredItems = filterCommandPaletteItems(buildCatalog(), inputEl?.value || "");
    activeIndex = 0;
    renderList();
  }

  function executeItem(item) {
    if (!item || typeof item.run !== "function") return;
    closeCommandPalette({ restoreFocus: false });
    item.run();
  }

  function openCommandPalette() {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    ctx.actions.closeQuickTour?.();
    modalManager?.noteOpened("cmdPalette");
    modalEl?.classList.remove("hidden");
    if (inputEl) {
      inputEl.value = "";
      refreshFilter();
      inputEl.focus();
    } else {
      refreshFilter();
    }
  }

  function closeCommandPalette({ restoreFocus = true } = {}) {
    const wasOpen = isCommandPaletteOpen();
    modalEl?.classList.add("hidden");
    modalManager?.noteClosed("cmdPalette", { restoreFocus: wasOpen && restoreFocus });
  }

  if (triggerKbdEl) {
    triggerKbdEl.textContent = isMac() ? "\u2318K" : "Ctrl K";
  }

  if (modalManager) {
    modalManager.registerModal("cmdPalette", {
      el: modalEl,
      isOpen: () => isCommandPaletteOpen(),
      close: (opts) => closeCommandPalette(opts),
      closeOnVmTeardown: false,
    });
  }

  triggerBtn?.addEventListener("click", () => {
    if (isCommandPaletteOpen()) closeCommandPalette();
    else openCommandPalette();
  });

  modalEl?.addEventListener("click", (ev) => {
    if (ev.target === modalEl) closeCommandPalette();
  });

  inputEl?.addEventListener("input", () => refreshFilter());
  inputEl?.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (filteredItems.length > 0) {
        activeIndex = (activeIndex + 1) % filteredItems.length;
        renderList();
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (filteredItems.length > 0) {
        activeIndex = (activeIndex - 1 + filteredItems.length) % filteredItems.length;
        renderList();
      }
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (filteredItems[activeIndex]) executeItem(filteredItems[activeIndex]);
    }
  });

  const onPaletteShortcut = (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      if (isCommandPaletteOpen()) closeCommandPalette();
      else openCommandPalette();
    }
  };
  win?.addEventListener("keydown", onPaletteShortcut);

  const api = {
    isCommandPaletteOpen,
    openCommandPalette,
    closeCommandPalette,
    destroy: () => win?.removeEventListener("keydown", onPaletteShortcut),
  };

  ctx.register(api);
  return api;
}
