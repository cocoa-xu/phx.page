// Keyboard Shortcuts overlay, Local Folder Mount modal, Headless CDP consent
// modal, VM teardown modal sweep, full 13-modal registration in modalManager,
// and unified global keyboard shortcut + Escape/Tab dispatcher.

export function createWorkstationModalsController(ctx) {
  const { modalManager, runtimeEnv, trustStore } = ctx.stores;
  const doc = ctx.doc || null;
  const win = ctx.win || null;
  const nav = ctx.nav || null;

  const machinePopoverEl = ctx.$("machine-popover");
  const btnMachineControl = ctx.$("btn-machine-control");

  const shortcutsModal = ctx.$("shortcuts-modal");
  const btnShortcuts = ctx.$("btn-shortcuts");
  const btnShortcutsClose = ctx.$("btn-shortcuts-close");
  const btnShortcutsTour = ctx.$("btn-shortcuts-tour");
  const shortcutsGridEl = ctx.$("shortcuts-grid");

  const dbConfirmModal = ctx.$("db-confirm-modal");
  const dbResetModal = ctx.$("db-reset-modal");
  const hexPickerModal = ctx.$("hex-picker-modal");
  const clusterJoinModal = ctx.$("cluster-join-modal");
  const clusterConsoleModal = ctx.$("cluster-console-modal");
  const flyGraduateModal = ctx.$("fly-graduate-modal");
  const p2pShareModal = ctx.$("p2p-share-modal");
  const aiSettingsModal = ctx.$("ai-settings-modal");

  const mountModal = ctx.$("mount-modal");
  const btnMountLocal = ctx.$("btn-mount-local");
  const btnMountCancel = ctx.$("btn-mount-cancel");
  const btnMountConfirm = ctx.$("btn-mount-confirm");

  const cdpModal = ctx.$("cdp-modal");
  const btnCdpCancel = ctx.$("btn-cdp-cancel");
  const btnCdpConfirm = ctx.$("btn-cdp-confirm");

  const untrustedImportModal = ctx.$("untrusted-import-modal");
  const untrustedImportKeyNote = ctx.$("untrusted-import-key-note");
  const importModal = ctx.$("import-modal");

  function redirectPopoverFocusToTrigger() {
    const active = doc?.activeElement;
    if (machinePopoverEl && active && machinePopoverEl.contains?.(active) && btnMachineControl) {
      try {
        btnMachineControl.focus?.();
      } catch {}
    }
  }

  function isMacPlatform() {
    const p = (nav && (nav.userAgentData?.platform || nav.platform || nav.userAgent)) || "";
    return /mac|iphone|ipad|ipod/i.test(String(p));
  }

  function renderShortcutsGrid() {
    if (!shortcutsGridEl || !doc) return;
    const mac = isMacPlatform();
    const MOD = mac ? "\u2318" : "Ctrl";
    const ALT = mac ? "\u2325" : "Alt";
    const SHIFT = mac ? "\u21E7" : "Shift";
    const CTRL = mac ? "\u2303" : "Ctrl";

    const groups = [
      {
        title: "Workspace",
        items: [
          { label: "Command Palette", combos: [[MOD, "K"]] },
          { label: "Toggle File Explorer", combos: [[MOD, "B"]] },
          { label: "Open or focus Terminal", combos: [[MOD, "J"], [CTRL, "`"]] },
          { label: "Toggle Preview fullscreen", combos: [[MOD, SHIFT, "F"]] },
          { label: "Keyboard shortcuts", combos: [["?"]] },
          { label: "Close modal or exit fullscreen", combos: [["Esc"]] },
        ],
      },
      {
        title: "Editor and Explorer",
        items: [
          { label: "Save file and hot-reload", combos: [[MOD, "S"]] },
          { label: "Find in file", combos: [[MOD, "F"]] },
          { label: "Toggle line comment", combos: [[MOD, "/"]] },
          { label: "Open file in split pane", combos: [[ALT, "Click"]] },
          { label: "Go to definition", combos: [["F12"], [MOD, "Click"]] },
          { label: "Format document", combos: [[SHIFT, ALT, "F"]] },
        ],
      },
      {
        title: "Live Preview",
        items: [
          { label: "Jump to component source", combos: [[MOD, "Click"]], context: "in Pick" },
          { label: "Jump to caller line", combos: [[ALT, "Click"]], context: "in Pick" },
          { label: "Undo sketch stroke", combos: [[MOD, "Z"]], context: "in Draw" },
          { label: "Exit Pick or Draw mode", combos: [["Esc"]] },
        ],
      },
      {
        title: "AI Agent",
        items: [{ label: "Send prompt", combos: [[MOD, "Enter"]] }],
      },
    ];

    shortcutsGridEl.replaceChildren();
    const frag = doc.createDocumentFragment();
    for (const group of groups) {
      const section = doc.createElement("section");
      section.className = "shortcuts-group";

      const heading = doc.createElement("div");
      heading.className = "shortcuts-group-title";
      heading.textContent = group.title;
      section.append(heading);

      const list = doc.createElement("div");
      list.className = "shortcuts-list";

      for (const item of group.items) {
        const row = doc.createElement("div");
        row.className = "shortcuts-row";

        const labelEl = doc.createElement("span");
        labelEl.className = "shortcuts-label";
        labelEl.textContent = item.label;
        row.append(labelEl);

        const keysEl = doc.createElement("span");
        keysEl.className = "shortcuts-keys";

        item.combos.forEach((combo, idx) => {
          if (idx > 0) {
            const orEl = doc.createElement("span");
            orEl.className = "kbd-or";
            orEl.textContent = "or";
            keysEl.append(orEl);
          }
          const comboEl = doc.createElement("span");
          comboEl.className = "kbd-combo";
          for (const keyText of combo) {
            const kbd = doc.createElement("kbd");
            kbd.className = "kbd-cap";
            kbd.textContent = keyText;
            comboEl.append(kbd);
          }
          keysEl.append(comboEl);
        });

        if (item.context) {
          const ctxEl = doc.createElement("span");
          ctxEl.className = "kbd-ctx";
          ctxEl.textContent = item.context;
          keysEl.append(ctxEl);
        }

        row.append(keysEl);
        list.append(row);
      }

      section.append(list);
      frag.append(section);
    }
    shortcutsGridEl.append(frag);
  }

  function isShortcutsModalOpen() {
    return Boolean(shortcutsModal && !shortcutsModal.classList.contains("hidden"));
  }

  function closeShortcutsModal({ restoreFocus = true } = {}) {
    const wasOpen = isShortcutsModalOpen();
    shortcutsModal?.classList.add("hidden");
    modalManager?.noteClosed("shortcuts", { restoreFocus: wasOpen && restoreFocus });
  }

  function openShortcutsModal() {
    redirectPopoverFocusToTrigger();
    modalManager?.noteOpened("shortcuts");
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.closeMobileSheetsAndDrawer?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    if (shortcutsGridEl && shortcutsGridEl.childElementCount === 0) {
      renderShortcutsGrid();
    }
    shortcutsModal?.classList.remove("hidden");
    btnShortcutsClose?.focus?.();
  }

  function closeMountModal({ restoreFocus = true } = {}) {
    const wasOpen = Boolean(mountModal && !mountModal.classList.contains("hidden"));
    mountModal?.classList.add("hidden");
    modalManager?.noteClosed("mount", { restoreFocus: wasOpen && restoreFocus });
  }

  function openMountModal() {
    if (ctx.isSandboxLocked()) {
      ctx.actions.addAgentLog?.(
        "status",
        runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN
          ? "Local folder mounting is disabled in the isolated sandbox origin."
          : "Reload this tab to leave isolated sandbox mode before mounting a local folder."
      );
      return;
    }
    if (typeof win?.showDirectoryPicker !== "function") return;
    redirectPopoverFocusToTrigger();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened("mount");
    mountModal?.classList.remove("hidden");
    btnMountCancel?.focus?.();
  }

  function closeCdpModal({ restoreFocus = true } = {}) {
    const wasOpen = Boolean(cdpModal && !cdpModal.classList.contains("hidden"));
    cdpModal?.classList.add("hidden");
    modalManager?.noteClosed("cdp", { restoreFocus: wasOpen && restoreFocus });
  }

  function openCdpModal() {
    redirectPopoverFocusToTrigger();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    modalManager?.noteOpened("cdp");
    cdpModal?.classList.remove("hidden");
    btnCdpCancel?.focus?.();
  }

  function closeTransientWorkstationModals() {
    trustStore?.setPendingExternalImport?.(null);
    if (typeof modalManager?.closeTransientModalsOnVmTeardown === "function") {
      modalManager.closeTransientModalsOnVmTeardown();
    } else if (typeof modalManager?.closeVmBound === "function") {
      modalManager.closeVmBound();
    }
    if (untrustedImportKeyNote) {
      untrustedImportKeyNote.textContent = "";
      untrustedImportKeyNote.classList.add("hidden");
    }
  }

  function isAnyOtherModalOpen() {
    return Boolean(modalManager?.isAnyModalOpen("shortcuts"));
  }

  // Register all 13 workstation modals in lowest-to-highest fallback priority order
  // so modalManager.getOpenModals() matches the exact historical Escape precedence.
  if (modalManager) {
    modalManager.registerModal("import", {
      el: importModal,
      close: () => {
        ctx.actions.setImportModalError?.("");
        importModal?.classList.add("hidden");
      },
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("untrustedImport", {
      el: untrustedImportModal,
      close: ({ restoreFocus = true } = {}) => {
        if (restoreFocus && typeof ctx.actions.cancelUntrustedImport === "function") {
          ctx.actions.cancelUntrustedImport();
        } else {
          trustStore?.setPendingExternalImport?.(null);
          untrustedImportModal?.classList.add("hidden");
        }
      },
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("cdp", {
      el: cdpModal,
      close: (opts) => closeCdpModal(opts),
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("mount", {
      el: mountModal,
      close: (opts) => closeMountModal(opts),
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("aiSettings", {
      el: aiSettingsModal,
      isOpen: () => Boolean(ctx.actions.isAiSettingsModalOpen?.()),
      close: () => ctx.actions.closeAiSettingsModal?.(),
      closeOnVmTeardown: false,
    });
    modalManager.registerModal("p2pShare", {
      el: p2pShareModal,
      isOpen: () => Boolean(ctx.actions.isP2pShareModalOpen?.()),
      close: () => ctx.actions.handleP2pModalEscape?.(),
      closeOnVmTeardown: false,
    });
    modalManager.registerModal("flyGraduate", {
      el: flyGraduateModal,
      isOpen: () => Boolean(ctx.actions.isFlyGraduateModalOpen?.()),
      close: (opts) => ctx.actions.closeFlyGraduateModal?.(opts),
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("clusterConsole", {
      el: clusterConsoleModal,
      isOpen: () => Boolean(ctx.actions.isClusterConsoleOpen?.()),
      close: () => ctx.actions.closeClusterConsoleModal?.(),
      closeOnVmTeardown: false,
    });
    modalManager.registerModal("clusterJoin", {
      el: clusterJoinModal,
      isOpen: () => Boolean(ctx.actions.isClusterJoinDialogOpen?.()),
      close: () => ctx.state.clusterJoinDialogInstance?.hide?.(),
      closeOnVmTeardown: false,
    });
    modalManager.registerModal("hexPicker", {
      el: hexPickerModal,
      isOpen: () => Boolean(ctx.actions.isHexPickerModalOpen?.()),
      close: (opts) => ctx.actions.closeHexPickerModal?.(opts),
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("shortcuts", {
      el: shortcutsModal,
      isOpen: () => isShortcutsModalOpen(),
      close: (opts) => closeShortcutsModal(opts),
      closeOnVmTeardown: false,
    });
    modalManager.registerModal("dbReset", {
      el: dbResetModal,
      isOpen: () => Boolean(ctx.actions.isDbResetModalOpen?.()),
      close: (opts) => ctx.actions.closeDbResetModal?.(opts),
      closeOnVmTeardown: true,
    });
    modalManager.registerModal("dbConfirm", {
      el: dbConfirmModal,
      isOpen: () => Boolean(ctx.actions.isDbConfirmModalOpen?.()),
      close: (opts) => ctx.actions.closeDbConfirmModal?.(opts),
      closeOnVmTeardown: true,
    });
  }

  btnShortcuts?.addEventListener("click", () => {
    if (isShortcutsModalOpen()) closeShortcutsModal();
    else openShortcutsModal();
  });
  btnShortcutsClose?.addEventListener("click", () => closeShortcutsModal());
  btnShortcutsTour?.addEventListener("click", () => {
    closeShortcutsModal({ restoreFocus: false });
    ctx.actions.startQuickTour?.();
  });
  shortcutsModal?.addEventListener("click", (ev) => {
    if (ev.target === shortcutsModal) closeShortcutsModal();
  });

  // Local Folder Mount confirmation modal listeners
  btnMountLocal?.addEventListener("click", () => {
    openMountModal();
  });

  btnMountCancel?.addEventListener("click", () => {
    closeMountModal();
  });

  btnMountConfirm?.addEventListener("click", async () => {
    if (!ctx.state.vm || btnMountConfirm.disabled) return;
    if (ctx.isSandboxLocked() || ctx.isMcpDevActive?.()) {
      closeMountModal({ restoreFocus: false });
      const blockedByMcp = Boolean(!ctx.isSandboxLocked() && ctx.isMcpDevActive?.());
      ctx.actions.logVm?.(
        blockedByMcp
          ? "[mount] Blocked local folder mount while Browser-Tab MCP Dev scope is enabled."
          : "[mount] Blocked local folder mount confirmation in isolated sandbox mode."
      );
      ctx.actions.addAgentLog?.(
        "status",
        blockedByMcp
          ? "Disable Browser-Tab MCP Dev scope before mounting a local folder."
          : runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN
            ? "Local folder mounting is disabled in the isolated sandbox origin."
            : "Reload this tab to leave isolated sandbox mode before mounting a local folder."
      );
      return;
    }
    const myGen = ctx.state.bootGen;
    const modeVal = doc?.querySelector('input[name="mount-mode"]:checked')?.value || "ro";
    const readOnly = modeVal !== "rw";
    btnMountConfirm.disabled = true;
    closeMountModal({ restoreFocus: false });
    try {
      const [handle, browserFs] = await Promise.all([
        win.showDirectoryPicker({ mode: readOnly ? "read" : "readwrite" }),
        ctx.modules.getBrowserFs(),
      ]);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm || ctx.isSandboxLocked() || ctx.isMcpDevActive?.()) return;
      if (ctx.state.activeMount) {
        await ctx.state.activeMount.unmount().catch(() => {});
        ctx.state.activeMount = null;
      }
      if (myGen !== ctx.state.bootGen || !ctx.state.vm || ctx.isSandboxLocked() || ctx.isMcpDevActive?.()) return;
      ctx.actions.logVm?.(
        `Mounting local folder "${handle.name}" at /mnt/local (${readOnly ? "RO" : "RW"})...`
      );
      const mounted = await ctx.state.vm.mount(
        "/mnt/local",
        browserFs(handle, { readOnly }),
        { readOnly }
      );
      if (myGen !== ctx.state.bootGen || !ctx.state.vm || ctx.isSandboxLocked() || ctx.isMcpDevActive?.()) {
        await mounted?.unmount?.().catch(() => {});
        return;
      }
      ctx.state.activeMount = mounted;
      ctx.state.activeMountInfo = { name: handle.name, readOnly };
      ctx.actions.updateStoragePill?.();
      await ctx.actions.refreshFileTree?.();
      ctx.actions.logVm?.(`Mounted /mnt/local (${readOnly ? "RO" : "RW"})`);
    } catch (err) {
      if (err?.name !== "AbortError") {
        ctx.actions.logVm?.(`Mount failed (${err.message})`);
        ctx.actions.addAgentLog?.("error", `Mount local folder failed (${err.message})`);
      }
    } finally {
      btnMountConfirm.disabled = false;
    }
  });

  // Headless CDP consent modal listeners (consent kept strictly in-memory)
  btnCdpCancel?.addEventListener("click", () => {
    closeCdpModal();
  });

  btnCdpConfirm?.addEventListener("click", async () => {
    if (ctx.state.cdpActionInFlight || !ctx.state.vm) return;
    ctx.state.cdpActionInFlight = true;
    btnCdpConfirm.disabled = true;
    ctx.state.cdpConsentGranted = true;
    closeCdpModal({ restoreFocus: false });
    try {
      const cdp = await ctx.modules.getCdpManager();
      cdp.start().catch((err) => ctx.actions.addAgentLog?.("error", `CDP failed (${err.message})`));
    } catch (err) {
      ctx.actions.addAgentLog?.("error", `CDP failed (${err.message})`);
    } finally {
      ctx.state.cdpActionInFlight = false;
      btnCdpConfirm.disabled = false;
    }
  });

  // Unified global keyboard shortcut, Tab focus-trap, and Escape handler
  const onGlobalKeydown = (ev) => {
    if (ev.key === "Tab" && modalManager?.handleKeydown(ev)) return;

    const anyModalOpen = isAnyOtherModalOpen() || isShortcutsModalOpen();
    const anyMobileSheetOpen = Boolean(ctx.actions.isAnyMobileSheetOpen?.());

    // Ctrl+Backtick or Cmd+J opens or focuses Linux Terminal
    if (
      !anyModalOpen &&
      !anyMobileSheetOpen &&
      ((ev.ctrlKey && !ev.metaKey && !ev.altKey && (ev.key === "`" || ev.code === "Backquote")) ||
        ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === "j"))
    ) {
      ev.preventDefault();
      void ctx.actions
        .openOrFocusTerminal?.()
        ?.catch?.((err) => ctx.actions.logVm?.(`[terminal] Failed to open terminal (${err.message})`));
      return;
    }

    // Cmd+B or Ctrl+B toggles File Explorer sidebar
    if (
      !anyModalOpen &&
      !anyMobileSheetOpen &&
      (ev.metaKey || ev.ctrlKey) &&
      !ev.shiftKey &&
      !ev.altKey &&
      ev.key.toLowerCase() === "b"
    ) {
      ev.preventDefault();
      ctx.actions.toggleExplorerSidebar?.();
      return;
    }

    // Question mark toggles Keyboard Shortcuts overlay outside editable controls and other modals
    if (ev.key === "?" && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
      const targetEl = typeof ev.target?.closest === "function" ? ev.target : null;
      const activeEl = typeof doc?.activeElement?.closest === "function" ? doc.activeElement : null;
      const editableSel = "input, textarea, select, [contenteditable], .cm-editor, .xterm";
      if (targetEl?.closest(editableSel) || activeEl?.closest(editableSel)) {
        return;
      }
      if (isShortcutsModalOpen()) {
        ev.preventDefault();
        closeShortcutsModal();
        return;
      }
      if (isAnyOtherModalOpen() || anyMobileSheetOpen) {
        return;
      }
      ev.preventDefault();
      openShortcutsModal();
      return;
    }

    if (ev.key === "Escape") {
      if (ev.defaultPrevented) return;
      if (modalManager?.handleKeydown(ev)) return;
      if (
        ctx.state.mobileMenuSheetOpen ||
        ctx.state.mobileToolsSheetOpen ||
        ctx.state.mobilePanePickerOpen ||
        ctx.state.mobileAiOptionsSheetOpen ||
        ctx.state.mobileExplorerOpen
      ) {
        ev.preventDefault();
        ctx.actions.closeMobileSheetsAndDrawer?.();
        return;
      }
      if (ctx.actions.isMachinePopoverOpen?.()) {
        ctx.actions.setMachinePopoverOpen?.(false);
        return;
      }
      if (ctx.state.liveQrHoverOpen) {
        ev.preventDefault();
        ctx.actions.hideLiveQrHoverPopover?.();
        return;
      }
    }

    if (
      !anyModalOpen &&
      !anyMobileSheetOpen &&
      (ev.metaKey || ev.ctrlKey) &&
      ev.shiftKey &&
      ev.key.toLowerCase() === "f"
    ) {
      ev.preventDefault();
      ctx.actions.toggleStageFullscreen?.();
    } else if (
      ev.key === "Escape" &&
      (doc?.body?.classList?.contains("stage-fullscreen") ||
        (!ctx.actions.isMobileModeActive?.() && ctx.state.dock?.getMaximized?.()))
    ) {
      const ae = doc?.activeElement;
      const inEditable =
        ae && (ae.tagName === "INPUT" || ae.tagName === "TEXTAREA" || ae.isContentEditable);
      if (!inEditable) ctx.actions.setStageFullscreen?.(false);
    }
  };
  win?.addEventListener("keydown", onGlobalKeydown);

  function destroy() {
    win?.removeEventListener("keydown", onGlobalKeydown);
  }

  const api = {
    isMacPlatform,
    renderShortcutsGrid,
    isShortcutsModalOpen,
    closeShortcutsModal,
    openShortcutsModal,
    openMountModal,
    closeMountModal,
    openCdpModal,
    closeCdpModal,
    closeTransientWorkstationModals,
    isAnyOtherModalOpen,
  };

  ctx.register(api);
  return { ...api, destroy };
}
