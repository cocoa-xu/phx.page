// Multi-tab dockable Linux terminals, buffered rAF VM log renderer,
// and status or save metric indicators.

import { ensureMobileState } from "./mobile_split_storage.js";

const MAX_VM_LOG_LINES = 400;

export function createTerminalAndLogsController(ctx) {
  const doc = ctx.doc;
  const win = ctx.win;
  const m = ensureMobileState(ctx);
  const terminalSessions = ctx.state.terminalSessions;

  const vmLogsEl = ctx.$("vm-logs");
  const vmStatusEl = ctx.$("vm-status");
  const vmStatusTextEl = ctx.$("vm-status-text");
  const mpStatusDotEl = ctx.$("mp-status-dot");
  const machineTelemetryEl = ctx.$("machine-telemetry");
  const reloadMetricEl = ctx.$("reload-metric");
  const explorerFooterEl = ctx.$("explorer-footer");

  const vmLogLines = [];
  const pendingLogRenderLines = [];
  let vmLogRenderRaf = 0;

  const scheduleRaf = (fn) => {
    if (typeof win?.requestAnimationFrame === "function") return win.requestAnimationFrame(fn);
    if (typeof requestAnimationFrame === "function") return requestAnimationFrame(fn);
    return 0;
  };
  const cancelRaf = (id) => {
    if (typeof win?.cancelAnimationFrame === "function") win.cancelAnimationFrame(id);
    else if (typeof cancelAnimationFrame === "function") cancelAnimationFrame(id);
  };
  const isMobileModeActive = () =>
    typeof ctx.actions.isMobileModeActive === "function"
      ? Boolean(ctx.actions.isMobileModeActive())
      : ctx.state.mobileActiveMode !== "desktop";
  const isMobileSplitMode = () =>
    typeof ctx.actions.isMobileSplitMode === "function"
      ? Boolean(ctx.actions.isMobileSplitMode())
      : ctx.state.mobileActiveMode === "split-v" || ctx.state.mobileActiveMode === "split-h";

  function allocateTerminalId(preferredId = null) {
    const dock = ctx.state.dock;
    if (
      typeof preferredId === "string" &&
      /^term:(\d+)$/.test(preferredId) &&
      !terminalSessions.has(preferredId)
    ) {
      const n = Number(preferredId.slice(5));
      if (Number.isFinite(n) && n >= ctx.state.nextTerminalNum) {
        ctx.state.nextTerminalNum = n + 1;
      }
      return { panelId: preferredId, num: n };
    }
    const pendingTermIds = dock
      ? dock.getPendingDynamicPanelIds().filter((id) => id.startsWith("term:"))
      : [];
    const existing = new Set([
      ...terminalSessions.keys(),
      ...(dock ? dock.getDynamicPanelIds("term:") : []),
      ...pendingTermIds,
    ]);
    while (existing.has(`term:${ctx.state.nextTerminalNum}`)) {
      ctx.state.nextTerminalNum += 1;
    }
    const num = ctx.state.nextTerminalNum++;
    return { panelId: `term:${num}`, num };
  }

  function openTerminalInDock(
    specOrId,
    {
      targetLeafId = null,
      focus = true,
      mobileSplitSlot = null,
      allowSwap = false,
      persistPair = true,
      expandIfCollapsed = true,
    } = {}
  ) {
    const dock = ctx.state.dock;
    if (!dock) return;
    const panelId = typeof specOrId === "string" ? specOrId : specOrId?.id;
    m.mobileApplyingLayout = isMobileModeActive();
    try {
      dock.openDynamicPanel(specOrId, { targetLeafId, preferredGroupKind: "terminal", focus });
    } finally {
      m.mobileApplyingLayout = false;
    }
    if (panelId && isMobileModeActive() && (focus || (mobileSplitSlot && isMobileSplitMode()))) {
      ctx.actions.showMobilePanel?.(panelId, {
        slot: mobileSplitSlot,
        allowSwap,
        persistPair,
        expandIfCollapsed,
      });
    }
  }

  async function openNewTerminalPanel({
    targetLeafId = null,
    preferredId = null,
    open = true,
    focus = true,
    skipWaitWorkspaceInit = false,
    mobileSplitSlot = null,
    allowSwap = false,
    persistPair = true,
    expandIfCollapsed = true,
  } = {}) {
    if (!ctx.state.dock) return null;
    const myGen = ctx.state.bootGen;
    if (preferredId && terminalSessions.has(preferredId)) {
      if (open) {
        openTerminalInDock(preferredId, {
          targetLeafId,
          focus,
          mobileSplitSlot,
          allowSwap,
          persistPair,
          expandIfCollapsed,
        });
        const entry = terminalSessions.get(preferredId);
        scheduleRaf(() => {
          entry?.session?.fit();
          if (focus) entry?.session?.focus();
        });
      }
      return preferredId;
    }

    const { createTerminalSession } = await ctx.modules.getTerminalModule();
    if (!skipWaitWorkspaceInit && ctx.state.vm) {
      try {
        await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      } catch {
        return null;
      }
    }
    const dock = ctx.state.dock;
    if (!dock || myGen !== ctx.state.bootGen) return null;

    if (preferredId) {
      if (terminalSessions.has(preferredId)) {
        if (open) {
          openTerminalInDock(preferredId, {
            targetLeafId,
            focus,
            mobileSplitSlot,
            allowSwap,
            persistPair,
            expandIfCollapsed,
          });
          const entry = terminalSessions.get(preferredId);
          scheduleRaf(() => {
            entry?.session?.fit();
            if (focus) entry?.session?.focus();
          });
        }
        return preferredId;
      }
      if (!open && !dock.isPanelOpen(preferredId)) {
        return null;
      }
    }

    const { panelId, num } = allocateTerminalId(preferredId);
    if (!open && !dock.isPanelOpen(panelId)) {
      return null;
    }
    const title = `Terminal ${num}`;
    const paneEl = doc.createElement("div");
    paneEl.className = "term-dock-pane";
    paneEl.dataset.termId = panelId;

    const session = createTerminalSession(paneEl, {
      id: panelId,
      getVm: () => ctx.state.vm,
      cwd: "/workspace/app",
    });

    terminalSessions.set(panelId, { session, paneEl, num });

    const spec = {
      id: panelId,
      title,
      tooltip: `${title} (Linux bash)`,
      icon: "terminal",
      kind: "terminal",
      closable: true,
      contentEl: paneEl,
      onActivate: () => {
        scheduleRaf(() => {
          session.fit();
          session.focus();
        });
      },
      onMountResize: () => {
        session.fit();
      },
      onVisibilityChange: (visible) => {
        if (visible) {
          scheduleRaf(() => session.fit());
        }
      },
      onClose: () => {
        terminalSessions.delete(panelId);
        session.destroy();
        ctx.actions.syncPanelToggleChips?.();
      },
    };

    if (open) {
      ctx.actions.setStageFullscreen?.(false);
      openTerminalInDock(spec, {
        targetLeafId,
        focus,
        mobileSplitSlot,
        allowSwap,
        persistPair,
        expandIfCollapsed,
      });
      scheduleRaf(() => {
        session.fit();
        if (focus) session.focus();
      });
    } else {
      dock.registerDynamicPanel(spec);
    }
    ctx.actions.syncPanelToggleChips?.();
    return panelId;
  }

  async function openOrFocusTerminal({ mobileSplitSlot = null, allowSwap = false } = {}) {
    const dock = ctx.state.dock;
    if (!dock) return;
    const openTermIds = dock.getDynamicPanelIds("term:");
    if (openTermIds.length > 0) {
      const firstId =
        m.lastTermPanelId && openTermIds.includes(m.lastTermPanelId)
          ? m.lastTermPanelId
          : openTermIds[0];
      ctx.actions.setStageFullscreen?.(false);
      openTerminalInDock(firstId, { focus: true, mobileSplitSlot, allowSwap });
      const entry = terminalSessions.get(firstId);
      scheduleRaf(() => {
        entry?.session?.fit();
        entry?.session?.focus();
      });
      return;
    }
    const pendingTermIds = dock
      .getPendingDynamicPanelIds()
      .filter((id) => id.startsWith("term:"));
    if (pendingTermIds.length > 0) {
      await openNewTerminalPanel({
        preferredId: pendingTermIds[0],
        open: true,
        focus: true,
        mobileSplitSlot,
        allowSwap,
      });
      return;
    }
    await openNewTerminalPanel({ focus: true, mobileSplitSlot, allowSwap });
  }

  function rebindAllTerminals({ forceRespawn = false } = {}) {
    for (const entry of terminalSessions.values()) {
      entry.session.rebindVm({ forceRespawn }).catch(() => {});
    }
  }

  function flushVmLogRender() {
    vmLogRenderRaf = 0;
    if (!vmLogsEl || !doc || pendingLogRenderLines.length === 0) return;
    let batch;
    if (pendingLogRenderLines.length >= MAX_VM_LOG_LINES) {
      batch = pendingLogRenderLines.slice(-MAX_VM_LOG_LINES);
      pendingLogRenderLines.length = 0;
      vmLogsEl.replaceChildren();
    } else {
      batch = pendingLogRenderLines.splice(0, pendingLogRenderLines.length);
    }
    const frag = doc.createDocumentFragment();
    for (let i = 0; i < batch.length; i++) {
      frag.appendChild(doc.createTextNode(`${batch[i]}\n`));
    }
    vmLogsEl.appendChild(frag);
    while (vmLogsEl.childNodes.length > MAX_VM_LOG_LINES && vmLogsEl.firstChild) {
      vmLogsEl.removeChild(vmLogsEl.firstChild);
    }
    vmLogsEl.scrollTop = vmLogsEl.scrollHeight;
  }

  function logVm(line) {
    const ts = new Date().toLocaleTimeString();
    const parts = String(line ?? "").split("\n");
    for (let i = 0; i < parts.length; i++) {
      const entry = i === 0 ? `[${ts}] ${parts[i]}` : parts[i];
      vmLogLines.push(entry);
      pendingLogRenderLines.push(entry);
    }
    if (vmLogLines.length > MAX_VM_LOG_LINES) {
      vmLogLines.splice(0, vmLogLines.length - MAX_VM_LOG_LINES);
    }
    if (pendingLogRenderLines.length > MAX_VM_LOG_LINES) {
      pendingLogRenderLines.splice(0, pendingLogRenderLines.length - MAX_VM_LOG_LINES);
    }
    if (!vmLogRenderRaf) {
      const rafId = scheduleRaf(flushVmLogRender);
      if (rafId) {
        vmLogRenderRaf = rafId;
      } else {
        flushVmLogRender();
      }
    }
  }

  function clearVmLogs() {
    if (vmLogRenderRaf) {
      cancelRaf(vmLogRenderRaf);
      vmLogRenderRaf = 0;
    }
    vmLogLines.length = 0;
    pendingLogRenderLines.length = 0;
    ctx.actions.clearStreamingVmLogBuffer?.();
    vmLogsEl?.replaceChildren();
  }

  ctx.$("btn-refresh-logs")?.addEventListener("click", async () => {
    try {
      const r = await ctx.actions.execInVm?.("tail -n 60 /tmp/phoenix.log");
      if (r) logVm("--- /tmp/phoenix.log ---\n" + r.stdout);
    } catch (err) {
      logVm(`Log read failed (${err.message})`);
    }
  });

  ctx.$("btn-clear-logs")?.addEventListener("click", () => {
    clearVmLogs();
  });

  function getVmLogLines() {
    return vmLogLines;
  }

  function setStatus(detail, cls = "neutral", telemetry = "", inlineLabel = "") {
    const stateCls = cls === "ok" || cls === "err" ? cls : "neutral";
    if (vmStatusEl) {
      vmStatusEl.className = `vm-status ${stateCls}${stateCls === "ok" ? " hidden" : ""}`;
      vmStatusEl.title =
        detail || (stateCls === "ok" ? "Ready" : stateCls === "err" ? "Error" : "Starting...");
    }
    if (vmStatusTextEl) {
      // Keep #vm-status hidden when Ready and show quiet inline indicator during Starting, Saving, or Error
      vmStatusTextEl.textContent =
        stateCls === "ok" ? "" : stateCls === "err" ? "Error" : inlineLabel || "Starting...";
    }
    if (mpStatusDotEl) {
      mpStatusDotEl.className = `mp-status-dot ${stateCls}`;
    }
    if (machineTelemetryEl) {
      machineTelemetryEl.textContent =
        telemetry ||
        (stateCls === "ok" ? "Ready" : stateCls === "err" ? "Error" : detail || "Starting...");
      machineTelemetryEl.title = detail || "";
    }
  }

  function setSaveMetric(text, cls = "") {
    const msg = String(text || "");
    if (reloadMetricEl) {
      reloadMetricEl.textContent = msg;
      reloadMetricEl.title = msg;
      reloadMetricEl.className = `status-metric ${cls}`;
    }
    if (explorerFooterEl) {
      explorerFooterEl.classList.toggle("hidden", !msg);
    }
  }

  const api = {
    allocateTerminalId,
    openTerminalInDock,
    openNewTerminalPanel,
    openOrFocusTerminal,
    rebindAllTerminals,
    flushVmLogRender,
    logVm,
    clearVmLogs,
    getVmLogLines,
    setStatus,
    setSaveMetric,
  };

  ctx.register(api);
  return api;
}
