// ============================================================================
// Restrained On-Demand Quick Tour (#quick-tour-popover)
// ============================================================================
// Never interrupts first page load. Triggered strictly on user request via
// Cmd+K or Keyboard Shortcuts (?), anchoring beside live visible controls and
// skipping hidden/unavailable targets cleanly.

export const QUICK_TOUR_STEPS = Object.freeze([
  {
    id: "hex",
    selectors: ["#btn-explorer-hex", "#btn-open-hex"],
    title: "Hex.pm Packages",
    body: "Search Hex.pm, add or remove dependencies in mix.exs, and clean unused packages in one click.",
  },
  {
    id: "compute",
    selectors: ["#btn-machine-control"],
    title: "Compute, Database & Tools",
    body: "Bump to 8C / 2G for faster large compiles like Ash, switch SQLite or PostgreSQL (17, 18, 19), or open Terminal and Expert LSP.",
  },
  {
    id: "network",
    selectors: ["#btn-network-settings"],
    title: "Outbound Networking",
    body: "Package mirrors fetch directly from your browser. Route other traffic over Wisp Relay, Tailscale, or Iroh P2P QUIC.",
  },
  {
    id: "mcp",
    selectors: ["#btn-mcp-host"],
    title: "Browser-Tab MCP",
    body: "Connect Codex or Claude Code into this browser tab with scoped permissions, live presence, and 1-click Undo.",
  },
  {
    id: "palette",
    selectors: ["#btn-cmd-palette", "#btn-shortcuts"],
    title: "Command Palette",
    body: "Press Cmd+K (or Ctrl+K) anytime to jump straight to any package, preset, network setting, or panel.",
  },
]);

/**
 * Resolves only tour steps whose target element is currently visible.
 */
export function resolveAvailableTourSteps(steps, resolveVisibleTarget) {
  const out = [];
  for (const step of Array.isArray(steps) ? steps : []) {
    const target = typeof resolveVisibleTarget === "function" ? resolveVisibleTarget(step) : null;
    if (target) out.push({ ...step, target });
  }
  return out;
}

export function createQuickTourController(ctx) {
  const doc = ctx.doc || null;
  const win = ctx.win || null;

  const popoverEl = ctx.$("quick-tour-popover");
  const stepBadgeEl = ctx.$("quick-tour-step");
  const titleEl = ctx.$("quick-tour-title");
  const bodyEl = ctx.$("quick-tour-body");
  const btnPrev = ctx.$("btn-quick-tour-prev");
  const btnNext = ctx.$("btn-quick-tour-next");
  const btnClose = ctx.$("btn-quick-tour-close");

  let activeSteps = [];
  let activeIndex = 0;
  let highlightedEl = null;

  function isQuickTourOpen() {
    return Boolean(popoverEl && !popoverEl.classList.contains("hidden"));
  }

  function isElementVisible(el) {
    if (!el || el.classList?.contains("hidden")) return false;
    const rect = typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
    if (!rect || (rect.width === 0 && rect.height === 0)) return false;
    return true;
  }

  function findStepTarget(step) {
    if (!doc || !step?.selectors) return null;
    for (const sel of step.selectors) {
      const el = doc.querySelector(sel);
      if (isElementVisible(el)) return el;
    }
    return null;
  }

  function clearSpotlight() {
    if (highlightedEl) {
      highlightedEl.classList.remove("tour-spotlight-target");
      highlightedEl = null;
    }
  }

  function positionPopover(targetEl) {
    if (!popoverEl || !win) return;
    const vw = win.innerWidth || 1280;
    const vh = win.innerHeight || 800;
    const popW = Math.min(310, vw - 24);
    const popH = popoverEl.offsetHeight || 168;
    const pad = 12;

    if (!targetEl || typeof targetEl.getBoundingClientRect !== "function") {
      popoverEl.style.left = `${Math.round((vw - popW) / 2)}px`;
      popoverEl.style.top = `${Math.round((vh - popH) / 2)}px`;
      return;
    }

    const rect = targetEl.getBoundingClientRect();
    let top = rect.bottom + 10;
    let left = rect.left + rect.width / 2 - popW / 2;

    if (top + popH > vh - pad) {
      const above = rect.top - popH - 10;
      top = above >= pad ? above : Math.max(pad, vh - popH - pad);
    }
    if (left < pad) left = pad;
    if (left + popW > vw - pad) left = Math.max(pad, vw - popW - pad);

    popoverEl.style.left = `${Math.round(left)}px`;
    popoverEl.style.top = `${Math.round(top)}px`;
  }

  function renderStep() {
    clearSpotlight();
    const step = activeSteps[activeIndex];
    if (!step || !popoverEl) {
      closeQuickTour();
      return;
    }
    highlightedEl = step.target;
    highlightedEl?.classList?.add("tour-spotlight-target");

    if (stepBadgeEl) stepBadgeEl.textContent = `${activeIndex + 1} / ${activeSteps.length}`;
    if (titleEl) titleEl.textContent = step.title;
    if (bodyEl) bodyEl.textContent = step.body;
    if (btnPrev) btnPrev.disabled = activeIndex <= 0;
    if (btnNext) btnNext.textContent = activeIndex >= activeSteps.length - 1 ? "Done" : "Next";

    popoverEl.classList.remove("hidden");
    positionPopover(step.target);
  }

  function startQuickTour() {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    activeSteps = resolveAvailableTourSteps(QUICK_TOUR_STEPS, findStepTarget);
    if (activeSteps.length === 0) return;
    activeIndex = 0;
    renderStep();
    btnNext?.focus?.();
  }

  function closeQuickTour() {
    clearSpotlight();
    activeSteps = [];
    activeIndex = 0;
    popoverEl?.classList.add("hidden");
  }

  btnPrev?.addEventListener("click", () => {
    if (activeIndex > 0) {
      activeIndex -= 1;
      renderStep();
    }
  });

  btnNext?.addEventListener("click", () => {
    if (activeIndex < activeSteps.length - 1) {
      activeIndex += 1;
      renderStep();
    } else {
      closeQuickTour();
    }
  });

  btnClose?.addEventListener("click", () => closeQuickTour());

  const onResize = () => {
    if (isQuickTourOpen() && activeSteps[activeIndex]) {
      positionPopover(activeSteps[activeIndex].target);
    }
  };
  const onKeydown = (ev) => {
    if (!isQuickTourOpen()) return;
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeQuickTour();
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      btnNext?.click();
    } else if (ev.key === "ArrowLeft" && activeIndex > 0) {
      ev.preventDefault();
      btnPrev?.click();
    }
  };
  win?.addEventListener("resize", onResize);
  win?.addEventListener("keydown", onKeydown);

  const api = {
    isQuickTourOpen,
    startQuickTour,
    closeQuickTour,
    destroy: () => {
      closeQuickTour();
      win?.removeEventListener("resize", onResize);
      win?.removeEventListener("keydown", onKeydown);
    },
  };

  ctx.register(api);
  return api;
}
