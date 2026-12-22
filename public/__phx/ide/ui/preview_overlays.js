// Live Preview busy checklist overlay, annotation context chips,
// annotator mode controls, fullscreen button binding, and boot overlay facade.

import {
  sanitizeBootCopy,
  formatFriendlyBootError,
  createPreviewBootOverlay,
} from "./preview_boot_overlay.js";

export { sanitizeBootCopy, formatFriendlyBootError };

const SVG_NS = "http://www.w3.org/2000/svg";

function formatPreviewBusyDetail(state, detail) {
  const raw = String(detail || "").trim().replace(/\.+$/, "");
  if (raw) return raw;
  if (state === "fetching_deps" || state === "compiling") {
    return "Installing dependencies and compiling";
  }
  if (state === "starting") return "Starting Phoenix server";
  return "Restarting Phoenix server";
}

export function createPreviewOverlaysController(ctx) {
  const doc = ctx.doc;
  const previewFrame = ctx.$("preview-frame");
  const previewBusyOverlayEl = ctx.$("preview-busy-overlay");
  const previewBusyTitleEl = ctx.$("preview-busy-title");
  const previewBusyStepsEl = ctx.$("preview-busy-steps");
  const annotChipsEl = ctx.$("annot-chips");
  const btnClearAnnot = ctx.$("btn-clear-annot");
  const btnStageFullscreen = ctx.$("btn-stage-fullscreen");

  if (ctx.state.previewParkedForRestart === undefined) {
    ctx.state.previewParkedForRestart = false;
  }

  let previewRevealCleanup = null;
  let previewReloadFallbackTimer = null;
  let previewBusyPlan = null;

  function clearPreviewBusyTimers() {
    if (previewReloadFallbackTimer !== null) {
      clearTimeout(previewReloadFallbackTimer);
      previewReloadFallbackTimer = null;
    }
    if (previewRevealCleanup) {
      try {
        previewRevealCleanup();
      } catch {}
      previewRevealCleanup = null;
    }
  }

  function resetPreviewBusyOverlay() {
    clearPreviewBusyTimers();
    ctx.state.previewParkedForRestart = false;
    previewBusyPlan = null;
    previewBusyOverlayEl?.classList.add("hidden");
  }

  const bootOverlay = createPreviewBootOverlay(ctx, {
    onBeforeShowError: resetPreviewBusyOverlay,
  });

  function createCheckmarkSvgEl() {
    const svg = doc.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "13");
    svg.setAttribute("height", "13");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.9");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "preview-busy-check");
    const path = doc.createElementNS(SVG_NS, "path");
    path.setAttribute("d", "M3.5 8.4l2.8 2.8L12.5 5");
    svg.appendChild(path);
    return svg;
  }

  function renderPreviewBusyChecklist(plan) {
    if (!plan || !previewBusyStepsEl || !doc) return;
    if (previewBusyTitleEl) {
      previewBusyTitleEl.textContent = plan.title || "Restarting Phoenix server";
    }
    const frag = doc.createDocumentFragment();
    const steps = Array.isArray(plan.steps) ? plan.steps : [];
    const activeIdx = typeof plan.activeIndex === "number" ? plan.activeIndex : 0;
    for (let i = 0; i < steps.length; i++) {
      const row = doc.createElement("div");
      const statusClass =
        i < activeIdx ? "is-done" : i === activeIdx ? "is-active" : "is-pending";
      row.className = `preview-busy-step ${statusClass}`;

      const iconWrap = doc.createElement("span");
      iconWrap.className = "preview-busy-step-icon";
      iconWrap.setAttribute("aria-hidden", "true");
      if (i < activeIdx) {
        iconWrap.appendChild(createCheckmarkSvgEl());
      } else if (i === activeIdx) {
        const spinner = doc.createElement("span");
        spinner.className = "preview-busy-spinner";
        iconWrap.appendChild(spinner);
      }

      const labelEl = doc.createElement("span");
      labelEl.className = "preview-busy-step-label";
      labelEl.textContent = String(steps[i] || "");

      row.appendChild(iconWrap);
      row.appendChild(labelEl);
      frag.appendChild(row);
    }
    previewBusyStepsEl.replaceChildren(frag);
  }

  function showPreviewBusyOverlay(planOrLabel, { parkFrame = false } = {}) {
    bootOverlay.hidePreviewBootOverlay();
    clearPreviewBusyTimers();
    if (planOrLabel && typeof planOrLabel === "object" && Array.isArray(planOrLabel.steps)) {
      previewBusyPlan = {
        title: String(planOrLabel.title || "Restarting Phoenix server").replace(/\.+$/, ""),
        steps: planOrLabel.steps.map((s) => String(s || "").replace(/\.+$/, "")),
        activeIndex: Math.max(
          0,
          Math.min(planOrLabel.steps.length, Number(planOrLabel.activeIndex) || 0)
        ),
      };
    } else {
      const label = String(planOrLabel || "Restarting Phoenix server").replace(/\.+$/, "");
      previewBusyPlan = {
        title: "Restarting Phoenix server",
        steps: [label],
        activeIndex: 0,
      };
    }
    renderPreviewBusyChecklist(previewBusyPlan);
    previewBusyOverlayEl?.classList.remove("hidden");
    if (parkFrame && !ctx.state.previewParkedForRestart && previewFrame) {
      ctx.state.previewParkedForRestart = true;
      // Disconnect existing LiveView document before SIGTERM so it never flashes a 500 error page
      if (!ctx.actions.isPreviewFrameParkedOrUnloaded?.()) {
        ctx.actions.navigatePreviewFrame?.("about:blank");
      }
    }
  }

  function advancePreviewBusyPlanForState(state, detail, meta) {
    if (meta && typeof meta === "object" && Array.isArray(meta.steps) && meta.steps.length > 0) {
      showPreviewBusyOverlay(meta, { parkFrame: true });
      return;
    }
    if (previewBusyPlan && previewBusyPlan.steps.length > 1) {
      const steps = previewBusyPlan.steps;
      let nextIdx = previewBusyPlan.activeIndex;
      if (state === "restarting") {
        const idx = steps.findIndex((s, i) => i >= nextIdx && /stop/i.test(s));
        if (idx >= 0) nextIdx = idx;
      } else if (state === "fetching_deps" || state === "compiling") {
        const idx = steps.findIndex((s, i) => i >= nextIdx && /fetch|compile|migrate|recreate/i.test(s));
        if (idx >= 0) nextIdx = idx;
      } else if (state === "starting") {
        const idx = steps.findIndex((s, i) => i >= nextIdx && /start phoenix|restart phoenix|connect/i.test(s));
        nextIdx = idx >= 0 ? idx : steps.length - 1;
      }
      showPreviewBusyOverlay(
        { title: previewBusyPlan.title, steps, activeIndex: nextIdx },
        { parkFrame: true }
      );
      return;
    }
    const cleanDetail = formatPreviewBusyDetail(state, detail);
    if (state === "fetching_deps") {
      showPreviewBusyOverlay(
        {
          title: "Installing dependencies",
          steps: ["Stop Phoenix server", "Fetch and compile dependencies", "Start Phoenix server"],
          activeIndex: 1,
        },
        { parkFrame: true }
      );
    } else {
      showPreviewBusyOverlay(
        {
          title: "Restarting Phoenix server",
          steps: ["Stop Phoenix server", "Start Phoenix server"],
          activeIndex: state === "starting" ? 1 : 0,
        },
        { parkFrame: true }
      );
    }
    void cleanDetail;
  }

  function revealPreviewAfterRestart({ isError = false } = {}) {
    const wasParked = Boolean(ctx.state.previewParkedForRestart);
    ctx.state.previewParkedForRestart = false;
    clearPreviewBusyTimers();
    const expectedGen = ctx.state.bootGen;
    if (!wasParked || isError) {
      previewBusyPlan = null;
      previewBusyOverlayEl?.classList.add("hidden");
      if (wasParked && previewFrame && ctx.state.vm) {
        previewReloadFallbackTimer = setTimeout(() => {
          previewReloadFallbackTimer = null;
          if (expectedGen !== ctx.state.bootGen || !ctx.state.vm) return;
          if (ctx.actions.isPreviewFrameParkedOrUnloaded?.()) {
            const url = ctx.actions.buildGuestFrameUrl?.(4000, { _t: Date.now() });
            if (url) ctx.actions.navigatePreviewFrame?.(url);
          }
        }, 60);
      }
      return;
    }

    if (previewBusyPlan) {
      previewBusyPlan = { ...previewBusyPlan, activeIndex: previewBusyPlan.steps.length };
      renderPreviewBusyChecklist(previewBusyPlan);
    }

    let settled = false;
    let hardTimer = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      if (hardTimer !== null) {
        clearTimeout(hardTimer);
        hardTimer = null;
      }
      previewFrame?.removeEventListener("load", onLoad);
      previewRevealCleanup = null;
      previewBusyPlan = null;
      previewBusyOverlayEl?.classList.add("hidden");
    };
    const onLoad = () => {
      if (!previewFrame || ctx.actions.isPreviewFrameLoadedDocumentBlank?.()) return;
      finish();
    };
    previewRevealCleanup = () => {
      settled = true;
      if (hardTimer !== null) {
        clearTimeout(hardTimer);
        hardTimer = null;
      }
      previewBusyPlan = null;
      previewFrame?.removeEventListener("load", onLoad);
    };
    previewFrame?.addEventListener("load", onLoad);
    hardTimer = setTimeout(finish, 3000);

    previewReloadFallbackTimer = setTimeout(() => {
      previewReloadFallbackTimer = null;
      if (expectedGen !== ctx.state.bootGen || !ctx.state.vm || !previewFrame) {
        finish();
        return;
      }
      if (ctx.actions.isPreviewFrameParkedOrUnloaded?.()) {
        const url = ctx.actions.buildGuestFrameUrl?.(4000, { _t: Date.now() });
        if (url) ctx.actions.navigatePreviewFrame?.(url);
      }
    }, 60);
  }

  function renderAnnotChips(payload) {
    if (!annotChipsEl || !doc) return;
    const curPayload = payload || ctx.state.annotatorInstance?.getPayload() || null;
    annotChipsEl.textContent = "";
    const ldList = Array.isArray(ctx.state.ldContexts) ? ctx.state.ldContexts : [];
    const hasPreview = curPayload && (curPayload.count > 0 || curPayload.strokeCount > 0);
    const hasLd = ldList.length > 0;
    const hasCdpShot = Boolean(ctx.state.attachedCdpShot);
    if (!hasPreview && !hasLd && !hasCdpShot) {
      annotChipsEl.classList.add("hidden");
      return;
    }
    annotChipsEl.classList.remove("hidden");

    const makeDelBtn = (title, onClick) => {
      const btn = doc.createElement("button");
      btn.className = "annot-chip-del";
      btn.type = "button";
      btn.title = title;
      btn.textContent = "×";
      btn.addEventListener("click", onClick);
      return btn;
    };

    for (let i = 0; i < (curPayload?.items || []).length; i++) {
      const { id, info } = curPayload.items[i];
      const src = info.source;
      const label = src?.file ? `#${i + 1} ${src.file.split("/").pop()}:${src.line}` : `#${i + 1} <${info.tag}>`;
      const chip = doc.createElement("span");
      chip.className = "annot-chip";

      const jumpBtn = doc.createElement("button");
      jumpBtn.className = "annot-chip-jump";
      jumpBtn.type = "button";
      jumpBtn.title = src?.file ? `Jump to ${src.file}:${src.line}` : label;
      jumpBtn.textContent = label;
      jumpBtn.addEventListener("click", () => {
        if (src?.file) {
          ctx.actions.focusEditorPanel?.();
          ctx.modules
            .getWorkbench()
            .then((wb) => wb.revealLocation(src.file, src.line))
            .catch((e) => ctx.actions.logVm?.(e.message));
        }
      });

      chip.append(
        jumpBtn,
        makeDelBtn("Remove", () => ctx.state.annotatorInstance?.removePickedById(id))
      );
      annotChipsEl.appendChild(chip);
    }

    if (curPayload?.strokeCount > 0) {
      const chip = doc.createElement("span");
      chip.className = "annot-chip";
      const span = doc.createElement("span");
      span.textContent = `✎ ${curPayload.strokeCount} stroke(s)`;
      chip.append(
        span,
        makeDelBtn("Clear annotations", () => ctx.state.annotatorInstance?.clearStrokes())
      );
      annotChipsEl.appendChild(chip);
    }

    for (const ldCtx of ldList) {
      const chip = doc.createElement("span");
      chip.className = "annot-chip ld-chip";
      const jumpBtn = doc.createElement("button");
      jumpBtn.className = "annot-chip-jump";
      jumpBtn.type = "button";
      jumpBtn.title = ldCtx.source?.file
        ? `Jump to ${ldCtx.source.file}:${ldCtx.source.line}`
        : ldCtx.label;
      jumpBtn.textContent = `LD ${ldCtx.label}`;
      jumpBtn.addEventListener("click", () => {
        if (ldCtx.source?.file) {
          ctx.actions.focusEditorPanel?.();
          ctx.modules
            .getWorkbench()
            .then((wb) => wb.revealLocation(ldCtx.source.file, ldCtx.source.line))
            .catch((e) => ctx.actions.logVm?.(e.message));
        } else {
          ctx.actions.createToolDisclosure?.({
            name: "live_debugger",
            hint: ldCtx.label || "",
            args: { kind: ldCtx.kind || "context", label: ldCtx.label || "" },
            resultText: ldCtx.data,
            state: "ok",
          });
        }
      });

      chip.append(
        jumpBtn,
        makeDelBtn("Remove LiveDebugger context", () => {
          ctx.state.ldContexts = ctx.state.ldContexts.filter((c) => c.id !== ldCtx.id);
          renderAnnotChips();
        })
      );
      annotChipsEl.appendChild(chip);
    }

    if (ctx.state.attachedCdpShot) {
      const shot = ctx.state.attachedCdpShot;
      const chip = doc.createElement("span");
      chip.className = "annot-chip ld-chip";
      const span = doc.createElement("span");
      span.textContent = `CDP Pixel PNG (${shot.width}x${shot.height})`;
      chip.append(
        span,
        makeDelBtn("Remove CDP screenshot", () => {
          ctx.state.attachedCdpShot = null;
          renderAnnotChips();
        })
      );
      annotChipsEl.appendChild(chip);
    }
  }

  // Preview annotation modes scoped strictly to #preview-header-tools
  doc?.querySelectorAll("#preview-header-tools .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      doc.querySelectorAll("#preview-header-tools .seg-btn").forEach((b) => {
        const isSelected = b === btn;
        b.classList.toggle("active", isSelected);
        b.setAttribute("aria-pressed", isSelected ? "true" : "false");
      });
      const mode = btn.dataset.mode;
      if (ctx.state.annotatorInstance) {
        ctx.state.annotatorInstance.setMode(mode);
      } else {
        ctx.state.pendingAnnotMode = mode;
        ctx.modules
          .getAnnotator()
          .then((a) => {
            if (ctx.state.pendingAnnotMode) {
              a.setMode(ctx.state.pendingAnnotMode);
              ctx.state.pendingAnnotMode = null;
            }
          })
          .catch((err) => ctx.actions.logVm?.(`Annotator load failed (${err.message})`));
      }
    });
  });

  btnClearAnnot?.addEventListener("click", () => {
    if (ctx.state.annotatorInstance) {
      ctx.state.annotatorInstance.clear();
    } else {
      ctx.modules
        .getAnnotator()
        .then((a) => a.clear())
        .catch((err) => ctx.actions.logVm?.(`Annotator load failed (${err.message})`));
    }
  });

  btnStageFullscreen?.addEventListener("click", () => {
    ctx.actions.toggleStageFullscreen?.("preview");
  });

  const api = {
    ...bootOverlay,
    resetPreviewBusyOverlay,
    renderPreviewBusyChecklist,
    showPreviewBusyOverlay,
    advancePreviewBusyPlanForState,
    revealPreviewAfterRestart,
    createCheckmarkSvgEl,
    renderAnnotChips,
    hasPreviewBusyPlan: () => Boolean(previewBusyPlan),
    isPreviewParkedForRestart: () => Boolean(ctx.state.previewParkedForRestart),
  };

  ctx.register(api);
  return api;
}
