// Live Preview boot progress overlay state, copy sanitization, and error presentation.

const DEFAULT_PREVIEW_BOOT_SUBTITLE =
  "Running Elixir and Phoenix directly in your browser. First load caches the VM locally.";

export function sanitizeBootCopy(raw) {
  return String(raw || "")
    .replace(/[\u2014\u2013\u00B7\uFF1A:]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function formatFriendlyBootError(err) {
  const raw = String(err?.message || err || "").trim();
  const lower = raw.toLowerCase();
  if (
    lower.includes("sharedarraybuffer") ||
    lower.includes("cross-origin isolated") ||
    lower.includes("crossoriginisolated")
  ) {
    return "This browser blocked isolated memory needed by the Elixir VM. Tap Reload or open in a supported browser.";
  }
  if (
    lower.includes("failed to fetch") ||
    lower.includes("networkerror") ||
    lower.includes("network error") ||
    lower.includes("load failed") ||
    lower.includes("http 5") ||
    lower.includes("http 4")
  ) {
    return "Network error while downloading the Elixir VM image. Check your connection and tap Reload.";
  }
  if (
    lower.includes("out of memory") ||
    lower.includes("cannot allocate") ||
    (lower.includes("memory") && lower.includes("rangeerror"))
  ) {
    return "Not enough browser memory to start the Elixir VM. Close extra tabs and tap Reload.";
  }
  if (lower.includes("service worker") || lower.includes("serviceworker")) {
    return "Browser service worker could not start. Check private browsing settings and tap Reload.";
  }
  const clean = sanitizeBootCopy(raw);
  if (!clean) {
    return "Could not start the Elixir VM. Tap Reload to try again.";
  }
  return clean.length > 180 ? `${clean.slice(0, 177).trimEnd()}...` : clean;
}

export function formatBootMb(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  return `${(n / 1048576).toFixed(1)} MB`;
}

export function createPreviewBootOverlay(ctx, { onBeforeShowError = null } = {}) {
  const win = ctx.win;
  const previewFrame = ctx.$("preview-frame");
  const previewBootOverlayEl = ctx.$("preview-boot-overlay");
  const previewBootSpinnerEl = previewBootOverlayEl?.querySelector(".preview-boot-spinner") || null;
  const previewBootErrorIconEl =
    previewBootOverlayEl?.querySelector(".preview-boot-error-icon") || null;
  const previewBootTitleEl = ctx.$("preview-boot-title");
  const previewBootMetaEl = ctx.$("preview-boot-meta");
  const previewBootProgressEl = ctx.$("preview-boot-progress");
  const previewBootProgressBarEl = ctx.$("preview-boot-progress-bar");
  const previewBootSubEl = ctx.$("preview-boot-sub");
  const btnPreviewBootReload = ctx.$("btn-preview-boot-reload");

  if (ctx.state.previewBootPhase === undefined) ctx.state.previewBootPhase = "loading";
  if (ctx.state.previewBootLockedBySnapshot === undefined) {
    ctx.state.previewBootLockedBySnapshot = false;
  }

  let previewBootRevealCleanup = null;

  function clearPreviewBootRevealWaiter() {
    if (previewBootRevealCleanup) {
      try {
        previewBootRevealCleanup();
      } catch {}
      previewBootRevealCleanup = null;
    }
  }

  function setPreviewBootState({
    title = "Starting Elixir VM...",
    meta = "",
    percent = null,
    subtitle = DEFAULT_PREVIEW_BOOT_SUBTITLE,
  } = {}) {
    if (!previewBootOverlayEl) return;
    ctx.state.previewBootPhase = "loading";
    previewBootOverlayEl.classList.remove("hidden", "is-error");
    previewBootOverlayEl.setAttribute("role", "status");
    previewBootOverlayEl.setAttribute("aria-busy", "true");
    previewBootSpinnerEl?.classList.remove("hidden");
    previewBootErrorIconEl?.classList.add("hidden");
    btnPreviewBootReload?.classList.add("hidden");
    previewBootProgressEl?.classList.remove("hidden");

    if (previewBootTitleEl) {
      previewBootTitleEl.textContent = sanitizeBootCopy(title) || "Starting Elixir VM...";
    }
    if (previewBootMetaEl) {
      previewBootMetaEl.textContent = sanitizeBootCopy(meta);
    }
    if (previewBootSubEl) {
      previewBootSubEl.textContent = sanitizeBootCopy(subtitle) || DEFAULT_PREVIEW_BOOT_SUBTITLE;
    }
    if (previewBootProgressEl && previewBootProgressBarEl) {
      if (typeof percent === "number" && Number.isFinite(percent)) {
        const clamped = Math.max(0, Math.min(100, Math.round(percent)));
        previewBootProgressEl.classList.remove("is-indeterminate");
        previewBootProgressEl.setAttribute("aria-valuenow", String(clamped));
        previewBootProgressBarEl.style.width = `${clamped}%`;
      } else {
        previewBootProgressEl.classList.add("is-indeterminate");
        previewBootProgressEl.removeAttribute("aria-valuenow");
        previewBootProgressBarEl.style.width = "";
      }
    }
  }

  function reportKernelWasmBootProgress(loaded, total, done) {
    if (
      ctx.state.previewBootPhase !== "loading" ||
      ctx.state.previewBootLockedBySnapshot ||
      ctx.state.vm
    ) {
      return;
    }
    if (done) {
      setPreviewBootState({
        title: "Compiling Elixir VM...",
        meta: "",
        percent: null,
      });
      return;
    }
    const safeLoaded = Math.max(0, Number(loaded) || 0);
    const safeTotal = Math.max(0, Number(total) || 0);
    const clampedLoaded = safeTotal > 0 ? Math.min(safeLoaded, safeTotal) : safeLoaded;
    const pct = safeTotal > 0 ? Math.min(100, Math.round((clampedLoaded / safeTotal) * 100)) : null;
    const meta =
      safeTotal > 0
        ? `${pct}% (${formatBootMb(clampedLoaded)} / ${formatBootMb(safeTotal)})`
        : safeLoaded > 0
          ? formatBootMb(safeLoaded)
          : "";
    setPreviewBootState({
      title: "Downloading Elixir VM...",
      meta,
      percent: pct,
    });
  }

  function handleKernelBootProgress(p, { isUrlStream = false, isOpfsCache = false } = {}) {
    if (!p || typeof p !== "object") return;
    if (p.stage === "download") {
      const loaded = Number(p.loaded) || 0;
      const total = Number(p.total) || 0;
      const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : null;
      const meta =
        total > 0
          ? `${pct}% (${formatBootMb(loaded)} / ${formatBootMb(total)})`
          : loaded > 0
            ? formatBootMb(loaded)
            : "";
      setPreviewBootState({
        title: p.what === "kernel" ? "Downloading Elixir VM..." : "Downloading VM image...",
        meta,
        percent: pct,
      });
    } else if (p.stage === "compile") {
      setPreviewBootState({
        title: "Compiling Elixir VM...",
        meta: "",
        percent: null,
      });
    } else if (p.stage === "memory" || p.stage === "instantiate") {
      setPreviewBootState({
        title: isUrlStream ? "Downloading VM image..." : "Restoring Phoenix snapshot...",
        meta: isOpfsCache ? "From local cache" : "",
        percent: null,
      });
    } else if (p.stage === "start") {
      setPreviewBootState({
        title: "Starting Phoenix server...",
        meta: "",
        percent: 88,
      });
    }
  }

  function showPreviewBootError(message, { title = "Could not start Elixir VM" } = {}) {
    clearPreviewBootRevealWaiter();
    onBeforeShowError?.();
    if (!previewBootOverlayEl) return;
    ctx.state.previewBootPhase = "error";
    previewBootOverlayEl.classList.remove("hidden");
    previewBootOverlayEl.classList.add("is-error");
    previewBootOverlayEl.setAttribute("role", "alert");
    previewBootOverlayEl.setAttribute("aria-busy", "false");
    previewBootSpinnerEl?.classList.add("hidden");
    previewBootErrorIconEl?.classList.remove("hidden");
    previewBootProgressEl?.classList.add("hidden");
    btnPreviewBootReload?.classList.remove("hidden");

    if (previewBootTitleEl) {
      previewBootTitleEl.textContent = sanitizeBootCopy(title) || "Could not start Elixir VM";
    }
    if (previewBootMetaEl) {
      previewBootMetaEl.textContent = "";
    }
    if (previewBootSubEl) {
      previewBootSubEl.textContent =
        sanitizeBootCopy(message) || "Could not start the Elixir VM. Tap Reload to try again.";
    }
  }

  function hidePreviewBootOverlay() {
    clearPreviewBootRevealWaiter();
    ctx.state.previewBootPhase = "hidden";
    if (!previewBootOverlayEl) return;
    previewBootOverlayEl.classList.add("hidden");
    previewBootOverlayEl.classList.remove("is-error");
    previewBootOverlayEl.setAttribute("aria-busy", "false");
  }

  function armPreviewBootRevealOnLoad(expectedGen) {
    clearPreviewBootRevealWaiter();
    if (!previewFrame || !previewBootOverlayEl) {
      hidePreviewBootOverlay();
      return;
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
      previewFrame.removeEventListener("load", onLoad);
      previewBootRevealCleanup = null;
      if (expectedGen === ctx.state.bootGen) {
        hidePreviewBootOverlay();
      }
    };
    const onLoad = () => {
      if (expectedGen !== ctx.state.bootGen) {
        finish();
        return;
      }
      if (!previewFrame || ctx.actions.isPreviewFrameLoadedDocumentBlank?.()) return;
      finish();
    };
    previewBootRevealCleanup = () => {
      settled = true;
      if (hardTimer !== null) {
        clearTimeout(hardTimer);
        hardTimer = null;
      }
      previewFrame.removeEventListener("load", onLoad);
    };
    previewFrame.addEventListener("load", onLoad);
    hardTimer = setTimeout(finish, 4500);
  }

  btnPreviewBootReload?.addEventListener("click", () => {
    win?.location?.reload();
  });

  return {
    formatBootMb,
    sanitizeBootCopy,
    formatFriendlyBootError,
    setPreviewBootState,
    reportKernelWasmBootProgress,
    handleKernelBootProgress,
    showPreviewBootError,
    hidePreviewBootOverlay,
    armPreviewBootRevealOnLoad,
    getPreviewBootPhase: () => ctx.state.previewBootPhase,
    setPreviewBootLockedBySnapshot: (locked) => {
      ctx.state.previewBootLockedBySnapshot = Boolean(locked);
    },
  };
}
