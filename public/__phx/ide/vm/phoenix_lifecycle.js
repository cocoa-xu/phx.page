// Phoenix server lifecycle controller covering mix.exs change banners,
// streaming build logs, server state transitions, and serialized restarts.

const PROGRESS_THROTTLE_MS = 1200;

export function parseMixProgressLine(rawLine) {
  const line = String(rawLine || "").trim();
  if (!line) return null;
  if (/^Resolving Hex dependencies/i.test(line)) return "Resolving Hex dependencies";
  const fetchMatch = /^Fetching\s+([a-z0-9_.-]+(?:\s+[0-9A-Za-z.+-]+)?)/i.exec(line);
  if (fetchMatch) return `Fetching ${fetchMatch[1]}`;
  const appMatch = /^==>\s+([a-z0-9_.-]+)/i.exec(line);
  if (appMatch) return `Compiling ${appMatch[1]}`;
  const compMatch = /^Compiling\s+(\d+\s+files?\s+\([^)]+\))/i.exec(line);
  if (compMatch) return `Compiling ${compMatch[1]}`;
  const genMatch = /^Generated\s+([a-z0-9_.-]+)\s+app/i.exec(line);
  if (genMatch) return `Compiled ${genMatch[1]}`;
  if (/^Unlocking unused dependencies/i.test(line)) return "Unlocking unused dependencies";
  if (/^Cleaning\s+/i.test(line)) return line.slice(0, 72);
  return null;
}

function createRestartProgressRelay(callbacks) {
  const list = Array.isArray(callbacks) ? callbacks.filter((fn) => typeof fn === "function") : [];
  if (list.length === 0) {
    return { emitStage: () => {}, onChunk: () => {} };
  }
  let step = 0;
  let lastEmitAt = 0;
  let lastMsg = "";
  let lineBuf = "";

  function send(msg, { force = false } = {}) {
    const clean = String(msg || "").trim();
    if (!clean) return;
    const nowMs = Date.now();
    if (!force && (clean === lastMsg || nowMs - lastEmitAt < PROGRESS_THROTTLE_MS)) return;
    lastMsg = clean;
    lastEmitAt = nowMs;
    step += 1;
    for (const fn of list) {
      try {
        fn(step, undefined, clean);
      } catch {}
    }
  }

  function onChunk(chunk) {
    const text = String(chunk || "").replace(/\r/g, "");
    if (!text) return;
    lineBuf += text;
    const lines = lineBuf.split("\n");
    lineBuf = lines.pop() ?? "";
    for (const line of lines) {
      const parsed = parseMixProgressLine(line);
      if (parsed) send(parsed, { force: parsed.startsWith("Compiling ") && !parsed.includes("file") });
    }
  }

  return {
    emitStage: (msg) => send(msg, { force: true }),
    onChunk,
  };
}

export function createPhoenixLifecycleController(ctx) {
  const { fileBus } = ctx.stores;
  let streamLogLineBuf = "";

  function scheduleFrame(fn) {
    if (ctx.win && typeof ctx.win.requestAnimationFrame === "function") {
      ctx.win.requestAnimationFrame(fn);
    } else if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(fn);
    }
  }

  function disablePhoenixRestartButtons(fetchDeps = false) {
    const btnMixInstallRestart = ctx.$("btn-mix-install-restart");
    const btnRestartServer = ctx.$("btn-restart-server");
    const btnRestartServerLabel = ctx.$("logs-restart-label");
    const btnMpRestartPhoenix = ctx.$("btn-mp-restart-phoenix");

    if (btnMixInstallRestart) {
      btnMixInstallRestart.disabled = true;
      btnMixInstallRestart.textContent = fetchDeps ? "Installing..." : "Restarting...";
    }
    if (btnRestartServer) {
      btnRestartServer.disabled = true;
      (btnRestartServerLabel || btnRestartServer).textContent = "Restarting...";
      btnRestartServer.setAttribute("aria-label", "Restarting Phoenix server");
    }
    if (btnMpRestartPhoenix) {
      btnMpRestartPhoenix.disabled = true;
      btnMpRestartPhoenix.textContent = "Restarting...";
    }
  }

  function resetPhoenixRestartButtons() {
    const btnMixInstallRestart = ctx.$("btn-mix-install-restart");
    const btnRestartServer = ctx.$("btn-restart-server");
    const btnRestartServerLabel = ctx.$("logs-restart-label");
    const btnMpRestartPhoenix = ctx.$("btn-mp-restart-phoenix");

    if (btnMixInstallRestart) {
      btnMixInstallRestart.disabled = false;
      btnMixInstallRestart.textContent = "Install Deps & Restart";
    }
    if (btnRestartServer) {
      btnRestartServer.disabled = false;
      (btnRestartServerLabel || btnRestartServer).textContent = "Restart Server";
      btnRestartServer.setAttribute("aria-label", "Restart Phoenix server");
    }
    if (btnMpRestartPhoenix) {
      btnMpRestartPhoenix.disabled = false;
      btnMpRestartPhoenix.textContent = "Restart Server";
    }
  }

  function appendStreamingVmLog(chunk) {
    const text = String(chunk || "").replace(/\r/g, "");
    if (!text) return;
    streamLogLineBuf += text;
    const lines = streamLogLineBuf.split("\n");
    streamLogLineBuf = lines.pop() ?? "";
    for (const line of lines) {
      if (line.length > 0) ctx.actions.logVm?.(line);
    }
  }

  function flushStreamingVmLog() {
    if (streamLogLineBuf.trim()) {
      ctx.actions.logVm?.(streamLogLineBuf.trim());
    }
    streamLogLineBuf = "";
  }

  function clearStreamingVmLogBuffer() {
    streamLogLineBuf = "";
  }

  function showMixDepsBanner(message = "mix.exs changed", { isError = false } = {}) {
    const bannerEl = ctx.$("mix-deps-banner");
    const textEl = ctx.$("mix-deps-banner-text");
    if (!bannerEl) return;
    bannerEl.classList.remove("hidden");
    bannerEl.classList.toggle("is-error", Boolean(isError));
    if (textEl) {
      textEl.textContent = message;
      textEl.title = message;
    }
    scheduleFrame(() => ctx.state.dock?.syncPortals());
  }

  function hideMixDepsBanner() {
    const bannerEl = ctx.$("mix-deps-banner");
    if (!bannerEl) return;
    bannerEl.classList.add("hidden");
    bannerEl.classList.remove("is-error");
    scheduleFrame(() => ctx.state.dock?.syncPortals());
  }

  function handlePhoenixServerState(state, detail = "", meta = null) {
    if (typeof state === "string" && state) {
      ctx.state.phoenixServerState = state;
    }
    if (
      state === "restarting" ||
      state === "fetching_deps" ||
      state === "compiling" ||
      state === "starting"
    ) {
      ctx.actions.advancePreviewBusyPlanForState?.(state, detail, meta);
    } else if (state === "ready") {
      ctx.actions.revealPreviewAfterRestart?.({ isError: false });
    } else if (state === "error") {
      ctx.actions.revealPreviewAfterRestart?.({ isError: true });
    }

    const phxServerBadge = ctx.$("phx-server-badge");
    if (!phxServerBadge) return;
    if (state === "ready") {
      phxServerBadge.textContent = "";
      phxServerBadge.className = "mp-inline-status hidden";
      phxServerBadge.title = detail || "Phoenix server running on port 4000";
    } else if (state === "fetching_deps" || state === "compiling") {
      phxServerBadge.textContent = "Building";
      phxServerBadge.className = "mp-inline-status is-building";
      phxServerBadge.title = detail || "Installing dependencies and compiling";
    } else if (state === "restarting" || state === "starting") {
      phxServerBadge.textContent = "Restarting";
      phxServerBadge.className = "mp-inline-status is-busy";
      phxServerBadge.title = detail || "Restarting Phoenix server";
    } else if (state === "error") {
      phxServerBadge.textContent = "Error";
      phxServerBadge.className = "mp-inline-status is-error";
      phxServerBadge.title = detail || "Phoenix server error";
    }
  }

  function afterPhoenixServerReload(ok, errMsg = "", nifHint = null) {
    if (ctx.state.tidewaveInstance) {
      ctx.state.tidewaveInstance.initialized = false;
      ctx.state.tidewaveInstance.sessionId = null;
    }
    ctx.state.dbViewerInstance?.resetSession();
    if (ok) {
      ctx.actions.navigatePreviewFrame?.(ctx.actions.buildGuestFrameUrl?.(4000, { _t: Date.now() }));
      ctx.state.debuggerLoadedGen = 0;
      if (ctx.state.dock?.isPanelVisible("debugger")) {
        ctx.actions.ensureDebuggerLoaded?.(ctx.state.bootGen);
      }
      if (ctx.state.dbViewerInstance && ctx.state.dock?.isPanelVisible("database")) {
        ctx.state.dbViewerInstance.refresh().catch(() => {});
      }
      ctx.state.clusterManagerInstance?.notifyGuestBeamRestarted?.();
    } else {
      const hint = nifHint || errMsg || "Phoenix restart failed";
      ctx.actions.logVm?.(`[phoenix] ${hint}`);
      if (nifHint) {
        showMixDepsBanner(nifHint, { isError: true });
        ctx.actions.addAgentLog?.("error", nifHint);
      }
    }
  }

  async function restartPhoenixServerUnlocked({
    fetchDeps = false,
    forceDepsGet = false,
    cleanUnusedDeps = false,
    runMigrations = false,
    needCompile = false,
    skipStop = false,
    openLogs = fetchDeps || cleanUnusedDeps,
    reason = "",
    skipWaitWorkspaceInit = false,
    onProgressCallbacks = null,
  } = {}) {
    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || ctx.state.phoenixRestartInFlightGen === myGen) return { ok: false };
    if (!skipWaitWorkspaceInit) {
      try {
        await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      } catch {
        return { ok: false };
      }
    }
    if (!ctx.state.vm || myGen !== ctx.state.bootGen || ctx.state.phoenixRestartInFlightGen === myGen) {
      return { ok: false };
    }
    ctx.state.phoenixRestartInFlightGen = myGen;
    const progressRelay = createRestartProgressRelay(onProgressCallbacks);
    progressRelay.emitStage(
      fetchDeps
        ? "Stopping Phoenix and installing dependencies"
        : cleanUnusedDeps
          ? "Stopping Phoenix and cleaning unused dependencies"
          : "Restarting Phoenix server"
    );
    disablePhoenixRestartButtons(fetchDeps);
    if (openLogs) {
      ctx.actions.focusLogsPanel?.();
    }
    if (reason) {
      ctx.actions.logVm?.(`[phoenix] ${reason}`);
    }
    ctx.actions.setSaveMetric?.(
      fetchDeps ? "Running mix deps.get and compiling..." : "Restarting Phoenix...",
      "pending"
    );
    if (!ctx.actions.hasPreviewBusyPlan?.()) {
      ctx.actions.showPreviewBusyOverlay?.(
        fetchDeps
          ? {
              title: "Installing dependencies",
              steps: [
                "Stop Phoenix server",
                "Fetch and compile dependencies",
                "Start Phoenix server",
              ],
              activeIndex: 0,
            }
          : {
              title: "Restarting Phoenix server",
              steps: ["Stop Phoenix server", "Start Phoenix server"],
              activeIndex: skipStop ? 1 : 0,
            },
        { parkFrame: true }
      );
    }
    try {
      const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
      if (myGen !== ctx.state.bootGen) return { ok: false };
      const res = await wdb.restartPhoenix({
        fetchDeps,
        cleanUnusedDeps: Boolean(cleanUnusedDeps),
        runMigrations: Boolean(runMigrations),
        needCompile: Boolean(needCompile || fetchDeps),
        forceDepsGet: Boolean(forceDepsGet),
        skipStop: Boolean(skipStop),
        onOutput: (chunk) => {
          appendStreamingVmLog(chunk);
          progressRelay.onChunk(chunk);
        },
      });
      flushStreamingVmLog();
      if (myGen !== ctx.state.bootGen) return { ok: false };
      if (res.ok) {
        hideMixDepsBanner();
        progressRelay.emitStage(`Phoenix ready (${res.ms} ms)`);
        ctx.actions.setSaveMetric?.(`Phoenix ready (${res.ms} ms)`, "ok");
      } else {
        ctx.actions.setSaveMetric?.(res.nifHint || res.error || "Phoenix restart failed", "err");
      }
      afterPhoenixServerReload(res.ok, res.error, res.nifHint);
      wdb.inspectDatabase().catch(() => {});
      return res;
    } catch (err) {
      flushStreamingVmLog();
      if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return { ok: false };
      const msg = err?.message || String(err);
      ctx.actions.logVm?.(`[phoenix] Restart failed (${msg})`);
      ctx.actions.setSaveMetric?.(msg, "err");
      ctx.actions.revealPreviewAfterRestart?.({ isError: true });
      return { ok: false, error: msg };
    } finally {
      if (ctx.state.phoenixRestartInFlightGen === myGen) {
        ctx.state.phoenixRestartInFlightGen = 0;
        if (!ctx.state.queuedPhoenixRestart) {
          resetPhoenixRestartButtons();
        }
      }
    }
  }

  function restartPhoenixServer(opts = {}) {
    const reqBootGen = ctx.state.bootGen;
    const queued = ctx.state.queuedPhoenixRestart;
    if (queued && queued.reqBootGen === reqBootGen) {
      queued.opts.fetchDeps = Boolean(queued.opts.fetchDeps || opts.fetchDeps);
      queued.opts.forceDepsGet = Boolean(queued.opts.forceDepsGet || opts.forceDepsGet);
      queued.opts.cleanUnusedDeps = Boolean(queued.opts.cleanUnusedDeps || opts.cleanUnusedDeps);
      queued.opts.runMigrations = Boolean(queued.opts.runMigrations || opts.runMigrations);
      queued.opts.needCompile = Boolean(queued.opts.needCompile || opts.needCompile);
      queued.opts.openLogs = Boolean(queued.opts.openLogs || opts.openLogs);
      queued.opts.skipStop = Boolean(queued.opts.skipStop && opts.skipStop);
      queued.opts.skipWaitWorkspaceInit = Boolean(
        queued.opts.skipWaitWorkspaceInit && opts.skipWaitWorkspaceInit
      );
      if (opts.reason && !queued.opts.reason) {
        queued.opts.reason = opts.reason;
      }
      if (typeof opts.onProgress === "function") {
        queued.opts.onProgressCallbacks.push(opts.onProgress);
      }
      disablePhoenixRestartButtons(queued.opts.fetchDeps);
      return queued.promise;
    }
    const mergedOpts = {
      ...opts,
      onProgressCallbacks: typeof opts.onProgress === "function" ? [opts.onProgress] : [],
    };
    disablePhoenixRestartButtons(Boolean(mergedOpts.fetchDeps));
    const entry = { opts: mergedOpts, reqBootGen, promise: null };
    ctx.state.queuedPhoenixRestart = entry;
    entry.promise = fileBus.runWorkspaceExclusive("phoenix_restart", async () => {
      if (ctx.state.queuedPhoenixRestart === entry) {
        ctx.state.queuedPhoenixRestart = null;
      }
      if (ctx.state.bootGen !== reqBootGen) {
        if (!ctx.state.queuedPhoenixRestart && ctx.state.phoenixRestartInFlightGen === 0) {
          resetPhoenixRestartButtons();
        }
        return { ok: false, aborted: true };
      }
      try {
        return await restartPhoenixServerUnlocked(entry.opts);
      } finally {
        if (!ctx.state.queuedPhoenixRestart && ctx.state.phoenixRestartInFlightGen === 0) {
          resetPhoenixRestartButtons();
        }
      }
    });
    return entry.promise;
  }

  ctx.$("btn-mix-install-restart")?.addEventListener("click", () => {
    void restartPhoenixServer({ fetchDeps: true, needCompile: true, openLogs: true });
  });
  ctx.$("btn-mix-banner-dismiss")?.addEventListener("click", hideMixDepsBanner);
  ctx.$("btn-restart-server")?.addEventListener("click", () => {
    void restartPhoenixServer({ fetchDeps: false, needCompile: true, openLogs: false });
  });
  ctx.$("btn-mp-restart-phoenix")?.addEventListener("click", () => {
    ctx.actions.setMachinePopoverOpen?.(false);
    void restartPhoenixServer({ fetchDeps: false, needCompile: true, openLogs: true });
  });

  const api = {
    showMixDepsBanner,
    hideMixDepsBanner,
    disablePhoenixRestartButtons,
    resetPhoenixRestartButtons,
    appendStreamingVmLog,
    flushStreamingVmLog,
    clearStreamingVmLogBuffer,
    handlePhoenixServerState,
    afterPhoenixServerReload,
    restartPhoenixServerUnlocked,
    restartPhoenixServer,
  };

  ctx.register(api);
  return api;
}
