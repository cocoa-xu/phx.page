// Live Preview port 4000 title passthrough, LiveDebugger port 4007 zero-fork
// bridge event validation, and Expert LSP / Headless CDP Control Center toggles.

import { DEFAULT_IDE_TITLE, sanitizeGuestTitle } from "../core/ide_context.js";

export const ALLOWED_LD_KINDS = new Set(["trace", "state", "assign_key"]);
export const MAX_LD_CONTEXTS = 20;
export const LD_CTRL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function createServicesAndBridgesController(ctx) {
  const { runtimeEnv, modalManager } = ctx.stores;
  const doc = ctx.doc || null;
  const win = ctx.win || null;

  const previewFrame = ctx.$("preview-frame");
  const debuggerFrame = ctx.$("debugger-frame");
  const agentPromptEl = ctx.$("agent-prompt");
  const btnLspPill = ctx.$("btn-lsp-pill");
  const btnLspRestart = ctx.$("btn-lsp-restart");
  const btnCdpPill = ctx.$("btn-cdp-pill");
  const btnCdpShot = ctx.$("btn-cdp-shot");
  const cdpModal = ctx.$("cdp-modal");

  let lspActionInFlight = false;

  // Live Preview port 4000 title passthrough with fixed anti-spoofing prefix
  const onPreviewTitleMessage = (event) => {
    if (event?.isTrusted !== true) return;
    if (!win?.location || event.origin !== win.location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object" || msg.type !== "phx-title-change") return;
    if (!previewFrame?.contentWindow || event.source !== previewFrame.contentWindow) return;
    if (Number(msg.port) !== 4000) return;
    const hostClientToken = ctx.state.bridge?.getHostToken?.() || win.__PHX_HOST_TOKEN__;
    if (
      typeof msg.hostToken !== "string" ||
      typeof hostClientToken !== "string" ||
      !hostClientToken ||
      msg.hostToken !== hostClientToken
    ) {
      return;
    }
    const clean = sanitizeGuestTitle(msg.title);
    if (doc) {
      doc.title = clean ? `phx.page | ${clean}` : DEFAULT_IDE_TITLE;
    }
  };
  win?.addEventListener("message", onPreviewTitleMessage);

  // LiveDebugger port 4007 zero-fork bridge events
  const onLiveDebuggerMessage = async (event) => {
    if (event?.isTrusted !== true) return;
    if (!win?.location || event.origin !== win.location.origin) return;
    if (!debuggerFrame?.contentWindow || event.source !== debuggerFrame.contentWindow) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    const activeDbgToken = ctx.state.bridge?.getDebuggerToken?.();
    if (
      typeof msg.debuggerToken !== "string" ||
      typeof activeDbgToken !== "string" ||
      activeDbgToken.length === 0 ||
      msg.debuggerToken !== activeDbgToken
    ) {
      return;
    }

    if (msg.type === "ld-jump-to-source") {
      if (
        typeof msg.file !== "string" ||
        msg.file.length === 0 ||
        msg.file.length > 512 ||
        LD_CTRL_CHAR_RE.test(msg.file) ||
        msg.file.includes("\\") ||
        msg.file.includes("..")
      ) {
        return;
      }
      const line = msg.line === undefined || msg.line === null ? 1 : msg.line;
      if (typeof line !== "number" || !Number.isSafeInteger(line) || line < 1) {
        return;
      }
      ctx.actions.focusEditorPanel?.();
      ctx.modules
        .getWorkbench()
        .then((wb) => wb.revealLocation(msg.file, line))
        .catch((err) => ctx.actions.logVm?.(`LD jump error (${err.message})`));
      ctx.actions.setSaveMetric?.(`Jumped from LiveDebugger to ${msg.file}:${line}`, "ok");
      return;
    }

    if (msg.type === "ld-send-to-ai") {
      if (typeof msg.kind !== "string" || !ALLOWED_LD_KINDS.has(msg.kind)) return;
      if (
        msg.pid !== undefined &&
        msg.pid !== null &&
        (typeof msg.pid !== "string" || msg.pid.length > 128 || LD_CTRL_CHAR_RE.test(msg.pid))
      ) {
        return;
      }
      if (
        msg.nodeId !== undefined &&
        msg.nodeId !== null &&
        (typeof msg.nodeId !== "string" || msg.nodeId.length > 128 || LD_CTRL_CHAR_RE.test(msg.nodeId))
      ) {
        return;
      }
      if (
        msg.key !== undefined &&
        msg.key !== null &&
        (typeof msg.key !== "string" || msg.key.length > 128 || LD_CTRL_CHAR_RE.test(msg.key))
      ) {
        return;
      }
      if (msg.kind === "assign_key" && (typeof msg.key !== "string" || msg.key.length === 0)) {
        return;
      }
      if (
        msg.kind === "trace" &&
        (typeof msg.traceId !== "number" || !Number.isSafeInteger(msg.traceId))
      ) {
        return;
      }
      if (
        msg.focus !== undefined &&
        msg.focus !== null &&
        (typeof msg.focus !== "string" || msg.focus.length > 64 || LD_CTRL_CHAR_RE.test(msg.focus))
      ) {
        return;
      }

      ctx.actions.focusAgentPanel?.();
      try {
        const { ldBridge } = await ctx.modules.getAgentSuite();
        let pid = msg.pid;
        if (!pid) {
          const views = await ldBridge.listViews();
          pid = Array.isArray(views) && views[0] ? views[0].pid : null;
        }
        if (!pid) throw new Error("No active LiveView PID found in LiveDebugger");

        let data;
        let label;
        let source = null;

        if (msg.kind === "trace" && typeof msg.traceId === "number") {
          if (!ctx.state.agentTurnInFlight) {
            ctx.actions.setAgentLiveStatus?.(
              `Fetching LiveDebugger trace #${msg.traceId} (PID ${pid})...`
            );
          }
          data = await ldBridge.getTraceDetail(pid, msg.traceId, false);
          source = data?.source || null;
          label = data?.callback
            ? `${(data.module || "").split(".").pop()}.${data.callback}${data.execution_time_us != null ? ` (${data.execution_time_us}us)` : ""}`
            : `trace #${msg.traceId}`;
        } else if (msg.kind === "assign_key" && msg.key) {
          if (!ctx.state.agentTurnInFlight) {
            ctx.actions.setAgentLiveStatus?.(
              `Fetching @${msg.key} from LiveDebugger (PID ${pid})...`
            );
          }
          data = await ldBridge.getAssignKey(pid, msg.nodeId || null, msg.key);
          label = `@${msg.key} (${pid})`;
        } else {
          if (!ctx.state.agentTurnInFlight) {
            ctx.actions.setAgentLiveStatus?.(
              `Fetching LiveView state from LiveDebugger (PID ${pid})...`
            );
          }
          data = await ldBridge.getState(pid, msg.nodeId || null);
          label = msg.focus === "tree" ? `ComponentsTree (${pid})` : `Assigns (${pid})`;
        }

        while (ctx.state.ldContexts.length >= MAX_LD_CONTEXTS) {
          ctx.state.ldContexts.shift();
        }
        ctx.state.ldContexts.push({
          id: ctx.state.nextLdCtxId++,
          kind: msg.kind,
          label,
          source,
          data,
        });
        ctx.actions.renderAnnotChips?.();

        const hint = source?.file ? `${label} (${source.file})` : label;
        ctx.actions.createToolDisclosure?.({
          name: "live_debugger_attached",
          hint,
          args: {
            pid,
            kind: msg.kind,
            ...(msg.key ? { key: msg.key } : {}),
            ...(typeof msg.traceId === "number" ? { trace_id: msg.traceId } : {}),
          },
          resultText: data,
          state: "ok",
        });
        agentPromptEl?.focus?.();
      } catch (err) {
        ctx.actions.addAgentLog?.("error", `LiveDebugger capture failed (${err.message})`);
      } finally {
        if (!ctx.state.agentTurnInFlight) {
          ctx.actions.clearAgentLiveStatus?.();
        }
      }
    }
  };
  win?.addEventListener("message", onLiveDebuggerMessage);

  // Expert LSP & Headless CDP Control Center switch handlers
  function getActivePresetKey() {
    return ctx.state.presetDropdown?.getValue?.() || ctx.state.currentPresetKey || "1c-1g";
  }

  btnLspPill?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    if (lspActionInFlight) return;
    lspActionInFlight = true;
    btnLspPill.disabled = true;
    try {
      const lsp = await ctx.modules.getExpertLsp();
      const st = lsp.getState();
      if (st === "off" || st === "error") {
        if (!ctx.state.vm) return;
        runtimeEnv?.writePref?.(`phx_poc_lsp_pref_${getActivePresetKey()}`, "1");
        lsp.start().catch((err) => ctx.actions.logVm?.(`[expert] Start error (${err.message})`));
      } else {
        runtimeEnv?.writePref?.(`phx_poc_lsp_pref_${getActivePresetKey()}`, "0");
        await lsp.stop();
      }
    } catch (err) {
      ctx.actions.logVm?.(`[expert] Toggle error (${err.message})`);
    } finally {
      lspActionInFlight = false;
      btnLspPill.disabled = false;
    }
  });

  btnLspRestart?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    if (lspActionInFlight || !ctx.state.vm) return;
    lspActionInFlight = true;
    btnLspRestart.disabled = true;
    runtimeEnv?.writePref?.(`phx_poc_lsp_pref_${getActivePresetKey()}`, "1");
    try {
      const lsp = await ctx.modules.getExpertLsp();
      await lsp.start({ resetBuild: true });
    } catch (err) {
      ctx.actions.logVm?.(`[expert] Restart error (${err.message})`);
    } finally {
      lspActionInFlight = false;
      btnLspRestart.disabled = false;
    }
  });

  btnCdpPill?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    if (ctx.state.cdpActionInFlight) return;
    ctx.state.cdpActionInFlight = true;
    btnCdpPill.disabled = true;
    try {
      const cdp = await ctx.modules.getCdpManager();
      const st = cdp.getState();
      if (st === "ready" || st === "starting") {
        await cdp.stop();
        return;
      }
      if (!ctx.state.vm) return;
      if (!ctx.state.cdpConsentGranted) {
        if (typeof ctx.actions.openCdpModal === "function") {
          ctx.actions.openCdpModal();
        } else {
          ctx.actions.setMachinePopoverOpen?.(false);
          ctx.actions.hideLiveQrHoverPopover?.();
          modalManager?.noteOpened("cdp");
          cdpModal?.classList.remove("hidden");
        }
      } else {
        cdp.start().catch((err) => ctx.actions.addAgentLog?.("error", `CDP failed (${err.message})`));
      }
    } catch (err) {
      ctx.actions.addAgentLog?.("error", `CDP toggle failed (${err.message})`);
    } finally {
      ctx.state.cdpActionInFlight = false;
      btnCdpPill.disabled = false;
    }
  });

  async function captureCdpScreenshot() {
    if (!btnCdpShot) return;
    try {
      btnCdpShot.disabled = true;
      ctx.actions.addAgentLog?.(
        "status",
        "Capturing 100% pixel-exact screenshot via in-VM Headless Chromium CDP..."
      );
      const cdp = await ctx.modules.getCdpManager();
      const shot = await cdp.captureScreenshot({
        url: "http://127.0.0.1:4000/",
        width: 1280,
        height: 800,
      });
      ctx.state.attachedCdpShot = shot;
      ctx.actions.renderAnnotChips?.();
      if (doc) {
        const card = doc.createElement("div");
        card.className = "log-item tool";
        const titleDiv = doc.createElement("div");
        titleDiv.textContent = `CDP Pixel-Exact Screenshot (${shot.width}x${shot.height}, ${shot.ms} ms) attached to AI prompt`;
        const img = doc.createElement("img");
        img.className = "cdp-thumb";
        img.src = shot.dataUrl;
        card.append(titleDiv, img);
        ctx.actions.appendAgentNode?.(card);
      }
      ctx.actions.focusAgentPanel?.();
    } catch (err) {
      ctx.actions.addAgentLog?.("error", `CDP screenshot failed (${err.message})`);
    } finally {
      btnCdpShot.disabled = false;
    }
  }

  btnCdpShot?.addEventListener("click", () => {
    void captureCdpScreenshot();
  });

  function destroy() {
    win?.removeEventListener("message", onPreviewTitleMessage);
    win?.removeEventListener("message", onLiveDebuggerMessage);
  }

  const api = {
    captureCdpScreenshot,
  };

  ctx.register(api);
  return { ...api, destroy };
}
