// BYOK AI agent turn lifecycle controller, abort guards, composer wiring, and
// RAM-only API key inspection and clearing helpers.

import {
  DEFAULT_ENDPOINTS,
  DEFAULT_FORMAT_BY_PROVIDER,
  normalizeReasoningEffort,
  validateEndpointUrl,
} from "./provider_catalog.js";
import {
  runHexAddPackages,
  runHexListDeps,
  runHexRemovePackages,
  runHexSearchPackages,
} from "../shared/hex_package_tools.js";

export function createAgentController(ctx) {
  const trustStore = ctx.stores?.trustStore;
  const agentPromptEl = ctx.$("agent-prompt");
  const btnSendAgent = ctx.$("btn-send-agent");
  const btnSendAgentLabel = ctx.$("btn-send-agent-label");
  const btnSendAgentIcon = ctx.$("btn-send-agent-icon");
  const btnStopAgentIcon = ctx.$("btn-stop-agent-icon");
  const btnAiClear = ctx.$("btn-ai-clear");

  function getApiKeysMap() {
    if (!(ctx.state.apiKeysByProvider instanceof Map)) {
      ctx.state.apiKeysByProvider = new Map();
    }
    return ctx.state.apiKeysByProvider;
  }

  function getConfigsMap() {
    if (!(ctx.state.aiConfigsByProvider instanceof Map)) {
      ctx.state.aiConfigsByProvider = new Map();
    }
    return ctx.state.aiConfigsByProvider;
  }

  function setAgentSendButtonMode(mode) {
    const isStop = mode === "stop";
    if (btnSendAgentLabel) {
      btnSendAgentLabel.textContent = isStop ? "Stop" : "Send";
    } else if (btnSendAgent) {
      btnSendAgent.textContent = isStop ? "Stop" : "Send";
    }
    btnSendAgentIcon?.classList.toggle("hidden", isStop);
    btnStopAgentIcon?.classList.toggle("hidden", !isStop);
    if (btnSendAgent) {
      btnSendAgent.disabled = false;
      btnSendAgent.classList.toggle("is-stopping", isStop);
      btnSendAgent.title = isStop ? "Stop AI agent turn" : "Send (Cmd+Enter)";
      btnSendAgent.setAttribute("aria-label", isStop ? "Stop AI agent turn" : "Send prompt");
    }
  }

  function resetAgentTurnUi() {
    ctx.actions.interruptRunningToolDisclosures?.();
    ctx.actions.clearAgentLiveStatus?.();
    ctx.state.agentTurnInFlight = false;
    setAgentSendButtonMode("send");
    if (btnAiClear) btnAiClear.disabled = false;
  }

  function abortAgentTurn() {
    if (ctx.state.agentAbortController) {
      try {
        ctx.state.agentAbortController.abort();
      } catch {}
      ctx.state.agentAbortController = null;
    }
    if (ctx.state.agentTurnInFlight) {
      ctx.state.agentTurnSeq += 1;
      resetAgentTurnUi();
    }
  }

  function hasInMemoryApiKeys() {
    const apiKeysByProvider = getApiKeysMap();
    const llmKeyEl = ctx.$("llm-key");
    return (
      apiKeysByProvider.size > 0 ||
      Boolean(ctx.actions.hasModalDraftKey?.()) ||
      Boolean(llmKeyEl?.value?.trim())
    );
  }

  function clearAllInMemoryApiKeys() {
    const apiKeysByProvider = getApiKeysMap();
    apiKeysByProvider.clear();
    ctx.actions.clearModalDraftKey?.();
    const llmKeyEl = ctx.$("llm-key");
    if (llmKeyEl) llmKeyEl.value = "";
    ctx.actions.refreshOpenModalAfterKeyClear?.();
    ctx.actions.syncKeyPill?.();
  }

  async function sendAgentPrompt() {
    if (ctx.state.agentTurnInFlight) return;
    const prompt = agentPromptEl?.value?.trim() || "";
    if (!prompt) return;

    const activeProvider = ctx.state.currentProvider;
    const configs = getConfigsMap();
    const apiKeysByProvider = getApiKeysMap();
    const cfg = configs.get(activeProvider) || {
      apiFormat: Object.hasOwn(DEFAULT_FORMAT_BY_PROVIDER, activeProvider)
        ? DEFAULT_FORMAT_BY_PROVIDER[activeProvider]
        : "openai_chat",
      baseUrl: Object.hasOwn(DEFAULT_ENDPOINTS, activeProvider)
        ? DEFAULT_ENDPOINTS[activeProvider]
        : "",
      model: "",
    };

    const activeBaseUrl = (cfg.baseUrl || "").trim();
    const urlCheck = activeBaseUrl
      ? validateEndpointUrl(activeBaseUrl)
      : { ok: false, error: "Configure an AI endpoint URL first." };
    if (!urlCheck.ok) {
      ctx.actions.openAiSettingsModal?.(activeProvider, {
        focusField: "url",
        errorMsg: urlCheck.error,
      });
      ctx.actions.addAgentLog?.("error", urlCheck.error);
      return;
    }

    const activeKey = ctx.isApiKeysLocked()
      ? ""
      : (apiKeysByProvider.get(activeProvider) || "").trim();
    if (ctx.isApiKeysLocked()) {
      const lockMsg = trustStore?.getApiKeysLockedErrorMessage?.() || "API keys are locked.";
      ctx.actions.openAiSettingsModal?.(activeProvider, { errorMsg: lockMsg });
      ctx.actions.addAgentLog?.("error", lockMsg);
      return;
    }
    if (!activeKey && !urlCheck.isLoopback) {
      ctx.actions.openAiSettingsModal?.(activeProvider, { focusField: "key" });
      ctx.actions.addAgentLog?.(
        "error",
        "Configure your API key in AI Provider Settings first (kept strictly in browser RAM; optional for localhost)."
      );
      return;
    }

    const activeModel = (ctx.state.modelDropdown?.getValue() || cfg.model || "").trim();
    if (!activeModel) {
      ctx.actions.openAiSettingsModal?.(activeProvider, {
        focusField: "model",
        errorMsg: "Select or enter a Model ID first.",
      });
      ctx.actions.addAgentLog?.("error", "Select or enter a Model ID first.");
      return;
    }

    // Guard BEFORE first await so double-click / rapid Cmd+Enter cannot launch concurrent turns
    const myGen = ctx.state.bootGen;
    const myTurnId = ++ctx.state.agentTurnSeq;
    const turnController = new AbortController();
    ctx.state.agentAbortController = turnController;
    ctx.state.agentTurnInFlight = true;
    setAgentSendButtonMode("stop");
    if (btnAiClear) btnAiClear.disabled = true;

    try {
      const [annotator, { tidewave, ldBridge, runAgentTurn }, cdpManager, exportMod] =
        await Promise.all([
          ctx.modules.getAnnotator(),
          ctx.modules.getAgentSuite(),
          ctx.modules.getCdpManager(),
          ctx.modules.getExportImport(),
        ]);

      if (turnController.signal.aborted || myGen !== ctx.state.bootGen) return;

      const payload = annotator.getPayload();
      const ldSnap = ctx.state.ldContexts.slice();
      const cdpSnap = ctx.state.attachedCdpShot;
      const extraTags = [];
      if (payload.count) extraTags.push(`${payload.count} preview element(s)`);
      if (ldSnap.length) extraTags.push(`${ldSnap.length} LiveDebugger item(s)`);
      if (cdpSnap) extraTags.push("CDP pixel PNG");
      ctx.actions.addAgentLog?.(
        "user",
        prompt + (extraTags.length ? `\n[${extraTags.join(", ")} attached]` : "")
      );
      if (agentPromptEl) agentPromptEl.value = "";

      const activeEffort = normalizeReasoningEffort(
        ctx.state.reasoningDropdown?.getValue() || cfg.reasoningEffort || "default",
        {
          provider: activeProvider,
          apiFormat: cfg.apiFormat,
          model: activeModel,
          baseUrl: urlCheck.url,
        }
      );

      const assertTurnActive = () => {
        if (turnController.signal.aborted || myGen !== ctx.state.bootGen) {
          const abortErr = new Error("Agent turn stopped");
          abortErr.name = "AbortError";
          throw abortErr;
        }
      };
      const guardedVmFileOps = {
        listFiles: (...args) => {
          assertTurnActive();
          return ctx.state.vmFileOps.listFiles(...args);
        },
        readFile: (...args) => {
          assertTurnActive();
          return ctx.state.vmFileOps.readFile(...args);
        },
        writeFile: (...args) => {
          assertTurnActive();
          return ctx.state.vmFileOps.writeFile(...args);
        },
        execArgv: (cmd, argv, opts) => {
          assertTurnActive();
          const activeVm = ctx.state.vm;
          if (!activeVm || typeof activeVm.exec !== "function") {
            throw new Error("VM is not running");
          }
          return activeVm.exec(cmd, argv, opts);
        },
        runWorkspaceExclusive: (opName, fn) => {
          assertTurnActive();
          const runEx = ctx.stores?.fileBus?.runWorkspaceExclusive;
          return typeof runEx === "function" ? runEx(opName, fn) : fn();
        },
        onAfterFormat: () => {
          ctx.state.workspaceDbInstance?.scheduleSyncToOpfs?.(null);
        },
      };

      const readMixExsForAgent = () => {
        assertTurnActive();
        return guardedVmFileOps.readFile("mix.exs");
      };
      const writeMixExsForAgent = async (content) => {
        assertTurnActive();
        await guardedVmFileOps.writeFile("mix.exs", content, {
          syncWorkbench: true,
          triggerReload: false,
        });
        return { path: "mix.exs", content };
      };
      const hexTools = {
        searchPackages: async (args, sig) => {
          assertTurnActive();
          const hexMod = await ctx.modules.getHexPickerModule();
          return runHexSearchPackages({
            query: args.query,
            limit: args.limit,
            readMixExs: readMixExsForAgent,
            hexMod,
            signal: sig,
          });
        },
        listDeps: async () => {
          assertTurnActive();
          return runHexListDeps({ readMixExs: readMixExsForAgent });
        },
        addPackages: async (args, sig) => {
          assertTurnActive();
          const hexMod = await ctx.modules.getHexPickerModule();
          return runHexAddPackages({
            packages: args.packages,
            install: args.install !== false,
            readMixExs: readMixExsForAgent,
            writeMixExs: writeMixExsForAgent,
            hexMod,
            restartPhoenixServer: (opts) => {
              assertTurnActive();
              return ctx.actions.restartPhoenixServer?.(opts);
            },
            onPendingMixBanner: (msg) => ctx.actions.showMixDepsBanner?.(msg),
            signal: sig,
          });
        },
        removePackages: async (args) => {
          assertTurnActive();
          return runHexRemovePackages({
            packages: args.packages,
            cleanAndRestart: args.clean_and_restart !== false,
            force: Boolean(args.force),
            readMixExs: readMixExsForAgent,
            writeMixExs: writeMixExsForAgent,
            restartPhoenixServer: (opts) => {
              assertTurnActive();
              return ctx.actions.restartPhoenixServer?.(opts);
            },
            onPendingMixBanner: (msg) => ctx.actions.showMixDepsBanner?.(msg),
          });
        },
      };

      await runAgentTurn({
        provider: activeProvider,
        providerLabel: ctx.actions.getProviderDisplayName?.(activeProvider) || activeProvider,
        apiFormat: cfg.apiFormat,
        baseUrl: urlCheck.url,
        apiKey: activeKey,
        model: activeModel,
        reasoningEffort: activeEffort,
        userPrompt: prompt,
        annotationPayload: payload,
        liveDebuggerContexts: ldSnap,
        cdpScreenshotDataUrl: cdpSnap ? cdpSnap.dataUrl : null,
        tidewave,
        ldBridge,
        cdpManager,
        expertLsp: ctx.state.expertLspInstance,
        fetchHexDocs: exportMod.fetchHexDocsLlmsTxt,
        hexTools,
        vmFileOps: guardedVmFileOps,
        signal: turnController.signal,
        onTurnEnd: () => {
          if (myGen !== ctx.state.bootGen || myTurnId !== ctx.state.agentTurnSeq) return;
          void ctx.state.clusterManagerInstance
            ?.flushLocalCodeSync?.({ rescan: true })
            ?.catch?.(() => {});
        },
        onEvent: (ev) => {
          if (myGen !== ctx.state.bootGen || myTurnId !== ctx.state.agentTurnSeq) return;
          if (ev.type === "status") {
            ctx.actions.setAgentLiveStatus?.(ev.text);
          } else if (ev.type === "assistant") {
            ctx.actions.addAgentLog?.("assistant", ev.text);
          } else if (ev.type === "tool_call") {
            ctx.actions.startAgentToolDisclosure?.(ev);
            ctx.actions.setAgentLiveStatus?.(`Running ${ev.name}`);
          } else if (ev.type === "tool_result") {
            ctx.actions.finishAgentToolDisclosure?.(ev);
          }
        },
      });

      if (myGen === ctx.state.bootGen) {
        annotator.clear();
        ctx.state.ldContexts = [];
        ctx.state.attachedCdpShot = null;
        ctx.actions.renderAnnotChips?.();
      }
    } catch (err) {
      if (myGen === ctx.state.bootGen) {
        if (turnController.signal.aborted || err?.name === "AbortError") {
          ctx.actions.addAgentLog?.("status", "Stopped AI agent turn.");
        } else {
          ctx.actions.addAgentLog?.("error", err?.message || String(err));
        }
      }
    } finally {
      if (ctx.state.agentAbortController === turnController) {
        ctx.state.agentAbortController = null;
      }
      if (myTurnId === ctx.state.agentTurnSeq) {
        resetAgentTurnUi();
      }
    }
  }

  btnSendAgent?.addEventListener("click", () => {
    if (ctx.state.agentTurnInFlight) {
      ctx.state.agentAbortController?.abort();
      return;
    }
    void sendAgentPrompt();
  });

  btnAiClear?.addEventListener("click", () => {
    ctx.actions.clearAgentChat?.();
  });

  agentPromptEl?.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      void sendAgentPrompt();
    }
  });

  const controller = {
    setAgentSendButtonMode,
    resetAgentTurnUi,
    abortAgentTurn,
    sendAgentPrompt,
    hasInMemoryApiKeys,
    clearAllInMemoryApiKeys,
  };

  ctx.register(controller);
  return controller;
}
