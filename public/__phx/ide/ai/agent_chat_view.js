// Agent chat transcript view, live status row, and collapsible tool disclosures.
// Uses shared formatToolArgsHint from ./tool_hints.js with zero HTML sinks and
// zero top-level DOM access.

import { formatToolArgsHint } from "./tool_hints.js";

export const AGENT_EMPTY_TEXT =
  "Pick or circle any element in Live Preview, or send any assign or trace from LiveDebugger, then describe what you want to change.";

export function formatToolPrettyPayload(raw) {
  if (raw === undefined) return "";
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2);
      } catch {
        // Fall through to raw text
      }
    }
    return raw;
  }
  try {
    return JSON.stringify(raw, null, 2) ?? "null";
  } catch {
    return String(raw);
  }
}

export function createAgentChatView(ctx) {
  const doc = ctx.doc;
  const agentLogEl = ctx.$("agent-log");
  let agentLiveStatusEl = null;
  const activeToolDisclosures = new Map();

  function clearAgentEmpty() {
    const empty = agentLogEl?.querySelector(".agent-empty");
    if (empty) empty.remove();
  }

  function restoreAgentEmpty() {
    if (!agentLogEl || !doc) return;
    const empty = doc.createElement("div");
    empty.className = "agent-empty";
    empty.textContent = AGENT_EMPTY_TEXT;
    agentLogEl.appendChild(empty);
  }

  function appendAgentNode(node) {
    if (!agentLogEl) return;
    clearAgentEmpty();
    if (agentLiveStatusEl && agentLiveStatusEl.parentNode === agentLogEl) {
      agentLogEl.insertBefore(node, agentLiveStatusEl);
    } else {
      agentLogEl.appendChild(node);
    }
    agentLogEl.scrollTop = agentLogEl.scrollHeight;
  }

  function addAgentLog(kind, text) {
    if (!doc) return;
    const div = doc.createElement("div");
    div.className = `log-item ${kind}`;
    div.textContent = text;
    appendAgentNode(div);
  }

  function setAgentLiveStatus(text) {
    const msg = String(text || "").trim();
    if (!msg || !agentLogEl || !doc) return;
    clearAgentEmpty();
    if (!agentLiveStatusEl || agentLiveStatusEl.parentNode !== agentLogEl) {
      const row = doc.createElement("div");
      row.className = "ai-live-status";
      row.setAttribute("role", "status");
      row.setAttribute("aria-live", "polite");

      const dot = doc.createElement("span");
      dot.className = "ai-live-status-dot";
      dot.setAttribute("aria-hidden", "true");

      const label = doc.createElement("span");
      label.className = "ai-live-status-text";

      row.append(dot, label);
      agentLiveStatusEl = row;
      agentLogEl.appendChild(row);
    }
    const labelEl = agentLiveStatusEl.querySelector(".ai-live-status-text");
    if (labelEl) labelEl.textContent = msg;
    if (agentLogEl.lastElementChild !== agentLiveStatusEl) {
      agentLogEl.appendChild(agentLiveStatusEl);
    }
    agentLogEl.scrollTop = agentLogEl.scrollHeight;
  }

  function clearAgentLiveStatus() {
    if (agentLiveStatusEl && agentLiveStatusEl.parentNode) {
      agentLiveStatusEl.remove();
    }
    agentLiveStatusEl = null;
  }

  function createToolDisclosure({
    name,
    hint = "",
    args = {},
    resultText = "Running...",
    state = "running",
  }) {
    if (!doc) return null;
    const details = doc.createElement("details");
    details.className = `ai-tool-disclosure is-${state}`;

    const summary = doc.createElement("summary");
    summary.className = "ai-tool-summary";
    const fullLabel = hint ? `${name} ${hint}` : String(name || "tool");
    summary.title = fullLabel;

    const chevron = doc.createElement("span");
    chevron.className = "ai-tool-chevron";
    chevron.setAttribute("aria-hidden", "true");
    chevron.textContent = "\u25b8";

    const dot = doc.createElement("span");
    dot.className = "ai-tool-dot";
    dot.setAttribute("aria-hidden", "true");

    const nameSpan = doc.createElement("span");
    nameSpan.className = "ai-tool-name";
    nameSpan.textContent = String(name || "tool");

    summary.append(chevron, dot, nameSpan);
    if (hint) {
      const hintSpan = doc.createElement("span");
      hintSpan.className = "ai-tool-hint";
      hintSpan.textContent = hint;
      summary.appendChild(hintSpan);
    }

    const body = doc.createElement("div");
    body.className = "ai-tool-body";

    const argsSection = doc.createElement("div");
    argsSection.className = "ai-tool-section";
    const argsLabel = doc.createElement("div");
    argsLabel.className = "ai-tool-section-label";
    argsLabel.textContent = "Arguments";
    const argsPre = doc.createElement("pre");
    argsPre.className = "ai-tool-pre";
    argsPre.textContent = formatToolPrettyPayload(args ?? {});
    argsSection.append(argsLabel, argsPre);

    const resSection = doc.createElement("div");
    resSection.className = "ai-tool-section";
    const resLabel = doc.createElement("div");
    resLabel.className = "ai-tool-section-label";
    resLabel.textContent = "Result";
    const resultPre = doc.createElement("pre");
    resultPre.className = "ai-tool-pre";
    resultPre.textContent = formatToolPrettyPayload(resultText);
    resSection.append(resLabel, resultPre);

    body.append(argsSection, resSection);
    details.append(summary, body);
    appendAgentNode(details);

    return { details, resultPre };
  }

  function startAgentToolDisclosure(ev) {
    const name = String(ev?.name || "tool");
    const args = ev?.args && typeof ev.args === "object" ? ev.args : {};
    const hint = typeof ev?.hint === "string" ? ev.hint : formatToolArgsHint(name, args);
    const entry = createToolDisclosure({
      name,
      hint,
      args,
      resultText: "Running...",
      state: "running",
    });
    if (!entry) return;
    const key = ev?.id || `${name}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    activeToolDisclosures.set(key, { ...entry, name });
  }

  function finishAgentToolDisclosure(ev) {
    const name = String(ev?.name || "tool");
    let key = ev?.id && activeToolDisclosures.has(ev.id) ? ev.id : null;
    if (!key) {
      for (const [k, item] of activeToolDisclosures.entries()) {
        if (item.name === name) {
          key = k;
          break;
        }
      }
    }
    const payloadText =
      typeof ev?.result === "string"
        ? ev.result
        : typeof ev?.preview === "string"
          ? ev.preview
          : "";
    const isError = Boolean(ev?.isError || ev?.ok === false);
    if (key) {
      const entry = activeToolDisclosures.get(key);
      activeToolDisclosures.delete(key);
      entry.details.classList.remove("is-running", "is-ok", "is-error");
      entry.details.classList.add(isError ? "is-error" : "is-ok");
      entry.resultPre.textContent = formatToolPrettyPayload(
        payloadText || (isError ? "Error" : "OK")
      );
      if (agentLogEl) agentLogEl.scrollTop = agentLogEl.scrollHeight;
    } else {
      createToolDisclosure({
        name,
        args: {},
        resultText: payloadText || (isError ? "Error" : "OK"),
        state: isError ? "error" : "ok",
      });
    }
  }

  function interruptRunningToolDisclosures() {
    for (const pending of activeToolDisclosures.values()) {
      if (pending.details.classList.contains("is-running")) {
        pending.details.classList.remove("is-running");
        pending.details.classList.add("is-error");
        if (pending.resultPre.textContent === "Running...") {
          pending.resultPre.textContent = "Interrupted";
        }
      }
    }
    activeToolDisclosures.clear();
  }

  function clearAgentChat() {
    if (ctx.state.agentTurnInFlight) return;
    clearAgentLiveStatus();
    activeToolDisclosures.clear();
    agentLogEl?.replaceChildren();
    restoreAgentEmpty();
  }

  const view = {
    clearAgentEmpty,
    restoreAgentEmpty,
    appendAgentNode,
    addAgentLog,
    setAgentLiveStatus,
    clearAgentLiveStatus,
    formatToolPrettyPayload,
    createToolDisclosure,
    startAgentToolDisclosure,
    finishAgentToolDisclosure,
    interruptRunningToolDisclosures,
    clearAgentChat,
  };

  ctx.register(view);
  return view;
}
