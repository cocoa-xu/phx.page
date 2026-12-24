// ============================================================================
// Browser-Tab MCP Topbar Indicator, Hover Overview, Snippets & Cluster
// Presence Broadcaster
// ============================================================================
// Pure DOM projection layer (DOM nodes only, zero raw HTML injection).

import { REMOTE_CURSOR_PALETTE } from "../ide/editor/cm6_cursor_overlay.js";
import { clearChildren } from "../cluster/ui_helpers.js";
import { createDom, show } from "../cluster/console_onboarding.js";
import { stripBidiAndControl } from "./mcp_policy.js";

export const MCP_TTL_OPTIONS = Object.freeze([
  { key: "15m", label: "15 min", shortLabel: "15m", ms: 15 * 60_000 },
  { key: "1h", label: "1 hour", shortLabel: "1h", ms: 60 * 60_000 },
  { key: "4h", label: "4 hours", shortLabel: "4h", ms: 4 * 60 * 60_000 },
  { key: "tab", label: "Until tab closes", shortLabel: "Tab close", ms: 0 },
]);

export const formatMcpClock = (ts) => {
  try { return new Date(ts).toTimeString().slice(0, 8); } catch { return ""; }
};

export function buildMcpConnectSnippet(kind, url, tok) {
  if (!url || !tok) return "";
  if (kind === "claude") return `claude mcp remove phx-page 2>/dev/null; claude mcp add --transport http phx-page ${url} --header "Authorization: Bearer ${tok}"`;
  if (kind === "codex") return `[mcp_servers.phx-page]\nurl = ${JSON.stringify(url)}\nhttp_headers = { Authorization = ${JSON.stringify(`Bearer ${tok}`)} }`;
  if (kind === "json") return JSON.stringify({ mcpServers: { "phx-page": { type: "http", url, headers: { Authorization: `Bearer ${tok}` } } } }, null, 2);
  return `POST ${url}\nAuthorization: Bearer ${tok}\nContent-Type: application/json\nAccept: application/json, text/event-stream`;
}

export function getAgentPaletteColor(colorIndex) {
  const len = REMOTE_CURSOR_PALETTE.length;
  const idx = ((Math.trunc(Number(colorIndex) || 0) % len) + len) % len;
  return REMOTE_CURSOR_PALETTE[idx]?.color || "#38bdf8";
}

export function agentStatusLabel(status) {
  if (status === "editing") return "Editing";
  if (status === "reading") return "Reading";
  if (status === "working") return "Working";
  return "Idle";
}

export function classifyTopbarMcpStatus({ relayState, dispatcherSnap, presenceSnap }) {
  const rs = relayState || {};
  const pending = Number(dispatcherSnap?.pendingApprovalCount || 0);
  const agents = Array.isArray(presenceSnap?.agents) ? presenceSnap.agents : [];
  const working = Number(presenceSnap?.workingCount || 0) + Number(dispatcherSnap?.inflightCount || 0);

  if (rs.state === "error") {
    const cleanErr = stripBidiAndControl(String(rs.lastError || ""), 120) || "Relay connection error";
    return { visible: true, dotClass: "is-error", title: "MCP Error", detail: cleanErr };
  }
  if (!rs.active && pending === 0) {
    return { visible: false, dotClass: "", title: "MCP Off", detail: "" };
  }
  if (pending > 0) {
    return {
      visible: true,
      dotClass: "is-pending",
      title: "Approval Pending",
      detail: `${pending} Ops ${pending === 1 ? "action" : "actions"} awaiting confirmation`,
    };
  }
  if (rs.state === "connecting") {
    return { visible: true, dotClass: "is-connecting", title: "MCP Connecting", detail: "Connecting to relay..." };
  }
  if (rs.state === "reconnecting") {
    return { visible: true, dotClass: "is-connecting", title: "MCP Reconnecting", detail: "Reconnecting to relay..." };
  }
  if (working > 0) {
    return {
      visible: true,
      dotClass: "is-working",
      title: "MCP Active",
      detail: `${agents.length} ${agents.length === 1 ? "agent" : "agents"} connected, ${Math.max(1, presenceSnap?.workingCount || 0)} working`,
    };
  }
  return {
    visible: true,
    dotClass: "is-live",
    title: "MCP Active",
    detail: agents.length > 0
      ? `${agents.length} ${agents.length === 1 ? "agent" : "agents"} connected`
      : "Waiting for local agent",
  };
}

export function createMcpTopbarIndicator({
  doc,
  btnEl,
  dotEl,
  isModalOpen = () => false,
}) {
  if (!doc || !btnEl || !dotEl) {
    return { update() {}, hide() {}, destroy() {} };
  }
  const d = createDom(doc);
  const win = doc.defaultView || (typeof window !== "undefined" ? window : null);

  let latestArgs = null;
  let open = false;
  let openTimer = null;
  let closeTimer = null;

  const popEl = d.h("div", "cc-hover-popover mcp-hover-popover hidden", {
    id: "mcp-hover-popover",
    attrs: { role: "tooltip", "aria-label": "Browser-Tab MCP status overview" },
  });
  doc.body?.appendChild(popEl);

  const clearTimers = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
  };

  function positionPopover() {
    if (!open || !win) return;
    const rect = btnEl.getBoundingClientRect();
    const popW = popEl.offsetWidth || 256;
    const vw = win.innerWidth || 1280;
    const left = Math.max(10, Math.min(vw - popW - 10, rect.right - popW));
    const top = Math.max(10, rect.bottom + 8);
    popEl.style.left = `${Math.round(left)}px`;
    popEl.style.top = `${Math.round(top)}px`;
  }

  function hide() {
    clearTimers();
    if (!open) return;
    open = false;
    show(popEl, false);
  }

  function renderPopover() {
    if (!latestArgs || isModalOpen()) { hide(); return; }
    const info = classifyTopbarMcpStatus(latestArgs);
    if (!info.visible) { hide(); return; }
    const agents = Array.isArray(latestArgs.presenceSnap?.agents) ? latestArgs.presenceSnap.agents : [];

    clearChildren(popEl);
    const head = d.h(
      "div", "cc-hover-head",
      d.h("span", "cc-hover-title", info.title),
      agents.length > 0 && d.h("span", "cc-hover-count", `${agents.length} ${agents.length === 1 ? "agent" : "agents"}`)
    );
    const sub = d.h("div", "mcp-hover-sub", info.detail);
    popEl.append(head, sub);

    if (agents.length > 0) {
      const list = d.h("div", "mcp-hover-agents");
      for (const ag of agents.slice(0, 8)) {
        const dot = d.h("span", `mcp-hover-agent-dot${ag.status !== "idle" ? " is-active" : ""}`);
        dot.style.backgroundColor = getAgentPaletteColor(ag.colorIndex);
        list.appendChild(
          d.h(
            "div", "mcp-hover-agent-row",
            d.h("span", "mcp-hover-agent-left", dot, d.h("span", "mcp-hover-agent-name", ag.agentName)),
            d.h("span", `mcp-hover-agent-st is-${ag.status}`, agentStatusLabel(ag.status))
          )
        );
      }
      popEl.appendChild(list);
    }
  }

  function update(args) {
    latestArgs = args;
    const info = classifyTopbarMcpStatus(args);
    dotEl.className = `cc-topbar-dot${info.visible ? "" : " hidden"}${info.dotClass ? ` ${info.dotClass}` : ""}`;
    if (open) {
      renderPopover();
      if (open) positionPopover();
    }
  }

  const scheduleOpen = () => {
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
    if (open || isModalOpen()) return;
    if (!latestArgs || !classifyTopbarMcpStatus(latestArgs).visible) return;
    if (openTimer) clearTimeout(openTimer);
    openTimer = setTimeout(() => {
      openTimer = null;
      if (isModalOpen() || !latestArgs || !classifyTopbarMcpStatus(latestArgs).visible) return;
      open = true;
      renderPopover();
      show(popEl, true);
      positionPopover();
    }, 180);
    openTimer.unref?.();
  };

  const scheduleClose = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (!open) return;
    if (closeTimer) clearTimeout(closeTimer);
    closeTimer = setTimeout(() => { closeTimer = null; hide(); }, 160);
    closeTimer.unref?.();
  };

  const onViewportChange = () => hide();
  btnEl.addEventListener("pointerenter", scheduleOpen);
  btnEl.addEventListener("pointerleave", scheduleClose);
  btnEl.addEventListener("focus", scheduleOpen);
  btnEl.addEventListener("blur", scheduleClose);
  btnEl.addEventListener("click", hide);
  popEl.addEventListener("pointerenter", () => { if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; } });
  popEl.addEventListener("pointerleave", scheduleClose);
  win?.addEventListener?.("resize", onViewportChange);

  return {
    update,
    hide,
    destroy() {
      clearTimers();
      btnEl.removeEventListener("pointerenter", scheduleOpen);
      btnEl.removeEventListener("pointerleave", scheduleClose);
      btnEl.removeEventListener("focus", scheduleOpen);
      btnEl.removeEventListener("blur", scheduleClose);
      btnEl.removeEventListener("click", hide);
      win?.removeEventListener?.("resize", onViewportChange);
      popEl.remove();
    },
  };
}

export function createClusterPresenceBroadcaster({ ctx, presenceBus, getIncludeReading }) {
  let broadcastTimer = null;
  let keepaliveTimer = null;

  const syncKeepalive = () => {
    const hasInFlight = presenceBus.getSnapshot().inFlightCount > 0;
    if (hasInFlight && !keepaliveTimer) {
      keepaliveTimer = setInterval(() => {
        if (presenceBus.getSnapshot().inFlightCount <= 0) {
          clearInterval(keepaliveTimer);
          keepaliveTimer = null;
          return;
        }
        ctx.state.clusterManagerInstance?.publishLocalAgentPresence?.(
          presenceBus.getLocalBroadcastItems({ includeReading: Boolean(getIncludeReading()) }),
          { force: true }
        );
      }, 8000);
      keepaliveTimer.unref?.();
    } else if (!hasInFlight && keepaliveTimer) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = null;
    }
  };

  const flushNow = () => {
    if (broadcastTimer) { clearTimeout(broadcastTimer); broadcastTimer = null; }
    ctx.state.clusterManagerInstance?.publishLocalAgentPresence?.(
      presenceBus.getLocalBroadcastItems({ includeReading: Boolean(getIncludeReading()) })
    );
    syncKeepalive();
  };

  const schedule = () => {
    const items = presenceBus.getLocalBroadcastItems({ includeReading: Boolean(getIncludeReading()) });
    if (items.length === 0) { flushNow(); return; }
    if (!broadcastTimer) {
      broadcastTimer = setTimeout(flushNow, 140);
      broadcastTimer.unref?.();
    }
    syncKeepalive();
  };

  const destroy = () => {
    if (broadcastTimer) { clearTimeout(broadcastTimer); broadcastTimer = null; }
    if (keepaliveTimer) { clearInterval(keepaliveTimer); keepaliveTimer = null; }
    flushNow();
  };

  return { schedule, flushNow, destroy };
}
