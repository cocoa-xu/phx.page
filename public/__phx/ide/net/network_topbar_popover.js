// ============================================================================
// Network Topbar Hover Overview Popover (Safe DOM Only, Zero Raw HTML)
// ============================================================================
// Matches the MCP and Cluster dark frosted-glass topbar hover popover.
// Shows combined live traffic (eth0 + Browser fetch for apt/hex) and plain
// human routing rules. Retains telemetry strictly while open (0% CPU idle).

import { clearChildren } from "../../cluster/ui_helpers.js";
import { createDom, show } from "../../cluster/console_onboarding.js";
import { buildRouteModel, formatBytes, formatRate } from "./network_telemetry.js";

function dotClassForState(state) {
  if (state === "live") return "state-live";
  if (state === "connecting") return "state-starting";
  if (state === "error") return "state-error";
  return "";
}

function badgeStateFromUi(uiStatus) {
  if (uiStatus?.dotClass === "is-live") return "state-live";
  if (uiStatus?.dotClass === "is-connecting") return "state-starting";
  if (uiStatus?.dotClass === "is-error") return "state-error";
  return "state-off";
}

export function createNetworkTopbarPopover({
  doc,
  btnEl,
  telemetry,
  getSnapshot,
  isModalOpen = () => false,
  onOpenSettings,
}) {
  if (!doc || !btnEl) {
    return { update() {}, hide() {}, destroy() {} };
  }
  const d = createDom(doc);
  const win = doc.defaultView || (typeof window !== "undefined" ? window : null);

  let open = false;
  let openTimer = null;
  let closeTimer = null;
  let unsubTelemetry = null;

  const popEl = d.h("div", "cc-hover-popover net-hover-popover hidden", {
    id: "net-hover-popover",
    attrs: { role: "dialog", "aria-label": "Network status overview" },
  });
  doc.body?.appendChild(popEl);

  const clearTimers = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
  };

  function positionPopover() {
    if (!open || !win) return;
    const rect = btnEl.getBoundingClientRect();
    const popW = popEl.offsetWidth || 300;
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
    if (unsubTelemetry) {
      unsubTelemetry();
      unsubTelemetry = null;
    }
    telemetry?.release?.();
  }

  function render() {
    if (!open || isModalOpen()) {
      hide();
      return;
    }
    const snap = getSnapshot();
    const stats = telemetry?.getSnapshot?.() || null;
    const route = buildRouteModel(snap.config, snap);
    const badgeState = badgeStateFromUi(snap.uiStatus);

    clearChildren(popEl);

    const statusDot = d.h("span", `p2p-status-dot ${badgeState}`, { attrs: { "aria-hidden": "true" } });
    const statusBadge = d.h(
      "span",
      `p2p-status-badge ${badgeState}`,
      statusDot,
      d.h("span", "", snap.uiStatus.pillText)
    );
    const head = d.h(
      "div",
      "cc-hover-head",
      d.h("span", "cc-hover-title", "Network"),
      statusBadge
    );

    const splitLine = stats?.hasStats
      ? `eth0 ${formatBytes(stats.ethInBytes + stats.ethOutBytes)} | apt/hex ${formatBytes(stats.pkgInBytes + stats.pkgOutBytes)}`
      : snap.manifestHasNet
        ? "Waiting for VM boot"
        : "Virtual NIC unavailable";

    const trafficRow = d.h(
      "div",
      "cc-hover-row",
      d.h("span", "cc-hover-k", "Traffic"),
      d.h(
        "div",
        "net-hover-rates",
        d.h(
          "span",
          "net-rate-item is-in",
          d.h("span", "net-rate-dot is-in", { attrs: { "aria-hidden": "true" } }),
          d.h("span", "", `In \u2193 ${formatRate(stats?.inBps || 0)}`)
        ),
        d.h(
          "span",
          "net-rate-item is-out",
          d.h("span", "net-rate-dot is-out", { attrs: { "aria-hidden": "true" } }),
          d.h("span", "", `Out \u2191 ${formatRate(stats?.outBps || 0)}`)
        )
      ),
      d.h(
        "div",
        "net-hover-sub",
        stats?.hasStats
          ? `in ${formatBytes(stats.totalInBytes)}, out ${formatBytes(stats.totalOutBytes)} | ${splitLine}`
          : splitLine
      )
    );

    const rulesListEl = d.h("div", "mcp-hover-agents");
    for (const rule of route.routingRules) {
      if (rule.shortTarget === "HTTP CDNs") continue;
      rulesListEl.appendChild(
        d.h(
          "div",
          "mcp-hover-agent-row",
          d.h("span", "mcp-hover-agent-name", rule.shortTarget),
          d.h("span", `net-hover-tr-detail is-${rule.tone}`, rule.shortVia)
        )
      );
    }
    const routeRow = d.h(
      "div",
      "cc-hover-row",
      d.h("span", "cc-hover-k", "Where traffic goes"),
      rulesListEl
    );

    const transportsListEl = d.h("div", "mcp-hover-agents");
    for (const t of route.transports) {
      const dotCls = dotClassForState(t.state);
      transportsListEl.appendChild(
        d.h(
          "div",
          "mcp-hover-agent-row",
          d.h(
            "span",
            "mcp-hover-agent-left",
            d.h("span", `p2p-status-dot ${dotCls}`, { attrs: { "aria-hidden": "true" } }),
            d.h("span", "mcp-hover-agent-name", t.name)
          ),
          d.h("span", `net-hover-tr-detail is-${t.state}`, t.detail)
        )
      );
    }

    popEl.append(head, trafficRow, routeRow, transportsListEl);

    if (Array.isArray(snap.blockedHistory) && snap.blockedHistory.length > 0) {
      const latestBlocked = snap.blockedHistory[0];
      popEl.appendChild(
        d.h(
          "div",
          "cc-hover-callout",
          d.h(
            "span",
            "cc-hover-callout-text",
            `Blocked ${latestBlocked.key}${snap.blockedHistory.length > 1 ? ` (+${snap.blockedHistory.length - 1} more)` : ""}`
          )
        )
      );
    }

    const footer = d.h(
      "div",
      "cc-hover-footer",
      d.btn("btn sm cc-hover-open-btn", "Network Settings", () => {
        hide();
        onOpenSettings?.();
      })
    );
    popEl.appendChild(footer);
  }

  function showNow() {
    if (open || isModalOpen()) return;
    open = true;
    telemetry?.retain?.();
    unsubTelemetry =
      telemetry?.subscribe?.(() => {
        if (open) render();
      }) || null;
    render();
    show(popEl, true);
    positionPopover();
  }

  const scheduleOpen = () => {
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
    if (open || isModalOpen()) return;
    if (openTimer) clearTimeout(openTimer);
    openTimer = setTimeout(() => {
      openTimer = null;
      showNow();
    }, 180);
    openTimer.unref?.();
  };

  const scheduleClose = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (!open) return;
    if (closeTimer) clearTimeout(closeTimer);
    closeTimer = setTimeout(() => {
      closeTimer = null;
      hide();
    }, 220);
    closeTimer.unref?.();
  };

  const onBtnEnter = () => scheduleOpen();
  const onBtnLeave = () => scheduleClose();
  const onBtnClick = () => hide();
  const onPopEnter = () => { if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; } };
  const onPopLeave = () => scheduleClose();
  const onResize = () => { if (open) positionPopover(); };

  btnEl.addEventListener("mouseenter", onBtnEnter);
  btnEl.addEventListener("mouseleave", onBtnLeave);
  btnEl.addEventListener("click", onBtnClick);
  popEl.addEventListener("mouseenter", onPopEnter);
  popEl.addEventListener("mouseleave", onPopLeave);
  win?.addEventListener?.("resize", onResize);

  return {
    update() {
      if (open) {
        render();
        if (open) positionPopover();
      }
    },
    hide,
    destroy() {
      hide();
      btnEl.removeEventListener("mouseenter", onBtnEnter);
      btnEl.removeEventListener("mouseleave", onBtnLeave);
      btnEl.removeEventListener("click", onBtnClick);
      popEl.removeEventListener("mouseenter", onPopEnter);
      popEl.removeEventListener("mouseleave", onPopLeave);
      win?.removeEventListener?.("resize", onResize);
      popEl.remove?.();
    },
  };
}
