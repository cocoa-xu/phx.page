// ============================================================================
// Network Settings Overview Tab (Live Route Path, Traffic Meter & Summary)
// ============================================================================
// Renders live VM network telemetry (eth0, In/Out B/s sparkline, totals,
// HTTP mirrors, active transports with 1-click tab jumps, and blocked hosts)
// in phx.page's dark glass design language. Safe DOM only, zero raw HTML.

import { clearChildren } from "../../cluster/ui_helpers.js";
import { show } from "../../cluster/console_onboarding.js";
import { buildRouteModel, formatBytes, formatRate } from "./network_telemetry.js";

const SVG_NS = "http://www.w3.org/2000/svg";

function dotClassForState(state) {
  if (state === "live") return "state-live";
  if (state === "connecting") return "state-starting";
  if (state === "error") return "state-error";
  return "";
}

function buildSparklinePoints(history, key, maxVal, width, height) {
  if (!history || history.length === 0) {
    return `0,${height - 2} ${width},${height - 2}`;
  }
  const n = history.length;
  const stepX = n > 1 ? width / (n - 1) : width;
  const padTop = 4;
  const usableH = Math.max(4, height - padTop - 2);
  const pts = [];
  for (let i = 0; i < n; i++) {
    const x = n > 1 ? i * stepX : width;
    const v = Math.max(0, Number(history[i]?.[key]) || 0);
    const y = height - 2 - (v / maxVal) * usableH;
    pts.push(`${x.toFixed(1)},${y.toFixed(1)}`);
  }
  return pts.join(" ");
}

export function createNetworkOverviewTab({
  d,
  doc = typeof document !== "undefined" ? document : null,
  onSelectTab,
  onClearBlocked,
}) {
  // ---- Route Path Chain ----
  const routeChainEl = d.h("div", "net-route-chain");
  const routeSecondaryEl = d.h("div", "net-route-secondary hidden");

  // ---- Traffic Rates + Sparkline ----
  const inRateVal = d.h("span", "net-rate-val", "0 B/s");
  const outRateVal = d.h("span", "net-rate-val", "0 B/s");
  const rateRow = d.h(
    "div",
    "net-ov-rates",
    d.h(
      "span",
      "net-rate-item is-in",
      d.h("span", "net-rate-dot is-in", { attrs: { "aria-hidden": "true" } }),
      d.h("span", "net-rate-lbl", "In \u2193"),
      inRateVal
    ),
    d.h(
      "span",
      "net-rate-item is-out",
      d.h("span", "net-rate-dot is-out", { attrs: { "aria-hidden": "true" } }),
      d.h("span", "net-rate-lbl", "Out \u2191"),
      outRateVal
    )
  );

  let sparkSvg = null;
  let polyIn = null;
  let polyOut = null;
  if (doc && typeof doc.createElementNS === "function") {
    sparkSvg = doc.createElementNS(SVG_NS, "svg");
    sparkSvg.setAttribute("viewBox", "0 0 360 44");
    sparkSvg.setAttribute("preserveAspectRatio", "none");
    sparkSvg.setAttribute("class", "net-sparkline-svg");
    sparkSvg.setAttribute("aria-hidden", "true");

    const midLine = doc.createElementNS(SVG_NS, "line");
    midLine.setAttribute("x1", "0");
    midLine.setAttribute("y1", "22");
    midLine.setAttribute("x2", "360");
    midLine.setAttribute("y2", "22");
    midLine.setAttribute("class", "net-spark-grid");

    polyOut = doc.createElementNS(SVG_NS, "polyline");
    polyOut.setAttribute("class", "net-spark-line is-out");
    polyOut.setAttribute("points", "0,42 360,42");

    polyIn = doc.createElementNS(SVG_NS, "polyline");
    polyIn.setAttribute("class", "net-spark-line is-in");
    polyIn.setAttribute("points", "0,42 360,42");

    sparkSvg.appendChild(midLine);
    sparkSvg.appendChild(polyOut);
    sparkSvg.appendChild(polyIn);
  }
  const sparkWrap = d.h("div", "net-sparkline-wrap", sparkSvg);

  // ---- Telemetry Key-Value Grid ----
  const ifaceVal = d.h("span", "net-kv-v", "eth0");
  const totalsVal = d.h("span", "net-kv-v", "in 0 B, out 0 B");
  const connsVal = d.h("span", "net-kv-v", "0 TCP, 0 DNS");
  const mirrorsVal = d.h("span", "net-kv-v", "None");
  const kvGrid = d.h(
    "div",
    "net-kv-grid",
    d.h("div", "net-kv-row", d.h("span", "net-kv-k", "Interface"), ifaceVal),
    d.h("div", "net-kv-row", d.h("span", "net-kv-k", "Since boot"), totalsVal),
    d.h("div", "net-kv-row", d.h("span", "net-kv-k", "Activity"), connsVal),
    d.h("div", "net-kv-row", d.h("span", "net-kv-k", "HTTP mirrors"), mirrorsVal)
  );

  const livePanel = d.panel("Live Traffic & Route", {
    children: [routeChainEl, routeSecondaryEl, rateRow, sparkWrap, kvGrid],
  });

  // ---- Active Transports Quick Summary ----
  const transportsListEl = d.h("div", "net-ov-transports");
  const transportsPanel = d.panel("Transports", {
    children: [transportsListEl],
  });

  // ---- Recent Blocked Connections ----
  const blockedListEl = d.h("div", "net-blocked-list");
  const btnClearBlocked = d.btn("btn sm", "Clear", () => onClearBlocked?.());
  const blockedPanel = d.panel("Recent Blocked Connections", {
    right: btnClearBlocked,
    children: [blockedListEl],
  });
  blockedPanel.classList.add("hidden");

  const el = d.h("div", "net-tab-pane", livePanel, transportsPanel, blockedPanel);

  function renderTelemetry(stats, manifestHasNet) {
    inRateVal.textContent = formatRate(stats?.inBps || 0);
    outRateVal.textContent = formatRate(stats?.outBps || 0);

    if (stats?.hasStats) {
      ifaceVal.textContent = "eth0 up";
      totalsVal.textContent = `in ${formatBytes(stats.totalInBytes)}, out ${formatBytes(stats.totalOutBytes)}`;
      connsVal.textContent = `${stats.tcpOpened} TCP, ${stats.udpOpened} UDP, ${stats.dns} DNS`;
    } else {
      ifaceVal.textContent = manifestHasNet ? "eth0 (booting)" : "Unavailable";
      totalsVal.textContent = "in 0 B, out 0 B";
      connsVal.textContent = "0 TCP, 0 DNS";
    }

    if (polyIn && polyOut) {
      const hist = Array.isArray(stats?.history) ? stats.history : [];
      let peak = 1024;
      for (const s of hist) {
        if (s.inBps > peak) peak = s.inBps;
        if (s.outBps > peak) peak = s.outBps;
      }
      polyIn.setAttribute("points", buildSparklinePoints(hist, "inBps", peak, 360, 44));
      polyOut.setAttribute("points", buildSparklinePoints(hist, "outBps", peak, 360, 44));
    }
  }

  function render(draft, snap, stats) {
    const route = buildRouteModel(draft, {
      pageOrigin: snap.pageOrigin,
      isOfficialOrigin: snap.isOfficialOrigin,
      manifestHasNet: snap.manifestHasNet,
      tailscaleStatus: snap.tailscaleStatus,
      tailscaleAuthUrl: snap.tailscaleAuthUrl,
      irohStatus: snap.irohStatus,
    });

    clearChildren(routeChainEl);
    route.hops.forEach((hop, idx) => {
      if (idx > 0) {
        routeChainEl.appendChild(d.h("span", "net-route-link", { attrs: { "aria-hidden": "true" } }));
      }
      const isHighlight = idx === 2 && route.hops.length === 4;
      routeChainEl.appendChild(d.h("span", `net-route-hop${isHighlight ? " is-active" : ""}`, hop));
    });

    clearChildren(routeSecondaryEl);
    if (route.secondary.length > 0) {
      for (const label of route.secondary) {
        routeSecondaryEl.appendChild(d.h("span", "mcp-guard-chip", label));
      }
      show(routeSecondaryEl, true);
    } else {
      show(routeSecondaryEl, false);
    }

    mirrorsVal.textContent = route.mirrorsText;
    renderTelemetry(stats, snap.manifestHasNet);

    clearChildren(transportsListEl);
    for (const tr of route.transports) {
      const dotCls = dotClassForState(tr.state);
      const btnCfg = d.btn("btn sm", tr.enabled ? "Configure" : "Set up", () => onSelectTab?.(tr.key));
      transportsListEl.appendChild(
        d.h(
          "div",
          "net-ov-tr-row",
          d.h(
            "div",
            "net-ov-tr-left",
            d.h("span", `p2p-status-dot ${dotCls}`, { attrs: { "aria-hidden": "true" } }),
            d.h("span", "net-ov-tr-name", tr.name),
            d.h("span", "net-ov-tr-detail", tr.detail)
          ),
          btnCfg
        )
      );
    }

    const history = Array.isArray(snap.blockedHistory) ? snap.blockedHistory : [];
    show(blockedPanel, history.length > 0);
    if (history.length > 0) {
      clearChildren(blockedListEl);
      for (const item of history.slice(0, 12)) {
        const countText = item.count > 1 ? `${item.count}x` : "1x";
        blockedListEl.appendChild(
          d.h(
            "div",
            "net-blocked-row",
            d.h("span", "cc-mono-pill", item.key),
            d.h("span", "cc-muted", countText)
          )
        );
      }
    }
  }

  return { el, render, renderTelemetry };
}
