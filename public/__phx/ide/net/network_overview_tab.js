// ============================================================================
// Network Settings Overview Tab (Traffic Breakdown & Plain-English Routing)
// ============================================================================
// Shows combined VM traffic (eth0 + Browser fetch for apt/hex) with a live
// sparkline, a crystal-clear "Where Traffic Goes" table, active transport
// shortcuts, and blocked hosts. Safe DOM only, zero raw HTML.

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
  // ---- Panel 1 (Traffic) ----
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
    sparkSvg.setAttribute("viewBox", "0 0 360 40");
    sparkSvg.setAttribute("preserveAspectRatio", "none");
    sparkSvg.setAttribute("class", "net-sparkline-svg");
    sparkSvg.setAttribute("aria-hidden", "true");

    const midLine = doc.createElementNS(SVG_NS, "line");
    midLine.setAttribute("x1", "0");
    midLine.setAttribute("y1", "20");
    midLine.setAttribute("x2", "360");
    midLine.setAttribute("y2", "20");
    midLine.setAttribute("class", "net-spark-grid");

    polyOut = doc.createElementNS(SVG_NS, "polyline");
    polyOut.setAttribute("class", "net-spark-line is-out");
    polyOut.setAttribute("points", "0,38 360,38");

    polyIn = doc.createElementNS(SVG_NS, "polyline");
    polyIn.setAttribute("class", "net-spark-line is-in");
    polyIn.setAttribute("points", "0,38 360,38");

    sparkSvg.appendChild(midLine);
    sparkSvg.appendChild(polyOut);
    sparkSvg.appendChild(polyIn);
  }
  const sparkWrap = d.h("div", "net-sparkline-wrap", sparkSvg);

  const pkgMirrorsTip = "Debian apt and Hex.pm packages are fetched directly by your browser (no relay needed).";
  const pkgMirrorsLabel = d.h("span", "net-kv-k net-tip-label phx-tip phx-tip-left", {
    tabIndex: 0,
    attrs: { "data-phx-tip": pkgMirrorsTip },
    text: "Package mirrors",
  });
  const totalVal = d.h("span", "net-kv-v", "in 0 B, out 0 B");
  const ethVal = d.h("span", "net-kv-v", "eth0 up | in 0 B, out 0 B");
  const pkgVal = d.h("span", "net-kv-v", "in 0 B, out 0 B");
  const trafficGrid = d.h(
    "div",
    "net-kv-grid",
    d.h("div", "net-kv-row", d.h("span", "net-kv-k", "Total since boot"), totalVal),
    d.h("div", "net-kv-row", d.h("span", "net-kv-k", "VM network (eth0)"), ethVal),
    d.h("div", "net-kv-row", pkgMirrorsLabel, pkgVal)
  );

  const trafficPanel = d.panel("Traffic", {
    children: [rateRow, sparkWrap, trafficGrid],
  });

  // ---- Panel 2 (Where Traffic Goes) ----
  const routeChainEl = d.h("div", "net-route-chain");
  const rulesGridEl = d.h("div", "net-kv-grid");
  const routingPanel = d.panel("Where Traffic Goes", {
    children: [routeChainEl, rulesGridEl],
  });

  // ---- Panel 3 (Transports) ----
  const transportsListEl = d.h("div", "net-ov-transports");
  const transportsPanel = d.panel("Transports", {
    children: [transportsListEl],
  });

  // ---- Panel 4 (Recent Blocked Connections) ----
  const blockedListEl = d.h("div", "net-blocked-list");
  const btnClearBlocked = d.btn("btn sm", "Clear", () => onClearBlocked?.());
  const blockedPanel = d.panel("Recent Blocked Connections", {
    right: btnClearBlocked,
    children: [blockedListEl],
  });
  blockedPanel.classList.add("hidden");

  const el = d.h("div", "net-tab-pane", trafficPanel, routingPanel, transportsPanel, blockedPanel);

  function renderTelemetry(stats, manifestHasNet) {
    inRateVal.textContent = formatRate(stats?.inBps || 0);
    outRateVal.textContent = formatRate(stats?.outBps || 0);

    if (stats?.hasStats) {
      totalVal.textContent = `in ${formatBytes(stats.totalInBytes)}, out ${formatBytes(stats.totalOutBytes)}`;
      const ethPrefix = stats.ifaceUp ? "up" : manifestHasNet ? "booting" : "off";
      const connSuffix = stats.tcpOpened > 0 || stats.dns > 0 ? ` (${stats.tcpOpened} TCP, ${stats.dns} DNS)` : "";
      ethVal.textContent = `${ethPrefix} | in ${formatBytes(stats.ethInBytes)}, out ${formatBytes(stats.ethOutBytes)}${connSuffix}`;
      const reqSuffix = stats.pkgRequests > 0 ? ` (${stats.pkgRequests} req)` : "";
      pkgVal.textContent = `in ${formatBytes(stats.pkgInBytes)}, out ${formatBytes(stats.pkgOutBytes)}${reqSuffix}`;
    } else {
      totalVal.textContent = "in 0 B, out 0 B";
      ethVal.textContent = manifestHasNet ? "booting | in 0 B, out 0 B" : "unavailable";
      pkgVal.textContent = "in 0 B, out 0 B";
    }

    if (polyIn && polyOut) {
      const hist = Array.isArray(stats?.history) ? stats.history : [];
      let peak = 1024;
      for (const s of hist) {
        if (s.inBps > peak) peak = s.inBps;
        if (s.outBps > peak) peak = s.outBps;
      }
      polyIn.setAttribute("points", buildSparklinePoints(hist, "inBps", peak, 360, 40));
      polyOut.setAttribute("points", buildSparklinePoints(hist, "outBps", peak, 360, 40));
    }
  }

  function render(draft, snap, stats) {
    const route = buildRouteModel(draft, {
      pageOrigin: snap.pageOrigin,
      isOfficialOrigin: snap.isOfficialOrigin,
      manifestHasNet: snap.manifestHasNet,
      isSandboxLocked: Boolean(snap.isPrivateNetLocked),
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

    clearChildren(rulesGridEl);
    for (const rule of route.routingRules) {
      const kNode = rule.tip
        ? d.h("span", "net-kv-k net-tip-label phx-tip phx-tip-left", {
            tabIndex: 0,
            attrs: { "data-phx-tip": rule.tip },
            text: rule.target,
          })
        : d.h("span", "net-kv-k", rule.target);
      rulesGridEl.appendChild(
        d.h(
          "div",
          "net-kv-row",
          kNode,
          d.h("span", `net-kv-v is-${rule.tone}`, rule.via)
        )
      );
    }

    renderTelemetry(stats, snap.manifestHasNet);

    clearChildren(transportsListEl);
    for (const tr of route.transports) {
      const dotCls = dotClassForState(tr.state);
      const btnLabel = tr.locked ? "Info" : tr.enabled ? "Configure" : "Set up";
      const btnCfg = d.btn("btn sm", btnLabel, () => onSelectTab?.(tr.key));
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
