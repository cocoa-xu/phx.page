// Visual Live Traffic Flow Diagram with smooth SVG Bezier curves connecting
// Visitors -> Weighted Pool Lanes (Blue/Green/Canary), floating percentage pills,
// explicit "Sync from <liveTag>" on Stale standby, and local Retry Sync.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  clearChildren, capitalizeWord, createCodeSyncPill,
  formatCodeSyncTooltip, isHealthyOnlineWebNode,
} from "./ui_helpers.js";
import {
  createDom, getSlotPair, plural, sumViewers, makeAct, createRetrySyncBtn,
} from "./console_onboarding.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const FLOW_SVG_W = 88;
const TONE_STROKES = Object.freeze({
  blue: "#52a8ff",
  green: "#45d483",
  canary: "#f5a524",
  fallback: "#f5a524",
  muted: "rgba(255, 255, 255, 0.18)",
});

const makeLane = (fields) => ({
  tag: null, percent: 0, nodes: [], isAccepting: false, isFallback: false,
  standbyReady: false, isStale: false, badgeText: "Standby, 0% traffic", quickAddPool: null, quickAddLabel: "",
  ...fields,
});

function svgEl(doc, tag, attrs = {}) {
  if (!doc || typeof doc.createElementNS !== "function") return null;
  const node = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

export function createTrafficFlowDiagram({
  doc, manager, inFlightActions, runExclusive, setNotice, onOpenAddNodeForPool,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  const trafficFlowEl = d.h("div", "cc-flow-diagram");
  let lastTrafficFlowFp = "";
  let resizeObs = null;
  let rafId = null;
  const pendingRebaseTags = new Map();

  function clearObservers() {
    if (resizeObs) { try { resizeObs.disconnect(); } catch {} resizeObs = null; }
    if (rafId !== null && typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  function buildLanes(state, webNodes, pol, activeModeTab, tagReleaseStatus) {
    const [activeSlot, standbySlot] = getSlotPair(pol);
    const bySlot = { blue: [], green: [], canary: [] };
    const extraTags = [];
    for (const n of webNodes) {
      const slot = getEffectiveNodeVariant(n, state.routingPolicy);
      if (Object.hasOwn(bySlot, slot)) bySlot[slot].push(n);
      else if (slot) { bySlot[slot] = [n]; extraTags.push(slot); }
      else bySlot.blue.push(n);
    }
    extraTags.sort();

    if (activeModeTab === "manual-pin") {
      const pinned = webNodes.find((n) => n.nodeId === (pol.pinnedNodeId || webNodes[0]?.nodeId)) || webNodes[0] || null;
      const others = webNodes.filter((n) => !pinned || n.nodeId !== pinned.nodeId);
      const pinnedSlot = pinned ? getEffectiveNodeVariant(pinned, state.routingPolicy) : "blue";
      const accepting = Boolean(pinned && !pinned.draining && !pinned.offlineLocal);
      const lanes = [makeLane({
        key: "pinned", tag: pinnedSlot, tone: pinnedSlot,
        title: pinned ? pinned.label || pinned.nodeId : "Single Node",
        percent: accepting ? 100 : 0, nodes: pinned ? [pinned] : [], isAccepting: accepting,
        badgeText: accepting ? "Pinned, 100% traffic" : pinned?.draining ? "Draining, 0% traffic" : "Offline, 0% traffic",
      })];
      if (others.length > 0) lanes.push(makeLane({ key: "others", tone: "muted", title: "Other Web Nodes", nodes: others }));
      return lanes;
    }

    if (activeModeTab === "ab-weighted") {
      const wCanary = Number(pol.weights?.canary) || 0;
      const abSlots = [
        ["blue", Number(pol.weights?.blue) || 0, activeSlot === "blue" ? "live" : "standby"],
        ["green", Number(pol.weights?.green) || 0, activeSlot === "green" ? "live" : "standby"],
        ...(wCanary > 0 || bySlot.canary.length > 0 ? [["canary", wCanary, null]] : []),
        ...extraTags.map((t) => [t, Number(pol.weights?.[t]) || 0, null]),
      ];
      return abSlots.map(([slotName, pct, addPool]) => {
        const list = bySlot[slotName] || [];
        const accepting = pct > 0 && list.some((n) => !n.draining && !n.offlineLocal);
        return makeLane({
          key: slotName, tag: slotName, tone: slotName, title: capitalizeWord(slotName),
          percent: pct, nodes: list, isAccepting: accepting,
          badgeText: accepting ? `Live, ${pct}% traffic` : pct > 0 ? `No ready nodes, ${pct}% traffic` : "Standby, 0% traffic",
          quickAddPool: addPool, quickAddLabel: addPool ? `+ Add to ${capitalizeWord(slotName)}` : "",
        });
      });
    }

    const activePoolReady = (bySlot[activeSlot] || []).filter(isHealthyOnlineWebNode).length;
    const lanes = [[activeSlot, true], [standbySlot, false]].map(([slotName, isPrimary]) => {
      const list = bySlot[slotName] || [];
      const readyCount = list.filter(isHealthyOnlineWebNode).length;
      const syncSt = tagReleaseStatus[slotName]?.status || "";
      const accepting = isPrimary && readyCount > 0;
      const isFallback = !isPrimary && activePoolReady === 0 && readyCount > 0;
      const isStale = !isPrimary && !isFallback && readyCount > 0 && syncSt === "Stale";
      const standbyReady = !isPrimary && !isFallback && readyCount > 0 && syncSt !== "Error" && syncSt !== "Syncing..." && syncSt !== "Stale";
      const badgeText = accepting
        ? "Live, 100% traffic"
        : isFallback
          ? "Fallback, 100% traffic"
          : isPrimary
            ? "No ready nodes, 0% traffic"
            : readyCount > 0 && syncSt === "Error"
              ? "Standby, 0% traffic (Sync error)"
              : readyCount > 0 && syncSt === "Syncing..."
                ? "Standby, 0% traffic (Syncing...)"
                : isStale
                  ? "Standby, 0% traffic (Outdated)"
                  : standbyReady ? "Standby, 0% traffic (Ready to switch)" : "Standby, 0% traffic";
      return makeLane({
        key: slotName, tag: slotName, tone: slotName, title: capitalizeWord(slotName),
        percent: isPrimary ? (activePoolReady > 0 ? 100 : 0) : isFallback ? 100 : 0,
        nodes: list, isAccepting: accepting, isFallback, standbyReady, isStale, badgeText,
        quickAddPool: isPrimary ? "live" : "standby",
        quickAddLabel: `${isPrimary ? "+ Scale" : "+ Stage in"} ${capitalizeWord(slotName)}`,
      });
    });

    for (const tag of [...(bySlot.canary.length > 0 ? ["canary"] : []), ...extraTags]) {
      lanes.push(makeLane({ key: tag, tag, tone: "canary", title: capitalizeWord(tag), nodes: bySlot[tag] || [] }));
    }
    return lanes;
  }

  function drawBezierConnectors(svgCol, sourceCard, poolCards, lanes, pillEls) {
    if (!svgCol || typeof doc.createElementNS !== "function") return;
    const oldSvg = svgCol.querySelector?.("svg.cc-flow-svg");
    if (oldSvg) { try { oldSvg.remove(); } catch {} }

    const colRect = typeof svgCol.getBoundingClientRect === "function" ? svgCol.getBoundingClientRect() : null;
    const w = colRect && colRect.width > 10 ? Math.round(colRect.width) : FLOW_SVG_W;
    const fallbackH = Math.max(96, lanes.length * 76);
    const h = colRect && colRect.height > 10 ? Math.round(colRect.height) : fallbackH;

    let y0 = h / 2;
    if (colRect && colRect.height > 10 && typeof sourceCard?.getBoundingClientRect === "function") {
      const sr = sourceCard.getBoundingClientRect();
      if (sr.height > 0) y0 = sr.top - colRect.top + sr.height / 2;
    }

    const svg = svgEl(doc, "svg", {
      class: "cc-flow-svg",
      viewBox: `0 0 ${w} ${h}`,
      width: w,
      height: h,
      "aria-hidden": "true",
    });
    if (!svg) return;

    const xEnd = w - 6;
    const cx1 = Math.round(w * 0.48);
    const cx2 = Math.round(w * 0.52);

    // Draw inactive paths first so active colored curves always render crisply on top
    const ordered = lanes
      .map((lane, idx) => ({ lane, idx, live: Boolean(lane.isAccepting || lane.isFallback) }))
      .sort((a, b) => Number(a.live) - Number(b.live));

    for (const { lane, idx, live } of ordered) {
      let y1 = ((idx + 0.5) / Math.max(1, lanes.length)) * h;
      const card = poolCards[idx];
      if (colRect && colRect.height > 10 && typeof card?.getBoundingClientRect === "function") {
        const cr = card.getBoundingClientRect();
        if (cr.height > 0) y1 = cr.top - colRect.top + cr.height / 2;
      }
      const dPath = `M 2 ${y0.toFixed(1)} C ${cx1} ${y0.toFixed(1)}, ${cx2} ${y1.toFixed(1)}, ${xEnd} ${y1.toFixed(1)}`;
      const stroke = live
        ? (lane.isFallback ? TONE_STROKES.fallback : TONE_STROKES[lane.tone] || TONE_STROKES.blue)
        : TONE_STROKES.muted;

      if (live) {
        svg.appendChild(svgEl(doc, "path", {
          d: dPath, fill: "none", stroke, "stroke-width": "6", "stroke-linecap": "round", opacity: "0.14",
        }));
      }
      svg.appendChild(svgEl(doc, "path", {
        d: dPath,
        fill: "none",
        stroke,
        "stroke-width": live ? "2" : "1.4",
        "stroke-linecap": "round",
        ...(live ? {} : { "stroke-dasharray": "4 4" }),
      }));
      if (live) {
        svg.appendChild(svgEl(doc, "path", {
          d: dPath,
          fill: "none",
          stroke: "#ffffff",
          "stroke-width": "1.6",
          "stroke-linecap": "round",
          "stroke-dasharray": "4 18",
          opacity: "0.55",
          class: "cc-flow-pulse",
        }));
      }
      const ay = y1.toFixed(1);
      svg.appendChild(svgEl(doc, "polygon", {
        points: `${xEnd - 1},${(y1 - 3.6).toFixed(1)} ${w - 1},${ay} ${xEnd - 1},${(y1 + 3.6).toFixed(1)}`,
        fill: stroke,
        opacity: live ? "1" : "0.55",
      }));

      // Position floating percentage pill squarely along the curve near the pool side
      const pill = pillEls[idx];
      if (pill) {
        // Cubic Bezier at t = 0.62 sits gracefully clear of the branching origin
        const t = 0.62;
        const mt = 1 - t;
        const py = (mt * mt * mt * y0) + (3 * mt * mt * t * y0) + (3 * mt * t * t * y1) + (t * t * t * y1);
        pill.style.top = `${Math.round(py)}px`;
        pill.style.left = `${Math.round(w * 0.54)}px`;
      }
    }

    // Source hub anchor dot
    const anyLive = ordered.some((o) => o.live);
    svg.appendChild(svgEl(doc, "circle", {
      cx: "3", cy: y0.toFixed(1), r: "3",
      fill: anyLive ? "#8ee6b4" : "rgba(255, 255, 255, 0.35)",
    }));
    svgCol.insertBefore ? svgCol.insertBefore(svg, svgCol.firstChild) : svgCol.appendChild(svg);
  }

  function render(state, webNodes, pol, activeModeTab, isController, canManageTraffic = isController) {
    const [activeSlot] = getSlotPair(pol);
    const totalViewers = sumViewers(webNodes);
    const tagCodeState = state.tagCodeState || {};
    const tagReleaseStatus = state.tagReleaseStatus || {};
    const lanes = buildLanes(state, webNodes, pol, activeModeTab, tagReleaseStatus);

    const localEffectiveTag = state.activeCluster
      ? getEffectiveNodeVariant({ nodeId: state.activeCluster.nodeId, variant: state.activeCluster.variant || "blue" }, state.routingPolicy)
      : "";

    const nowMs = Date.now();
    for (const [pTag, info] of Array.from(pendingRebaseTags.entries())) {
      const curCode = tagCodeState[pTag];
      const landed =
        tagReleaseStatus[pTag]?.status !== "Stale" ||
        (curCode && ((curCode.rebaseEpoch || 0) !== info.rebaseEpoch || (curCode.codeHash || "") !== info.codeHash));
      if (landed || nowMs - info.atMs > 15_000) pendingRebaseTags.delete(pTag);
    }

    const fp = JSON.stringify({
      activeModeTab, isController, canManageTraffic,
      activeRole: state.activeCluster?.role || "", localEffectiveTag, totalViewers,
      tagCodeState, tagReleaseStatus,
      lanes: lanes.map((l) => [
        l.key, l.tag || "", l.tone, l.title, l.percent, l.isAccepting, l.isFallback,
        l.standbyReady, l.isStale, l.badgeText, l.quickAddPool,
        Boolean(l.tag && (inFlightActions.has(`code-sync:${l.tag}`) || pendingRebaseTags.has(l.tag))),
        Boolean(l.tag && inFlightActions.has(`code-sync-retry:${l.tag}`)),
        l.nodes.map((n) => [n.nodeId, n.label, n.viewerCount || 0, Boolean(n.draining), Boolean(n.offlineLocal)]),
      ]),
    });
    if (fp === lastTrafficFlowFp) return;
    lastTrafficFlowFp = fp;

    clearObservers();
    clearChildren(trafficFlowEl);

    const sourceCard = d.h(
      "div",
      "cc-flow-source",
      d.h("span", "cc-flow-source-kicker", "Visitors"),
      d.h("strong", "cc-flow-source-count", plural(totalViewers, "viewer")),
      d.h("span", "cc-flow-source-sub", activeModeTab === "manual-pin" ? "Pinned to 1 node" : "Least-loaded per pool")
    );
    const sourceCol = d.h("div", "cc-flow-source-col", sourceCard);
    const svgCol = d.h("div", "cc-flow-svg-col");
    const lanesCol = d.h("div", "cc-flow-lanes");
    const poolCards = [];
    const pillEls = [];

    for (const lane of lanes) {
      const laneRel = lane.tag ? tagReleaseStatus[lane.tag] || null : null;
      const laneCode = lane.tag ? tagCodeState[lane.tag] || null : null;
      const showLaneSyncPill = laneRel && !(lane.isAccepting && laneRel.status === "Live");
      const statusTone = lane.isAccepting
        ? " is-accepting"
        : lane.isFallback
          ? " is-fallback"
          : lane.isStale
            ? " is-stale"
            : lane.standbyReady ? " is-ready" : "";
      const liveTip = !showLaneSyncPill && laneRel ? formatCodeSyncTooltip(laneCode, laneRel) : "";

      const badge = d.h(
        "span",
        `cc-flow-status${statusTone}`,
        liveTip ? { title: liveTip } : null,
        (lane.isAccepting || lane.isFallback) && d.h("span", "cc-traffic-dot", { attrs: { "aria-hidden": "true" } }),
        d.h("span", "", lane.badgeText)
      );

      const canRebaseStale = laneRel?.status === "Stale" && laneRel?.action?.kind === "sync-from" && laneRel.action.sourceTag;
      const canRebaseRemoteErr =
        laneRel?.status === "Error" && lane.tag && lane.tag !== activeSlot &&
        lane.tag !== localEffectiveTag && Boolean(tagCodeState[activeSlot]?.codeHash);

      const actionItems = [];
      if (canManageTraffic && lane.tag && (canRebaseStale || canRebaseRemoteErr)) {
        const sourceTag = canRebaseStale ? laneRel.action.sourceTag : activeSlot;
        actionItems.push(d.btn(
          "btn xs cc-sync-from-btn",
          (canRebaseStale && laneRel.action.label) || `Sync from ${sourceTag}`,
          () => act(`code-sync:${lane.tag}`, async () => {
            await manager.syncTagFrom(lane.tag, sourceTag);
            pendingRebaseTags.set(lane.tag, { rebaseEpoch: laneCode?.rebaseEpoch || 0, codeHash: laneCode?.codeHash || "", atMs: Date.now() });
          }, `Syncing ${lane.tag} from ${sourceTag}`, "Failed to sync tag", () => pendingRebaseTags.delete(lane.tag)),
          {
            data: { targetTag: lane.tag, sourceTag },
            disabled: inFlightActions.has(`code-sync:${lane.tag}`) || pendingRebaseTags.has(lane.tag) || laneRel?.status === "Syncing...",
          }
        ));
      }

      if (
        lane.tag && state.activeCluster?.role !== "db" &&
        lane.tag === localEffectiveTag && laneRel?.status === "Error" &&
        typeof manager.retryTagCodeSync === "function"
      ) {
        actionItems.push(createRetrySyncBtn(d, { cls: "btn xs", slot: lane.tag, inFlightActions, manager, act }));
      }
      if (isController && lane.quickAddPool) {
        actionItems.push(d.btn("btn xs cc-flow-add-btn", lane.quickAddLabel, () => onOpenAddNodeForPool?.(lane.quickAddPool)));
      }

      const readyNodes = lane.nodes.filter((n) => !n.draining && !n.offlineLocal);
      const chipsRow = d.h(
        "div",
        "cc-flow-chips",
        lane.nodes.length === 0
          ? d.h("span", "cc-muted", "No nodes yet")
          : [
              ...lane.nodes.map((n) => {
                const sub = n.draining ? "draining" : n.offlineLocal ? "offline" : String(Number.isFinite(n.viewerCount) ? n.viewerCount : 0);
                return d.h(
                  "span",
                  `cc-flow-node-chip${n.draining ? " is-draining" : ""}${n.offlineLocal ? " is-offline" : ""}`,
                  d.h("span", "", n.label || n.nodeId.slice(0, 8)),
                  d.h("span", "cc-flow-chip-sub", sub)
                );
              }),
              lane.isAccepting && readyNodes.length >= 2 &&
                d.h("span", "cc-flow-balanced-note", `Balanced across ${readyNodes.length} nodes`),
            ]
      );

      const pillTone = lane.isAccepting ? ` is-live is-${lane.tone}` : lane.isFallback ? " is-live is-fallback" : "";
      const pctPill = d.h("span", `cc-flow-pct-pill${pillTone}`, `${lane.percent}%`);
      pillEls.push(pctPill);
      svgCol.appendChild(pctPill);

      const poolCard = d.h(
        "div",
        `cc-flow-pool is-${lane.tone}${lane.isAccepting ? " is-accepting" : ""}${lane.isFallback ? " is-fallback" : ""}${lane.isStale ? " is-stale" : ""}${lane.standbyReady ? " is-ready" : ""}`,
        lane.tag ? { data: { tag: lane.tag } } : null,
        d.h(
          "div",
          "cc-flow-pool-top",
          d.h(
            "div",
            "cc-flow-pool-title-group",
            d.h("span", "cc-flow-pool-name", lane.title),
            showLaneSyncPill && createCodeSyncPill(doc, laneRel, laneCode),
            badge
          ),
          actionItems.length > 0 && d.h("div", "cc-flow-pool-actions", ...actionItems)
        ),
        chipsRow
      );
      poolCards.push(poolCard);
      lanesCol.appendChild(poolCard);
    }

    d.append(trafficFlowEl, sourceCol, svgCol, lanesCol);
    const redraw = () => drawBezierConnectors(svgCol, sourceCard, poolCards, lanes, pillEls);
    redraw();
    if (typeof requestAnimationFrame === "function") {
      rafId = requestAnimationFrame(() => { rafId = null; redraw(); });
    }
    const RO = doc.defaultView?.ResizeObserver || (typeof ResizeObserver !== "undefined" ? ResizeObserver : null);
    if (RO && typeof svgCol.getBoundingClientRect === "function") {
      try {
        resizeObs = new RO(() => redraw());
        resizeObs.observe(trafficFlowEl);
        resizeObs.observe(lanesCol);
      } catch {}
    }
  }

  return {
    el: trafficFlowEl,
    render,
    destroy() {
      clearObservers();
      pendingRebaseTags.clear();
    },
  };
}
