// Visual Live Traffic Flow Diagram (Visitors -> Weighted Wires -> Blue/Green/Canary Pools)
// with Option A explicit "Sync from <liveTag>" on Stale standby and local Retry Sync.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  clearChildren, capitalizeWord, createCodeSyncPill,
  formatCodeSyncTooltip, isHealthyOnlineWebNode,
} from "./ui_helpers.js";
import {
  createDom, getSlotPair, plural, sumViewers, makeAct, createRetrySyncBtn,
} from "./console_onboarding.js";

const makeLane = (fields) => ({
  tag: null, percent: 0, nodes: [], isAccepting: false, isFallback: false,
  standbyReady: false, isStale: false, badgeText: "Standby, 0% traffic", quickAddPool: null, quickAddLabel: "",
  ...fields,
});

export function createTrafficFlowDiagram({
  doc, manager, inFlightActions, runExclusive, setNotice, onOpenAddNodeForPool,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  const trafficFlowEl = d.h("div", "cc-flow-diagram");
  let lastTrafficFlowFp = "";
  const pendingRebaseTags = new Map();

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

    clearChildren(trafficFlowEl);
    const lanesCol = d.h("div", "cc-flow-lanes");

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

      lanesCol.appendChild(d.h(
        "div",
        "cc-flow-lane",
        d.h(
          "div",
          `cc-flow-wire is-${lane.tone}${lane.isAccepting ? " is-live" : ""}`,
          d.h("span", "cc-flow-wire-line"),
          d.h("span", "cc-flow-pct", `${lane.percent}%`),
          d.h("span", "cc-flow-arrow", ">")
        ),
        d.h(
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
        )
      ));
    }

    d.append(
      trafficFlowEl,
      d.h(
        "div",
        "cc-flow-source",
        d.h("span", "cc-flow-source-kicker", "Visitors"),
        d.h("span", "cc-flow-source-count", plural(totalViewers, "viewer")),
        d.h("span", "cc-flow-source-sub", "Least-loaded per pool")
      ),
      lanesCol
    );
  }

  return { el: trafficFlowEl, render, destroy: () => pendingRebaseTags.clear() };
}
