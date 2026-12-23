// Visual Live Traffic Flow Diagram (Visitors -> Weighted Wires -> Blue/Green/Canary Pools)
// with Option A explicit "Sync from <liveTag>" on Stale standby and local Retry Sync.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  el,
  clearChildren,
  capitalizeWord,
  createCodeSyncPill,
  formatCodeSyncTooltip,
  isHealthyOnlineWebNode,
} from "./ui_helpers.js";

export function createTrafficFlowDiagram({
  doc,
  manager,
  inFlightActions,
  runExclusive,
  setNotice,
  onOpenAddNodeForPool,
}) {
  const trafficFlowEl = el(doc, "div", "cc-flow-diagram");
  let lastTrafficFlowFp = "";
  const pendingRebaseTags = new Map();

  function render(state, webNodes, pol, activeModeTab, isController, canManageTraffic = isController) {
    const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    const totalViewers = webNodes.reduce(
      (sum, n) => sum + (Number.isFinite(n.viewerCount) ? n.viewerCount : 0),
      0
    );

    const bySlot = { blue: [], green: [], canary: [] };
    const extraTags = [];
    for (const n of webNodes) {
      const slot = getEffectiveNodeVariant(n, state.routingPolicy);
      if (Object.hasOwn(bySlot, slot)) {
        bySlot[slot].push(n);
      } else if (slot) {
        bySlot[slot] = [n];
        extraTags.push(slot);
      } else {
        bySlot.blue.push(n);
      }
    }
    extraTags.sort();

    const tagCodeState = state.tagCodeState || {};
    const tagReleaseStatus = state.tagReleaseStatus || {};

    const lanes = [];
    if (activeModeTab === "manual-pin") {
      const pinnedId = pol.pinnedNodeId || webNodes[0]?.nodeId || "";
      const pinnedNode = webNodes.find((n) => n.nodeId === pinnedId) || webNodes[0] || null;
      const otherNodes = webNodes.filter((n) => !pinnedNode || n.nodeId !== pinnedNode.nodeId);
      const pinnedSlot = pinnedNode
        ? getEffectiveNodeVariant(pinnedNode, state.routingPolicy)
        : "blue";
      lanes.push({
        key: "pinned",
        tag: pinnedSlot,
        tone: pinnedSlot,
        title: pinnedNode ? pinnedNode.label || pinnedNode.nodeId : "Single Node",
        percent: pinnedNode && !pinnedNode.draining && !pinnedNode.offlineLocal ? 100 : 0,
        nodes: pinnedNode ? [pinnedNode] : [],
        isAccepting: Boolean(pinnedNode && !pinnedNode.draining && !pinnedNode.offlineLocal),
        badgeText:
          pinnedNode && !pinnedNode.draining && !pinnedNode.offlineLocal
            ? "Accepting traffic (100%)"
            : pinnedNode?.draining
              ? "Draining (0%)"
              : "Offline (0%)",
        quickAddPool: null,
        quickAddLabel: "",
      });
      if (otherNodes.length > 0) {
        lanes.push({
          key: "others",
          tag: null,
          tone: "muted",
          title: "Other Web Nodes",
          percent: 0,
          nodes: otherNodes,
          isAccepting: false,
          badgeText: "Standby (0%)",
          quickAddPool: null,
          quickAddLabel: "",
        });
      }
    } else if (activeModeTab === "ab-weighted") {
      const wBlue = Number(pol.weights?.blue) || 0;
      const wGreen = Number(pol.weights?.green) || 0;
      const wCanary = Number(pol.weights?.canary) || 0;
      const abSlots = [
        ["blue", wBlue, activeSlot === "blue" ? "live" : "standby"],
        ["green", wGreen, activeSlot === "green" ? "live" : "standby"],
      ];
      if (wCanary > 0 || bySlot.canary.length > 0) {
        abSlots.push(["canary", wCanary, null]);
      }
      for (const extraTag of extraTags) {
        abSlots.push([extraTag, Number(pol.weights?.[extraTag]) || 0, null]);
      }
      for (const [slotName, pct, addPool] of abSlots) {
        const list = bySlot[slotName] || [];
        const readyCount = list.filter((n) => !n.draining && !n.offlineLocal).length;
        const accepting = pct > 0 && readyCount > 0;
        lanes.push({
          key: slotName,
          tag: slotName,
          tone: slotName,
          title: capitalizeWord(slotName),
          percent: pct,
          nodes: list,
          isAccepting: accepting,
          badgeText: accepting
            ? `Accepting traffic (${pct}%)`
            : pct > 0
              ? `No ready nodes (${pct}%)`
              : "Standby (0%)",
          quickAddPool: addPool,
          quickAddLabel: addPool ? `+ Add to ${capitalizeWord(slotName)}` : "",
        });
      }
    } else {
      const activePoolReady = (bySlot[activeSlot] || []).filter((n) =>
        isHealthyOnlineWebNode(n)
      ).length;
      for (const [slotName, isPrimary] of [
        [activeSlot, true],
        [standbySlot, false],
      ]) {
        const list = bySlot[slotName] || [];
        const readyCount = list.filter((n) => isHealthyOnlineWebNode(n)).length;
        const slotSyncStatus = tagReleaseStatus[slotName]?.status || "";
        const slotSyncError = slotSyncStatus === "Error";
        const slotSyncing = slotSyncStatus === "Syncing...";
        const accepting = isPrimary && readyCount > 0;
        const isFallback = !isPrimary && activePoolReady === 0 && readyCount > 0;
        const pct = isPrimary ? (activePoolReady > 0 ? 100 : 0) : isFallback ? 100 : 0;
        const standbyReady = !isPrimary && !isFallback && readyCount > 0 && !slotSyncError && !slotSyncing;
        lanes.push({
          key: slotName,
          tag: slotName,
          tone: slotName,
          title: capitalizeWord(slotName),
          percent: pct,
          nodes: list,
          isAccepting: accepting,
          isFallback,
          standbyReady,
          badgeText: accepting
            ? "Accepting traffic (100%)"
            : isFallback
              ? "Accepting traffic (fallback)"
              : isPrimary
                ? "No ready nodes"
                : readyCount > 0 && slotSyncError
                  ? "Standby (0%) Sync error"
                  : readyCount > 0 && slotSyncing
                    ? "Standby (0%) Syncing..."
                    : standbyReady
                      ? "Standby (0%) Ready to switch"
                      : "Standby (0%)",
          quickAddPool: isPrimary ? "live" : "standby",
          quickAddLabel: isPrimary
            ? `+ Scale ${capitalizeWord(slotName)}`
            : `+ Stage in ${capitalizeWord(slotName)}`,
        });
      }
      if (bySlot.canary.length > 0) {
        lanes.push({
          key: "canary",
          tag: "canary",
          tone: "canary",
          title: "Canary",
          percent: 0,
          nodes: bySlot.canary,
          isAccepting: false,
          badgeText: "Standby (0%)",
          quickAddPool: null,
          quickAddLabel: "",
        });
      }
      for (const extraTag of extraTags) {
        lanes.push({
          key: extraTag,
          tag: extraTag,
          tone: "canary",
          title: capitalizeWord(extraTag),
          percent: 0,
          nodes: bySlot[extraTag] || [],
          isAccepting: false,
          badgeText: "Standby (0%)",
          quickAddPool: null,
          quickAddLabel: "",
        });
      }
    }

    const localEffectiveTag = state.activeCluster
      ? getEffectiveNodeVariant(
          {
            nodeId: state.activeCluster.nodeId,
            variant: state.activeCluster.variant || "blue",
          },
          state.routingPolicy
        )
      : "";

    const nowMs = Date.now();
    for (const [pTag, info] of Array.from(pendingRebaseTags.entries())) {
      const curRel = tagReleaseStatus[pTag] || null;
      const curCode = tagCodeState[pTag] || null;
      const landed =
        curRel?.status !== "Stale" ||
        (curCode &&
          ((curCode.rebaseEpoch || 0) !== info.rebaseEpoch ||
            (curCode.codeHash || "") !== info.codeHash));
      if (landed || nowMs - info.atMs > 15_000) {
        pendingRebaseTags.delete(pTag);
      }
    }

    const fp = JSON.stringify({
      activeModeTab,
      isController,
      canManageTraffic,
      activeRole: state.activeCluster?.role || "",
      localEffectiveTag,
      totalViewers,
      tagCodeState,
      tagReleaseStatus,
      lanes: lanes.map((l) => [
        l.key,
        l.tag || "",
        l.tone,
        l.title,
        l.percent,
        l.isAccepting,
        Boolean(l.isFallback),
        Boolean(l.standbyReady),
        l.badgeText,
        l.quickAddPool,
        l.tag ? inFlightActions.has(`code-sync:${l.tag}`) || pendingRebaseTags.has(l.tag) : false,
        l.tag ? inFlightActions.has(`code-sync-retry:${l.tag}`) : false,
        l.nodes.map((n) => [
          n.nodeId,
          n.label,
          n.viewerCount || 0,
          Boolean(n.draining),
          Boolean(n.offlineLocal),
        ]),
      ]),
    });
    if (fp === lastTrafficFlowFp) return;
    lastTrafficFlowFp = fp;

    clearChildren(trafficFlowEl);

    const sourceBox = el(doc, "div", "cc-flow-source");
    sourceBox.appendChild(el(doc, "span", "cc-flow-source-kicker", "Visitors"));
    sourceBox.appendChild(
      el(
        doc,
        "span",
        "cc-flow-source-count",
        `${totalViewers} ${totalViewers === 1 ? "viewer" : "viewers"}`
      )
    );
    sourceBox.appendChild(el(doc, "span", "cc-flow-source-sub", "Least-loaded per pool"));
    trafficFlowEl.appendChild(sourceBox);

    const lanesCol = el(doc, "div", "cc-flow-lanes");
    for (const lane of lanes) {
      const laneRow = el(doc, "div", "cc-flow-lane");
      const laneRelStatus = lane.tag ? tagReleaseStatus[lane.tag] || null : null;
      const laneCodeState = lane.tag ? tagCodeState[lane.tag] || null : null;

      const wire = el(
        doc,
        "div",
        `cc-flow-wire is-${lane.tone}${lane.isAccepting ? " is-live" : ""}`
      );
      wire.appendChild(el(doc, "span", "cc-flow-wire-line"));
      wire.appendChild(el(doc, "span", "cc-flow-pct", `${lane.percent}%`));
      wire.appendChild(el(doc, "span", "cc-flow-arrow", ">"));
      laneRow.appendChild(wire);

      const poolCard = el(
        doc,
        "div",
        `cc-flow-pool is-${lane.tone}${lane.isAccepting ? " is-accepting" : ""}${lane.isFallback ? " is-fallback" : ""}${lane.standbyReady ? " is-ready" : ""}`
      );
      if (lane.tag) {
        poolCard.dataset.tag = lane.tag;
      }
      const poolTop = el(doc, "div", "cc-flow-pool-top");
      const poolTitleGroup = el(doc, "div", "cc-flow-pool-title-group");
      poolTitleGroup.appendChild(el(doc, "span", "cc-flow-pool-name", lane.title));
      const showLaneSyncPill =
        laneRelStatus && !(lane.isAccepting && laneRelStatus.status === "Live");
      if (showLaneSyncPill) {
        const syncPill = createCodeSyncPill(doc, laneRelStatus, laneCodeState);
        if (syncPill) poolTitleGroup.appendChild(syncPill);
      }
      const badge = el(
        doc,
        "span",
        `cc-flow-status${lane.isAccepting ? " is-accepting" : lane.isFallback ? " is-fallback" : lane.standbyReady ? " is-ready" : ""}`
      );
      if (!showLaneSyncPill && laneRelStatus) {
        const liveTip = formatCodeSyncTooltip(laneCodeState, laneRelStatus);
        if (liveTip) badge.title = liveTip;
      }
      if (lane.isAccepting || lane.isFallback) {
        const dot = el(doc, "span", "cc-traffic-dot");
        dot.setAttribute("aria-hidden", "true");
        badge.appendChild(dot);
      }
      badge.appendChild(el(doc, "span", "", lane.badgeText));
      poolTitleGroup.appendChild(badge);
      poolTop.appendChild(poolTitleGroup);

      const poolActions = el(doc, "div", "cc-flow-pool-actions");
      const canRebaseStale =
        laneRelStatus?.status === "Stale" &&
        laneRelStatus?.action?.kind === "sync-from" &&
        laneRelStatus.action.sourceTag;
      const canRebaseRemoteError =
        laneRelStatus?.status === "Error" &&
        lane.tag &&
        lane.tag !== activeSlot &&
        lane.tag !== localEffectiveTag &&
        Boolean(tagCodeState[activeSlot]?.codeHash);
      if (canManageTraffic && lane.tag && (canRebaseStale || canRebaseRemoteError)) {
        const sourceTag = canRebaseStale ? laneRelStatus.action.sourceTag : activeSlot;
        const btnSyncFrom = el(
          doc,
          "button",
          "btn xs cc-sync-from-btn",
          (canRebaseStale && laneRelStatus.action.label) || `Sync from ${sourceTag}`
        );
        btnSyncFrom.type = "button";
        btnSyncFrom.dataset.targetTag = lane.tag;
        btnSyncFrom.dataset.sourceTag = sourceTag;
        btnSyncFrom.disabled =
          inFlightActions.has(`code-sync:${lane.tag}`) ||
          pendingRebaseTags.has(lane.tag) ||
          laneRelStatus?.status === "Syncing...";
        btnSyncFrom.addEventListener("click", () => {
          setNotice("");
          void runExclusive(`code-sync:${lane.tag}`, async () => {
            try {
              await manager.syncTagFrom(lane.tag, sourceTag);
              pendingRebaseTags.set(lane.tag, {
                rebaseEpoch: laneCodeState?.rebaseEpoch || 0,
                codeHash: laneCodeState?.codeHash || "",
                atMs: Date.now(),
              });
              setNotice(`Syncing ${lane.tag} from ${sourceTag}`);
            } catch (err) {
              pendingRebaseTags.delete(lane.tag);
              setNotice(err?.message || "Failed to sync tag", true);
            }
          });
        });
        poolActions.appendChild(btnSyncFrom);
      }

      if (
        lane.tag &&
        state.activeCluster?.role !== "db" &&
        lane.tag === localEffectiveTag &&
        laneRelStatus?.status === "Error" &&
        typeof manager.retryTagCodeSync === "function"
      ) {
        const btnRetry = el(doc, "button", "btn xs cc-sync-retry-btn", "Retry Sync");
        btnRetry.type = "button";
        btnRetry.disabled = inFlightActions.has(`code-sync-retry:${lane.tag}`);
        btnRetry.addEventListener("click", () => {
          setNotice("");
          void runExclusive(`code-sync-retry:${lane.tag}`, async () => {
            try {
              await manager.retryTagCodeSync();
              setNotice(`Retrying code sync for ${lane.tag}`);
            } catch (err) {
              setNotice(err?.message || "Failed to retry code sync", true);
            }
          });
        });
        poolActions.appendChild(btnRetry);
      }

      if (isController && lane.quickAddPool) {
        const btnQuick = el(doc, "button", "btn xs cc-flow-add-btn", lane.quickAddLabel);
        btnQuick.type = "button";
        btnQuick.addEventListener("click", () => onOpenAddNodeForPool?.(lane.quickAddPool));
        poolActions.appendChild(btnQuick);
      }

      if (poolActions.children.length > 0) {
        poolTop.appendChild(poolActions);
      }
      poolCard.appendChild(poolTop);

      const chipsRow = el(doc, "div", "cc-flow-chips");
      const readyNodes = lane.nodes.filter((n) => !n.draining && !n.offlineLocal);
      if (lane.nodes.length === 0) {
        chipsRow.appendChild(el(doc, "span", "cc-muted", "No nodes yet"));
      } else {
        for (const n of lane.nodes) {
          const chip = el(
            doc,
            "span",
            `cc-flow-node-chip${n.draining ? " is-draining" : ""}${n.offlineLocal ? " is-offline" : ""}`
          );
          chip.appendChild(el(doc, "span", "", n.label || n.nodeId.slice(0, 8)));
          const vc = Number.isFinite(n.viewerCount) ? n.viewerCount : 0;
          if (n.draining) {
            chip.appendChild(el(doc, "span", "cc-flow-chip-sub", "draining"));
          } else if (n.offlineLocal) {
            chip.appendChild(el(doc, "span", "cc-flow-chip-sub", "offline"));
          } else {
            chip.appendChild(el(doc, "span", "cc-flow-chip-sub", String(vc)));
          }
          chipsRow.appendChild(chip);
        }
        if (lane.isAccepting && readyNodes.length >= 2) {
          chipsRow.appendChild(
            el(doc, "span", "cc-flow-balanced-note", `Balanced across ${readyNodes.length} nodes`)
          );
        }
      }
      poolCard.appendChild(chipsRow);
      laneRow.appendChild(poolCard);
      lanesCol.appendChild(laneRow);
    }

    trafficFlowEl.appendChild(lanesCol);
  }

  function destroy() {
    pendingRebaseTags.clear();
  }

  return {
    el: trafficFlowEl,
    render,
    destroy,
  };
}
