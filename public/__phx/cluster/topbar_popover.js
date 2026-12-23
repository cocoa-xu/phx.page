// Cluster topbar hover overview popover showing current tab traffic share,
// active routing policy, sync status, and 1-click "Sync from <tag>" when stale.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  clearChildren, capitalizeWord, getDisplayNodes, isHealthyOnlineWebNode,
} from "./ui_helpers.js";
import { createDom, isWebRole, getSlotPair, show } from "./console_onboarding.js";

function summarizePolicy(pol, webNodes) {
  const mode = pol?.mode || "blue-green";
  if (mode === "manual-pin") {
    const pinned = webNodes.find((n) => n.nodeId === pol?.pinnedNodeId) || webNodes[0];
    return pinned ? `Pinned to ${pinned.label || pinned.nodeId.slice(0, 8)}` : "Pinned (no node)";
  }
  if (mode === "ab-weighted") {
    const parts = [];
    for (const slot of ["blue", "green", "canary"]) {
      const pct = Number(pol?.weights?.[slot]) || 0;
      if (pct > 0) parts.push(`${capitalizeWord(slot)} ${pct}%`);
    }
    return parts.length ? `A/B Split, ${parts.join(" / ")}` : "A/B Split";
  }
  const [activeSlot] = getSlotPair(pol);
  return `Blue / Green, ${capitalizeWord(activeSlot)} 100%`;
}

function summarizeLocalTraffic(state, webNodes, localSlot) {
  const active = state.activeCluster;
  if (!active) return { label: "Offline", tone: "muted" };
  if (active.role === "db") return { label: "Database host", tone: "muted" };
  if (active.role === "worker") return { label: "Background worker", tone: "muted" };
  if (state.draining) return { label: "Draining, 0% traffic", tone: "amber" };
  const pol = state.routingPolicy?.payload || { mode: "blue-green", activeVariant: "blue" };
  const mode = pol.mode || "blue-green";

  if (mode === "manual-pin") {
    const isPinned = active.nodeId && active.nodeId === (pol.pinnedNodeId || webNodes[0]?.nodeId);
    return isPinned
      ? { label: "Serving 100% traffic", tone: "live" }
      : { label: "Standby, 0% traffic", tone: "muted" };
  }
  if (mode === "ab-weighted") {
    const pct = Number(pol.weights?.[localSlot]) || 0;
    return pct > 0
      ? { label: `Serving ${pct}% traffic`, tone: "live" }
      : { label: "Standby, 0% traffic", tone: "muted" };
  }
  const [activeSlot] = getSlotPair(pol);
  if (localSlot === activeSlot) return { label: "Serving 100% traffic", tone: "live" };
  const activeReady = webNodes.filter(
    (n) => getEffectiveNodeVariant(n, state.routingPolicy) === activeSlot && isHealthyOnlineWebNode(n)
  ).length;
  if (activeReady === 0) return { label: "Fallback, 100% traffic", tone: "amber" };
  return { label: "Standby, 0% traffic", tone: "muted" };
}

export function createClusterTopbarPopover({
  doc, anchorEl, manager, isModalOpen, onOpenConsole,
}) {
  if (!doc || !anchorEl || !doc.body || typeof anchorEl.getBoundingClientRect !== "function") {
    return { updateState() {}, hide() {}, destroy() {} };
  }
  const d = createDom(doc);
  const win = doc.defaultView || (typeof window !== "undefined" ? window : null);

  let currentState = null;
  let open = false;
  let syncingTag = "";
  let openTimer = null;
  let closeTimer = null;
  let lastFp = "";

  const popEl = d.h("div", "cc-hover-popover hidden", {
    id: "cluster-hover-popover",
    attrs: { role: "dialog", "aria-label": "Cluster status overview" },
  });
  doc.body.appendChild(popEl);

  const clearTimers = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
  };

  function positionPopover() {
    if (!open || !win) return;
    const rect = anchorEl.getBoundingClientRect();
    const popW = popEl.offsetWidth || 276;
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

  function canShow() {
    if (!currentState || isModalOpen?.()) return false;
    return Boolean(currentState.activeCluster && currentState.connectionState === "connected");
  }

  function render() {
    if (!canShow()) { hide(); return; }
    const st = currentState;
    const active = st.activeCluster;
    const liveNodes = Array.isArray(st.nodes) ? st.nodes : [];
    const webNodes = getDisplayNodes(st, active).filter((n) => n?.nodeId && isWebRole(n.role));
    const localSlot = active.role !== "db"
      ? getEffectiveNodeVariant({ nodeId: active.nodeId, variant: active.variant || "blue" }, st.routingPolicy)
      : "";
    const localRel = localSlot ? st.tagReleaseStatus?.[localSlot] || null : null;
    const traffic = summarizeLocalTraffic(st, webNodes, localSlot);
    const policyText = summarizePolicy(st.routingPolicy?.payload || null, webNodes);
    const canSyncFrom = Boolean(
      localSlot && localRel?.status === "Stale" &&
      localRel?.action?.kind === "sync-from" && localRel.action.sourceTag
    );
    const sourceTag = canSyncFrom ? localRel.action.sourceTag : "";
    const isError = Boolean(localSlot && localRel?.status === "Error");
    if (syncingTag && (!canSyncFrom || localRel?.status !== "Stale")) syncingTag = "";

    const fp = JSON.stringify([
      active.name, liveNodes.length, localSlot, traffic.label, traffic.tone,
      policyText, localRel?.status || "", sourceTag, syncingTag, isError,
    ]);
    if (fp === lastFp) return;
    lastFp = fp;

    clearChildren(popEl);
    const head = d.h(
      "div", "cc-hover-head",
      d.h("span", "cc-hover-title", active.name || "Cluster"),
      d.h("span", "cc-hover-count", `${Math.max(1, liveNodes.length)} online`)
    );

    const statusPill = localRel?.status === "Stale"
      ? d.h("span", "cc-sync-pill is-stale", "Stale")
      : localRel?.status === "Syncing..."
        ? d.h("span", "cc-sync-pill is-syncing", "Syncing...")
        : localRel?.status === "Error"
          ? d.h("span", "cc-sync-pill is-error", "Sync error")
          : null;

    const thisTabRow = d.h(
      "div", "cc-hover-row",
      d.h("span", "cc-hover-k", "This tab"),
      d.h(
        "div", "cc-hover-v",
        localSlot && d.h("span", `cc-var-badge is-${localSlot}`, capitalizeWord(localSlot)),
        d.h("span", `cc-hover-traffic is-${traffic.tone}`, traffic.label),
        statusPill
      )
    );

    const routingRow = d.h(
      "div", "cc-hover-row",
      d.h("span", "cc-hover-k", "Routing"),
      d.h("span", "cc-hover-v cc-hover-policy", policyText)
    );

    let callout = null;
    if (canSyncFrom && typeof manager.syncTagFrom === "function") {
      const busy = syncingTag === localSlot;
      callout = d.h(
        "div", "cc-hover-callout is-stale",
        d.h("span", "cc-hover-callout-text", `${capitalizeWord(localSlot)} is behind ${capitalizeWord(sourceTag)}`),
        d.btn(
          "btn sm cc-sync-from-btn",
          busy ? "Syncing..." : `Sync from ${capitalizeWord(sourceTag)}`,
          () => {
            if (syncingTag) return;
            syncingTag = localSlot;
            lastFp = "";
            render();
            void Promise.resolve(manager.syncTagFrom(localSlot, sourceTag)).catch(() => {
              syncingTag = "";
              lastFp = "";
              render();
            });
          },
          { disabled: busy }
        )
      );
    } else if (isError && typeof manager.retryTagCodeSync === "function") {
      callout = d.h(
        "div", "cc-hover-callout is-error",
        d.h("span", "cc-hover-callout-text", `${capitalizeWord(localSlot)} code sync failed`),
        d.btn("btn sm cc-sync-retry-btn", "Retry Sync", () => {
          void Promise.resolve(manager.retryTagCodeSync()).catch(() => {});
        })
      );
    }

    const footer = d.h(
      "div", "cc-hover-footer",
      d.btn("btn sm cc-hover-open-btn", "Open Cluster Console", () => {
        hide();
        onOpenConsole?.();
      })
    );

    d.append(popEl, head, thisTabRow, routingRow, callout, footer);
    if (open) positionPopover();
  }

  function showPopover() {
    clearTimers();
    if (!canShow()) return;
    open = true;
    render();
    show(popEl, true);
    positionPopover();
  }

  const scheduleOpen = () => {
    if (!canShow()) return;
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
    if (open) return;
    if (!openTimer) openTimer = setTimeout(showPopover, 120);
  };
  const scheduleClose = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (!open || closeTimer) return;
    closeTimer = setTimeout(hide, 150);
  };
  const cancelClose = () => {
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
  };
  const onKeyDown = (ev) => { if (ev.key === "Escape" && open) hide(); };
  const onAnchorClick = () => hide();

  anchorEl.addEventListener("mouseenter", scheduleOpen);
  anchorEl.addEventListener("mouseleave", scheduleClose);
  anchorEl.addEventListener("focus", scheduleOpen);
  anchorEl.addEventListener("blur", scheduleClose);
  anchorEl.addEventListener("click", onAnchorClick);
  popEl.addEventListener("mouseenter", cancelClose);
  popEl.addEventListener("mouseleave", scheduleClose);
  doc.addEventListener("keydown", onKeyDown);
  win?.addEventListener("resize", positionPopover);

  return {
    updateState(nextState) {
      currentState = nextState;
      if (open) render();
      else if (!canShow()) hide();
    },
    hide,
    destroy() {
      hide();
      anchorEl.removeEventListener("mouseenter", scheduleOpen);
      anchorEl.removeEventListener("mouseleave", scheduleClose);
      anchorEl.removeEventListener("focus", scheduleOpen);
      anchorEl.removeEventListener("blur", scheduleClose);
      anchorEl.removeEventListener("click", onAnchorClick);
      popEl.removeEventListener("mouseenter", cancelClose);
      popEl.removeEventListener("mouseleave", scheduleClose);
      doc.removeEventListener("keydown", onKeyDown);
      win?.removeEventListener("resize", positionPopover);
      try { popEl.remove(); } catch {}
    },
  };
}
