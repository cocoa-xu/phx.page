// ============================================================================
// Cross-Node Cluster Agent Presence Bridge (PQC Mesh -> Local CM6 & Tabs)
// ============================================================================
// Runs on every cluster-connected tab (even when MCP is OFF on this tab).
// Projects authenticated same-pool peers' AI agent activities into the "remote"
// presence layer of CM6, renders remote tab/tree indicators, and exposes
// cross-node active_editors for multi-agent Editing Intent.

import { getEffectiveNodeVariant } from "../../cluster/core/route_selector.js";
import { derivePeerLabel, peerColorIndex } from "../../cluster/peer_label.js";
import { REMOTE_CURSOR_PALETTE } from "../editor/cm6_cursor_overlay.js";
import { panelIdToRelPath } from "../editor/editor_helpers.js";

const REMOTE_STALE_TTL_MS = 30_000;
const MAX_REMOTE_EDITORS_PER_PATH = 8;

function paletteColor(idx) {
  const len = REMOTE_CURSOR_PALETTE.length;
  return REMOTE_CURSOR_PALETTE[((idx % len) + len) % len]?.color || "#38bdf8";
}

export function createClusterAgentPresenceBridge(ctx) {
  const doc = ctx.doc || (typeof document !== "undefined" ? document : null);
  let lastByPath = new Map(); // path -> remote cm6 entries[]
  let lastEditorsByPath = new Map(); // path -> Editing Intent descriptors
  let lastFp = "";
  let expiryTimer = null;
  let lastStateRef = null;
  let lastManagerRef = null;

  function clearExpiryTimer() {
    if (expiryTimer) {
      clearTimeout(expiryTimer);
      expiryTimer = null;
    }
  }

  function syncRemoteDots(byPath, touchedPaths) {
    if (!doc || typeof doc.querySelectorAll !== "function") return;
    const filter = touchedPaths ? new Set(touchedPaths) : null;

    const applyDot = (el, dotCls, entries, beforeSel) => {
      const existing = el.querySelector(`.${dotCls}.is-remote`);
      if (entries && entries.length > 0) {
        const latest = entries[entries.length - 1];
        const dot = existing || doc.createElement("span");
        dot.className = `${dotCls} is-remote is-${latest.action}`;
        dot.style.backgroundColor = paletteColor(latest.colorIndex);
        const verb = latest.action === "writing" ? "editing" : latest.action;
        dot.title = `${latest.agentName} ${verb}`;
        if (!existing) {
          const ref = beforeSel ? el.querySelector(beforeSel) : null;
          if (ref && ref.parentNode === el) el.insertBefore(dot, ref);
          else el.appendChild(dot);
        }
      } else if (existing) {
        existing.remove();
      }
    };

    for (const tabEl of doc.querySelectorAll('.dock-tab[data-panel-id^="file:"]')) {
      const rel = panelIdToRelPath(tabEl.getAttribute("data-panel-id") || "");
      if (!rel || (filter && !filter.has(rel))) continue;
      applyDot(tabEl, "dock-tab-agent-dot", byPath.get(rel), ".dock-tab-title");
    }
    for (const rowEl of doc.querySelectorAll(".tree-file[data-path]")) {
      const rel = rowEl.getAttribute("data-path") || "";
      if (!rel || (filter && !filter.has(rel))) continue;
      applyDot(rowEl, "tree-file-agent-dot", byPath.get(rel), ".dirty-dot, .tree-more-btn");
    }
  }

  function clearAll() {
    clearExpiryTimer();
    lastStateRef = null;
    lastManagerRef = null;
    if (lastByPath.size === 0 && !lastFp) return;
    const prevPaths = Array.from(lastByPath.keys());
    lastByPath = new Map();
    lastEditorsByPath = new Map();
    lastFp = "";
    const wb = ctx.state.workbenchInstance;
    if (wb?.updateAgentPresence) {
      for (const p of prevPaths) wb.updateAgentPresence(p, [], "remote");
    }
    syncRemoteDots(lastByPath, prevPaths);
  }

  function syncFromClusterState(state, manager) {
    if (!state || state.connectionState !== "connected" || !state.activeCluster) {
      clearAll();
      return;
    }
    const active = state.activeCluster;
    if (active.role === "db") {
      clearAll();
      return;
    }
    const localTag = String(
      getEffectiveNodeVariant(
        { nodeId: active.nodeId, variant: active.variant || "blue" },
        state.routingPolicy
      ) || ""
    ).toLowerCase();
    const rawMap = manager?.getRemoteAgentPresence?.() || {};
    const nodes = Array.isArray(state.nodes) ? state.nodes : [];
    const nodeById = new Map(nodes.map((n) => [n.nodeId, n]));
    const nowMs = Date.now();

    const nextByPath = new Map();
    const nextEditorsByPath = new Map();
    const fpParts = [localTag];
    let earliestUpdatedAt = Infinity;

    for (const [peerNodeId, entry] of Object.entries(rawMap)) {
      if (!entry || !Array.isArray(entry.items) || entry.items.length === 0) continue;
      if (entry.updatedAtMs && nowMs - entry.updatedAtMs > REMOTE_STALE_TTL_MS) continue;
      const peerNode = nodeById.get(peerNodeId);
      // Fail-closed: peer must exist in authenticated roster, be online web/control, and match localTag
      if (!peerNode || peerNode.role === "db" || peerNode.online === false) continue;
      const peerTag = String(
        getEffectiveNodeVariant({ nodeId: peerNodeId, variant: peerNode.variant || "blue" }, state.routingPolicy) || ""
      ).toLowerCase();
      if (!localTag || !peerTag || peerTag !== localTag) continue;
      if (entry.updatedAtMs && entry.updatedAtMs < earliestUpdatedAt) earliestUpdatedAt = entry.updatedAtMs;
      // Derive owner display name strictly from authenticated cluster node roster
      const ownerLabel = derivePeerLabel(peerNode, peerNodeId, 20);
      for (const item of entry.items) {
        if (!item?.path) continue;
        const colorIndex = peerColorIndex(`${peerNodeId}:${item.presenceId}`);
        const displayName = `${item.agentName} (${ownerLabel})`;
        const rangeFp = (item.ranges || []).map((r) => `${r.fromLine}-${r.toLine}:${r.kind || ""}`).join(",");
        fpParts.push(
          `${peerNodeId}:${item.presenceId}:${item.agentName}:${ownerLabel}:${item.path}:${item.action}:${item.fileLevelOnly ? 1 : 0}:${item.caretLine || 0}:${rangeFp}`
        );
        if (!nextByPath.has(item.path)) nextByPath.set(item.path, []);
        nextByPath.get(item.path).push({
          agentId: `remote:${peerNodeId}:${item.presenceId}`,
          renderKey: `remote:${peerNodeId}:${item.presenceId}:${item.action}:${item.caretLine || 0}`,
          agentName: displayName,
          colorIndex,
          action: item.action,
          ranges: Array.isArray(item.ranges) ? item.ranges : [],
          caretLine: item.fileLevelOnly ? null : item.caretLine,
          fileLevelOnly: Boolean(item.fileLevelOnly),
          isRemote: true,
        });
        if (item.action === "writing") {
          if (!nextEditorsByPath.has(item.path)) nextEditorsByPath.set(item.path, []);
          const list = nextEditorsByPath.get(item.path);
          if (list.length < MAX_REMOTE_EDITORS_PER_PATH) {
            list.push({
              name: item.agentName,
              owner: ownerLabel,
              remote: true,
              action: "writing",
              ranges: (item.ranges || []).map((r) => [r.fromLine, r.toLine]),
            });
          }
        }
      }
    }

    lastStateRef = state;
    lastManagerRef = manager;
    clearExpiryTimer();
    if (nextByPath.size > 0 && Number.isFinite(earliestUpdatedAt)) {
      const waitMs = Math.max(50, earliestUpdatedAt + REMOTE_STALE_TTL_MS - nowMs + 25);
      expiryTimer = setTimeout(() => {
        expiryTimer = null;
        if (lastStateRef && lastManagerRef) syncFromClusterState(lastStateRef, lastManagerRef);
      }, waitMs);
      expiryTimer.unref?.();
    }

    const wb = ctx.state.workbenchInstance;
    const fp = fpParts.join("|");
    if (fp === lastFp && (!wb?.updateAgentPresence || lastByPath.size === nextByPath.size)) return;

    const touched = new Set([...lastByPath.keys(), ...nextByPath.keys()]);
    lastByPath = nextByPath;
    lastEditorsByPath = nextEditorsByPath;

    if (wb?.updateAgentPresence) {
      lastFp = fp;
      for (const p of touched) {
        const cmEntries = (nextByPath.get(p) || []).filter(
          (e) => !e.fileLevelOnly && (e.ranges.length > 0 || Number.isInteger(e.caretLine))
        );
        wb.updateAgentPresence(p, cmEntries, "remote");
      }
    } else {
      lastFp = "";
    }
    syncRemoteDots(nextByPath, Array.from(touched));
  }

  return {
    syncFromClusterState,
    getRemoteEditorsForPath: (path) => (lastEditorsByPath.get(String(path || "").trim()) || []).map((e) => ({ ...e })),
    clearAll,
  };
}
