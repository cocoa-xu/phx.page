// ============================================================================
// Browser-Tab MCP Multi-Agent Follow Menu & Local Editor Presence Bridge
// ============================================================================
// Pure DOM projection layer (DOM nodes only, zero raw HTML injection).

import { panelIdToRelPath } from "../ide/editor/editor_helpers.js";
import { clearChildren } from "../cluster/ui_helpers.js";
import {
  MCP_TTL_OPTIONS,
  formatMcpClock,
  buildMcpConnectSnippet,
  getAgentPaletteColor as getPaletteColor,
  agentStatusLabel as statusLabel,
  classifyTopbarMcpStatus,
  createMcpTopbarIndicator,
  createClusterPresenceBroadcaster,
} from "./mcp_topbar_ui.js";

export {
  MCP_TTL_OPTIONS,
  formatMcpClock,
  buildMcpConnectSnippet,
  classifyTopbarMcpStatus,
  createMcpTopbarIndicator,
  createClusterPresenceBroadcaster,
};

export function createAgentPresenceViewBridge({ ctx, bus }) {
  const doc = ctx.doc || (typeof document !== "undefined" ? document : null);
  let followMode = "off"; // "off" | "agent" | "latest"
  let followPaused = false;
  let followAgentId = null;
  let followSeq = 0;
  let menuOpen = false;
  let lastMenuFp = "";
  let destroyed = false;

  let pillWrap = null;
  let pillBtn = null;
  let pillDot = null;
  let pillLabel = null;
  let pillCaret = null;
  let menuEl = null;
  let boundDockRoot = null;

  function findDockRoot() {
    return ctx.$?.("dock-root") || doc?.getElementById?.("dock-root") || doc?.querySelector?.(".dock-root") || null;
  }

  function closeMenu() {
    if (!menuOpen) return;
    menuOpen = false;
    lastMenuFp = "";
    menuEl?.classList.add("hidden");
    pillBtn?.setAttribute?.("aria-expanded", "false");
  }

  function onGlobalPointerDown(ev) {
    if (!menuOpen) return;
    if (pillWrap?.contains?.(ev?.target) || menuEl?.contains?.(ev?.target)) return;
    closeMenu();
  }

  function onGlobalKeyDown(ev) {
    if (menuOpen && ev?.key === "Escape") closeMenu();
  }

  function onGlobalViewportChange() {
    if (menuOpen) closeMenu();
  }

  function bindDockRootListeners(rootEl) {
    if (!rootEl || boundDockRoot === rootEl) return;
    if (boundDockRoot) {
      boundDockRoot.removeEventListener("wheel", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("pointerdown", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("keydown", onUserEditorInteraction, true);
    }
    boundDockRoot = rootEl;
    boundDockRoot.addEventListener("wheel", onUserEditorInteraction, { passive: true, capture: true });
    boundDockRoot.addEventListener("pointerdown", onUserEditorInteraction, { passive: true, capture: true });
    boundDockRoot.addEventListener("keydown", onUserEditorInteraction, { passive: true, capture: true });
  }

  function positionMenu() {
    if (!menuEl || !pillBtn || !doc) return;
    const rect = pillBtn.getBoundingClientRect();
    const win = doc.defaultView || (typeof window !== "undefined" ? window : null);
    const vw = win?.innerWidth || 1280;
    const vh = win?.innerHeight || 800;
    const w = menuEl.offsetWidth || 228;
    const h = menuEl.offsetHeight || 180;
    const top = Math.max(8, Math.min(vh - h - 8, rect.bottom + 6));
    menuEl.style.left = `${Math.round(Math.max(8, Math.min(vw - w - 8, rect.right - w)))}px`;
    menuEl.style.top = `${Math.round(top)}px`;
  }

  function bindMenuRowSelect(row, onSelect) {
    let handled = false;
    const fire = (ev) => {
      ev.preventDefault?.();
      ev.stopPropagation?.();
      if (handled) return;
      handled = true;
      onSelect();
    };
    // Handle on pointerdown so active traffic re-renders can never drop a click mid-gesture
    row.addEventListener("pointerdown", fire);
    row.addEventListener("click", fire);
  }

  function renderFollowMenu(snap) {
    if (!menuEl || !doc) return;
    const agents = Array.isArray(snap?.agents) ? snap.agents : [];
    const fp = `${followMode}|${followAgentId || ""}|${agents.map((a) => `${a.agentId}:${a.agentName}:${a.status}`).join(",")}`;
    if (fp === lastMenuFp) return;
    lastMenuFp = fp;
    clearChildren(menuEl);

    const hdr = doc.createElement("div");
    hdr.className = "mcp-follow-menu-hdr";
    hdr.textContent = "Follow Agent";
    menuEl.appendChild(hdr);

    for (const ag of agents) {
      const selected = followMode === "agent" && followAgentId === ag.agentId;
      const row = doc.createElement("button");
      row.type = "button";
      row.className = `mcp-follow-menu-item${selected ? " is-selected" : ""}`;
      row.setAttribute("role", "menuitemradio");
      row.setAttribute("aria-checked", selected ? "true" : "false");
      const chk = doc.createElement("span");
      chk.className = "mcp-follow-menu-chk";
      chk.textContent = selected ? "✓" : "";
      const dot = doc.createElement("span");
      dot.className = "mcp-follow-dot";
      dot.style.backgroundColor = getPaletteColor(ag.colorIndex);
      const name = doc.createElement("span");
      name.className = "mcp-follow-menu-name";
      name.textContent = ag.agentName;
      const st = doc.createElement("span");
      st.className = `mcp-follow-menu-st is-${ag.status}`;
      st.textContent = statusLabel(ag.status);
      row.append(chk, dot, name, st);
      bindMenuRowSelect(row, () => {
        followMode = "agent";
        followAgentId = ag.agentId;
        followPaused = false;
        closeMenu();
        renderFollowPill(bus.getSnapshot());
      });
      menuEl.appendChild(row);
    }

    const div = doc.createElement("div");
    div.className = "mcp-follow-menu-sep";
    menuEl.appendChild(div);

    const latestRow = doc.createElement("button");
    latestRow.type = "button";
    latestRow.className = `mcp-follow-menu-item${followMode === "latest" ? " is-selected" : ""}`;
    latestRow.setAttribute("role", "menuitemradio");
    latestRow.setAttribute("aria-checked", followMode === "latest" ? "true" : "false");
    const latestChk = doc.createElement("span");
    latestChk.className = "mcp-follow-menu-chk";
    latestChk.textContent = followMode === "latest" ? "✓" : "";
    const latestTxt = doc.createElement("span");
    latestTxt.className = "mcp-follow-menu-name";
    latestTxt.textContent = "Follow latest activity";
    latestRow.append(latestChk, latestTxt);
    bindMenuRowSelect(latestRow, () => {
      followMode = "latest";
      followPaused = false;
      closeMenu();
      renderFollowPill(bus.getSnapshot());
    });
    menuEl.appendChild(latestRow);

    const stopRow = doc.createElement("button");
    stopRow.type = "button";
    stopRow.className = `mcp-follow-menu-item${followMode === "off" ? " is-selected" : ""}`;
    stopRow.setAttribute("role", "menuitemradio");
    stopRow.setAttribute("aria-checked", followMode === "off" ? "true" : "false");
    const stopChk = doc.createElement("span");
    stopChk.className = "mcp-follow-menu-chk";
    stopChk.textContent = followMode === "off" ? "✓" : "";
    const stopTxt = doc.createElement("span");
    stopTxt.className = "mcp-follow-menu-name";
    stopTxt.textContent = "Stop following";
    stopRow.append(stopChk, stopTxt);
    bindMenuRowSelect(stopRow, () => {
      followMode = "off";
      followPaused = false;
      closeMenu();
      renderFollowPill(bus.getSnapshot());
    });
    menuEl.appendChild(stopRow);
  }

  function mountFollowPill() {
    if (!doc) return;
    const dockRoot = findDockRoot();
    if (!dockRoot) return;
    bindDockRootListeners(dockRoot);

    if (!pillWrap) {
      pillWrap = doc.createElement("div");
      pillWrap.className = "mcp-follow-pill hidden";
      pillWrap.setAttribute("role", "region");
      pillWrap.setAttribute("aria-label", "MCP agent follow control");

      pillBtn = doc.createElement("button");
      pillBtn.type = "button";
      pillBtn.className = "mcp-follow-btn";

      pillDot = doc.createElement("span");
      pillDot.className = "mcp-follow-dot";
      pillDot.setAttribute("aria-hidden", "true");

      pillLabel = doc.createElement("span");
      pillLabel.className = "mcp-follow-label";
      pillLabel.textContent = "Follow Agent";

      if (typeof doc.createElementNS === "function") {
        const ns = "http://www.w3.org/2000/svg";
        pillCaret = doc.createElementNS(ns, "svg");
        pillCaret.setAttribute("class", "mcp-follow-caret hidden");
        pillCaret.setAttribute("viewBox", "0 0 16 16");
        pillCaret.setAttribute("width", "12");
        pillCaret.setAttribute("height", "12");
        pillCaret.setAttribute("fill", "none");
        pillCaret.setAttribute("stroke", "currentColor");
        pillCaret.setAttribute("stroke-width", "1.65");
        pillCaret.setAttribute("stroke-linecap", "round");
        pillCaret.setAttribute("stroke-linejoin", "round");
        pillCaret.setAttribute("aria-hidden", "true");
        const path = doc.createElementNS(ns, "path");
        path.setAttribute("d", "M4.5 6.25L8 9.75l3.5-3.5");
        pillCaret.appendChild(path);
      } else {
        pillCaret = doc.createElement("span");
        pillCaret.className = "mcp-follow-caret hidden";
        pillCaret.setAttribute("aria-hidden", "true");
        pillCaret.textContent = "v";
      }

      pillBtn.append(pillDot, pillLabel, pillCaret);
      pillBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const curSnap = bus.getSnapshot();
        const agents = curSnap.agents || [];
        if (agents.length >= 2) {
          if (menuOpen) closeMenu();
          else {
            menuOpen = true;
            lastMenuFp = "";
            renderFollowMenu(curSnap);
            menuEl?.classList.remove("hidden");
            pillBtn?.setAttribute?.("aria-expanded", "true");
            positionMenu();
          }
          return;
        }
        if (followMode !== "off" && followPaused) {
          followPaused = false;
        } else if (followMode !== "off") {
          followMode = "off";
          followPaused = false;
        } else {
          followMode = "agent";
          followAgentId = agents[0]?.agentId || null;
          followPaused = false;
        }
        renderFollowPill(curSnap);
      });
      pillWrap.appendChild(pillBtn);

      menuEl = doc.createElement("div");
      menuEl.className = "mcp-follow-menu hidden";
      menuEl.setAttribute("role", "menu");
      doc.body?.appendChild(menuEl);
      doc.addEventListener("pointerdown", onGlobalPointerDown, true);
      doc.addEventListener("keydown", onGlobalKeyDown, true);
      doc.defaultView?.addEventListener?.("resize", onGlobalViewportChange);
    }

    const fileActions = dockRoot.querySelector?.('.dock-leaf[data-active-kind="file"] > .dock-leaf-header > .dock-leaf-actions') || null;
    if (fileActions) {
      pillWrap.classList.remove("is-floating");
      if (pillWrap.parentNode !== fileActions) {
        const maxBtn = fileActions.querySelector(".dock-leaf-max-btn");
        if (maxBtn && maxBtn.parentNode === fileActions) fileActions.insertBefore(pillWrap, maxBtn);
        else fileActions.appendChild(pillWrap);
      }
    } else {
      pillWrap.classList.add("is-floating");
      if (!pillWrap.isConnected || pillWrap.parentNode !== dockRoot) dockRoot.appendChild(pillWrap);
    }
  }

  function onUserEditorInteraction(ev) {
    if (followMode === "off" || followPaused) return;
    const target = ev?.target;
    if (pillWrap?.contains?.(target) || menuEl?.contains?.(target)) return;
    if (target && typeof target.closest === "function" && !target.closest('.cm-dock-pane, .dock-tab[data-panel-id^="file:"]')) {
      return;
    }
    followPaused = true;
    renderFollowPill(bus.getSnapshot());
  }

  function renderFollowPill(snap) {
    mountFollowPill();
    if (!pillWrap || !pillBtn || !pillDot || !pillLabel) return;
    const agents = Array.isArray(snap?.agents) ? snap.agents : [];
    if (agents.length === 0) {
      pillWrap.classList.add("hidden");
      closeMenu();
      followMode = "off";
      followPaused = false;
      followAgentId = null;
      return;
    }

    let target = agents.find((a) => a.agentId === followAgentId) || null;
    if (!target) {
      if (followMode === "agent") {
        // Followed agent disconnected; stop cleanly instead of jumping unexpectedly
        followMode = "off";
        followPaused = false;
      }
      target = agents[0];
      followAgentId = target.agentId;
    }

    pillWrap.classList.remove("hidden");
    const multi = agents.length >= 2;
    if (!multi && menuOpen) closeMenu();
    pillBtn.setAttribute("aria-haspopup", multi ? "menu" : "false");
    pillBtn.setAttribute("aria-expanded", multi && menuOpen ? "true" : "false");
    pillBtn.classList.toggle("has-caret", multi);
    pillCaret?.classList.toggle("hidden", !multi);
    pillDot.style.backgroundColor = followMode === "latest" ? "#38bdf8" : getPaletteColor(target.colorIndex);
    pillBtn.classList.toggle("is-following", followMode !== "off" && !followPaused);
    pillBtn.classList.toggle("is-paused", followMode !== "off" && followPaused);

    if (followMode === "off") {
      pillLabel.textContent = multi ? `Follow (${agents.length})` : `Follow ${target.agentName}`;
      pillBtn.title = multi ? "Choose an agent to follow" : `Follow ${target.agentName} as it reads and edits files`;
    } else if (followPaused) {
      pillLabel.textContent = followMode === "latest" ? "Resume latest" : `Resume ${target.agentName}`;
      pillBtn.title = "Follow paused after manual editor interaction";
    } else if (followMode === "latest") {
      pillLabel.textContent = "Following latest";
      pillBtn.title = "Following latest agent activity";
    } else {
      pillLabel.textContent = `Following ${target.agentName}`;
      pillBtn.title = multi ? "Click to switch followed agent or stop" : "Click to stop following";
    }

    if (menuOpen) renderFollowMenu(snap);
  }

  function updateDotOnElement(el, dotClass, entries, insertBeforeSelector = null) {
    const existing = el.querySelector(`.${dotClass}.is-local`);
    if (entries && entries.length > 0) {
      const latest = entries[entries.length - 1];
      const dot = existing || doc.createElement("span");
      dot.className = `${dotClass} is-local is-${latest.action}`;
      dot.style.backgroundColor = getPaletteColor(latest.colorIndex);
      const verb = latest.action === "writing" ? "editing" : latest.action;
      dot.title = `${latest.agentName} ${verb}`;
      if (!existing) {
        const beforeEl = insertBeforeSelector ? el.querySelector(insertBeforeSelector) : null;
        if (beforeEl && beforeEl.parentNode === el) el.insertBefore(dot, beforeEl);
        else el.appendChild(dot);
      }
    } else if (existing) {
      existing.remove();
    }
  }

  function syncTabAndTreeIndicators(byPath, touchedPaths = null) {
    if (!doc || typeof doc.querySelectorAll !== "function") return;
    const filterSet = touchedPaths && touchedPaths.length > 0 ? new Set(touchedPaths) : null;

    for (const tabEl of doc.querySelectorAll('.dock-tab[data-panel-id^="file:"]')) {
      const relPath = panelIdToRelPath(tabEl.getAttribute("data-panel-id") || "");
      if (!relPath || (filterSet && !filterSet.has(relPath))) continue;
      updateDotOnElement(tabEl, "dock-tab-agent-dot", byPath.get(relPath), ".dock-tab-title");
    }

    for (const rowEl of doc.querySelectorAll(".tree-file[data-path]")) {
      const relPath = rowEl.getAttribute("data-path") || "";
      if (!relPath || (filterSet && !filterSet.has(relPath))) continue;
      updateDotOnElement(rowEl, "tree-file-agent-dot", byPath.get(relPath), ".dirty-dot, .tree-more-btn");
    }
  }

  async function maybeFollowEvent(ev) {
    if (followMode === "off" || followPaused || !ev?.path || ev.phase !== "completed") return;
    if (followMode === "agent" && followAgentId && ev.agentId !== followAgentId) return;
    const wb = ctx.state.workbenchInstance;
    if (!wb) return;
    const seq = ++followSeq;
    try {
      await wb.openFile?.(ev.path, { activate: true, focus: false });
      if (destroyed || seq !== followSeq || followMode === "off" || followPaused) return;
      if (Number.isInteger(ev.caretLine) && ev.caretLine >= 1) {
        wb.scrollPathToLine?.(ev.path, ev.caretLine);
      }
      const curSnap = bus.getSnapshot();
      syncTabAndTreeIndicators(curSnap.byPath, [ev.path]);
      renderFollowPill(curSnap);
    } catch {}
  }

  const unsubscribe = bus.subscribe((snap) => {
    if (destroyed) return;
    const wb = ctx.state.workbenchInstance;
    const touched = Array.isArray(snap.touchedPaths) ? snap.touchedPaths : [];
    if (wb?.updateAgentPresence && touched.length > 0) {
      for (const p of touched) {
        const entries = (snap.byPath.get(p) || []).filter(
          (e) => !e.fileLevelOnly && (e.ranges.length > 0 || Number.isInteger(e.caretLine))
        );
        wb.updateAgentPresence(p, entries, "local");
      }
    }
    if (touched.length > 0) syncTabAndTreeIndicators(snap.byPath, touched);
    renderFollowPill(snap);
    if (snap.lastEvent && snap.lastEvent.phase === "completed") {
      void maybeFollowEvent(snap.lastEvent);
    }
  });

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    const snap = bus.getSnapshot();
    unsubscribe();
    closeMenu();
    const wb = ctx.state.workbenchInstance;
    if (wb?.updateAgentPresence) {
      for (const p of snap.byPath.keys()) wb.updateAgentPresence(p, [], "local");
    }
    if (boundDockRoot) {
      boundDockRoot.removeEventListener("wheel", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("pointerdown", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("keydown", onUserEditorInteraction, true);
      boundDockRoot = null;
    }
    doc?.removeEventListener?.("pointerdown", onGlobalPointerDown, true);
    doc?.removeEventListener?.("keydown", onGlobalKeyDown, true);
    doc?.defaultView?.removeEventListener?.("resize", onGlobalViewportChange);
    pillWrap?.remove();
    pillWrap = null;
    menuEl?.remove();
    menuEl = null;
    syncTabAndTreeIndicators(new Map(), null);
  }

  return {
    getFollowState: () => ({
      enabled: followMode !== "off",
      mode: followMode,
      paused: followPaused,
      agentId: followAgentId,
    }),
    setFollowEnabled: (on, agentId = null) => {
      if (destroyed) return;
      if (!on) {
        followMode = "off";
        followPaused = false;
      } else {
        followMode = agentId === "latest" ? "latest" : "agent";
        if (agentId && agentId !== "latest") followAgentId = agentId;
        followPaused = false;
      }
      renderFollowPill(bus.getSnapshot());
    },
    destroy,
  };
}
