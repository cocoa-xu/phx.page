// Zero-reload iframe portal alignment, ResizeObserver/rAF batching, and visibility tracking.

import { findLeafByPanel } from "./tree_model.js";

export function createPortalSyncController({
  doc,
  win,
  container,
  portalHost = null,
  state,
  panelRegistry,
  portalSlotEls,
  portalLastRects,
  visiblePanels,
  onMobilePortalFocus = null,
}) {
  let ownPortalHostEl = null;
  let boundPortalHostEl = null;
  let portalSyncRaf = 0;
  let resizeObserver = null;
  const observedSlots = new Set();

  function handlePortalHostFocusEvent(ev) {
    if (state.destroyed || !state.mobileSplit) return;
    const target = ev?.target;
    if (!target) return;
    onMobilePortalFocus?.(target);
  }

  function bindPortalHostFocusTracking(hostEl) {
    if (!hostEl || hostEl === boundPortalHostEl || typeof hostEl.addEventListener !== "function") {
      return;
    }
    if (boundPortalHostEl && typeof boundPortalHostEl.removeEventListener === "function") {
      boundPortalHostEl.removeEventListener("pointerdown", handlePortalHostFocusEvent);
      boundPortalHostEl.removeEventListener("focusin", handlePortalHostFocusEvent);
    }
    hostEl.addEventListener("pointerdown", handlePortalHostFocusEvent, { passive: true });
    hostEl.addEventListener("focusin", handlePortalHostFocusEvent);
    boundPortalHostEl = hostEl;
  }

  if (portalHost) {
    bindPortalHostFocusTracking(portalHost);
  }

  function setupResizeObserver() {
    if (typeof ResizeObserver === "undefined") return;
    resizeObserver = new ResizeObserver(() => {
      schedulePortalSync();
    });
    resizeObserver.observe(container);
    if (portalHost && portalHost !== container) {
      resizeObserver.observe(portalHost);
    }
  }

  setupResizeObserver();

  function handleWindowResize() {
    schedulePortalSync();
  }
  if (win && typeof win.addEventListener === "function") {
    win.addEventListener("resize", handleWindowResize, { passive: true });
  }

  function getPortalHost() {
    if (portalHost) return portalHost;
    if (!ownPortalHostEl) {
      ownPortalHostEl = doc.createElement("div");
      ownPortalHostEl.className = "dock-portal-host";
      container.appendChild(ownPortalHostEl);
      bindPortalHostFocusTracking(ownPortalHostEl);
      if (resizeObserver) {
        try {
          resizeObserver.observe(ownPortalHostEl);
        } catch {
          // Ignore observer failures in synthetic DOM environments
        }
      }
    }
    return ownPortalHostEl;
  }

  function refreshObservedPortalSlots() {
    if (!resizeObserver) return;
    const nextSlots = new Set(portalSlotEls.values());
    for (const oldSlot of observedSlots) {
      if (!nextSlots.has(oldSlot)) {
        try {
          resizeObserver.unobserve(oldSlot);
        } catch {
          // Ignore unobserve failures on detached nodes
        }
        observedSlots.delete(oldSlot);
      }
    }
    for (const slot of nextSlots) {
      if (!observedSlots.has(slot)) {
        try {
          resizeObserver.observe(slot);
        } catch {
          // Ignore observe failures in synthetic DOM environments
        }
        observedSlots.add(slot);
      }
    }
  }

  function getActiveVisiblePanelMap() {
    const map = new Map();
    const ms = state.mobileSplit;
    if (ms) {
      if (ms.collapsedSlot !== "primary" && panelRegistry.has(ms.primaryPanelId)) {
        const pLeaf = findLeafByPanel(state.tree, ms.primaryPanelId);
        map.set(ms.primaryPanelId, pLeaf ? pLeaf.id : "mobile-split-primary");
      }
      if (ms.collapsedSlot !== "secondary" && panelRegistry.has(ms.secondaryPanelId)) {
        const sLeaf = findLeafByPanel(state.tree, ms.secondaryPanelId);
        map.set(ms.secondaryPanelId, sLeaf ? sLeaf.id : "mobile-split-secondary");
      }
      return map;
    }
    if (state.maximizedPanelId) {
      const leaf = findLeafByPanel(state.tree, state.maximizedPanelId);
      if (leaf) {
        map.set(state.maximizedPanelId, leaf.id);
        return map;
      }
      if (state.maximizedTransient && panelRegistry.has(state.maximizedPanelId)) {
        map.set(state.maximizedPanelId, "dock-max-transient");
        return map;
      }
    }
    function walk(node) {
      if (!node) return;
      if (node.type === "leaf") {
        if (node.activeTab) map.set(node.activeTab, node.id);
        return;
      }
      if (node.type === "split") {
        walk(node.first);
        walk(node.second);
      }
    }
    walk(state.tree);
    return map;
  }

  function hidePortalElement(panelId, portalEl) {
    const prev = portalLastRects.get(panelId);
    if (prev && prev.visible === false) return;

    portalEl.style.position = "absolute";
    portalEl.style.display = "flex";
    portalEl.style.visibility = "hidden";
    portalEl.style.pointerEvents = "none";
    portalEl.style.zIndex = "-1";
    portalEl.style.left = "-99999px";
    portalEl.style.top = "-99999px";
    // Keep display flex so live WebSocket iframes stay connected and never reload
    portalEl.classList.remove("dock-portal-visible");
    portalEl.classList.add("dock-portal-hidden");
    portalEl.setAttribute("aria-hidden", "true");
    portalLastRects.set(panelId, {
      left: -99999,
      top: -99999,
      width: prev?.width || 0,
      height: prev?.height || 0,
      visible: false,
    });
  }

  function syncPortals() {
    if (state.destroyed) return;
    if (portalSyncRaf && win && typeof win.cancelAnimationFrame === "function") {
      win.cancelAnimationFrame(portalSyncRaf);
      portalSyncRaf = 0;
    }

    const activeMap = getActiveVisiblePanelMap();
    const toHide = [];
    const toShow = [];
    const hostRectCache = new Map();

    // Pass 1 collects layout reads before any DOM writes
    for (const [panelId, desc] of panelRegistry.entries()) {
      const portalEl = desc.portalEl;
      if (!portalEl) continue;

      const slotEl = portalSlotEls.get(panelId);
      const shouldShow = activeMap.has(panelId) && Boolean(slotEl);

      if (!shouldShow) {
        toHide.push({ panelId, portalEl });
        continue;
      }

      const slotRect = slotEl.getBoundingClientRect();
      if (!slotRect || slotRect.width <= 0 || slotRect.height <= 0) {
        toHide.push({ panelId, portalEl });
        continue;
      }

      const refHost = portalHost || ownPortalHostEl || portalEl.parentElement || container;
      let hostRect = hostRectCache.get(refHost);
      if (!hostRect) {
        hostRect = refHost.getBoundingClientRect();
        hostRectCache.set(refHost, hostRect);
      }

      toShow.push({
        panelId,
        desc,
        portalEl,
        left: slotRect.left - hostRect.left,
        top: slotRect.top - hostRect.top,
        width: Math.max(0, slotRect.width),
        height: Math.max(0, slotRect.height),
      });
    }

    // Pass 2 applies pure DOM style and attribute writes
    for (let i = 0; i < toHide.length; i++) {
      hidePortalElement(toHide[i].panelId, toHide[i].portalEl);
    }

    const pendingResizeCallbacks = [];
    for (let i = 0; i < toShow.length; i++) {
      const { panelId, desc, portalEl, left, top, width, height } = toShow[i];
      const prev = portalLastRects.get(panelId);
      const unchanged =
        prev &&
        prev.visible === true &&
        Math.abs(prev.left - left) < 0.25 &&
        Math.abs(prev.top - top) < 0.25 &&
        Math.abs(prev.width - width) < 0.25 &&
        Math.abs(prev.height - height) < 0.25;

      if (unchanged) continue;

      const sizeChanged =
        !prev ||
        prev.visible !== true ||
        Math.abs(prev.width - width) >= 0.5 ||
        Math.abs(prev.height - height) >= 0.5;

      portalEl.style.position = "absolute";
      portalEl.style.display = "flex";
      portalEl.style.left = `${left}px`;
      portalEl.style.top = `${top}px`;
      portalEl.style.width = `${width}px`;
      portalEl.style.height = `${height}px`;
      portalEl.style.visibility = "visible";
      portalEl.style.pointerEvents = "auto";
      portalEl.style.zIndex = "";
      portalEl.classList.add("dock-portal-visible");
      portalEl.classList.remove("dock-portal-hidden");
      portalEl.removeAttribute("aria-hidden");

      portalLastRects.set(panelId, { left, top, width, height, visible: true });

      if (sizeChanged && typeof desc.onMountResize === "function") {
        pendingResizeCallbacks.push({
          desc,
          payload: {
            panelId,
            leafId: activeMap.get(panelId) || null,
            width,
            height,
            left,
            top,
          },
        });
      }
    }

    for (let i = 0; i < pendingResizeCallbacks.length; i++) {
      const { desc, payload } = pendingResizeCallbacks[i];
      try {
        desc.onMountResize(payload);
      } catch (err) {
        console.error(`[dock] onMountResize failed for ${payload.panelId}`, err);
      }
    }
  }

  function schedulePortalSync() {
    if (state.destroyed) return;
    if (portalSyncRaf) return;
    if (win && typeof win.requestAnimationFrame === "function") {
      portalSyncRaf = win.requestAnimationFrame(() => {
        portalSyncRaf = 0;
        syncPortals();
      });
    } else {
      syncPortals();
    }
  }

  function notifyVisibilityTransitions() {
    const nextVisibleMap = getActiveVisiblePanelMap();
    for (const prevId of Array.from(visiblePanels)) {
      if (!nextVisibleMap.has(prevId)) {
        visiblePanels.delete(prevId);
        const desc = panelRegistry.get(prevId);
        desc?.onVisibilityChange?.(false, { panelId: prevId, leafId: null });
      }
    }
    for (const [panelId, leafId] of nextVisibleMap.entries()) {
      if (!visiblePanels.has(panelId)) {
        visiblePanels.add(panelId);
        const desc = panelRegistry.get(panelId);
        desc?.onVisibilityChange?.(true, { panelId, leafId });
      }
    }
  }

  function destroy() {
    if (portalSyncRaf && win && typeof win.cancelAnimationFrame === "function") {
      win.cancelAnimationFrame(portalSyncRaf);
      portalSyncRaf = 0;
    }
    if (win && typeof win.removeEventListener === "function") {
      win.removeEventListener("resize", handleWindowResize);
    }
    if (boundPortalHostEl && typeof boundPortalHostEl.removeEventListener === "function") {
      boundPortalHostEl.removeEventListener("pointerdown", handlePortalHostFocusEvent);
      boundPortalHostEl.removeEventListener("focusin", handlePortalHostFocusEvent);
      boundPortalHostEl = null;
    }
    if (resizeObserver) {
      try {
        resizeObserver.disconnect();
      } catch {
        // Ignore disconnect failures
      }
      resizeObserver = null;
    }
    observedSlots.clear();
    if (ownPortalHostEl) {
      ownPortalHostEl.remove();
      ownPortalHostEl = null;
    }
  }

  return {
    getPortalHost,
    refreshObservedPortalSlots,
    hidePortalElement,
    syncPortals,
    schedulePortalSync,
    notifyVisibilityTransitions,
    destroy,
  };
}
