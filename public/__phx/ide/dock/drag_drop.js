// Pointer drag-and-drop tab docking, drop overlay, split sash resize, and touch drag guard.

import {
  MIN_SPLIT_RATIO,
  MAX_SPLIT_RATIO,
  clampRatio,
  collectPanelIds,
  findSplitById,
} from "./tree_model.js";
import {
  computeDropZone,
  computeDropOverlayRect,
  isNoOpDrop,
  setSplitRatioInTree,
} from "./tree_ops.js";

const DRAG_THRESHOLD_PX = 5;

export function createDragDropController({
  doc,
  win,
  container,
  overlayHost = null,
  state,
  panelRegistry,
  leafDomMap,
  callbacks,
}) {
  // Floating overlays live on body or overlayHost so they paint cleanly above portal iframes
  const resolvedOverlayHost = overlayHost || doc.body || container;
  const dropOverlayEl = doc.createElement("div");
  dropOverlayEl.className = "dock-drop-overlay";
  dropOverlayEl.setAttribute("aria-hidden", "true");

  const dragGhostEl = doc.createElement("div");
  dragGhostEl.className = "dock-drag-ghost";
  dragGhostEl.setAttribute("aria-hidden", "true");

  resolvedOverlayHost.appendChild(dropOverlayEl);
  resolvedOverlayHost.appendChild(dragGhostEl);

  let activeSplitterCleanup = null;
  let activeDragCleanup = null;

  function startSplitterDrag(ev, splitId, dir, splitEl, splitterEl, firstSlot, secondSlot) {
    if (ev.button !== 0 || state.destroyed) return;
    ev.preventDefault();
    ev.stopPropagation();
    activeSplitterCleanup?.();

    const splitRect = splitEl.getBoundingClientRect();
    const splitterRect = splitterEl.getBoundingClientRect();
    const axisStart = dir === "row" ? splitRect.left : splitRect.top;
    const splitterSize = dir === "row" ? splitterRect.width : splitterRect.height;
    const axisLen = (dir === "row" ? splitRect.width : splitRect.height) - splitterSize;
    if (axisLen <= 0) return;

    const halfSplitter = splitterSize / 2;
    const pointerId = ev.pointerId;
    const cursorClass = dir === "row" ? "resizing-col" : "resizing-row";

    try {
      splitterEl.setPointerCapture?.(pointerId);
    } catch {
      // Synthetic events or unsupported environments
    }

    doc.body?.classList.add("resizing", cursorClass);
    splitterEl.classList.add("dragging");

    let finished = false;
    let moved = false;

    function onMove(moveEv) {
      if (finished || moveEv.pointerId !== pointerId) return;
      const pos = dir === "row" ? moveEv.clientX : moveEv.clientY;
      const rawRatio = (pos - axisStart - halfSplitter) / axisLen;
      const nextRatio = clampRatio(rawRatio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);

      const res = setSplitRatioInTree(state.tree, splitId, nextRatio);
      if (res.changed) {
        state.tree = res.tree;
        moved = true;
        firstSlot.style.flex = `${nextRatio} 1 0%`;
        secondSlot.style.flex = `${1 - nextRatio} 1 0%`;
        splitterEl.setAttribute("aria-valuenow", String(Math.round(nextRatio * 100)));
        callbacks.schedulePortalSync();
      }
    }

    function finish(endEv) {
      if (endEv && endEv.pointerId != null && endEv.pointerId !== pointerId) return;
      if (finished) return;
      finished = true;
      activeSplitterCleanup = null;

      try {
        if (splitterEl.hasPointerCapture?.(pointerId)) {
          splitterEl.releasePointerCapture(pointerId);
        }
      } catch {
        // Ignore release errors on detached pointers
      }

      doc.body?.classList.remove("resizing", cursorClass);
      splitterEl.classList.remove("dragging");

      if (win) {
        win.removeEventListener("pointermove", onMove);
        win.removeEventListener("pointerup", finish);
        win.removeEventListener("pointercancel", finish);
        win.removeEventListener("blur", finish);
      }
      splitterEl.removeEventListener("lostpointercapture", finish);

      callbacks.syncPortals();
      if (moved) {
        callbacks.save();
        callbacks.emitLayoutChange("resize");
      }
    }

    activeSplitterCleanup = finish;
    if (win) {
      win.addEventListener("pointermove", onMove);
      win.addEventListener("pointerup", finish);
      win.addEventListener("pointercancel", finish);
      win.addEventListener("blur", finish);
    }
    splitterEl.addEventListener("lostpointercapture", finish);
  }

  function handleSplitterKeydown(ev, splitId, dir, firstSlot, secondSlot, splitterEl) {
    const decKey = dir === "row" ? "ArrowLeft" : "ArrowUp";
    const incKey = dir === "row" ? "ArrowRight" : "ArrowDown";
    if (ev.key !== decKey && ev.key !== incKey && ev.key !== "Home" && ev.key !== "End") return;
    ev.preventDefault();

    const splitNode = findSplitById(state.tree, splitId);
    if (!splitNode) return;
    let targetRatio = splitNode.ratio;
    if (ev.key === decKey) targetRatio -= 0.03;
    else if (ev.key === incKey) targetRatio += 0.03;
    else if (ev.key === "Home") targetRatio = 0.5;
    else if (ev.key === "End") targetRatio = 0.5;

    const clamped = clampRatio(targetRatio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
    const res = setSplitRatioInTree(state.tree, splitId, clamped);
    if (res.changed) {
      state.tree = res.tree;
      firstSlot.style.flex = `${clamped} 1 0%`;
      secondSlot.style.flex = `${1 - clamped} 1 0%`;
      splitterEl.setAttribute("aria-valuenow", String(Math.round(clamped * 100)));
      callbacks.syncPortals();
      callbacks.save();
      callbacks.emitLayoutChange("resize");
    }
  }

  function hideDropFeedback() {
    dropOverlayEl.classList.remove("visible", "dock-drop-tab-indicator");
    dragGhostEl.classList.remove("visible");
  }

  function showDropOverlayRect(rect, isTabIndicator = false) {
    if (!rect) {
      dropOverlayEl.classList.remove("visible", "dock-drop-tab-indicator");
      return;
    }
    dropOverlayEl.style.left = `${rect.left}px`;
    dropOverlayEl.style.top = `${rect.top}px`;
    dropOverlayEl.style.width = `${Math.max(0, rect.width)}px`;
    dropOverlayEl.style.height = `${Math.max(0, rect.height)}px`;
    dropOverlayEl.classList.toggle("dock-drop-tab-indicator", isTabIndicator);
    dropOverlayEl.classList.add("visible");
  }

  function computeHeaderTabInsertTarget(tabsEl, clientX) {
    const tabEls = Array.from(tabsEl.querySelectorAll(".dock-tab"));
    if (tabEls.length === 0) {
      const r = tabsEl.getBoundingClientRect();
      return {
        index: 0,
        indicatorRect: {
          left: r.left + 2,
          top: r.top + 4,
          width: 2,
          height: Math.max(14, r.height - 8),
        },
      };
    }
    for (let i = 0; i < tabEls.length; i++) {
      const r = tabEls[i].getBoundingClientRect();
      const mid = r.left + r.width / 2;
      if (clientX < mid) {
        return {
          index: i,
          indicatorRect: { left: r.left - 1, top: r.top, width: 2, height: r.height },
        };
      }
    }
    const lastRect = tabEls[tabEls.length - 1].getBoundingClientRect();
    return {
      index: tabEls.length,
      indicatorRect: { left: lastRect.right + 1, top: lastRect.top, width: 2, height: lastRect.height },
    };
  }

  function hitTestDropTarget(panelId, clientX, clientY) {
    for (const [leafId, dom] of leafDomMap.entries()) {
      const leafRect = dom.el.getBoundingClientRect();
      if (
        clientX < leafRect.left ||
        clientX > leafRect.right ||
        clientY < leafRect.top ||
        clientY > leafRect.bottom
      ) {
        continue;
      }

      // Check header and tab strip first for center merge or tab reorder
      const headerRect = dom.headerEl.getBoundingClientRect();
      if (
        clientX >= headerRect.left &&
        clientX <= headerRect.right &&
        clientY >= headerRect.top &&
        clientY <= headerRect.bottom
      ) {
        const { index, indicatorRect } = computeHeaderTabInsertTarget(dom.tabsEl, clientX);
        if (isNoOpDrop(state.tree, panelId, leafId, "center", index)) {
          return null;
        }
        return {
          targetLeafId: leafId,
          zone: "center",
          insertIndex: index,
          overlayRect: indicatorRect,
          isTabIndicator: true,
        };
      }

      // Check leaf body for 5-zone dock computation
      const bodyRect = dom.bodyEl.getBoundingClientRect();
      const zone = computeDropZone(bodyRect, clientX, clientY);
      if (!zone) return null;
      if (isNoOpDrop(state.tree, panelId, leafId, zone, null)) {
        return null;
      }
      return {
        targetLeafId: leafId,
        zone,
        insertIndex: null,
        overlayRect: computeDropOverlayRect(bodyRect, zone),
        isTabIndicator: false,
      };
    }
    return null;
  }

  function startTabDrag(ev, panelId, _sourceLeafId, tabEl) {
    if (ev.button !== 0 || state.destroyed) return;
    if (ev.pointerType === "touch") return;
    if (doc.body?.classList?.contains("mobile-mode")) return;
    if (state.maximizedPanelId || state.mobileSplit) return;
    if (collectPanelIds(state.tree).length <= 1) return;
    activeDragCleanup?.();

    const desc = panelRegistry.get(panelId);
    const pointerId = ev.pointerId;
    const startX = ev.clientX;
    const startY = ev.clientY;

    let active = false;
    let finished = false;
    let currentHit = null;

    doc.body?.classList.add("dock-drag-pending");

    function updateGhost(x, y) {
      dragGhostEl.style.transform = `translate3d(${Math.round(x + 12)}px, ${Math.round(y + 12)}px, 0)`;
    }

    function onMove(moveEv) {
      if (finished || moveEv.pointerId !== pointerId) return;
      if (moveEv.pointerType === "mouse" && (moveEv.buttons & 1) === 0) {
        cleanup();
        return;
      }
      const dx = moveEv.clientX - startX;
      const dy = moveEv.clientY - startY;

      if (!active) {
        if (Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
        active = true;
        tabEl._dockSuppressClick = true;
        doc.body?.classList.add("resizing", "dock-dragging");
        tabEl.classList.add("dock-tab-dragging");
        dragGhostEl.textContent = desc?.title || panelId;
        dragGhostEl.classList.add("visible");
      }

      moveEv.preventDefault();
      updateGhost(moveEv.clientX, moveEv.clientY);

      currentHit = hitTestDropTarget(panelId, moveEv.clientX, moveEv.clientY);
      if (currentHit) {
        showDropOverlayRect(currentHit.overlayRect, currentHit.isTabIndicator);
      } else {
        dropOverlayEl.classList.remove("visible", "dock-drop-tab-indicator");
      }
    }

    function cleanup() {
      if (finished) return;
      finished = true;
      activeDragCleanup = null;

      doc.body?.classList.remove("dock-drag-pending");
      if (active) {
        doc.body?.classList.remove("resizing", "dock-dragging");
        tabEl.classList.remove("dock-tab-dragging");
        hideDropFeedback();
        setTimeout(() => {
          tabEl._dockSuppressClick = false;
        }, 0);
      }
      if (win) {
        win.removeEventListener("pointermove", onMove);
        win.removeEventListener("pointerup", onUp);
        win.removeEventListener("pointercancel", onCancel);
        win.removeEventListener("keydown", onKeydown);
        win.removeEventListener("blur", onCancel);
      }
    }

    function onUp(upEv) {
      if (finished || upEv.pointerId !== pointerId) return;
      const hit = active ? currentHit : null;
      const wasActive = active;
      cleanup();

      if (wasActive && hit) {
        callbacks.movePanel(panelId, hit.targetLeafId, hit.zone, {
          insertIndex: hit.insertIndex,
        });
      }
    }

    function onCancel(cancelEv) {
      if (cancelEv && cancelEv.pointerId != null && cancelEv.pointerId !== pointerId) return;
      cleanup();
    }

    function onKeydown(keyEv) {
      if (keyEv.key === "Escape") {
        cleanup();
      }
    }

    activeDragCleanup = cleanup;
    if (win) {
      win.addEventListener("pointermove", onMove);
      win.addEventListener("pointerup", onUp);
      win.addEventListener("pointercancel", onCancel);
      win.addEventListener("keydown", onKeydown);
      win.addEventListener("blur", onCancel);
    }
  }

  function destroy() {
    activeSplitterCleanup?.();
    activeDragCleanup?.();
    dropOverlayEl.remove();
    dragGhostEl.remove();
  }

  return {
    startSplitterDrag,
    handleSplitterKeydown,
    startTabDrag,
    destroy,
  };
}
