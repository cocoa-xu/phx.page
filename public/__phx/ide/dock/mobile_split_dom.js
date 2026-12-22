// Mobile split pane DOM builders, collapsed edge strips, and splitter drag handlers.

import {
  buildFilesDrawerIcon,
  buildMobileChevronIcon,
  buildMobileSwapIcon,
  buildMobileCloseIcon,
  buildMobilePlusIcon,
} from "./icons.js";
import { clampRatio } from "./tree_model.js";
import {
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "./persistence.js";

export function resolveMobileSplitLabel(
  panelId,
  panelRegistry,
  inferPanelKind,
  getMobileSplitPanelLabel
) {
  const desc = panelRegistry.get(panelId);
  if (typeof getMobileSplitPanelLabel === "function") {
    const custom = getMobileSplitPanelLabel(panelId, desc);
    if (typeof custom === "string" && custom.length > 0) return custom;
  }
  if (typeof desc?.mobileLabel === "string" && desc.mobileLabel.length > 0) {
    return desc.mobileLabel;
  }
  if (panelId === "preview") return "Preview";
  if (panelId === "agent") return "AI";
  if (panelId === "debugger") return "LiveDebugger";
  if (panelId === "database") return "Database";
  if (panelId === "env") return "Env";
  if (panelId === "logs") return "Logs";
  const kind = inferPanelKind(panelId);
  if (kind === "file") return "Code";
  if (kind === "terminal") return "Terminal";
  return desc?.title || panelId || "";
}

export function createMobilePaneBar(doc, slot, handlers) {
  const barEl = doc.createElement("div");
  barEl.className = "dock-mobile-pane-bar";
  barEl.setAttribute("data-mobile-pane-bar", slot);

  const leftEl = doc.createElement("div");
  leftEl.className = "dock-mobile-pane-left";

  const pickerBtnEl = doc.createElement("button");
  pickerBtnEl.type = "button";
  pickerBtnEl.className = "dock-mobile-pane-picker";
  pickerBtnEl.setAttribute("data-mobile-picker-slot", slot);
  pickerBtnEl.setAttribute("aria-haspopup", "dialog");

  const focusDotEl = doc.createElement("span");
  focusDotEl.className = "dock-mobile-pane-focus-dot";
  focusDotEl.setAttribute("aria-hidden", "true");

  const pickerLabelEl = doc.createElement("span");
  pickerLabelEl.className = "dock-mobile-pane-picker-label";

  const pickerChevronEl = doc.createElement("span");
  pickerChevronEl.className = "dock-mobile-pane-picker-chevron";
  pickerChevronEl.setAttribute("aria-hidden", "true");
  pickerChevronEl.appendChild(buildMobileChevronIcon(doc, "down", 13));

  pickerBtnEl.appendChild(focusDotEl);
  pickerBtnEl.appendChild(pickerLabelEl);
  pickerBtnEl.appendChild(pickerChevronEl);

  const filesBtnEl = doc.createElement("button");
  filesBtnEl.type = "button";
  filesBtnEl.className = "dock-leaf-files-btn dock-mobile-pane-files-btn dock-hidden";
  filesBtnEl.title = "Open Files Drawer";
  filesBtnEl.setAttribute("aria-label", "Open Files Drawer");
  filesBtnEl.appendChild(buildFilesDrawerIcon(doc));
  const filesLabelEl = doc.createElement("span");
  filesLabelEl.textContent = "Files";
  filesBtnEl.appendChild(filesLabelEl);

  const newTermBtnEl = doc.createElement("button");
  newTermBtnEl.type = "button";
  newTermBtnEl.className = "dock-mobile-pane-new-term-btn dock-hidden";
  newTermBtnEl.title = "New Terminal";
  newTermBtnEl.setAttribute("aria-label", "New Terminal");
  newTermBtnEl.appendChild(buildMobilePlusIcon(doc, 13));

  leftEl.appendChild(pickerBtnEl);
  leftEl.appendChild(filesBtnEl);
  leftEl.appendChild(newTermBtnEl);

  const toolsEl = doc.createElement("div");
  toolsEl.className = "dock-mobile-pane-tools dock-hidden";

  const actionsEl = doc.createElement("div");
  actionsEl.className = "dock-mobile-pane-actions";

  let swapBtnEl = null;
  if (slot === "primary") {
    swapBtnEl = doc.createElement("button");
    swapBtnEl.type = "button";
    swapBtnEl.className = "dock-mobile-pane-action-btn dock-mobile-pane-swap-btn";
    swapBtnEl.title = "Swap panes";
    swapBtnEl.setAttribute("aria-label", "Swap panes");
    swapBtnEl.appendChild(buildMobileSwapIcon(doc, "vertical", 14));
    swapBtnEl.addEventListener("pointerdown", (ev) => {
      ev.stopPropagation();
    });
    swapBtnEl.addEventListener("click", (ev) => {
      ev.stopPropagation();
      handlers.onSwapClick();
    });
    actionsEl.appendChild(swapBtnEl);
  }

  const collapseBtnEl = doc.createElement("button");
  collapseBtnEl.type = "button";
  collapseBtnEl.className = "dock-mobile-pane-action-btn dock-mobile-pane-collapse-btn";
  collapseBtnEl.title = "Collapse pane";
  collapseBtnEl.setAttribute("aria-label", "Collapse pane");
  collapseBtnEl.setAttribute("data-mobile-collapse-slot", slot);
  collapseBtnEl.appendChild(buildMobileChevronIcon(doc, slot === "primary" ? "up" : "down", 14));
  collapseBtnEl.addEventListener("pointerdown", (ev) => {
    ev.stopPropagation();
  });
  collapseBtnEl.addEventListener("click", (ev) => {
    ev.stopPropagation();
    handlers.onCollapseClick(slot);
  });
  actionsEl.appendChild(collapseBtnEl);

  pickerBtnEl.addEventListener("click", (ev) => {
    ev.stopPropagation();
    handlers.onPickerClick(slot);
  });

  barEl.appendChild(leftEl);
  barEl.appendChild(toolsEl);
  barEl.appendChild(actionsEl);

  return {
    el: barEl,
    leftEl,
    pickerBtnEl,
    pickerLabelEl,
    filesBtnEl,
    newTermBtnEl,
    toolsEl,
    actionsEl,
    swapBtnEl,
    collapseBtnEl,
  };
}

export function createMobileCollapsedBar(doc, slot, handlers) {
  const barEl = doc.createElement("div");
  barEl.className = `dock-mobile-collapsed-bar dock-mobile-collapsed-${slot} dock-mobile-collapsed-vertical dock-hidden`;
  barEl.setAttribute("data-mobile-collapsed-slot", slot);

  const expandBtnEl = doc.createElement("button");
  expandBtnEl.type = "button";
  expandBtnEl.className = "dock-mobile-collapsed-expand";
  expandBtnEl.setAttribute("data-mobile-expand-slot", slot);

  const chevronEl = doc.createElement("span");
  chevronEl.className = "dock-mobile-collapsed-chevron";
  chevronEl.setAttribute("aria-hidden", "true");
  chevronEl.appendChild(buildMobileChevronIcon(doc, slot === "primary" ? "down" : "up", 14));

  const labelEl = doc.createElement("span");
  labelEl.className = "dock-mobile-collapsed-label";

  const hintEl = doc.createElement("span");
  hintEl.className = "dock-mobile-collapsed-hint";
  hintEl.textContent = "Tap to expand";

  expandBtnEl.appendChild(chevronEl);
  expandBtnEl.appendChild(labelEl);
  expandBtnEl.appendChild(hintEl);

  expandBtnEl.addEventListener("click", (ev) => {
    ev.stopPropagation();
    handlers.onExpandClick(slot);
  });

  const closeBtnEl = doc.createElement("button");
  closeBtnEl.type = "button";
  closeBtnEl.className = "dock-mobile-collapsed-close";
  closeBtnEl.title = "Close split pane";
  closeBtnEl.setAttribute("aria-label", "Close split pane");
  closeBtnEl.setAttribute("data-mobile-close-split-slot", slot);
  closeBtnEl.appendChild(buildMobileCloseIcon(doc, 14));

  closeBtnEl.addEventListener("click", (ev) => {
    ev.stopPropagation();
    handlers.onCloseClick(slot);
  });

  barEl.appendChild(expandBtnEl);
  barEl.appendChild(closeBtnEl);

  return {
    el: barEl,
    expandBtnEl,
    chevronEl,
    labelEl,
    hintEl,
    closeBtnEl,
  };
}

export function updateMobilePaneBar(doc, bar, slot, dir, panelId, leafId, collapsedSlot, helpers) {
  const label = helpers.resolveLabel(panelId);
  const kind = helpers.inferPanelKind(panelId) || "";
  const posName =
    dir === "horizontal"
      ? slot === "primary"
        ? "Left pane"
        : "Right pane"
      : slot === "primary"
        ? "Top pane"
        : "Bottom pane";

  bar.pickerLabelEl.textContent = label;
  bar.pickerBtnEl.setAttribute("aria-label", `Choose panel for ${posName}, ${label}`);
  bar.pickerBtnEl.title = `Choose panel for ${posName}`;

  const showFiles = typeof helpers.onMobileFilesToggle === "function" && kind === "file";
  bar.filesBtnEl.classList.toggle("dock-hidden", !showFiles);
  if (showFiles) {
    bar.filesBtnEl.onclick = (ev) => {
      ev.stopPropagation();
      helpers.focusSlot(slot);
      helpers.onMobileFilesToggle({ leafId, activePanelId: panelId, slot });
    };
  } else {
    bar.filesBtnEl.onclick = null;
  }

  const showNewTerm = typeof helpers.onNewTerminal === "function" && kind === "terminal";
  bar.newTermBtnEl.classList.toggle("dock-hidden", !showNewTerm);
  if (showNewTerm) {
    bar.newTermBtnEl.onclick = (ev) => {
      ev.stopPropagation();
      helpers.focusSlot(slot);
      helpers.onNewTerminal({ targetLeafId: leafId, activePanelId: panelId, slot });
    };
  } else {
    bar.newTermBtnEl.onclick = null;
  }

  const canCollapseOrSwap = !collapsedSlot;
  if (bar.swapBtnEl) {
    bar.swapBtnEl.classList.toggle("dock-hidden", !canCollapseOrSwap);
    bar.swapBtnEl.disabled = !canCollapseOrSwap;
    bar.swapBtnEl.replaceChildren(buildMobileSwapIcon(doc, dir, 14));
  }

  const collapseChevronDir =
    dir === "horizontal"
      ? slot === "primary"
        ? "left"
        : "right"
      : slot === "primary"
        ? "up"
        : "down";
  bar.collapseBtnEl.classList.toggle("dock-hidden", !canCollapseOrSwap);
  bar.collapseBtnEl.disabled = !canCollapseOrSwap;
  bar.collapseBtnEl.replaceChildren(buildMobileChevronIcon(doc, collapseChevronDir, 14));
}

export function updateMobileCollapsedBar(doc, bar, slot, dir, panelId, resolveLabel) {
  const label = resolveLabel(panelId);
  bar.el.className = `dock-mobile-collapsed-bar dock-mobile-collapsed-${slot} dock-mobile-collapsed-${dir}`;
  const expandDir =
    dir === "horizontal"
      ? slot === "primary"
        ? "right"
        : "left"
      : slot === "primary"
        ? "down"
        : "up";
  bar.chevronEl.replaceChildren(buildMobileChevronIcon(doc, expandDir, 14));
  bar.labelEl.textContent = label;
  bar.expandBtnEl.setAttribute("aria-label", `Expand ${label} pane`);
  bar.expandBtnEl.title = `Expand ${label} pane`;
}

export function createMobileSplitterController({
  doc,
  win,
  mobileSplitLayerEl,
  state,
  getMobileSplitDom,
  applyRatioToDom,
  schedulePortalSync,
  syncPortals,
  onMobileSplitRatioChange,
}) {
  let activeCleanup = null;

  function startDrag(ev) {
    const mobileSplitDom = getMobileSplitDom();
    const ms = state.mobileSplit;
    if (state.destroyed || !ms || !mobileSplitDom || ms.collapsedSlot) return;
    if (ev.pointerType === "mouse" && ev.button !== 0) return;
    ev.preventDefault();
    ev.stopPropagation();
    activeCleanup?.();

    const { splitterEl } = mobileSplitDom;
    const dir = ms.direction === "horizontal" ? "horizontal" : "vertical";
    const isHoriz = dir === "horizontal";
    const layerRect = mobileSplitLayerEl.getBoundingClientRect();
    const splitterRect = splitterEl.getBoundingClientRect();
    const axisStart = isHoriz ? layerRect.left : layerRect.top;
    const splitterSize = isHoriz ? splitterRect.width : splitterRect.height;
    const axisLen = (isHoriz ? layerRect.width : layerRect.height) - splitterSize;
    if (axisLen <= 0) return;

    const halfSplitter = splitterSize / 2;
    const pointerId = ev.pointerId;
    const cursorClass = isHoriz ? "resizing-col" : "resizing-row";

    try {
      splitterEl.setPointerCapture?.(pointerId);
    } catch {
      // Synthetic events or unsupported environments
    }

    doc.body?.classList?.add("resizing", cursorClass);
    splitterEl.classList.add("dragging");

    let finished = false;
    let moved = false;

    function onMove(moveEv) {
      if (finished || !state.mobileSplit) return;
      if (pointerId != null && moveEv.pointerId != null && moveEv.pointerId !== pointerId) return;
      const pos = isHoriz ? moveEv.clientX : moveEv.clientY;
      const rawRatio = (pos - axisStart - halfSplitter) / axisLen;
      const nextRatio = clampRatio(
        rawRatio,
        MIN_MOBILE_SPLIT_RATIO,
        MAX_MOBILE_SPLIT_RATIO,
        DEFAULT_MOBILE_SPLIT_RATIO
      );
      if (Math.abs(nextRatio - state.mobileSplit.ratio) > 1e-4) {
        state.mobileSplit = { ...state.mobileSplit, ratio: nextRatio };
        moved = true;
        applyRatioToDom(nextRatio);
        schedulePortalSync();
      }
    }

    function finish(endEv) {
      if (endEv && pointerId != null && endEv.pointerId != null && endEv.pointerId !== pointerId) {
        return;
      }
      if (finished) return;
      finished = true;
      activeCleanup = null;

      try {
        if (pointerId != null && splitterEl.hasPointerCapture?.(pointerId)) {
          splitterEl.releasePointerCapture(pointerId);
        }
      } catch {
        // Ignore release errors on detached pointers
      }

      doc.body?.classList?.remove("resizing", cursorClass);
      splitterEl.classList.remove("dragging");

      if (win) {
        win.removeEventListener("pointermove", onMove);
        win.removeEventListener("pointerup", finish);
        win.removeEventListener("pointercancel", finish);
        win.removeEventListener("blur", finish);
      }
      splitterEl.removeEventListener("lostpointercapture", finish);

      syncPortals();
      if (moved && state.mobileSplit) {
        onMobileSplitRatioChange?.(state.mobileSplit.ratio, { ...state.mobileSplit });
      }
    }

    activeCleanup = finish;
    if (win) {
      win.addEventListener("pointermove", onMove);
      win.addEventListener("pointerup", finish);
      win.addEventListener("pointercancel", finish);
      win.addEventListener("blur", finish);
    }
    splitterEl.addEventListener("lostpointercapture", finish);
  }

  function handleKeydown(ev) {
    const ms = state.mobileSplit;
    if (state.destroyed || !ms || ms.collapsedSlot) return;
    const isHoriz = ms.direction === "horizontal";
    const decKey = isHoriz ? "ArrowLeft" : "ArrowUp";
    const incKey = isHoriz ? "ArrowRight" : "ArrowDown";
    if (ev.key !== decKey && ev.key !== incKey && ev.key !== "Home" && ev.key !== "End") return;
    ev.preventDefault();

    let targetRatio = ms.ratio;
    if (ev.key === decKey) targetRatio -= 0.03;
    else if (ev.key === incKey) targetRatio += 0.03;
    else targetRatio = DEFAULT_MOBILE_SPLIT_RATIO;

    const clamped = clampRatio(
      targetRatio,
      MIN_MOBILE_SPLIT_RATIO,
      MAX_MOBILE_SPLIT_RATIO,
      DEFAULT_MOBILE_SPLIT_RATIO
    );
    if (Math.abs(clamped - ms.ratio) > 1e-4) {
      state.mobileSplit = { ...ms, ratio: clamped };
      applyRatioToDom(clamped);
      syncPortals();
      onMobileSplitRatioChange?.(clamped, { ...state.mobileSplit });
    }
  }

  return {
    startDrag,
    handleKeydown,
    cancel: () => activeCleanup?.(),
  };
}
