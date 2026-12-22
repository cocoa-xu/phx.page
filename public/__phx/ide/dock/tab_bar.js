// Leaf header/tab strip rendering, leaf actions, and panel body mounting.

import {
  buildCloseIcon,
  buildMaximizeIcon,
  buildRestoreIcon,
  buildPlusIcon,
  buildFilesDrawerIcon,
  resolveTabIconNode,
} from "./icons.js";
import { collectPanelIds } from "./tree_model.js";
import { createTabContextMenuController } from "./tab_context_menu.js";

export function createTabBarController({
  doc,
  win,
  parkEl,
  state,
  panelRegistry,
  leafDomMap,
  portalSlotEls,
  callbacks,
}) {
  const ctxMenu = createTabContextMenuController({
    doc,
    win,
    state,
    panelRegistry,
    callbacks,
  });

  function createLeafElement(leafId, isMaximizedView = false) {
    const leafEl = doc.createElement("section");
    leafEl.className = isMaximizedView ? "dock-leaf dock-leaf-maximized" : "dock-leaf";
    leafEl.setAttribute("data-leaf-id", leafId);

    const headerEl = doc.createElement("header");
    headerEl.className = "dock-leaf-header";
    headerEl.setAttribute("data-leaf-id", leafId);

    const filesBtnEl = doc.createElement("button");
    filesBtnEl.type = "button";
    filesBtnEl.className = "dock-leaf-files-btn dock-hidden";
    filesBtnEl.title = "Open Files Drawer";
    filesBtnEl.setAttribute("aria-label", "Open Files Drawer");
    filesBtnEl.appendChild(buildFilesDrawerIcon(doc));
    const filesLabelEl = doc.createElement("span");
    filesLabelEl.textContent = "Files";
    filesBtnEl.appendChild(filesLabelEl);

    const tabsEl = doc.createElement("div");
    tabsEl.className = "dock-tabs";
    tabsEl.setAttribute("role", "tablist");

    const actionsEl = doc.createElement("div");
    actionsEl.className = "dock-leaf-actions";

    const toolsEl = doc.createElement("div");
    toolsEl.className = "dock-leaf-tools";

    const newTermBtnEl = doc.createElement("button");
    newTermBtnEl.type = "button";
    newTermBtnEl.className = "dock-leaf-new-term-btn dock-hidden";
    newTermBtnEl.title = "New Terminal";
    newTermBtnEl.setAttribute("aria-label", "New Terminal");
    newTermBtnEl.appendChild(buildPlusIcon(doc));

    const maxBtnEl = doc.createElement("button");
    maxBtnEl.type = "button";
    maxBtnEl.className = "dock-leaf-max-btn";

    actionsEl.appendChild(toolsEl);
    actionsEl.appendChild(newTermBtnEl);
    actionsEl.appendChild(maxBtnEl);
    headerEl.appendChild(filesBtnEl);
    headerEl.appendChild(tabsEl);
    headerEl.appendChild(actionsEl);

    const bodyEl = doc.createElement("div");
    bodyEl.className = "dock-leaf-body";
    bodyEl.setAttribute("data-leaf-id", leafId);

    leafEl.appendChild(headerEl);
    leafEl.appendChild(bodyEl);

    leafEl.addEventListener(
      "pointerdown",
      () => {
        if (state.destroyed) return;
        const curLeafId = leafEl.getAttribute("data-leaf-id");
        const curPanelId = leafEl.getAttribute("data-active-panel") || null;
        if (curLeafId) callbacks.recordActiveLeaf(curLeafId, curPanelId);
      },
      { passive: true }
    );

    const dom = {
      el: leafEl,
      headerEl,
      filesBtnEl,
      tabsEl,
      toolsEl,
      newTermBtnEl,
      maxBtnEl,
      bodyEl,
      renderedPortalSlot: null,
      renderedPortalFor: null,
    };
    leafEl._dockType = "leaf";
    leafEl._dockId = leafId;
    leafEl._dockLeafDom = dom;
    return dom;
  }

  function handleTabActivation(tabEl, panelId) {
    const ms = state.mobileSplit;
    if (ms) {
      const slotRole =
        typeof tabEl.closest === "function"
          ? tabEl.closest(".dock-mobile-split-pane")?.getAttribute("data-mobile-split-slot")
          : null;
      callbacks.activatePanel(panelId);
      if (
        slotRole === "primary" &&
        ms.primaryPanelId !== panelId &&
        ms.secondaryPanelId !== panelId
      ) {
        callbacks.setMobileSplit({ ...ms, primaryPanelId: panelId, focusedSlot: "primary" });
      } else if (
        slotRole === "secondary" &&
        ms.secondaryPanelId !== panelId &&
        ms.primaryPanelId !== panelId
      ) {
        callbacks.setMobileSplit({ ...ms, secondaryPanelId: panelId, focusedSlot: "secondary" });
      } else if (slotRole === "primary" || slotRole === "secondary") {
        callbacks.focusMobileSplitSlot(slotRole);
      }
      return;
    }
    if (state.maximizedPanelId && state.maximizedPanelId !== panelId) {
      callbacks.activatePanel(panelId);
      callbacks.setMaximized(panelId, { transient: state.maximizedTransient });
      return;
    }
    callbacks.activatePanel(panelId);
  }

  function buildTabElement(leafId, panelId, isActive, allowClose) {
    const desc = panelRegistry.get(panelId) || { title: panelId, closable: true };
    const panelKind = desc.kind || callbacks.inferPanelKind(panelId) || "";

    const tabEl = doc.createElement("div");
    const hasClose = desc.closable !== false && allowClose;
    const isDirty = Boolean(desc.dirty);
    tabEl.className = `dock-tab${isActive ? " active" : ""}${isDirty ? " dock-tab-dirty" : ""}${hasClose ? "" : " dock-tab-no-close"}`;
    tabEl.setAttribute("role", "tab");
    tabEl.setAttribute("aria-selected", isActive ? "true" : "false");
    tabEl.setAttribute("tabindex", isActive ? "0" : "-1");
    tabEl.setAttribute("data-panel-id", panelId);
    tabEl.setAttribute("data-leaf-id", leafId);
    if (panelKind) {
      tabEl.setAttribute("data-panel-kind", panelKind);
    }

    const iconSpec = desc.iconEl ?? desc.icon ?? null;
    if (iconSpec) {
      const iconNode = resolveTabIconNode(doc, iconSpec);
      if (iconNode) {
        const iconWrap = doc.createElement("span");
        iconWrap.className = "dock-tab-icon";
        iconWrap.appendChild(iconNode);
        tabEl.appendChild(iconWrap);
      }
    }

    const titleEl = doc.createElement("span");
    titleEl.className = "dock-tab-title";
    const tabTitle = desc.title || panelId;
    const tabTooltip = desc.tooltip || tabTitle;
    titleEl.textContent = tabTitle;
    titleEl.title = tabTooltip;
    tabEl.title = tabTooltip;
    tabEl.appendChild(titleEl);

    if (desc.badge) {
      const badgeEl = doc.createElement("span");
      badgeEl.className = "dock-tab-badge";
      badgeEl.textContent = String(desc.badge);
      tabEl.appendChild(badgeEl);
    }

    const dirtyDotEl = doc.createElement("span");
    dirtyDotEl.className = "dock-tab-dirty-dot";
    dirtyDotEl.title = "Unsaved changes";
    dirtyDotEl.setAttribute("aria-hidden", "true");
    tabEl.appendChild(dirtyDotEl);

    if (desc.closable !== false) {
      const closeBtn = doc.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = allowClose ? "dock-tab-close" : "dock-tab-close dock-hidden";
      closeBtn.disabled = !allowClose;
      const label = `Close ${desc.title || panelId}`;
      closeBtn.title = label;
      closeBtn.setAttribute("aria-label", label);
      closeBtn.appendChild(buildCloseIcon(doc));

      closeBtn.addEventListener("pointerdown", (ev) => {
        ev.stopPropagation();
      });
      closeBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        callbacks.closePanel(panelId);
      });
      tabEl.appendChild(closeBtn);
    }

    tabEl.addEventListener("pointerdown", (ev) => {
      if (ev.button === 1) {
        if (callbacks.canClosePanel(panelId)) {
          ev.preventDefault();
          callbacks.closePanel(panelId);
        }
        return;
      }
      if (ev.button !== 0) return;
      callbacks.startTabDrag(ev, panelId, leafId, tabEl);
    });

    tabEl.addEventListener("click", () => {
      if (tabEl._dockSuppressClick) {
        tabEl._dockSuppressClick = false;
        return;
      }
      handleTabActivation(tabEl, panelId);
    });

    tabEl.addEventListener("contextmenu", (ev) => {
      if (state.destroyed) return;
      ev.preventDefault();
      ev.stopPropagation();
      ctxMenu.openTabContextMenu(ev, leafId, panelId, tabEl);
    });

    tabEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        handleTabActivation(tabEl, panelId);
      }
    });

    return tabEl;
  }

  function clearStrayBodyNodes(bodyEl, keepNode) {
    for (const child of Array.from(bodyEl.childNodes)) {
      if (child === keepNode) continue;
      if (child.classList?.contains("dock-portal-slot")) {
        child.remove();
      } else {
        parkEl.appendChild(child);
      }
    }
  }

  function updateLeafDom(dom, leafNode, activeContentEls, activeToolsEls, viewOpts = false) {
    const isMaximizedView = typeof viewOpts === "boolean" ? viewOpts : Boolean(viewOpts?.isMaximizedView);
    const isMobileSplit = typeof viewOpts === "object" && Boolean(viewOpts?.isMobileSplit);
    const forcedActivePanelId = typeof viewOpts === "object" ? viewOpts?.forcedActivePanelId || null : null;
    const mobileToolsHostEl = typeof viewOpts === "object" ? viewOpts?.mobileToolsHostEl || null : null;
    const activePanelId = forcedActivePanelId || (isMaximizedView ? state.maximizedPanelId : leafNode.activeTab);
    const activeDesc = panelRegistry.get(activePanelId);
    const activeKind = callbacks.inferPanelKind(activePanelId) || "";
    const totalOpen = collectPanelIds(state.tree).length;

    dom.el.setAttribute("data-leaf-id", leafNode.id);
    dom.el.setAttribute("data-active-panel", activePanelId || "");
    dom.el.setAttribute("data-active-kind", activeKind);

    const showFilesBtn =
      !isMobileSplit &&
      typeof callbacks.onMobileFilesToggle === "function" &&
      activeKind === "file";
    dom.filesBtnEl.classList.toggle("dock-hidden", !showFilesBtn);
    dom.filesBtnEl.onclick = showFilesBtn
      ? (ev) => {
          ev.stopPropagation();
          callbacks.onMobileFilesToggle({ leafId: leafNode.id, activePanelId });
        }
      : null;

    // Rebuild lightweight tab strip
    dom.tabsEl.replaceChildren();
    let activeTabEl = null;
    for (const tabId of leafNode.tabs) {
      const desc = panelRegistry.get(tabId);
      const allowClose = totalOpen > 1 && desc?.closable !== false;
      const isActive = tabId === activePanelId;
      const tabEl = buildTabElement(leafNode.id, tabId, isActive, allowClose);
      if (isActive) activeTabEl = tabEl;
      dom.tabsEl.appendChild(tabEl);
    }

    // Keep active tab scrolled into view when tabs overflow
    if (activeTabEl) {
      const ensureActiveVisible = () => {
        if (state.destroyed || activeTabEl.parentNode !== dom.tabsEl) return;
        const viewW = dom.tabsEl.clientWidth;
        if (!(viewW > 0) || !(dom.tabsEl.scrollWidth > viewW)) return;
        const left = activeTabEl.offsetLeft;
        const right = left + activeTabEl.offsetWidth;
        if (right > dom.tabsEl.scrollLeft + viewW) {
          dom.tabsEl.scrollLeft = Math.max(0, right - viewW);
        } else if (left < dom.tabsEl.scrollLeft) {
          dom.tabsEl.scrollLeft = left;
        }
      };
      if (dom.tabsEl.clientWidth > 0) {
        ensureActiveVisible();
      } else if (win && typeof win.requestAnimationFrame === "function") {
        win.requestAnimationFrame(ensureActiveVisible);
      }
    }

    // Mount active panel headerToolsEl without destroying prior toolsEl
    const desiredTools = activeDesc?.headerToolsEl || null;
    const toolsTargetEl = isMobileSplit && mobileToolsHostEl ? mobileToolsHostEl : dom.toolsEl;
    if (isMobileSplit && mobileToolsHostEl) {
      while (dom.toolsEl.firstChild) parkEl.appendChild(dom.toolsEl.firstChild);
    }
    if (desiredTools) {
      activeToolsEls.add(desiredTools);
      if (desiredTools.parentNode !== toolsTargetEl) {
        while (toolsTargetEl.firstChild) parkEl.appendChild(toolsTargetEl.firstChild);
        toolsTargetEl.appendChild(desiredTools);
      }
    } else {
      while (toolsTargetEl.firstChild) parkEl.appendChild(toolsTargetEl.firstChild);
    }
    if (mobileToolsHostEl) {
      const showInlineTools = Boolean(desiredTools) && activePanelId !== "preview";
      mobileToolsHostEl.classList.toggle("dock-hidden", !showInlineTools);
    }

    // Terminal quick-add button when any tab in this leaf is a terminal
    const showNewTermBtn =
      !isMobileSplit &&
      typeof callbacks.onNewTerminal === "function" &&
      leafNode.tabs.some((tid) => callbacks.inferPanelKind(tid) === "terminal");
    dom.newTermBtnEl.classList.toggle("dock-hidden", !showNewTermBtn);
    dom.newTermBtnEl.onclick = showNewTermBtn
      ? (ev) => {
          ev.stopPropagation();
          callbacks.onNewTerminal({ targetLeafId: leafNode.id, activePanelId });
        }
      : null;

    // Maximize or restore button
    const isThisMax = Boolean(state.maximizedPanelId && state.maximizedPanelId === activePanelId);
    dom.maxBtnEl.className = isThisMax ? "dock-leaf-max-btn active" : "dock-leaf-max-btn";
    const maxTitle = isThisMax ? "Restore split layout" : `Maximize ${activeDesc?.title || activePanelId}`;
    dom.maxBtnEl.title = maxTitle;
    dom.maxBtnEl.setAttribute("aria-label", maxTitle);
    dom.maxBtnEl.setAttribute("aria-pressed", isThisMax ? "true" : "false");
    dom.maxBtnEl.replaceChildren(isThisMax ? buildRestoreIcon(doc) : buildMaximizeIcon(doc));
    dom.maxBtnEl.onclick = (ev) => {
      ev.stopPropagation();
      callbacks.toggleMaximized(activePanelId);
    };

    // Mount body content as a portal slot or regular element without detaching active nodes
    if (activeDesc?.portalEl) {
      clearStrayBodyNodes(dom.bodyEl, dom.renderedPortalSlot);
      if (!dom.renderedPortalSlot || dom.renderedPortalSlot.parentNode !== dom.bodyEl) {
        const slot = doc.createElement("div");
        slot.className = "dock-portal-slot";
        dom.bodyEl.appendChild(slot);
        dom.renderedPortalSlot = slot;
      }
      dom.renderedPortalSlot.setAttribute("data-portal-for", activePanelId);
      dom.renderedPortalFor = activePanelId;
      portalSlotEls.set(activePanelId, dom.renderedPortalSlot);
    } else if (activeDesc?.el) {
      activeContentEls.add(activeDesc.el);
      if (dom.renderedPortalSlot && dom.renderedPortalSlot.parentNode === dom.bodyEl) {
        dom.renderedPortalSlot.remove();
      }
      dom.renderedPortalSlot = null;
      dom.renderedPortalFor = null;

      if (activeDesc.el.parentNode !== dom.bodyEl) {
        clearStrayBodyNodes(dom.bodyEl, null);
        dom.bodyEl.appendChild(activeDesc.el);
      } else {
        clearStrayBodyNodes(dom.bodyEl, activeDesc.el);
      }
    } else {
      clearStrayBodyNodes(dom.bodyEl, null);
      dom.renderedPortalSlot = null;
      dom.renderedPortalFor = null;
    }

    if (!isMaximizedView && !isMobileSplit) {
      leafDomMap.set(leafNode.id, dom);
    }
  }

  return {
    createLeafElement,
    updateLeafDom,
    closeTabContextMenu: ctxMenu.closeTabContextMenu,
    openTabContextMenu: ctxMenu.openTabContextMenu,
    closeOtherPanels: ctxMenu.closeOtherPanels,
    closePanelsToRight: ctxMenu.closePanelsToRight,
    closePanelsToLeft: ctxMenu.closePanelsToLeft,
    closeAllPanelsInLeaf: ctxMenu.closeAllPanelsInLeaf,
    destroy: ctxMenu.destroy,
  };
}
