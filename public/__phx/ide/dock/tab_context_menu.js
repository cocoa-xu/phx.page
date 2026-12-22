// Tab context menu UI and batch close actions (Close, Others, Right, Left, All).

import { collectPanelIds, findLeafById, findLeafByPanel } from "./tree_model.js";

export function createTabContextMenuController({
  doc,
  win,
  state,
  panelRegistry,
  callbacks,
}) {
  let activeTabMenuCleanup = null;

  function closeTabContextMenu({ restoreFocus = false } = {}) {
    if (typeof activeTabMenuCleanup === "function") {
      const fn = activeTabMenuCleanup;
      activeTabMenuCleanup = null;
      fn(restoreFocus);
    }
  }

  function closeOtherPanels(panelId) {
    if (state.destroyed || !state.tree) return 0;
    const leaf = findLeafByPanel(state.tree, panelId);
    if (!leaf) return 0;
    const targets = leaf.tabs.filter(
      (id) => id !== panelId && panelRegistry.get(id)?.closable !== false
    );
    let closed = 0;
    for (const id of targets) {
      if (callbacks.closePanel(id)) closed += 1;
    }
    if (closed > 0 && findLeafByPanel(state.tree, panelId)) {
      callbacks.activatePanel(panelId);
    }
    return closed;
  }

  function closePanelsToRight(panelId) {
    if (state.destroyed || !state.tree) return 0;
    const leaf = findLeafByPanel(state.tree, panelId);
    if (!leaf) return 0;
    const idx = leaf.tabs.indexOf(panelId);
    if (idx < 0) return 0;
    const targets = leaf.tabs
      .slice(idx + 1)
      .filter((id) => panelRegistry.get(id)?.closable !== false);
    let closed = 0;
    for (const id of targets) {
      if (callbacks.closePanel(id)) closed += 1;
    }
    return closed;
  }

  function closePanelsToLeft(panelId) {
    if (state.destroyed || !state.tree) return 0;
    const leaf = findLeafByPanel(state.tree, panelId);
    if (!leaf) return 0;
    const idx = leaf.tabs.indexOf(panelId);
    if (idx <= 0) return 0;
    const targets = leaf.tabs
      .slice(0, idx)
      .filter((id) => panelRegistry.get(id)?.closable !== false);
    let closed = 0;
    for (const id of targets) {
      if (callbacks.closePanel(id)) closed += 1;
    }
    return closed;
  }

  function closeAllPanelsInLeaf(leafId) {
    if (state.destroyed || !state.tree) return 0;
    const leaf = findLeafById(state.tree, leafId);
    if (!leaf) return 0;
    const targets = leaf.tabs.filter((id) => panelRegistry.get(id)?.closable !== false);
    let closed = 0;
    for (const id of targets) {
      if (callbacks.closePanel(id)) closed += 1;
    }
    return closed;
  }

  function openTabContextMenu(ev, leafId, panelId, openerEl) {
    closeTabContextMenu();
    if (state.destroyed || !doc?.body || !state.tree) return;
    const leaf = findLeafByPanel(state.tree, panelId) || findLeafById(state.tree, leafId);
    if (!leaf) return;
    const idx = leaf.tabs.indexOf(panelId);
    if (idx < 0) return;

    const totalOpen = collectPanelIds(state.tree).length;
    const isClosable = (id) => panelRegistry.get(id)?.closable !== false;
    const canCloseSelf = callbacks.canClosePanel(panelId);
    const hasOthers = leaf.tabs.some((id) => id !== panelId && isClosable(id));
    const hasRight = leaf.tabs.slice(idx + 1).some(isClosable);
    const hasLeft = leaf.tabs.slice(0, idx).some(isClosable);
    const hasAnyClosable = totalOpen > 1 && leaf.tabs.some(isClosable);

    const menuEl = doc.createElement("div");
    menuEl.className = "dock-tab-ctx-menu";
    menuEl.setAttribute("role", "menu");
    menuEl.setAttribute("aria-label", "Tab actions");

    const items = [
      { label: "Close", enabled: canCloseSelf, run: () => callbacks.closePanel(panelId) },
      { label: "Close Others", enabled: hasOthers, run: () => closeOtherPanels(panelId) },
      { label: "Close to the Right", enabled: hasRight, run: () => closePanelsToRight(panelId) },
      { label: "Close to the Left", enabled: hasLeft, run: () => closePanelsToLeft(panelId) },
      { separator: true },
      { label: "Close All", enabled: hasAnyClosable, run: () => closeAllPanelsInLeaf(leaf.id) },
    ];

    const buttons = [];
    for (const item of items) {
      if (item.separator) {
        const sep = doc.createElement("div");
        sep.className = "dock-tab-ctx-sep";
        sep.setAttribute("role", "separator");
        menuEl.appendChild(sep);
        continue;
      }
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = "dock-tab-ctx-item";
      btn.setAttribute("role", "menuitem");
      btn.textContent = item.label;
      btn.disabled = !item.enabled;
      btn.addEventListener("click", (clickEv) => {
        clickEv.stopPropagation();
        if (btn.disabled) return;
        closeTabContextMenu();
        item.run();
      });
      menuEl.appendChild(btn);
      if (item.enabled) buttons.push(btn);
    }

    doc.body.appendChild(menuEl);
    const rect = menuEl.getBoundingClientRect();
    const vw = win?.innerWidth || 1024;
    const vh = win?.innerHeight || 768;
    const pad = 8;
    const rawX = typeof ev?.clientX === "number" ? ev.clientX : 0;
    const rawY = typeof ev?.clientY === "number" ? ev.clientY : 0;
    const left = Math.max(pad, Math.min(rawX, vw - rect.width - pad));
    const top = Math.max(pad, Math.min(rawY, vh - rect.height - pad));
    menuEl.style.left = `${Math.round(left)}px`;
    menuEl.style.top = `${Math.round(top)}px`;

    const onPointerDown = (pe) => {
      if (!menuEl.contains(pe.target)) closeTabContextMenu();
    };
    const onContextOutside = (ce) => {
      if (!menuEl.contains(ce.target)) closeTabContextMenu();
    };
    const onKeyDown = (ke) => {
      if (ke.key === "Escape") {
        ke.preventDefault();
        closeTabContextMenu({ restoreFocus: true });
        return;
      }
      if (buttons.length === 0) return;
      const curIdx = buttons.indexOf(doc.activeElement);
      if (ke.key === "ArrowDown") {
        ke.preventDefault();
        buttons[(curIdx + 1) % buttons.length]?.focus();
      } else if (ke.key === "ArrowUp") {
        ke.preventDefault();
        buttons[(curIdx <= 0 ? buttons.length : curIdx) - 1]?.focus();
      } else if (ke.key === "Home") {
        ke.preventDefault();
        buttons[0]?.focus();
      } else if (ke.key === "End") {
        ke.preventDefault();
        buttons[buttons.length - 1]?.focus();
      }
    };
    const onDismiss = (de) => {
      if (de?.target && menuEl.contains(de.target)) return;
      closeTabContextMenu();
    };

    doc.addEventListener("pointerdown", onPointerDown, true);
    doc.addEventListener("contextmenu", onContextOutside, true);
    doc.addEventListener("keydown", onKeyDown, true);
    win?.addEventListener("blur", onDismiss);
    win?.addEventListener("resize", onDismiss);
    win?.addEventListener("scroll", onDismiss, true);

    activeTabMenuCleanup = (restoreFocus = false) => {
      doc.removeEventListener("pointerdown", onPointerDown, true);
      doc.removeEventListener("contextmenu", onContextOutside, true);
      doc.removeEventListener("keydown", onKeyDown, true);
      win?.removeEventListener("blur", onDismiss);
      win?.removeEventListener("resize", onDismiss);
      win?.removeEventListener("scroll", onDismiss, true);
      if (menuEl.parentNode) menuEl.remove();
      if (restoreFocus && openerEl && openerEl.isConnected && typeof openerEl.focus === "function") {
        openerEl.focus();
      }
    };

    if (buttons.length > 0) {
      buttons[0].focus();
    }
  }

  return {
    closeTabContextMenu,
    openTabContextMenu,
    closeOtherPanels,
    closePanelsToRight,
    closePanelsToLeft,
    closeAllPanelsInLeaf,
    destroy: () => closeTabContextMenu(),
  };
}
