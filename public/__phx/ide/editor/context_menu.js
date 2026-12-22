// Portaled viewport-clamped file explorer context menu with keyboard
// navigation, outside-click dismissal, and safe DOM construction.

import { buildCtxIcon } from "./editor_helpers.js";

const CTX_VIEWPORT_MARGIN = 8;
const CTX_PORTAL_Z = "320";

export function createContextMenuController({ docObj, winObj }) {
  let activeCtxMenuEl = null;
  let activeCtxRowEl = null;
  let activeCtxOpenerEl = null;
  let ctxCleanup = null;

  function closeContextMenu({ restoreFocus = false } = {}) {
    if (ctxCleanup) {
      ctxCleanup();
      ctxCleanup = null;
    }
    if (activeCtxMenuEl && activeCtxMenuEl.parentNode) {
      activeCtxMenuEl.remove();
    }
    activeCtxMenuEl = null;
    if (activeCtxRowEl) {
      activeCtxRowEl.classList.remove("menu-open");
      activeCtxRowEl = null;
    }
    const opener = activeCtxOpenerEl;
    activeCtxOpenerEl = null;
    if (restoreFocus && opener && opener.isConnected) {
      opener.focus();
    }
  }

  function openContextMenu({
    items,
    x = null,
    y = null,
    anchorEl = null,
    rowEl = null,
    openerEl = null,
  }) {
    if (!docObj?.body) return;
    closeContextMenu({ restoreFocus: false });

    const menuEl = docObj.createElement("div");
    menuEl.className = "wb-ctx-menu";
    menuEl.setAttribute("role", "menu");
    menuEl.style.zIndex = CTX_PORTAL_Z;

    const itemButtons = [];

    for (const item of items) {
      if (item.divider) {
        const div = docObj.createElement("div");
        div.className = "wb-ctx-divider";
        div.setAttribute("role", "separator");
        menuEl.appendChild(div);
        continue;
      }

      const btn = docObj.createElement("button");
      btn.type = "button";
      btn.setAttribute("role", "menuitem");
      btn.className = `wb-ctx-item${item.danger ? " danger" : ""}`;
      if (item.id) btn.setAttribute("data-action", item.id);

      const iconWrap = docObj.createElement("span");
      iconWrap.className = "wb-ctx-item-icon";
      const iconSvg = item.icon ? buildCtxIcon(item.icon, docObj) : null;
      if (iconSvg) iconWrap.appendChild(iconSvg);

      const labelSpan = docObj.createElement("span");
      labelSpan.className = "wb-ctx-item-label";
      labelSpan.textContent = item.label;

      btn.append(iconWrap, labelSpan);
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closeContextMenu({ restoreFocus: false });
        try {
          item.onSelect?.();
        } catch (err) {
          console.error(`[workbench] Context menu action failed (${item.label})`, err);
        }
      });

      itemButtons.push(btn);
      menuEl.appendChild(btn);
    }

    docObj.body.appendChild(menuEl);
    activeCtxMenuEl = menuEl;
    activeCtxRowEl = rowEl || null;
    activeCtxOpenerEl = openerEl || anchorEl || rowEl || null;
    if (activeCtxRowEl) {
      activeCtxRowEl.classList.add("menu-open");
    }

    // Clamp cleanly inside viewport
    const vw = winObj?.innerWidth || docObj.documentElement?.clientWidth || 1024;
    const vh = winObj?.innerHeight || docObj.documentElement?.clientHeight || 768;
    const maxW = Math.max(140, vw - CTX_VIEWPORT_MARGIN * 2);
    const maxH = Math.max(100, vh - CTX_VIEWPORT_MARGIN * 2);
    menuEl.style.maxWidth = `${maxW}px`;
    menuEl.style.maxHeight = `${maxH}px`;

    const rect = menuEl.getBoundingClientRect();
    const menuW = Math.min(rect.width || 210, maxW);
    const menuH = Math.min(rect.height || 240, maxH);

    let left = CTX_VIEWPORT_MARGIN;
    let top = CTX_VIEWPORT_MARGIN;

    if (typeof x === "number" && typeof y === "number") {
      left = x;
      top = y;
      if (left + menuW > vw - CTX_VIEWPORT_MARGIN) {
        left = Math.max(CTX_VIEWPORT_MARGIN, x - menuW);
      }
      if (top + menuH > vh - CTX_VIEWPORT_MARGIN) {
        top = Math.max(CTX_VIEWPORT_MARGIN, y - menuH);
      }
    } else if (anchorEl) {
      const aRect = anchorEl.getBoundingClientRect();
      left = aRect.left;
      if (left + menuW > vw - CTX_VIEWPORT_MARGIN) {
        left = Math.max(CTX_VIEWPORT_MARGIN, aRect.right - menuW);
      }
      const spaceBelow = vh - aRect.bottom - 4 - CTX_VIEWPORT_MARGIN;
      const spaceAbove = aRect.top - 4 - CTX_VIEWPORT_MARGIN;
      if (spaceBelow >= menuH || spaceBelow >= spaceAbove) {
        top = aRect.bottom + 4;
      } else {
        top = Math.max(CTX_VIEWPORT_MARGIN, aRect.top - 4 - menuH);
      }
    }

    left = Math.max(CTX_VIEWPORT_MARGIN, Math.min(left, vw - CTX_VIEWPORT_MARGIN - menuW));
    top = Math.max(CTX_VIEWPORT_MARGIN, Math.min(top, vh - CTX_VIEWPORT_MARGIN - menuH));

    menuEl.style.left = `${Math.round(left)}px`;
    menuEl.style.top = `${Math.round(top)}px`;

    const onMenuKeydown = (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        closeContextMenu({ restoreFocus: true });
        return;
      }
      if (itemButtons.length === 0) return;
      const idx = itemButtons.indexOf(docObj.activeElement);
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        itemButtons[(idx + 1 + itemButtons.length) % itemButtons.length].focus();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        itemButtons[(idx - 1 + itemButtons.length) % itemButtons.length].focus();
      } else if (ev.key === "Home") {
        ev.preventDefault();
        itemButtons[0].focus();
      } else if (ev.key === "End") {
        ev.preventDefault();
        itemButtons[itemButtons.length - 1].focus();
      } else if (ev.key === "Tab") {
        closeContextMenu({ restoreFocus: false });
      }
    };

    const onOutsidePointerDown = (ev) => {
      if (menuEl.contains(ev.target)) return;
      closeContextMenu({ restoreFocus: false });
    };

    const onDocKeydown = (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeContextMenu({ restoreFocus: true });
      }
    };

    const nodeCtor = typeof winObj?.Node === "function" ? winObj.Node : typeof Node === "function" ? Node : null;
    const onScrollOrResize = (ev) => {
      if (
        ev?.target &&
        (ev.target === menuEl || (nodeCtor && ev.target instanceof nodeCtor && menuEl.contains(ev.target)))
      ) {
        return;
      }
      closeContextMenu({ restoreFocus: false });
    };

    menuEl.addEventListener("keydown", onMenuKeydown);
    docObj.addEventListener("pointerdown", onOutsidePointerDown, true);
    docObj.addEventListener("keydown", onDocKeydown);
    winObj?.addEventListener("resize", onScrollOrResize, { passive: true });
    winObj?.addEventListener("blur", onScrollOrResize);
    winObj?.addEventListener("scroll", onScrollOrResize, { capture: true, passive: true });

    ctxCleanup = () => {
      menuEl.removeEventListener("keydown", onMenuKeydown);
      docObj.removeEventListener("pointerdown", onOutsidePointerDown, true);
      docObj.removeEventListener("keydown", onDocKeydown);
      winObj?.removeEventListener("resize", onScrollOrResize);
      winObj?.removeEventListener("blur", onScrollOrResize);
      winObj?.removeEventListener("scroll", onScrollOrResize, { capture: true });
    };

    if (itemButtons.length > 0) {
      itemButtons[0].focus({ preventScroll: true });
    }
  }

  return {
    openContextMenu,
    closeContextMenu,
  };
}

export function buildFileMenuItems(fullPath, actions) {
  return [
    {
      id: "open",
      label: "Open",
      icon: "open",
      onSelect: () => {
        actions.openFile(fullPath, { focus: true }).catch((e) => console.error(e));
      },
    },
    {
      id: "open-right",
      label: "Open to the Right",
      icon: "split-right",
      onSelect: () => {
        actions.openFile(fullPath, { splitDir: "right", focus: true }).catch((e) => console.error(e));
      },
    },
    {
      id: "open-down",
      label: "Open Below",
      icon: "split-down",
      onSelect: () => {
        actions.openFile(fullPath, { splitDir: "down", focus: true }).catch((e) => console.error(e));
      },
    },
    { divider: true },
    {
      id: "rename",
      label: "Rename...",
      icon: "rename",
      onSelect: () => {
        actions.startInlineRename(fullPath, false);
      },
    },
    {
      id: "duplicate",
      label: "Duplicate",
      icon: "duplicate",
      onSelect: () => {
        actions.onDuplicateFile?.(fullPath);
      },
    },
    {
      id: "download",
      label: "Download",
      icon: "download",
      onSelect: () => {
        actions.onDownloadPath?.(fullPath, false);
      },
    },
    {
      id: "copy-path",
      label: "Copy Relative Path",
      icon: "copy",
      onSelect: () => {
        actions.copyRelativePath(fullPath);
      },
    },
    { divider: true },
    {
      id: "delete",
      label: "Delete",
      icon: "delete",
      danger: true,
      onSelect: () => {
        actions.onDeletePath?.(fullPath, false);
      },
    },
  ];
}

export function buildFolderMenuItems(fullPath, actions) {
  return [
    {
      id: "new-file",
      label: "New File...",
      icon: "new-file",
      onSelect: () => {
        if (typeof actions.onCreateFile === "function") {
          actions.startInlineCreate(fullPath, "file");
        } else {
          actions.onNewFile?.(fullPath);
        }
      },
    },
    {
      id: "new-folder",
      label: "New Folder...",
      icon: "new-folder",
      onSelect: () => {
        if (typeof actions.onCreateFolder === "function") {
          actions.startInlineCreate(fullPath, "folder");
        } else {
          actions.onNewFolder?.(fullPath);
        }
      },
    },
    {
      id: "upload",
      label: "Upload Files / Folder Here...",
      icon: "upload",
      onSelect: () => {
        actions.onUploadToDir?.(fullPath);
      },
    },
    { divider: true },
    {
      id: "rename",
      label: "Rename...",
      icon: "rename",
      onSelect: () => {
        actions.startInlineRename(fullPath, true);
      },
    },
    {
      id: "download-folder",
      label: "Download Folder (.zip)",
      icon: "download",
      onSelect: () => {
        actions.onDownloadPath?.(fullPath, true);
      },
    },
    {
      id: "copy-path",
      label: "Copy Relative Path",
      icon: "copy",
      onSelect: () => {
        actions.copyRelativePath(fullPath);
      },
    },
    { divider: true },
    {
      id: "delete-folder",
      label: "Delete Folder",
      icon: "delete",
      danger: true,
      onSelect: () => {
        actions.onDeletePath?.(fullPath, true);
      },
    },
  ];
}

export function buildRootMenuItems(actions) {
  return [
    {
      id: "new-file",
      label: "New File...",
      icon: "new-file",
      onSelect: () => {
        if (typeof actions.onCreateFile === "function") {
          actions.startInlineCreate("", "file");
        } else {
          actions.onNewFile?.("");
        }
      },
    },
    {
      id: "new-folder",
      label: "New Folder...",
      icon: "new-folder",
      onSelect: () => {
        if (typeof actions.onCreateFolder === "function") {
          actions.startInlineCreate("", "folder");
        } else {
          actions.onNewFolder?.("");
        }
      },
    },
    {
      id: "upload",
      label: "Upload Files / Folder Here...",
      icon: "upload",
      onSelect: () => {
        actions.onUploadToDir?.("");
      },
    },
    { divider: true },
    {
      id: "collapse-all",
      label: "Collapse All Folders",
      icon: "collapse",
      onSelect: () => actions.collapseAll(),
    },
    {
      id: "expand-all",
      label: "Expand All Folders",
      icon: "expand",
      onSelect: () => actions.expandAll(),
    },
  ];
}
