// File Explorer tree DOM renderer, inline rename and create inputs,
// expand/collapse rows, conflict and dirty markers, and tree row navigation.

import {
  createSvgElement,
  buildMoreIcon,
  fileMeta,
  computeRenameSelectionEnd,
  parentDirOf,
  isValidEntryName,
  buildTreeNodes,
  sortedEntries,
} from "./editor_helpers.js";
import { buildFileMenuItems, buildFolderMenuItems } from "./context_menu.js";

function focusRelativeTreeRow(treeEl, currentRow, delta) {
  if (!treeEl || !currentRow) return;
  const rows = Array.from(treeEl.querySelectorAll(".tree-dir, .tree-file"));
  const idx = rows.indexOf(currentRow);
  if (idx === -1 || rows.length === 0) return;
  const next = rows[idx + delta];
  if (next && typeof next.focus === "function") {
    next.focus();
  }
}

export function createFileTreeRenderer({
  treeEl,
  docObj,
  winObj,
  menuCtrl,
  getState,
  onSaveMetric,
  onRenamePath,
  onCreateFile,
  onCreateFolder,
  actions,
  onBeforeRender = () => {},
  onAfterRender = () => {},
}) {
  function buildInlineRenameInput(fullPath, currentName, isDir) {
    const input = docObj.createElement("input");
    input.type = "text";
    input.className = "tree-inline-input";
    input.value = currentName;
    input.setAttribute(
      "aria-label",
      isDir ? `Rename folder ${currentName}` : `Rename file ${currentName}`
    );
    input.spellcheck = false;
    input.autocomplete = "off";

    let done = false;

    const cancel = () => {
      if (done) return;
      done = true;
      actions.clearInlineEdit();
      renderTree();
    };

    const commit = () => {
      if (done) return;
      const nextName = input.value.trim();
      if (!nextName || nextName === currentName) {
        cancel();
        return;
      }
      if (!isValidEntryName(nextName, false)) {
        input.classList.add("invalid");
        onSaveMetric("Invalid name (cannot contain /, \\, or ..)", "err");
        input.focus();
        return;
      }
      const parent = parentDirOf(fullPath);
      const nextPath = parent ? `${parent}/${nextName}` : nextName;
      done = true;
      actions.clearInlineEdit();
      renderTree();
      Promise.resolve(onRenamePath?.(fullPath, nextPath, isDir)).catch((err) => {
        onSaveMetric(`Rename failed (${err?.message || err})`, "err");
      });
    };

    input.addEventListener("input", () => {
      const v = input.value.trim();
      input.classList.toggle("invalid", Boolean(v) && !isValidEntryName(v, false));
    });
    input.addEventListener("click", (ev) => ev.stopPropagation());
    input.addEventListener("pointerdown", (ev) => ev.stopPropagation());
    input.addEventListener("keydown", (ev) => {
      ev.stopPropagation();
      if (ev.key === "Enter") {
        ev.preventDefault();
        commit();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        cancel();
      }
    });
    input.addEventListener("blur", () => {
      if (done) return;
      const v = input.value.trim();
      if (!v || v === currentName || !isValidEntryName(v, false)) {
        cancel();
      } else {
        commit();
      }
    });

    const focusSelect = () => {
      if (!input.isConnected) return;
      input.focus();
      const end = computeRenameSelectionEnd(currentName, isDir);
      try {
        input.setSelectionRange(0, end);
      } catch {
        input.select();
      }
    };
    if (winObj && typeof winObj.requestAnimationFrame === "function") {
      winObj.requestAnimationFrame(focusSelect);
    } else {
      focusSelect();
    }

    return input;
  }

  function buildInlineCreateRow(dirPath, isFolder, depth) {
    const row = docObj.createElement("div");
    row.className = "tree-row tree-inline-row";
    row.style.paddingLeft = `${(isFolder ? 8 : 18) + depth * 12}px`;

    if (isFolder) {
      const folderSvg = createSvgElement(
        {
          class: "tree-folder-ico",
          viewBox: "0 0 16 16",
          width: "13",
          height: "13",
          fill: "currentColor",
        },
        [
          [
            "path",
            {
              d: "M1.5 3A1.5 1.5 0 013 1.5h3.2c.4 0 .8.2 1.1.5l.8 1H13A1.5 1.5 0 0114.5 4.5v8A1.5 1.5 0 0113 14H3a1.5 1.5 0 01-1.5-1.5V3z",
            },
          ],
        ],
        docObj
      );
      row.appendChild(folderSvg);
    } else {
      const badge = docObj.createElement("span");
      badge.className = "file-badge ext-other";
      badge.textContent = "+";
      row.appendChild(badge);
    }

    const input = docObj.createElement("input");
    input.type = "text";
    input.className = "tree-inline-input";
    input.placeholder = isFolder ? "new_folder" : "new_file.ex";
    input.setAttribute("aria-label", isFolder ? "New folder name" : "New file name");
    input.spellcheck = false;
    input.autocomplete = "off";
    row.appendChild(input);

    let done = false;

    const cancel = () => {
      if (done) return;
      done = true;
      actions.clearInlineEdit();
      renderTree();
    };

    const commit = () => {
      if (done) return;
      const val = input.value.trim();
      if (!val) {
        cancel();
        return;
      }
      if (!isValidEntryName(val, true)) {
        input.classList.add("invalid");
        onSaveMetric("Invalid path (cannot contain .. or \\)", "err");
        input.focus();
        return;
      }
      const relPath = dirPath ? `${dirPath}/${val}` : val;
      done = true;
      actions.clearInlineEdit();
      renderTree();
      const cb = isFolder ? onCreateFolder : onCreateFile;
      Promise.resolve(cb?.(relPath)).catch((err) => {
        onSaveMetric(`Create failed (${err?.message || err})`, "err");
      });
    };

    input.addEventListener("input", () => {
      const v = input.value.trim();
      input.classList.toggle("invalid", Boolean(v) && !isValidEntryName(v, true));
    });
    input.addEventListener("keydown", (ev) => {
      ev.stopPropagation();
      if (ev.key === "Enter") {
        ev.preventDefault();
        commit();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        cancel();
      }
    });
    input.addEventListener("blur", () => {
      if (done) return;
      const v = input.value.trim();
      if (!v || !isValidEntryName(v, true)) {
        cancel();
      } else {
        commit();
      }
    });

    const focusInput = () => {
      if (input.isConnected) input.focus();
    };
    if (winObj && typeof winObj.requestAnimationFrame === "function") {
      winObj.requestAnimationFrame(focusInput);
    } else {
      focusInput();
    }

    return row;
  }

  function renderTree() {
    if (!treeEl || !docObj) return;
    menuCtrl.closeContextMenu({ restoreFocus: false });
    onBeforeRender();
    treeEl.replaceChildren();

    const { allFiles, emptyDirs, expandedDirs, inlineEdit, activePath, isDirty, hasConflict } =
      getState();

    const appFiles = allFiles.filter((f) => !f.startsWith("mnt/local/"));
    const localFiles = allFiles.filter((f) => f.startsWith("mnt/local/"));
    const appEmptyDirs = Array.from(emptyDirs).filter(
      (d) => d && d !== "mnt/local" && !d.startsWith("mnt/local/")
    );
    const localEmptyDirs = Array.from(emptyDirs)
      .filter((d) => d.startsWith("mnt/local/"))
      .map((d) => d.slice("mnt/local/".length));

    const renderSection = (title, files, sectionEmptyDirs, sectionCls, stripPrefix = "") => {
      const sec = docObj.createElement("div");
      sec.className = `tree-section ${sectionCls}`;

      const hdr = docObj.createElement("div");
      hdr.className = "tree-section-title";
      hdr.textContent = title;
      sec.appendChild(hdr);

      const tree = buildTreeNodes(
        files.map((f) => (stripPrefix ? f.slice(stripPrefix.length) : f)),
        sectionEmptyDirs
      );

      if (
        !stripPrefix &&
        inlineEdit &&
        (inlineEdit.mode === "create-file" || inlineEdit.mode === "create-folder") &&
        inlineEdit.dirPath === ""
      ) {
        sec.appendChild(buildInlineCreateRow("", inlineEdit.mode === "create-folder", 0));
      }

      const walk = (node, depth) => {
        for (const child of sortedEntries(node)) {
          const fullPath = stripPrefix ? `${stripPrefix}${child.path}` : child.path;

          if (child.type === "dir") {
            const isOpen = expandedDirs.has(fullPath);
            const isRenaming =
              inlineEdit &&
              inlineEdit.mode === "rename" &&
              inlineEdit.isDir &&
              inlineEdit.path === fullPath;

            const row = docObj.createElement("div");
            row.className = `tree-row tree-dir${isOpen ? " open" : ""}`;
            row.setAttribute("role", "button");
            row.setAttribute("tabindex", "0");
            row.setAttribute("aria-expanded", isOpen ? "true" : "false");
            row.dataset.dir = fullPath;
            row.dataset.path = fullPath;
            row.style.paddingLeft = `${8 + depth * 12}px`;
            row.title = fullPath;

            const chevSvg = createSvgElement(
              {
                class: "tree-chev",
                viewBox: "0 0 16 16",
                width: "12",
                height: "12",
                fill: "none",
                stroke: "currentColor",
                "stroke-width": "1.8",
              },
              [["path", { d: "M6 4l4 4-4 4" }]],
              docObj
            );
            const folderSvg = createSvgElement(
              {
                class: "tree-folder-ico",
                viewBox: "0 0 16 16",
                width: "13",
                height: "13",
                fill: "currentColor",
              },
              [
                [
                  "path",
                  {
                    d: "M1.5 3A1.5 1.5 0 013 1.5h3.2c.4 0 .8.2 1.1.5l.8 1H13A1.5 1.5 0 0114.5 4.5v8A1.5 1.5 0 0113 14H3a1.5 1.5 0 01-1.5-1.5V3z",
                  },
                ],
              ],
              docObj
            );

            if (isRenaming) {
              const inp = buildInlineRenameInput(fullPath, child.name, true);
              row.append(chevSvg, folderSvg, inp);
            } else {
              const nameSpan = docObj.createElement("span");
              nameSpan.className = "tree-name";
              nameSpan.textContent = child.name;

              const moreBtn = docObj.createElement("button");
              moreBtn.type = "button";
              moreBtn.className = "tree-more-btn";
              moreBtn.title = "Folder actions";
              moreBtn.setAttribute("aria-label", `Actions for folder ${child.name}`);
              moreBtn.setAttribute("aria-haspopup", "menu");
              moreBtn.appendChild(buildMoreIcon(docObj));

              moreBtn.addEventListener("click", (ev) => {
                ev.stopPropagation();
                menuCtrl.openContextMenu({
                  items: buildFolderMenuItems(fullPath, actions),
                  anchorEl: moreBtn,
                  rowEl: row,
                  openerEl: moreBtn,
                });
              });

              row.append(chevSvg, folderSvg, nameSpan, moreBtn);

              row.addEventListener("click", (ev) => {
                if (ev.target.closest(".tree-more-btn, .tree-inline-input")) return;
                actions.toggleDir(fullPath);
              });
              row.addEventListener("keydown", (ev) => {
                if (ev.target !== row) return;
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  actions.toggleDir(fullPath);
                } else if (ev.key === "ArrowRight" && !expandedDirs.has(fullPath)) {
                  ev.preventDefault();
                  actions.toggleDir(fullPath);
                } else if (ev.key === "ArrowLeft" && expandedDirs.has(fullPath)) {
                  ev.preventDefault();
                  actions.toggleDir(fullPath);
                } else if (ev.key === "ArrowDown") {
                  ev.preventDefault();
                  focusRelativeTreeRow(treeEl, row, 1);
                } else if (ev.key === "ArrowUp") {
                  ev.preventDefault();
                  focusRelativeTreeRow(treeEl, row, -1);
                } else if (ev.key === "F2") {
                  ev.preventDefault();
                  actions.startInlineRename(fullPath, true);
                }
              });
              row.addEventListener("contextmenu", (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                menuCtrl.openContextMenu({
                  items: buildFolderMenuItems(fullPath, actions),
                  x: ev.clientX,
                  y: ev.clientY,
                  rowEl: row,
                  openerEl: row,
                });
              });
            }

            sec.appendChild(row);
            if (isOpen) {
              if (
                inlineEdit &&
                (inlineEdit.mode === "create-file" || inlineEdit.mode === "create-folder") &&
                inlineEdit.dirPath === fullPath
              ) {
                sec.appendChild(
                  buildInlineCreateRow(fullPath, inlineEdit.mode === "create-folder", depth + 1)
                );
              }
              walk(child, depth + 1);
            }
          } else {
            const meta = fileMeta(child.name);
            const dirtyCls = isDirty(fullPath) ? " dirty" : "";
            const conflictCls = hasConflict(fullPath) ? " has-conflict" : "";
            const isRenaming =
              inlineEdit &&
              inlineEdit.mode === "rename" &&
              !inlineEdit.isDir &&
              inlineEdit.path === fullPath;

            const row = docObj.createElement("div");
            row.className = `tree-row tree-file${fullPath === activePath ? " active" : ""}${dirtyCls}${conflictCls}`;
            row.dataset.path = fullPath;
            row.setAttribute("tabindex", "0");
            row.style.paddingLeft = `${18 + depth * 12}px`;
            row.title = fullPath;

            const badgeSpan = docObj.createElement("span");
            badgeSpan.className = `file-badge ${meta.cls}`;
            badgeSpan.textContent = meta.badge;

            if (isRenaming) {
              const inp = buildInlineRenameInput(fullPath, child.name, false);
              row.append(badgeSpan, inp);
            } else {
              const nameSpan = docObj.createElement("span");
              nameSpan.className = "tree-name";
              nameSpan.textContent = child.name;

              const dirtyDot = docObj.createElement("span");
              dirtyDot.className = "dirty-dot";

              const moreBtn = docObj.createElement("button");
              moreBtn.type = "button";
              moreBtn.className = "tree-more-btn";
              moreBtn.title = "File actions";
              moreBtn.setAttribute("aria-label", `Actions for file ${child.name}`);
              moreBtn.setAttribute("aria-haspopup", "menu");
              moreBtn.appendChild(buildMoreIcon(docObj));

              moreBtn.addEventListener("click", (ev) => {
                ev.stopPropagation();
                menuCtrl.openContextMenu({
                  items: buildFileMenuItems(fullPath, actions),
                  anchorEl: moreBtn,
                  rowEl: row,
                  openerEl: moreBtn,
                });
              });

              row.append(badgeSpan, nameSpan, dirtyDot, moreBtn);
              row.addEventListener("click", (ev) => {
                if (ev.target.closest(".tree-more-btn, .tree-inline-input")) return;
                actions
                  .openFile(fullPath, { splitDir: ev.altKey ? "right" : null })
                  .catch((e) => console.error(e));
              });
              row.addEventListener("keydown", (ev) => {
                if (ev.target !== row) return;
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  actions
                    .openFile(fullPath, { splitDir: ev.altKey ? "right" : null })
                    .catch((e) => console.error(e));
                } else if (ev.key === "ArrowDown") {
                  ev.preventDefault();
                  focusRelativeTreeRow(treeEl, row, 1);
                } else if (ev.key === "ArrowUp") {
                  ev.preventDefault();
                  focusRelativeTreeRow(treeEl, row, -1);
                } else if (ev.key === "F2") {
                  ev.preventDefault();
                  actions.startInlineRename(fullPath, false);
                }
              });
              row.addEventListener("contextmenu", (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                menuCtrl.openContextMenu({
                  items: buildFileMenuItems(fullPath, actions),
                  x: ev.clientX,
                  y: ev.clientY,
                  rowEl: row,
                  openerEl: row,
                });
              });
            }

            sec.appendChild(row);
          }
        }
      };

      walk(tree, 0);
      treeEl.appendChild(sec);
    };

    renderSection("APP (/workspace/app)", appFiles, appEmptyDirs, "sec-app");
    if (localFiles.length > 0 || localEmptyDirs.length > 0) {
      renderSection(
        "LOCAL MOUNT (/mnt/local)",
        localFiles,
        localEmptyDirs,
        "sec-local",
        "mnt/local/"
      );
    }

    onAfterRender();
  }

  return { renderTree };
}
