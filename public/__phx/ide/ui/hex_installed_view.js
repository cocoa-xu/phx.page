// Pure filtering, pagination, and safe DOM rendering for the Installed tab
// inside #hex-picker-modal.

import { PROTECTED_CORE_DEPS } from "../shared/hex_package_tools.js";

export const HEX_INSTALLED_PAGE_SIZE = 6;

/**
 * Normalizes, filters, and paginates installed mix.exs dependencies.
 * Preserves declaration order from mix.exs so core dependencies stay predictable.
 *
 * @param {Map<string, string> | Array<[string, string]> | Array<{ name: string, spec: string }>} depsInput
 * @param {string} [query]
 * @param {number} [page]
 * @param {number} [pageSize]
 */
export function filterAndPaginateDeps(
  depsInput,
  query = "",
  page = 1,
  pageSize = HEX_INSTALLED_PAGE_SIZE
) {
  const all = [];
  if (depsInput instanceof Map) {
    for (const [name, spec] of depsInput.entries()) {
      all.push({
        name: String(name),
        spec: String(spec || ""),
        isCore: PROTECTED_CORE_DEPS.has(name),
      });
    }
  } else if (Array.isArray(depsInput)) {
    for (const entry of depsInput) {
      if (Array.isArray(entry)) {
        const name = String(entry[0] || "");
        if (!name) continue;
        all.push({
          name,
          spec: String(entry[1] || ""),
          isCore: PROTECTED_CORE_DEPS.has(name),
        });
      } else if (entry && typeof entry === "object" && entry.name) {
        const name = String(entry.name);
        all.push({
          name,
          spec: String(entry.spec || ""),
          isCore: PROTECTED_CORE_DEPS.has(name),
        });
      }
    }
  }

  const needle = String(query || "").trim().toLowerCase();
  const filtered = needle
    ? all.filter(
        (d) =>
          d.name.toLowerCase().includes(needle) ||
          d.spec.toLowerCase().includes(needle)
      )
    : all;

  const size = Math.max(1, Math.trunc(Number(pageSize) || HEX_INSTALLED_PAGE_SIZE));
  const totalPages = Math.max(1, Math.ceil(filtered.length / size));
  const safePage = Math.max(1, Math.min(totalPages, Math.trunc(Number(page) || 1)));
  const startIndex = (safePage - 1) * size;
  const items = filtered.slice(startIndex, startIndex + size);
  const endIndex = startIndex + items.length;

  return {
    items,
    total: all.length,
    filteredTotal: filtered.length,
    page: safePage,
    totalPages,
    startIndex,
    endIndex,
    query: needle,
  };
}

/**
 * Renders the paginated installed dependencies list with safe DOM nodes only.
 */
export function renderInstalledDepsView({
  doc,
  listEl,
  statusEl,
  paginationEl,
  prevBtn,
  nextBtn,
  pageInfoEl,
  countBadgeEl,
  depsMap,
  filterQuery = "",
  page = 1,
  pageSize = HEX_INSTALLED_PAGE_SIZE,
  busy = false,
  onRemoveDep = null,
}) {
  const view = filterAndPaginateDeps(depsMap, filterQuery, page, pageSize);

  if (countBadgeEl) {
    countBadgeEl.textContent = String(view.total);
  }

  if (statusEl) {
    statusEl.classList.remove("is-error");
    if (view.total === 0) {
      statusEl.textContent = "No dependencies found in mix.exs";
    } else if (view.filteredTotal === 0) {
      statusEl.textContent = `No installed dependencies match "${String(filterQuery || "").trim()}"`;
    } else if (view.query) {
      statusEl.textContent = `Showing ${view.startIndex + 1} to ${view.endIndex} of ${view.filteredTotal} matching (${view.total} installed)`;
    } else {
      statusEl.textContent = `Showing ${view.startIndex + 1} to ${view.endIndex} of ${view.total} installed dependencies`;
    }
  }

  if (paginationEl) {
    paginationEl.classList.toggle("hidden", view.totalPages <= 1);
  }
  if (pageInfoEl) {
    pageInfoEl.textContent = `Page ${view.page} of ${view.totalPages}`;
  }
  if (prevBtn) {
    prevBtn.disabled = view.page <= 1;
  }
  if (nextBtn) {
    nextBtn.disabled = view.page >= view.totalPages;
  }

  if (!listEl || !doc) return view;

  if (view.items.length === 0) {
    const empty = doc.createElement("div");
    empty.className = "hex-empty-state";
    empty.textContent =
      view.total === 0
        ? "Add packages from the Search tab to see them here."
        : "Try clearing the filter to view all installed dependencies.";
    listEl.replaceChildren(empty);
    return view;
  }

  const frag = doc.createDocumentFragment();
  for (const dep of view.items) {
    const row = doc.createElement("div");
    row.className = "hex-pkg-row hex-installed-row";
    row.setAttribute("role", "listitem");

    const main = doc.createElement("div");
    main.className = "hex-pkg-main";

    const head = doc.createElement("div");
    head.className = "hex-pkg-head";

    const nameEl = doc.createElement("span");
    nameEl.className = "hex-pkg-name";
    nameEl.textContent = dep.name;
    head.appendChild(nameEl);

    if (dep.spec) {
      const verEl = doc.createElement("span");
      verEl.className = "hex-pkg-ver";
      verEl.textContent = dep.spec;
      verEl.title = dep.spec;
      head.appendChild(verEl);
    }

    main.appendChild(head);

    const actions = doc.createElement("div");
    actions.className = "hex-pkg-actions";

    const docsLink = doc.createElement("a");
    docsLink.className = "hex-docs-link";
    docsLink.href = `https://hexdocs.pm/${encodeURIComponent(dep.name)}`;
    docsLink.target = "_blank";
    docsLink.rel = "noopener noreferrer";
    docsLink.textContent = "Docs";
    docsLink.title = `Open HexDocs for ${dep.name}`;
    actions.appendChild(docsLink);

    if (dep.isCore) {
      const coreTag = doc.createElement("span");
      coreTag.className = "hex-core-tag";
      coreTag.textContent = "Core";
      coreTag.title = "Required by phx.page runtime";
      actions.appendChild(coreTag);
    } else {
      const rmBtn = doc.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn sm hex-remove-btn";
      rmBtn.textContent = "Remove";
      rmBtn.disabled = Boolean(busy);
      rmBtn.setAttribute("aria-label", `Remove ${dep.name} from mix.exs`);
      rmBtn.addEventListener("click", () => {
        onRemoveDep?.(dep.name, rmBtn);
      });
      actions.appendChild(rmBtn);
    }

    row.append(main, actions);
    frag.appendChild(row);
  }

  listEl.replaceChildren(frag);
  return view;
}

/**
 * Renders Hex.pm search results with Add / Remove / Core actions using safe DOM nodes.
 */
export function renderSearchResultsView({
  doc,
  listEl,
  packages,
  hexMod,
  installedDeps,
  formatDownloadCount,
  hasVm,
  busy,
  onAddDep,
  onRemoveDep,
}) {
  if (!listEl || !doc) return;
  if (!Array.isArray(packages) || packages.length === 0) {
    listEl.replaceChildren();
    return;
  }

  const frag = doc.createDocumentFragment();
  for (const pkg of packages) {
    const row = doc.createElement("div");
    row.className = "hex-pkg-row";
    row.setAttribute("role", "listitem");

    const main = doc.createElement("div");
    main.className = "hex-pkg-main";

    const head = doc.createElement("div");
    head.className = "hex-pkg-head";

    const nameEl = doc.createElement("span");
    nameEl.className = "hex-pkg-name";
    nameEl.textContent = pkg.name;
    head.appendChild(nameEl);

    let reqSpec = "";
    try {
      reqSpec = pkg.version ? hexMod.computeRequirement(pkg.version) : "";
    } catch {
      reqSpec = pkg.version ? `~> ${pkg.version}` : "";
    }

    if (reqSpec) {
      const verEl = doc.createElement("span");
      verEl.className = "hex-pkg-ver";
      verEl.textContent = reqSpec;
      verEl.title = pkg.version ? `Latest ${pkg.version}` : reqSpec;
      head.appendChild(verEl);
    }

    const isInstalled = installedDeps.has(pkg.name);
    if (isInstalled) {
      const instTag = doc.createElement("span");
      instTag.className = "hex-installed-tag";
      instTag.textContent = "Installed";
      head.appendChild(instTag);
    }

    if (pkg.downloads > 0) {
      const dlEl = doc.createElement("span");
      dlEl.className = "hex-pkg-dl";
      dlEl.textContent = formatDownloadCount(pkg.downloads);
      head.appendChild(dlEl);
    }

    if (pkg.isLikelyNif) {
      const nifTag = doc.createElement("span");
      nifTag.className = "hex-nif-tag";
      nifTag.textContent = "Native NIF";
      nifTag.title = "Requires a native C, C++, or Rust compiler and may not compile in browser";
      head.appendChild(nifTag);
    }

    main.appendChild(head);

    if (pkg.description) {
      const desc = doc.createElement("p");
      desc.className = "hex-pkg-desc";
      desc.textContent = pkg.description;
      desc.title = pkg.description;
      main.appendChild(desc);
    }

    const actions = doc.createElement("div");
    actions.className = "hex-pkg-actions";

    if (pkg.docsUrl) {
      const docsLink = doc.createElement("a");
      docsLink.className = "hex-docs-link";
      docsLink.href = pkg.docsUrl;
      docsLink.target = "_blank";
      docsLink.rel = "noopener noreferrer";
      docsLink.textContent = "Docs";
      docsLink.title = `Open HexDocs for ${pkg.name}`;
      actions.appendChild(docsLink);
    }

    if (isInstalled) {
      if (PROTECTED_CORE_DEPS.has(pkg.name)) {
        const coreTag = doc.createElement("span");
        coreTag.className = "hex-core-tag";
        coreTag.textContent = "Core";
        coreTag.title = "Required by phx.page runtime";
        actions.appendChild(coreTag);
      } else {
        const rmBtn = doc.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "btn sm hex-remove-btn";
        rmBtn.textContent = "Remove";
        rmBtn.disabled = !hasVm || Boolean(busy);
        rmBtn.setAttribute("aria-label", `Remove ${pkg.name} from mix.exs`);
        rmBtn.addEventListener("click", () => {
          onRemoveDep?.(pkg.name, rmBtn);
        });
        actions.appendChild(rmBtn);
      }
    } else {
      const addBtn = doc.createElement("button");
      addBtn.type = "button";
      addBtn.className = "btn sm hex-add-btn primary";
      addBtn.textContent = "Add";
      addBtn.disabled = !reqSpec || !hasVm || Boolean(busy);
      addBtn.addEventListener("click", () => {
        onAddDep?.(pkg, hexMod, addBtn);
      });
      actions.appendChild(addBtn);
    }

    row.append(main, actions);
    frag.appendChild(row);
  }

  listEl.replaceChildren(frag);
}
