// Unified workstation modal manager covering ALL 12+ IDE modals with:
//   - Tab / Shift+Tab focus trapping on the topmost open modal
//   - Return-focus recording and restoration
//   - Escape handling for the topmost escapable modal
//   - Complete VM-teardown sweep closing every VM-dependent modal

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

export function getFocusableElements(container) {
  if (!container || typeof container.querySelectorAll !== "function") return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter((el) => {
    if (!el || el.disabled) return false;
    if (el.getAttribute?.("aria-hidden") === "true") return false;
    if (typeof el.closest === "function" && el.closest(".hidden, [hidden], [inert]")) return false;
    return true;
  });
}

export function trapModalTabKey(ev, modalEl, doc = typeof document !== "undefined" ? document : null) {
  if (!ev || ev.key !== "Tab" || !modalEl) return false;
  const focusables = getFocusableElements(modalEl);
  if (focusables.length === 0) {
    ev.preventDefault?.();
    return true;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = doc?.activeElement || null;
  if (ev.shiftKey) {
    if (!active || active === first || !modalEl.contains?.(active)) {
      ev.preventDefault?.();
      last.focus?.();
      return true;
    }
  } else if (!active || active === last || !modalEl.contains?.(active)) {
    ev.preventDefault?.();
    first.focus?.();
    return true;
  }
  return false;
}

export function createModalManager({ doc = null } = {}) {
  const entries = new Map();
  const openOrder = [];
  const returnFocusMap = new WeakMap();

  function getDoc() {
    return doc || (typeof document !== "undefined" ? document : null);
  }

  function isEntryOpen(entry) {
    if (!entry) return false;
    if (typeof entry.isOpen === "function") return Boolean(entry.isOpen());
    const el = typeof entry.getEl === "function" ? entry.getEl() : entry.el;
    return Boolean(el && !el.classList?.contains("hidden"));
  }

  function getEntryEl(entry) {
    if (!entry) return null;
    return typeof entry.getEl === "function" ? entry.getEl() : entry.el || null;
  }

  function recordReturnFocus(modalEl) {
    if (!modalEl) return;
    const d = getDoc();
    const active = d?.activeElement;
    if (active && typeof active.focus === "function" && !modalEl.contains?.(active)) {
      returnFocusMap.set(modalEl, active);
    }
  }

  function restoreReturnFocus(modalEl, { restore = true } = {}) {
    if (!modalEl) return;
    const prev = returnFocusMap.get(modalEl) || null;
    returnFocusMap.delete(modalEl);
    if (!restore || !prev) return;
    if (prev.isConnected === false) return;
    try {
      prev.focus();
    } catch {}
  }

  function registerModal(
    id,
    {
      el = null,
      getEl = null,
      isOpen = null,
      close = null,
      closeOnVmTeardown = false,
      closeOnEscape = true,
      focusTrap = true,
    } = {}
  ) {
    if (!id || typeof id !== "string") {
      throw new TypeError("Modal id must be a non-empty string");
    }
    const entry = {
      id,
      el,
      getEl,
      isOpen,
      close,
      closeOnVmTeardown: Boolean(closeOnVmTeardown),
      closeOnEscape: Boolean(closeOnEscape),
      focusTrap: Boolean(focusTrap),
    };
    entries.set(id, entry);
    return () => entries.delete(id);
  }

  function noteOpened(id) {
    const entry = entries.get(id);
    if (!entry) return;
    const el = getEntryEl(entry);
    if (el) recordReturnFocus(el);
    const idx = openOrder.indexOf(id);
    if (idx !== -1) openOrder.splice(idx, 1);
    openOrder.push(id);
  }

  function noteClosed(id, { restoreFocus = true } = {}) {
    const idx = openOrder.indexOf(id);
    if (idx !== -1) openOrder.splice(idx, 1);
    const entry = entries.get(id);
    const el = getEntryEl(entry);
    if (el) restoreReturnFocus(el, { restore: restoreFocus });
  }

  function getOpenModals() {
    const ordered = [];
    const seen = new Set();
    // Respect explicit recent open order first, then any open registered modal
    for (let i = openOrder.length - 1; i >= 0; i--) {
      const id = openOrder[i];
      const entry = entries.get(id);
      if (entry && isEntryOpen(entry)) {
        ordered.push(entry);
        seen.add(id);
      }
    }
    const allEntries = Array.from(entries.values());
    for (let i = allEntries.length - 1; i >= 0; i--) {
      const entry = allEntries[i];
      if (!seen.has(entry.id) && isEntryOpen(entry)) {
        ordered.push(entry);
      }
    }
    return ordered;
  }

  function getTopmostOpenModal() {
    const open = getOpenModals();
    return open.length > 0 ? open[0] : null;
  }

  function isAnyModalOpen(excludeId = null) {
    for (const entry of entries.values()) {
      if (excludeId && entry.id === excludeId) continue;
      if (isEntryOpen(entry)) return true;
    }
    return false;
  }

  function handleKeydown(ev) {
    if (!ev) return false;
    const top = getTopmostOpenModal();
    if (!top) return false;
    if (ev.key === "Tab" && top.focusTrap) {
      const el = getEntryEl(top);
      return trapModalTabKey(ev, el, getDoc());
    }
    if (ev.key === "Escape" && top.closeOnEscape && typeof top.close === "function") {
      ev.preventDefault?.();
      top.close({ restoreFocus: true });
      noteClosed(top.id, { restoreFocus: true });
      return true;
    }
    return false;
  }

  function closeTransientModalsOnVmTeardown() {
    const closed = [];
    for (const entry of entries.values()) {
      if (!entry.closeOnVmTeardown) continue;
      if (!isEntryOpen(entry)) continue;
      if (typeof entry.close === "function") {
        entry.close({ restoreFocus: false });
      } else {
        const el = getEntryEl(entry);
        el?.classList?.add("hidden");
      }
      noteClosed(entry.id, { restoreFocus: false });
      closed.push(entry.id);
    }
    return closed;
  }

  function getRegisteredIds() {
    return Array.from(entries.keys());
  }

  return {
    registerModal,
    recordReturnFocus,
    restoreReturnFocus,
    noteOpened,
    noteClosed,
    getOpenModals,
    getTopmostOpenModal,
    isAnyModalOpen,
    handleKeydown,
    closeTransientModalsOnVmTeardown,
    getRegisteredIds,
  };
}
