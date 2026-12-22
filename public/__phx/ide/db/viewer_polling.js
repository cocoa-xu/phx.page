// Auto-watch visibility/selection polling and SQL syntax overlay scroll/resize sync
// for the Database Viewer.

import { renderSqlTokensInto } from "./table_grid.js";
import { isMobileTouchViewport, ensureSqlEditorVisibleInBody } from "./viewer_dom.js";

const AUTO_WATCH_INTERVAL_MS = 4000;

export function createSqlScrollController({ dom, state, isDestroyed }) {
  let sqlScrollSyncRaf = 0;
  let sqlFocusRaf = 0;

  function syncSqlScroll() {
    const { sqlHighlightPre, sqlInput } = dom;
    if (sqlHighlightPre.style) {
      const clientW = Number(sqlInput.clientWidth);
      const offsetW = Number(sqlInput.offsetWidth);
      if (Number.isFinite(clientW) && Number.isFinite(offsetW) && clientW > 0 && offsetW - clientW > 0) {
        sqlHighlightPre.style.width = `${clientW}px`;
      } else if (sqlHighlightPre.style.width !== "") {
        sqlHighlightPre.style.width = "";
      }
    }
    sqlHighlightPre.scrollTop = sqlInput.scrollTop;
    sqlHighlightPre.scrollLeft = sqlInput.scrollLeft;
  }

  function scheduleSqlScrollSync() {
    if (isDestroyed()) return;
    syncSqlScroll();
    if (sqlScrollSyncRaf) return;
    if (typeof globalThis.requestAnimationFrame === "function") {
      sqlScrollSyncRaf = globalThis.requestAnimationFrame(() => {
        sqlScrollSyncRaf = 0;
        if (!isDestroyed()) syncSqlScroll();
      });
    }
  }

  function syncSqlHighlight() {
    renderSqlTokensInto(dom.sqlHighlightCode, dom.sqlInput.value, { trailingLinePad: true });
    scheduleSqlScrollSync();
  }

  function ensureSqlEditorVisible() {
    if (isDestroyed() || state.mode !== "sql") return;
    ensureSqlEditorVisibleInBody(dom.body, dom.sqlEditorWrap, dom.sqlView);
  }

  function handleSqlMobileFocus() {
    if (isDestroyed() || !isMobileTouchViewport()) return;
    ensureSqlEditorVisible();
    if (typeof globalThis.requestAnimationFrame === "function") {
      if (sqlFocusRaf) {
        if (typeof globalThis.cancelAnimationFrame === "function") {
          globalThis.cancelAnimationFrame(sqlFocusRaf);
        }
        sqlFocusRaf = 0;
      }
      sqlFocusRaf = globalThis.requestAnimationFrame(() => {
        sqlFocusRaf = 0;
        if (!isDestroyed()) ensureSqlEditorVisible();
      });
    }
  }

  dom.sqlInput.addEventListener("scroll", syncSqlScroll);
  dom.sqlInput.addEventListener("focus", scheduleSqlScrollSync);
  dom.sqlInput.addEventListener("focus", handleSqlMobileFocus);
  dom.sqlInput.addEventListener("blur", scheduleSqlScrollSync);
  dom.sqlInput.addEventListener("keyup", syncSqlScroll);
  dom.sqlInput.addEventListener("click", syncSqlScroll);
  dom.sqlInput.addEventListener("select", syncSqlScroll);
  dom.sqlInput.addEventListener("mouseup", syncSqlScroll);
  dom.sqlInput.addEventListener("touchend", scheduleSqlScrollSync);

  let sqlStageResizeObserver = null;
  if (typeof globalThis.ResizeObserver === "function" && typeof dom.sqlCodeStage.getBoundingClientRect === "function") {
    try {
      sqlStageResizeObserver = new globalThis.ResizeObserver(() => {
        if (!isDestroyed() && state.mode === "sql") {
          scheduleSqlScrollSync();
          if (
            isMobileTouchViewport() &&
            typeof document !== "undefined" &&
            document.activeElement === dom.sqlInput
          ) {
            ensureSqlEditorVisible();
          }
        }
      });
      sqlStageResizeObserver.observe(dom.sqlCodeStage);
      sqlStageResizeObserver.observe(dom.body);
    } catch {
      sqlStageResizeObserver = null;
    }
  }

  function destroy() {
    if (sqlScrollSyncRaf && typeof globalThis.cancelAnimationFrame === "function") {
      globalThis.cancelAnimationFrame(sqlScrollSyncRaf);
      sqlScrollSyncRaf = 0;
    }
    if (sqlFocusRaf) {
      if (typeof globalThis.cancelAnimationFrame === "function") {
        globalThis.cancelAnimationFrame(sqlFocusRaf);
      }
      sqlFocusRaf = 0;
    }
    dom.sqlInput.removeEventListener?.("focus", handleSqlMobileFocus);
    if (sqlStageResizeObserver) {
      try {
        sqlStageResizeObserver.disconnect();
      } catch {}
      sqlStageResizeObserver = null;
    }
  }

  return { syncSqlScroll, scheduleSqlScrollSync, syncSqlHighlight, destroy };
}

export function createAutoWatchController({ root, state, isDestroyed, onRefreshTick }) {
  let watchTimer = null;

  function isEffectivelyVisible() {
    if (isDestroyed() || !state.visible || !root.isConnected) return false;
    if (typeof document !== "undefined" && (document.hidden || document.visibilityState !== "visible")) {
      return false;
    }
    if (typeof root.closest === "function" && root.closest(".hidden, [hidden]")) {
      return false;
    }
    if (typeof globalThis.getComputedStyle === "function") {
      try {
        const cs = globalThis.getComputedStyle(root);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      } catch {}
    }
    return true;
  }

  function hasActiveViewerSelection() {
    if (typeof globalThis.window === "undefined") return false;
    try {
      const sel = globalThis.window.getSelection?.();
      const selectedText = sel?.toString?.();
      if (!selectedText) return false;
      if (typeof root.contains === "function" && sel.anchorNode) {
        return root.contains(sel.anchorNode) || (sel.focusNode ? root.contains(sel.focusNode) : false);
      }
      return true;
    } catch {
      return false;
    }
  }

  function stop() {
    if (watchTimer !== null) {
      clearInterval(watchTimer);
      watchTimer = null;
    }
  }

  function sync() {
    stop();
    if (isDestroyed() || !state.autoWatch || !state.visible) return;
    watchTimer = setInterval(() => {
      if (
        (typeof document !== "undefined" && document.hidden) ||
        !isEffectivelyVisible() ||
        hasActiveViewerSelection() ||
        state.busyOverview ||
        state.busyAction ||
        state.sqlRunning
      ) {
        return;
      }
      onRefreshTick();
    }, AUTO_WATCH_INTERVAL_MS);
  }

  function handleDocVisibilityChange() {
    if (isDestroyed()) return;
    if (document.visibilityState === "visible" && state.autoWatch && isEffectivelyVisible()) {
      onRefreshTick();
    }
  }

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", handleDocVisibilityChange);
  }

  function destroy() {
    stop();
    if (typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", handleDocVisibilityChange);
    }
  }

  return { sync, stop, destroy };
}
