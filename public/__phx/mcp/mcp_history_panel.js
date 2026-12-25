// ============================================================================
// Compact, Memory-Bounded Recent Agent Changes & 1-Click Undo Panel
// ============================================================================
// Safe DOM rendering for #mcp-host-modal showing which agent modified which
// files, live RAM usage against the 1 MiB ceiling, and trusted 1-click Undo.

import { clearChildren } from "../cluster/ui_helpers.js";
import { show } from "../cluster/console_onboarding.js";
import { formatRamBudget } from "./mcp_changeset_history.js";

function summarizeChangedFiles(files) {
  if (!Array.isArray(files) || files.length === 0) return "";
  if (files.length === 1) return files[0].path;
  return `${files[0].path} +${files.length - 1} more`;
}

export function createMcpHistoryPanel({
  d,
  formatClock,
  requireTrustedClick,
  onUndo,
  onClear,
}) {
  let undoInFlightId = "";
  let lastSnap = null;
  const budgetPill = d.h("span", "cc-mono-pill", "0 B / 1 MB");
  const btnClear = d.btn("btn sm", "Clear", (ev) => {
    if (!requireTrustedClick(ev)) return;
    onClear?.();
  });
  const headerRight = d.h("div", "mcp-history-head-right", budgetPill, btnClear);
  const listEl = d.h("div", "mcp-history-list");

  const panel = d.panel("Recent Agent Changes", {
    cls: "cc-panel hidden",
    right: headerRight,
    children: [listEl],
  });

  function update(snap) {
    lastSnap = snap;
    const entries = Array.isArray(snap?.entries) ? snap.entries : [];
    show(panel, entries.length > 0);
    if (entries.length === 0) {
      clearChildren(listEl);
      return;
    }

    budgetPill.textContent = `${entries.length} ${entries.length === 1 ? "edit" : "edits"} | ${formatRamBudget(snap.totalBytes, snap.maxTotalBytes)}`;
    btnClear.disabled = Boolean(undoInFlightId);

    clearChildren(listEl);
    for (const item of entries) {
      const fileLabel = summarizeChangedFiles(item.files);
      const isUndoing = undoInFlightId === item.changesetId;
      let actionEl;
      if (item.canUndo) {
        actionEl = d.btn(
          "btn sm mcp-undo-btn",
          isUndoing ? "Undoing..." : "Undo",
          async (ev) => {
            if (!requireTrustedClick(ev) || undoInFlightId) return;
            undoInFlightId = item.changesetId;
            update(snap);
            try {
              await onUndo?.(item.changesetId);
            } finally {
              undoInFlightId = "";
              if (lastSnap) update(lastSnap);
            }
          }
        );
        actionEl.disabled = Boolean(undoInFlightId);
        actionEl.title = `Safely restore ${item.files.map((f) => f.path).join(", ")}`;
      } else {
        const label =
          item.status === "undone"
            ? "Undone"
            : item.status === "too_large"
              ? "Over 512 KB"
              : "Evicted";
        const cls = item.status === "undone" ? "is-live" : "is-warn";
        actionEl = d.h("span", `cc-db-badge ${cls}`, label);
      }

      listEl.appendChild(
        d.h(
          "div",
          "mcp-history-row",
          d.h("span", "cc-mono-pill", formatClock(item.ts)),
          d.h("span", "mcp-audit-agent", item.agentName || "Agent"),
          d.h("span", "mcp-history-files", {
            text: fileLabel,
            attrs: { title: item.files.map((f) => f.path).join("\n") },
          }),
          actionEl
        )
      );
    }
  }

  return { el: panel, update };
}
