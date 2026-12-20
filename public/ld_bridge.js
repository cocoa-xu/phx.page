// ============================================================================
// Zero-Fork LiveDebugger UI Enhancer (injected ONLY into port 4007 iframe)
//
// Adds unobtrusive "✦ AI" buttons directly onto:
//   - Every callback trace card (<summary phx-value-trace-id="...">) & fullscreen view
//   - Assigns panel (#all-assigns, #temporary-assigns) & top-level @assign rows
//   - Components Tree panel (#components-tree)
// Never scrapes collapsed "%{...}" DOM text: posts { pid, nodeId, traceId, key }
// to parent IDE so Host fetches full untruncated Elixir state + assigns diff
// directly from LiveDebugger's BEAM ETS store via Tidewave!
// ============================================================================

(() => {
  // Capture closure-private LiveDebugger capability token and strip DOM attribute
  // BEFORE the re-entry guard so duplicate script tags never leave tokens in DOM
  const scriptEl = document.currentScript;
  const attrDebuggerToken =
    scriptEl && typeof scriptEl.dataset?.debuggerToken === "string"
      ? scriptEl.dataset.debuggerToken.trim()
      : "";
  try {
    scriptEl?.removeAttribute?.("data-debugger-token");
  } catch {}

  if (window.__PHX_LD_BRIDGE__) return;
  window.__PHX_LD_BRIDGE__ = true;

  const debuggerToken = (() => {
    if (attrDebuggerToken) return attrDebuggerToken;
    try {
      const fromUrl = new URLSearchParams(window.location.search).get("__dbg");
      if (fromUrl) return fromUrl;
    } catch {}
    return null;
  })();

  const style = document.createElement("style");
  style.textContent = `
    .ide-ai-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      align-self: center;
      gap: 4px;
      height: 24px;
      padding: 0 8px;
      margin: 0 4px;
      border-radius: 6px;
      border: 1px solid rgba(15, 23, 42, 0.14);
      background: transparent;
      color: #475569;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", sans-serif;
      font-size: 11.5px;
      font-weight: 500;
      line-height: 1;
      cursor: pointer;
      white-space: nowrap;
      flex-shrink: 0;
      vertical-align: middle;
      transition: opacity 0.14s ease, background 0.12s ease, color 0.12s ease, border-color 0.12s ease;
    }
    .ide-ai-btn.hdr-btn {
      height: 28px;
      padding: 0 9px;
      margin: 0;
    }
    .dark .ide-ai-btn {
      color: #94a3b8;
      border-color: rgba(255, 255, 255, 0.12);
    }
    .ide-ai-btn:hover {
      background: rgba(79, 70, 229, 0.1);
      color: #4338ca;
      border-color: rgba(79, 70, 229, 0.35);
    }
    .dark .ide-ai-btn:hover {
      background: rgba(129, 140, 248, 0.16);
      color: #e0e7ff;
      border-color: rgba(129, 140, 248, 0.4);
    }
    summary[phx-value-trace-id] > .ide-ai-btn {
      opacity: 0;
      pointer-events: none;
    }
    summary[phx-value-trace-id]:hover > .ide-ai-btn,
    summary[phx-value-trace-id] > .ide-ai-btn:focus-visible,
    summary[phx-value-trace-id] > .ide-ai-btn.sent {
      opacity: 1;
      pointer-events: auto;
    }
    .ide-ai-btn.row-reveal {
      height: 18px;
      padding: 0 5px;
      margin-left: 6px;
      font-size: 10.5px;
      border-color: transparent;
      opacity: 0;
      pointer-events: none;
      vertical-align: middle;
    }
    .ide-assign-row:hover > .ide-ai-btn.row-reveal,
    .ide-ai-btn.row-reveal:focus-visible,
    .ide-ai-btn.row-reveal.sent {
      opacity: 1;
      pointer-events: auto;
    }
    .ide-ai-btn.sent {
      background: #059669 !important;
      border-color: #059669 !important;
      color: #ffffff !important;
    }
  `;
  (document.head || document.documentElement).appendChild(style);

  function parseRouteContext() {
    const m = /\/pid\/([^/?#]+)/.exec(window.location.pathname);
    let pid = null;
    if (m) {
      try {
        pid = decodeURIComponent(m[1]);
      } catch {
        pid = m[1];
      }
    }
    const sp = new URLSearchParams(window.location.search);
    const nodeId = sp.get("node_id") || null;
    return { pid, nodeId };
  }

  function sendToIde(payload, btn) {
    const ctx = parseRouteContext();
    window.parent.postMessage(
      {
        type: "ld-send-to-ai",
        pid: payload.pid || ctx.pid,
        nodeId: payload.nodeId ?? ctx.nodeId,
        ...payload,
        ...(debuggerToken ? { debuggerToken } : {}),
      },
      window.location.origin
    );
    if (btn) {
      if (!btn.dataset.origLabel) {
        btn.dataset.origLabel = btn.textContent || "✦ AI";
      }
      if (btn._sentTimer) {
        clearTimeout(btn._sentTimer);
        btn._sentTimer = null;
      }
      btn.textContent = "✓ Sent";
      btn.classList.add("sent");
      btn._sentTimer = setTimeout(() => {
        btn._sentTimer = null;
        btn.textContent = btn.dataset.origLabel;
        btn.classList.remove("sent");
      }, 900);
    }
  }

  function makeBtn(label, title, onClick, extraClass = "") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = extraClass ? `ide-ai-btn ${extraClass}` : "ide-ai-btn";
    btn.dataset.ideAiBtn = "1";
    btn.dataset.origLabel = label;
    btn.title = title;
    btn.textContent = label;
    btn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      onClick(btn);
    });
    return btn;
  }

  function outsideTooltipAnchor(el) {
    // Walk out of LiveDebugger's Tooltip / hover-group wrappers so hovering our
    // injected button never triggers a neighbor button's tooltip (e.g. "Fullscreen").
    let anchor = el;
    while (
      anchor.parentElement &&
      (anchor.parentElement.getAttribute("phx-hook") === "Tooltip" ||
        anchor.parentElement.hasAttribute("data-tooltip") ||
        /\btooltip\b/i.test(anchor.parentElement.id || "") ||
        anchor.parentElement.classList.contains("group"))
    ) {
      anchor = anchor.parentElement;
    }
    return anchor;
  }

  function matchSiblingHeight(btn, refEl) {
    try {
      const h = Math.round(refEl.getBoundingClientRect().height);
      if (h >= 24 && h <= 38) btn.style.height = `${h}px`;
    } catch {}
  }

  function enhanceDom() {
    // 1. Every callback trace card <summary phx-value-trace-id="..."> (works collapsed & expanded!)
    document.querySelectorAll("summary[phx-value-trace-id]").forEach((summary) => {
      if (summary.querySelector(":scope > [data-ide-ai-btn]")) return;
      const rawId = summary.getAttribute("phx-value-trace-id");
      const traceId = parseInt(rawId, 10);
      if (Number.isNaN(traceId)) return;
      const labelText = (summary.textContent || "").replace(/\s+/g, " ").trim().slice(0, 60);
      const btn = makeBtn(
        "✦ AI",
        "Send full untruncated trace, args, return value & assigns diff to AI Agent",
        (b) => sendToIde({ kind: "trace", traceId, label: labelText }, b)
      );
      summary.appendChild(btn);
    });

    // 2. Expanded/fullscreen trace action bar next to fullscreen button (outside its Tooltip wrapper!)
    document.querySelectorAll('button[id^="trace-fullscreen-"][phx-value-trace-id]').forEach((fsBtn) => {
      const anchor = outsideTooltipAnchor(fsBtn);
      const bar = anchor.parentElement;
      if (!bar || bar.querySelector(":scope > [data-ide-ai-btn]")) return;
      const traceId = parseInt(fsBtn.getAttribute("phx-value-trace-id"), 10);
      if (Number.isNaN(traceId)) return;
      const btn = makeBtn(
        "✦ AI",
        "Send full untruncated trace & assigns diff to AI Agent",
        (b) => sendToIde({ kind: "trace", traceId }, b),
        "hdr-btn"
      );
      matchSiblingHeight(btn, fsBtn);
      bar.insertBefore(btn, anchor);
    });

    // 3. Assigns panel (#all-assigns) header next to Copy/JSON group (walk out of split-button group!)
    const copyAssigns = document.getElementById("assigns-copy-button-all-assigns");
    if (copyAssigns) {
      let anchor = outsideTooltipAnchor(copyAssigns);
      // If inside a tightly-coupled split button group (Copy | JSON), step out to the toolbar row
      if (
        anchor.parentElement &&
        anchor.parentElement.parentElement &&
        /border|divide-x/.test(anchor.parentElement.className || "")
      ) {
        anchor = anchor.parentElement;
      }
      const bar = anchor.parentElement;
      if (bar && !bar.querySelector(":scope > [data-ide-ai-btn]")) {
        const btn = makeBtn(
          "✦ AI",
          "Send full untruncated assigns + component tree to AI Agent",
          (b) => sendToIde({ kind: "state" }, b),
          "hdr-btn"
        );
        matchSiblingHeight(btn, anchor);
        if (!/gap-/.test(bar.className || "")) btn.style.margin = "0 6px";
        bar.insertBefore(btn, anchor);
      }
    }

    // 4. Top-level @assign rows: append quiet hover-only button at the END of the row
    // (never in the left gutter where expand chevrons live; completely invisible until row hover!)
    document.querySelectorAll('button[phx-click="pin-assign"][phx-value-key]').forEach((pinBtn) => {
      const row = pinBtn.closest("li") || pinBtn.closest(".group") || pinBtn.parentElement;
      if (!row) return;
      // Always restore hover-reveal class before checking for an existing button (morphdom patches overwrite class)
      if (!row.classList.contains("ide-assign-row")) {
        row.classList.add("ide-assign-row");
      }
      if (row.querySelector(":scope > [data-ide-ai-btn]")) return;
      const key = pinBtn.getAttribute("phx-value-key");
      if (!key) return;
      const btn = makeBtn(
        "✦ AI",
        `Send @${key} (full untruncated value) to AI Agent`,
        (b) => sendToIde({ kind: "assign_key", key }, b),
        "row-reveal"
      );
      row.appendChild(btn);
    });

    // 5. Components Tree header (#components-tree)
    const compTree = document.getElementById("components-tree");
    if (compTree) {
      const hdr = compTree.querySelector(".flex.items-center.justify-between") || compTree.firstElementChild;
      if (hdr && !hdr.querySelector(":scope > [data-ide-ai-btn]")) {
        const btn = makeBtn(
          "✦ AI",
          "Send LiveView component hierarchy & assigns to AI Agent",
          (b) => sendToIde({ kind: "state", focus: "tree" }, b)
        );
        hdr.appendChild(btn);
      }
    }
  }

  // Intercept open-in-editor clicks so clicking jumps straight to our IDE editor!
  document.addEventListener(
    "click",
    (ev) => {
      const btn = ev.target && ev.target.closest && ev.target.closest('button[phx-click="open-in-editor"]');
      if (!btn) return;
      const file = btn.getAttribute("phx-value-file");
      const parsedLine = parseInt(btn.getAttribute("phx-value-line") || "1", 10);
      const line = Number.isInteger(parsedLine) && parsedLine >= 1 ? parsedLine : 1;
      if (file) {
        ev.preventDefault();
        ev.stopPropagation();
        window.parent.postMessage(
          {
            type: "ld-jump-to-source",
            file,
            line,
            ...(debuggerToken ? { debuggerToken } : {}),
          },
          window.location.origin
        );
      }
    },
    true
  );

  let scheduled = false;
  function scheduleEnhance() {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      enhanceDom();
    });
  }

  const mo = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (m.type === "childList") {
        scheduleEnhance();
        return;
      }
      if (
        m.type === "attributes" &&
        m.target instanceof Element &&
        !m.target.classList.contains("ide-assign-row") &&
        m.target.querySelector(":scope > [data-ide-ai-btn].row-reveal")
      ) {
        scheduleEnhance();
        return;
      }
    }
  });
  const moOpts = { childList: true, subtree: true, attributes: true, attributeFilter: ["class"] };
  if (document.body) {
    mo.observe(document.body, moOpts);
    scheduleEnhance();
  } else {
    window.addEventListener("DOMContentLoaded", () => {
      mo.observe(document.body, moOpts);
      scheduleEnhance();
    });
  }
})();
