// ============================================================================
// Network Settings Modal UI (Tabbed Peer Transports + Live Overview Telemetry)
// ============================================================================
// Lazy-loaded on demand. Uses safe DOM construction exclusively (zero raw HTML).
// Four equal tabs (Overview, Wisp, Tailscale, Iroh) keep vertical height calm
// and compact while giving every transport first-class parity.

import { clearChildren } from "../../cluster/ui_helpers.js";
import { createDom, show } from "../../cluster/console_onboarding.js";
import {
  summarizeNetworkRouting,
  validateIrohOptions,
  validateTailscaleOptions,
  validateWispUrl,
} from "./network_policy.js";
import { createIrohCardSection } from "./network_iroh_section.js";
import { createNetworkOverviewTab } from "./network_overview_tab.js";
import { createTailscaleTabSection, createWispTabSection } from "./network_transport_tabs.js";

function createSwitchControl(d, { checked = false, ariaLabel = "", onChange }) {
  const input = d.input("mcp-switch-input", "checkbox", "", {
    checked,
    attrs: { role: "switch", ...(ariaLabel ? { "aria-label": ariaLabel } : {}) },
  });
  if (typeof onChange === "function") input.addEventListener("change", onChange);
  const track = d.h(
    "span",
    "mcp-switch",
    input,
    d.h("span", "mcp-switch-track", d.h("span", "mcp-switch-thumb"))
  );
  return { input, track };
}

function createTabScopeSvg(doc) {
  const svgNs = "http://www.w3.org/2000/svg";
  const svg = doc.createElementNS(svgNs, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.4");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "phx-ephemeral-icon");
  const rect = doc.createElementNS(svgNs, "rect");
  rect.setAttribute("x", "1.75");
  rect.setAttribute("y", "2.75");
  rect.setAttribute("width", "12.5");
  rect.setAttribute("height", "10.5");
  rect.setAttribute("rx", "2");
  const bar = doc.createElementNS(svgNs, "path");
  bar.setAttribute("d", "M2 6h12M6 2.8v3.2");
  svg.appendChild(rect);
  svg.appendChild(bar);
  return svg;
}

function badgeStateFromUi(uiStatus) {
  if (uiStatus?.dotClass === "is-live") return "state-live";
  if (uiStatus?.dotClass === "is-connecting") return "state-starting";
  if (uiStatus?.dotClass === "is-error") return "state-error";
  return "state-off";
}

export function createNetworkModalUi({
  ctx,
  rootEl,
  telemetry,
  getSnapshot,
  onApplyAndRestart,
  onClearBlocked,
  onClose,
}) {
  const doc = ctx.doc;
  const d = createDom(doc);

  let draft = null;
  let activeTab = "overview";
  let noticeText = "";
  let noticeIsErr = false;
  let applying = false;
  let pendingPrivateConfirm = null;
  let telemetryRetained = false;
  let unsubTelemetry = null;

  function loadDraftFromSnapshot() {
    const cfg = getSnapshot().config;
    draft = {
      mode: cfg.mode || "public",
      customWispUrl: cfg.customWispUrl || "",
      tailscale: {
        enabled: Boolean(cfg.tailscale?.enabled),
        controlURL: cfg.tailscale?.controlURL || "",
        authKey: cfg.tailscale?.authKey || "",
        exitNode: cfg.tailscale?.exitNode || "",
      },
      iroh: {
        enabled: Boolean(cfg.iroh?.enabled),
        relayURL: cfg.iroh?.relayURL || "",
        exitProxyTicket: cfg.iroh?.exitProxyTicket || "",
        services: Array.isArray(cfg.iroh?.services)
          ? cfg.iroh.services.map((s) => ({
              alias: s?.alias || "",
              ticket: s?.ticket || "",
              protocol: s?.protocol === "raw" ? "raw" : "dumbpipe",
              alpn: s?.alpn || "",
            }))
          : [],
      },
    };
  }

  function ensureDraft() {
    if (!draft) loadDraftFromSnapshot();
    return draft;
  }

  function createSessionPill(tipText, ariaText) {
    return d.h(
      "span",
      "cc-mono-pill phx-ephemeral-pill phx-tip",
      {
        tabIndex: 0,
        attrs: { "data-phx-tip": tipText, "aria-label": ariaText },
      },
      createTabScopeSvg(doc),
      d.h("span", "", "Session only")
    );
  }

  function setNotice(msg, isErr = false) {
    noticeText = msg || "";
    noticeIsErr = Boolean(isErr);
    renderNotice();
  }

  // ---- Header (pixel-aligned title + live dot inside badge) ----
  const statusDot = d.h("span", "p2p-status-dot state-live", { attrs: { "aria-hidden": "true" } });
  const statusText = d.h("span", "", "Public Wisp");
  const statusPill = d.h("span", "p2p-status-badge state-live", statusDot, statusText);
  const btnClose = d.btn("icon-btn sm ai-modal-close", "\u00d7", () => onClose?.(), {
    attrs: { title: "Close (Esc)", "aria-label": "Close Network Settings" },
  });
  const headerBar = d.h(
    "div",
    "cc-header-bar net-header-bar",
    d.h(
      "div",
      "cc-header-left",
      d.h("h3", "cc-header-title", { id: "network-settings-title", text: "Network Settings" }),
      statusPill
    ),
    d.h("div", "cc-header-right", btnClose)
  );

  const noticeEl = d.h("div", "cc-notice hidden", { attrs: { role: "status" } });
  function renderNotice() {
    if (!noticeText) {
      noticeEl.className = "cc-notice hidden";
      noticeEl.textContent = "";
      return;
    }
    noticeEl.className = `cc-notice ${noticeIsErr ? "is-error" : "is-ok"}`;
    noticeEl.textContent = noticeText;
  }

  // ---- 4 Peer-Level Tabs (Overview, Wisp, Tailscale, Iroh) ----
  const tabDefs = [
    { key: "overview", label: "Overview", hasDot: false },
    { key: "wisp", label: "Wisp", hasDot: true },
    { key: "tailscale", label: "Tailscale", hasDot: true },
    { key: "iroh", label: "Iroh", hasDot: true },
  ];
  const tabButtons = new Map();
  const tabDots = new Map();
  const tabBar = d.h("div", "cc-tab-bar net-tab-bar", { attrs: { role: "tablist", "aria-label": "Network tabs" } });

  const overviewTab = createNetworkOverviewTab({
    d,
    doc,
    onSelectTab: (key) => selectTab(key),
    onClearBlocked,
  });

  const wispSection = createWispTabSection({
    d,
    createSwitchControl,
    getDraft: ensureDraft,
    onDraftChanged: () => render(),
    onValidationChanged: () => renderValidation(),
    setNotice,
  });

  const tsSection = createTailscaleTabSection({
    d,
    createSwitchControl,
    createSessionPill,
    getDraft: ensureDraft,
    getSnapshot,
    onDraftChanged: () => render(),
    onValidationChanged: () => renderValidation(),
    setNotice,
  });

  const irohSection = createIrohCardSection({
    d,
    doc,
    createSwitchControl,
    createSessionPill,
    getDraft: ensureDraft,
    getSnapshot,
    onDraftChanged: () => render(),
    onValidationChanged: () => renderValidation(),
    setNotice,
  });
  const irohPane = d.h("div", "net-tab-pane hidden", irohSection.card);

  function selectTab(key) {
    activeTab = key;
    for (const [k, btn] of tabButtons.entries()) {
      const on = k === activeTab;
      btn.classList.toggle("is-active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    }
    show(overviewTab.el, activeTab === "overview");
    show(wispSection.pane, activeTab === "wisp");
    show(tsSection.pane, activeTab === "tailscale");
    show(irohPane, activeTab === "iroh");
    if (activeTab === "overview" && draft) {
      overviewTab.render(draft, getSnapshot(), telemetry?.getSnapshot?.());
    }
  }

  for (const t of tabDefs) {
    const dotEl = t.hasDot ? d.h("span", "p2p-status-dot net-tab-dot hidden", { attrs: { "aria-hidden": "true" } }) : null;
    if (dotEl) tabDots.set(t.key, dotEl);
    const btn = d.btn(
      `cc-tab-btn${t.key === activeTab ? " is-active" : ""}`,
      "",
      () => selectTab(t.key),
      { attrs: { role: "tab", "aria-selected": t.key === activeTab ? "true" : "false" } }
    );
    btn.appendChild(d.h("span", "", t.label));
    if (dotEl) btn.appendChild(dotEl);
    tabButtons.set(t.key, btn);
    tabBar.appendChild(btn);
  }

  const snapCompatNote = d.h(
    "p",
    "cc-note net-warn-note hidden",
    "The active VM snapshot does not include a virtual NIC yet. Saved settings will activate once a net-enabled snapshot is loaded."
  );

  const confirmTitleEl = d.h("h4", "net-confirm-title", "Connect this VM to your private network?");
  const confirmLeadEl = d.h("p", "net-confirm-body");
  const confirmNoteEl = d.h("p", "cc-note net-confirm-note");
  const btnConfirmCancel = d.btn("btn", "Cancel", () => {
    setPendingPrivateConfirm(null);
  });
  const btnConfirmConnect = d.btn("btn primary", "Connect & Restart VM", () => {
    void executeApply({ confirmedPrivateNet: true });
  });
  const confirmPane = d.h(
    "div",
    "net-private-confirm hidden",
    { id: "net-private-confirm", attrs: { role: "alertdialog", "aria-labelledby": "net-confirm-title" } },
    d.h("div", "net-confirm-card", confirmTitleEl, confirmLeadEl, confirmNoteEl),
    d.h("div", "modal-actions ai-modal-footer net-confirm-actions", btnConfirmCancel, btnConfirmConnect)
  );
  confirmTitleEl.id = "net-confirm-title";

  function setPendingPrivateConfirm(info) {
    pendingPrivateConfirm = info || null;
    const active = Boolean(pendingPrivateConfirm);
    if (active) {
      confirmTitleEl.textContent = pendingPrivateConfirm.title;
      confirmLeadEl.textContent = pendingPrivateConfirm.lead;
      confirmNoteEl.textContent = pendingPrivateConfirm.note;
    }
    show(confirmPane, active);
    show(tabBar, !active);
    show(body, !active);
    show(footer, !active);
  }

  async function executeApply({ confirmedPrivateNet = false } = {}) {
    if (applying || !draft) return;
    if (!renderValidation()) return;
    applying = true;
    btnApply.disabled = true;
    btnConfirmConnect.disabled = true;
    btnApply.textContent = "Restarting VM...";
    btnConfirmConnect.textContent = "Restarting VM...";
    try {
      const res = await onApplyAndRestart?.(draft, { confirmedPrivateNet });
      if (res && !res.ok && res.error) {
        setPendingPrivateConfirm(null);
        setNotice(res.error, true);
      } else if (res?.cancelled) {
        setPendingPrivateConfirm(null);
      }
    } catch (err) {
      setPendingPrivateConfirm(null);
      setNotice(err?.message || "Failed to restart VM with updated network settings.", true);
    } finally {
      applying = false;
      btnApply.textContent = "Apply & Restart VM";
      btnConfirmConnect.textContent = "Connect & Restart VM";
      btnConfirmConnect.disabled = false;
      renderValidation();
    }
  }

  function buildPrivateNetConfirmCopy(draftCfg, snap) {
    if (snap.isPrivateNetLocked) return null;
    const confirmed = new Set(Array.isArray(snap.confirmedTransports) ? snap.confirmedTransports : []);
    const needsTs = Boolean(
      draftCfg.tailscale?.enabled && !snap.config?.tailscale?.enabled && !confirmed.has("tailscale")
    );
    const needsIroh = Boolean(
      draftCfg.iroh?.enabled && !snap.config?.iroh?.enabled && !confirmed.has("iroh")
    );
    if (!needsTs && !needsIroh) return null;
    if (needsTs && needsIroh) {
      return {
        title: "Connect this VM to private networks?",
        lead: "Code running in this VM, including project dependencies, may reach private services permitted by your tailnet policy and configured Iroh peers.",
        note: "Only connect workspaces you trust. Ephemeral mode stays on, and a restricted Tailscale ACL tag (such as tag:phx-page) is recommended.",
      };
    }
    if (needsTs) {
      return {
        title: "Connect this VM to your tailnet?",
        lead: "Code running in this VM, including project dependencies, may access private services permitted by your tailnet policy.",
        note: "Only connect workspaces you trust. Ephemeral mode stays on, and a restricted Tailscale ACL tag (such as tag:phx-page) is recommended.",
      };
    }
    return {
      title: "Connect this VM over Iroh?",
      lead: "Code running in this VM, including project dependencies, may reach the Iroh upstream proxy and *.iroh peers configured in this tab.",
      note: "Only connect workspaces you trust, and keep peer tickets private.",
    };
  }

  const routeSummaryEl = d.h("span", "net-footer-route");
  const btnCancel = d.btn("btn", "Cancel", () => onClose?.());
  const btnApply = d.btn("btn primary", "Apply & Restart VM", () => {
    if (applying || !draft) return;
    if (!renderValidation()) return;
    const confirmCopy = buildPrivateNetConfirmCopy(draft, getSnapshot());
    if (confirmCopy) {
      setPendingPrivateConfirm(confirmCopy);
      btnConfirmConnect.focus?.();
      return;
    }
    void executeApply({ confirmedPrivateNet: false });
  });

  const footer = d.h(
    "div",
    "modal-actions ai-modal-footer net-modal-footer",
    routeSummaryEl,
    d.h("div", "ai-modal-footer-right", btnCancel, btnApply)
  );

  const body = d.h(
    "div",
    "cc-body net-modal-body",
    overviewTab.el,
    wispSection.pane,
    tsSection.pane,
    irohPane,
    snapCompatNote
  );

  clearChildren(rootEl);
  rootEl.append(headerBar, tabBar, noticeEl, body, footer, confirmPane);

  function syncTabDots(wispOk, tsOk, irohOk) {
    const setDot = (key, enabled, ok, stateStr) => {
      const el = tabDots.get(key);
      if (!el) return;
      if (!enabled) {
        el.className = "p2p-status-dot net-tab-dot hidden";
        return;
      }
      const cls = !ok
        ? "state-error"
        : stateStr === "connecting" || stateStr === "starting" || stateStr === "needs-login"
          ? "state-starting"
          : "state-live";
      el.className = `p2p-status-dot net-tab-dot ${cls}`;
    };
    const snap = getSnapshot();
    const locked = Boolean(snap.isPrivateNetLocked);
    setDot("wisp", draft.mode !== "offline", wispOk, "live");
    setDot("tailscale", !locked && Boolean(draft.tailscale.enabled), tsOk, String(snap.tailscaleStatus?.state || ""));
    setDot("iroh", !locked && Boolean(draft.iroh.enabled), irohOk, String(snap.irohStatus?.state || ""));
  }

  function renderValidation() {
    if (!draft) return true;
    const snap = getSnapshot();
    const locked = Boolean(snap.isPrivateNetLocked);
    let wispOk = true;
    let tsOk = true;
    let irohOk = true;

    if (!locked && draft.mode === "custom") {
      const wispRes = validateWispUrl(draft.customWispUrl, snap.pageOrigin);
      wispSection.setError(wispRes.ok ? "" : wispRes.error);
      wispOk = wispRes.ok;
    } else {
      wispSection.setError("");
    }

    if (!locked && draft.tailscale.enabled) {
      const tsRes = validateTailscaleOptions(draft.tailscale);
      tsSection.setError(tsRes.ok ? "" : tsRes.error);
      tsOk = tsRes.ok;
    } else {
      tsSection.setError("");
    }

    if (!locked && draft.iroh.enabled) {
      const irohRes = validateIrohOptions(draft.iroh);
      irohSection.setError(irohRes.ok ? "" : irohRes.error);
      irohOk = irohRes.ok;
    } else {
      irohSection.setError("");
    }

    irohSection.updateDualExitNotice(draft);
    syncTabDots(wispOk, tsOk, irohOk);

    const routeSummary = summarizeNetworkRouting(draft, snap.isOfficialOrigin, {
      isSandboxLocked: locked,
    });
    routeSummaryEl.textContent = routeSummary.text;
    routeSummaryEl.classList.toggle("is-offline", routeSummary.offline);

    btnApply.disabled = applying || !(wispOk && tsOk && irohOk);
    return wispOk && tsOk && irohOk;
  }

  function render() {
    const cur = ensureDraft();
    const snap = getSnapshot();
    if (snap.isPrivateNetLocked && pendingPrivateConfirm) {
      setPendingPrivateConfirm(null);
    }

    const badgeState = badgeStateFromUi(snap.uiStatus);
    statusText.textContent = snap.uiStatus.pillText;
    statusPill.className = `p2p-status-badge ${badgeState}`;
    statusDot.className = `p2p-status-dot ${badgeState}`;

    wispSection.render(cur, snap);
    tsSection.render(cur, snap);
    irohSection.render(cur, snap);
    overviewTab.render(cur, snap, telemetry?.getSnapshot?.());
    show(snapCompatNote, !snap.manifestHasNet);
    renderNotice();
    renderValidation();
  }

  function startTelemetry() {
    if (telemetryRetained) return;
    telemetryRetained = true;
    telemetry?.retain?.();
    unsubTelemetry =
      telemetry?.subscribe?.((stats) => {
        const flowing = (stats?.inBps || 0) > 1 || (stats?.outBps || 0) > 1;
        statusDot.classList.toggle("is-flowing", flowing && statusDot.classList.contains("state-live"));
        if (activeTab === "overview") {
          overviewTab.renderTelemetry(stats, getSnapshot().manifestHasNet);
        }
      }) || null;
  }

  function onClosed() {
    setPendingPrivateConfirm(null);
    if (!telemetryRetained) return;
    telemetryRetained = false;
    if (unsubTelemetry) {
      unsubTelemetry();
      unsubTelemetry = null;
    }
    telemetry?.release?.();
  }

  function open({ focusCustomOrTailscale = false, tab = "" } = {}) {
    loadDraftFromSnapshot();
    setPendingPrivateConfirm(null);
    setNotice("");
    const locked = Boolean(getSnapshot().isPrivateNetLocked);
    if (focusCustomOrTailscale) {
      if (!locked && draft.mode === "public") draft.mode = "custom";
      selectTab("wisp");
    } else if (tab && tabButtons.has(tab)) {
      selectTab(tab);
    } else {
      selectTab("overview");
    }
    startTelemetry();
    render();
    if (focusCustomOrTailscale && !locked) {
      wispSection.focusCustomInput();
    }
  }

  return { open, render, onClosed, selectTab };
}
