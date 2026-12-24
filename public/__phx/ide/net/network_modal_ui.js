// ============================================================================
// Network Settings Modal UI (Lazy-Loaded, Safe DOM Only, Zero Raw HTML)
// ============================================================================
// Reuses the Cluster Console / Browser-Tab MCP dark chrome (.cc-header-bar,
// .cc-panel, .cc-mode-seg, .mcp-scope-card, .mcp-switch) for pixel parity.

import { clearChildren, copyText } from "../../cluster/ui_helpers.js";
import { createDom, show } from "../../cluster/console_onboarding.js";
import {
  DEFAULT_WISP_URL,
  PUBLIC_WISP_CATEGORIES,
  summarizeNetworkRouting,
  validateIrohOptions,
  validateTailscaleOptions,
  validateWispUrl,
} from "./network_policy.js";
import { createIrohCardSection } from "./network_iroh_section.js";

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
    d.h("span", "mcp-switch-track", { attrs: { "aria-hidden": "true" } }, d.h("span", "mcp-switch-thumb"))
  );
  return { input, track };
}

function createTabScopeSvg(doc) {
  if (!doc || typeof doc.createElementNS !== "function") return null;
  const ns = "http://www.w3.org/2000/svg";
  const svg = doc.createElementNS(ns, "svg");
  svg.setAttribute("class", "phx-ephemeral-icon");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.45");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const rect = doc.createElementNS(ns, "rect");
  rect.setAttribute("x", "2");
  rect.setAttribute("y", "3");
  rect.setAttribute("width", "12");
  rect.setAttribute("height", "10");
  rect.setAttribute("rx", "2");
  const bar = doc.createElementNS(ns, "path");
  bar.setAttribute("d", "M2 6.5H14");
  const tab = doc.createElementNS(ns, "path");
  tab.setAttribute("d", "M6.5 3V6.5");
  svg.append(rect, bar, tab);
  return svg;
}

export function createNetworkModalUi({
  ctx,
  rootEl,
  getSnapshot,
  onApplyAndRestart,
  onClearBlocked,
  onClose,
}) {
  const doc = ctx.doc || document;
  const d = createDom(doc);

  let draft = null;
  let noticeText = "";
  let noticeIsErr = false;
  let applying = false;

  function loadDraftFromSnapshot() {
    const snap = getSnapshot();
    draft = {
      mode: snap.config.mode || "public",
      customWispUrl: snap.config.customWispUrl || "",
      tailscale: {
        enabled: Boolean(snap.config.tailscale?.enabled),
        controlURL: snap.config.tailscale?.controlURL || "",
        authKey: snap.config.tailscale?.authKey || "",
        exitNode: snap.config.tailscale?.exitNode || "",
      },
      iroh: {
        enabled: Boolean(snap.config.iroh?.enabled),
        relayURL: snap.config.iroh?.relayURL || "",
        exitProxyTicket: snap.config.iroh?.exitProxyTicket || "",
        services: Array.isArray(snap.config.iroh?.services)
          ? snap.config.iroh.services.map((s) => ({
              alias: s.alias || "",
              ticket: s.ticket || "",
              protocol: s.protocol === "raw" ? "raw" : "dumbpipe",
              alpn: s.alpn || "",
            }))
          : [],
      },
    };
  }

  function createSessionPill(tipText, ariaText) {
    return d.h(
      "span",
      "cc-mono-pill phx-ephemeral-pill phx-tip",
      {
        tabIndex: 0,
        attrs: {
          "data-phx-tip": tipText,
          "aria-label": ariaText,
        },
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

  // ---- Header ----
  const statusDot = d.h("span", "p2p-status-dot", { attrs: { "aria-hidden": "true" } });
  const statusText = d.h("span", "", "Public relay");
  const statusPill = d.h("span", "p2p-status-badge state-live", statusDot, statusText);
  const btnClose = d.btn("icon-btn sm ai-modal-close", "\u00d7", () => onClose?.(), {
    attrs: { title: "Close (Esc)", "aria-label": "Close Network Settings" },
  });
  const headerBar = d.h(
    "div",
    "cc-header-bar is-empty",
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

  // ---- Peer-Level Card 1 (Wisp Relay) ----
  let lastWispMode = "public";
  const wispSwitch = createSwitchControl(d, {
    ariaLabel: "Enable Wisp Relay",
    onChange: () => {
      if (!draft) loadDraftFromSnapshot();
      if (wispSwitch.input.checked) {
        draft.mode = lastWispMode === "custom" ? "custom" : "public";
      } else {
        if (draft.mode === "public" || draft.mode === "custom") {
          lastWispMode = draft.mode;
        }
        draft.mode = "offline";
      }
      setNotice("");
      render();
    },
  });

  const modeSeg = d.segGroup("mp-seg cc-mode-seg", {
    ariaLabel: "Wisp relay mode",
    items: [
      {
        key: "public",
        label: "Public Services",
        onClick: () => {
          if (!draft) loadDraftFromSnapshot();
          lastWispMode = "public";
          draft.mode = "public";
          setNotice("");
          render();
        },
      },
      {
        key: "custom",
        label: "Custom Wisp",
        onClick: () => {
          if (!draft) loadDraftFromSnapshot();
          lastWispMode = "custom";
          draft.mode = "custom";
          setNotice("");
          render();
          wispInput.focus?.();
        },
      },
    ],
  });

  const publicOriginNote = d.h("p", "cc-note net-warn-note hidden");
  const publicCats = d.h(
    "div",
    "mcp-guard-chips",
    ...PUBLIC_WISP_CATEGORIES.map((cat) => d.h("span", "mcp-guard-chip", cat))
  );
  const publicPanel = d.h(
    "div",
    "net-mode-pane",
    d.h(
      "div",
      "net-endpoint-row",
      d.h("span", "cc-muted", "Built-in relay"),
      d.h("span", "cc-mono-pill", DEFAULT_WISP_URL)
    ),
    publicOriginNote,
    publicCats,
    d.h(
      "p",
      "cc-note",
      "Proxies 62 curated public developer, AI, CDN, and managed database hosts. Use Custom Wisp, Tailscale, or Iroh for private IPs or other hosts."
    )
  );

  const wispInput = d.input("ai-field-input net-input", "url", "wss://wisp.example.com/", {
    id: "net-custom-wisp-url",
    attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Custom Wisp relay URL" },
  });
  const wispErrorEl = d.h("p", "net-field-err hidden", { attrs: { role: "alert" } });
  const btnClearWisp = d.btn("btn sm", "Clear", () => {
    if (!draft) loadDraftFromSnapshot();
    draft.customWispUrl = "";
    wispInput.value = "";
    render();
  });
  wispInput.addEventListener("input", () => {
    if (!draft) loadDraftFromSnapshot();
    draft.customWispUrl = wispInput.value;
    renderValidation();
  });
  const customPanel = d.h(
    "div",
    "net-mode-pane hidden",
    d.h("label", "net-field-label", { attrs: { for: "net-custom-wisp-url" }, text: "Wisp Relay URL" }),
    d.h("div", "net-input-row", wispInput, btnClearWisp),
    wispErrorEl,
    d.h(
      "p",
      "cc-note",
      "Requires wss:// on HTTPS pages (ws:// is allowed for localhost or 127.0.0.1 only). Saved locally in this browser."
    )
  );

  const wispFieldsWrap = d.h("div", "net-ts-fields", modeSeg.el, publicPanel, customPanel);
  const wispCard = d.h(
    "div",
    "mcp-scope-card is-option net-ts-card",
    d.h(
      "label",
      "mcp-scope-main",
      d.h(
        "span",
        "mcp-scope-copy",
        d.h(
          "span",
          "mcp-scope-head",
          d.h("span", "mcp-scope-title", "Wisp Relay"),
          d.h("span", "mcp-scope-pill", "Default")
        ),
        d.h(
          "span",
          "mcp-scope-desc",
          "Outbound TCP/UDP over WebSocket via built-in public hosts or your own Wisp server."
        )
      ),
      wispSwitch.track
    ),
    wispFieldsWrap
  );

  // ---- Peer-Level Card 2 (Tailscale) ----
  const tsSwitch = createSwitchControl(d, {
    ariaLabel: "Enable Tailscale",
    onChange: () => {
      if (!draft) loadDraftFromSnapshot();
      draft.tailscale.enabled = Boolean(tsSwitch.input.checked);
      setNotice("");
      render();
    },
  });
  const tsControlInput = d.input("ai-field-input net-input", "url", "https://controlplane.tailscale.com", {
    id: "net-ts-control-url",
    attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Tailscale Control URL" },
  });
  const tsAuthKeyInput = d.input("ai-field-input net-input", "password", "tskey-auth-...", {
    id: "net-ts-auth-key",
    attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Tailscale pre-auth key" },
  });
  const tsExitNodeInput = d.input("ai-field-input net-input", "text", "exit-node or 100.x.y.z", {
    id: "net-ts-exit-node",
    attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Tailscale exit node" },
  });
  const tsErrorEl = d.h("p", "net-field-err hidden", { attrs: { role: "alert" } });

  tsControlInput.addEventListener("input", () => {
    if (!draft) loadDraftFromSnapshot();
    draft.tailscale.controlURL = tsControlInput.value;
    renderValidation();
  });
  tsAuthKeyInput.addEventListener("input", () => {
    if (!draft) loadDraftFromSnapshot();
    draft.tailscale.authKey = tsAuthKeyInput.value;
    renderValidation();
  });
  tsExitNodeInput.addEventListener("input", () => {
    if (!draft) loadDraftFromSnapshot();
    draft.tailscale.exitNode = tsExitNodeInput.value;
    renderValidation();
  });

  const sessionOnlyPill = createSessionPill(
    "Pre-auth key is held in RAM for this tab only and never written to localStorage.",
    "Session only. Held in RAM and never saved to localStorage."
  );

  const tsStatusRow = d.h("div", "net-ts-status hidden");
  const tsAuthLink = d.h("a", "btn sm primary", {
    attrs: { target: "_blank", rel: "noopener noreferrer" },
    text: "Open Tailscale Login",
  });
  const btnCopyAuthUrl = d.btn("btn sm", "Copy Login URL", async () => {
    const url = getSnapshot().tailscaleAuthUrl;
    if (!url) return;
    const ok = await copyText(url);
    setNotice(ok ? "Copied Tailscale login URL" : "Could not copy URL", !ok);
  });
  const tsAuthRow = d.h("div", "net-ts-auth hidden", tsAuthLink, btnCopyAuthUrl);

  const tsFieldsWrap = d.h(
    "div",
    "net-ts-fields hidden",
    d.h(
      "div",
      "net-field-group",
      d.h("label", "net-field-label", { attrs: { for: "net-ts-control-url" }, text: "Control URL (optional)" }),
      tsControlInput
    ),
    d.h(
      "div",
      "net-field-group",
      d.h(
        "div",
        "net-field-head",
        d.h("label", "net-field-label", { attrs: { for: "net-ts-auth-key" }, text: "Pre-auth Key (optional)" }),
        sessionOnlyPill
      ),
      tsAuthKeyInput
    ),
    d.h(
      "div",
      "net-field-group",
      d.h("label", "net-field-label", { attrs: { for: "net-ts-exit-node" }, text: "Exit Node (optional)" }),
      tsExitNodeInput
    ),
    tsErrorEl,
    tsStatusRow,
    tsAuthRow,
    d.h(
      "p",
      "cc-note",
      "Leave Pre-auth Key blank for interactive browser login. Keys stay in RAM only and clear on reload."
    )
  );

  const tsCard = d.h(
    "div",
    "mcp-scope-card is-option net-ts-card",
    d.h(
      "label",
      "mcp-scope-main",
      d.h(
        "span",
        "mcp-scope-copy",
        d.h(
          "span",
          "mcp-scope-head",
          d.h("span", "mcp-scope-title", "Tailscale"),
          d.h("span", "mcp-scope-pill", "Mesh VPN")
        ),
        d.h(
          "span",
          "mcp-scope-desc",
          "Reach private tailnet peers and subnet routes, or route outbound via an Exit Node."
        )
      ),
      tsSwitch.track
    ),
    tsFieldsWrap
  );

  // ---- Peer-Level Card 3 (Iroh) ----
  const irohSection = createIrohCardSection({
    d,
    doc,
    createSwitchControl,
    createSessionPill,
    getDraft: () => {
      if (!draft) loadDraftFromSnapshot();
      return draft;
    },
    getSnapshot,
    onDraftChanged: () => render(),
    onValidationChanged: () => renderValidation(),
    setNotice,
  });

  const routeSummaryEl = d.h("div", "net-route-summary", { attrs: { role: "status" } });

  const transportsPanel = d.panel("Network Transports", {
    children: [
      d.h("div", "net-mesh-stack", wispCard, tsCard, irohSection.card),
      routeSummaryEl,
    ],
  });

  // ---- Recent Blocked Connections ----
  const blockedListEl = d.h("div", "net-blocked-list");
  const btnClearBlocked = d.btn("btn sm", "Clear", () => onClearBlocked?.());
  const blockedPanel = d.panel("Recent Blocked Connections", {
    right: btnClearBlocked,
    children: [blockedListEl],
  });
  blockedPanel.classList.add("hidden");

  // ---- Snapshot Compatibility Banner & Footer ----
  const snapCompatNote = d.h(
    "p",
    "cc-note net-warn-note hidden",
    "The active VM snapshot does not include a virtual NIC yet. Saved settings will activate once a net-enabled snapshot is loaded."
  );

  const btnCancel = d.btn("btn", "Cancel", () => onClose?.());
  const btnApply = d.btn("btn primary", "Apply & Restart VM", async () => {
    if (applying || !draft) return;
    const valid = renderValidation();
    if (!valid) return;
    applying = true;
    btnApply.disabled = true;
    btnApply.textContent = "Restarting VM...";
    try {
      const res = await onApplyAndRestart?.(draft);
      if (res && !res.ok && res.error) {
        setNotice(res.error, true);
      }
    } catch (err) {
      setNotice(err?.message || "Failed to restart VM with updated network settings.", true);
    } finally {
      applying = false;
      btnApply.textContent = "Apply & Restart VM";
      renderValidation();
    }
  });

  const footer = d.h(
    "div",
    "modal-actions ai-modal-footer net-modal-footer",
    d.h("span", "cc-muted", "OPFS workspace and databases stay intact on restart."),
    d.h("div", "ai-modal-footer-right", btnCancel, btnApply)
  );

  const body = d.h("div", "cc-body", transportsPanel, blockedPanel, snapCompatNote);

  clearChildren(rootEl);
  rootEl.append(headerBar, noticeEl, body, footer);

  function renderValidation() {
    if (!draft) return true;
    const snap = getSnapshot();
    let ok = true;

    if (draft.mode === "custom") {
      const wispRes = validateWispUrl(draft.customWispUrl, snap.pageOrigin);
      if (!wispRes.ok) {
        wispErrorEl.textContent = wispRes.error;
        show(wispErrorEl, true);
        ok = false;
      } else {
        wispErrorEl.textContent = "";
        show(wispErrorEl, false);
      }
    } else {
      wispErrorEl.textContent = "";
      show(wispErrorEl, false);
    }

    if (draft.tailscale.enabled) {
      const tsRes = validateTailscaleOptions(draft.tailscale);
      if (!tsRes.ok) {
        tsErrorEl.textContent = tsRes.error;
        show(tsErrorEl, true);
        ok = false;
      } else {
        tsErrorEl.textContent = "";
        show(tsErrorEl, false);
      }
    } else {
      tsErrorEl.textContent = "";
      show(tsErrorEl, false);
    }

    if (draft.iroh.enabled) {
      const irohRes = validateIrohOptions(draft.iroh);
      if (!irohRes.ok) {
        irohSection.setError(irohRes.error);
        ok = false;
      } else {
        irohSection.setError("");
      }
    } else {
      irohSection.setError("");
    }

    irohSection.updateDualExitNotice(draft);
    const routeSummary = summarizeNetworkRouting(draft, snap.isOfficialOrigin);
    routeSummaryEl.textContent = routeSummary.text;
    routeSummaryEl.classList.toggle("is-offline", routeSummary.offline);
    btnApply.disabled = applying || !ok;
    return ok;
  }

  function renderBlocked(history) {
    show(blockedPanel, history.length > 0);
    if (history.length === 0) return;
    clearChildren(blockedListEl);
    for (const item of history.slice(0, 12)) {
      const countText = item.count > 1 ? `${item.count}x` : "1x";
      const row = d.h(
        "div",
        "net-blocked-row",
        d.h("span", "cc-mono-pill", item.key),
        d.h("span", "cc-muted", countText)
      );
      blockedListEl.appendChild(row);
    }
  }

  function renderTailscaleLive(snap) {
    const st = snap.tailscaleStatus;
    const authUrl = snap.tailscaleAuthUrl;
    if (st) {
      const parts = [`Tailscale ${st.state || "starting"}`];
      if (Array.isArray(st.addresses) && st.addresses.length > 0) {
        parts.push(st.addresses.join(", "));
      }
      if (st.error) parts.push(`(${st.error})`);
      tsStatusRow.textContent = parts.join(" | ");
      show(tsStatusRow, true);
    } else {
      tsStatusRow.textContent = "";
      show(tsStatusRow, false);
    }

    if (authUrl) {
      tsAuthLink.setAttribute("href", authUrl);
      show(tsAuthRow, true);
    } else {
      tsAuthLink.removeAttribute("href");
      show(tsAuthRow, false);
    }
  }

  function render() {
    if (!draft) loadDraftFromSnapshot();
    const snap = getSnapshot();

    statusText.textContent = snap.uiStatus.pillText;
    const badgeState =
      snap.uiStatus.dotClass === "is-live"
        ? "state-live"
        : snap.uiStatus.dotClass === "is-connecting"
          ? "state-starting"
          : snap.uiStatus.dotClass === "is-error"
            ? "state-error"
            : "state-off";
    statusPill.className = `p2p-status-badge ${badgeState}`;

    const wispEnabled = draft.mode !== "offline";
    if (wispEnabled) lastWispMode = draft.mode === "custom" ? "custom" : "public";
    wispSwitch.input.checked = wispEnabled;
    wispCard.classList.toggle("is-on", wispEnabled);
    show(wispFieldsWrap, wispEnabled);
    modeSeg.setActive(draft.mode === "custom" ? "custom" : "public");
    show(publicPanel, draft.mode === "public");
    show(customPanel, draft.mode === "custom");

    if (draft.mode === "public" && !snap.isOfficialOrigin) {
      publicOriginNote.textContent =
        "Running on a local or unofficial origin. Built-in wss://wisp.phx.page/ requires an official phx.page origin, so this VM defaults to Offline unless you select Custom Wisp.";
      show(publicOriginNote, true);
    } else {
      show(publicOriginNote, false);
    }

    if (wispInput.value !== draft.customWispUrl) wispInput.value = draft.customWispUrl;
    tsSwitch.input.checked = Boolean(draft.tailscale.enabled);
    tsCard.classList.toggle("is-on", Boolean(draft.tailscale.enabled));
    show(tsFieldsWrap, Boolean(draft.tailscale.enabled));
    if (tsControlInput.value !== draft.tailscale.controlURL) {
      tsControlInput.value = draft.tailscale.controlURL;
    }
    if (tsAuthKeyInput.value !== draft.tailscale.authKey) {
      tsAuthKeyInput.value = draft.tailscale.authKey;
    }
    if (tsExitNodeInput.value !== draft.tailscale.exitNode) {
      tsExitNodeInput.value = draft.tailscale.exitNode;
    }

    show(snapCompatNote, !snap.manifestHasNet);
    renderTailscaleLive(snap);
    irohSection.render(draft, snap);
    renderBlocked(snap.blockedHistory);
    renderNotice();
    renderValidation();
  }

  function open({ focusCustomOrTailscale = false } = {}) {
    loadDraftFromSnapshot();
    setNotice("");
    if (focusCustomOrTailscale && draft.mode === "public") {
      draft.mode = "custom";
    }
    render();
    if (focusCustomOrTailscale) {
      wispInput.focus?.();
    }
  }

  return { open, render };
}
