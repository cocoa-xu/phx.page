// ============================================================================
// Peer-Level Iroh Card UI Component (Safe DOM Only, Zero Raw HTML)
// ============================================================================
// Renders alongside the Tailscale card inside the Network Settings modal.
// Reconciles service rows in place so live status updates never rip focused
// inputs out of the DOM mid-keystroke.

import { copyText } from "../../cluster/ui_helpers.js";
import { show } from "../../cluster/console_onboarding.js";
import { MAX_IROH_SERVICES } from "./iroh_policy.js";

function redactRelayDisplay(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    return "";
  }
}

function sanitizeInlineText(raw, maxLen = 140) {
  return String(raw || "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function createIrohCardSection({
  d,
  createSwitchControl,
  createSessionPill,
  getDraft,
  getSnapshot,
  onDraftChanged,
  onValidationChanged,
  setNotice,
}) {
  const irohSwitch = createSwitchControl(d, {
    ariaLabel: "Enable Iroh",
    onChange: () => {
      const draft = getDraft();
      draft.iroh.enabled = Boolean(irohSwitch.input.checked);
      setNotice("");
      onDraftChanged();
    },
  });

  const relayInput = d.input(
    "ai-field-input net-input",
    "url",
    "https://relay.example.com (blank = n0 public relays)",
    {
      id: "net-iroh-relay-url",
      attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh Relay URL" },
    }
  );
  const exitTicketInput = d.input("ai-field-input net-input", "text", "endpoint... (iroh-http-proxy/1)", {
    id: "net-iroh-exit-ticket",
    attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh Exit Proxy Ticket" },
  });
  const dualExitNote = d.h(
    "p",
    "cc-note net-warn-note hidden",
    "Both Tailscale Exit Node and Iroh Exit Proxy are set. Tailscale Exit Node takes precedence for default internet routes while *.iroh service tunnels still route over Iroh."
  );
  const irohErrorEl = d.h("p", "net-field-err hidden", { attrs: { role: "alert" } });

  relayInput.addEventListener("input", () => {
    getDraft().iroh.relayURL = relayInput.value;
    onValidationChanged();
  });
  exitTicketInput.addEventListener("input", () => {
    getDraft().iroh.exitProxyTicket = exitTicketInput.value;
    onValidationChanged();
    updateDualExitNotice(getDraft());
  });

  const statusTextEl = d.h("span", "net-iroh-status-text");
  const btnCopyEndpoint = d.btn("btn sm", "Copy ID", async () => {
    const id = getSnapshot().irohStatus?.endpointId || "";
    if (!id) return;
    const ok = await copyText(id);
    setNotice(ok ? "Copied Iroh EndpointId" : "Could not copy EndpointId", !ok);
  });
  const statusRow = d.h("div", "net-ts-status net-iroh-status hidden", statusTextEl, btnCopyEndpoint);

  const emptyServicesEl = d.h(
    "p",
    "cc-note net-iroh-empty",
    "No service tunnels yet. Click + Add Service to map <alias>.iroh to a remote ticket."
  );
  const servicesListEl = d.h("div", "net-iroh-services", emptyServicesEl);
  // Stable object-keyed DOM row cache prevents tearing down focused inputs on live status renders
  const rowCache = new Map();

  const btnAddService = d.btn("btn sm", "+ Add Service", () => {
    const draft = getDraft();
    if (draft.iroh.services.length >= MAX_IROH_SERVICES) return;
    const newSvc = { alias: "", ticket: "", protocol: "dumbpipe", alpn: "" };
    draft.iroh.services.push(newSvc);
    onDraftChanged();
    rowCache.get(newSvc)?.aliasInput?.focus?.();
  });

  const sessionPill = createSessionPill(
    "Browser EndpointId key is generated in RAM for this tab only and never written to localStorage.",
    "Session only. Browser EndpointId key is held in RAM and never saved to localStorage."
  );

  const fieldsWrap = d.h(
    "div",
    "net-ts-fields hidden",
    statusRow,
    d.h(
      "div",
      "net-field-group",
      d.h(
        "div",
        "net-field-head",
        d.h("label", "net-field-label", { attrs: { for: "net-iroh-relay-url" }, text: "Relay URL (optional)" }),
        sessionPill
      ),
      relayInput
    ),
    d.h(
      "div",
      "net-field-group",
      d.h("label", "net-field-label", {
        attrs: { for: "net-iroh-exit-ticket" },
        text: "Exit Proxy Ticket (optional, iroh-http-proxy/1)",
      }),
      exitTicketInput
    ),
    dualExitNote,
    d.h(
      "div",
      "net-field-group",
      d.h(
        "div",
        "net-field-head",
        d.h("span", "net-field-label", "Service Tunnels (*.iroh)"),
        btnAddService
      ),
      servicesListEl
    ),
    irohErrorEl,
    d.h(
      "p",
      "cc-note",
      "Expose any local TCP port behind NAT with dumbpipe listen-tcp --host 127.0.0.1:5432, then paste the ticket as alias db to reach db.iroh inside the VM."
    )
  );

  const card = d.h(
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
          d.h("span", "mcp-scope-title", "Iroh P2P"),
          d.h("span", "mcp-scope-pill", "Optional")
        ),
        d.h(
          "span",
          "mcp-scope-desc",
          "Zero-account E2E QUIC tunnels via dumbpipe services (*.iroh) or an iroh-http-proxy/1 exit proxy."
        )
      ),
      irohSwitch.track
    ),
    fieldsWrap
  );

  function createServiceRow(svc) {
    const aliasInput = d.input("ai-field-input net-input net-iroh-alias", "text", "db", {
      value: svc.alias || "",
      attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh service alias" },
    });
    const ticketInput = d.input("ai-field-input net-input net-iroh-ticket", "text", "endpoint... or EndpointId", {
      value: svc.ticket || "",
      attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh service ticket" },
    });
    const alpnInput = d.input("ai-field-input net-input net-iroh-alpn", "text", "custom/alpn/1", {
      value: svc.alpn || "",
      attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh service custom ALPN" },
    });
    const alpnRow = d.h("div", "net-iroh-alpn-row hidden", alpnInput);

    const btnProto = d.btn("btn sm net-iroh-proto-btn", "dumbpipe", () => {
      svc.protocol = svc.protocol === "raw" ? "dumbpipe" : "raw";
      if (svc.protocol !== "raw") svc.alpn = "";
      syncRow(entry, svc);
      onValidationChanged();
    }, {
      attrs: {
        title: "Toggle between official dumbpipe (DUMBPIPEV0) and raw custom ALPN",
        "aria-pressed": "false",
        "aria-label": "Toggle custom ALPN protocol",
      },
    });

    const btnRemove = d.btn("icon-btn sm", "\u00d7", () => {
      const list = getDraft().iroh.services;
      const pos = list.indexOf(svc);
      if (pos >= 0) list.splice(pos, 1);
      onDraftChanged();
    }, {
      attrs: { title: "Remove service tunnel", "aria-label": "Remove service tunnel" },
    });

    aliasInput.addEventListener("input", () => {
      svc.alias = aliasInput.value;
      onValidationChanged();
    });
    ticketInput.addEventListener("input", () => {
      svc.ticket = ticketInput.value;
      onValidationChanged();
    });
    alpnInput.addEventListener("input", () => {
      svc.alpn = alpnInput.value;
      onValidationChanged();
    });

    const rowEl = d.h(
      "div",
      "net-iroh-service-row",
      d.h(
        "div",
        "net-iroh-service-top",
        d.h("div", "net-iroh-alias-wrap", aliasInput, d.h("span", "net-iroh-suffix", ".iroh")),
        btnProto,
        btnRemove
      ),
      ticketInput,
      alpnRow
    );

    const entry = { rowEl, aliasInput, ticketInput, alpnInput, alpnRow, btnProto };
    syncRow(entry, svc);
    return entry;
  }

  function syncRow(entry, svc) {
    const isRaw = svc.protocol === "raw";
    if (entry.aliasInput.value !== (svc.alias || "")) entry.aliasInput.value = svc.alias || "";
    if (entry.ticketInput.value !== (svc.ticket || "")) entry.ticketInput.value = svc.ticket || "";
    if (entry.alpnInput.value !== (svc.alpn || "")) entry.alpnInput.value = svc.alpn || "";
    entry.btnProto.textContent = isRaw ? "Raw ALPN" : "dumbpipe";
    entry.btnProto.setAttribute("aria-pressed", isRaw ? "true" : "false");
    entry.btnProto.setAttribute(
      "aria-label",
      isRaw ? "Protocol Raw ALPN (click for dumbpipe)" : "Protocol dumbpipe (click for Raw ALPN)"
    );
    show(entry.alpnRow, isRaw);
  }

  function reconcileServices(services) {
    btnAddService.disabled = services.length >= MAX_IROH_SERVICES;
    const activeSet = new Set(services);

    for (const [svc, entry] of rowCache.entries()) {
      if (!activeSet.has(svc)) {
        if (typeof entry.rowEl.remove === "function") {
          entry.rowEl.remove();
        } else if (entry.rowEl.parentNode === servicesListEl || !entry.rowEl.parentNode) {
          servicesListEl.removeChild(entry.rowEl);
        }
        rowCache.delete(svc);
      }
    }

    show(emptyServicesEl, services.length === 0);
    for (const svc of services) {
      let entry = rowCache.get(svc);
      if (!entry) {
        entry = createServiceRow(svc);
        rowCache.set(svc, entry);
        servicesListEl.appendChild(entry.rowEl);
      } else {
        syncRow(entry, svc);
      }
    }
  }

  function updateDualExitNotice(draft) {
    const bothExits = Boolean(
      draft.iroh.enabled &&
        draft.iroh.exitProxyTicket.trim() &&
        draft.tailscale?.enabled &&
        draft.tailscale?.exitNode?.trim()
    );
    show(dualExitNote, bothExits);
  }

  function render(draft, snap) {
    const enabled = Boolean(draft.iroh.enabled);
    irohSwitch.input.checked = enabled;
    card.classList.toggle("is-on", enabled);
    show(fieldsWrap, enabled);

    if (relayInput.value !== draft.iroh.relayURL) {
      relayInput.value = draft.iroh.relayURL;
    }
    if (exitTicketInput.value !== draft.iroh.exitProxyTicket) {
      exitTicketInput.value = draft.iroh.exitProxyTicket;
    }
    updateDualExitNotice(draft);

    const st = snap.irohStatus;
    if (st && (st.endpointId || st.state)) {
      const parts = [`Iroh ${sanitizeInlineText(st.state || "starting", 32)}`];
      if (st.endpointId) parts.push(`${sanitizeInlineText(st.endpointId, 16).slice(0, 12)}...`);
      const safeRelay = redactRelayDisplay(st.relayURL);
      if (safeRelay) parts.push(safeRelay);
      if (st.error) parts.push(`(${sanitizeInlineText(st.error, 120)})`);
      statusTextEl.textContent = parts.join(" | ");
      show(btnCopyEndpoint, Boolean(st.endpointId));
      show(statusRow, true);
    } else {
      statusTextEl.textContent = "";
      show(statusRow, false);
    }

    reconcileServices(draft.iroh.services);
  }

  function setError(msg) {
    if (msg) {
      irohErrorEl.textContent = msg;
      show(irohErrorEl, true);
    } else {
      irohErrorEl.textContent = "";
      show(irohErrorEl, false);
    }
  }

  return { card, render, setError, updateDualExitNotice };
}
