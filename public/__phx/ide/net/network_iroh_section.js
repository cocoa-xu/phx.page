// ============================================================================
// Peer-Level Iroh Card UI Component (Safe DOM Only, Zero Raw HTML)
// ============================================================================
// Renders alongside the Tailscale card inside the Network Settings modal.
// Reconciles service rows in place so live status updates never rip focused
// inputs out of the DOM mid-keystroke.

import { copyText } from "../../cluster/ui_helpers.js";
import { show } from "../../cluster/console_onboarding.js";
import {
  IROH_PUBLIC_RELAY_PRESETS,
  MAX_IROH_SERVICES,
  matchIrohRelayPreset,
} from "./iroh_policy.js";
import { formatShortEndpointId } from "./network_telemetry.js";

const UPSTREAM_PROXY_CMD =
  "git clone --depth 1 https://github.com/n0-computer/iroh-proxy-utils.git\ncd iroh-proxy-utils && cargo run --release --example cli -- upstream";
const DUMBPIPE_CMD = "brew install dumbpipe\ndumbpipe listen-tcp --host 127.0.0.1:5432";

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
  doc = typeof document !== "undefined" ? document : null,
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
    "Auto (n0 global) or enter custom https://relay.example.com",
    {
      id: "net-iroh-relay-url",
      attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh Relay URL" },
    }
  );
  let customModePinned = false;
  let lastDraftRef = null;
  const presetButtons = new Map();
  const relayPresetRow = d.h("div", "net-iroh-relay-presets", {
    attrs: { role: "group", "aria-label": "Iroh Relay Presets" },
  });

  function syncRelayPresetButtons(urlValue) {
    const matched = matchIrohRelayPreset(urlValue);
    const activeKey = matched === "auto" && customModePinned ? "custom" : matched;
    for (const [key, btn] of presetButtons.entries()) {
      const isOn = key === activeKey;
      btn.classList.toggle("active", isOn);
      btn.setAttribute("aria-pressed", isOn ? "true" : "false");
    }
  }

  for (const preset of IROH_PUBLIC_RELAY_PRESETS) {
    const btn = d.btn(
      "ai-model-chip net-iroh-relay-chip",
      preset.label,
      () => {
        customModePinned = false;
        getDraft().iroh.relayURL = preset.url;
        relayInput.value = preset.url;
        syncRelayPresetButtons(preset.url);
        onValidationChanged();
      },
      {
        attrs: {
          title: preset.url || "Auto-select lowest-latency n0 computer global public relay",
          "aria-pressed": "false",
        },
      }
    );
    presetButtons.set(preset.key, btn);
    relayPresetRow.appendChild(btn);
  }
  const btnCustomRelay = d.btn(
    "ai-model-chip net-iroh-relay-chip",
    "Custom",
    () => {
      customModePinned = true;
      const cur = getDraft().iroh.relayURL || "";
      if (matchIrohRelayPreset(cur) !== "custom") {
        getDraft().iroh.relayURL = "";
        relayInput.value = "";
      }
      syncRelayPresetButtons(getDraft().iroh.relayURL);
      onValidationChanged();
      relayInput.focus?.();
    },
    {
      attrs: {
        title: "Use your own self-hosted iroh-relay HTTPS URL",
        "aria-pressed": "false",
      },
    }
  );
  presetButtons.set("custom", btnCustomRelay);
  relayPresetRow.appendChild(btnCustomRelay);

  function createInfoSvg() {
    const svgNs = "http://www.w3.org/2000/svg";
    if (!doc || typeof doc.createElementNS !== "function") return null;
    const svg = doc.createElementNS(svgNs, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "13");
    svg.setAttribute("height", "13");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.4");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "net-iroh-info-svg");
    const circle = doc.createElementNS(svgNs, "circle");
    circle.setAttribute("cx", "8");
    circle.setAttribute("cy", "8");
    circle.setAttribute("r", "6.2");
    const stem = doc.createElementNS(svgNs, "path");
    stem.setAttribute("d", "M8 7.3v3.5");
    const dot = doc.createElementNS(svgNs, "circle");
    dot.setAttribute("cx", "8");
    dot.setAttribute("cy", "5");
    dot.setAttribute("r", "0.55");
    dot.setAttribute("fill", "currentColor");
    dot.setAttribute("stroke", "none");
    svg.appendChild(circle);
    svg.appendChild(stem);
    svg.appendChild(dot);
    return svg;
  }

  const relayDisclaimerTipText =
    "Public presets use global relays operated independently by n0 computer (not affiliated with phx.page). Availability and rate limits are not guaranteed. Enter any self-hosted iroh-relay HTTPS URL anytime.";
  const relayInfoTip = d.h(
    "span",
    "net-iroh-info-tip phx-tip phx-tip-left",
    {
      tabIndex: 0,
      attrs: {
        role: "note",
        "data-phx-tip": relayDisclaimerTipText,
        "aria-label": relayDisclaimerTipText,
      },
    },
    createInfoSvg()
  );

  function createChevronSvg() {
    const svgNs = "http://www.w3.org/2000/svg";
    if (!doc || typeof doc.createElementNS !== "function") return null;
    const svg = doc.createElementNS(svgNs, "svg");
    svg.setAttribute("viewBox", "0 0 12 12");
    svg.setAttribute("width", "11");
    svg.setAttribute("height", "11");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.6");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "net-iroh-chevron");
    const path = doc.createElementNS(svgNs, "path");
    path.setAttribute("d", "M4.2 2.4L7.8 6 4.2 9.6");
    svg.appendChild(path);
    return svg;
  }

  function createCmdSnippet(title, cmd, hint, copyLabel) {
    const btnCopy = d.btn("btn sm net-iroh-cmd-copy", "Copy", async () => {
      const ok = await copyText(cmd);
      setNotice(ok ? `Copied ${copyLabel}` : `Could not copy ${copyLabel}`, !ok);
    });
    return d.h(
      "div",
      "net-iroh-cmd-card",
      d.h("div", "net-iroh-cmd-head", d.h("span", "net-iroh-cmd-title", title), btnCopy),
      d.h("pre", "net-iroh-cmd-pre", cmd),
      d.h("p", "cc-note net-iroh-cmd-hint", hint)
    );
  }

  function createLocalGuide(toggleLabel, title, cmd, hint, copyLabel, extraNote = "") {
    let open = false;
    const body = d.h(
      "div",
      "net-iroh-guide-body hidden",
      createCmdSnippet(title, cmd, hint, copyLabel),
      extraNote ? d.h("p", "cc-note net-iroh-cmd-hint", extraNote) : null
    );
    const btn = d.btn(
      "net-iroh-guide-toggle",
      "",
      () => {
        open = !open;
        btn.setAttribute("aria-expanded", open ? "true" : "false");
        btn.classList.toggle("is-open", open);
        show(body, open);
      },
      { attrs: { "aria-expanded": "false" } }
    );
    const chev = createChevronSvg();
    if (chev) btn.appendChild(chev);
    btn.appendChild(d.h("span", "", toggleLabel));
    return {
      el: d.h("div", "net-iroh-guide", btn, body),
      reset() {
        open = false;
        btn.setAttribute("aria-expanded", "false");
        btn.classList.remove("is-open");
        show(body, false);
      },
    };
  }

  const upstreamGuide = createLocalGuide(
    "Run your own Upstream Proxy",
    "Official n0-computer/iroh-proxy-utils",
    UPSTREAM_PROXY_CMD,
    "Copy the printed upstream endpoint ID and paste it into the field above.",
    "Upstream Proxy command",
    "Treat the printed EndpointId like a secret. The example accepts any caller holding it, so stop it when done or add an AuthHandler."
  );

  const dumbpipeGuide = createLocalGuide(
    "Run dumbpipe for a local port",
    "Official n0-computer/dumbpipe",
    DUMBPIPE_CMD,
    "Copy the printed endpoint... ticket, click + Add Service, and map alias db to reach db.iroh.",
    "dumbpipe command"
  );

  const exitTicketInput = d.input(
    "ai-field-input net-input",
    "text",
    "EndpointId or endpoint... ticket (iroh-http-proxy/1)",
    {
      id: "net-iroh-exit-ticket",
      attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Iroh Upstream Proxy Endpoint" },
    }
  );
  const dualExitNote = d.h(
    "p",
    "cc-note net-warn-note hidden",
    "Both Tailscale Exit Node and Iroh Upstream Proxy are set. Tailscale Exit Node takes precedence for default internet routes while *.iroh service tunnels still route over Iroh."
  );
  const irohErrorEl = d.h("p", "net-field-err hidden", { attrs: { role: "alert" } });

  relayInput.addEventListener("input", () => {
    const val = relayInput.value;
    getDraft().iroh.relayURL = val;
    customModePinned = val.trim().length > 0 && matchIrohRelayPreset(val) === "custom";
    syncRelayPresetButtons(val);
    onValidationChanged();
  });
  exitTicketInput.addEventListener("input", () => {
    getDraft().iroh.exitProxyTicket = exitTicketInput.value;
    onValidationChanged();
    updateDualExitNotice(getDraft());
  });

  const statusTextEl = d.h("span", "net-iroh-status-text");
  const btnCopyEndpoint = d.btn("btn sm net-iroh-copy-btn", "Copy ID", async () => {
    const id = getSnapshot().irohStatus?.endpointId || "";
    if (!id) return;
    const ok = await copyText(id);
    setNotice(ok ? "Copied this tab's full 64-char Iroh EndpointId" : "Could not copy EndpointId", !ok);
  }, {
    attrs: {
      title: "Copy this browser tab's full 64-char public EndpointId (for server allowlists)",
      "aria-label": "Copy full Iroh EndpointId",
    },
  });
  const sessionPill = createSessionPill(
    "This tab's own Iroh EndpointId key is generated in RAM and resets on reload. Saved endpoint settings stay in this browser.",
    "Session only. This tab's own Iroh EndpointId key resets on reload."
  );
  const statusRow = d.h("div", "net-ts-status net-iroh-status hidden", statusTextEl, sessionPill, btnCopyEndpoint);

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

  const fieldsWrap = d.h(
    "div",
    "net-ts-fields hidden",
    statusRow,
    d.h(
      "div",
      "net-field-group",
      d.h("label", "net-field-label", {
        attrs: { for: "net-iroh-exit-ticket" },
        text: "Upstream Proxy Endpoint (general internet, iroh-http-proxy/1)",
      }),
      exitTicketInput,
      upstreamGuide.el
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
      servicesListEl,
      dumbpipeGuide.el
    ),
    d.h(
      "div",
      "net-field-group",
      d.h(
        "div",
        "net-field-head",
        d.h(
          "span",
          "net-field-label-wrap",
          d.h("label", "net-field-label", { attrs: { for: "net-iroh-relay-url" }, text: "P2P Relay (rendezvous)" }),
          relayInfoTip
        )
      ),
      relayPresetRow,
      relayInput
    ),
    irohErrorEl
  );

  const sandboxIrohNote = d.h("p", "cc-note net-warn-note net-sandbox-note hidden");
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
          d.h("span", "mcp-scope-title", "Iroh"),
          d.h("span", "mcp-scope-pill", "P2P QUIC")
        ),
        d.h(
          "span",
          "mcp-scope-desc",
          "Zero-account E2E QUIC tunnels (*.iroh) or route outbound via an Upstream Proxy."
        )
      ),
      irohSwitch.track
    ),
    sandboxIrohNote,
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
    if (draft !== lastDraftRef) {
      lastDraftRef = draft;
      customModePinned = false;
      upstreamGuide.reset();
      dumbpipeGuide.reset();
    }
    const locked = Boolean(snap.isPrivateNetLocked);
    if (locked) draft.iroh.enabled = false;
    const enabled = !locked && Boolean(draft.iroh.enabled);
    irohSwitch.input.disabled = locked;
    irohSwitch.input.checked = enabled;
    card.classList.toggle("is-on", enabled);
    card.classList.toggle("is-locked", locked);
    show(fieldsWrap, enabled);
    if (locked) {
      sandboxIrohNote.textContent = snap.isDedicatedSandboxOrigin
        ? "Iroh private tunnels and upstream proxies are disabled in the isolated sandbox origin. Open your workspace on phx.page to connect."
        : "Iroh is disabled in isolated sandbox mode. Reload this tab into a clean workspace before connecting private peers.";
      show(sandboxIrohNote, true);
    } else {
      show(sandboxIrohNote, false);
    }

    if (relayInput.value !== draft.iroh.relayURL) {
      relayInput.value = draft.iroh.relayURL;
    }
    if (draft.iroh.relayURL) {
      customModePinned = matchIrohRelayPreset(draft.iroh.relayURL) === "custom";
    }
    syncRelayPresetButtons(draft.iroh.relayURL);
    if (exitTicketInput.value !== draft.iroh.exitProxyTicket) {
      exitTicketInput.value = draft.iroh.exitProxyTicket;
    }
    updateDualExitNotice(draft);

    const st = snap.irohStatus;
    if (st && (st.endpointId || st.state)) {
      const parts = [`Iroh ${sanitizeInlineText(st.state || "starting", 32)}`];
      if (st.endpointId) {
        parts.push(`This tab ${formatShortEndpointId(sanitizeInlineText(st.endpointId, 64))}`);
      }
      const safeRelay = redactRelayDisplay(st.relayURL);
      if (safeRelay) parts.push(safeRelay.replace(/^https:\/\//, "").replace(/\/+$/, ""));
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
