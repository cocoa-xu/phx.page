// ============================================================================
// Network Settings Wisp & Tailscale Tab Sections (Safe DOM Only)
// ============================================================================

import { copyText } from "../../cluster/ui_helpers.js";
import { show } from "../../cluster/console_onboarding.js";
import { DEFAULT_WISP_URL, PUBLIC_WISP_CATEGORIES } from "./network_policy.js";

export function createWispTabSection({
  d,
  createSwitchControl,
  getDraft,
  onDraftChanged,
  onValidationChanged,
  setNotice,
}) {
  let lastWispMode = "public";
  const wispSwitch = createSwitchControl(d, {
    ariaLabel: "Enable Wisp Relay",
    onChange: () => {
      const draft = getDraft();
      if (wispSwitch.input.checked) {
        draft.mode = lastWispMode === "custom" ? "custom" : "public";
      } else {
        if (draft.mode === "public" || draft.mode === "custom") lastWispMode = draft.mode;
        draft.mode = "offline";
      }
      setNotice("");
      onDraftChanged();
    },
  });

  const modeSeg = d.segGroup("mp-seg cc-mode-seg", {
    ariaLabel: "Wisp relay mode",
    items: [
      {
        key: "public",
        label: "Public Services",
        onClick: () => {
          const draft = getDraft();
          lastWispMode = "public";
          draft.mode = "public";
          setNotice("");
          onDraftChanged();
        },
      },
      {
        key: "custom",
        label: "Custom Wisp",
        onClick: () => {
          const draft = getDraft();
          lastWispMode = "custom";
          draft.mode = "custom";
          setNotice("");
          onDraftChanged();
          wispInput.focus?.();
        },
      },
    ],
  });

  const publicOriginNote = d.h("p", "cc-note net-warn-note hidden");
  const sandboxWispNote = d.h("p", "cc-note net-warn-note net-sandbox-note hidden");
  const wispStandbyNote = d.h("p", "cc-note hidden");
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
      "Proxies 62 curated public developer, AI, CDN, and managed database hosts. Use Custom Wisp, Tailscale Exit Node, or Iroh Upstream Proxy for other hosts."
    )
  );

  const wispInput = d.input("ai-field-input net-input", "url", "wss://wisp.example.com/", {
    id: "net-custom-wisp-url",
    attrs: { autocomplete: "off", spellcheck: "false", "aria-label": "Custom Wisp relay URL" },
  });
  const wispErrorEl = d.h("p", "net-field-err hidden", { attrs: { role: "alert" } });
  const btnClearWisp = d.btn("btn sm", "Clear", () => {
    const draft = getDraft();
    draft.customWispUrl = "";
    wispInput.value = "";
    onDraftChanged();
  });
  wispInput.addEventListener("input", () => {
    getDraft().customWispUrl = wispInput.value;
    onValidationChanged();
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

  const fieldsWrap = d.h("div", "net-ts-fields", sandboxWispNote, wispStandbyNote, modeSeg.el, publicPanel, customPanel);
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
    fieldsWrap
  );
  const pane = d.h("div", "net-tab-pane hidden", card);

  return {
    pane,
    focusCustomInput() {
      wispInput.focus?.();
    },
    setError(msg) {
      wispErrorEl.textContent = msg || "";
      show(wispErrorEl, Boolean(msg));
    },
    render(draft, snap) {
      const locked = Boolean(snap.isPrivateNetLocked);
      if (locked && draft.mode === "custom") draft.mode = "public";
      const enabled = draft.mode !== "offline";
      if (enabled) lastWispMode = draft.mode === "custom" ? "custom" : "public";
      wispSwitch.input.checked = enabled;
      card.classList.toggle("is-on", enabled);
      show(fieldsWrap, enabled);
      const customBtn = modeSeg.buttons?.get("custom");
      if (customBtn) {
        customBtn.disabled = locked;
        customBtn.title = locked ? "Disabled in isolated sandbox mode" : "";
      }
      modeSeg.setActive(!locked && draft.mode === "custom" ? "custom" : "public");
      show(publicPanel, locked || draft.mode === "public");
      show(customPanel, !locked && draft.mode === "custom");

      if (locked) {
        sandboxWispNote.textContent = snap.isDedicatedSandboxOrigin
          ? "Custom Wisp relays are disabled in the isolated sandbox origin. Built-in Public Wisp and direct package mirrors remain available."
          : "Custom Wisp relays are disabled in isolated sandbox mode. Reload this tab into a clean workspace to use custom relays.";
        show(sandboxWispNote, true);
      } else {
        show(sandboxWispNote, false);
      }

      if (draft.mode === "public" && !snap.isOfficialOrigin) {
        publicOriginNote.textContent =
          "Running on a local or unofficial origin. Built-in wss://wisp.phx.page/ requires an official phx.page origin, so this VM defaults to Offline unless you select Custom Wisp.";
        show(publicOriginNote, true);
      } else {
        show(publicOriginNote, false);
      }
      const overriddenBy = locked
        ? ""
        : draft.tailscale?.enabled && (draft.tailscale?.exitNode || "").trim()
          ? "Tailscale Exit Node"
          : draft.iroh?.enabled && (draft.iroh?.exitProxyTicket || "").trim()
            ? "Iroh Upstream Proxy"
            : "";
      if (enabled && overriddenBy) {
        wispStandbyNote.textContent = `On standby while ${overriddenBy} handles all general internet traffic (Wisp is bypassed).`;
        show(wispStandbyNote, true);
      } else {
        show(wispStandbyNote, false);
      }
      if (wispInput.value !== draft.customWispUrl) wispInput.value = draft.customWispUrl;
    },
  };
}

export function createTailscaleTabSection({
  d,
  createSwitchControl,
  createSessionPill,
  getDraft,
  getSnapshot,
  onDraftChanged,
  onValidationChanged,
  setNotice,
}) {
  const tsSwitch = createSwitchControl(d, {
    ariaLabel: "Enable Tailscale",
    onChange: () => {
      getDraft().tailscale.enabled = Boolean(tsSwitch.input.checked);
      setNotice("");
      onDraftChanged();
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
    getDraft().tailscale.controlURL = tsControlInput.value;
    onValidationChanged();
  });
  tsAuthKeyInput.addEventListener("input", () => {
    getDraft().tailscale.authKey = tsAuthKeyInput.value;
    onValidationChanged();
  });
  tsExitNodeInput.addEventListener("input", () => {
    getDraft().tailscale.exitNode = tsExitNodeInput.value;
    onValidationChanged();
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

  const sandboxTsNote = d.h("p", "cc-note net-warn-note net-sandbox-note hidden");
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
    sandboxTsNote,
    tsFieldsWrap
  );
  const pane = d.h("div", "net-tab-pane hidden", card);

  return {
    pane,
    setError(msg) {
      tsErrorEl.textContent = msg || "";
      show(tsErrorEl, Boolean(msg));
    },
    render(draft, snap) {
      const locked = Boolean(snap.isPrivateNetLocked);
      if (locked) draft.tailscale.enabled = false;
      const enabled = !locked && Boolean(draft.tailscale.enabled);
      tsSwitch.input.disabled = locked;
      tsSwitch.input.checked = enabled;
      card.classList.toggle("is-on", enabled);
      card.classList.toggle("is-locked", locked);
      show(tsFieldsWrap, enabled);
      if (locked) {
        sandboxTsNote.textContent = snap.isDedicatedSandboxOrigin
          ? "Tailscale is disabled in the isolated sandbox origin so untrusted code cannot reach your private tailnet. Open your workspace on phx.page to connect."
          : "Tailscale is disabled in isolated sandbox mode. Reload this tab into a clean workspace before connecting your tailnet.";
        show(sandboxTsNote, true);
      } else {
        show(sandboxTsNote, false);
      }
      if (tsControlInput.value !== draft.tailscale.controlURL) tsControlInput.value = draft.tailscale.controlURL;
      if (tsAuthKeyInput.value !== draft.tailscale.authKey) tsAuthKeyInput.value = draft.tailscale.authKey;
      if (tsExitNodeInput.value !== draft.tailscale.exitNode) tsExitNodeInput.value = draft.tailscale.exitNode;

      const st = snap.tailscaleStatus;
      if (st) {
        const parts = [`Tailscale ${st.state || "starting"}`];
        if (Array.isArray(st.addresses) && st.addresses.length > 0) parts.push(st.addresses.join(", "));
        if (st.error) parts.push(`(${st.error})`);
        tsStatusRow.textContent = parts.join(" | ");
        show(tsStatusRow, true);
      } else {
        tsStatusRow.textContent = "";
        show(tsStatusRow, false);
      }
      if (snap.tailscaleAuthUrl) {
        tsAuthLink.setAttribute("href", snap.tailscaleAuthUrl);
        show(tsAuthRow, true);
      } else {
        tsAuthLink.removeAttribute("href");
        show(tsAuthRow, false);
      }
    },
  };
}
