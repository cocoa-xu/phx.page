// ============================================================================
// Browser-Tab MCP Scope Cards, Custom Toggle Switches & Security Disclosure
// ============================================================================
// Pure DOM builder matching phx.page's dark Vercel/Cloudflare-inspired chrome
// (DOM nodes only, zero raw HTML injection, strict isTrusted click gating).

import { createChevronSvg, show } from "../cluster/console_onboarding.js";

const BLOCKED_SURFACES = Object.freeze([
  "Browser Vault",
  "Cluster root & viewer keys",
  "BYOK API keys",
  "External DB passwords",
  "FORCE PROMOTE",
  "Delete Cluster",
]);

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
  svg.appendChild(rect);
  svg.appendChild(bar);
  svg.appendChild(tab);
  return svg;
}

function createShieldSvg(doc) {
  if (doc && typeof doc.createElementNS === "function") {
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("class", "mcp-shield-icon");
    svg.setAttribute("width", "14");
    svg.setAttribute("height", "14");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("aria-hidden", "true");
    const path = doc.createElementNS(ns, "path");
    path.setAttribute("d", "M8 1.75L2.75 3.9V7.7C2.75 11.15 4.95 13.75 8 14.5C11.05 13.75 13.25 11.15 13.25 7.7V3.9L8 1.75Z");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "1.35");
    path.setAttribute("stroke-linejoin", "round");
    const check = doc.createElementNS(ns, "path");
    check.setAttribute("d", "M5.8 8.1L7.3 9.6L10.3 6.5");
    check.setAttribute("stroke", "currentColor");
    check.setAttribute("stroke-width", "1.35");
    check.setAttribute("stroke-linecap", "round");
    check.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    svg.appendChild(check);
    return svg;
  }
  return null;
}

export function createSwitchControl(d, { scopeKey, checked = false, mini = false, ariaLabel = "", onChange }) {
  const input = d.input("mcp-switch-input", "checkbox", "", {
    checked,
    data: scopeKey ? { mcpScope: scopeKey } : undefined,
    attrs: { role: "switch", ...(ariaLabel ? { "aria-label": ariaLabel } : {}) },
  });
  if (typeof onChange === "function") input.addEventListener("change", onChange);
  const track = d.h(
    "span",
    `mcp-switch${mini ? " is-mini" : ""}`,
    input,
    d.h("span", "mcp-switch-track", { attrs: { "aria-hidden": "true" } }, d.h("span", "mcp-switch-thumb"))
  );
  return { input, track };
}

export function createMcpScopeSection({
  doc,
  d,
  ttlOptions,
  trustBanner,
  onReadUnsavedChange,
  onDevChange,
  onOpsChange,
  onOpsConfirmChange,
  onShareReadingChange,
  onSelectTtl,
  onStartSession,
}) {
  // 1. Inspect Card (always active base scope + nested Read Unsaved Buffers sub-row)
  const swReadUnsaved = createSwitchControl(d, {
    scopeKey: "read_unsaved",
    mini: true,
    ariaLabel: "Read unsaved buffers",
    onChange: onReadUnsavedChange,
  });
  const readUnsavedRow = d.h(
    "label",
    "mcp-sub-row",
    { data: { mcpScopeRow: "read_unsaved" } },
    d.h(
      "span",
      "mcp-scope-copy",
      d.h("span", "mcp-sub-title", "Read unsaved buffers"),
      d.h("span", "mcp-scope-desc", "Expose unsaved editor selections in this session only.")
    ),
    swReadUnsaved.track
  );
  const inspectCard = d.h(
    "div",
    "mcp-scope-card is-inspect is-on",
    { data: { mcpScopeCard: "inspect" } },
    d.h(
      "div",
      "mcp-scope-main is-static",
      d.h(
        "div",
        "mcp-scope-copy",
        d.h(
          "div",
          "mcp-scope-head",
          d.h("span", "mcp-scope-title", "Inspect"),
          d.h("span", "mcp-scope-pill is-emerald", "Read-only")
        ),
        d.h("span", "mcp-scope-desc", "Workspace files, editor context, logs, and LiveDebugger.")
      ),
      d.h("span", "mcp-included-pill", "Included")
    ),
    readUnsavedRow
  );

  // 2. Dev Card (toggleable code + VM + SQL scope + inline isolation note when active)
  const swDev = createSwitchControl(d, {
    scopeKey: "dev",
    ariaLabel: "Enable Dev scope",
    onChange: onDevChange,
  });
  const devInlineNote = d.h(
    "div",
    "mcp-scope-inline-note hidden",
    "Detaches the BYOK LLM proxy while enabled. Use Sandbox for untrusted projects."
  );
  const devCard = d.h(
    "div",
    "mcp-scope-card is-dev",
    { data: { mcpScopeCard: "dev" } },
    d.h(
      "label",
      "mcp-scope-main",
      d.h(
        "span",
        "mcp-scope-copy",
        d.h(
          "span",
          "mcp-scope-head",
          d.h("span", "mcp-scope-title", "Dev"),
          d.h("span", "mcp-scope-pill is-blue", "Write & Eval")
        ),
        d.h("span", "mcp-scope-desc", "Edit files, run Tidewave eval and SQL, restart Phoenix, capture CDP.")
      ),
      swDev.track
    ),
    devInlineNote
  );

  // 3. Ops Card (toggleable cluster traffic & DB ops + nested 1-click confirmation sub-row)
  const swOps = createSwitchControl(d, {
    scopeKey: "ops",
    ariaLabel: "Enable Ops scope",
    onChange: onOpsChange,
  });
  const swOpsConfirm = createSwitchControl(d, {
    scopeKey: "ops_confirm",
    checked: true,
    mini: true,
    ariaLabel: "Require 1-click confirmation before every Ops call",
    onChange: onOpsConfirmChange,
  });
  const opsConfirmRow = d.h(
    "label",
    "mcp-sub-row hidden",
    { data: { mcpScopeRow: "ops_confirm" } },
    d.h(
      "span",
      "mcp-scope-copy",
      d.h("span", "mcp-sub-title", "Require 1-click approval"),
      d.h("span", "mcp-scope-desc", "Confirm every Ops call in this tab before executing.")
    ),
    swOpsConfirm.track
  );
  const opsCard = d.h(
    "div",
    "mcp-scope-card is-ops",
    { data: { mcpScopeCard: "ops" } },
    d.h(
      "label",
      "mcp-scope-main",
      d.h(
        "span",
        "mcp-scope-copy",
        d.h(
          "span",
          "mcp-scope-head",
          d.h("span", "mcp-scope-title", "Ops"),
          d.h("span", "mcp-scope-pill is-amber", "Cluster")
        ),
        d.h("span", "mcp-scope-desc", "Blue/Green and A/B traffic, drain, Move Primary, and SAS invites.")
      ),
      swOps.track
    ),
    opsConfirmRow
  );

  // 4. Cluster Presence Option Row (opt-in reading highlight broadcast)
  const swShareReading = createSwitchControl(d, {
    scopeKey: "share_reading",
    ariaLabel: "Share agent reading highlights with same-pool peers",
    onChange: onShareReadingChange,
  });
  const shareReadingCard = d.h(
    "div",
    "mcp-scope-card is-option",
    { data: { mcpScopeCard: "share_reading" } },
    d.h(
      "label",
      "mcp-scope-main",
      d.h(
        "span",
        "mcp-scope-copy",
        d.h(
          "span",
          "mcp-scope-head",
          d.h("span", "mcp-scope-title", "Share reading highlights"),
          d.h("span", "mcp-scope-pill", "Presence")
        ),
        d.h("span", "mcp-scope-desc", "Show active read ranges to same-pool peers. Writes always sync.")
      ),
      swShareReading.track
    )
  );

  // 5. Compact Collapsible Security Boundaries Bar
  const guardDetails = d.h(
    "details",
    "mcp-guard-details",
    d.h(
      "summary",
      "mcp-guard-summary",
      createShieldSvg(doc),
      d.h("span", "mcp-guard-label", "Always blocked"),
      d.h("span", "mcp-guard-preview", "Vault, cluster keys, API keys, Delete Cluster"),
      createChevronSvg(doc)
    ),
    d.h(
      "div",
      "mcp-guard-body",
      d.h("div", "mcp-guard-chips", ...BLOCKED_SURFACES.map((label) => d.h("span", "mcp-guard-chip", label))),
      d.h(
        "p",
        "cc-note",
        "No MCP tools exist for these surfaces. Main site previews share origin and live cluster sync when connected; use Sandbox for untrusted repos."
      )
    )
  );

  // 6. Unified Session Footer (Duration segmented pills + Start CTA)
  const ttlSeg = d.segGroup("mp-seg mcp-ttl-seg", {
    ariaLabel: "MCP session duration",
    items: ttlOptions.map((o) => ({
      key: o.key,
      label: o.shortLabel || o.label,
      attrs: { title: o.label },
      onClick: (ev) => onSelectTtl(o.key, ev),
    })),
  });
  const ttlGroup = d.h("div", "mcp-ttl-group", d.h("span", "mcp-ttl-label", "Expires"), ttlSeg.el);
  const btnStart = d.btn("btn primary mcp-start-btn", "Start MCP Session", onStartSession);
  const sessionFooter = d.h("div", "mcp-session-footer", ttlGroup, btnStart);

  const scopeList = d.h("div", "mcp-scope-list", inspectCard, devCard, opsCard, shareReadingCard);
  const scopeBadge = d.h(
    "span",
    "cc-mono-pill phx-ephemeral-pill phx-tip",
    {
      tabIndex: 0,
      attrs: {
        "data-phx-tip": "Session only. Cleared when this tab reloads or closes. Never stored.",
        "aria-label": "This tab only. Session only, cleared on reload or close, never stored.",
      },
    },
    createTabScopeSvg(doc),
    d.h("span", "", "This tab only")
  );
  const panel = d.panel("Access Scopes", {
    right: scopeBadge,
    children: [trustBanner, scopeList, guardDetails, sessionFooter],
  });

  function update({ posture, effectiveScopes, requireOpsConfirm, shareReading, selectedTtlKey, relayState, relayOrigin }) {
    swReadUnsaved.input.checked = Boolean(effectiveScopes.readUnsavedBuffers);
    swReadUnsaved.input.disabled = !posture.canEnableInspect;
    readUnsavedRow.classList.toggle("is-disabled", !posture.canEnableInspect);
    readUnsavedRow.classList.toggle("is-on", Boolean(effectiveScopes.readUnsavedBuffers));

    const devOn = Boolean(effectiveScopes.dev);
    swDev.input.checked = devOn;
    swDev.input.disabled = !posture.canEnableDev;
    devCard.classList.toggle("is-on", devOn);
    devCard.classList.toggle("is-disabled", !posture.canEnableDev);
    show(devInlineNote, devOn);

    const opsOn = Boolean(effectiveScopes.ops);
    swOps.input.checked = opsOn;
    swOps.input.disabled = !posture.canEnableOps;
    opsCard.classList.toggle("is-on", opsOn);
    opsCard.classList.toggle("is-disabled", !posture.canEnableOps);

    swOpsConfirm.input.checked = Boolean(requireOpsConfirm);
    swOpsConfirm.input.disabled = !opsOn;
    show(opsConfirmRow, opsOn);
    opsConfirmRow.classList.toggle("is-on", Boolean(requireOpsConfirm));

    swShareReading.input.checked = Boolean(shareReading);
    shareReadingCard.classList.toggle("is-on", Boolean(shareReading));

    ttlSeg.setActive(selectedTtlKey);
    show(ttlGroup, !relayState.active);
    show(sessionFooter, !relayState.registered);
    btnStart.disabled = !relayOrigin || relayState.state === "connecting";
    btnStart.textContent = relayState.state === "connecting" ? "Connecting..." : "Start MCP Session";
  }

  return {
    panel,
    inputs: {
      readUnsaved: swReadUnsaved.input,
      dev: swDev.input,
      ops: swOps.input,
      opsConfirm: swOpsConfirm.input,
      shareReading: swShareReading.input,
    },
    update,
  };
}
