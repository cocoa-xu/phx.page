// Shared Cluster Console DOM helpers, QR SVG wrapper, traffic status calculation,
// and custom dropdown builders (zero native selects, zero DOM XSS sinks).

import { renderQrSvg } from "../../qr_svg.js";
import { createDropdown, closeAllDropdowns } from "../../ui_dropdown.js";
import { copyTextWithFallback, triggerBlobDownload } from "../shared/clipboard_download.js";
import { DEFAULT_PG_MAJOR, SUPPORTED_PG_MAJORS } from "./core/db_charter.js";
import { getEffectiveNodeVariant } from "./core/route_selector.js";

export { closeAllDropdowns };

export function resolveDisplayPgMajor(val, fallback = DEFAULT_PG_MAJOR) {
  return Number.isInteger(val) && SUPPORTED_PG_MAJORS.includes(val) ? val : fallback;
}

export const MIN_NEW_VAULT_PASSPHRASE_LENGTH = 10;
export const MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH = 4;

export const INVITE_ROLE_OPTIONS = Object.freeze([
  { value: "control", label: "Web Node", sub: "Full equal peer serving live app traffic" },
  { value: "worker", label: "Worker Node", sub: "Background compute member" },
  { value: "db", label: "Database Node", sub: "Dedicated PostgreSQL host" },
]);

export const SIGN_CSR_ROLE_OPTIONS = Object.freeze([
  { value: "web", label: "Assign Web Node" },
  { value: "worker", label: "Assign Worker Node" },
  { value: "db", label: "Assign Database Node" },
  { value: "control", label: "Assign Admin Web Node" },
]);

export const DEPLOYMENT_SLOT_OPTIONS = Object.freeze([
  { value: "blue", label: "Blue", shortLabel: "Blue" },
  { value: "green", label: "Green", shortLabel: "Green" },
  { value: "canary", label: "Canary", shortLabel: "Canary" },
]);

export function sanitizeBackupFileSlug(name, fallbackId = "") {
  const raw = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return raw || (fallbackId ? `cluster-${fallbackId.slice(0, 8)}` : "cluster");
}

export function el(doc, tag, className = "", text = null) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

export function clearChildren(node) {
  if (!node) return;
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function formatExpiryDate(ms) {
  if (!Number.isSafeInteger(ms) || ms <= 0) return "Unknown";
  try {
    return new Date(ms).toISOString().slice(0, 10);
  } catch {
    return "Unknown";
  }
}

export function formatCountdown(expiresAtMs) {
  const diffSec = Math.max(0, Math.ceil((expiresAtMs - Date.now()) / 1000));
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${mins}m ${String(secs).padStart(2, "0")}s`;
}

export function capitalizeWord(word) {
  const s = String(word || "");
  return s ? s[0].toUpperCase() + s.slice(1) : "";
}

export async function copyText(text, fallbackInput = null) {
  return copyTextWithFallback(text, { fallbackInput });
}

export function triggerJsonDownload(filename, jsonText) {
  return triggerBlobDownload(jsonText, filename, { mimeType: "application/json" });
}

export function renderClusterQrSvg(
  text,
  {
    size = 184,
    fg = "#09090b",
    bg = "#ffffff",
    quietZone = 4,
    doc = typeof document !== "undefined" ? document : null,
    ariaLabel = "Cluster QR code",
  } = {}
) {
  if (!doc || typeof doc.createElementNS !== "function") {
    return null;
  }
  const svg = renderQrSvg(text, { size, fg, bg, quietZone, doc });
  if (svg && ariaLabel) {
    svg.setAttribute("aria-label", ariaLabel);
  }
  return svg;
}

export function roleDisplayLabel(role) {
  if (role === "worker") return "Worker";
  if (role === "db") return "Database";
  return "Web node";
}

export function rolePlaceholderLabel(role) {
  if (role === "worker") return "worker-1";
  if (role === "db") return "db-1";
  return "node-2";
}

export function syncStatusCssClass(status) {
  if (status === "Live") return "is-live";
  if (status === "Synced") return "is-synced";
  if (status === "Staged") return "is-staged";
  if (status === "Stale") return "is-stale";
  if (status === "Syncing...") return "is-syncing";
  if (status === "Error") return "is-error";
  return "is-syncing";
}

export function formatCodeSyncTooltip(tagState, relStatus) {
  const parts = [];
  if (tagState && Number.isSafeInteger(tagState.codeEpoch)) {
    const shortHash =
      typeof tagState.codeHash === "string" && tagState.codeHash.length >= 8
        ? tagState.codeHash.slice(0, 8)
        : "";
    parts.push(shortHash ? `rev ${tagState.codeEpoch} (${shortHash})` : `rev ${tagState.codeEpoch}`);
    if (tagState.lastRebaseFromTag) {
      parts.push(`from ${tagState.lastRebaseFromTag}`);
    }
  }
  if (
    relStatus?.status === "Syncing..." &&
    Number.isFinite(relStatus.done) &&
    Number.isFinite(relStatus.total)
  ) {
    parts.push(`${relStatus.done}/${relStatus.total} nodes`);
  }
  if (relStatus?.status === "Error" && relStatus.reason) {
    parts.push(`reason ${relStatus.reason}`);
  }
  return parts.join(" ");
}

export function createCodeSyncPill(doc, relStatus, tagState) {
  if (!relStatus || !relStatus.status) return null;
  const pill = el(
    doc,
    "span",
    `cc-sync-pill ${syncStatusCssClass(relStatus.status)}`,
    relStatus.label || relStatus.status
  );
  const tip = formatCodeSyncTooltip(tagState, relStatus);
  if (tip) pill.title = tip;
  return pill;
}

export function stableTagCodeStateForFp(codeMap) {
  const out = {};
  for (const [tag, st] of Object.entries(codeMap || {})) {
    if (!st) continue;
    out[tag] = {
      rebaseEpoch: st.rebaseEpoch || 0,
      codeEpoch: st.codeEpoch || 0,
      codeHash: st.codeHash || "",
      baseCodeHash: st.baseCodeHash || "",
      lastRebaseFromTag: st.lastRebaseFromTag || "",
    };
  }
  return out;
}

export function stableTagReleaseStatusForFp(relMap) {
  const out = {};
  for (const [tag, st] of Object.entries(relMap || {})) {
    if (!st) continue;
    out[tag] = {
      status: st.status || "",
      reason: st.reason || "",
      actionKind: st.action?.kind || "",
      sourceTag: st.action?.sourceTag || "",
    };
  }
  return out;
}

export function isHealthyOnlineWebNode(n) {
  if (!n || typeof n !== "object") return false;
  if (n.offlineLocal || n.healthy === false || n.draining) return false;
  if (n.serveWeb === false) return false;
  const r = n.role || "web";
  return r === "web" || r === "control";
}

export function compareNaturalLabels(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  return sa.localeCompare(sb, undefined, { numeric: true, sensitivity: "base" });
}

export function resolveNodeGroupMeta(node, policy) {
  const role = node?.role || "web";
  if (role === "worker") {
    return { key: "role:worker", title: "Workers", order: 10, tone: "muted" };
  }
  if (role === "db") {
    return { key: "role:db", title: "Database", order: 11, tone: "muted" };
  }
  const slot = getEffectiveNodeVariant(node, policy) || "blue";
  const pol = policy?.payload || policy || {};
  const mode = pol.mode || "blue-green";
  const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
  const standbySlot = activeSlot === "green" ? "blue" : "green";
  if (mode === "blue-green") {
    if (slot === activeSlot) {
      return {
        key: `pool:${slot}`,
        title: `${capitalizeWord(slot)} (Live)`,
        order: 0,
        tone: slot,
      };
    }
    if (slot === standbySlot) {
      return {
        key: `pool:${slot}`,
        title: `${capitalizeWord(slot)} (Standby)`,
        order: 1,
        tone: slot,
      };
    }
  } else if (mode === "ab-weighted") {
    const w = Number(pol.weights?.[slot]) || 0;
    const baseOrder = slot === "blue" ? 0 : slot === "green" ? 1 : slot === "canary" ? 2 : 3;
    return {
      key: `pool:${slot}`,
      title: w > 0 ? `${capitalizeWord(slot)} (${w}%)` : `${capitalizeWord(slot)} (Standby)`,
      order: w > 0 ? baseOrder : 4 + baseOrder,
      tone: slot,
    };
  }
  const fallbackOrder = slot === "blue" ? 0 : slot === "green" ? 1 : slot === "canary" ? 2 : 3;
  return {
    key: `pool:${slot}`,
    title: capitalizeWord(slot),
    order: fallbackOrder,
    tone: slot,
  };
}

export function sortNodesForDisplay(nodes, policy) {
  const list = Array.isArray(nodes) ? nodes.slice() : [];
  list.sort((a, b) => {
    const ga = resolveNodeGroupMeta(a, policy);
    const gb = resolveNodeGroupMeta(b, policy);
    if (ga.order !== gb.order) return ga.order - gb.order;
    if (ga.key !== gb.key) return ga.key < gb.key ? -1 : 1;
    const labelCmp = compareNaturalLabels(a?.label || a?.nodeId || "", b?.label || b?.nodeId || "");
    if (labelCmp !== 0) return labelCmp;
    const ida = String(a?.nodeId || "");
    const idb = String(b?.nodeId || "");
    return ida < idb ? -1 : ida > idb ? 1 : 0;
  });
  return list;
}

export function getDisplayNodes(state, active) {
  const live = Array.isArray(state?.nodes) ? state.nodes : [];
  if (live.length > 0) return sortNodesForDisplay(live, state?.routingPolicy);
  if (!active) return [];
  return [
    {
      nodeId: active.nodeId,
      label: active.label,
      role: active.role,
      variant: active.variant,
      viewerCount: state?.localViewerCount || 0,
      expiresAt: active.certExpiresAt,
      draining: state?.draining,
      offlineLocal: true,
    },
  ];
}

export function getNodeTrafficStatus(node, policy, allWebNodes = null) {
  if (node?.offlineLocal) {
    return { state: "standby", label: "Offline", percent: 0, isFallback: false };
  }
  if (node?.serveWeb === false) {
    return { state: "standby", label: "Not serving", percent: 0, isFallback: false };
  }
  if (node?.draining) {
    return { state: "draining", label: "Draining", percent: 0, isFallback: false };
  }
  if (node?.healthy === false) {
    return { state: "standby", label: "Unhealthy", percent: 0, isFallback: false };
  }
  const pol = policy?.payload || policy || { mode: "blue-green", activeVariant: "blue" };
  const mode = pol.mode || "blue-green";
  const healthyPool = Array.isArray(allWebNodes)
    ? allWebNodes.filter((n) => isHealthyOnlineWebNode(n))
    : null;
  const nodeIsHealthy = isHealthyOnlineWebNode(node);

  if (mode === "manual-pin") {
    const pinned = Boolean(pol.pinnedNodeId && pol.pinnedNodeId === node?.nodeId);
    if (pinned) {
      return { state: "accepting", label: "Accepting traffic", percent: 100, isFallback: false };
    }
    if (healthyPool && nodeIsHealthy) {
      const pinnedHealthy = Boolean(
        pol.pinnedNodeId && healthyPool.some((n) => n.nodeId === pol.pinnedNodeId)
      );
      if (!pinnedHealthy) {
        return {
          state: "fallback",
          label: "Accepting traffic (fallback)",
          percent: 100,
          isFallback: true,
        };
      }
    }
    return { state: "standby", label: "Standby", percent: 0, isFallback: false };
  }

  const slot = getEffectiveNodeVariant(node, policy);

  if (mode === "ab-weighted") {
    const weights = pol.weights && typeof pol.weights === "object" ? pol.weights : {};
    const weight = Number(weights[slot]) || 0;
    if (healthyPool) {
      let totalHealthyWeight = 0;
      for (const n of healthyPool) {
        const s = getEffectiveNodeVariant(n, policy);
        const w = Number(weights[s]) || 0;
        if (w > 0) totalHealthyWeight += w;
      }
      if (totalHealthyWeight === 0) {
        if (nodeIsHealthy) {
          return {
            state: "fallback",
            label: "Accepting traffic (fallback)",
            percent: 100,
            isFallback: true,
          };
        }
        return { state: "standby", label: "Standby", percent: 0, isFallback: false };
      }
    }
    return weight > 0
      ? { state: "accepting", label: `Accepting ${weight}%`, percent: weight, isFallback: false }
      : { state: "standby", label: "Standby", percent: 0, isFallback: false };
  }

  const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
  if (slot === activeSlot) {
    return { state: "accepting", label: "Accepting traffic", percent: 100, isFallback: false };
  }
  if (healthyPool && nodeIsHealthy) {
    const hasActiveHealthy = healthyPool.some(
      (n) => getEffectiveNodeVariant(n, policy) === activeSlot
    );
    if (!hasActiveHealthy) {
      const otherSlot = activeSlot === "blue" ? "green" : "blue";
      const hasOtherHealthy = healthyPool.some(
        (n) => getEffectiveNodeVariant(n, policy) === otherSlot
      );
      if (slot === otherSlot || !hasOtherHealthy) {
        return {
          state: "fallback",
          label: "Accepting traffic (fallback)",
          percent: 100,
          isFallback: true,
        };
      }
    }
  }
  return { state: "standby", label: "Standby", percent: 0, isFallback: false };
}

export function makeSelectWidget({
  doc,
  value = "",
  options = [],
  placeholder = "Select",
  ariaLabel = "",
  compact = false,
  align = "left",
  className = "",
  onChange = () => {},
} = {}) {
  const clsParts = ["cc-dd-wrap"];
  if (compact) clsParts.push("is-compact");
  if (className) clsParts.push(className);
  const wrap = el(doc, "div", clsParts.join(" "));

  const useRealDropdown =
    typeof globalThis.document !== "undefined" &&
    doc === globalThis.document &&
    typeof wrap.replaceChildren === "function";

  if (useRealDropdown) {
    const dd = createDropdown(wrap, {
      options,
      value,
      placeholder,
      align,
      onChange: (nextVal, opt) => onChange(nextVal, opt),
    });
    if (ariaLabel) {
      dd.trigger.setAttribute("aria-label", ariaLabel);
    }
    return {
      el: wrap,
      trigger: dd.trigger,
      menu: dd.menu,
      getValue: () => dd.getValue(),
      setValue: (v, silent = true) => dd.setValue(v, silent),
      setOptions: (nextOpts, nextVal) => dd.setOptions(nextOpts, nextVal),
      setDisabled(dis) {
        const d = Boolean(dis);
        dd.trigger.disabled = d;
        wrap.classList.toggle("is-disabled", d);
        if (d) dd.close();
      },
      close: () => dd.close(),
      destroy: () => dd.destroy(),
    };
  }

  let currentValue = value;
  let currentOptions = Array.isArray(options) ? options.slice() : [];
  let isDisabled = false;

  const trigger = el(doc, "button", "cdd-trigger");
  trigger.type = "button";
  trigger.setAttribute("aria-haspopup", "menu");
  trigger.setAttribute("aria-expanded", "false");
  if (ariaLabel) trigger.setAttribute("aria-label", ariaLabel);
  const labelEl = el(doc, "span", "cdd-label", "");
  trigger.appendChild(labelEl);

  const menu = el(doc, "div", "cdd-menu hidden");
  menu.setAttribute("role", "menu");
  wrap.appendChild(trigger);
  wrap.appendChild(menu);

  function renderLabel() {
    const match = currentOptions.find((o) => o && !o.divider && o.value === currentValue);
    labelEl.textContent = match ? (match.shortLabel || match.label) : (currentValue || placeholder);
  }

  function renderMenu() {
    clearChildren(menu);
    for (const opt of currentOptions) {
      if (!opt || opt.divider) continue;
      const item = el(doc, "button", `cdd-item${opt.value === currentValue ? " selected" : ""}`, opt.label);
      item.type = "button";
      item.setAttribute("role", "menuitem");
      item.dataset.value = String(opt.value ?? "");
      item.addEventListener("click", () => {
        if (isDisabled) return;
        const changed = currentValue !== opt.value;
        currentValue = opt.value;
        renderLabel();
        renderMenu();
        menu.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
        if (changed) onChange(currentValue, opt);
      });
      menu.appendChild(item);
    }
  }

  trigger.addEventListener("click", () => {
    if (isDisabled) return;
    const opening = menu.classList.contains("hidden");
    menu.classList.toggle("hidden", !opening);
    trigger.setAttribute("aria-expanded", opening ? "true" : "false");
  });

  renderLabel();
  renderMenu();

  return {
    el: wrap,
    trigger,
    menu,
    getValue: () => currentValue,
    setValue(v, silent = true) {
      const changed = currentValue !== v;
      currentValue = v;
      renderLabel();
      renderMenu();
      if (!silent && changed) onChange(currentValue);
    },
    setOptions(nextOpts, nextVal) {
      currentOptions = Array.isArray(nextOpts) ? nextOpts.slice() : [];
      if (nextVal !== undefined) currentValue = nextVal;
      renderLabel();
      renderMenu();
    },
    setDisabled(dis) {
      isDisabled = Boolean(dis);
      trigger.disabled = isDisabled;
      wrap.classList.toggle("is-disabled", isDisabled);
      if (isDisabled) {
        menu.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
      }
    },
    close() {
      menu.classList.add("hidden");
      trigger.setAttribute("aria-expanded", "false");
    },
    destroy() {
      menu.classList.add("hidden");
    },
  };
}

export function createSlotWidgetForNode({
  doc,
  node,
  effectiveSlot,
  inFlightActions,
  manager,
  runExclusive,
  setNotice,
}) {
  const slotVal = ["blue", "green", "canary"].includes(effectiveSlot) ? effectiveSlot : "blue";
  const slotWidget = makeSelectWidget({
    doc,
    value: slotVal,
    options: DEPLOYMENT_SLOT_OPTIONS,
    ariaLabel: `Deployment slot for ${node.label || node.nodeId}`,
    compact: true,
    align: "right",
    className: `cc-node-slot-dd is-${slotVal}`,
    onChange: (nextSlot) => {
      setNotice("");
      void runExclusive(`slot:${node.nodeId}`, async () => {
        try {
          await manager.assignNodeSlot(node.nodeId, nextSlot);
          setNotice(`Assigned ${node.label || node.nodeId} to ${capitalizeWord(nextSlot)} slot`);
        } catch (err) {
          setNotice(err?.message || "Failed to update node slot", true);
        }
      });
    },
  });
  slotWidget.setDisabled(inFlightActions.has(`slot:${node.nodeId}`));
  return slotWidget;
}
