// Shared Cluster Console DOM/action primitives and inline Create Cluster /
// empty-state onboarding forms (zero native selects, zero DOM XSS sinks).

import { el, clearChildren, copyText, renderClusterQrSvg, getDisplayNodes } from "./ui_helpers.js";

export const isWebRole = (role) => (role || "web") === "web" || role === "control";
export const webNodesOf = (state) => getDisplayNodes(state, state.activeCluster).filter((n) => n?.nodeId && isWebRole(n.role));
export const getSlotPair = (pol) => (pol?.activeVariant === "green" ? ["green", "blue"] : ["blue", "green"]);
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const sumViewers = (nodes) => nodes.reduce((s, n) => s + (Number.isFinite(n.viewerCount) ? n.viewerCount : 0), 0);
export const show = (node, visible) => { node.classList.toggle("hidden", !visible); };

export function setActiveAttr(node, isActive, cls = "active", attr = "aria-checked") {
  node.classList.toggle(cls, isActive);
  node.setAttribute(attr, isActive ? "true" : "false");
}

export function makeAct(runExclusive, setNotice) {
  return (key, fn, ok = null, err = "Action failed", onError = null) => {
    setNotice("");
    return Promise.resolve(
      runExclusive(key, async () => {
        try {
          const res = await fn();
          const msg = typeof ok === "function" ? ok(res) : ok;
          if (msg) setNotice(msg);
        } catch (e) {
          onError?.(e);
          setNotice(e?.message || err, true);
        }
      })
    );
  };
}

export function renderQrInto(doc, box, text, size, ariaLabel) {
  clearChildren(box);
  try {
    const svg = renderClusterQrSvg(text, { size, doc, ariaLabel });
    if (svg) box.appendChild(svg);
  } catch {}
}

export function createDom(doc) {
  const append = (parent, ...children) => {
    for (const c of children) {
      if (Array.isArray(c)) append(parent, ...c);
      else if (c) parent.appendChild(c);
    }
    return parent;
  };

  const h = (tag, cls = "", propsOrChild = null, ...children) => {
    const isText = typeof propsOrChild === "string" || typeof propsOrChild === "number";
    const node = el(doc, tag, cls, isText ? String(propsOrChild) : null);
    if (propsOrChild && !isText) {
      if ("tagName" in propsOrChild || Array.isArray(propsOrChild)) append(node, propsOrChild);
      else {
        const { text, attrs, data, style, on, ...props } = propsOrChild;
        if (text !== undefined && text !== null) node.textContent = String(text);
        if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
        if (data) Object.assign(node.dataset, data);
        if (style) Object.assign(node.style, style);
        if (on) for (const [ev, fn] of Object.entries(on)) node.addEventListener(ev, fn);
        Object.assign(node, props);
      }
    }
    return append(node, ...children);
  };

  const btn = (cls, label, onClick = null, opts = null) =>
    h("button", cls, {
      type: "button",
      ...(label !== null && label !== undefined ? { text: label } : {}),
      ...(opts || {}),
      on: { ...(opts?.on || {}), ...(onClick ? { click: onClick } : {}) },
    });

  const input = (cls, type, placeholder, opts = null) =>
    h("input", cls, { type, ...(placeholder ? { placeholder } : {}), ...(opts || {}) });

  const textarea = (cls, placeholder, opts = null) =>
    h("textarea", cls, { rows: 3, ...(placeholder ? { placeholder } : {}), ...(opts || {}) });

  const panel = (title, { cls = "cc-panel", right = null, children = [] } = {}) =>
    h("section", cls, h("div", "cc-panel-head", h("span", "cc-panel-title", title), right), ...children);

  const emptyCard = (title, desc, ...children) =>
    h("section", "cc-empty-card hidden", h("h4", "cc-empty-title", title), h("p", "cc-empty-desc", desc), ...children);

  const copyBtn = (cls, label, getText, { fallbackInput = null, copiedLabel = null, setNotice = null, noticeOk = "" } = {}) => {
    const b = btn(cls, label, async () => {
      const text = getText();
      if (!text) return;
      const ok = await copyText(text, fallbackInput);
      if (copiedLabel) {
        b.textContent = ok ? copiedLabel : label;
        setTimeout(() => { b.textContent = label; }, 1800);
      } else if (ok && noticeOk && setNotice) setNotice(noticeOk);
    });
    return b;
  };

  const readonlyUrlInput = (ariaLabel) => {
    const inp = input("ai-field-input p2p-url-input", "text", "", {
      readOnly: true,
      spellcheck: false,
      attrs: { "aria-label": ariaLabel },
    });
    inp.addEventListener("click", () => { if (inp.value) inp.select(); });
    return inp;
  };

  const segGroup = (cls, { role = "radiogroup", itemRole = null, ariaLabel, items }) => {
    const buttons = new Map();
    const wrap = h("div", cls, { attrs: { role, "aria-label": ariaLabel } });
    for (const item of items) {
      const b = btn(item.cls || "mp-seg-btn", item.label, item.onClick, {
        attrs: itemRole ? { role: itemRole, ...(item.attrs || {}) } : item.attrs,
        data: item.data,
        style: item.style,
      });
      buttons.set(item.key, b);
      wrap.appendChild(b);
    }
    const setActive = (activeKey, activeCls = "active", attr = "aria-checked") => {
      for (const [k, b] of buttons.entries()) setActiveAttr(b, k === activeKey, activeCls, attr);
    };
    return { el: wrap, buttons, setActive };
  };

  return { doc, append, h, btn, input, textarea, panel, emptyCard, copyBtn, readonlyUrlInput, segGroup };
}

export function createTrafficPill(d, trafficSt) {
  return d.h(
    "span",
    `cc-traffic-pill is-${trafficSt.state}`,
    d.h("span", "cc-traffic-dot", { attrs: { "aria-hidden": "true" } }),
    d.h("span", "", trafficSt.label)
  );
}

export function createRetrySyncBtn(d, { cls, slot, inFlightActions, manager, act }) {
  return d.btn(
    `${cls} cc-sync-retry-btn`,
    "Retry Sync",
    () => act(`code-sync-retry:${slot}`, () => manager.retryTagCodeSync(), `Retrying code sync for ${slot}`, "Failed to retry code sync"),
    { disabled: inFlightActions.has(`code-sync-retry:${slot}`) }
  );
}

export function createChevronSvg(doc) {
  if (doc && typeof doc.createElementNS === "function") {
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("class", "cc-chevron-icon");
    svg.setAttribute("width", "14");
    svg.setAttribute("height", "14");
    svg.setAttribute("viewBox", "0 0 14 14");
    svg.setAttribute("fill", "none");
    svg.setAttribute("aria-hidden", "true");
    const path = doc.createElementNS(ns, "path");
    path.setAttribute("d", "M5 3.25L9.25 7L5 10.75");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "1.75");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    return svg;
  }
  return el(doc, "span", "cc-chevron-icon", ">");
}

export function createRecoveryKeyField(d, { placeholder, autocomplete, generateKey, copyNotice, setNotice, trailingEl = null, genLabel = "Generate recovery key", onEnter = null }) {
  const input = d.input("ai-field-input", "password", placeholder, {
    autocomplete,
    ...(onEnter ? { on: { keydown: (ev) => { if (ev.key === "Enter") { ev.preventDefault?.(); onEnter(); } } } } : {}),
  });
  const code = d.h("code", "cc-recovery-code", "");
  const box = d.h(
    "div",
    "cc-recovery-box hidden",
    code,
    d.copyBtn("mp-link-btn", "Copy", () => code.textContent, { setNotice, noticeOk: copyNotice })
  );
  const genBtn = d.btn("btn", genLabel, () => {
    const key = generateKey();
    input.value = key;
    code.textContent = key;
    show(box, true);
  });
  const row = d.h("div", "cc-form-row", input, genBtn, trailingEl);
  return {
    row,
    input,
    genBtn,
    box,
    code,
    clear() { input.value = ""; code.textContent = ""; show(box, false); },
  };
}

export function createOnboardingForms({
  doc, manager, inFlightActions, runExclusive, setNotice,
  onCancelCreate, onCreatedCluster, onOpenKeysUnlock, onOpenKeysBackup,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);

  const handleCreate = (nameInput, labelInput) =>
    act("create-cluster", async () => {
      const rec = await manager.createCluster({
        name: nameInput.value.trim() || "My Cluster",
        label: labelInput.value.trim() || "node-1",
      });
      nameInput.value = "";
      labelInput.value = "";
      onCreatedCluster?.();
      try {
        await manager.connectCluster(rec.clusterId, { serveWeb: true });
        return `Created and connected ${rec.name}`;
      } catch {
        return `Created ${rec.name}. Click Connect when signaling is available.`;
      }
    }, (msg) => msg, "Failed to create cluster");

  const makeClusterInputs = () => {
    const nameInput = d.input("ai-field-input", "text", "My Cluster", { maxLength: 64, value: "", attrs: { "aria-label": "Cluster name" } });
    const labelInput = d.input("ai-field-input", "text", "node-1", { maxLength: 64, value: "", attrs: { "aria-label": "Optional node name" } });
    return { grid: d.h("div", "cc-form-grid is-two", nameInput, labelInput), nameInput, labelInput };
  };

  // Inline Create & Connect Form (Triggered by "+ New")
  const createFields = makeClusterInputs();
  const btnCreateSubmit = d.btn("btn primary", "Create & Connect", () => handleCreate(createFields.nameInput, createFields.labelInput));
  const createSection = d.panel("Create New Cluster", {
    cls: "cc-panel hidden",
    children: [
      createFields.grid,
      d.h("div", "cc-inline-actions", d.btn("btn", "Cancel", () => onCancelCreate?.()), btnCreateSubmit),
    ],
  });

  // Empty Onboarding State (Shown on Nodes / Traffic when no clusters exist)
  const btnEmptyUnlock = d.btn("btn sm primary", "Unlock Saved Clusters", () => onOpenKeysUnlock?.());
  const emptyLockedHint = d.h(
    "div",
    "cc-empty-locked hidden",
    d.h("span", "cc-vault-pill is-locked", "Saved encrypted clusters are locked in this browser."),
    btnEmptyUnlock
  );
  const emptyFields = makeClusterInputs();
  const btnEmptyCreate = d.btn("btn primary", "Create & Connect", () => handleCreate(emptyFields.nameInput, emptyFields.labelInput));
  const emptySection = d.emptyCard(
    "Create a Multi-Tab Cluster",
    "Run your Phoenix app across multiple browser tabs with a permanent share link, Blue/Green deployments, and A/B traffic routing.",
    emptyLockedHint,
    emptyFields.grid,
    d.h("div", "cc-inline-actions", btnEmptyCreate, d.btn("btn", "Import Backup", () => onOpenKeysBackup?.()))
  );

  return {
    createSection,
    emptySection,
    render({ showCreateForm, showEmpty, isVaultLocked, tainted }) {
      const busy = inFlightActions.has("create-cluster");
      show(emptyLockedHint, isVaultLocked);
      btnEmptyUnlock.disabled = tainted;
      show(createSection, showCreateForm);
      btnCreateSubmit.disabled = busy;
      btnEmptyCreate.disabled = busy;
      show(emptySection, showEmpty);
    },
    focusCreateName: () => createFields.nameInput.focus(),
  };
}
