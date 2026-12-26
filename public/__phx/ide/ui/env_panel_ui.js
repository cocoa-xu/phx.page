// Safe DOM row, card, custom dropdown, and clipboard copy button builders for the Env Panel.
// Strictly uses createElement / createElementNS / textContent with zero raw HTML sinks.

import { copyTextWithFallback } from "../../shared/clipboard_download.js";
import {
  VALID_SLOTS,
  MAX_CUSTOM_ENV_VAL_LEN,
  maskEnvValue,
  isSensitiveEnvEntry,
  capitalizeSlot,
} from "./env_panel_parse.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const COPY_FEEDBACK_MS = 1400;

export function el(doc, tag, className = "", text = null) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

export function buildEnvIcon(doc, kind) {
  if (typeof doc.createElementNS !== "function") {
    return el(doc, "span", "env-icon-fallback", kind === "check" ? "OK" : "");
  }
  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "13");
  svg.setAttribute("height", "13");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const add = (tag, attrs) => {
    const n = doc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    svg.appendChild(n);
  };

  if (kind === "copy") {
    svg.setAttribute("class", "env-copy-ic");
    svg.setAttribute("stroke-width", "1.45");
    add("rect", { x: "5.5", y: "5.5", width: "8", height: "8", rx: "1.5" });
    add("path", { d: "M10.5 5.5V4a1.5 1.5 0 0 0-1.5-1.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" });
  } else if (kind === "check") {
    svg.setAttribute("class", "env-check-ic hidden");
    svg.setAttribute("stroke-width", "1.85");
    add("path", { d: "M3.25 8.5L6.5 11.75L12.75 4.75" });
  } else if (kind === "eye") {
    svg.setAttribute("class", "env-btn-ic");
    svg.setAttribute("stroke-width", "1.45");
    add("path", { d: "M1.75 8s2.25-4 6.25-4 6.25 4 6.25 4-2.25 4-6.25 4-6.25-4-6.25-4z" });
    add("circle", { cx: "8", cy: "8", r: "1.75" });
  } else if (kind === "eye-off") {
    svg.setAttribute("class", "env-btn-ic");
    svg.setAttribute("stroke-width", "1.45");
    add("path", { d: "M2.25 2.25l11.5 11.5" });
    add("path", { d: "M6.5 4.2A6.5 6.5 0 0 1 8 4c4 0 6.25 4 6.25 4a11.3 11.3 0 0 1-1.9 2.35" });
    add("path", { d: "M9.6 11.75A6.6 6.6 0 0 1 8 12c-4 0-6.25-4-6.25-4a11.5 11.5 0 0 1 2.75-2.9" });
  } else if (kind === "remove") {
    svg.setAttribute("class", "env-btn-ic");
    svg.setAttribute("stroke-width", "1.55");
    add("path", { d: "M4.5 4.5l7 7M11.5 4.5l-7 7" });
  }
  return svg;
}

export function clearChildren(node) {
  if (!node) return;
  while (node.firstChild) node.removeChild(node.firstChild);
}

function appendAll(parent, children) {
  for (const ch of children) parent.appendChild(ch);
  return parent;
}

export async function copyEnvText(text, doc = typeof document !== "undefined" ? document : null) {
  const value = String(text ?? "");
  const nav = typeof navigator !== "undefined" ? navigator : null;
  return copyTextWithFallback(value, { nav, doc });
}

export function createCopyIconButton({ doc, key, getRawValue, copyFeedbackTimers, isDestroyed }) {
  const btn = el(doc, "button", "env-icon-btn env-copy-btn");
  btn.type = "button";
  btn.title = "Copy value";
  btn.setAttribute("aria-label", `Copy value for ${key}`);
  const copyIc = buildEnvIcon(doc, "copy");
  const checkIc = buildEnvIcon(doc, "check");
  btn.appendChild(copyIc);
  btn.appendChild(checkIc);

  let resetTimer = null;
  btn.addEventListener("click", async () => {
    const raw = typeof getRawValue === "function" ? getRawValue() : getRawValue;
    if (raw === null || raw === undefined) return;
    const ok = await copyEnvText(raw, doc);
    if (!ok || isDestroyed()) return;
    if (resetTimer) {
      clearTimeout(resetTimer);
      copyFeedbackTimers.delete(resetTimer);
    }
    btn.classList.add("is-copied");
    copyIc.classList.add("hidden");
    checkIc.classList.remove("hidden");
    btn.title = "Copied";
    resetTimer = setTimeout(() => {
      copyFeedbackTimers.delete(resetTimer);
      resetTimer = null;
      if (isDestroyed()) return;
      btn.classList.remove("is-copied");
      copyIc.classList.remove("hidden");
      checkIc.classList.add("hidden");
      btn.title = "Copy value";
    }, COPY_FEEDBACK_MS);
    copyFeedbackTimers.add(resetTimer);
    resetTimer.unref?.();
  });
  return btn;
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
  createDropdown = null,
} = {}) {
  const clsParts = ["cc-dd-wrap", "env-dd-wrap"];
  if (compact) clsParts.push("is-compact");
  if (className) clsParts.push(className);
  const wrap = el(doc, "div", clsParts.join(" "));

  const useRealDropdown =
    typeof createDropdown === "function" &&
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
    labelEl.textContent = match ? match.shortLabel || match.label : currentValue || placeholder;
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

export function buildEnvPanelDom({
  doc,
  createDropdown,
  onSelectSlot,
  onDbTargetChange,
  onTogglePreviewReveal,
  getPreviewRawUrl,
  copyFeedbackTimers,
  isDestroyed,
}) {
  const root = el(doc, "div", "env-root");

  const effectiveSection = el(doc, "section", "env-section");
  const effectiveHead = el(doc, "div", "env-section-head");
  const effectiveSlotPill = el(doc, "span", "env-pill is-local", "Local");
  const effectiveDbPill = el(doc, "span", "env-pill is-sqlite", "SQLite");
  const effectiveStalePill = el(doc, "span", "env-pill is-stale hidden", "Stale");
  const effectivePills = appendAll(el(doc, "div", "env-section-pills"), [
    effectiveSlotPill, effectiveDbPill, effectiveStalePill,
  ]);
  appendAll(effectiveHead, [el(doc, "span", "env-section-title", "Effective (This Tab)"), effectivePills]);
  const effectiveTable = el(doc, "div", "env-table");
  appendAll(effectiveSection, [effectiveHead, effectiveTable]);

  const stagedSection = el(doc, "section", "env-section");
  const stagedHead = el(doc, "div", "env-section-head");
  const stagedEpochPill = el(doc, "span", "env-mono-pill hidden", "");
  appendAll(stagedHead, [el(doc, "span", "env-section-title", "Staged (Cluster Slots)"), stagedEpochPill]);

  const noticeEl = el(doc, "div", "env-notice hidden");
  noticeEl.setAttribute("role", "status");
  noticeEl.setAttribute("aria-live", "polite");

  const clusterEmptyCard = el(doc, "div", "env-cluster-empty hidden");
  const btnOpenCluster = el(doc, "button", "btn sm", "Open Cluster");
  btnOpenCluster.type = "button";
  const btnEmptySwitchPg = el(doc, "button", "btn sm hidden", "Switch to PostgreSQL");
  btnEmptySwitchPg.type = "button";
  appendAll(clusterEmptyCard, [
    el(doc, "span", "env-cluster-empty-text", "Staged per-slot environment variables activate when connected to a cluster."),
    appendAll(el(doc, "div", "env-cluster-empty-actions"), [btnOpenCluster, btnEmptySwitchPg]),
  ]);

  const clusterStagedWrap = el(doc, "div", "env-staged-wrap hidden");
  const slotTabBar = el(doc, "div", "mp-seg env-slot-tabs");
  slotTabBar.setAttribute("role", "tablist");
  slotTabBar.setAttribute("aria-label", "Cluster Slots");
  const slotTabRefs = new Map();
  for (const slotKey of VALID_SLOTS) {
    const btn = el(doc, "button", "mp-seg-btn env-slot-tab");
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.dataset.slot = slotKey;
    const labelSpan = el(doc, "span", "env-slot-tab-label", capitalizeSlot(slotKey));
    const countSpan = el(doc, "span", "env-slot-count", "0");
    const staleSpan = el(doc, "span", "env-badge is-stale hidden", "");
    appendAll(btn, [labelSpan, countSpan, staleSpan]);
    btn.addEventListener("click", () => onSelectSlot(slotKey));
    slotTabBar.appendChild(btn);
    slotTabRefs.set(slotKey, { btn, labelSpan, countSpan, staleSpan });
  }

  const dbTargetBlock = el(doc, "div", "env-sub-block env-db-target");
  const dbTargetDropdown = makeSelectWidget({
    doc,
    value: "",
    options: [{ value: "", label: "Auto (follow primary)", shortLabel: "Auto (follow primary)" }],
    placeholder: "Auto (follow primary)",
    ariaLabel: "Database target provider",
    className: "env-db-dd",
    onChange: onDbTargetChange,
    createDropdown,
  });
  const dbPreviewVal = el(doc, "span", "env-val", "");
  const dbPreviewBadge = el(doc, "span", "env-badge is-effective", "Effective");
  const btnPreviewReveal = el(doc, "button", "env-mini-btn", "Show");
  btnPreviewReveal.type = "button";
  btnPreviewReveal.setAttribute("aria-label", "Show DATABASE_URL");
  btnPreviewReveal.addEventListener("click", onTogglePreviewReveal);
  const btnPreviewCopy = createCopyIconButton({
    doc,
    key: "DATABASE_URL",
    getRawValue: getPreviewRawUrl,
    copyFeedbackTimers,
    isDestroyed,
  });
  appendAll(dbTargetBlock, [
    appendAll(el(doc, "div", "env-sub-head"), [el(doc, "span", "env-sub-label", "Database Target")]),
    appendAll(el(doc, "div", "env-db-target-row"), [dbTargetDropdown.el]),
    appendAll(el(doc, "div", "env-db-preview"), [
      el(doc, "span", "env-key", "DATABASE_URL"),
      dbPreviewVal,
      appendAll(el(doc, "div", "env-row-actions"), [dbPreviewBadge, btnPreviewReveal, btnPreviewCopy]),
    ]),
  ]);

  const customBlock = el(doc, "div", "env-sub-block env-custom-vars");
  const customCountHint = el(doc, "span", "env-muted", "0 of 16");
  const customVarsTable = el(doc, "div", "env-table env-custom-table");

  const keyInput = el(doc, "input", "ai-field-input env-input env-key-input");
  keyInput.type = "text";
  keyInput.maxLength = 64 + 1 + MAX_CUSTOM_ENV_VAL_LEN;
  keyInput.placeholder = "FEATURE_FLAG";
  keyInput.spellcheck = false;
  keyInput.autocomplete = "off";
  keyInput.setAttribute("aria-label", "Variable name");

  const valInput = el(doc, "input", "ai-field-input env-input env-val-input");
  valInput.type = "text";
  valInput.maxLength = MAX_CUSTOM_ENV_VAL_LEN;
  valInput.placeholder = "value";
  valInput.spellcheck = false;
  valInput.autocomplete = "off";
  valInput.setAttribute("aria-label", "Variable value");

  const btnAddVar = el(doc, "button", "btn sm", "Add");
  btnAddVar.type = "button";
  const formErrorEl = el(doc, "div", "env-form-error hidden");
  formErrorEl.setAttribute("role", "alert");

  const addFormWrap = appendAll(el(doc, "div", "env-add-wrap"), [
    appendAll(el(doc, "div", "env-add-form"), [keyInput, valInput, btnAddVar]),
    formErrorEl,
  ]);
  appendAll(customBlock, [
    appendAll(el(doc, "div", "env-sub-head"), [el(doc, "span", "env-sub-label", "Custom Variables"), customCountHint]),
    customVarsTable,
    addFormWrap,
  ]);

  const btnSaveStaged = el(doc, "button", "btn sm", "Save Staged");
  btnSaveStaged.type = "button";
  const btnApplySlot = el(doc, "button", "btn sm primary hidden", "Apply");
  btnApplySlot.type = "button";
  const actionRow = appendAll(el(doc, "div", "env-actions-row"), [btnSaveStaged, btnApplySlot]);

  const memberNoteEl = el(
    doc,
    "p",
    "env-member-note hidden",
    "Read-only member view. Stage and apply slot changes from the control tab."
  );
  const teachingText = el(doc, "span", "env-teaching-text", "");
  const btnTeachingSwitchPg = el(doc, "button", "btn sm hidden", "Switch to PostgreSQL");
  btnTeachingSwitchPg.type = "button";
  const teachingFooter = appendAll(el(doc, "div", "env-teaching-footer hidden"), [
    teachingText, btnTeachingSwitchPg,
  ]);

  appendAll(clusterStagedWrap, [slotTabBar, dbTargetBlock, customBlock, actionRow, memberNoteEl, teachingFooter]);
  appendAll(stagedSection, [stagedHead, noticeEl, clusterEmptyCard, clusterStagedWrap]);
  appendAll(root, [effectiveSection, stagedSection]);

  return {
    root, effectiveSlotPill, effectiveDbPill, effectiveStalePill, effectiveTable,
    stagedEpochPill, noticeEl, clusterEmptyCard, btnOpenCluster, btnEmptySwitchPg,
    clusterStagedWrap, slotTabRefs, dbTargetDropdown, dbPreviewVal, dbPreviewBadge,
    btnPreviewReveal, btnPreviewCopy, customCountHint, customVarsTable, addFormWrap,
    keyInput, valInput, btnAddVar, formErrorEl, actionRow, btnSaveStaged, btnApplySlot,
    memberNoteEl, teachingFooter, teachingText, btnTeachingSwitchPg,
  };
}

function buildMaskedEnvRow({
  doc,
  key,
  rawVal,
  badgeText,
  badgeClass,
  isRevealed,
  revealAriaLabel,
  onToggleReveal,
  copyFeedbackTimers,
  isDestroyed,
  extraAction = null,
}) {
  const sensitive = isSensitiveEnvEntry(key, rawVal);
  const displayVal = sensitive && !isRevealed ? maskEnvValue(key, rawVal) : rawVal;

  const row = el(doc, "div", "env-row");
  const keyEl = el(doc, "span", "env-key", key);
  keyEl.title = key;
  const valEl = el(doc, "span", `env-val${sensitive && !isRevealed ? " is-masked" : ""}`, displayVal);
  if (!sensitive || isRevealed) {
    valEl.title = rawVal;
  }

  const actions = el(doc, "div", "env-row-actions");
  actions.appendChild(el(doc, "span", `env-badge ${badgeClass}`, badgeText));

  if (sensitive) {
    const btnToggle = el(doc, "button", "env-mini-btn env-reveal-btn");
    btnToggle.type = "button";
    btnToggle.title = isRevealed ? "Hide value" : "Show value";
    btnToggle.setAttribute("aria-label", revealAriaLabel);
    btnToggle.appendChild(buildEnvIcon(doc, isRevealed ? "eye-off" : "eye"));
    btnToggle.appendChild(el(doc, "span", "env-btn-label", isRevealed ? "Hide" : "Show"));
    btnToggle.addEventListener("click", onToggleReveal);
    actions.appendChild(btnToggle);
  }

  actions.appendChild(
    createCopyIconButton({ doc, key, getRawValue: rawVal, copyFeedbackTimers, isDestroyed })
  );
  if (extraAction) actions.appendChild(extraAction);

  row.appendChild(keyEl);
  row.appendChild(valEl);
  row.appendChild(actions);
  return row;
}

export function renderEffectiveEnvRows({
  doc,
  tableEl,
  rows,
  revealedEffectiveKeys,
  onToggleReveal,
  copyFeedbackTimers,
  isDestroyed,
}) {
  clearChildren(tableEl);
  if (rows.length === 0) {
    tableEl.appendChild(el(doc, "div", "env-empty-row", "No active environment variables yet."));
    return;
  }
  for (const [key, rawVal] of rows) {
    const isRevealed = revealedEffectiveKeys.has(key);
    tableEl.appendChild(
      buildMaskedEnvRow({
        doc,
        key,
        rawVal,
        badgeText: "Live",
        badgeClass: "is-live",
        isRevealed,
        revealAriaLabel: `${isRevealed ? "Hide" : "Show"} ${key}`,
        onToggleReveal: () => onToggleReveal(key),
        copyFeedbackTimers,
        isDestroyed,
      })
    );
  }
}

export function renderCustomVarRows({
  doc,
  tableEl,
  slot,
  entries,
  isController,
  revealedStagedKeys,
  onToggleReveal,
  onRemoveVar,
  copyFeedbackTimers,
  isDestroyed,
}) {
  clearChildren(tableEl);
  if (entries.length === 0) {
    tableEl.appendChild(
      el(doc, "div", "env-empty-row", `No custom variables staged for ${capitalizeSlot(slot)}.`)
    );
    return;
  }
  for (const item of entries) {
    const revKey = `${slot}:${item.key}`;
    const isRevealed = revealedStagedKeys.has(revKey);
    let removeBtn = null;
    if (isController) {
      removeBtn = el(doc, "button", "env-mini-btn env-remove-btn danger");
      removeBtn.type = "button";
      removeBtn.title = `Remove ${item.key}`;
      removeBtn.setAttribute("aria-label", `Remove ${item.key}`);
      removeBtn.appendChild(buildEnvIcon(doc, "remove"));
      removeBtn.appendChild(el(doc, "span", "env-btn-label", "Remove"));
      removeBtn.addEventListener("click", () => onRemoveVar(slot, item.key));
    }
    tableEl.appendChild(
      buildMaskedEnvRow({
        doc,
        key: item.key,
        rawVal: item.val,
        badgeText: item.status,
        badgeClass: item.statusCls,
        isRevealed,
        revealAriaLabel: `${isRevealed ? "Hide" : "Show"} staged ${item.key}`,
        onToggleReveal: () => onToggleReveal(revKey),
        copyFeedbackTimers,
        isDestroyed,
        extraAction: removeBtn,
      })
    );
  }
}

export function applyDbPreviewDom(dom, preview, revealPreviewUrl) {
  dom.dbPreviewVal.textContent = preview.previewDisplay;
  dom.dbPreviewVal.classList.toggle("is-masked", preview.previewCanToggle && !revealPreviewUrl);
  dom.dbPreviewVal.title =
    !preview.previewCanToggle || revealPreviewUrl
      ? preview.rawPreviewUrl || preview.previewDisplay
      : "";
  dom.btnPreviewReveal.classList.toggle("hidden", !preview.previewCanToggle);
  dom.btnPreviewReveal.textContent = revealPreviewUrl ? "Hide" : "Show";
  dom.btnPreviewReveal.setAttribute("aria-label", revealPreviewUrl ? "Hide DATABASE_URL" : "Show DATABASE_URL");
  dom.btnPreviewCopy.classList.toggle("hidden", !preview.rawPreviewUrl);
  dom.btnPreviewCopy.disabled = !preview.rawPreviewUrl;
  dom.dbPreviewBadge.className = `env-badge ${preview.dbStatusCls}`;
  dom.dbPreviewBadge.textContent = preview.dbStatusText;
}

export function applyTeachingFooterDom(dom, footer) {
  dom.teachingFooter.classList.toggle("hidden", footer.hidden);
  dom.teachingText.textContent = footer.text;
  dom.btnTeachingSwitchPg.classList.toggle("hidden", !footer.showSwitch);
  dom.btnTeachingSwitchPg.disabled = footer.switchDisabled;
  dom.btnTeachingSwitchPg.textContent = footer.switchLabel;
}
