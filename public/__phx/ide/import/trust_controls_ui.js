// Trust policy control UI helpers, copy constants, sandbox origin URL builders,
// and repo import confirmation summary formatter. Zero top-level DOM/storage I/O.

import { getOriginHostLabel } from "../core/runtime_env.js";

export const TRUST_SANDBOX_DEFAULT_DESC =
  "Opens in an isolated sandbox origin (sandbox.phx.page) with a temporary VM. Your saved projects, databases, API keys, and browser vault on phx.page cannot be accessed.";
export const TRUST_PROJECT_DEFAULT_DESC =
  "Runs directly on this origin (phx.page) where your workspace and browser storage live. Only trust code you wrote or audited.";
export const TRUST_PERMS_FOOTNOTE =
  "Trusted imports run directly on this origin. Only trust repositories you wrote or audited.";
export const TRUST_STORAGE_DEFAULT_HELP =
  "Mounts your persistent /data disk (saved projects, SQLite files, and PostgreSQL 17 databases).";
export const TRUST_STORAGE_LOCKED_HELP = "Reload this tab to leave isolated sandbox mode.";
export const TRUST_STORAGE_SANDBOX_ORIGIN_HELP = "Disabled in the isolated sandbox origin.";
export const TRUST_APIKEYS_DEFAULT_HELP = "Keep your in-memory AI provider keys active in this tab.";
export const TRUST_APIKEYS_LOCKED_HELP = "Reload this tab before entering or using AI API keys.";
export const TRUST_APIKEYS_SANDBOX_ORIGIN_HELP = "Disabled in the isolated sandbox origin.";
export const TRUST_VAULT_DEFAULT_HELP = "Allow unlocking your encrypted browser vault in this tab.";
export const TRUST_VAULT_LOCKED_HELP = "Reload this tab to unlock your vault.";
export const TRUST_VAULT_NEEDS_STORAGE_HELP =
  "Enable workspace storage above to allow browser vault access.";
export const TRUST_VAULT_SANDBOX_ORIGIN_HELP = "Disabled in the isolated sandbox origin.";

export function buildRepoImportSummaryLines(spec) {
  const lines = [
    `Provider ${spec.provider === "gitlab" ? "GitLab" : "GitHub"}`,
    `Repository ${spec.projectPath}`,
    `Ref ${spec.ref || "default branch (HEAD)"}`,
  ];
  if (spec.subdir) {
    lines.push(`Subdirectory ${spec.subdir}`);
  }
  lines.push(`Project ${spec.projectSlug}`);
  lines.push(`Source ${spec.canonicalUrl}`);
  return lines;
}

export function buildTrustControlsNodes(doc, prefix) {
  function makeEl(tag, className, text) {
    const node = doc.createElement(tag);
    if (className) {
      node.className = className;
      if (typeof node.setAttribute === "function") node.setAttribute("class", className);
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function makeModeCard({
    cardKind,
    selected,
    inputId,
    value,
    checked,
    expandedPanelId,
    title,
    pillText,
    descId,
    descText,
  }) {
    const card = makeEl("label", selected ? "trust-mode-card is-selected" : "trust-mode-card");
    card.setAttribute("data-trust-card", cardKind);

    const radio = makeEl("input", "trust-mode-radio");
    radio.id = inputId;
    radio.type = "radio";
    radio.name = `${prefix}-trust-mode`;
    radio.value = value;
    radio.setAttribute("id", inputId);
    radio.setAttribute("type", "radio");
    radio.setAttribute("name", `${prefix}-trust-mode`);
    radio.setAttribute("value", value);
    if (checked) {
      radio.checked = true;
      radio.setAttribute("checked", "");
    }
    if (expandedPanelId) {
      radio.setAttribute("aria-expanded", "false");
      radio.setAttribute("aria-controls", expandedPanelId);
    }

    const body = makeEl("span", "trust-mode-body");
    const head = makeEl("span", "trust-mode-head");
    head.appendChild(makeEl("span", "trust-mode-title", title));
    if (pillText) {
      head.appendChild(makeEl("span", "trust-rec-pill", pillText));
    }
    const desc = makeEl("span", "trust-mode-desc", descText);
    desc.id = descId;
    desc.setAttribute("id", descId);

    body.appendChild(head);
    body.appendChild(desc);
    card.appendChild(radio);
    card.appendChild(body);
    return card;
  }

  function makePermRow({ rowId, inputId, checked, title, helpId, helpText }) {
    const row = makeEl("div", "trust-perm-item");
    row.id = rowId;
    row.setAttribute("id", rowId);

    const checkbox = makeEl("input", "trust-perm-checkbox");
    checkbox.id = inputId;
    checkbox.type = "checkbox";
    checkbox.setAttribute("id", inputId);
    checkbox.setAttribute("type", "checkbox");
    if (checked) {
      checkbox.checked = true;
      checkbox.setAttribute("checked", "");
    }

    const label = makeEl("label", "trust-perm-copy");
    label.htmlFor = inputId;
    label.setAttribute("for", inputId);
    label.appendChild(makeEl("span", "trust-perm-title", title));
    const help = makeEl("span", "trust-perm-help", helpText);
    help.id = helpId;
    help.setAttribute("id", helpId);
    label.appendChild(help);

    row.appendChild(checkbox);
    row.appendChild(label);
    return row;
  }

  const permsPanelId = `${prefix}-trust-perms-panel`;
  const modeGroup = makeEl("div", "trust-mode-group");
  modeGroup.setAttribute("role", "radiogroup");
  modeGroup.setAttribute("aria-label", "Workspace trust mode");
  modeGroup.appendChild(
    makeModeCard({
      cardKind: "sandbox",
      selected: true,
      inputId: `${prefix}-trust-sandbox`,
      value: "sandbox",
      checked: true,
      expandedPanelId: null,
      title: "Isolated sandbox",
      pillText: "Recommended",
      descId: `${prefix}-trust-sandbox-desc`,
      descText: TRUST_SANDBOX_DEFAULT_DESC,
    })
  );
  modeGroup.appendChild(
    makeModeCard({
      cardKind: "trust",
      selected: false,
      inputId: `${prefix}-trust-project`,
      value: "trust",
      checked: false,
      expandedPanelId: permsPanelId,
      title: "Trust this project",
      pillText: null,
      descId: `${prefix}-trust-project-desc`,
      descText: TRUST_PROJECT_DEFAULT_DESC,
    })
  );

  const permsPanel = makeEl("div", "trust-perms-panel is-collapsed");
  permsPanel.id = permsPanelId;
  permsPanel.setAttribute("id", permsPanelId);
  permsPanel.setAttribute("aria-hidden", "true");
  permsPanel.setAttribute("inert", "");
  permsPanel.inert = true;

  const permsInner = makeEl("div", "trust-perms-inner");
  permsInner.appendChild(makeEl("div", "trust-perms-heading", "Permissions"));

  const permsList = makeEl("div", "trust-perms-list");
  permsList.appendChild(
    makePermRow({
      rowId: `${prefix}-perm-row-storage`,
      inputId: `${prefix}-perm-storage`,
      checked: true,
      title: "Workspace storage and databases",
      helpId: `${prefix}-perm-storage-help`,
      helpText: TRUST_STORAGE_DEFAULT_HELP,
    })
  );
  permsList.appendChild(
    makePermRow({
      rowId: `${prefix}-perm-row-apikeys`,
      inputId: `${prefix}-perm-apikeys`,
      checked: false,
      title: "Keep AI API keys",
      helpId: `${prefix}-perm-apikeys-help`,
      helpText: TRUST_APIKEYS_DEFAULT_HELP,
    })
  );
  permsList.appendChild(
    makePermRow({
      rowId: `${prefix}-perm-row-vault`,
      inputId: `${prefix}-perm-vault`,
      checked: false,
      title: "Allow saved permanent links (Vault)",
      helpId: `${prefix}-perm-vault-help`,
      helpText: TRUST_VAULT_DEFAULT_HELP,
    })
  );

  permsInner.appendChild(permsList);
  permsInner.appendChild(makeEl("p", "trust-perms-footnote", TRUST_PERMS_FOOTNOTE));
  permsPanel.appendChild(permsInner);

  return { modeGroup, permsPanel };
}

export function createTrustControlsUi(ctx) {
  const runtimeEnv = ctx.stores?.runtimeEnv;
  const trustStore = ctx.stores?.trustStore;
  const boundPrefixes = new Set();

  const importModal = ctx.$("import-modal");
  const btnImportConfirm = ctx.$("btn-import-confirm");
  const untrustedImportModal = ctx.$("untrusted-import-modal");
  const btnUntrustedImportConfirm = ctx.$("btn-untrusted-import-confirm");

  function buildDedicatedSandboxUrlFromModalInput({ isRepo, spec, safeUrl }) {
    const base = runtimeEnv?.getCrossOriginSandboxBase?.();
    if (!base) return null;
    const target = new URL("/", base);
    if (isRepo && spec) {
      const repoArg =
        spec.provider === "gitlab" ? `https://gitlab.com/${spec.projectPath}` : spec.projectPath;
      target.searchParams.set("repo", repoArg);
      if (spec.ref) target.searchParams.set("ref", spec.ref);
      if (spec.subdir) target.searchParams.set("subdir", spec.subdir);
    } else if (safeUrl) {
      target.searchParams.set("url", safeUrl);
    } else {
      return null;
    }
    return target.toString();
  }

  function buildDedicatedSandboxUrlFromCurrentLocation(loc = ctx.win?.location) {
    const base = runtimeEnv?.getCrossOriginSandboxBase?.();
    if (!base) return null;
    const target = new URL("/", base);
    try {
      const incomingParams = new URLSearchParams(String(loc?.search || ""));
      for (const key of ["repo", "ref", "subdir", "url"]) {
        const val = incomingParams.get(key);
        if (typeof val === "string" && val.trim()) {
          target.searchParams.set(key, val);
        }
      }
    } catch {}
    const rawHash = String(loc?.hash || "");
    if (rawHash.startsWith("#repro=") && rawHash.length > "#repro=".length) {
      target.hash = rawHash;
    }
    return target.toString();
  }

  function openDedicatedSandboxTab(sandboxUrl, sourceLabel) {
    const sandboxHost = getOriginHostLabel(sandboxUrl, "sandbox.phx.page");
    // Open a blank popup without noopener so popup blocking is detectable (window.open with
    // noopener always returns null per HTML spec), sever opener immediately, then replace URL.
    const openedWin = ctx.win?.open?.("", "_blank") || null;
    if (openedWin) {
      try {
        openedWin.opener = null;
      } catch {}
      openedWin.location.replace(sandboxUrl);
      ctx.actions.addAgentLog?.(
        "status",
        `Opened ${sourceLabel} in isolated sandbox tab (${sandboxHost}).`
      );
      ctx.actions.setSaveMetric?.(`Opened in sandbox (${sandboxHost})`, "ok");
      return true;
    }
    ctx.actions.addAgentLog?.(
      "status",
      `Popup blocked while opening isolated sandbox (${sandboxHost}). Click the fallback link in the import modal to open it.`
    );
    ctx.actions.setSaveMetric?.(`Popup blocked for sandbox (${sandboxHost})`, "warn");
    return false;
  }

  function mountTrustControls(prefix) {
    if (ctx.$(`${prefix}-trust-sandbox`)) return true;
    const slot = ctx.$(`${prefix}-trust-controls-slot`);
    const doc = ctx.doc || slot?.ownerDocument || null;
    if (!slot || !doc || typeof doc.createElement !== "function") return false;
    if (typeof slot.replaceChildren === "function") {
      slot.replaceChildren();
    } else if (Array.isArray(slot.children)) {
      slot.children.length = 0;
    }
    const { modeGroup, permsPanel } = buildTrustControlsNodes(doc, prefix);
    slot.appendChild(modeGroup);
    slot.appendChild(permsPanel);
    return true;
  }

  function getTrustControlRefs(prefix) {
    if (!ctx.$(`${prefix}-trust-sandbox`)) {
      mountTrustControls(prefix);
    }
    const modalRoot = prefix === "import" ? importModal : untrustedImportModal;
    const slotRoot = ctx.$(`${prefix}-trust-controls-slot`);
    return {
      sandboxRadio: ctx.$(`${prefix}-trust-sandbox`),
      trustRadio: ctx.$(`${prefix}-trust-project`),
      sandboxDesc: ctx.$(`${prefix}-trust-sandbox-desc`),
      trustDesc: ctx.$(`${prefix}-trust-project-desc`),
      permsPanel: ctx.$(`${prefix}-trust-perms-panel`),
      storageRow: ctx.$(`${prefix}-perm-row-storage`),
      storageCheckbox: ctx.$(`${prefix}-perm-storage`),
      storageHelp: ctx.$(`${prefix}-perm-storage-help`),
      apiKeysRow: ctx.$(`${prefix}-perm-row-apikeys`),
      apiKeysCheckbox: ctx.$(`${prefix}-perm-apikeys`),
      apiKeysHelp: ctx.$(`${prefix}-perm-apikeys-help`),
      vaultRow: ctx.$(`${prefix}-perm-row-vault`),
      vaultCheckbox: ctx.$(`${prefix}-perm-vault`),
      vaultHelp: ctx.$(`${prefix}-perm-vault-help`),
      confirmBtn: prefix === "import" ? btnImportConfirm : btnUntrustedImportConfirm,
      sandboxCard:
        modalRoot?.querySelector?.('[data-trust-card="sandbox"]') ||
        slotRoot?.querySelector?.('[data-trust-card="sandbox"]') ||
        null,
      trustCard:
        modalRoot?.querySelector?.('[data-trust-card="trust"]') ||
        slotRoot?.querySelector?.('[data-trust-card="trust"]') ||
        null,
    };
  }

  function syncTrustControlsUi(prefix) {
    const refs = getTrustControlRefs(prefix);
    const trust = trustStore.getState();
    const isDedicated = Boolean(runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN);
    const isTrust = Boolean(refs.trustRadio?.checked);
    const crossOriginSandbox = runtimeEnv?.getCrossOriginSandboxBase?.();
    const primaryHost = getOriginHostLabel(runtimeEnv?.CONFIGURED_PRIMARY_ORIGIN, "phx.page");
    const currentHostLabel = runtimeEnv?.CURRENT_HOST || primaryHost;

    refs.sandboxCard?.classList.toggle("is-selected", !isTrust);
    refs.trustCard?.classList.toggle("is-selected", isTrust);
    refs.trustRadio?.setAttribute("aria-expanded", isTrust ? "true" : "false");

    if (refs.sandboxDesc) {
      if (isDedicated) {
        refs.sandboxDesc.textContent = `Runs in this isolated sandbox origin (${currentHostLabel}) with a temporary VM. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed.`;
      } else if (crossOriginSandbox) {
        const sandboxHost = getOriginHostLabel(crossOriginSandbox, "sandbox.phx.page");
        refs.sandboxDesc.textContent = `Opens in an isolated sandbox origin (${sandboxHost}) with a temporary VM. Your saved projects, databases, API keys, and browser vault on ${primaryHost} cannot be accessed.`;
      } else {
        refs.sandboxDesc.textContent =
          "Local dev mode runs the temporary VM in this origin. Saved projects, databases, API keys, and browser vault are detached.";
      }
    }
    if (refs.trustDesc) {
      if (isDedicated) {
        refs.trustDesc.textContent = `Open ${primaryHost} to trust a project with persistent storage, API keys, or browser vault.`;
      } else if (crossOriginSandbox) {
        refs.trustDesc.textContent = `Runs directly on this origin (${currentHostLabel}) where your workspace and browser storage live. Only trust code you wrote or audited.`;
      } else {
        refs.trustDesc.textContent =
          "Runs directly on this origin where your workspace and browser storage live. Only trust code you wrote or audited.";
      }
    }

    if (refs.permsPanel) {
      const collapsed = !isTrust;
      refs.permsPanel.classList.toggle("is-collapsed", collapsed);
      refs.permsPanel.setAttribute("aria-hidden", collapsed ? "true" : "false");
      if ("inert" in refs.permsPanel) {
        refs.permsPanel.inert = collapsed;
      }
    }

    // Enforce non-escalation rules when tab is already sandboxed or tainted
    const storageLocked = trustStore.isSandboxLocked();
    if (refs.storageCheckbox) {
      if (storageLocked) {
        refs.storageCheckbox.checked = false;
        refs.storageCheckbox.disabled = true;
      } else {
        refs.storageCheckbox.disabled = false;
      }
    }
    refs.storageRow?.classList.toggle("is-locked", storageLocked);
    if (refs.storageHelp) {
      refs.storageHelp.textContent = isDedicated
        ? TRUST_STORAGE_SANDBOX_ORIGIN_HELP
        : trust.sandboxStorageLocked
          ? TRUST_STORAGE_LOCKED_HELP
          : TRUST_STORAGE_DEFAULT_HELP;
    }

    const storageEnabled = Boolean(!storageLocked && refs.storageCheckbox?.checked);

    const apiKeysLocked = Boolean(trustStore.isApiKeysLocked() || !storageEnabled);
    if (refs.apiKeysCheckbox) {
      if (apiKeysLocked) {
        refs.apiKeysCheckbox.checked = false;
        refs.apiKeysCheckbox.disabled = true;
      } else {
        refs.apiKeysCheckbox.disabled = false;
      }
    }
    refs.apiKeysRow?.classList.toggle("is-locked", apiKeysLocked);
    if (refs.apiKeysHelp) {
      refs.apiKeysHelp.textContent = isDedicated
        ? TRUST_APIKEYS_SANDBOX_ORIGIN_HELP
        : trust.apiKeysLockedByUntrusted || trust.sandboxStorageLocked
          ? TRUST_APIKEYS_LOCKED_HELP
          : !storageEnabled
            ? "Enable workspace storage above to keep AI API keys in this tab."
            : TRUST_APIKEYS_DEFAULT_HELP;
    }

    const vaultLocked = Boolean(
      storageLocked || trust.sessionTaintedByUntrustedImport || !storageEnabled
    );
    if (refs.vaultCheckbox) {
      if (vaultLocked) {
        refs.vaultCheckbox.checked = false;
        refs.vaultCheckbox.disabled = true;
      } else {
        refs.vaultCheckbox.disabled = false;
      }
    }
    refs.vaultRow?.classList.toggle("is-locked", vaultLocked);
    if (refs.vaultHelp) {
      refs.vaultHelp.textContent = isDedicated
        ? TRUST_VAULT_SANDBOX_ORIGIN_HELP
        : trust.sessionTaintedByUntrustedImport
          ? TRUST_VAULT_LOCKED_HELP
          : !storageEnabled
            ? TRUST_VAULT_NEEDS_STORAGE_HELP
            : TRUST_VAULT_DEFAULT_HELP;
    }

    if (refs.confirmBtn) {
      refs.confirmBtn.textContent = isTrust ? "Trust and import" : "Run in sandbox";
    }
  }

  function resetTrustControls(prefix) {
    const refs = getTrustControlRefs(prefix);
    if (refs.sandboxRadio) refs.sandboxRadio.checked = true;
    if (refs.trustRadio) refs.trustRadio.checked = false;
    if (refs.storageCheckbox) refs.storageCheckbox.checked = !trustStore.isSandboxLocked();
    if (refs.apiKeysCheckbox) refs.apiKeysCheckbox.checked = false;
    if (refs.vaultCheckbox) refs.vaultCheckbox.checked = false;
    syncTrustControlsUi(prefix);
  }

  function readTrustPolicyFromControls(prefix) {
    const refs = getTrustControlRefs(prefix);
    if (!refs.trustRadio?.checked) {
      return { mode: "sandbox", allowStorage: false, allowApiKeys: false, allowVault: false };
    }
    const normalized = trustStore.normalizeRequestedPolicy({
      mode: "trust",
      allowStorage: Boolean(refs.storageCheckbox?.checked),
      allowApiKeys: Boolean(refs.apiKeysCheckbox?.checked),
      allowVault: Boolean(refs.vaultCheckbox?.checked),
    });
    return {
      mode: "trust",
      allowStorage: normalized.effectiveAllowStorage,
      allowApiKeys: normalized.effectiveAllowApiKeys,
      allowVault: normalized.effectiveAllowVault,
    };
  }

  function bindTrustControls(prefix) {
    mountTrustControls(prefix);
    const refs = getTrustControlRefs(prefix);
    if (!boundPrefixes.has(prefix)) {
      boundPrefixes.add(prefix);
      refs.sandboxRadio?.addEventListener("change", () => syncTrustControlsUi(prefix));
      refs.trustRadio?.addEventListener("change", () => syncTrustControlsUi(prefix));
      refs.storageCheckbox?.addEventListener("change", () => syncTrustControlsUi(prefix));
      refs.apiKeysCheckbox?.addEventListener("change", () => syncTrustControlsUi(prefix));
      refs.vaultCheckbox?.addEventListener("change", () => syncTrustControlsUi(prefix));
    }
    resetTrustControls(prefix);
  }

  return {
    buildDedicatedSandboxUrlFromModalInput,
    buildDedicatedSandboxUrlFromCurrentLocation,
    openDedicatedSandboxTab,
    mountTrustControls,
    getTrustControlRefs,
    syncTrustControlsUi,
    resetTrustControls,
    readTrustPolicyFromControls,
    bindTrustControls,
  };
}
