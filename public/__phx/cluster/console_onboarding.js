// Cluster Console inline Create Cluster form and empty-state onboarding card.

import { el } from "./ui_helpers.js";

export function createOnboardingForms({
  doc,
  manager,
  inFlightActions,
  runExclusive,
  setNotice,
  onCancelCreate,
  onCreatedCluster,
  onOpenKeysUnlock,
  onOpenKeysBackup,
}) {
  async function handleCreateAndConnect(nameInput, labelInput) {
    setNotice("");
    await runExclusive("create-cluster", async () => {
      try {
        const rec = await manager.createCluster({
          name: nameInput.value.trim() || "My Cluster",
          label: labelInput.value.trim() || "node-1",
        });
        nameInput.value = "";
        labelInput.value = "";
        onCreatedCluster?.();
        try {
          await manager.connectCluster(rec.clusterId, { serveWeb: true });
          setNotice(`Created and connected ${rec.name}`);
        } catch {
          setNotice(`Created ${rec.name}. Click Connect when signaling is available.`);
        }
      } catch (err) {
        setNotice(err?.message || "Failed to create cluster", true);
      }
    });
  }

  // Inline Create & Connect Form (Triggered by "+ New")
  const createSection = el(doc, "section", "cc-panel hidden");
  const createHead = el(doc, "div", "cc-panel-head");
  createHead.appendChild(el(doc, "span", "cc-panel-title", "Create New Cluster"));
  createSection.appendChild(createHead);

  const createGrid = el(doc, "div", "cc-form-grid is-two");
  const createNameInput = el(doc, "input", "ai-field-input");
  createNameInput.type = "text";
  createNameInput.maxLength = 64;
  createNameInput.placeholder = "My Cluster";
  createNameInput.value = "";
  createNameInput.setAttribute("aria-label", "Cluster name");

  const createLabelInput = el(doc, "input", "ai-field-input");
  createLabelInput.type = "text";
  createLabelInput.maxLength = 64;
  createLabelInput.placeholder = "node-1";
  createLabelInput.value = "";
  createLabelInput.setAttribute("aria-label", "Optional node name");

  createGrid.appendChild(createNameInput);
  createGrid.appendChild(createLabelInput);
  createSection.appendChild(createGrid);

  const createActions = el(doc, "div", "cc-inline-actions");
  const btnCreateCancel = el(doc, "button", "btn", "Cancel");
  btnCreateCancel.type = "button";
  btnCreateCancel.addEventListener("click", () => onCancelCreate?.());
  const btnCreateSubmit = el(doc, "button", "btn primary", "Create & Connect");
  btnCreateSubmit.type = "button";
  btnCreateSubmit.addEventListener("click", () => {
    void handleCreateAndConnect(createNameInput, createLabelInput);
  });
  createActions.appendChild(btnCreateCancel);
  createActions.appendChild(btnCreateSubmit);
  createSection.appendChild(createActions);

  // Empty Onboarding State (Shown on Nodes / Traffic when no clusters exist)
  const emptySection = el(doc, "section", "cc-empty-card hidden");
  emptySection.appendChild(el(doc, "h4", "cc-empty-title", "Create a Multi-Tab Cluster"));
  emptySection.appendChild(
    el(
      doc,
      "p",
      "cc-empty-desc",
      "Run your Phoenix app across multiple browser tabs with a permanent share link, Blue/Green deployments, and A/B traffic routing."
    )
  );

  const emptyLockedHint = el(doc, "div", "cc-empty-locked hidden");
  emptyLockedHint.appendChild(
    el(doc, "span", "cc-vault-pill is-locked", "Saved encrypted clusters are locked in this browser.")
  );
  const btnEmptyUnlock = el(doc, "button", "btn sm primary", "Unlock Saved Clusters");
  btnEmptyUnlock.type = "button";
  btnEmptyUnlock.addEventListener("click", () => onOpenKeysUnlock?.());
  emptyLockedHint.appendChild(btnEmptyUnlock);
  emptySection.appendChild(emptyLockedHint);

  const emptyFormGrid = el(doc, "div", "cc-form-grid is-two");
  const emptyNameInput = el(doc, "input", "ai-field-input");
  emptyNameInput.type = "text";
  emptyNameInput.maxLength = 64;
  emptyNameInput.placeholder = "My Cluster";
  emptyNameInput.value = "";
  emptyNameInput.setAttribute("aria-label", "Cluster name");

  const emptyLabelInput = el(doc, "input", "ai-field-input");
  emptyLabelInput.type = "text";
  emptyLabelInput.maxLength = 64;
  emptyLabelInput.placeholder = "node-1";
  emptyLabelInput.value = "";
  emptyLabelInput.setAttribute("aria-label", "Optional node name");
  emptyFormGrid.appendChild(emptyNameInput);
  emptyFormGrid.appendChild(emptyLabelInput);
  emptySection.appendChild(emptyFormGrid);

  const emptyActions = el(doc, "div", "cc-inline-actions");
  const btnEmptyCreate = el(doc, "button", "btn primary", "Create & Connect");
  btnEmptyCreate.type = "button";
  btnEmptyCreate.addEventListener("click", () => {
    void handleCreateAndConnect(emptyNameInput, emptyLabelInput);
  });
  const btnEmptyRestore = el(doc, "button", "btn", "Import Backup");
  btnEmptyRestore.type = "button";
  btnEmptyRestore.addEventListener("click", () => onOpenKeysBackup?.());
  emptyActions.appendChild(btnEmptyCreate);
  emptyActions.appendChild(btnEmptyRestore);
  emptySection.appendChild(emptyActions);

  function render({ showCreateForm, showEmpty, isVaultLocked, tainted }) {
    emptyLockedHint.classList.toggle("hidden", !isVaultLocked);
    btnEmptyUnlock.disabled = tainted;
    createSection.classList.toggle("hidden", !showCreateForm);
    btnCreateSubmit.disabled = inFlightActions.has("create-cluster");
    btnEmptyCreate.disabled = inFlightActions.has("create-cluster");
    emptySection.classList.toggle("hidden", !showEmpty);
  }

  function focusCreateName() {
    createNameInput.focus();
  }

  return {
    createSection,
    emptySection,
    render,
    focusCreateName,
  };
}
