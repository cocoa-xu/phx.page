// Joiner Enrollment Dialog (Shows 6-Char SAS Code While Awaiting Approval).
// Strictly safe DOM node construction (zero DOM XSS sinks).

import { el, clearChildren, capitalizeWord, roleDisplayLabel } from "./ui_helpers.js";

export function createClusterJoinDialog({
  modalEl,
  onOpenConsole = null,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!doc || !modalEl) {
    throw new Error("createClusterJoinDialog requires modalEl and doc");
  }

  clearChildren(modalEl);
  const card = el(doc, "div", "modal-card ai-modal-card cc-join-card");

  const header = el(doc, "div", "ai-modal-header");
  const titleWrap = el(doc, "div");
  const title = el(doc, "h3", "", "Joining Cluster");
  title.id = "cluster-join-title";
  const sub = el(doc, "p", "ai-modal-sub", "Verifying encrypted handshake");
  titleWrap.appendChild(title);
  titleWrap.appendChild(sub);
  const btnClose = el(doc, "button", "icon-btn sm ai-modal-close", "×");
  btnClose.type = "button";
  btnClose.setAttribute("aria-label", "Close Cluster Join Dialog");
  btnClose.addEventListener("click", () => hide());
  header.appendChild(titleWrap);
  header.appendChild(btnClose);
  card.appendChild(header);

  const metaRow = el(doc, "div", "cc-approval-meta");
  const clusterPill = el(doc, "span", "cc-mono-pill", "");
  const rolePill = el(doc, "span", "cc-role-badge", "");
  const varPill = el(doc, "span", "cc-var-badge", "");
  metaRow.appendChild(clusterPill);
  metaRow.appendChild(rolePill);
  metaRow.appendChild(varPill);
  card.appendChild(metaRow);

  const statusLine = el(doc, "div", "cc-join-status", "Preparing node keypair...");
  card.appendChild(statusLine);

  const sasWrap = el(doc, "div", "cc-join-sas-wrap hidden");
  sasWrap.appendChild(el(doc, "div", "cc-sas-caption", "SAS Verification Code"));
  const sasCodeEl = el(doc, "div", "cc-sas-code cc-sas-code-lg", "");
  sasWrap.appendChild(sasCodeEl);
  sasWrap.appendChild(
    el(doc, "p", "cc-note", "Verify this code matches an existing cluster tab before approving.")
  );
  card.appendChild(sasWrap);

  const errorBox = el(doc, "div", "ai-form-error hidden");
  errorBox.setAttribute("role", "alert");
  card.appendChild(errorBox);

  const footer = el(doc, "div", "modal-actions");
  const btnOpenConsole = el(doc, "button", "btn primary hidden", "Open Cluster Console");
  btnOpenConsole.type = "button";
  btnOpenConsole.addEventListener("click", () => {
    hide();
    onOpenConsole?.();
  });
  const btnDone = el(doc, "button", "btn", "Close");
  btnDone.type = "button";
  btnDone.addEventListener("click", () => hide());
  footer.appendChild(btnDone);
  footer.appendChild(btnOpenConsole);
  card.appendChild(footer);
  modalEl.appendChild(card);

  function show({ clusterId = "", role = "web", variant = "green", label = "" } = {}) {
    clusterPill.textContent = clusterId ? `Cluster ${clusterId.slice(0, 12)}` : "Cluster";
    clusterPill.title = clusterId;
    rolePill.textContent = roleDisplayLabel(role);
    varPill.className = `cc-var-badge is-${variant}`;
    varPill.textContent = label ? `${capitalizeWord(variant)} (${label})` : capitalizeWord(variant);
    sasWrap.classList.add("hidden");
    sasCodeEl.textContent = "";
    errorBox.classList.add("hidden");
    errorBox.textContent = "";
    btnOpenConsole.classList.add("hidden");
    statusLine.textContent = "Generating node identity...";
    modalEl.classList.remove("hidden");
  }

  function setStatus(text) {
    statusLine.textContent = String(text || "");
  }

  function setSasCode(sasCode) {
    sasCodeEl.textContent = String(sasCode || "");
    sasWrap.classList.remove("hidden");
    statusLine.textContent = "Waiting for cluster approval...";
  }

  function setSuccess(text = "Approved and connected to live cluster") {
    statusLine.textContent = text;
    errorBox.classList.add("hidden");
    btnOpenConsole.classList.remove("hidden");
  }

  function setError(errMsg) {
    errorBox.textContent = String(errMsg || "Enrollment failed");
    errorBox.classList.remove("hidden");
    statusLine.textContent = "Enrollment did not complete";
  }

  function hide() {
    modalEl.classList.add("hidden");
  }

  function isOpen() {
    return !modalEl.classList.contains("hidden");
  }

  return {
    show,
    setStatus,
    setSasCode,
    setSuccess,
    setError,
    hide,
    isOpen,
  };
}
