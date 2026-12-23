// Cluster Console Add Node panel, online invite link/QR, mandatory SAS approval
// banner, and collapsed manual offline CSR/Cert pairing panel.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  el,
  clearChildren,
  formatCountdown,
  capitalizeWord,
  copyText,
  renderClusterQrSvg,
  rolePlaceholderLabel,
  getDisplayNodes,
  makeSelectWidget,
  INVITE_ROLE_OPTIONS,
  SIGN_CSR_ROLE_OPTIONS,
} from "./ui_helpers.js";

export function createAddNodeControls({
  doc,
  manager,
  getState,
  getDbInfo = null,
  inFlightActions,
  runExclusive,
  setNotice,
  requestRender,
  topStripEl = null,
}) {
  let selectedInvitePool = null; // null (auto) | "live" | "standby"
  let inviteCountdownTimer = null;
  let lastRenderedInviteId = null;
  let lastPendingApprovalsFp = "";

  // --------------------------------------------------------------------------
  // 1. Pending Approval Banner (Mandatory SAS Secondary Confirmation)
  // --------------------------------------------------------------------------
  const approvalSection = el(doc, "section", "cc-approval-banner hidden");
  approvalSection.setAttribute("aria-live", "polite");

  function renderPendingApprovals(state) {
    const pending = state.pendingEnrollments || [];
    const fp = JSON.stringify(
      pending.map((r) => [
        r.enrollId,
        r.sasCode,
        r.nodeId,
        r.requestedRole,
        r.requestedVariant,
        r.requestedLabel,
        inFlightActions.has(`approve:${r.enrollId}`),
        inFlightActions.has(`reject:${r.enrollId}`),
      ])
    );
    if (fp === lastPendingApprovalsFp) return;
    lastPendingApprovalsFp = fp;

    clearChildren(approvalSection);
    if (pending.length === 0) {
      approvalSection.classList.add("hidden");
      return;
    }
    approvalSection.classList.remove("hidden");

    for (const req of pending) {
      const card = el(doc, "div", "cc-approval-card");
      const top = el(doc, "div", "cc-approval-top");
      const titleGroup = el(doc, "div", "cc-approval-title-group");
      titleGroup.appendChild(el(doc, "span", "cc-approval-badge", "Approval Required"));
      titleGroup.appendChild(
        el(doc, "span", "cc-approval-title", `Node ${req.requestedLabel} wants to join`)
      );
      top.appendChild(titleGroup);

      const sasBox = el(doc, "div", "cc-sas-box");
      sasBox.appendChild(el(doc, "span", "cc-sas-caption", "SAS Code"));
      sasBox.appendChild(el(doc, "span", "cc-sas-code", req.sasCode));
      top.appendChild(sasBox);
      card.appendChild(top);

      const meta = el(doc, "div", "cc-approval-meta");
      meta.appendChild(el(doc, "span", "cc-mono-pill", `Node ${req.nodeId}`));
      meta.appendChild(el(doc, "span", "cc-role-badge", req.requestedRole));
      if (req.requestedVariant && req.requestedVariant !== "primary") {
        meta.appendChild(
          el(doc, "span", `cc-var-badge is-${req.requestedVariant}`, req.requestedVariant)
        );
      }
      card.appendChild(meta);

      card.appendChild(
        el(
          doc,
          "p",
          "cc-note",
          "Confirm this 6-character SAS code matches the joining tab before approving."
        )
      );

      const busy =
        inFlightActions.has(`approve:${req.enrollId}`) ||
        inFlightActions.has(`reject:${req.enrollId}`);
      const btns = el(doc, "div", "cc-inline-actions");
      const btnApprove = el(doc, "button", "btn sm primary", "Approve Node");
      btnApprove.type = "button";
      btnApprove.disabled = busy;
      btnApprove.addEventListener("click", () => {
        setNotice("");
        void runExclusive(`approve:${req.enrollId}`, async () => {
          try {
            await manager.approvePendingEnrollment(req.enrollId);
            setNotice(`Approved ${req.requestedLabel}`);
          } catch (err) {
            setNotice(err?.message || "Approval failed", true);
          }
        });
      });
      const btnReject = el(doc, "button", "btn sm ai-delete-btn", "Reject");
      btnReject.type = "button";
      btnReject.disabled = busy;
      btnReject.addEventListener("click", () => {
        setNotice("");
        void runExclusive(`reject:${req.enrollId}`, async () => {
          try {
            await manager.rejectPendingEnrollment(req.enrollId);
            setNotice(`Rejected join request from node ${req.nodeId}`);
          } catch (err) {
            setNotice(err?.message || "Reject failed", true);
          }
        });
      });
      btns.appendChild(btnApprove);
      btns.appendChild(btnReject);
      card.appendChild(btns);
      approvalSection.appendChild(card);
    }
  }

  // --------------------------------------------------------------------------
  // 2. Add Node Card (Online Invite Link & QR + Optional Local Join Strip)
  // --------------------------------------------------------------------------
  const addNodeSection = el(doc, "section", "cc-panel");
  const addNodeHead = el(doc, "div", "cc-panel-head");
  addNodeHead.appendChild(el(doc, "span", "cc-panel-title", "Add Node"));
  addNodeHead.appendChild(el(doc, "span", "cc-muted", "Verified with 6-character SAS code"));
  addNodeSection.appendChild(addNodeHead);

  if (topStripEl) {
    addNodeSection.appendChild(topStripEl);
  }

  const ephemeralAddNodeNote = el(
    doc,
    "p",
    "cc-note hidden",
    "Temporary link stays in this tab's memory. Save it as permanent in Live Preview to unlock same-browser Join as Node 2 and keep the URL across reloads."
  );
  addNodeSection.appendChild(ephemeralAddNodeNote);

  const inviteForm = el(doc, "div", "cc-form-grid is-two");
  const invLabelInput = el(doc, "input", "ai-field-input");
  invLabelInput.type = "text";
  invLabelInput.maxLength = 64;
  invLabelInput.placeholder = "node-2";
  invLabelInput.value = "";
  invLabelInput.setAttribute("aria-label", "Optional node name");

  const invRoleDropdown = makeSelectWidget({
    doc,
    value: "web",
    options: INVITE_ROLE_OPTIONS,
    ariaLabel: "Node role",
    onChange: (nextRole) => {
      invLabelInput.placeholder = rolePlaceholderLabel(nextRole);
      requestRender();
    },
  });

  inviteForm.appendChild(invRoleDropdown.el);
  inviteForm.appendChild(invLabelInput);
  addNodeSection.appendChild(inviteForm);

  const invitePoolWrap = el(doc, "div", "cc-invite-pool-wrap");
  const invitePoolSeg = el(doc, "div", "mp-seg cc-pool-seg");
  invitePoolSeg.setAttribute("role", "radiogroup");
  invitePoolSeg.setAttribute("aria-label", "Target deployment pool");

  const btnPoolLive = el(doc, "button", "mp-seg-btn", "Scale live (Blue)");
  btnPoolLive.type = "button";
  btnPoolLive.dataset.pool = "live";
  btnPoolLive.addEventListener("click", () => {
    selectedInvitePool = "live";
    requestRender();
  });

  const btnPoolStandby = el(doc, "button", "mp-seg-btn", "Stage standby (Green)");
  btnPoolStandby.type = "button";
  btnPoolStandby.dataset.pool = "standby";
  btnPoolStandby.addEventListener("click", () => {
    selectedInvitePool = "standby";
    requestRender();
  });

  invitePoolSeg.appendChild(btnPoolLive);
  invitePoolSeg.appendChild(btnPoolStandby);
  invitePoolWrap.appendChild(invitePoolSeg);
  const invitePoolNote = el(
    doc,
    "p",
    "cc-note cc-compact-note",
    "Joins active Blue pool and shares live visitors automatically."
  );
  invitePoolWrap.appendChild(invitePoolNote);
  addNodeSection.appendChild(invitePoolWrap);

  function resolveInvitePoolIntent(state) {
    const pol = state.routingPolicy?.payload || {};
    const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    if (selectedInvitePool === "live" || selectedInvitePool === "standby") {
      return {
        intent: selectedInvitePool,
        activeSlot,
        standbySlot,
        targetSlot: selectedInvitePool === "live" ? activeSlot : standbySlot,
      };
    }
    const active = state.activeCluster;
    const webNodes = getDisplayNodes(state, active).filter((n) => {
      const r = n.role || "web";
      return r === "web" || r === "control";
    });
    const activeCount = webNodes.filter(
      (n) => getEffectiveNodeVariant(n, state.routingPolicy) === activeSlot
    ).length;
    const standbyCount = webNodes.filter(
      (n) => getEffectiveNodeVariant(n, state.routingPolicy) === standbySlot
    ).length;
    const defaultIntent = activeCount >= 1 && standbyCount === 0 ? "standby" : "live";
    return {
      intent: defaultIntent,
      activeSlot,
      standbySlot,
      targetSlot: defaultIntent === "live" ? activeSlot : standbySlot,
    };
  }

  const invActionRow = el(doc, "div", "cc-inline-actions");
  const btnGenInvite = el(doc, "button", "btn primary", "+ Add Node");
  btnGenInvite.type = "button";
  btnGenInvite.addEventListener("click", () => {
    setNotice("");
    const stNow = getState();
    const role = invRoleDropdown.getValue() || "web";
    const poolInfo = resolveInvitePoolIntent(stNow);
    const explicitVariant = role === "web" ? poolInfo.targetSlot : undefined;
    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : null;
    const clusterUsesPg = Boolean(
      stNow?.mesh?.pg?.providing ||
        (Array.isArray(stNow?.mesh?.pg?.providers) && stNow.mesh.pg.providers.length > 0) ||
        (stNow?.mesh?.pg?.remote && stNow.mesh.pg.remote.active !== false) ||
        liveDb?.engine === "postgres" ||
        liveDb?.remoteClusterPg
    );
    void runExclusive("gen-invite", async () => {
      try {
        await manager.startEnrollmentInvite({
          role,
          variant: explicitVariant,
          label: invLabelInput.value.trim() || undefined,
          db: role === "db" || clusterUsesPg ? "pg" : null,
        });
        const slotHint =
          role === "web"
            ? ` (targets ${capitalizeWord(poolInfo.targetSlot)} ${poolInfo.intent === "live" ? "live" : "standby"} pool)`
            : "";
        setNotice(`1-time join invite ready${slotHint}. Share link or QR with the joining tab.`);
      } catch (err) {
        setNotice(err?.message || "Failed to generate enrollment invite", true);
      }
    });
  });
  invActionRow.appendChild(btnGenInvite);
  addNodeSection.appendChild(invActionRow);

  const activeInviteBox = el(doc, "div", "cc-invite-box hidden");
  const invMetaRow = el(doc, "div", "cc-inline-actions cc-spread");
  const invCountdownText = el(doc, "span", "cc-mono-pill", "");
  const btnCancelInvite = el(doc, "button", "btn sm ai-delete-btn", "Cancel");
  btnCancelInvite.type = "button";
  btnCancelInvite.addEventListener("click", () => {
    const eid = getState().activeInvite?.enrollId;
    if (eid) manager.cancelEnrollmentInvite(eid);
    requestRender();
  });
  invMetaRow.appendChild(invCountdownText);
  invMetaRow.appendChild(btnCancelInvite);
  activeInviteBox.appendChild(invMetaRow);

  const invUrlRow = el(doc, "div", "p2p-url-row cc-url-row");
  const invUrlInput = el(doc, "input", "ai-field-input p2p-url-input");
  invUrlInput.type = "text";
  invUrlInput.readOnly = true;
  invUrlInput.spellcheck = false;
  invUrlInput.setAttribute("aria-label", "1-Time Node Join Link");
  invUrlInput.addEventListener("click", () => {
    if (invUrlInput.value) invUrlInput.select();
  });
  const btnCopyJoinLink = el(doc, "button", "btn primary", "Copy Join Link");
  btnCopyJoinLink.type = "button";
  btnCopyJoinLink.addEventListener("click", async () => {
    const url = invUrlInput.value;
    if (!url) return;
    const ok = await copyText(url, invUrlInput);
    btnCopyJoinLink.textContent = ok ? "Copied" : "Copy Join Link";
    setTimeout(() => {
      btnCopyJoinLink.textContent = "Copy Join Link";
    }, 1800);
  });
  invUrlRow.appendChild(invUrlInput);
  invUrlRow.appendChild(btnCopyJoinLink);
  activeInviteBox.appendChild(invUrlRow);

  const invQrWrap = el(doc, "div", "cc-invite-qr-wrap");
  const invQrBox = el(doc, "div", "p2p-qr-box cc-qr-box");
  invQrWrap.appendChild(invQrBox);
  invQrWrap.appendChild(
    el(
      doc,
      "p",
      "cc-note",
      "Scan QR or open the 1-time Join Link on another browser tab or device, then verify the 6-character SAS code."
    )
  );
  activeInviteBox.appendChild(invQrWrap);
  addNodeSection.appendChild(activeInviteBox);

  // --------------------------------------------------------------------------
  // 3. Collapsed Manual Offline Pairing (CSR Gen / Sign / Import)
  // --------------------------------------------------------------------------
  const offlineDetails = el(doc, "details", "ai-advanced-protocol cc-offline-details");
  const offlineSummary = el(doc, "summary", "ai-advanced-summary");
  offlineSummary.appendChild(el(doc, "span", "ai-advanced-chevron", "▸"));
  offlineSummary.appendChild(el(doc, "span", "", "Manual offline pairing (no signaling)"));
  offlineDetails.appendChild(offlineSummary);

  const offlineBody = el(doc, "div", "ai-advanced-body cc-offline-body");

  const csrGenBlock = el(doc, "div", "cc-offline-block");
  csrGenBlock.appendChild(el(doc, "div", "cc-offline-title", "Generate CSR on Joining Tab"));
  const csrGenRow = el(doc, "div", "cc-form-grid is-two");
  const csrLabelIn = el(doc, "input", "ai-field-input");
  csrLabelIn.type = "text";
  csrLabelIn.maxLength = 64;
  csrLabelIn.placeholder = "node-2";
  csrLabelIn.value = "";
  csrLabelIn.setAttribute("aria-label", "Offline node name");

  const csrRoleDropdown = makeSelectWidget({
    doc,
    value: "web",
    options: INVITE_ROLE_OPTIONS,
    ariaLabel: "Offline node role",
    onChange: (nextRole) => {
      csrLabelIn.placeholder = rolePlaceholderLabel(nextRole);
    },
  });
  csrGenRow.appendChild(csrRoleDropdown.el);
  csrGenRow.appendChild(csrLabelIn);
  csrGenBlock.appendChild(csrGenRow);

  const csrOutArea = el(doc, "textarea", "cc-textarea");
  csrOutArea.rows = 3;
  csrOutArea.readOnly = true;
  csrOutArea.placeholder = "Generated public CSR JSON appears here";

  const csrGenBtns = el(doc, "div", "cc-inline-actions");
  const btnGenCsr = el(doc, "button", "btn sm", "Generate CSR");
  btnGenCsr.type = "button";
  btnGenCsr.addEventListener("click", () => {
    setNotice("");
    void runExclusive("gen-csr", async () => {
      try {
        const res = await manager.generateManualCsr({
          role: csrRoleDropdown.getValue() || "web",
          label: csrLabelIn.value.trim() || undefined,
        });
        csrOutArea.value = res.csrJson;
        setNotice(`Generated offline CSR for node ${res.nodeId}`);
      } catch (err) {
        setNotice(err?.message || "Failed to generate CSR", true);
      }
    });
  });
  const btnCopyCsr = el(doc, "button", "btn sm", "Copy CSR");
  btnCopyCsr.type = "button";
  btnCopyCsr.addEventListener("click", async () => {
    if (!csrOutArea.value) return;
    const ok = await copyText(csrOutArea.value, csrOutArea);
    if (ok) setNotice("Copied public CSR JSON");
  });
  csrGenBtns.appendChild(btnGenCsr);
  csrGenBtns.appendChild(btnCopyCsr);
  csrGenBlock.appendChild(csrGenBtns);
  csrGenBlock.appendChild(csrOutArea);
  offlineBody.appendChild(csrGenBlock);

  const csrSignBlock = el(doc, "div", "cc-offline-block");
  csrSignBlock.appendChild(el(doc, "div", "cc-offline-title", "Sign CSR (Controller)"));

  const csrSignPolicyRow = el(doc, "div", "cc-form-row");
  const csrSignRoleDropdown = makeSelectWidget({
    doc,
    value: "web",
    options: SIGN_CSR_ROLE_OPTIONS,
    ariaLabel: "Signed certificate role",
  });
  csrSignPolicyRow.appendChild(csrSignRoleDropdown.el);
  csrSignBlock.appendChild(csrSignPolicyRow);

  const csrInArea = el(doc, "textarea", "cc-textarea");
  csrInArea.rows = 3;
  csrInArea.placeholder = "Paste Joiner CSR JSON here to sign";
  const signedCertOutArea = el(doc, "textarea", "cc-textarea");
  signedCertOutArea.rows = 3;
  signedCertOutArea.readOnly = true;
  signedCertOutArea.placeholder = "Signed certificate bundle JSON appears here";
  const csrSignBtns = el(doc, "div", "cc-inline-actions");
  const btnSignCsr = el(doc, "button", "btn sm primary", "Sign CSR");
  btnSignCsr.type = "button";
  btnSignCsr.addEventListener("click", () => {
    setNotice("");
    const raw = csrInArea.value.trim();
    if (!raw) {
      setNotice("Paste a CSR JSON payload first", true);
      return;
    }
    void runExclusive("sign-csr", async () => {
      try {
        const res = await manager.signManualCsr(getState().activeClusterId, raw, {
          role: csrSignRoleDropdown.getValue() || "web",
        });
        signedCertOutArea.value = res.certBundleJson;
        setNotice(`Signed offline certificate for node ${res.cert.payload.nodeId}`);
      } catch (err) {
        setNotice(err?.message || "Failed to sign CSR", true);
      }
    });
  });
  const btnCopySignedCert = el(doc, "button", "btn sm", "Copy Signed Cert");
  btnCopySignedCert.type = "button";
  btnCopySignedCert.addEventListener("click", async () => {
    if (!signedCertOutArea.value) return;
    const ok = await copyText(signedCertOutArea.value, signedCertOutArea);
    if (ok) setNotice("Copied signed certificate bundle JSON");
  });
  csrSignBtns.appendChild(btnSignCsr);
  csrSignBtns.appendChild(btnCopySignedCert);
  csrSignBlock.appendChild(csrInArea);
  csrSignBlock.appendChild(csrSignBtns);
  csrSignBlock.appendChild(signedCertOutArea);
  offlineBody.appendChild(csrSignBlock);

  const certImportBlock = el(doc, "div", "cc-offline-block");
  certImportBlock.appendChild(el(doc, "div", "cc-offline-title", "Import Signed Cert on Joining Tab"));
  const certImportArea = el(doc, "textarea", "cc-textarea");
  certImportArea.rows = 3;
  certImportArea.placeholder = "Paste signed certificate bundle JSON from your cluster";
  const certImportBtns = el(doc, "div", "cc-inline-actions");
  const btnImportCert = el(doc, "button", "btn sm primary", "Import Signed Cert");
  btnImportCert.type = "button";
  btnImportCert.addEventListener("click", () => {
    setNotice("");
    const raw = certImportArea.value.trim();
    if (!raw) {
      setNotice("Paste a signed certificate bundle JSON first", true);
      return;
    }
    void runExclusive("import-cert", async () => {
      try {
        const res = await manager.importManualCert(raw, { autoConnect: true });
        certImportArea.value = "";
        setNotice(`Imported certificate for node ${res.nodeId} and connected`);
      } catch (err) {
        setNotice(err?.message || "Failed to import signed certificate", true);
      }
    });
  });
  certImportBtns.appendChild(btnImportCert);
  certImportBlock.appendChild(certImportArea);
  certImportBlock.appendChild(certImportBtns);
  offlineBody.appendChild(certImportBlock);

  offlineDetails.appendChild(offlineBody);

  function stopInviteTimer() {
    if (inviteCountdownTimer) {
      clearInterval(inviteCountdownTimer);
      inviteCountdownTimer = null;
    }
  }

  function renderInviteCountdown() {
    const inv = getState().activeInvite;
    if (!inv) {
      stopInviteTimer();
      return;
    }
    invCountdownText.textContent = `Expires in ${formatCountdown(inv.expiresAt)}`;
  }

  function renderOfflineVisibility({ showOffline, isController }) {
    offlineDetails.classList.toggle("hidden", !showOffline);
    csrSignBlock.classList.toggle("hidden", !isController);
    btnGenCsr.disabled = inFlightActions.has("gen-csr");
    btnSignCsr.disabled = inFlightActions.has("sign-csr");
    btnImportCert.disabled = inFlightActions.has("import-cert");
  }

  function renderAddNode(state, { isController }) {
    const active = state.activeCluster;
    addNodeSection.classList.toggle("hidden", !isController);
    ephemeralAddNodeNote.classList.toggle("hidden", !active?.isEphemeral);

    const invRole = invRoleDropdown.getValue() || "web";
    invitePoolWrap.classList.toggle("hidden", invRole !== "web");
    if (invRole === "web") {
      const poolInfo = resolveInvitePoolIntent(state);
      btnPoolLive.textContent = `Scale live (${capitalizeWord(poolInfo.activeSlot)})`;
      btnPoolStandby.textContent = `Stage standby (${capitalizeWord(poolInfo.standbySlot)})`;
      btnPoolLive.classList.toggle("active", poolInfo.intent === "live");
      btnPoolStandby.classList.toggle("active", poolInfo.intent === "standby");
      btnPoolLive.setAttribute("aria-checked", poolInfo.intent === "live" ? "true" : "false");
      btnPoolStandby.setAttribute("aria-checked", poolInfo.intent === "standby" ? "true" : "false");
      invitePoolNote.textContent =
        poolInfo.intent === "live"
          ? `Joins active ${capitalizeWord(poolInfo.activeSlot)} pool and shares live visitors automatically.`
          : `Joins standby ${capitalizeWord(poolInfo.standbySlot)} pool at 0% traffic until you switch in Traffic.`;
    }

    btnGenInvite.disabled = inFlightActions.has("gen-invite");
    btnGenCsr.disabled = inFlightActions.has("gen-csr");
    btnSignCsr.disabled = inFlightActions.has("sign-csr");
    btnImportCert.disabled = inFlightActions.has("import-cert");

    const inv = state.activeInvite;
    if (isController && inv) {
      activeInviteBox.classList.remove("hidden");
      invUrlInput.value = inv.joinUrl || "";
      if (lastRenderedInviteId !== inv.enrollId) {
        clearChildren(invQrBox);
        try {
          const svg = renderClusterQrSvg(inv.joinUrl, {
            size: 184,
            doc,
            ariaLabel: "Cluster node enrollment QR code",
          });
          if (svg) invQrBox.appendChild(svg);
        } catch {}
        lastRenderedInviteId = inv.enrollId;
      }
      renderInviteCountdown();
      if (!inviteCountdownTimer) {
        inviteCountdownTimer = setInterval(renderInviteCountdown, 1000);
        inviteCountdownTimer.unref?.();
      }
    } else {
      activeInviteBox.classList.add("hidden");
      lastRenderedInviteId = null;
      stopInviteTimer();
    }
  }

  function prepareForPool(poolIntent) {
    selectedInvitePool = poolIntent === "standby" ? "standby" : "live";
    invRoleDropdown.setValue("web", true);
    invLabelInput.placeholder = rolePlaceholderLabel("web");
  }

  function focusLabelInput() {
    invLabelInput.focus();
  }

  function destroy() {
    stopInviteTimer();
    invRoleDropdown.destroy();
    csrRoleDropdown.destroy();
    csrSignRoleDropdown.destroy();
  }

  return {
    approvalSection,
    addNodeSection,
    offlineDetails,
    renderPendingApprovals,
    renderOfflineVisibility,
    renderAddNode,
    prepareForPool,
    focusLabelInput,
    stopInviteTimer,
    destroy,
  };
}
