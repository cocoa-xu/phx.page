// Cluster Console Add Node panel, online invite link/QR, mandatory SAS approval
// banner, and collapsed manual offline CSR/Cert pairing panel.

import { SUPPORTED_PG_MAJORS } from "./core/db_charter.js";
import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  clearChildren, formatCountdown, capitalizeWord, roleDisplayLabel, rolePlaceholderLabel,
  makeSelectWidget, INVITE_ROLE_OPTIONS, SIGN_CSR_ROLE_OPTIONS,
} from "./ui_helpers.js";
import {
  createDom, webNodesOf, getSlotPair, makeAct, show, renderQrInto, createChevronSvg,
} from "./console_onboarding.js";

export function createAddNodeControls({
  doc, manager, getState, getDbInfo = null, inFlightActions,
  runExclusive, setNotice, requestRender, topStripEl = null,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  let selectedInvitePool = null; // null (auto) | "live" | "standby"
  let inviteCountdownTimer = null;
  let lastRenderedInviteId = null;
  let lastPendingApprovalsFp = "";

  // 1. Pending Approval Banner (Mandatory SAS Secondary Confirmation)
  const approvalSection = d.h("section", "cc-approval-banner hidden", { attrs: { "aria-live": "polite" } });

  function renderPendingApprovals(state) {
    const pending = state.pendingEnrollments || [];
    const fp = JSON.stringify(pending.map((r) => [
      r.enrollId, r.sasCode, r.nodeId, r.requestedRole, r.requestedVariant, r.requestedLabel,
      inFlightActions.has(`approve:${r.enrollId}`), inFlightActions.has(`reject:${r.enrollId}`),
    ]));
    if (fp === lastPendingApprovalsFp) return;
    lastPendingApprovalsFp = fp;

    clearChildren(approvalSection);
    show(approvalSection, pending.length > 0);
    for (const req of pending) {
      const busy = inFlightActions.has(`approve:${req.enrollId}`) || inFlightActions.has(`reject:${req.enrollId}`);
      approvalSection.appendChild(
        d.h(
          "div",
          "cc-approval-card",
          d.h(
            "div",
            "cc-approval-top",
            d.h(
              "div",
              "cc-approval-title-group",
              d.h("span", "cc-approval-badge", "Approval Required"),
              d.h("span", "cc-approval-title", `Node ${req.requestedLabel} wants to join`)
            ),
            d.h("div", "cc-sas-box", d.h("span", "cc-sas-caption", "SAS Code"), d.h("span", "cc-sas-code", req.sasCode))
          ),
          d.h(
            "div",
            "cc-approval-meta",
            d.h("span", "cc-mono-pill", `Node ${req.nodeId}`),
            d.h("span", "cc-role-badge", roleDisplayLabel(req.requestedRole)),
            req.requestedVariant && req.requestedVariant !== "primary" &&
              d.h("span", `cc-var-badge is-${req.requestedVariant}`, req.requestedVariant)
          ),
          d.h(
            "p",
            "cc-note",
            req.requestedRole === "control"
              ? "Confirm this 6-character SAS code matches the joining tab. Approving grants full peer access to this cluster."
              : "Confirm this 6-character SAS code matches the joining tab before approving."
          ),
          d.h(
            "div",
            "cc-inline-actions",
            d.btn(
              "btn sm primary",
              "Approve Node",
              () => act(`approve:${req.enrollId}`, () => manager.approvePendingEnrollment(req.enrollId), `Approved ${req.requestedLabel}`, "Approval failed"),
              { disabled: busy }
            ),
            d.btn(
              "btn sm ai-delete-btn",
              "Reject",
              () => act(`reject:${req.enrollId}`, () => manager.rejectPendingEnrollment(req.enrollId), `Rejected join request from node ${req.nodeId}`, "Reject failed"),
              { disabled: busy }
            )
          )
        )
      );
    }
  }

  // 2. Add Node Card (Online Invite Link & QR + Optional Local Join Strip)
  const ephemeralAddNodeNote = d.h(
    "p",
    "cc-note hidden",
    "Temporary link stays in this tab's memory. Save it as permanent in Live Preview to unlock same-browser Join as Node 2 and keep the URL across reloads."
  );

  const isWebWorkload = (r) => r === "control" || r === "web";
  const peerTrustNote = d.h(
    "p",
    "cc-note",
    "Invited tabs join as equal peers with full access to code, database, BEAM, and cluster controls. Share Live Preview for untrusted visitors."
  );

  const invLabelInput = d.input("ai-field-input", "text", "node-2", {
    maxLength: 64, value: "", attrs: { "aria-label": "Optional node name" },
  });
  const invRoleDropdown = makeSelectWidget({
    doc, value: "control", options: INVITE_ROLE_OPTIONS, ariaLabel: "Node role",
    onChange: (nextRole) => { invLabelInput.placeholder = rolePlaceholderLabel(nextRole); requestRender(); },
  });

  const poolSeg = d.segGroup("mp-seg cc-pool-seg", {
    ariaLabel: "Target deployment pool",
    items: [
      { key: "live", label: "Scale live (Blue)", data: { pool: "live" }, onClick: () => { selectedInvitePool = "live"; requestRender(); } },
      { key: "standby", label: "Stage standby (Green)", data: { pool: "standby" }, onClick: () => { selectedInvitePool = "standby"; requestRender(); } },
    ],
  });
  const invitePoolNote = d.h("p", "cc-note cc-compact-note", "Joins active Blue pool and shares live visitors automatically.");
  const invitePoolWrap = d.h("div", "cc-invite-pool-wrap", poolSeg.el, invitePoolNote);

  function resolveInvitePoolIntent(state) {
    const [activeSlot, standbySlot] = getSlotPair(state.routingPolicy?.payload);
    let intent = selectedInvitePool;
    if (intent !== "live" && intent !== "standby") {
      const webNodes = webNodesOf(state);
      const countIn = (slot) => webNodes.filter((n) => getEffectiveNodeVariant(n, state.routingPolicy) === slot).length;
      intent = countIn(activeSlot) >= 1 && countIn(standbySlot) === 0 ? "standby" : "live";
    }
    return { intent, activeSlot, standbySlot, targetSlot: intent === "live" ? activeSlot : standbySlot };
  }

  const btnGenInvite = d.btn("btn primary", "+ Add Node", () => {
    const st = getState();
    const role = invRoleDropdown.getValue() || "control";
    const p = resolveInvitePoolIntent(st);
    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : null;
    const haPgActive = Boolean(st?.dbHa?.mode === "replicated_ha" && st?.dbHa?.engine === "postgres");
    const usesPg = Boolean(
      haPgActive ||
      st?.mesh?.pg?.providing || st?.mesh?.pg?.providers?.length > 0 ||
      (st?.mesh?.pg?.remote && st.mesh.pg.remote.active !== false) ||
      liveDb?.engine === "postgres" || liveDb?.remoteClusterPg
    );
    const rawPgMajor =
      (haPgActive ? st?.dbHa?.pgMajor : null) ??
      st?.mesh?.pg?.localPgMajor ??
      st?.mesh?.pg?.remote?.pgMajor ??
      st?.mesh?.pg?.providers?.[0]?.pgMajor ??
      liveDb?.pgMajor ??
      liveDb?.remoteClusterPg?.pgMajor ??
      null;
    const activePgMajor =
      Number.isInteger(rawPgMajor) && SUPPORTED_PG_MAJORS.includes(rawPgMajor)
        ? rawPgMajor
        : null;
    const dbParam = role === "db" || usesPg ? (activePgMajor ? `pg${activePgMajor}` : "pg") : null;
    const hint = isWebWorkload(role) ? ` (targets ${capitalizeWord(p.targetSlot)} ${p.intent === "live" ? "live" : "standby"} pool)` : "";
    void act("gen-invite", () => manager.startEnrollmentInvite({
      role, variant: isWebWorkload(role) ? p.targetSlot : undefined,
      label: invLabelInput.value.trim() || undefined,
      db: dbParam,
      ...(activePgMajor ? { pgMajor: activePgMajor } : {}),
    }), `1-time join invite ready${hint}. Share link or QR with the joining tab.`, "Failed to generate enrollment invite");
  });

  const invCountdownText = d.h("span", "cc-mono-pill", "");
  const invUrlInput = d.readonlyUrlInput("1-Time Node Join Link");
  const invQrBox = d.h("div", "p2p-qr-box cc-qr-box");
  const activeInviteBox = d.h(
    "div",
    "cc-invite-box hidden",
    d.h("div", "cc-inline-actions cc-spread", invCountdownText, d.btn("btn sm ai-delete-btn", "Cancel", () => {
      const eid = getState().activeInvite?.enrollId;
      if (eid) manager.cancelEnrollmentInvite(eid);
      requestRender();
    })),
    d.h(
      "div",
      "p2p-url-row cc-url-row",
      invUrlInput,
      d.copyBtn("btn primary", "Copy Join Link", () => invUrlInput.value, { fallbackInput: invUrlInput, copiedLabel: "Copied" })
    ),
    d.h(
      "div",
      "cc-invite-qr-wrap",
      invQrBox,
      d.h("p", "cc-note", "Scan QR or open the 1-time Join Link on another browser tab or device, then verify the 6-character SAS code.")
    )
  );

  const addNodeSection = d.panel("Add Node", {
    right: d.h("span", "cc-muted", "Verified with 6-character SAS code"),
    children: [
      topStripEl, ephemeralAddNodeNote, peerTrustNote,
      d.h("div", "cc-form-grid is-two", invRoleDropdown.el, invLabelInput),
      invitePoolWrap, d.h("div", "cc-inline-actions", btnGenInvite), activeInviteBox,
    ],
  });

  // 3. Collapsed Manual Offline Pairing (CSR Gen / Sign / Import)
  const offlineBlock = (title, ...children) => d.h("div", "cc-offline-block", d.h("div", "cc-offline-title", title), ...children);

  const csrLabelIn = d.input("ai-field-input", "text", "node-2", { maxLength: 64, value: "", attrs: { "aria-label": "Offline node name" } });
  const csrRoleDropdown = makeSelectWidget({
    doc, value: "control", options: INVITE_ROLE_OPTIONS, ariaLabel: "Offline node role",
    onChange: (nextRole) => { csrLabelIn.placeholder = rolePlaceholderLabel(nextRole); },
  });
  const csrOutArea = d.textarea("cc-textarea", "Generated public CSR JSON appears here", { readOnly: true });
  const btnGenCsr = d.btn("btn sm", "Generate CSR", () => act("gen-csr", async () => {
    const res = await manager.generateManualCsr({ role: csrRoleDropdown.getValue() || "control", label: csrLabelIn.value.trim() || undefined });
    csrOutArea.value = res.csrJson;
    return res;
  }, (r) => `Generated offline CSR for node ${r.nodeId}`, "Failed to generate CSR"));

  const csrGenBlock = offlineBlock(
    "Generate CSR on Joining Tab",
    d.h("div", "cc-form-grid is-two", csrRoleDropdown.el, csrLabelIn),
    d.h(
      "div",
      "cc-inline-actions",
      btnGenCsr,
      d.copyBtn("btn sm", "Copy CSR", () => csrOutArea.value, { fallbackInput: csrOutArea, setNotice, noticeOk: "Copied public CSR JSON" })
    ),
    csrOutArea
  );

  const csrSignRoleDropdown = makeSelectWidget({ doc, value: "control", options: SIGN_CSR_ROLE_OPTIONS, ariaLabel: "Signed certificate role" });
  const csrInArea = d.textarea("cc-textarea", "Paste Joiner CSR JSON here to sign");
  const signedCertOutArea = d.textarea("cc-textarea", "Signed certificate bundle JSON appears here", { readOnly: true });
  const btnSignCsr = d.btn("btn sm primary", "Sign CSR", () => {
    const raw = csrInArea.value.trim();
    if (!raw) return setNotice("Paste a CSR JSON payload first", true);
    void act("sign-csr", async () => {
      const res = await manager.signManualCsr(getState().activeClusterId, raw, { role: csrSignRoleDropdown.getValue() || "control" });
      signedCertOutArea.value = res.certBundleJson;
      return res;
    }, (r) => `Signed offline certificate for node ${r.cert.payload.nodeId}`, "Failed to sign CSR");
  });

  const csrSignBlock = offlineBlock(
    "Sign CSR (Controller)",
    d.h("div", "cc-form-row", csrSignRoleDropdown.el),
    csrInArea,
    d.h(
      "div",
      "cc-inline-actions",
      btnSignCsr,
      d.copyBtn("btn sm", "Copy Signed Cert", () => signedCertOutArea.value, {
        fallbackInput: signedCertOutArea, setNotice, noticeOk: "Copied signed certificate bundle JSON",
      })
    ),
    signedCertOutArea
  );

  const certImportArea = d.textarea("cc-textarea", "Paste signed certificate bundle JSON from your cluster");
  const btnImportCert = d.btn("btn sm primary", "Import Signed Cert", () => {
    const raw = certImportArea.value.trim();
    if (!raw) return setNotice("Paste a signed certificate bundle JSON first", true);
    void act("import-cert", async () => {
      const res = await manager.importManualCert(raw, { autoConnect: true });
      certImportArea.value = "";
      return res;
    }, (r) => `Imported certificate for node ${r.nodeId} and connected`, "Failed to import signed certificate");
  });

  const offlineDetails = d.h(
    "details",
    "ai-advanced-protocol cc-offline-details",
    d.h("summary", "ai-advanced-summary cc-backup-summary", createChevronSvg(doc), d.h("span", "", "Manual offline pairing (no signaling)")),
    d.h(
      "div",
      "ai-advanced-body cc-offline-body",
      csrGenBlock,
      csrSignBlock,
      offlineBlock("Import Signed Cert on Joining Tab", certImportArea, d.h("div", "cc-inline-actions", btnImportCert))
    )
  );

  const stopInviteTimer = () => {
    if (inviteCountdownTimer) { clearInterval(inviteCountdownTimer); inviteCountdownTimer = null; }
  };
  const renderInviteCountdown = () => {
    const inv = getState().activeInvite;
    if (!inv) return stopInviteTimer();
    invCountdownText.textContent = `Expires in ${formatCountdown(inv.expiresAt)}`;
  };
  const syncOfflineBusy = () => {
    btnGenCsr.disabled = inFlightActions.has("gen-csr");
    btnSignCsr.disabled = inFlightActions.has("sign-csr");
    btnImportCert.disabled = inFlightActions.has("import-cert");
  };

  return {
    approvalSection,
    addNodeSection,
    offlineDetails,
    renderPendingApprovals,
    renderOfflineVisibility({ showOffline, isController }) {
      show(offlineDetails, showOffline);
      show(csrSignBlock, isController);
      syncOfflineBusy();
    },
    renderAddNode(state, { isController }) {
      show(addNodeSection, isController);
      show(ephemeralAddNodeNote, Boolean(state.activeCluster?.isEphemeral));
      const isWeb = isWebWorkload(invRoleDropdown.getValue() || "control");
      show(invitePoolWrap, isWeb);
      if (isWeb) {
        const p = resolveInvitePoolIntent(state);
        poolSeg.buttons.get("live").textContent = `Scale live (${capitalizeWord(p.activeSlot)})`;
        poolSeg.buttons.get("standby").textContent = `Stage standby (${capitalizeWord(p.standbySlot)})`;
        poolSeg.setActive(p.intent);
        invitePoolNote.textContent = p.intent === "live"
          ? `Joins active ${capitalizeWord(p.activeSlot)} pool and shares live visitors automatically.`
          : `Joins standby ${capitalizeWord(p.standbySlot)} pool at 0% traffic until you switch in Traffic.`;
      }
      btnGenInvite.disabled = inFlightActions.has("gen-invite");
      syncOfflineBusy();

      const inv = state.activeInvite;
      if (isController && inv) {
        show(activeInviteBox, true);
        invUrlInput.value = inv.joinUrl || "";
        if (lastRenderedInviteId !== inv.enrollId) {
          renderQrInto(doc, invQrBox, inv.joinUrl, 184, "Cluster node enrollment QR code");
          lastRenderedInviteId = inv.enrollId;
        }
        renderInviteCountdown();
        if (!inviteCountdownTimer) {
          inviteCountdownTimer = setInterval(renderInviteCountdown, 1000);
          inviteCountdownTimer.unref?.();
        }
      } else {
        show(activeInviteBox, false);
        lastRenderedInviteId = null;
        stopInviteTimer();
      }
    },
    prepareForPool(poolIntent) {
      selectedInvitePool = poolIntent === "standby" ? "standby" : "live";
      invRoleDropdown.setValue("control", true);
      invLabelInput.placeholder = rolePlaceholderLabel("control");
    },
    focusLabelInput: () => invLabelInput.focus(),
    stopInviteTimer,
    destroy() {
      stopInviteTimer();
      invRoleDropdown.destroy();
      csrRoleDropdown.destroy();
      csrSignRoleDropdown.destroy();
    },
  };
}
