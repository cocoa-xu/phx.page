// Cluster Console Traffic Tab: calm empty state, Blue/Green & A/B & Single Node
// router controls, live flow visualizer, and web node slot & drain assignments.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  el,
  clearChildren,
  capitalizeWord,
  isHealthyOnlineWebNode,
  getNodeTrafficStatus,
  getDisplayNodes,
  makeSelectWidget,
  createSlotWidgetForNode,
} from "./ui_helpers.js";
import { createTrafficFlowDiagram } from "./console_traffic_flow.js";

export function createTrafficTab({
  doc,
  manager,
  getState,
  inFlightActions,
  runExclusive,
  setNotice,
  requestRender,
  onSwitchTab,
  onOpenAddNodeForPool,
}) {
  let selectedRouterTab = null;
  let abDraftBlue = 80;
  let abDraftGreen = 20;
  let abDraftCanary = 0;
  let lastPinSelectFp = "";
  let lastTrafficSlotsFp = "";
  const activeTrafficSlotDropdowns = [];

  const trafficTabPane = el(doc, "div", "cc-tab-pane hidden");

  // 2a. Calm Empty State (Shown when cluster has zero web-capable nodes)
  const trafficEmptyCard = el(doc, "section", "cc-empty-card hidden");
  trafficEmptyCard.appendChild(el(doc, "h4", "cc-empty-title", "No web nodes in this cluster"));
  trafficEmptyCard.appendChild(
    el(
      doc,
      "p",
      "cc-empty-desc",
      "Add a web node to accept live visitors, load-balance across multiple nodes, or run Blue/Green releases."
    )
  );
  const trafficEmptyActions = el(doc, "div", "cc-inline-actions");
  const btnGoAddNode = el(doc, "button", "btn primary", "Go to Add Node");
  btnGoAddNode.type = "button";
  btnGoAddNode.addEventListener("click", () => onSwitchTab?.("nodes"));
  trafficEmptyActions.appendChild(btnGoAddNode);
  trafficEmptyCard.appendChild(trafficEmptyActions);
  trafficTabPane.appendChild(trafficEmptyCard);

  // 2b. Full Traffic Router Panel
  const routerSection = el(doc, "section", "cc-panel hidden");
  const routerHead = el(doc, "div", "cc-panel-head");
  routerHead.appendChild(el(doc, "span", "cc-panel-title", "Traffic Router"));
  const routerEpochPill = el(doc, "span", "cc-mono-pill", "Policy v1");
  routerHead.appendChild(routerEpochPill);
  routerSection.appendChild(routerHead);

  const routerModeSeg = el(doc, "div", "mp-seg cc-mode-seg");
  routerModeSeg.setAttribute("role", "tablist");
  routerModeSeg.setAttribute("aria-label", "Traffic Router Mode");
  const routerModeButtons = new Map();
  for (const [modeKey, label] of [
    ["blue-green", "Blue / Green"],
    ["ab-weighted", "A/B Split"],
    ["manual-pin", "Single Node"],
  ]) {
    const btn = el(doc, "button", "mp-seg-btn", label);
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.dataset.mode = modeKey;
    btn.addEventListener("click", () => {
      selectedRouterTab = modeKey;
      requestRender();
    });
    routerModeSeg.appendChild(btn);
    routerModeButtons.set(modeKey, btn);
  }
  routerSection.appendChild(routerModeSeg);

  // Visual Live Traffic Flow Diagram
  const trafficFlow = createTrafficFlowDiagram({
    doc,
    manager,
    inFlightActions,
    runExclusive,
    setNotice,
    onOpenAddNodeForPool,
  });
  routerSection.appendChild(trafficFlow.el);

  // Blue / Green Pane
  const bgPane = el(doc, "div", "cc-router-pane");
  const bgActionsRow = el(doc, "div", "cc-inline-actions cc-bg-actions");
  const btnBgSwitch = el(doc, "button", "btn primary", "Switch to Green");
  btnBgSwitch.type = "button";
  btnBgSwitch.addEventListener("click", () => {
    setNotice("");
    const pol = getState().routingPolicy?.payload || {};
    const targetSlot = pol.mode === "blue-green" && pol.activeVariant === "green" ? "blue" : "green";
    void runExclusive("router-bg", async () => {
      try {
        await manager.setBlueGreen(targetSlot);
        selectedRouterTab = "blue-green";
        setNotice(`Switched live traffic to 100% ${capitalizeWord(targetSlot)}`);
      } catch (err) {
        setNotice(err?.message || "Failed to update routing policy", true);
      }
    });
  });

  const btnBgMigrate = el(doc, "button", "btn hidden", "Move viewers");
  btnBgMigrate.type = "button";
  btnBgMigrate.addEventListener("click", () => {
    setNotice("");
    void runExclusive("router-reroute", async () => {
      try {
        await manager.triggerRerouteViewers();
        setNotice("Moving remaining viewers to the active pool");
      } catch (err) {
        setNotice(err?.message || "Failed to move connected viewers", true);
      }
    });
  });

  bgActionsRow.appendChild(btnBgSwitch);
  bgActionsRow.appendChild(btnBgMigrate);
  bgPane.appendChild(bgActionsRow);

  const bgBriefNote = el(
    doc,
    "p",
    "cc-note cc-compact-note hidden",
    ""
  );
  bgPane.appendChild(bgBriefNote);
  routerSection.appendChild(bgPane);

  // A/B Split Pane
  const abPane = el(doc, "div", "cc-router-pane hidden");
  const abBar = el(doc, "div", "cc-traffic-bar");
  const abBarBlue = el(doc, "div", "cc-bar-seg is-blue");
  const abBarGreen = el(doc, "div", "cc-bar-seg is-green");
  const abBarCanary = el(doc, "div", "cc-bar-seg is-canary");
  abBar.appendChild(abBarBlue);
  abBar.appendChild(abBarGreen);
  abBar.appendChild(abBarCanary);
  abPane.appendChild(abBar);

  const abLabelsRow = el(doc, "div", "cc-ab-labels");
  const abBlueLabel = el(doc, "span", "cc-ab-tag is-blue", "Blue 80%");
  const abGreenLabel = el(doc, "span", "cc-ab-tag is-green", "Green 20%");
  const abCanaryLabel = el(doc, "span", "cc-ab-tag is-canary hidden", "Canary 0%");
  abLabelsRow.appendChild(abBlueLabel);
  abLabelsRow.appendChild(abGreenLabel);
  abLabelsRow.appendChild(abCanaryLabel);
  abPane.appendChild(abLabelsRow);

  function syncAbDraftVisuals() {
    abBarBlue.style.width = `${abDraftBlue}%`;
    abBarGreen.style.width = `${abDraftGreen}%`;
    abBarCanary.style.width = `${abDraftCanary}%`;
    abBlueLabel.textContent = `Blue ${abDraftBlue}%`;
    abGreenLabel.textContent = `Green ${abDraftGreen}%`;
    if (abDraftCanary > 0) {
      abCanaryLabel.textContent = `Canary ${abDraftCanary}%`;
      abCanaryLabel.classList.remove("hidden");
    } else {
      abCanaryLabel.classList.add("hidden");
    }
  }

  const abSliderRow = el(doc, "div", "cc-ab-slider-row");
  const abSlider = el(doc, "input", "cc-range");
  abSlider.type = "range";
  abSlider.min = "0";
  abSlider.max = "100";
  abSlider.step = "5";
  abSlider.value = "80";
  abSlider.setAttribute("aria-label", "Blue versus Green traffic split percentage");
  abSlider.addEventListener("input", () => {
    const blueVal = Number(abSlider.value) || 0;
    const canaryVal = Math.max(0, Math.min(100 - blueVal, Number(abCanaryInput.value) || 0));
    abDraftBlue = blueVal;
    abDraftCanary = canaryVal;
    abDraftGreen = Math.max(0, 100 - blueVal - canaryVal);
    syncAbDraftVisuals();
  });

  const abCanaryWrap = el(doc, "label", "cc-canary-wrap");
  abCanaryWrap.appendChild(el(doc, "span", "cc-muted", "Canary %"));
  const abCanaryInput = el(doc, "input", "ai-field-input cc-canary-input");
  abCanaryInput.type = "number";
  abCanaryInput.min = "0";
  abCanaryInput.max = "100";
  abCanaryInput.step = "5";
  abCanaryInput.value = "0";
  abCanaryInput.addEventListener("input", () => {
    const canaryVal = Math.max(0, Math.min(100, Math.round(Number(abCanaryInput.value) || 0)));
    const rem = 100 - canaryVal;
    const blueVal = Math.min(abDraftBlue, rem);
    abDraftCanary = canaryVal;
    abDraftBlue = blueVal;
    abDraftGreen = Math.max(0, rem - blueVal);
    abSlider.value = String(abDraftBlue);
    syncAbDraftVisuals();
  });
  abCanaryWrap.appendChild(abCanaryInput);
  abSliderRow.appendChild(abSlider);
  abSliderRow.appendChild(abCanaryWrap);
  abPane.appendChild(abSliderRow);

  const abFooterRow = el(doc, "div", "cc-inline-actions cc-spread");
  const stickyLabel = el(doc, "label", "cc-checkbox-label");
  const stickyCheckbox = el(doc, "input");
  stickyCheckbox.type = "checkbox";
  stickyCheckbox.checked = true;
  stickyCheckbox.addEventListener("change", () => {
    setNotice("");
    void runExclusive("router-sticky", async () => {
      try {
        await manager.setSticky(stickyCheckbox.checked);
        setNotice(`Keep visitors on the same variant ${stickyCheckbox.checked ? "enabled" : "disabled"}`);
      } catch (err) {
        setNotice(err?.message || "Failed to update sticky setting", true);
      }
    });
  });
  stickyLabel.appendChild(stickyCheckbox);
  stickyLabel.appendChild(el(doc, "span", "", "Keep visitors on the same variant"));

  const btnApplyAb = el(doc, "button", "btn primary", "Apply Split");
  btnApplyAb.type = "button";
  btnApplyAb.addEventListener("click", () => {
    setNotice("");
    void runExclusive("router-ab", async () => {
      try {
        await manager.setAbWeights({
          blue: abDraftBlue,
          green: abDraftGreen,
          canary: abDraftCanary > 0 ? abDraftCanary : undefined,
        });
        selectedRouterTab = "ab-weighted";
        setNotice("Applied signed A/B traffic split");
      } catch (err) {
        setNotice(err?.message || "Failed to apply A/B split", true);
      }
    });
  });
  abFooterRow.appendChild(stickyLabel);
  abFooterRow.appendChild(btnApplyAb);
  abPane.appendChild(abFooterRow);
  routerSection.appendChild(abPane);

  // Single Node Pane
  const pinPane = el(doc, "div", "cc-router-pane hidden");
  const pinRow = el(doc, "div", "cc-form-row");
  const pinNodeDropdown = makeSelectWidget({
    doc,
    value: "",
    options: [],
    placeholder: "No nodes available",
    ariaLabel: "Select single node for all traffic",
    className: "cc-pin-dd",
  });
  const btnApplyPin = el(doc, "button", "btn primary", "Use Single Node");
  btnApplyPin.type = "button";
  btnApplyPin.addEventListener("click", () => {
    setNotice("");
    const nid = pinNodeDropdown.getValue();
    if (!nid) return;
    void runExclusive("router-pin", async () => {
      try {
        await manager.setManualPin(nid);
        selectedRouterTab = "manual-pin";
        setNotice(`Routed 100% traffic to node ${nid}`);
      } catch (err) {
        setNotice(err?.message || "Failed to route to single node", true);
      }
    });
  });
  pinRow.appendChild(pinNodeDropdown.el);
  pinRow.appendChild(btnApplyPin);
  pinPane.appendChild(pinRow);
  routerSection.appendChild(pinPane);

  // Shared Web Nodes Assignment & Drain List
  const trafficSlotsWrap = el(doc, "div", "cc-traffic-slots");
  const trafficSlotsHead = el(doc, "div", "cc-panel-head");
  trafficSlotsHead.appendChild(el(doc, "span", "cc-offline-title", "Web Nodes & Drain"));
  trafficSlotsHead.appendChild(
    el(doc, "span", "cc-muted", "Drain stops new visitors without dropping active ones")
  );
  trafficSlotsWrap.appendChild(trafficSlotsHead);
  const trafficSlotListEl = el(doc, "div", "cc-nodes-list");
  trafficSlotsWrap.appendChild(trafficSlotListEl);
  routerSection.appendChild(trafficSlotsWrap);

  const routerFoot = el(doc, "div", "cc-router-foot");
  const routerReadonlyNote = el(doc, "span", "cc-muted", "Signed routing policy");
  routerFoot.appendChild(routerReadonlyNote);
  routerSection.appendChild(routerFoot);
  trafficTabPane.appendChild(routerSection);

  function renderTrafficSlotAssignments(state, webNodes, isController) {
    const active = state.activeCluster;
    const selfId = active?.nodeId || "";
    const pol = state.routingPolicy?.payload || {};
    const fp = JSON.stringify({
      selfId,
      isCtrl: isController,
      conn: state.connectionState,
      draining: state.draining,
      mode: pol.mode || "blue-green",
      activeVar: pol.activeVariant || "blue",
      weights: pol.weights || null,
      pinnedNodeId: pol.pinnedNodeId || "",
      nodes: webNodes.map((n) => [
        n.nodeId,
        n.label || "",
        getEffectiveNodeVariant(n, state.routingPolicy),
        n.viewerCount || 0,
        Boolean(n.draining),
        Boolean(n.offlineLocal),
        inFlightActions.has(`slot:${n.nodeId}`),
      ]),
    });
    if (fp === lastTrafficSlotsFp) return;
    lastTrafficSlotsFp = fp;

    while (activeTrafficSlotDropdowns.length > 0) {
      try { activeTrafficSlotDropdowns.pop().destroy(); } catch {}
    }
    clearChildren(trafficSlotListEl);

    for (const node of webNodes) {
      const isSelf = node.nodeId === selfId;
      const effectiveSlot = getEffectiveNodeVariant(node, state.routingPolicy);
      const trafficSt = getNodeTrafficStatus(node, state.routingPolicy, webNodes);
      const row = el(
        doc,
        "div",
        `cc-node-card cc-slot-row${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`
      );
      const left = el(doc, "div", "cc-node-left");
      const head = el(doc, "div", "cc-node-head");
      head.appendChild(el(doc, "span", "cc-node-label", node.label || node.nodeId));
      if (isSelf) {
        head.appendChild(el(doc, "span", "cc-self-tag", "This tab"));
      }
      if (!node.offlineLocal) {
        const stPill = el(doc, "span", `cc-traffic-pill is-${trafficSt.state}`);
        const stDot = el(doc, "span", "cc-traffic-dot");
        stDot.setAttribute("aria-hidden", "true");
        stPill.appendChild(stDot);
        stPill.appendChild(el(doc, "span", "", trafficSt.label));
        head.appendChild(stPill);
      }
      const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
      head.appendChild(el(doc, "span", "cc-muted", `${vc} ${vc === 1 ? "viewer" : "viewers"}`));
      left.appendChild(head);
      row.appendChild(left);

      const right = el(doc, "div", "cc-node-actions");
      if (isController) {
        const slotWidget = createSlotWidgetForNode({
          doc,
          node,
          effectiveSlot,
          inFlightActions,
          manager,
          runExclusive,
          setNotice,
        });
        activeTrafficSlotDropdowns.push(slotWidget);
        right.appendChild(slotWidget.el);
      } else {
        right.appendChild(
          el(doc, "span", `cc-var-badge is-${effectiveSlot}`, capitalizeWord(effectiveSlot))
        );
      }
      if (isSelf && state.connectionState === "connected") {
        const btnDrain = el(doc, "button", "btn sm", state.draining ? "Resume" : "Drain");
        btnDrain.type = "button";
        btnDrain.addEventListener("click", () => {
          manager.toggleDrain(!getState().draining);
          requestRender();
        });
        right.appendChild(btnDrain);
      }
      row.appendChild(right);
      trafficSlotListEl.appendChild(row);
    }
  }

  function render(state, { isController, canManageTraffic = isController }) {
    const active = state.activeCluster;
    const connState = state.connectionState || "offline";
    const canControl = Boolean(canManageTraffic);
    const trafficWebNodes = getDisplayNodes(state, active).filter((n) => {
      if (!n || !n.nodeId) return false;
      const r = n.role || "web";
      return r === "web" || r === "control";
    });
    const hasWebNodes = trafficWebNodes.length >= 1;
    trafficEmptyCard.classList.toggle("hidden", hasWebNodes);
    routerSection.classList.toggle("hidden", !hasWebNodes);

    if (!hasWebNodes) return;

    const pol = state.routingPolicy?.payload || {
      policyEpoch: 1,
      mode: "blue-green",
      activeVariant: "blue",
      weights: { blue: 100, green: 0 },
      sticky: true,
      pinnedNodeId: null,
    };
    routerEpochPill.textContent = `Policy v${pol.policyEpoch || 1}`;
    const activeModeTab = selectedRouterTab || pol.mode || "blue-green";
    for (const [key, btn] of routerModeButtons.entries()) {
      const isAct = key === activeModeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    }

    trafficFlow.render(state, trafficWebNodes, pol, activeModeTab, isController, canControl);

    bgPane.classList.toggle("hidden", activeModeTab !== "blue-green");
    abPane.classList.toggle("hidden", activeModeTab !== "ab-weighted");
    pinPane.classList.toggle("hidden", activeModeTab !== "manual-pin");

    const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    const activeReadyCount = trafficWebNodes.filter(
      (n) =>
        getEffectiveNodeVariant(n, state.routingPolicy) === activeSlot &&
        isHealthyOnlineWebNode(n)
    ).length;
    const standbyReadyCount = trafficWebNodes.filter(
      (n) =>
        getEffectiveNodeVariant(n, state.routingPolicy) === standbySlot &&
        isHealthyOnlineWebNode(n)
    ).length;
    const standbyViewerCount = trafficWebNodes.reduce((sum, n) => {
      if (getEffectiveNodeVariant(n, state.routingPolicy) !== standbySlot) return sum;
      return sum + (Number.isFinite(n.viewerCount) ? n.viewerCount : 0);
    }, 0);

    btnBgSwitch.textContent =
      standbyReadyCount > 0 && activeReadyCount === 0
        ? `Switch live traffic to ${capitalizeWord(standbySlot)}`
        : standbyReadyCount > 0
          ? `Switch to ${capitalizeWord(standbySlot)} (${standbyReadyCount} ${standbyReadyCount === 1 ? "node" : "nodes"})`
          : `Stage a ${capitalizeWord(standbySlot)} node first`;
    btnBgSwitch.disabled = !canControl || standbyReadyCount === 0 || inFlightActions.has("router-bg");
    const showMigrateBtn = standbyViewerCount > 0 && activeReadyCount > 0;
    btnBgMigrate.classList.toggle("hidden", !showMigrateBtn);
    if (showMigrateBtn) {
      btnBgMigrate.textContent = `Move ${standbyViewerCount} ${capitalizeWord(standbySlot)} ${standbyViewerCount === 1 ? "viewer" : "viewers"} to ${capitalizeWord(activeSlot)}`;
    }
    btnBgMigrate.disabled = !canControl || connState !== "connected" || !showMigrateBtn || inFlightActions.has("router-reroute");
    bgBriefNote.classList.toggle("hidden", !showMigrateBtn);
    if (showMigrateBtn) {
      bgBriefNote.textContent = `Viewers on ${capitalizeWord(standbySlot)} see a refresh prompt, or move them now.`;
    }

    renderTrafficSlotAssignments(state, trafficWebNodes, canControl);

    if (doc.activeElement !== abSlider && doc.activeElement !== abCanaryInput) {
      abDraftBlue = Number(pol.weights?.blue) || 0;
      abDraftGreen = Number(pol.weights?.green) || 0;
      abDraftCanary = Number(pol.weights?.canary) || 0;
      if (abDraftBlue + abDraftGreen + abDraftCanary !== 100) {
        abDraftBlue = 80;
        abDraftGreen = 20;
        abDraftCanary = 0;
      }
      abSlider.value = String(abDraftBlue);
      abCanaryInput.value = String(abDraftCanary);
      syncAbDraftVisuals();
    }
    abSlider.disabled = !canControl;
    abCanaryInput.disabled = !canControl;
    stickyCheckbox.checked = pol.sticky !== false;
    stickyCheckbox.disabled = !canControl || inFlightActions.has("router-sticky");
    btnApplyAb.disabled = !canControl || inFlightActions.has("router-ab");

    const pinFp = JSON.stringify({
      pinned: pol.pinnedNodeId || "",
      list: trafficWebNodes.map((n) => [
        n.nodeId,
        n.label || "",
        getEffectiveNodeVariant(n, state.routingPolicy),
      ]),
    });
    if (pinFp !== lastPinSelectFp) {
      lastPinSelectFp = pinFp;
      const prevPinVal = pinNodeDropdown.getValue();
      const nextPinVal = trafficWebNodes.some((n) => n.nodeId === prevPinVal)
        ? prevPinVal
        : trafficWebNodes.some((n) => n.nodeId === pol.pinnedNodeId)
          ? pol.pinnedNodeId
          : trafficWebNodes[0].nodeId;
      pinNodeDropdown.setOptions(
        trafficWebNodes.map((n) => {
          const slot = getEffectiveNodeVariant(n, state.routingPolicy);
          return {
            value: n.nodeId,
            label: n.label || n.nodeId,
            shortLabel: `${n.label || n.nodeId} (${capitalizeWord(slot)})`,
            sub: `${capitalizeWord(slot)} pool`,
          };
        }),
        nextPinVal
      );
    }
    pinNodeDropdown.setDisabled(!canControl || trafficWebNodes.length === 0);
    btnApplyPin.disabled =
      !canControl || trafficWebNodes.length === 0 || inFlightActions.has("router-pin");

    routerReadonlyNote.textContent = canControl
      ? "Signed routing policy"
      : "Cluster key tab offline, routing changes paused";
  }

  function setSelectedRouterTab(mode) {
    selectedRouterTab = mode;
  }

  function destroy() {
    trafficFlow.destroy();
    pinNodeDropdown.destroy();
    while (activeTrafficSlotDropdowns.length > 0) {
      try { activeTrafficSlotDropdowns.pop().destroy(); } catch {}
    }
  }

  return {
    pane: trafficTabPane,
    render,
    setSelectedRouterTab,
    destroy,
  };
}
