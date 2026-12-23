// Cluster Console Traffic Tab with calm empty state, Blue/Green, A/B, and
// Single Node router controls, live flow visualizer, and web node drain controls.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  clearChildren, capitalizeWord, isHealthyOnlineWebNode,
  getNodeTrafficStatus, makeSelectWidget, createSlotWidgetForNode,
} from "./ui_helpers.js";
import {
  createDom, webNodesOf, getSlotPair, plural, sumViewers, makeAct, show, createTrafficPill,
} from "./console_onboarding.js";
import { createTrafficFlowDiagram } from "./console_traffic_flow.js";

export function createTrafficTab({
  doc, manager, getState, inFlightActions, runExclusive,
  setNotice, requestRender, onSwitchTab, onOpenAddNodeForPool,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  let selectedRouterTab = null;
  let abDraftBlue = 80;
  let abDraftGreen = 20;
  let abDraftCanary = 0;
  let lastPinSelectFp = "";
  let lastTrafficSlotsFp = "";
  let pendingSwitchConfirm = null;
  const activeTrafficSlotDropdowns = [];

  function resolveDirtyOpenCountForTag(state, targetTag) {
    const pos = (v) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : 0);
    let nodeSum = 0;
    for (const n of Array.isArray(state?.nodes) ? state.nodes : []) {
      if (!n || n.offlineLocal || getEffectiveNodeVariant(n, state?.routingPolicy) !== targetTag) continue;
      nodeSum += pos(n.dirtyOpenCount);
    }
    return Math.max(
      pos(manager?.getDirtyOpenCount?.(targetTag)),
      pos(state?.dirtyOpenCountByTag?.[targetTag]),
      pos(state?.tagCodeState?.[targetTag]?.dirtyOpenCount),
      pos(state?.tagReleaseStatus?.[targetTag]?.dirtyOpenCount),
      nodeSum
    );
  }

  // 2a. Calm Empty State (Shown when cluster has zero web-capable nodes)
  const trafficEmptyCard = d.emptyCard(
    "No web nodes in this cluster",
    "Add a web node to accept live visitors, load-balance across multiple nodes, or run Blue/Green releases.",
    d.h("div", "cc-inline-actions", d.btn("btn primary", "Go to Add Node", () => onSwitchTab?.("nodes")))
  );

  // 2b. Full Traffic Router Panel
  const routerEpochPill = d.h("span", "cc-mono-pill", "Policy v1");
  const modeSeg = d.segGroup("mp-seg cc-mode-seg", {
    role: "tablist",
    itemRole: "tab",
    ariaLabel: "Traffic Router Mode",
    items: [["blue-green", "Blue / Green"], ["ab-weighted", "A/B Split"], ["manual-pin", "Single Node"]].map(
      ([modeKey, label]) => ({
        key: modeKey, label, data: { mode: modeKey },
        onClick: () => { selectedRouterTab = modeKey; requestRender(); },
      })
    ),
  });
  const modeLiveDots = new Map();
  for (const [k, btn] of modeSeg.buttons.entries()) {
    const dot = d.h("span", "cc-mode-live-dot hidden", { attrs: { "aria-hidden": "true" } });
    btn.appendChild(dot);
    modeLiveDots.set(k, dot);
  }
  const modeDraftBanner = d.h("div", "cc-mode-draft-note hidden", "");

  const trafficFlow = createTrafficFlowDiagram({
    doc, manager, inFlightActions, runExclusive, setNotice, onOpenAddNodeForPool,
  });

  function performBlueGreenSwitch(targetSlot, { saveFirst = false } = {}) {
    void act("router-bg", async () => {
      if (saveFirst && typeof manager.savePoolDirtyFiles === "function") {
        await manager.savePoolDirtyFiles(targetSlot);
      }
      await manager.setBlueGreen(targetSlot);
      pendingSwitchConfirm = null;
      selectedRouterTab = "blue-green";
    },
    saveFirst
      ? `Saved ${capitalizeWord(targetSlot)} edits and switched live traffic to 100% ${capitalizeWord(targetSlot)}`
      : `Switched live traffic to 100% ${capitalizeWord(targetSlot)}`,
    "Failed to update routing policy").finally(() => requestRender());
  }

  // Blue / Green Pane
  const btnBgSwitch = d.btn("btn primary", "Switch to Green", () => {
    setNotice("");
    const st = getState();
    const pol = st.routingPolicy?.payload || {};
    const targetSlot = pol.mode === "blue-green" && pol.activeVariant === "green" ? "blue" : "green";
    const dirtyCount = resolveDirtyOpenCountForTag(st, targetSlot);
    if (dirtyCount > 0) {
      pendingSwitchConfirm = { targetSlot, dirtyCount };
      return requestRender();
    }
    pendingSwitchConfirm = null;
    performBlueGreenSwitch(targetSlot);
  });

  const btnBgMigrate = d.btn("btn hidden", "Move viewers", () =>
    act("router-reroute", () => manager.triggerRerouteViewers(), "Moving remaining viewers to the active pool", "Failed to move connected viewers")
  );

  const bgUnsavedPromptText = d.h("p", "cc-note cc-unsaved-switch-text", "");
  const btnSaveAndSwitch = d.btn(
    "btn primary sm cc-save-and-switch-btn", "Save & switch",
    () => pendingSwitchConfirm?.targetSlot && performBlueGreenSwitch(pendingSwitchConfirm.targetSlot, { saveFirst: true }),
    { attrs: { "data-switch-action": "save-and-switch" } }
  );
  const btnSwitchLastSaved = d.btn("btn sm cc-switch-last-saved-btn", "Switch to last saved", () => {
    if (!pendingSwitchConfirm?.targetSlot) return;
    const slot = pendingSwitchConfirm.targetSlot;
    pendingSwitchConfirm = null;
    requestRender();
    performBlueGreenSwitch(slot, { saveFirst: false });
  }, { attrs: { "data-switch-action": "switch-last-saved" } });
  const btnCancelSwitch = d.btn("btn sm cc-cancel-switch-btn", "Cancel", () => {
    pendingSwitchConfirm = null;
    requestRender();
  }, { attrs: { "data-switch-action": "cancel" } });

  const bgUnsavedPrompt = d.h(
    "div", "cc-unsaved-switch-prompt hidden", { attrs: { role: "alert" } },
    bgUnsavedPromptText,
    d.h("div", "cc-inline-actions cc-unsaved-switch-actions", btnSaveAndSwitch, btnSwitchLastSaved, btnCancelSwitch)
  );
  const bgBriefNote = d.h("p", "cc-note cc-compact-note hidden", "");
  const bgPane = d.h("div", "cc-router-pane", d.h("div", "cc-inline-actions cc-bg-actions", btnBgSwitch, btnBgMigrate), bgUnsavedPrompt, bgBriefNote);

  // A/B Split Pane
  const abBarBlue = d.h("div", "cc-bar-seg is-blue");
  const abBarGreen = d.h("div", "cc-bar-seg is-green");
  const abBarCanary = d.h("div", "cc-bar-seg is-canary");
  const abBlueLabel = d.h("span", "cc-ab-tag is-blue", "Blue 80%");
  const abGreenLabel = d.h("span", "cc-ab-tag is-green", "Green 20%");
  const abCanaryLabel = d.h("span", "cc-ab-tag is-canary hidden", "Canary 0%");

  function syncAbDraftVisuals() {
    abBarBlue.style.width = `${abDraftBlue}%`;
    abBarGreen.style.width = `${abDraftGreen}%`;
    abBarCanary.style.width = `${abDraftCanary}%`;
    abBlueLabel.textContent = `Blue ${abDraftBlue}%`;
    abGreenLabel.textContent = `Green ${abDraftGreen}%`;
    show(abCanaryLabel, abDraftCanary > 0);
    if (abDraftCanary > 0) abCanaryLabel.textContent = `Canary ${abDraftCanary}%`;
  }

  const abCanaryInput = d.input("ai-field-input cc-canary-input", "number", "", {
    min: "0", max: "100", step: "5", value: "0",
    on: {
      input: () => {
        abDraftCanary = Math.max(0, Math.min(100, Math.round(Number(abCanaryInput.value) || 0)));
        const rem = 100 - abDraftCanary;
        abDraftBlue = Math.min(abDraftBlue, rem);
        abDraftGreen = Math.max(0, rem - abDraftBlue);
        abSlider.value = String(abDraftBlue);
        syncAbDraftVisuals();
      },
    },
  });
  const abSlider = d.input("cc-range", "range", "", {
    min: "0", max: "100", step: "5", value: "80",
    attrs: { "aria-label": "Blue versus Green traffic split percentage" },
    on: {
      input: () => {
        abDraftBlue = Number(abSlider.value) || 0;
        abDraftCanary = Math.max(0, Math.min(100 - abDraftBlue, Number(abCanaryInput.value) || 0));
        abDraftGreen = Math.max(0, 100 - abDraftBlue - abDraftCanary);
        syncAbDraftVisuals();
      },
    },
  });
  const stickyCheckbox = d.input("", "checkbox", "", {
    checked: true,
    on: {
      change: () => act("router-sticky", () => manager.setSticky(stickyCheckbox.checked),
        `Keep visitors on the same variant ${stickyCheckbox.checked ? "enabled" : "disabled"}`, "Failed to update sticky setting"),
    },
  });
  const btnApplyAb = d.btn("btn primary", "Apply Split", () => act("router-ab", async () => {
    await manager.setAbWeights({ blue: abDraftBlue, green: abDraftGreen, canary: abDraftCanary > 0 ? abDraftCanary : undefined });
    selectedRouterTab = "ab-weighted";
  }, "Applied signed A/B traffic split", "Failed to apply A/B split"));

  const abPane = d.h(
    "div", "cc-router-pane hidden",
    d.h("div", "cc-traffic-bar", abBarBlue, abBarGreen, abBarCanary),
    d.h("div", "cc-ab-labels", abBlueLabel, abGreenLabel, abCanaryLabel),
    d.h("div", "cc-ab-slider-row", abSlider, d.h("label", "cc-canary-wrap", d.h("span", "cc-muted", "Canary %"), abCanaryInput)),
    d.h(
      "div",
      "cc-inline-actions cc-spread",
      d.h("label", "cc-checkbox-label", stickyCheckbox, d.h("span", "", "Keep visitors on the same variant")),
      btnApplyAb
    )
  );

  // Single Node Pane
  const pinNodeDropdown = makeSelectWidget({
    doc, value: "", options: [], placeholder: "No nodes available",
    ariaLabel: "Select single node for all traffic", className: "cc-pin-dd",
  });
  const btnApplyPin = d.btn("btn primary", "Use Single Node", () => {
    const nid = pinNodeDropdown.getValue();
    if (!nid) return;
    void act("router-pin", async () => { await manager.setManualPin(nid); selectedRouterTab = "manual-pin"; },
      `Routed 100% traffic to node ${nid}`, "Failed to route to single node");
  });
  const pinPane = d.h("div", "cc-router-pane hidden", d.h("div", "cc-form-row", pinNodeDropdown.el, btnApplyPin));

  // Shared Web Nodes Assignment & Drain List
  const trafficSlotListEl = d.h("div", "cc-nodes-list");
  const routerReadonlyNote = d.h("span", "cc-muted", "Signed routing policy");
  const routerSection = d.panel("Traffic Router", {
    cls: "cc-panel hidden",
    right: routerEpochPill,
    children: [
      modeSeg.el, modeDraftBanner, trafficFlow.el, bgPane, abPane, pinPane,
      d.h("div", "cc-traffic-slots",
        d.h(
          "div",
          "cc-panel-head",
          d.h("span", "cc-offline-title", "Web Nodes & Drain"),
          d.h("span", "cc-muted", "Drain stops new visitors without dropping active ones")
        ),
        trafficSlotListEl
      ),
      d.h("div", "cc-router-foot", routerReadonlyNote),
    ],
  });

  const trafficTabPane = d.h("div", "cc-tab-pane hidden", trafficEmptyCard, routerSection);

  function renderTrafficSlotAssignments(state, webNodes, isController) {
    const selfId = state.activeCluster?.nodeId || "";
    const pol = state.routingPolicy?.payload || {};
    const fp = JSON.stringify({
      selfId, isCtrl: isController, conn: state.connectionState, draining: state.draining,
      mode: pol.mode || "blue-green", activeVar: pol.activeVariant || "blue",
      weights: pol.weights || null, pinnedNodeId: pol.pinnedNodeId || "",
      nodes: webNodes.map((n) => [
        n.nodeId, n.label || "", getEffectiveNodeVariant(n, state.routingPolicy),
        n.viewerCount || 0, Boolean(n.draining), Boolean(n.offlineLocal), inFlightActions.has(`slot:${n.nodeId}`),
      ]),
    });
    if (fp === lastTrafficSlotsFp) return;
    lastTrafficSlotsFp = fp;

    while (activeTrafficSlotDropdowns.length > 0) { try { activeTrafficSlotDropdowns.pop().destroy(); } catch {} }
    clearChildren(trafficSlotListEl);

    for (const node of webNodes) {
      const isSelf = node.nodeId === selfId;
      const effectiveSlot = getEffectiveNodeVariant(node, state.routingPolicy);
      const trafficSt = getNodeTrafficStatus(node, state.routingPolicy, webNodes);
      const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
      let slotControl;
      if (isController) {
        const w = createSlotWidgetForNode({ doc, node, effectiveSlot, inFlightActions, manager, runExclusive, setNotice });
        activeTrafficSlotDropdowns.push(w);
        slotControl = w.el;
      } else {
        slotControl = d.h("span", `cc-var-badge is-${effectiveSlot}`, capitalizeWord(effectiveSlot));
      }

      trafficSlotListEl.appendChild(d.h(
        "div",
        `cc-node-card cc-slot-row${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`,
        d.h("div", "cc-node-left", d.h(
          "div", "cc-node-head",
          d.h("span", "cc-node-label", node.label || node.nodeId),
          isSelf && d.h("span", "cc-self-tag", "This tab"),
          !node.offlineLocal && createTrafficPill(d, trafficSt),
          d.h("span", "cc-muted", plural(vc, "viewer"))
        )),
        d.h(
          "div", "cc-node-actions", slotControl,
          isSelf && state.connectionState === "connected" && d.btn("btn sm", state.draining ? "Resume" : "Drain", () => {
            manager.toggleDrain(!getState().draining);
            requestRender();
          })
        )
      ));
    }
  }

  function render(state, { isController, canManageTraffic = isController }) {
    const canControl = Boolean(canManageTraffic);
    const webNodes = webNodesOf(state);
    const hasWebNodes = webNodes.length >= 1;
    show(trafficEmptyCard, !hasWebNodes);
    show(routerSection, hasWebNodes);
    if (!hasWebNodes) return;

    const pol = state.routingPolicy?.payload || {
      policyEpoch: 1, mode: "blue-green", activeVariant: "blue",
      weights: { blue: 100, green: 0 }, sticky: true, pinnedNodeId: null,
    };
    routerEpochPill.textContent = `Policy v${pol.policyEpoch || 1}`;
    const livePolicyMode = pol.mode || "blue-green";
    const activeModeTab = selectedRouterTab || livePolicyMode;
    modeSeg.setActive(activeModeTab, "active", "aria-selected");
    for (const [k, dot] of modeLiveDots.entries()) show(dot, k === livePolicyMode);
    const isPreviewingOtherMode = activeModeTab !== livePolicyMode;
    show(modeDraftBanner, isPreviewingOtherMode);
    if (isPreviewingOtherMode) {
      const modeName = { "blue-green": "Blue / Green", "ab-weighted": "A/B Split", "manual-pin": "Single Node" }[activeModeTab] || activeModeTab;
      const actionName = { "blue-green": "Switch", "ab-weighted": "Apply Split", "manual-pin": "Use Single Node" }[activeModeTab] || "Apply";
      modeDraftBanner.textContent = `Previewing ${modeName}. Live traffic stays unchanged until you click ${actionName}.`;
    }

    trafficFlow.render(state, webNodes, pol, activeModeTab, isController, canControl);
    show(bgPane, activeModeTab === "blue-green");
    show(abPane, activeModeTab === "ab-weighted");
    show(pinPane, activeModeTab === "manual-pin");

    const [activeSlot, standbySlot] = getSlotPair(pol);
    const inSlot = (slot) => webNodes.filter((n) => getEffectiveNodeVariant(n, state.routingPolicy) === slot);
    const activeReady = inSlot(activeSlot).filter(isHealthyOnlineWebNode).length;
    const standbyReady = inSlot(standbySlot).filter(isHealthyOnlineWebNode).length;
    const standbyViewers = sumViewers(inSlot(standbySlot));

    btnBgSwitch.textContent =
      standbyReady > 0 && activeReady === 0
        ? `Switch live traffic to ${capitalizeWord(standbySlot)}`
        : standbyReady > 0
          ? `Switch to ${capitalizeWord(standbySlot)} (${plural(standbyReady, "node")})`
          : `Stage a ${capitalizeWord(standbySlot)} node first`;
    btnBgSwitch.disabled = !canControl || standbyReady === 0 || inFlightActions.has("router-bg");

    if (pendingSwitchConfirm) {
      const liveDirty = resolveDirtyOpenCountForTag(state, pendingSwitchConfirm.targetSlot);
      pendingSwitchConfirm = !canControl || standbyReady === 0 || pendingSwitchConfirm.targetSlot !== standbySlot || liveDirty === 0
        ? null
        : { targetSlot: pendingSwitchConfirm.targetSlot, dirtyCount: liveDirty };
    }
    const showUnsaved = Boolean(pendingSwitchConfirm && activeModeTab === "blue-green");
    show(bgUnsavedPrompt, showUnsaved);
    if (showUnsaved) {
      const { dirtyCount, targetSlot } = pendingSwitchConfirm;
      bgUnsavedPromptText.textContent = `${capitalizeWord(targetSlot)} has ${plural(dirtyCount, "unsaved file")} open in editors. Save before switching live traffic?`;
      const busy = inFlightActions.has("router-bg");
      btnSaveAndSwitch.disabled = busy;
      btnSwitchLastSaved.disabled = busy;
      btnCancelSwitch.disabled = busy;
    }

    const showMigrate = standbyViewers > 0 && activeReady > 0;
    show(btnBgMigrate, showMigrate);
    show(bgBriefNote, showMigrate);
    if (showMigrate) {
      btnBgMigrate.textContent = `Move ${standbyViewers} ${capitalizeWord(standbySlot)} ${standbyViewers === 1 ? "viewer" : "viewers"} to ${capitalizeWord(activeSlot)}`;
      bgBriefNote.textContent = `Viewers on ${capitalizeWord(standbySlot)} see a refresh prompt, or move them now.`;
    }
    btnBgMigrate.disabled = !canControl || (state.connectionState || "offline") !== "connected" || !showMigrate || inFlightActions.has("router-reroute");

    renderTrafficSlotAssignments(state, webNodes, canControl);

    if (doc.activeElement !== abSlider && doc.activeElement !== abCanaryInput) {
      abDraftBlue = Number(pol.weights?.blue) || 0;
      abDraftGreen = Number(pol.weights?.green) || 0;
      abDraftCanary = Number(pol.weights?.canary) || 0;
      if (abDraftBlue + abDraftGreen + abDraftCanary !== 100) { abDraftBlue = 80; abDraftGreen = 20; abDraftCanary = 0; }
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
      list: webNodes.map((n) => [n.nodeId, n.label || "", getEffectiveNodeVariant(n, state.routingPolicy)]),
    });
    if (pinFp !== lastPinSelectFp) {
      lastPinSelectFp = pinFp;
      const prevPin = pinNodeDropdown.getValue();
      const nextPin = webNodes.some((n) => n.nodeId === prevPin)
        ? prevPin
        : webNodes.some((n) => n.nodeId === pol.pinnedNodeId) ? pol.pinnedNodeId : webNodes[0].nodeId;
      pinNodeDropdown.setOptions(
        webNodes.map((n) => {
          const slot = getEffectiveNodeVariant(n, state.routingPolicy);
          const cap = capitalizeWord(slot);
          return { value: n.nodeId, label: n.label || n.nodeId, shortLabel: `${n.label || n.nodeId} (${cap})`, sub: `${cap} pool` };
        }),
        nextPin
      );
    }
    pinNodeDropdown.setDisabled(!canControl || webNodes.length === 0);
    btnApplyPin.disabled = !canControl || webNodes.length === 0 || inFlightActions.has("router-pin");
    routerReadonlyNote.textContent = canControl ? "Signed routing policy" : "Cluster key tab offline, routing changes paused";
  }

  return {
    pane: trafficTabPane,
    render,
    setSelectedRouterTab: (mode) => { selectedRouterTab = mode; },
    destroy() {
      trafficFlow.destroy();
      pinNodeDropdown.destroy();
      while (activeTrafficSlotDropdowns.length > 0) { try { activeTrafficSlotDropdowns.pop().destroy(); } catch {} }
    },
  };
}
