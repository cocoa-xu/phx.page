import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as cryptoCore from "../../public/cluster_crypto.js";
import * as workerVerify from "../../infra/signal-worker/src/cluster_verify.js";
import { createClusterStore, CLUSTER_VAULT_BLOB_FORMAT, sanitizeVerifiedRebaseCmds } from "../../public/cluster_store.js";
import {
  createClusterManager,
  computeClusterViewerKnockToken,
  computeClusterViewerKnockHash,
  computeEnrollKnockToken,
  computeEnrollKnockHash,
  normalizeAbWeights,
  renderClusterQrSvg,
  MANUAL_CSR_FORMAT,
  MANUAL_CERT_BUNDLE_FORMAT,
} from "../../public/cluster_manager.js";
import { createP2pHost } from "../../public/p2p_host.js";
import {
  MSG as P2P_MSG,
  encodeJsonFrames as encodeP2pJsonFrames,
  decodeFrame as decodeP2pFrame,
  decodeJsonPayload as decodeP2pJsonPayload,
  computeAuthProof as computeP2pAuthProof,
} from "../../public/p2p_protocol.js";
import { createClusterConsole, createClusterJoinDialog, getNodeTrafficStatus } from "../../public/cluster_console.js";
import {
  ERLANG_DIST_PORT,
  POSTGRES_MESH_PORT,
  PG_TUNNEL_LOCAL_PORT,
  MAX_SLOT_ENV_VARS,
  MAX_SLOT_ENV_VAL_LEN,
  MESH_MSG_OPEN,
  MESH_MSG_DATA,
  MESH_MSG_PG_ANNOUNCE,
  MESH_MSG_SLOT_ENV,
  MESH_MSG_NODE_ENV_STATE,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  TAG_CODE_PORT,
  encodeMeshFrame,
  decodeMeshFrame,
  isMeshPortAllowedForPeer,
  isValidClusterPgDbName,
  RESERVED_RUNTIME_ENV_PREFIXES as MESH_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as MESH_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedMeshEnvKey,
  sanitizeClusterSlotEnv,
  sanitizeSlotEnvConfig,
  erlNodeFullName,
  createClusterMesh,
} from "../../public/cluster_mesh.js";
import * as codeSync from "../../public/cluster_code_sync.js";
import { encodeChunkedFrames, decodeFrame, ChunkReassembler } from "../../public/p2p_protocol.js";
import {
  createEnvPanel,
  maskDatabaseUrl,
  maskEnvValue,
  RESERVED_ENV_KEYS,
  RESERVED_RUNTIME_ENV_PREFIXES as PANEL_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as PANEL_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedPanelEnvKey,
} from "../../public/env_panel.js";
import {
  RESERVED_RUNTIME_ENV_PREFIXES as WDB_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as WDB_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedWdbEnvKey,
} from "../../public/workspace_db.js";
import {
  sanitizeClusterNodeLabel,
  resolveClusterRouteDisplay,
  createP2pViewerClient,
} from "../../public/share_viewer.js";
import {
  ROOT,
  NOW,
  clusterRoot,
  rootPubBytes,
  rootSecBytes,
  controlNode,
  controlPubBytes,
  controlSecBytes,
  webNodeBlue,
  webBluePubBytes,
  webBlueSecBytes,
  webNodeGreen,
  webGreenPubBytes,
  otherRoot,
  otherRootPubBytes,
  otherRootSecBytes,
  controlCert,
  webBlueCert,
  revListV2,
  revListV3,
  policyBlueGreen,
  policyAbWeighted,
  createMockDomDoc,
  createMockRtcEnvironment,
  createMockEnrollSignaling,
  createSimulatedCodeSyncCluster,
  waitUntil,
} from "../helpers/cluster_fixtures.mjs";
import { IDE_STYLE_FILES } from "../helpers/ide_styles.mjs";

test("16.1 Static audit confirms zero DOM XSS sinks, zero VM key leaks, zero banned punctuation, and sw.js cluster paths", () => {
  const newClusterFiles = [
    "public/cluster_store.js",
    "public/cluster_manager.js",
    "public/cluster_console.js",
  ];
  const editedUiFiles = [
    "public/ide.html",
    ...IDE_STYLE_FILES.map((name) => `public/__phx/styles/${name}`),
    "public/p2p_host.js",
    "public/sw.js",
  ];

  const xssSinks = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];
  for (const rel of [...newClusterFiles, "public/p2p_host.js", "public/ide.html"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    for (const rx of xssSinks) {
      assert.equal(rx.test(src), false, `Forbidden DOM sink ${rx} found in ${rel}`);
    }
  }

  // Strict VM key isolation: cluster vault & manager must NEVER write secrets to OPFS, localStorage, or VM paths
  // (cluster_store.js may only store the non-secret per-tab public nodeId pin in sessionStorage)
  const vmStorageForbidden = [
    /\bnavigator\.storage\.getDirectory\b/,
    /\blocalStorage\b/,
    /\/workspace\/app\b/,
    /\/data\/databases\b/,
  ];
  for (const rel of newClusterFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    for (const rx of vmStorageForbidden) {
      assert.equal(rx.test(src), false, `Forbidden storage/VM path ${rx} found in ${rel}`);
    }
    if (rel !== "public/cluster_store.js") {
      assert.equal(/\bsessionStorage\b/.test(src), false, `Unexpected sessionStorage in ${rel}`);
    }
  }

  // Zero banned UI punctuation (em dash, en dash, middle dot, fullwidth colon)
  const bannedPunct = /[\u2014\u2013\u00B7\uFF1A]/;
  for (const rel of [...newClusterFiles, ...editedUiFiles]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(bannedPunct.test(src), false, `Banned UI punctuation found in ${rel}`);
  }

  // Verify sw.js static shell allowlist includes all 5 cluster files
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  for (const p of [
    "/cluster_crypto.js",
    "/cluster_store.js",
    "/cluster_manager.js",
    "/cluster_console.js",
    "/vendor/pqc_core.min.mjs",
  ]) {
    assert.ok(swSrc.includes(`"${p}"`), `Missing ${p} in public/sw.js isStaticShellPath`);
  }

  // Verify IDE HTML wires Cluster button, Console modal, and Joiner modal
  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  assert.ok(ideHtml.includes('id="btn-cluster-console"'), "Missing #btn-cluster-console in ide.html");
  assert.ok(ideHtml.includes('id="cluster-console-modal"'), "Missing #cluster-console-modal in ide.html");
  assert.ok(ideHtml.includes('id="cluster-join-modal"'), "Missing #cluster-join-modal in ide.html");
});

test("16.2 cluster_console.js mounts safely with zero DOM XSS sinks and renders SAS approval and joiner dialogs", async () => {
  function createRichMockDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      const el = {
        tagName: String(tag).toUpperCase(),
        namespaceURI: ns,
        children,
        dataset: {},
        style: {},
        value: "",
        checked: false,
        disabled: false,
        readOnly: false,
        href: "",
        title: "",
        id: "",
        textContent: "",
        get firstChild() {
          return children[0] || null;
        },
        get className() {
          return Array.from(classes).join(" ");
        },
        set className(val) {
          classes.clear();
          for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
        },
        classList: {
          add(...cs) { cs.forEach((c) => classes.add(c)); },
          remove(...cs) { cs.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) classes.delete(c);
              else classes.add(c);
            } else if (force) {
              classes.add(c);
            } else {
              classes.delete(c);
            }
          },
          contains(c) { return classes.has(c); },
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) {
          children.push(ch);
          return ch;
        },
        removeChild(ch) {
          const i = children.indexOf(ch);
          if (i >= 0) children.splice(i, 1);
          return ch;
        },
        focus() {},
        select() {},
        click() {},
      };
      return el;
    }
    return {
      activeElement: null,
      createElement: (tag) => makeEl(tag),
      createElementNS: (ns, tag) => makeEl(tag, ns),
    };
  }

  function collectAllText(node, out = []) {
    if (node.textContent) out.push(node.textContent);
    for (const ch of node.children || []) collectAllText(ch, out);
    return out;
  }

  const doc = createRichMockDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarBtn = doc.createElement("button");
  const topbarDot = doc.createElement("span");
  const topbarLabel = doc.createElement("span");

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({
    store,
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
    doc,
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Console UI Test", variant: "blue", label: "web-blue" });

  const ui = createClusterConsole({
    modalEl,
    rootEl,
    manager: mgr,
    topbarBtnEl: topbarBtn,
    topbarDotEl: topbarDot,
    topbarLabelEl: topbarLabel,
    doc,
  });
  ui.open();
  assert.equal(ui.isOpen(), true);

  // Inject a simulated pending enrollment approval state to verify SAS banner rendering
  const st = mgr.getState();
  ui.updateState({
    ...st,
    connectionState: "connected",
    pendingEnrollments: [
      {
        enrollId: "enr_aaaaaaaaaaaaaaaaaaaa",
        clusterId: rec.clusterId,
        sasCode: "K7M-4Q2",
        nodeId: "bbbbbbbbbbbbbbbb",
        nodePubKeyB64: "pub",
        requestedRole: "web",
        requestedVariant: "green",
        requestedLabel: "web-green",
        expiresAt: Date.now() + 120_000,
        receivedAt: Date.now(),
      },
    ],
  });

  const allConsoleText = collectAllText(rootEl);
  assert.ok(allConsoleText.includes("K7M-4Q2"), "Console approval banner must render 6-char SAS code");
  assert.ok(allConsoleText.includes("Approve Node"), "Console approval banner must render Approve Node button");
  assert.ok(allConsoleText.includes("Reject"), "Console approval banner must render Reject button");
  assert.ok(
    allConsoleText.some((t) => t.includes("Permanent URL derived from your cluster key")),
    "Console must display honest permanent URL note"
  );

  // Verify zero banned punctuation & zero prose colons across all rendered UI text
  for (const txt of allConsoleText) {
    assert.equal(/[\u2014\u2013\u00B7\uFF1A]/.test(txt), false, `Banned punctuation in console text: ${txt}`);
    if (!/^https?:\/\//.test(txt)) {
      assert.equal(txt.includes(":"), false, `Unexpected prose colon in console text (${txt})`);
    }
  }

  // Test Joiner dialog rendering
  const joinModalEl = doc.createElement("div");
  joinModalEl.classList.add("hidden");
  const joinDialog = createClusterJoinDialog({ modalEl: joinModalEl, doc });
  joinDialog.show({ clusterId: rec.clusterId, role: "web", variant: "green", label: "web-green" });
  joinDialog.setSasCode("K7M-4Q2");
  assert.equal(joinDialog.isOpen(), true);
  const joinTexts = collectAllText(joinModalEl);
  assert.ok(joinTexts.includes("K7M-4Q2"));
  for (const txt of joinTexts) {
    assert.equal(/[\u2014\u2013\u00B7\uFF1A]/.test(txt), false, `Banned punctuation in join dialog text: ${txt}`);
    assert.equal(txt.includes(":"), false, `Unexpected prose colon in join dialog text (${txt})`);
  }

  ui.close();
  assert.equal(ui.isOpen(), false);
  ui.destroy();
  mgr.destroy();
});

test("17.6 Console skips hidden renders, preserves DOM across unchanged fingerprints, and app.js locks cluster vault on untrusted import", async () => {
  function makeMockDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const children = [];
      return {
        tagName: String(tag).toUpperCase(),
        namespaceURI: ns,
        children,
        dataset: {},
        style: {},
        value: "",
        checked: false,
        disabled: false,
        readOnly: false,
        href: "",
        title: "",
        id: "",
        textContent: "",
        get firstChild() { return children[0] || null; },
        get className() { return Array.from(classes).join(" "); },
        set className(val) {
          classes.clear();
          for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
        },
        classList: {
          add(...cs) { cs.forEach((c) => classes.add(c)); },
          remove(...cs) { cs.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
            else if (force) classes.add(c);
            else classes.delete(c);
          },
          contains(c) { return classes.has(c); },
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener() {},
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
        focus() {},
        select() {},
        click() {},
      };
    }
    return { activeElement: null, createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }

  const doc = makeMockDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarLabel = doc.createElement("span");

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({ store, doc });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Perf Console", variant: "blue", label: "web-blue" });

  const ui = createClusterConsole({ modalEl, rootEl, manager: mgr, topbarLabelEl: topbarLabel, doc });
  // Hidden modal MUST skip full DOM render on updateState while keeping 1-node topbar quiet and updating at 2+ nodes
  assert.equal(ui.getRenderCount(), 0);
  const st = mgr.getState();
  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });
  assert.equal(ui.getRenderCount(), 0, "Hidden modal must skip full render on updateState");
  assert.equal(topbarLabel.textContent, "Cluster", "1-node live cluster keeps topbar label quiet");
  ui.updateState({
    ...st,
    connectionState: "connected",
    nodes: [
      { nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 },
      { nodeId: "bbbbbbbbbbbbbbbb", label: "web-green", role: "web", variant: "green", viewerCount: 0 },
    ],
  });
  assert.equal(ui.getRenderCount(), 0, "Hidden modal must still skip full render at 2+ nodes");
  assert.equal(topbarLabel.textContent, "Cluster (2)", "Topbar indicator must still update while modal is hidden at 2+ nodes");
  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });

  // Open modal -> renders once; repeating identical state preserves select option & node card DOM references!
  ui.open();
  assert.equal(ui.getRenderCount(), 1);
  function findByClass(node, cls) {
    if (node.classList?.contains(cls)) return node;
    for (const ch of node.children || []) {
      const hit = findByClass(ch, cls);
      if (hit) return hit;
    }
    return null;
  }
  const clusterDdBefore = findByClass(rootEl, "cc-cluster-dd");
  const clusterMenuBefore = findByClass(clusterDdBefore, "cdd-menu");
  const firstOptBefore = clusterMenuBefore.children[0];
  const nodesListEl = findByClass(rootEl, "cc-nodes-list");
  const firstNodeCardBefore = nodesListEl.children[0];

  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });
  assert.equal(clusterMenuBefore.children[0], firstOptBefore, "Unchanged cluster dropdown option node must NOT be recreated");
  assert.equal(nodesListEl.children[0], firstNodeCardBefore, "Unchanged node card DOM element must NOT be recreated");

  // Static verification that trust_policy_controller clears/locks cluster vault on untrusted external imports
  const trustSrc = fs.readFileSync(
    path.join(ROOT, "public/__phx/ide/import/trust_policy_controller.js"),
    "utf8"
  );
  const clusterBridgeSrc = fs.readFileSync(
    path.join(ROOT, "public/__phx/ide/share/cluster_console_bridge.js"),
    "utf8"
  );
  assert.ok(trustSrc.includes("hasUnlockedClusterVault()"), "trust_policy_controller must check unlocked cluster vault before untrusted import");
  assert.ok(trustSrc.includes("await lockAndClearClusterVault()"), "trust_policy_controller must lock and clear cluster vault before untrusted import");
  assert.ok(clusterBridgeSrc.includes(".lockEncryptedVault()"), "cluster_console_bridge must lock encrypted vault on untrusted import");

  ui.destroy();
  mgr.destroy();
});

test("18.2 3-Tab Cluster Console has ZERO native selects, calm 1-node Traffic empty state, and live custom slot dropdowns", async () => {
  // Static check: ZERO createElement("select") or el(doc, "select") in cluster console modules
  const consoleFiles = [
    "public/cluster_console.js",
    ...fs.readdirSync(path.join(ROOT, "public/__phx/cluster"))
      .filter((n) => /^(?:ui_helpers|console_|join_dialog)/.test(n) && n.endsWith(".js"))
      .map((n) => `public/__phx/cluster/${n}`),
  ];
  const consoleSrc = consoleFiles.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n");
  assert.equal(/createElement\s*\(\s*["']select["']\s*\)/i.test(consoleSrc), false, "cluster console must never call createElement('select')");
  assert.equal(/\bel\s*\(\s*doc\s*,\s*["']select["']/i.test(consoleSrc), false, "cluster console must never create native select elements");
  assert.ok(consoleSrc.includes('ui_dropdown.js"'), "cluster console must import custom dropdowns from ui_dropdown.js");

  // Interactive mock DOM check
  function makeInteractiveDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      return {
        tagName: String(tag).toUpperCase(),
        namespaceURI: ns,
        children,
        dataset: {},
        style: {},
        value: "",
        checked: false,
        disabled: false,
        readOnly: false,
        href: "",
        title: "",
        id: "",
        textContent: "",
        get firstChild() { return children[0] || null; },
        get className() { return Array.from(classes).join(" "); },
        set className(val) {
          classes.clear();
          for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
        },
        classList: {
          add(...cs) { cs.forEach((c) => classes.add(c)); },
          remove(...cs) { cs.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
            else if (force) classes.add(c);
            else classes.delete(c);
          },
          contains(c) { return classes.has(c); },
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
        focus() {},
        select() {},
        click() {
          for (const fn of listeners.get("click") || []) fn({ target: this, stopPropagation() {} });
        },
      };
    }
    return { activeElement: null, createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }

  function findAll(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) findAll(ch, pred, out);
    return out;
  }

  const doc = makeInteractiveDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({ store, doc });
  await mgr.init();

  // First verify clean empty onboarding before any cluster exists:
  // tab bar and redundant cluster controls must be hidden so Nodes/Traffic never show duplicate empty cards
  const ui = createClusterConsole({ modalEl, rootEl, manager: mgr, doc });
  ui.open();

  const tabBarEl = findAll(rootEl, (n) => n.classList?.contains("cc-tab-bar"))[0];
  assert.ok(tabBarEl && tabBarEl.classList.contains("hidden"), "Tab bar must be hidden when no cluster exists");
  const emptyTitleEl = findAll(rootEl, (n) => n.classList?.contains("cc-header-title"))[0];
  assert.ok(emptyTitleEl && !emptyTitleEl.classList.contains("hidden"), "Header title must show when no cluster exists");
  const emptyCardsInit = findAll(rootEl, (n) => n.classList?.contains("cc-empty-card") && !n.classList?.contains("hidden"));
  assert.equal(emptyCardsInit.length, 1, "Single Create a Multi-Tab Cluster card must be visible when empty");

  // Switching to traffic while empty must remain in clean onboarding (never exposing empty traffic duplicate)
  ui.switchTab("traffic");
  assert.equal(ui.getActiveTab(), "nodes");
  assert.ok(tabBarEl.classList.contains("hidden"));

  // Clicking Import Backup reveals Backup import view with Back to Create Cluster button
  const importBtn = findAll(emptyCardsInit[0], (n) => n.tagName === "BUTTON" && n.textContent === "Import Backup")[0];
  assert.ok(importBtn, "Onboarding card must have Import Backup button");
  importBtn.click();
  const backRow = findAll(rootEl, (n) => n.classList?.contains("cc-onboarding-back"))[0];
  assert.ok(backRow && !backRow.classList.contains("hidden"), "Back to Create Cluster row must show during empty backup import");
  const backBtn = findAll(backRow, (n) => n.tagName === "BUTTON")[0];
  backBtn.click();
  assert.ok(backRow.classList.contains("hidden"), "Clicking Back must return to onboarding card");
  const emptyCardsAfterBack = findAll(rootEl, (n) => n.classList?.contains("cc-empty-card") && !n.classList?.contains("hidden"));
  assert.equal(emptyCardsAfterBack.length, 1, "Onboarding card must be visible again after clicking Back");

  // Now create a cluster and confirm 3-tab bar and cluster controls appear
  const rec = await mgr.createCluster({ name: "Three Tab UX" });
  const peerNode = cryptoCore.generateNodeIdentity();
  ui.updateState(mgr.getState());
  assert.ok(!tabBarEl.classList.contains("hidden"), "Tab bar must appear once a cluster exists");
  assert.ok(emptyTitleEl.classList.contains("hidden"), "Empty header title must hide once a cluster exists");

  // Confirm ZERO native <select> elements exist anywhere in mounted DOM
  const nativeSelects = findAll(rootEl, (n) => n.tagName === "SELECT");
  assert.equal(nativeSelects.length, 0, "Mounted Cluster Console DOM must contain ZERO native <select> elements");

  // Confirm 4 tabs exist and default tab is Nodes
  const tabBtns = findAll(rootEl, (n) => n.classList?.contains("cc-tab-btn"));
  assert.equal(tabBtns.length, 4, "Must render 4 primary tabs (Nodes, Traffic, Database, Keys)");
  assert.equal(ui.getActiveTab(), "nodes");

  // Nodes tab must NOT contain Drain button (Drain belongs in Traffic tab)
  const nodesPaneEl = findAll(rootEl, (n) => n.classList?.contains("cc-tab-pane"))[0];
  const drainInNodes = findAll(nodesPaneEl, (n) => n.tagName === "BUTTON" && (n.textContent === "Drain" || n.textContent === "Resume"));
  assert.equal(drainInNodes.length, 0, "Drain button must live in Traffic tab, not Nodes tab");

  // Add Node panel exposes Scale live vs Stage standby pool intent buttons
  const poolBtns = findAll(rootEl, (n) => n.dataset?.pool === "live" || n.dataset?.pool === "standby");
  assert.equal(poolBtns.length, 2, "Add Node must expose Scale live and Stage standby target pool selector");

  // With 1 web node: Traffic tab shows live flow visualizer, Accepting traffic badge, and disables Switch when standby is empty
  ui.switchTab("traffic");
  assert.equal(ui.getActiveTab(), "traffic");
  const flowEl = findAll(rootEl, (n) => n.classList?.contains("cc-flow-diagram"))[0];
  assert.ok(flowEl && flowEl.children.length >= 2, "Traffic tab must render live traffic flow visualizer even with 1 web node");
  const bgSwitchBtn1 = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent.includes("Stage a Green node first"))[0];
  assert.ok(bgSwitchBtn1 && bgSwitchBtn1.disabled, "Switch to Green must be disabled when Green standby pool has 0 ready nodes");

  // With 2 connected web nodes: Traffic tab shows Drain on self row, enables Switch to Green (1 node), and exposes custom slot dropdowns
  const twoNodes = [
    { nodeId: rec.nodeIdentity.nodeId, label: "node-1", role: "control", variant: "blue", viewerCount: 1 },
    { nodeId: peerNode.nodeId, label: "node-2", role: "web", variant: "green", viewerCount: 0 },
  ];
  ui.updateState({ ...mgr.getState(), connectionState: "connected", nodes: twoNodes });

  const trafficPaneEl = findAll(rootEl, (n) => n.classList?.contains("cc-tab-pane"))[1];
  const drainInTraffic = findAll(trafficPaneEl, (n) => n.tagName === "BUTTON" && n.textContent === "Drain");
  assert.equal(drainInTraffic.length, 1, "Drain button must appear in Traffic tab for connected self node");

  const bgSwitchBtn2 = findAll(trafficPaneEl, (n) => n.tagName === "BUTTON" && n.textContent === "Switch to Green (1 node)")[0];
  assert.ok(bgSwitchBtn2 && !bgSwitchBtn2.disabled, "Switch to Green must enable once Green has a ready node");

  // Blue/Green actions row hides Move button when standby pool has 0 viewers (no clutter, no checkbox)
  const bgActionsEl = findAll(trafficPaneEl, (n) => n.classList?.contains("cc-bg-actions"))[0];
  assert.ok(bgActionsEl, "Blue/Green actions row must exist");
  const bgMoveBtnHidden = findAll(bgActionsEl, (n) => n.tagName === "BUTTON")[1];
  assert.ok(bgMoveBtnHidden && bgMoveBtnHidden.classList.contains("hidden"), "Move viewers button must stay hidden when standby has 0 viewers");
  const bgCheckboxes = findAll(bgActionsEl, (n) => n.tagName === "INPUT" && n.type === "checkbox");
  assert.equal(bgCheckboxes.length, 0, "Blue/Green actions row must not render redundant checkbox");

  // Once switched to Green while 1 viewer remains on Blue, contextual Move button appears with exact count
  const greenPol = await mgr.setBlueGreen("green");
  ui.updateState({ ...mgr.getState(), routingPolicy: greenPol, connectionState: "connected", nodes: twoNodes });
  assert.ok(!bgMoveBtnHidden.classList.contains("hidden") && !bgMoveBtnHidden.disabled, "Contextual Move button must appear when standby pool still has viewers");
  assert.equal(bgMoveBtnHidden.textContent, "Move 1 Blue viewer to Green");

  // Restore Blue active for the slot-dropdown assertion below
  const bluePol = await mgr.setBlueGreen("blue");
  ui.updateState({ ...mgr.getState(), routingPolicy: bluePol, connectionState: "connected", nodes: twoNodes });

  const acceptingText = findAll(flowEl, (n) => typeof n.textContent === "string" && n.textContent.includes("Live, 100% traffic"));
  assert.ok(acceptingText.length >= 1, "Flow visualizer must explicitly label the Live 100% traffic pool");

  const slotWidgets = findAll(rootEl, (n) => n.classList?.contains("cc-node-slot-dd"));
  assert.ok(slotWidgets.length >= 2, "2-node cluster must render custom slot dropdowns for web nodes");

  // Click 'canary' menu item on first node slot dropdown -> triggers manager.assignNodeSlot live!
  const canaryBtn = findAll(slotWidgets[0], (n) => n.dataset?.value === "canary")[0];
  assert.ok(canaryBtn, "Slot dropdown must expose Canary menu item");
  canaryBtn.click();
  await new Promise((r) => setTimeout(r, 40));

  const updatedState = mgr.getState();
  assert.equal(
    updatedState.routingPolicy?.payload?.nodeSlots?.[rec.nodeIdentity.nodeId],
    "canary",
    "Clicking Canary in custom slot dropdown must persist signed nodeSlots update"
  );

  // Clicking Keys tab shows Browser Vault, Transfer Backup File, and Danger Zone
  ui.switchTab("keys");
  assert.equal(ui.getActiveTab(), "keys");
  const allTitles = findAll(rootEl, (n) => n.classList?.contains("cc-panel-title")).map((n) => n.textContent);
  assert.ok(allTitles.includes("Browser Vault"));
  assert.ok(allTitles.includes("Transfer Backup File"));
  assert.ok(allTitles.includes("Share Link & Danger Zone"));

  ui.destroy();
  mgr.destroy();
});

test("19.9 Wildcard phx.direct subdomain share URL emission, parsing, and fail-closed validation", async () => {
  const cid = clusterRoot.clusterId;
  const otherCid = otherRoot.clusterId;
  const key = clusterRoot.viewerKey;

  // 1. parseClusterShareLocation with clusterShareBaseHost: "phx.direct"
  assert.deepEqual(
    cryptoCore.parseClusterShareLocation(`https://${cid}.phx.direct/#k=${key}`, {
      clusterShareBaseHost: "phx.direct",
    }),
    {
      mode: "cluster",
      clusterId: cid,
      roomId: "",
      viewerKey: key,
      requestedVariant: null,
      urlStyle: "subdomain",
    }
  );
  assert.deepEqual(
    cryptoCore.parseClusterShareLocation(`https://${cid}.phx.direct/?variant=green#k=${key}`, {
      clusterShareBaseHost: "phx.direct",
    }),
    {
      mode: "cluster",
      clusterId: cid,
      roomId: "",
      viewerKey: key,
      requestedVariant: "green",
      urlStyle: "subdomain",
    }
  );

  // Subdomain mismatch, multi-level, apex, and /s/ or /c/ paths on phx.direct all fail closed
  for (const badUrl of [
    `https://${cid}.phx.direct/?cluster=${otherCid}#k=${key}`,
    `https://${cid}.phx.direct/c/${cid}#k=${key}`,
    `https://${cid}.phx.direct/s/room_abc123456789#k=${key}`,
    `https://evil.${cid}.phx.direct/#k=${key}`,
    `https://${cid}.evil.phx.direct/#k=${key}`,
    `https://phx.direct/#k=${key}`,
    `https://www.phx.direct/#k=${key}`,
  ]) {
    const parsed = cryptoCore.parseClusterShareLocation(badUrl, { clusterShareBaseHost: "phx.direct" });
    assert.equal(parsed.clusterId, "", `Expected empty clusterId for ${badUrl}`);
    assert.equal(parsed.roomId, "", `Expected empty roomId for ${badUrl}`);
  }

  // Non-phx.direct hosts keep /s/<roomId> and staging /c/<clusterId> intact
  assert.equal(
    cryptoCore.parseClusterShareLocation("https://live.phx.page/s/room_abc123456789#k=roomSecret1234567890", {
      clusterShareBaseHost: "phx.direct",
    }).roomId,
    "room_abc123456789"
  );
  assert.equal(
    cryptoCore.parseClusterShareLocation(`https://live-staging.phx.page/c/${cid}#k=${key}`, {
      clusterShareBaseHost: "phx.direct",
    }).clusterId,
    cid
  );

  // 2. createClusterManager emits clean https://<clusterId>.phx.direct/ for open/approval and #k=<viewerKey> for secret mode
  const prodStore = createClusterStore({ forceMemory: true });
  const prodMgr = createClusterManager({
    store: prodStore,
    signalUrl: "wss://signal.phx.page/__signal",
    shareOrigin: "https://live.phx.page",
    clusterShareBaseHost: "phx.direct",
  });
  await prodMgr.init();
  const created = await prodMgr.createCluster({ name: "Prod Subdomain", label: "web-1" });
  const cleanShareUrl = prodMgr.getState().activeCluster.shareUrl;
  assert.equal(cleanShareUrl, `https://${created.clusterId}.phx.direct/`);
  assert.equal(prodMgr.getClusterShareUrl(created.clusterId), cleanShareUrl);
  assert.equal(
    prodMgr.getClusterShareUrl(created.clusterId, { variant: "canary" }),
    `https://${created.clusterId}.phx.direct/?variant=canary`
  );
  // Switching to secret mode appends #k=<viewerKey> and supports key rotation
  prodMgr.setApprovalMode("secret");
  const secretShareUrl = prodMgr.getState().activeCluster.shareUrl;
  assert.equal(secretShareUrl, `https://${created.clusterId}.phx.direct/#k=${created.viewerKey}`);
  assert.equal(
    prodMgr.getClusterShareUrl(created.clusterId, { variant: "canary" }),
    `https://${created.clusterId}.phx.direct/?variant=canary#k=${created.viewerKey}`
  );
  const rotated = await prodMgr.rotateViewerKey(created.clusterId);
  assert.equal(rotated.shareUrl, `https://${created.clusterId}.phx.direct/#k=${rotated.viewerKey}`);
  assert.equal(prodMgr.getState().activeCluster.shareUrl, rotated.shareUrl);
  // Switching back to approval keeps URL clean without #k=
  prodMgr.setApprovalMode("approval");
  assert.equal(prodMgr.getState().activeCluster.shareUrl, `https://${created.clusterId}.phx.direct/`);
  prodMgr.destroy();

  // 3. Invalid or blank clusterShareBaseHost falls back cleanly to shareOrigin/c/<clusterId>
  for (const invalidHost of ["", "*.phx.direct", "https://phx.direct", "localhost", "phx.direct:8443"]) {
    const fbStore = createClusterStore({ forceMemory: true });
    const fbMgr = createClusterManager({
      store: fbStore,
      signalUrl: "wss://signal-staging.phx.page/__signal",
      shareOrigin: "https://live-staging.phx.page",
      clusterShareBaseHost: invalidHost,
      approvalMode: "secret",
    });
    await fbMgr.init();
    const rec = await fbMgr.createCluster({ name: "Fallback Cluster", label: "web-1" });
    const expectedPathUrl = `https://live-staging.phx.page/c/${rec.clusterId}#k=${rec.viewerKey}`;
    assert.equal(
      fbMgr.getState().activeCluster.shareUrl,
      expectedPathUrl,
      `Expected path fallback for invalid clusterShareBaseHost=${JSON.stringify(invalidHost)}`
    );
    assert.equal(fbMgr.getClusterShareUrl(rec.clusterId), expectedPathUrl);
    fbMgr.setApprovalMode("open");
    assert.equal(fbMgr.getState().activeCluster.shareUrl, `https://live-staging.phx.page/c/${rec.clusterId}`);
    fbMgr.destroy();
  }
});

test("20.M6 Console Option A rendering: Sync from <liveTag> only on Stale standby, zero checkbox on Switch, runExclusive dedup, and 0 DOM mutations on unchanged fingerprint", async () => {
  function makeInteractiveMockDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      let textVal = "";
      const node = {
        tagName: String(tag || "").toUpperCase(),
        namespaceURI: ns,
        style: {},
        dataset: {},
        children,
        disabled: false,
        type: "",
        value: "",
        title: "",
        href: "",
        checked: false,
        get firstChild() { return children[0] || null; },
        get textContent() {
          if (children.length === 0) return textVal;
          return children.map((c) => c.textContent || "").join("");
        },
        set textContent(v) {
          textVal = String(v ?? "");
          children.length = 0;
        },
        get className() { return Array.from(classes).join(" "); },
        set className(val) {
          classes.clear();
          for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
        },
        classList: {
          add(...cs) { cs.forEach((c) => classes.add(c)); },
          remove(...cs) { cs.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) classes.delete(c);
              else classes.add(c);
            } else if (force) {
              classes.add(c);
            } else {
              classes.delete(c);
            }
          },
          contains(c) { return classes.has(c); },
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) {
          const idx = children.indexOf(ch);
          if (idx >= 0) children.splice(idx, 1);
          return ch;
        },
        focus() {},
        select() {},
        click() {
          if (this.disabled) return;
          for (const fn of listeners.get("click") || []) {
            fn({ target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} });
          }
        },
      };
      return node;
    }
    return {
      activeElement: null,
      createElement: (t) => makeEl(t),
      createElementNS: (ns, t) => makeEl(t, ns),
    };
  }

  function findAll(root, pred, out = []) {
    if (!root) return out;
    if (pred(root)) out.push(root);
    for (const ch of root.children || []) findAll(ch, pred, out);
    return out;
  }

  const doc = makeInteractiveMockDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");

  const syncCalls = [];
  let releaseSync = null;
  let retryCalls = 0;
  let releaseRetry = null;

  const baseState = {
    activeClusterId: "cl_opt_a",
    clusters: [{ clusterId: "cl_opt_a", name: "Opt A Cluster", isController: true }],
    activeCluster: {
      clusterId: "cl_opt_a",
      name: "Opt A Cluster",
      isController: true,
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      shareUrl: "https://live.phx.page/#cl_opt_a",
    },
    connectionState: "connected",
    draining: false,
    nodes: [
      { nodeId: "aaaaaaaaaaaaaaaa", label: "blue-1", role: "control", variant: "blue", viewerCount: 2 },
      { nodeId: "bbbbbbbbbbbbbbbb", label: "green-1", role: "web", variant: "green", viewerCount: 0 },
    ],
    routingPolicy: {
      payload: {
        policyEpoch: 2,
        mode: "blue-green",
        activeVariant: "blue",
        weights: { blue: 100, green: 0 },
        nodeSlots: {},
      },
    },
    tagCodeState: {
      blue: { tag: "blue", codeEpoch: 14, codeHash: "a1b2c3d4" + "0".repeat(56), baseCodeHash: null, lastRebaseFromTag: null },
      green: { tag: "green", codeEpoch: 9, codeHash: "f0e1d2c3" + "0".repeat(56), baseCodeHash: "9".repeat(64), lastRebaseFromTag: "blue" },
    },
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: {
        status: "Stale",
        label: "Stale",
        action: { kind: "sync-from", sourceTag: "blue", label: "Sync from blue" },
      },
    },
    pendingEnrollments: [],
    activeInvite: null,
    mesh: { beamReady: true, peers: {} },
    vaultStatus: { mode: "ram", locked: false, hasEncryptedVault: false },
  };

  let curState = structuredClone(baseState);
  const stubMgr = {
    getState: () => curState,
    async syncTagFrom(targetTag, sourceTag) {
      syncCalls.push({ targetTag, sourceTag });
      await new Promise((resolve) => { releaseSync = resolve; });
    },
    async retryTagCodeSync() {
      retryCalls += 1;
      await new Promise((resolve) => { releaseRetry = resolve; });
    },
    async setBlueGreen() {},
    triggerRerouteViewers() {},
  };

  const ui = createClusterConsole({ modalEl, rootEl, manager: stubMgr, doc });
  ui.open();

  // Switch to Traffic tab
  const trafficTabBtn = findAll(rootEl, (n) => n.classList?.contains("cc-tab-btn") && n.dataset?.tab === "traffic")[0];
  assert.ok(trafficTabBtn, "Traffic tab button must exist");
  trafficTabBtn.click();

  // 1. Stale standby renders Sync from blue ONLY on Stale pool, never on Live pool
  const syncBtns = findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn"));
  assert.equal(syncBtns.length, 1, "Exactly one Sync from button must render on Stale standby pool");
  assert.equal(syncBtns[0].textContent, "Sync from blue");
  assert.equal(syncBtns[0].dataset.targetTag, "green");
  assert.equal(syncBtns[0].dataset.sourceTag, "blue");

  const pools = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool"));
  const bluePool = pools.find((p) => p.dataset.tag === "blue");
  const greenPool = pools.find((p) => p.dataset.tag === "green");
  assert.equal(findAll(bluePool, (n) => n.classList?.contains("cc-sync-from-btn")).length, 0, "Live pool must never render Sync from button");
  assert.equal(findAll(greenPool, (n) => n.classList?.contains("cc-sync-from-btn")).length, 1, "Stale standby pool must render Sync from button");

  const bluePill = findAll(bluePool, (n) => n.classList?.contains("cc-sync-pill"))[0];
  const blueFlowStatus = findAll(bluePool, (n) => n.classList?.contains("cc-flow-status"))[0];
  const greenPill = findAll(greenPool, (n) => n.classList?.contains("cc-sync-pill"))[0];
  assert.equal(bluePill, undefined, "Accepting Live pool must not render a duplicate Live code-sync pill");
  assert.equal(blueFlowStatus?.title, "rev 14 (a1b2c3d4)", "Live pool status badge should carry code revision tooltip");
  assert.ok(greenPill?.classList.contains("is-stale") && greenPill.textContent === "Stale");
  assert.equal(greenPill.title, "rev 9 (f0e1d2c3) from blue");
  assert.equal(/[—–·：:]/.test(greenPill.title), false, "Tooltip must contain zero banned punctuation");

  // 2. Option A: Blue/Green Switch controls have ZERO sync checkbox
  const bgActions = findAll(rootEl, (n) => n.classList?.contains("cc-bg-actions"))[0];
  assert.ok(bgActions, "Blue/Green actions row must exist");
  const checkboxesInBg = findAll(bgActions, (n) => n.tagName === "INPUT" && n.type === "checkbox");
  assert.equal(checkboxesInBg.length, 0, "Switch controls must have zero sync checkbox");

  // 3. Unchanged fingerprint performs 0 DOM mutations in Traffic flow & Nodes list
  const flowEl = findAll(rootEl, (n) => n.classList?.contains("cc-flow-diagram"))[0];
  const flowChildrenBefore = flowEl.children.slice();
  const nodesListEl = findAll(rootEl, (n) => n.classList?.contains("cc-nodes-list"))[0];
  const nodeCardsBefore = nodesListEl.children.slice();
  ui.updateState(structuredClone(curState));
  assert.equal(flowEl.children[0], flowChildrenBefore[0], "Unchanged Traffic fingerprint must perform 0 DOM mutations");
  assert.equal(nodesListEl.children[0], nodeCardsBefore[0], "Unchanged Nodes fingerprint must perform 0 DOM mutations");

  // 4. Double-click on Sync from blue is deduplicated by runExclusive
  syncBtns[0].click();
  const syncBtnAfterFirstClick = findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn"))[0];
  assert.equal(syncBtnAfterFirstClick.disabled, true, "Sync from button must disable while in flight");
  syncBtnAfterFirstClick.click();
  assert.equal(syncCalls.length, 1, "Double-click on Sync from must invoke syncTagFrom exactly once");
  assert.deepEqual(syncCalls[0], { targetTag: "green", sourceTag: "blue" });
  releaseSync();
  await new Promise((r) => setTimeout(r, 10));
  // B-L4: Sync from button remains disabled until status leaves Stale or epoch/hash advances
  const syncBtnAfterResolve = findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn"))[0];
  assert.equal(syncBtnAfterResolve?.disabled, true, "Sync from button must stay disabled until rebase lands");

  // 5. Synced and Staged standby pools NEVER render Sync from button
  for (const [status, cssCls] of [["Synced", "is-synced"], ["Staged", "is-staged"]]) {
    curState = {
      ...structuredClone(baseState),
      tagReleaseStatus: {
        blue: { status: "Live", label: "Live" },
        green: { status, label: status },
      },
    };
    ui.updateState(curState);
    assert.equal(findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn")).length, 0, `${status} pool must never render Sync from button`);
    const gPool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset.tag === "green")[0];
    const pill = findAll(gPool, (n) => n.classList?.contains("cc-sync-pill"))[0];
    assert.ok(pill?.classList.contains(cssCls), `Expected ${cssCls} pill for ${status}`);
  }

  // 6. MEDIUM-4 / B-M15: Retry Sync renders ONLY on local node / local tag, NEVER on remote node / remote tag
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: { status: "Error", label: "Error", reason: "STALLED", nodeId: "bbbbbbbbbbbbbbbb" },
    },
  };
  ui.updateState(curState);
  const gErrPool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset.tag === "green")[0];
  assert.equal(
    findAll(gErrPool, (n) => n.classList?.contains("cc-sync-retry-btn")).length,
    0,
    "Non-local tag pool must never render Retry Sync button"
  );
  const remoteNodeCard = findAll(nodesListEl, (n) => n.classList?.contains("cc-node-card") && !n.classList?.contains("is-self"))[0];
  assert.equal(
    findAll(remoteNodeCard, (n) => n.classList?.contains("cc-sync-retry-btn")).length,
    0,
    "Remote node card must never render Retry Sync button"
  );

  // When local tag (blue) is in Error state, Retry Sync renders on local pool & self card and deduplicates via runExclusive
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Error", label: "Error", reason: "STALLED", nodeId: "aaaaaaaaaaaaaaaa" },
      green: { status: "Synced", label: "Synced" },
    },
  };
  ui.updateState(curState);
  const bErrPool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset.tag === "blue")[0];
  const retryBtn = findAll(bErrPool, (n) => n.classList?.contains("cc-sync-retry-btn"))[0];
  assert.ok(retryBtn, "Local tag Error pool must render Retry Sync button");
  const selfNodeCard = findAll(nodesListEl, (n) => n.classList?.contains("cc-node-card") && n.classList?.contains("is-self"))[0];
  assert.equal(
    findAll(selfNodeCard, (n) => n.classList?.contains("cc-sync-retry-btn")).length,
    1,
    "Local self node card must render Retry Sync button when local tag is Error"
  );
  retryBtn.click();
  const retryBtnInFlight = findAll(bErrPool, (n) => n.classList?.contains("cc-sync-retry-btn"))[0];
  retryBtnInFlight.click();
  assert.equal(retryCalls, 1, "Double-click on Retry Sync must invoke retryTagCodeSync once");
  releaseRetry();
  await new Promise((r) => setTimeout(r, 10));

  // 7. B-L3: Progress percentage ticks do NOT tear down Nodes list cards / open dropdowns
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: { status: "Syncing...", label: "Syncing... 15%", pct: 15 },
    },
  };
  ui.updateState(curState);
  const cardsAt15 = nodesListEl.children.slice();
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: { status: "Syncing...", label: "Syncing... 70%", pct: 70 },
    },
  };
  ui.updateState(curState);
  assert.equal(nodesListEl.children[0], cardsAt15[0], "Progress pct tick must not tear down node cards or slot dropdowns");
  const greenPillUpdated = findAll(nodesListEl, (n) => n.classList?.contains("cc-sync-pill")).find((p) => p.textContent.includes("70%"));
  assert.ok(greenPillUpdated, "Progress pct tick must update sync pill text in place");

  ui.destroy();
});

test("21.9 Stage 3 Console quiet 1-node topbar rule (live + error), honest fallback status, explicit Switch live traffic action, and Join as Node 2", async () => {
  // 1. Unit checks for getNodeTrafficStatus fallback across blue-green, ab-weighted, and manual-pin
  const blueCtrl = { nodeId: "aaaaaaaaaaaaaaaa", label: "node-1", role: "control", variant: "blue", viewerCount: 0 };
  const greenWeb = { nodeId: "bbbbbbbbbbbbbbbb", label: "node-2", role: "web", variant: "green", viewerCount: 0 };

  const bgGreenActive = { payload: { mode: "blue-green", activeVariant: "green", weights: { blue: 0, green: 100 } } };
  const fbBlue = getNodeTrafficStatus(blueCtrl, bgGreenActive, [blueCtrl]);
  assert.equal(fbBlue.state, "fallback");
  assert.equal(fbBlue.label, "Accepting traffic (fallback)");
  assert.equal(fbBlue.isFallback, true);

  const normalWithGreen = getNodeTrafficStatus(blueCtrl, bgGreenActive, [blueCtrl, greenWeb]);
  assert.equal(normalWithGreen.state, "standby");
  assert.equal(normalWithGreen.isFallback, false);

  const abGreenOnly = { payload: { mode: "ab-weighted", weights: { blue: 0, green: 100 } } };
  const fbAb = getNodeTrafficStatus(blueCtrl, abGreenOnly, [blueCtrl]);
  assert.equal(fbAb.state, "fallback");
  assert.equal(fbAb.label, "Accepting traffic (fallback)");

  const pinOffline = { payload: { mode: "manual-pin", pinnedNodeId: "cccccccccccccccc" } };
  const fbPin = getNodeTrafficStatus(blueCtrl, pinOffline, [blueCtrl]);
  assert.equal(fbPin.state, "fallback");
  assert.equal(fbPin.label, "Accepting traffic (fallback)");

  // 2. Interactive Console checks (quiet 1-node topbar, fallback switch button, passphrase branching, recovery key, Join as Node 2)
  function makeDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      return {
        tagName: String(tag).toUpperCase(),
        namespaceURI: ns,
        children,
        dataset: {},
        style: {},
        value: "",
        checked: false,
        disabled: false,
        readOnly: false,
        href: "",
        title: "",
        id: "",
        placeholder: "",
        autocomplete: "",
        textContent: "",
        get firstChild() { return children[0] || null; },
        get className() { return Array.from(classes).join(" "); },
        set className(val) {
          classes.clear();
          for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
        },
        classList: {
          add(...cs) { cs.forEach((c) => classes.add(c)); },
          remove(...cs) { cs.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
            else if (force) classes.add(c);
            else classes.delete(c);
          },
          contains(c) { return classes.has(c); },
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
        focus() {},
        select() {},
        click() {
          for (const fn of listeners.get("click") || []) fn({ target: this, stopPropagation() {} });
        },
      };
    }
    return { activeElement: null, createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }
  function findAll(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) findAll(ch, pred, out);
    return out;
  }

  const doc = makeDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarBtn = doc.createElement("button");
  const topbarDot = doc.createElement("span");
  const topbarLabel = doc.createElement("span");

  const switchedSlots = [];
  const joinNode2Calls = [];
  const unlockCalls = [];
  const importCalls = [];
  let taintedFlag = false;

  let st = {
    clusters: [{
      clusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
      name: "Stage3 App",
      isController: true,
      isEphemeral: false,
      role: "control",
      variant: "blue",
      nodeId: blueCtrl.nodeId,
      label: "node-1",
      shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890",
      knownNodes: { [blueCtrl.nodeId]: { nodeId: blueCtrl.nodeId, role: "control", variant: "blue" } },
    }],
    activeClusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
    activeCluster: {
      clusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
      name: "Stage3 App",
      isController: true,
      isEphemeral: false,
      role: "control",
      variant: "blue",
      nodeId: blueCtrl.nodeId,
      label: "node-1",
      shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890",
      knownNodes: { [blueCtrl.nodeId]: { nodeId: blueCtrl.nodeId, role: "control", variant: "blue" } },
    },
    connectionState: "connected",
    approvalMode: "approval",
    nodes: [blueCtrl],
    routingPolicy: bgGreenActive,
    pendingEnrollments: [],
    activeInvite: null,
    mesh: null,
    vaultStatus: { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false },
  };

  const stubMgr = {
    getState: () => st,
    async setBlueGreen(slot) { switchedSlots.push(slot); },
    async joinLocalClusterAsMember(cid, opts) {
      joinNode2Calls.push({ cid, opts });
      return { clusterId: cid, nodeId: greenWeb.nodeId, label: "node-2", variant: "green" };
    },
    async unlockEncryptedVault(pass) { unlockCalls.push(pass); },
    async resetEncryptedVault() {},
    async importClusterBackup(blob, pass, opts) {
      importCalls.push({ blob, pass, opts });
      return { count: 1 };
    },
    async exportClusterBackup() { return "{}"; },
  };

  const ui = createClusterConsole({
    modalEl,
    rootEl,
    manager: stubMgr,
    topbarBtnEl: topbarBtn,
    topbarDotEl: topbarDot,
    topbarLabelEl: topbarLabel,
    isSessionTainted: () => taintedFlag,
    doc,
  });

  // Quiet 1-node topbar on connected live AND on error
  assert.equal(topbarLabel.textContent, "Cluster");
  assert.equal(topbarDot.classList.contains("hidden"), true, "1-node live topbar must suppress green dot");
  assert.equal(topbarBtn.classList.contains("is-cluster-live"), false);

  st = { ...st, connectionState: "error", nodes: [] };
  ui.updateState(st);
  assert.equal(topbarLabel.textContent, "Cluster");
  assert.equal(topbarDot.classList.contains("hidden"), true, "1-node error topbar must suppress red error dot");

  // 2-node live topbar shows Cluster (2) + green live dot
  st = {
    ...st,
    connectionState: "connected",
    nodes: [blueCtrl, greenWeb],
    activeCluster: {
      ...st.activeCluster,
      knownNodes: {
        [blueCtrl.nodeId]: { nodeId: blueCtrl.nodeId },
        [greenWeb.nodeId]: { nodeId: greenWeb.nodeId },
      },
    },
  };
  ui.updateState(st);
  assert.equal(topbarLabel.textContent, "Cluster (2)");
  assert.equal(topbarDot.classList.contains("is-live"), true);

  // Back to 1-node fallback (activeVariant=green, only blue controller online)
  st = { ...st, connectionState: "connected", nodes: [blueCtrl] };
  ui.open();
  ui.updateState(st);

  const fallbackBtn = findAll(rootEl, (n) => n.classList?.contains("cc-fallback-switch-btn"))[0];
  assert.ok(fallbackBtn, "Fallback banner switch button must exist");
  assert.equal(fallbackBtn.textContent, "Switch live traffic to Blue");
  fallbackBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(switchedSlots, ["blue"], "Clicking Switch live traffic to Blue must call setBlueGreen('blue')");

  // Same-browser Join as Node 2 when unlocked permanent cluster is offline in Tab 2
  st = {
    ...st,
    connectionState: "offline",
    nodes: [],
    approvalMode: "approval",
    vaultStatus: { mode: "encrypted_idb", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  ui.updateState(st);
  const joinBtn = findAll(rootEl, (n) => n.classList?.contains("cc-join-node2-btn"))[0];
  assert.ok(joinBtn && !joinBtn.disabled, "Join as Node 2 button must be active for unlocked offline permanent cluster");
  joinBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(joinNode2Calls.length, 1);
  assert.equal(joinNode2Calls[0].opts.approvalMode, "approval", "Join as Node 2 must inherit approvalMode");

  // Keys tab passphrase branching requires >= 10 chars for new vault and allows >= 4 chars for unlock
  ui.switchTab("keys");
  st = {
    ...st,
    vaultStatus: { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false },
  };
  ui.updateState(st);
  const passInputs = findAll(rootEl, (n) => n.tagName === "INPUT" && n.type === "password");
  const vaultPassEl = passInputs[0];
  const vaultSubmitBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Save Encrypted in Browser")[0];
  assert.equal(vaultPassEl.autocomplete, "new-password");
  vaultPassEl.value = "short";
  vaultSubmitBtn.click();
  assert.equal(unlockCalls.length, 0, "New vault creation must reject < 10 char passphrase");

  const genKeyBtns = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Generate recovery key");
  assert.equal(genKeyBtns.length, 2, "Browser Vault and Replace Vault expose Generate recovery key (never duplicated in Export)");
  const randomFilePassBtns = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Random file password");
  assert.equal(randomFilePassBtns.length, 1, "Backup Export must use distinct Random file password button");
  for (const gb of [...genKeyBtns, ...randomFilePassBtns]) {
    assert.equal(gb.classList.contains("sm"), false, "Password generator buttons must match standard 32px control height");
  }
  genKeyBtns[0].click();
  assert.ok(vaultPassEl.value.length >= 26, "Generate recovery key must fill high-entropy key");
  vaultSubmitBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(unlockCalls.length, 1);

  // Unlock existing vault allows 4-char legacy passphrase and uses autocomplete=current-password
  st = {
    ...st,
    vaultStatus: { mode: "ram", locked: true, needsUnlock: true, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  ui.updateState(st);
  assert.equal(vaultPassEl.autocomplete, "current-password");
  assert.equal(vaultSubmitBtn.textContent, "Unlock Saved Clusters");
  vaultPassEl.value = "1234";
  vaultSubmitBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(unlockCalls.length, 2, "Unlocking existing vault must accept 4-char legacy passphrase");

  // Tainted session disables unlock & import
  taintedFlag = true;
  ui.updateState(st);
  assert.equal(vaultSubmitBtn.disabled, true, "Tainted session must disable vault unlock button");

  // Route A import passes pinTab false, requireEncryptedVault true, mintFreshNodeId true
  taintedFlag = false;
  st = {
    ...st,
    vaultStatus: { mode: "encrypted_idb", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  ui.updateState(st);
  const importModeBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Import from File")[0];
  assert.ok(importModeBtn, "Transfer Backup File must expose Import from File switcher");
  importModeBtn.click();
  const importPassEl = findAll(rootEl, (n) => n.tagName === "INPUT" && n.placeholder === "Backup file passphrase")[0];
  const backupTextEl = findAll(rootEl, (n) => n.tagName === "TEXTAREA" && n.placeholder.includes(".phx-vault.json"))[0];
  const importBackupBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Import Backup").at(-1);
  importPassEl.value = "valid-passphrase-123";
  backupTextEl.value = "{\"format\":\"phx.cluster.backup/1\"}";
  importBackupBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(importCalls.length, 1);
  assert.deepEqual(importCalls[0].opts, {
    pinTab: false,
    requireEncryptedVault: true,
    mintFreshNodeId: true,
  });

  ui.destroy();
});

test("21.10 Stale topbar indicator turns amber, hover popover shows traffic/policy + Sync from Green, and Stale standby never claims Ready to switch", async () => {
  const listeners = new Map();
  function makeEl(tag) {
    const classes = new Set();
    const attrs = new Map();
    const children = [];
    const elListeners = new Map();
    let text = "";
    const node = {
      tagName: String(tag).toUpperCase(),
      children,
      dataset: {},
      style: {},
      value: "",
      disabled: false,
      offsetWidth: 280,
      get className() { return Array.from(classes).join(" "); },
      set className(v) { classes.clear(); for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c); },
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        toggle: (c, f) => { const on = f !== undefined ? Boolean(f) : !classes.has(c); if (on) classes.add(c); else classes.delete(c); return on; },
        contains: (c) => classes.has(c),
      },
      get textContent() { return children.length ? children.map((c) => c.textContent).join("") : text; },
      set textContent(v) { children.length = 0; text = String(v ?? ""); },
      get firstChild() { return children[0] || null; },
      appendChild(c) { children.push(c); return c; },
      removeChild(c) { const i = children.indexOf(c); if (i >= 0) children.splice(i, 1); return c; },
      remove() {},
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) ?? null; },
      getBoundingClientRect: () => ({ top: 10, bottom: 40, left: 800, right: 900, width: 100, height: 30 }),
      addEventListener(ev, fn) { if (!elListeners.has(ev)) elListeners.set(ev, []); elListeners.get(ev).push(fn); },
      removeEventListener(ev, fn) { const a = elListeners.get(ev); if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
      dispatch(ev, payload = {}) { for (const fn of elListeners.get(ev) || []) fn(payload); },
      click() { if (!node.disabled) node.dispatch("click"); },
    };
    return node;
  }
  const body = makeEl("body");
  const doc = {
    body,
    defaultView: { innerWidth: 1280, addEventListener() {}, removeEventListener() {} },
    createElement: (t) => makeEl(t),
    addEventListener(ev, fn) { if (!listeners.has(ev)) listeners.set(ev, []); listeners.get(ev).push(fn); },
    removeEventListener() {},
  };
  function findAll(root, pred, out = []) {
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }

  const syncCalls = [];
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarBtnEl = doc.createElement("button");
  const topbarDotEl = doc.createElement("span");
  const topbarLabelEl = doc.createElement("span");

  const staleState = {
    clusters: [{ clusterId: "a".repeat(26), name: "Live Preview", isController: true, role: "control", variant: "blue", label: "node-1", nodeId: "n1" }],
    activeClusterId: "a".repeat(26),
    activeCluster: { clusterId: "a".repeat(26), name: "Live Preview", isController: true, role: "control", variant: "blue", label: "node-1", nodeId: "n1" },
    connectionState: "connected",
    nodes: [
      { nodeId: "n1", label: "node-1", role: "control", variant: "blue", viewerCount: 0 },
      { nodeId: "n2", label: "node-2", role: "control", variant: "green", viewerCount: 1 },
    ],
    routingPolicy: { payload: { policyEpoch: 2, mode: "blue-green", activeVariant: "green", weights: { blue: 0, green: 100 } } },
    tagCodeState: { blue: { codeEpoch: 1, codeHash: "1".repeat(64) }, green: { codeEpoch: 2, codeHash: "2".repeat(64) } },
    tagReleaseStatus: {
      green: { status: "Live" },
      blue: { status: "Stale", action: { kind: "sync-from", sourceTag: "green", label: "Sync from green" } },
    },
    pendingEnrollments: [],
  };

  const ui = createClusterConsole({
    modalEl, rootEl, topbarBtnEl, topbarDotEl, topbarLabelEl, doc,
    manager: {
      getState: () => staleState,
      syncTagFrom: async (target, source) => { syncCalls.push([target, source]); },
    },
  });
  ui.updateState(staleState);

  // 1. Topbar dot turns amber (is-stale) and button gets is-cluster-stale!
  assert.ok(topbarDotEl.classList.contains("is-stale"), "Stale local tab must render amber is-stale dot on topbar");
  assert.ok(topbarBtnEl.classList.contains("is-cluster-stale"), "Stale local tab must mark topbar button is-cluster-stale");

  // 2. Hovering topbar button reveals overview popover with traffic %, routing policy, and 1-click Sync from Green!
  topbarBtnEl.dispatch("mouseenter");
  await new Promise((r) => setTimeout(r, 150));
  const popover = findAll(body, (n) => n.id === "cluster-hover-popover")[0];
  assert.ok(popover && !popover.classList.contains("hidden"), "Hovering Cluster topbar button must show overview popover");
  const popTxt = popover.textContent;
  assert.ok(popTxt.includes("Standby, 0% traffic"), `Expected traffic share in popover, got: ${popTxt}`);
  assert.ok(popTxt.includes("Blue / Green, Green 100%"), `Expected routing policy in popover, got: ${popTxt}`);
  assert.ok(popTxt.includes("Blue is behind Green"), `Expected stale notice in popover, got: ${popTxt}`);
  const syncBtn = findAll(popover, (n) => n.tagName === "BUTTON" && n.textContent === "Sync from Green")[0];
  assert.ok(syncBtn, "Hover popover must include 1-click Sync from Green button");
  syncBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(syncCalls, [["blue", "green"]]);

  // 3. Traffic Flow marks Stale Blue pool with is-stale and Standby, 0% traffic (Outdated), never Ready to switch!
  ui.open();
  ui.switchTab("traffic");
  const bluePool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset?.tag === "blue")[0];
  assert.ok(bluePool.classList.contains("is-stale"), "Stale standby pool must have is-stale class");
  assert.equal(bluePool.classList.contains("is-ready"), false, "Stale standby pool must NOT glow green is-ready");
  assert.ok(bluePool.textContent.includes("Standby, 0% traffic (Outdated)"));
  assert.equal(bluePool.textContent.includes("Ready to switch"), false);

  ui.destroy();
});

test("21.11 Browser Vault unlocks pasted recovery key with whitespace, supports Enter submit, and Reset & Clear Vault wipes back to Session only", async () => {
  const { createInMemoryBlobDriver } = await import("../../public/__phx/cluster/vault_idb.js");
  const blobDriver = createInMemoryBlobDriver();
  const store = createClusterStore({ encryptedBlobDriver: blobDriver });
  const mgr = createClusterManager({ store });
  await mgr.init();
  await mgr.createCluster({ name: "Vault Wipe Test" });

  // 1. Save with a recovery key, lock, then unlock with stray leading/trailing whitespace & newline!
  const recKey = "PHX-ABCD-EFGH-IJKL-MNOP-QRST";
  await mgr.unlockEncryptedVault(recKey, { scryptParams: { N: 1024, r: 8, p: 1 } });
  await mgr.lockEncryptedVault();
  assert.equal(mgr.getVaultStatus().locked, true);

  await mgr.unlockEncryptedVault(`  ${recKey}\n`, { scryptParams: { N: 1024, r: 8, p: 1 } });
  assert.equal(mgr.getVaultStatus().locked, false, "Unlock must tolerate stray whitespace/newline on pasted recovery key");
  assert.equal(mgr.getState().clusters.length, 1);

  // 2. Lock again, then completely clear the encrypted vault WITHOUT needing the old passphrase!
  await mgr.lockEncryptedVault();
  assert.equal(mgr.getVaultStatus().hasEncryptedVault, true);
  await mgr.clearEncryptedVault();
  const stAfterClear = mgr.getVaultStatus();
  assert.equal(stAfterClear.hasEncryptedVault, false, "clearEncryptedVault must delete encrypted blob");
  assert.equal(stAfterClear.locked, false);
  assert.equal(stAfterClear.mode, "ram");
  assert.equal(await blobDriver.readPrimaryBlob(), null);

  // 3. UI check: Enter submits unlock, placeholder mentions recovery key, Reset & Clear Vault calls clearEncryptedVault
  function makeEl(tag) {
    const classes = new Set();
    const attrs = new Map();
    const children = [];
    const elListeners = new Map();
    let text = "";
    const node = {
      tagName: String(tag).toUpperCase(), children, dataset: {}, style: {}, value: "", disabled: false,
      get className() { return Array.from(classes).join(" "); },
      set className(v) { classes.clear(); for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c); },
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        toggle: (c, f) => { const on = f !== undefined ? Boolean(f) : !classes.has(c); if (on) classes.add(c); else classes.delete(c); return on; },
        contains: (c) => classes.has(c),
      },
      get textContent() { return children.length ? children.map((c) => c.textContent).join("") : text; },
      set textContent(v) { children.length = 0; text = String(v ?? ""); },
      get firstChild() { return children[0] || null; },
      appendChild(c) { children.push(c); return c; },
      removeChild(c) { const i = children.indexOf(c); if (i >= 0) children.splice(i, 1); return c; },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) ?? null; },
      addEventListener(ev, fn) { if (!elListeners.has(ev)) elListeners.set(ev, []); elListeners.get(ev).push(fn); },
      dispatch(ev, payload = {}) { for (const fn of elListeners.get(ev) || []) fn(payload); },
      click() { if (!node.disabled) node.dispatch("click"); },
    };
    return node;
  }
  function findAll(root, pred, out = []) {
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }
  const doc = { createElement: (t) => makeEl(t), createElementNS: (_ns, t) => makeEl(t) };
  const modalEl = doc.createElement("div");
  const rootEl = doc.createElement("div");
  const unlockCalls = [];
  let clearCalls = 0;
  const lockedState = {
    clusters: [], activeClusterId: null, activeCluster: null, connectionState: "offline",
    nodes: [], pendingEnrollments: [],
    vaultStatus: { mode: "ram", locked: true, needsUnlock: true, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  const ui = createClusterConsole({
    modalEl, rootEl, doc,
    manager: {
      getState: () => lockedState,
      unlockEncryptedVault: async (p) => { unlockCalls.push(p); },
      clearEncryptedVault: async () => { clearCalls += 1; },
    },
  });
  ui.open();
  ui.switchTab("keys");

  const passIn = findAll(rootEl, (n) => n.tagName === "INPUT" && n.type === "password")[0];
  assert.ok(passIn.placeholder.toLowerCase().includes("recovery key"), `Unlock input must mention recovery key (got: ${passIn.placeholder})`);
  passIn.value = "PHX-1234-5678-90AB";
  passIn.dispatch("keydown", { key: "Enter" });
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(unlockCalls, ["PHX-1234-5678-90AB"], "Pressing Enter in vault passphrase input must submit unlock");

  const chevrons = findAll(rootEl, (n) => n.getAttribute?.("class") === "cc-chevron-icon");
  assert.ok(chevrons.length >= 2, "Transfer Backup File and Offline Pairing must render crisp SVG chevrons");

  const clearBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Reset & Clear Vault")[0];
  assert.ok(clearBtn, "Locked Browser Vault must expose Reset & Clear Vault button");
  // Clicking twice rapidly must NEVER wipe without typing RESET (protects against double-clicking mice)
  clearBtn.click();
  const clearConfirmBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Clear Browser Vault")[0];
  assert.ok(clearConfirmBtn && clearConfirmBtn.disabled, "Clear Browser Vault must stay disabled until RESET is typed");
  clearConfirmBtn.click();
  assert.equal(clearCalls, 0, "Disabled confirm button must not clear vault on accidental click");
  const resetInput = findAll(rootEl, (n) => n.tagName === "INPUT" && n.placeholder === "Type RESET to confirm")[0];
  resetInput.value = "RESET";
  resetInput.dispatch("input");
  assert.equal(clearConfirmBtn.disabled, false, "Typing RESET must enable Clear Browser Vault");
  clearConfirmBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(clearCalls, 1, "Confirming with RESET must call manager.clearEncryptedVault()");

  // Local-only key custody note must be visible inside Browser Vault
  assert.ok(
    rootEl.textContent.includes("phx.page servers never store your keys"),
    "Browser Vault must clearly state keys stay strictly local in this browser"
  );

  // Delete Cluster must require typing the exact cluster name before confirming
  let deletedCid = null;
  const activeState = {
    clusters: [{ clusterId: "c".repeat(26), name: "Prod App", isController: true, role: "control", variant: "blue", label: "node-1", nodeId: "n1" }],
    activeClusterId: "c".repeat(26),
    activeCluster: { clusterId: "c".repeat(26), name: "Prod App", isController: true, role: "control", variant: "blue", label: "node-1", nodeId: "n1" },
    connectionState: "connected",
    nodes: [{ nodeId: "n1", label: "node-1", role: "control", variant: "blue", viewerCount: 0 }],
    routingPolicy: { payload: { policyEpoch: 1, mode: "blue-green", activeVariant: "blue", weights: { blue: 100, green: 0 } } },
    pendingEnrollments: [],
  };
  const modalEl2 = doc.createElement("div");
  const rootEl2 = doc.createElement("div");
  const ui2 = createClusterConsole({
    modalEl: modalEl2, rootEl: rootEl2, doc,
    manager: { getState: () => activeState, deleteCluster: async (cid) => { deletedCid = cid; } },
  });
  ui2.open();
  ui2.switchTab("keys");
  const delBtn = findAll(rootEl2, (n) => n.tagName === "BUTTON" && n.textContent === "Delete Cluster")[0];
  delBtn.click();
  const delConfirm = findAll(rootEl2, (n) => n.tagName === "BUTTON" && n.textContent === "Confirm Delete")[0];
  assert.ok(delConfirm && delConfirm.disabled, "Confirm Delete must stay disabled until exact cluster name is typed");
  const delInput = findAll(rootEl2, (n) => n.tagName === "INPUT" && n.placeholder === "Prod App")[0];
  delInput.value = "wrong";
  delInput.dispatch("input");
  assert.equal(delConfirm.disabled, true);
  delInput.value = "Prod App";
  delInput.dispatch("input");
  assert.equal(delConfirm.disabled, false);
  delConfirm.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(deletedCid, "c".repeat(26));

  // Traffic Flow uses SVG Bezier connectors + percentage pills (zero ASCII > arrows) and marks previewed draft mode
  ui2.switchTab("traffic");
  const svgs = findAll(rootEl2, (n) => n.getAttribute?.("class") === "cc-flow-svg");
  assert.equal(svgs.length, 1, "Traffic Flow must render smooth SVG Bezier connector graphic");
  assert.equal(findAll(rootEl2, (n) => n.classList?.contains("cc-flow-arrow")).length, 0, "Old ASCII > flow arrows must be gone");
  const abTabBtn = findAll(rootEl2, (n) => n.tagName === "BUTTON" && n.dataset?.mode === "ab-weighted")[0];
  abTabBtn.click();
  const draftBanner = findAll(rootEl2, (n) => n.classList?.contains("cc-mode-draft-note"))[0];
  assert.ok(draftBanner && !draftBanner.classList.contains("hidden") && draftBanner.textContent.includes("Previewing A/B Split"));

  ui2.destroy();
  ui.destroy();
  mgr.destroy();
});
