import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as Y from "../../public/vendor/yjs.min.mjs";
import * as CM from "../../public/vendor/cm6.min.mjs";
import * as cryptoCore from "../../public/cluster_crypto.js";
import { createClusterStore } from "../../public/cluster_store.js";
import { createClusterManager } from "../../public/cluster_manager.js";
import { createClusterMesh } from "../../public/cluster_mesh.js";
import { createCrdtBufferSync } from "../../public/__phx/cluster/crdt_buffer_sync.js";
import { createPeerOpsSyncController } from "../../public/__phx/cluster/peer_ops_sync.js";
import { MESH_MSG_ADMIN_ACK } from "../../public/__phx/cluster/mesh_codec.js";
import { createTrafficTab } from "../../public/__phx/cluster/console_traffic_tab.js";
import {
  applyOpfsGuardAfterCodeSync,
  createEditorCodeSyncConflictHelper,
} from "../../public/__phx/ide/editor/cm6_yjs_binding.js";
import { createEditorWorkbench } from "../../public/__phx/ide/editor/workbench_core.js";
import { createVmFileOpsController } from "../../public/__phx/ide/vm/vm_file_ops.js";
import { createManagerAdapters } from "../../public/__phx/cluster/manager_adapters.js";
import {
  createClusterCodeSyncAdapter,
  applyOpfsGuardAfterCodeSync as adapterApplyOpfsGuard,
  sha256HexBrowser,
} from "../../public/__phx/ide/share/cluster_code_sync_adapter.js";
import { createSimulatedCodeSyncCluster, createMockRtcEnvironment, waitUntil } from "../helpers/cluster_fixtures.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;
const FORBIDDEN_SINK_RE = /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/;

function makeStubDom() {
  const createClassList = (el) => {
    const getSet = () =>
      new Set(
        String(el._className || "")
          .split(/\s+/)
          .filter(Boolean)
      );
    const setFrom = (s) => {
      el._className = Array.from(s).join(" ");
    };
    return {
      add(...cls) {
        const s = getSet();
        cls.forEach((c) => c && s.add(c));
        setFrom(s);
      },
      remove(...cls) {
        const s = getSet();
        cls.forEach((c) => s.delete(c));
        setFrom(s);
      },
      toggle(c, force) {
        const s = getSet();
        const next = force !== undefined ? Boolean(force) : !s.has(c);
        if (next) s.add(c);
        else s.delete(c);
        setFrom(s);
        return next;
      },
      contains(c) {
        return getSet().has(c);
      },
    };
  };

  function makeEl(tag) {
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    let textVal = "";
    const el = {
      tagName: String(tag || "div").toUpperCase(),
      _className: "",
      dataset: {},
      style: {
        _props: new Map(),
        setProperty(k, v) {
          this._props.set(k, v);
        },
      },
      children,
      parentNode: null,
      ownerDocument: null,
      disabled: false,
      checked: false,
      value: "",
      title: "",
      type: "",
      get className() {
        return el._className;
      },
      set className(v) {
        el._className = String(v ?? "");
      },
      get textContent() {
        return children.length === 0 ? textVal : children.map((c) => c.textContent).join("");
      },
      set textContent(v) {
        textVal = String(v ?? "");
        children.length = 0;
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      removeAttribute(k) {
        attrs.delete(k);
      },
      appendChild(ch) {
        if (ch) {
          ch.parentNode = el;
          children.push(ch);
        }
        return ch;
      },
      append(...nodes) {
        for (const n of nodes) el.appendChild(n);
      },
      insertBefore(node, ref) {
        if (!node) return node;
        node.parentNode = el;
        const idx = children.indexOf(ref);
        if (idx >= 0) children.splice(idx, 0, node);
        else children.push(node);
        return node;
      },
      replaceChildren(...nodes) {
        children.length = 0;
        for (const n of nodes) el.appendChild(n);
      },
      remove() {
        if (!el.parentNode) return;
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
        el.parentNode = null;
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const list = listeners.get(type);
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      },
      click() {
        if (el.disabled) return;
        for (const fn of [...(listeners.get("click") || [])]) {
          fn({ stopPropagation() {}, preventDefault() {}, target: el });
        }
      },
      querySelectorAll(selector) {
        const out = [];
        const walk = (node) => {
          for (const ch of node.children || []) {
            if (selector.startsWith(".") && ch.classList?.contains(selector.slice(1))) out.push(ch);
            walk(ch);
          }
        };
        walk(el);
        return out;
      },
      contains(target) {
        if (target === el) return true;
        return children.some((ch) => ch.contains?.(target));
      },
    };
    el.classList = createClassList(el);
    return el;
  }

  const doc = {
    activeElement: null,
    documentElement: makeEl("html"),
    head: makeEl("head"),
    body: makeEl("body"),
    createElement(tag) {
      const node = makeEl(tag);
      node.ownerDocument = doc;
      return node;
    },
    createElementNS(_ns, tag) {
      return doc.createElement(tag);
    },
    getElementById() {
      return null;
    },
    querySelectorAll() {
      return [];
    },
    addEventListener() {},
    removeEventListener() {},
  };
  doc.defaultView = {
    document: doc,
    addEventListener() {},
    removeEventListener() {},
  };
  return doc;
}

function extractViewPlugins(ext, out = []) {
  if (!ext) return out;
  if (Array.isArray(ext)) {
    for (const item of ext) extractViewPlugins(item, out);
  } else if (typeof ext.create === "function") {
    out.push(ext);
  }
  return out;
}

function extractUpdateListeners(state) {
  try {
    return state.facet(CM.EditorView.updateListener) || [];
  } catch {
    return [];
  }
}

function createHeadlessCmModule() {
  const createdViews = [];

  class HeadlessEditorView {
    constructor({ state, parent } = {}) {
      this.state = state;
      this.parent = parent || null;
      this.destroyed = false;
      this.setStateCalls = 0;
      this.measureCalls = 0;
      this._plugins = [];
      this._compSnapshots = new Map();
      this._reconcilePlugins(state);
      createdViews.push(this);
    }

    _reconcilePlugins(state) {
      for (const p of this._plugins) {
        if (typeof p.destroy === "function") p.destroy();
      }
      this._plugins = [];
      const visited = new Set();
      const collect = (val) => {
        if (!val || visited.has(val)) return;
        if (typeof val === "object") visited.add(val);
        if (Array.isArray(val)) {
          for (const x of val) collect(x);
        } else if (val instanceof CM.ViewPlugin) {
          this._plugins.push(val.create(this));
        } else if (val.extension) {
          collect(val.extension);
        } else if (val.inner) {
          collect(val.inner);
        }
      };
      // Inspect dynamic compartment configs inside CM6 EditorState
      const cfg = state?.config;
      if (cfg?.compartments instanceof Map) {
        for (const [comp, val] of cfg.compartments.entries()) {
          this._compSnapshots.set(comp, val);
          collect(val);
        }
      }
    }

    setState(nextState) {
      this.setStateCalls += 1;
      this.state = nextState;
      this._compSnapshots.clear();
      this._reconcilePlugins(nextState);
    }

    dispatch(spec) {
      if (this.destroyed) return;
      const tr =
        spec && spec.state && spec.startState && spec.changes
          ? spec
          : this.state.update(spec);
      const prevState = this.state;
      this.state = tr.state;

      // Detect compartment reconfigurations cleanly without recreating EditorState
      let compChanged = false;
      const nextComps = this.state?.config?.compartments;
      if (nextComps instanceof Map) {
        for (const [comp, val] of nextComps.entries()) {
          if (this._compSnapshots.get(comp) !== val) {
            compChanged = true;
            break;
          }
        }
      }
      if (compChanged) {
        this._reconcilePlugins(this.state);
      }

      const update = {
        view: this,
        state: tr.state,
        startState: prevState,
        changes: tr.changes,
        docChanged: tr.docChanged,
        selectionSet: Boolean(tr.selection),
        transactions: [tr],
      };
      for (const p of [...this._plugins]) {
        if (typeof p.update === "function") p.update(update);
      }
      for (const fn of extractUpdateListeners(this.state)) {
        fn(update);
      }
    }

    requestMeasure() {
      this.measureCalls += 1;
    }

    focus() {}

    destroy() {
      if (this.destroyed) return;
      this.destroyed = true;
      for (const p of [...this._plugins]) {
        if (typeof p.destroy === "function") p.destroy();
      }
      this._plugins = [];
    }
  }

  HeadlessEditorView.theme = CM.EditorView.theme;
  HeadlessEditorView.decorations = CM.EditorView.decorations;
  HeadlessEditorView.updateListener = CM.EditorView.updateListener;
  HeadlessEditorView.scrollIntoView = CM.EditorView.scrollIntoView;

  return {
    cm: { ...CM, EditorView: HeadlessEditorView },
    createdViews,
  };
}

function createCrdtPairNetwork({ tag = "blue", rebaseEpoch = 0 } = {}) {
  const nodes = new Map();
  function add(nodeId) {
    const entry = {
      nodeId,
      rebounds: [],
      conflicts: [],
      renames: [],
      sync: null,
    };
    entry.sync = createCrdtBufferSync({
      selfNodeId: nodeId,
      selfRole: "web",
      verifiedRebaseEpochByTag: new Map([[tag, rebaseEpoch]]),
      probeWaitMs: 0,
      reconcileIntervalMs: 0,
      getPeers: () =>
        Array.from(nodes.values())
          .filter((n) => n.nodeId !== nodeId)
          .map((n) => ({ nodeId: n.nodeId, role: "web", effectiveTag: tag, caps: ["crdt2"] })),
      sendFrame: (peerId, msgType, payload) => {
        const dst = nodes.get(peerId);
        if (!dst) return false;
        dst.sync.handleIncomingFrame(nodeId, msgType, payload);
        return true;
      },
      onBufferRebound: (p, buf) => entry.rebounds.push({ path: p, buf }),
      onExternalConflict: (p, info) => entry.conflicts.push({ path: p, info }),
      onRemoteRename: (ev) => entry.renames.push(ev),
    });
    nodes.set(nodeId, entry);
    return entry;
  }
  const a = add("node_a");
  const b = add("node_b");
  return {
    a,
    b,
    destroyAll() {
      a.sync.destroy();
      b.sync.destroy();
    },
  };
}

test("B4.1 sync_conflict.js is deleted and createEditorCodeSyncConflictHelper + applyOpfsGuardAfterCodeSync are rehomed into cm6_yjs_binding.js", () => {
  assert.equal(
    fs.existsSync(path.join(ROOT, "public/__phx/ide/editor/sync_conflict.js")),
    false,
    "public/__phx/ide/editor/sync_conflict.js must be deleted"
  );
  assert.equal(typeof createEditorCodeSyncConflictHelper, "function");
  assert.equal(typeof applyOpfsGuardAfterCodeSync, "function");
  assert.equal(adapterApplyOpfsGuard, applyOpfsGuardAfterCodeSync);

  const synced = [];
  const resOk = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: () => true,
    myGen: 3,
    getBootGen: () => 3,
    touchedPaths: ["lib/a.ex"],
    scheduleSyncToOpfs: (p) => synced.push(...p),
  });
  assert.deepEqual(resOk, { synced: true, paths: ["lib/a.ex"] });
  assert.deepEqual(synced, ["lib/a.ex"]);

  const resStale = applyOpfsGuardAfterCodeSync({
    isPersistentOpfsActive: true,
    myGen: 2,
    getBootGen: () => 3,
    touchedPaths: ["lib/a.ex"],
  });
  assert.deepEqual(resStale, { synced: false, paths: [] });

  const docs = new Map([["lib/a.ex", { content: "local", savedContent: "base", dirty: true }]]);
  const helper = createEditorCodeSyncConflictHelper({
    isPathOpen: (p) => p === "lib/a.ex",
    getDoc: (p) => docs.get(p) || null,
    applyExternalContent: (p, c) => docs.set(p, { content: c, savedContent: c, dirty: false }),
  });
  assert.equal(helper.syncExternalFile("lib/a.ex", "remote"), "skipped_dirty");
  assert.equal(
    helper.showCodeSyncConflictBanner([{ path: "lib/a.ex", kind: "modified", tag: "green", remoteContent: "remote", codeEpoch: 9 }]),
    true
  );
  assert.equal(helper.hasConflict("lib/a.ex"), true);
});

test("B4.2 CM6 history Compartment swap, remote Yjs updates never dirty localEditedPaths/bootPreset, rename preserves docKey, and close unbinds", async () => {
  const net = createCrdtPairNetwork({ tag: "blue", rebaseEpoch: 1 });
  const domA = makeStubDom();
  const domB = makeStubDom();
  const { cm: cmA } = createHeadlessCmModule();
  const { cm: cmB } = createHeadlessCmModule();

  const filesA = new Map([["lib/home_live.ex", "defmodule HomeLive do\n  :ok\nend\n"]]);
  const filesB = new Map([["lib/home_live.ex", "defmodule HomeLive do\n  :ok\nend\n"]]);
  const bridgeCallsA = { close: [], rename: [], checkpoint: [] };

  const wbA = createEditorWorkbench({
    treeEl: domA.createElement("div"),
    cm: cmA,
    readFile: async (p) => filesA.get(p),
    writeFile: async (p, content) => {
      filesA.set(p, content);
      return { totalMs: 4 };
    },
    injectStyles: false,
  });
  const wbB = createEditorWorkbench({
    treeEl: domB.createElement("div"),
    cm: cmB,
    readFile: async (p) => filesB.get(p),
    writeFile: async (p, content) => {
      filesB.set(p, content);
      return { totalMs: 4 };
    },
    injectStyles: false,
  });

  await wbA.setFiles(["lib/home_live.ex"], null);
  await wbB.setFiles(["lib/home_live.ex"], null);
  await wbA.openFile("lib/home_live.ex");
  await wbB.openFile("lib/home_live.ex");

  const viewA = wbA.getViewsForPath("lib/home_live.ex")[0];
  const viewB = wbB.getViewsForPath("lib/home_live.ex")[0];
  viewA.dispatch({ selection: { anchor: 10 } });

  const makeBridge = (syncInst, recorder = null) => ({
    Y,
    async openBuffer({ path: p, rawBytes }) {
      const opened = await syncInst.openBuffer({ path: p, tag: "blue", rebaseEpoch: 1, rawBytes });
      if (!opened.ok) return null;
      return {
        docKey: opened.docKey,
        ydoc: opened.doc,
        ytext: opened.yText,
        path: p,
        isDirty: () => opened.buffer.isDirty(),
        getText: () => opened.buffer.getText(),
        destroy: () => syncInst.closeBuffer(p),
      };
    },
    closeBuffer: (p) => {
      recorder?.close.push(p);
      return syncInst.closeBuffer(p);
    },
    renameBuffer: (oldP, newP) => {
      recorder?.rename.push([oldP, newP]);
      return syncInst.renameBuffer(oldP, newP);
    },
    checkpointSave: (opts) => {
      recorder?.checkpoint.push(opts);
      return syncInst.checkpointSave(opts.path, { docKey: opts.docKey, rawBytes: opts.text });
    },
  });

  wbA.setCrdtBufferBridge(makeBridge(net.a.sync, bridgeCallsA));
  wbB.setCrdtBufferBridge(makeBridge(net.b.sync));
  await new Promise((r) => setTimeout(r, 20));

  // Compartment swap happened cleanly without rebuilding EditorState; selection preserved
  assert.equal(viewA.setStateCalls, 0, "CRDT bind must reconfigure Compartment without calling setState");
  assert.equal(viewB.setStateCalls, 0);
  assert.equal(viewA.state.selection.main.head, 10);
  const initialDocKey = wbA.getActiveCrdtDocKey("lib/home_live.ex");
  assert.ok(initialDocKey, "Pane A must be bound to active CRDT docKey");
  assert.equal(wbB.getActiveCrdtDocKey("lib/home_live.ex"), initialDocKey, "Peers must converge on same docKey");

  // Peer A types locally -> Peer B receives keystroke live, but Peer B localEditedPaths/getDirtyFiles stays EMPTY
  viewA.dispatch({ changes: { from: 25, insert: "_edited" } });
  assert.equal(viewA.state.doc.toString(), "defmodule HomeLive do\n  :_editedok\nend\n");
  assert.equal(viewB.state.doc.toString(), "defmodule HomeLive do\n  :_editedok\nend\n");
  assert.deepEqual(wbA.getDirtyFiles(), ["lib/home_live.ex"]);
  assert.deepEqual(wbA.getLocalEditedPaths(), ["lib/home_live.ex"]);
  assert.deepEqual(
    wbB.getDirtyFiles(),
    [],
    "Remote Yjs transactions must NEVER mark localEditedPaths / bootPreset dirty on Peer B"
  );
  assert.deepEqual(wbB.getLocalEditedPaths(), []);
  assert.deepEqual(
    wbB.getDirtyOpenPaths(),
    ["lib/home_live.ex"],
    "getDirtyOpenPaths must still detect dirty shared CRDT buffer for save_pool"
  );

  // Rename keeps live docKey alive and notifies bridge.renameBuffer
  wbA.handleRenamedPath("lib/home_live.ex", "lib/renamed_live.ex", false);
  assert.deepEqual(bridgeCallsA.rename, [["lib/home_live.ex", "lib/renamed_live.ex"]]);
  assert.equal(
    wbA.getActiveCrdtDocKey("lib/renamed_live.ex"),
    initialDocKey,
    "Rename must keep live Y.Doc / docKey alive"
  );

  // Closing pane unbinds and notifies bridge.closeBuffer
  wbA.closeFile("lib/renamed_live.ex", { force: true });
  assert.deepEqual(bridgeCallsA.close, ["lib/renamed_live.ex"]);
  assert.equal(wbA.getActiveCrdtDocKey("lib/renamed_live.ex"), null);

  wbA.destroy();
  wbB.destroy();
  net.destroyAll();
});

test("B4.3 Save-as-checkpoint preserves EditorState & UndoManager for same-doc peers while external dirty commit triggers conflict banner", async () => {
  const net = createCrdtPairNetwork({ tag: "green", rebaseEpoch: 2 });
  const domA = makeStubDom();
  const domB = makeStubDom();
  const { cm: cmA } = createHeadlessCmModule();
  const { cm: cmB } = createHeadlessCmModule();

  const filesA = new Map([
    ["lib/app.ex", "line1\nline2\n"],
    ["lib/clean.ex", "clean_v1\n"],
  ]);
  const filesB = new Map([
    ["lib/app.ex", "line1\nline2\n"],
    ["lib/clean.ex", "clean_v1\n"],
  ]);
  const checkpointsA = [];

  const wbA = createEditorWorkbench({
    treeEl: domA.createElement("div"),
    cm: cmA,
    readFile: async (p) => filesA.get(p),
    writeFile: async (p, content) => {
      filesA.set(p, content);
      return { totalMs: 2 };
    },
    injectStyles: false,
  });
  const wbB = createEditorWorkbench({
    treeEl: domB.createElement("div"),
    cm: cmB,
    readFile: async (p) => filesB.get(p),
    writeFile: async (p, content) => {
      filesB.set(p, content);
      return { totalMs: 2 };
    },
    injectStyles: false,
  });

  await wbA.setFiles(["lib/app.ex", "lib/clean.ex"], null);
  await wbB.setFiles(["lib/app.ex", "lib/clean.ex"], null);
  await wbA.openFile("lib/app.ex");
  await wbB.openFile("lib/app.ex");
  await wbB.openFile("lib/clean.ex");

  const viewA = wbA.getViewsForPath("lib/app.ex")[0];
  const viewB = wbB.getViewsForPath("lib/app.ex")[0];
  const viewCleanB = wbB.getViewsForPath("lib/clean.ex")[0];

  const makeBridge = (syncInst, cpOut = null) => ({
    Y,
    async openBuffer({ path: p, rawBytes }) {
      const opened = await syncInst.openBuffer({ path: p, tag: "green", rebaseEpoch: 2, rawBytes });
      if (!opened.ok) return null;
      return {
        docKey: opened.docKey,
        ydoc: opened.doc,
        ytext: opened.yText,
        path: p,
        isDirty: () => opened.buffer.isDirty(),
        getText: () => opened.buffer.getText(),
        destroy: () => syncInst.closeBuffer(p),
      };
    },
    closeBuffer: (p) => syncInst.closeBuffer(p),
    renameBuffer: (o, n) => syncInst.renameBuffer(o, n),
    checkpointSave: (opts) => {
      cpOut?.push(opts);
      return syncInst.checkpointSave(opts.path, { docKey: opts.docKey, rawBytes: opts.text });
    },
  });

  wbA.setCrdtBufferBridge(makeBridge(net.a.sync, checkpointsA));
  wbB.setCrdtBufferBridge(makeBridge(net.b.sync));
  await new Promise((r) => setTimeout(r, 20));

  const sharedDocKey = wbA.getActiveCrdtDocKey("lib/app.ex");
  assert.equal(wbB.getActiveCrdtDocKey("lib/app.ex"), sharedDocKey);

  // Peer A types "_A", then saves -> Peer A checkpoints WITHOUT rebuilding EditorState
  viewA.dispatch({ changes: { from: 5, insert: "_A" } });
  const savedByA = viewA.state.doc.toString();
  await wbA.savePath("lib/app.ex");
  assert.equal(viewA.setStateCalls, 0, "Local Cmd+S must not rebuild EditorState");
  assert.equal(checkpointsA.length, 1);
  assert.equal(checkpointsA[0].docKey, sharedDocKey);

  // Peer B concurrently types "_B" in flight before receiving Peer A's checkpoint commit
  viewB.dispatch({ changes: { from: viewB.state.doc.length - 1, insert: "_B" } });
  assert.equal(viewB.state.doc.toString(), "line1_A\nline2_B\n");

  // Same-doc checkpoint arrives on Peer B -> preserves EditorState, in-flight "_B", and UndoManager
  const cpResult = wbB.syncExternalFile("lib/app.ex", savedByA, {
    docKey: sharedDocKey,
    isSameDocCheckpoint: true,
  });
  assert.equal(cpResult, "checkpointed");
  assert.equal(viewB.setStateCalls, 0, "Same-doc checkpoint must NOT call view.setState");
  assert.equal(viewB.state.doc.toString(), "line1_A\nline2_B\n", "Peer B in-flight keystrokes must survive");
  assert.deepEqual(wbB.getDirtyFiles(), ["lib/app.ex"], "Peer B remains dirty relative to savedByA");

  // Peer B presses Undo -> undoes ONLY "_B", keeping Peer A's "_A" intact, and becomes clean relative to savedByA
  CM.yUndoManagerKeymap[0].run(viewB);
  assert.equal(viewB.state.doc.toString(), savedByA);
  assert.deepEqual(wbB.getDirtyFiles(), [], "Undoing back to checkpoint baseline clears local dirty flag");

  // Make Peer B dirty again, then deliver an EXTERNAL/machine commit (different/no docKey)
  viewB.dispatch({ changes: { from: viewB.state.doc.length - 1, insert: "_local" } });
  assert.equal(
    wbB.syncExternalFile("lib/app.ex", "external_machine_content\n", {
      docKey: null,
      isSameDocCheckpoint: false,
    }),
    "skipped_dirty"
  );

  // Clean open pane reloads cleanly on external commit and rebuilds EditorState
  assert.equal(
    wbB.syncExternalFile("lib/clean.ex", "external_clean_v2\n", {
      docKey: null,
      isSameDocCheckpoint: false,
    }),
    "reloaded"
  );
  assert.equal(viewCleanB.setStateCalls, 1, "External clean commit must rebuild EditorState cleanly");
  assert.equal(viewCleanB.state.doc.toString(), "external_clean_v2\n");

  // Adapter wiring check: onCrdtExternalConflict surfaces banner & savePoolDirtyFiles saves dirty files + flushes
  let flushed = 0;
  const mockEngine = {
    getLocalTag: () => "green",
    openCrdtBuffer: (opts) => makeBridge(net.b.sync).openBuffer(opts),
    closeCrdtBuffer: (p) => net.b.sync.closeBuffer(p),
    renameCrdtBuffer: (o, n) => net.b.sync.renameBuffer(o, n),
    checkpointCrdtSave: (opts) => net.b.sync.checkpointSave(opts.path, { docKey: opts.docKey, rawBytes: opts.rawBytes }),
    getOpenCrdtBuffer: (p) => net.b.sync.getOpenBuffer(p),
    getDirtyOpenCount: (t) => net.b.sync.getDirtyOpenCount(t),
    flushLocal: async () => {
      flushed += 1;
    },
  };
  const fakeCtx = {
    state: { workbenchInstance: wbB, bootGen: 1, vm: {} },
    stores: { fileBus: { codeSyncHashCache: new Map(), suppressedLocalWritePaths: new Set() } },
    actions: {},
    modules: {},
    register() {},
  };
  const adapter = createClusterCodeSyncAdapter(fakeCtx);
  adapter.onCodeSyncEngineChanged(mockEngine);
  assert.equal(
    adapter.onCrdtExternalConflict("lib/app.ex", {
      kind: "modified",
      tag: "green",
      remoteContent: "external_machine_content\n",
      codeEpoch: 7,
      peerId: "node_ext",
    }),
    true
  );
  const saveRes = await adapter.savePoolDirtyFiles("green");
  assert.equal(saveRes.ok, true);
  assert.deepEqual(saveRes.savedPaths, ["lib/app.ex"]);
  assert.equal(flushed, 1, "savePoolDirtyFiles must flush local code sync after saving dirty files");

  // Rebind clean pane to a canonical docKey via adapter.onCrdtBufferRebound
  const reboundDoc = new Y.Doc();
  reboundDoc.clientID = 99;
  const reboundText = reboundDoc.getText("content");
  reboundText.insert(0, "canonical_v3\n");
  const reboundHandle = {
    docKey: JSON.stringify([1, "green", 2, "lib/clean.ex", "a".repeat(64)]),
    ydoc: reboundDoc,
    ytext: reboundText,
    path: "lib/clean.ex",
    isDirty: () => false,
    getText: () => reboundText.toString(),
  };
  assert.equal(adapter.onCrdtBufferRebound("lib/clean.ex", reboundHandle), true);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(wbB.getActiveCrdtDocKey("lib/clean.ex"), reboundHandle.docKey);
  assert.equal(viewCleanB.state.doc.toString(), "canonical_v3\n");
  reboundDoc.destroy();

  wbA.destroy();
  wbB.destroy();
  net.destroyAll();
});

test("B4.4 save_pool admin command relays over PQC Mesh with ack, enforces role ACL, and wires through manager_core", async () => {
  const root = cryptoCore.generateClusterRoot();
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const now = Date.now();
  const mkNode = (label, role, variant) => {
    const id = cryptoCore.generateNodeIdentity();
    const cert = cryptoCore.signNodeCertificate(rootSec, rootPub, {
      clusterId: root.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(id.nodePubKeyB64),
      label,
      role,
      variant,
      allowedPorts: role === "db" ? [5432] : [4000, 4369, 5432],
      issuedAt: now,
      expiresAt: now + 3_600_000,
    });
    return { id, cert, role, variant, label };
  };
  const nCtrl = mkNode("node-1", "control", "blue");
  const nWeb = mkNode("node-2", "web", "green");
  const nDb = mkNode("db-1", "db", "primary");

  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const meshes = new Map();
  const ctrlCmds = [];
  const webCmds = [];
  let failWebSave = false;

  const mkMesh = (node, onRemoteAdminCmd) => {
    const m = createClusterMesh({
      RTCPeerConnectionImpl: MockRTCPeerConnection,
      deferBeamBootstrap: true,
      sendNodeSignal: (targetId, payload) =>
        queueMicrotask(() => meshes.get(targetId)?.handleNodeSignal(node.id.nodeId, payload)),
      onRemoteAdminCmd,
    });
    meshes.set(node.id.nodeId, m);
    m.start({
      clusterId: root.clusterId,
      nodeId: node.id.nodeId,
      role: node.role,
      nodeCert: node.cert,
      nodeSecretKeyB64: node.id.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    return m;
  };

  const mCtrl = mkMesh(nCtrl, async ({ fromNodeId, cmd, args }) => {
    ctrlCmds.push({ fromNodeId, cmd, args });
    return { savedPaths: ["lib/blue.ex"] };
  });
  const mWeb = mkMesh(nWeb, async ({ fromNodeId, cmd, args }) => {
    webCmds.push({ fromNodeId, cmd, args });
    if (failWebSave) throw new Error("Disk write failed on green");
    return { savedPaths: ["lib/green.ex"] };
  });
  const mDb = mkMesh(nDb, async () => ({ savedPaths: [] }));

  const topo = [nCtrl, nWeb, nDb].map((n) => ({
    nodeId: n.id.nodeId,
    role: n.role,
    variant: n.variant,
    label: n.label,
  }));
  mCtrl.syncTopology(topo);
  mWeb.syncTopology(topo);
  mDb.syncTopology(topo);

  const deadline = Date.now() + 2500;
  while (Date.now() < deadline && !mWeb.hasOnlineControlPeer()) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(mWeb.hasOnlineControlPeer(), true);

  // Control fans out save_pool to web peer and awaits ack
  const ackFromWeb = await mCtrl.sendAdminCmd("save_pool", { targetTag: "green" });
  assert.equal(ackFromWeb.ok, true);
  assert.deepEqual(ackFromWeb.ackedPeers, [nWeb.id.nodeId]);
  assert.equal(webCmds.length, 1);
  assert.equal(webCmds[0].cmd, "save_pool");
  assert.equal(webCmds[0].args.targetTag, "green");

  // Web peer relays save_pool to control and receives ack
  const ackFromCtrl = await mWeb.sendAdminCmd("save_pool", { targetTag: "blue" });
  assert.equal(ackFromCtrl.ok, true);
  assert.equal(ctrlCmds.length, 1);
  assert.equal(ctrlCmds[0].cmd, "save_pool");
  assert.equal(ctrlCmds[0].args.targetTag, "blue");

  // Error on target web peer rejects cleanly
  failWebSave = true;
  await assert.rejects(
    () => mCtrl.sendAdminCmd("save_pool", { targetTag: "green" }),
    /Disk write failed on green/
  );
  failWebSave = false;

  // DB peer cannot send save_pool admin command
  await assert.rejects(
    () => mDb.sendAdminCmd("save_pool", { targetTag: "green" }),
    /Connect to the cluster/
  );

  mCtrl.stop();
  mWeb.stop();
  mDb.stop();

  // Verify manager_core exposes savePoolDirtyFiles + CRDT methods and projects dirtyOpenCountByTag
  const store = createClusterStore();
  let savePoolInvokedWith = null;
  let capturedSnapshot = {
    tagCodeState: {},
    tagReleaseStatus: {},
    dirtyOpenCountByTag: { green: 2 },
    dirtyOpenCount: 2,
  };
  const mgr = createClusterManager({
    store,
    createCodeSyncEngine: () => ({
      start: async () => {},
      destroy() {},
      isStarted: () => true,
      getLocalTag: () => "blue",
      getTagCodeState: () => ({}),
      getTagReleaseStatus: () => ({}),
      getSnapshot: () => capturedSnapshot,
      openCrdtBuffer: (o) => ({ docKey: `dk_${o.path}` }),
      closeCrdtBuffer: () => true,
      renameCrdtBuffer: () => true,
      checkpointCrdtSave: () => ({ status: "checkpointed" }),
      getOpenCrdtBuffer: () => null,
      getDirtyOpenCount: (tag) => (tag === "green" ? 2 : 0),
    }),
  });
  await mgr.init();
  await mgr.createCluster({ name: "StageB", variant: "blue", label: "node-1" });
  mgr.setCodeSyncVmAdapter({
    onCodeSyncEngineChanged() {},
    savePoolDirtyFiles: async (tag) => {
      savePoolInvokedWith = tag;
      return { ok: true, savedPaths: ["lib/a.ex"] };
    },
  });
  const savePoolRes = await mgr.savePoolDirtyFiles("blue");
  assert.equal(savePoolRes.ok, true);
  assert.equal(savePoolInvokedWith, "blue");
  assert.equal(typeof mgr.openCrdtBuffer, "function");
  assert.equal(typeof mgr.closeCrdtBuffer, "function");
  assert.equal(typeof mgr.renameCrdtBuffer, "function");
  assert.equal(typeof mgr.checkpointCrdtSave, "function");
  assert.equal(typeof mgr.getDirtyOpenCount, "function");
  mgr.destroy();
});

test("B4.5 Traffic Tab inline unsaved-edits prompt supports Save & switch, Switch to last saved, and Cancel with zero window.confirm", async () => {
  const doc = makeStubDom();
  const events = [];
  const notices = [];
  const inFlight = new Set();
  let savePoolGate = null;
  let shouldFailSave = false;

  const state = {
    activeCluster: { nodeId: "node_blue", isController: true },
    connectionState: "connected",
    draining: false,
    dirtyOpenCountByTag: { blue: 0, green: 2 },
    dirtyOpenCount: 2,
    routingPolicy: {
      payload: {
        policyEpoch: 3,
        mode: "blue-green",
        activeVariant: "blue",
        weights: { blue: 100, green: 0 },
        sticky: true,
      },
    },
    nodes: [
      { nodeId: "node_blue", label: "node-1", role: "control", variant: "blue", viewerCount: 1 },
      { nodeId: "node_green", label: "node-2", role: "web", variant: "green", viewerCount: 0 },
    ],
  };

  const manager = {
    getDirtyOpenCount: (tag) => state.dirtyOpenCountByTag[tag] || 0,
    async savePoolDirtyFiles(tag) {
      events.push(`save_pool:${tag}`);
      if (savePoolGate) await savePoolGate;
      if (shouldFailSave) throw new Error("Peer save failed");
      return { ok: true };
    },
    async setBlueGreen(slot) {
      events.push(`setBlueGreen:${slot}`);
    },
    async triggerRerouteViewers() {},
    async setAbWeights() {},
    async setManualPin() {},
    async setSticky() {},
    toggleDrain() {},
  };

  const tab = createTrafficTab({
    doc,
    manager,
    getState: () => state,
    inFlightActions: inFlight,
    runExclusive: async (key, fn) => {
      if (inFlight.has(key)) return false;
      inFlight.add(key);
      tab.render(state, { isController: true, canManageTraffic: true });
      try {
        await fn();
        return true;
      } finally {
        inFlight.delete(key);
        tab.render(state, { isController: true, canManageTraffic: true });
      }
    },
    setNotice: (msg, isErr) => {
      if (msg) notices.push({ msg, isErr: Boolean(isErr) });
    },
    requestRender: () => tab.render(state, { isController: true, canManageTraffic: true }),
    onSwitchTab: () => {},
    onOpenAddNodeForPool: () => {},
  });

  tab.render(state, { isController: true, canManageTraffic: true });

  const findBtn = (cls) => tab.pane.querySelectorAll(`.${cls}`)[0];
  const promptEl = tab.pane.querySelectorAll(".cc-unsaved-switch-prompt")[0];
  const promptText = tab.pane.querySelectorAll(".cc-unsaved-switch-text")[0];
  const bgActions = tab.pane.querySelectorAll(".cc-bg-actions")[0];
  const btnBgSwitch = bgActions.children[0];

  assert.equal(promptEl.classList.contains("hidden"), true);

  // Clicking Switch to Green with 2 dirty open files opens inline prompt without switching yet
  btnBgSwitch.click();
  assert.equal(events.length, 0, "Must NOT switch immediately when target pool has unsaved files");
  assert.equal(promptEl.classList.contains("hidden"), false, "Inline unsaved prompt must become visible");
  assert.equal(BANNED_PUNCT_RE.test(promptText.textContent), false, "Prompt text must have zero banned punctuation");
  assert.equal(promptText.textContent.includes(":"), false, "Prompt text must have zero prose colons");

  const btnSaveSwitch = findBtn("cc-save-and-switch-btn");
  const btnLastSaved = findBtn("cc-switch-last-saved-btn");
  const btnCancel = findBtn("cc-cancel-switch-btn");
  assert.deepEqual(
    [btnSaveSwitch.textContent, btnLastSaved.textContent, btnCancel.textContent],
    ["Save & switch", "Switch to last saved", "Cancel"]
  );

  // Cancel hides prompt with zero manager calls
  btnCancel.click();
  assert.equal(promptEl.classList.contains("hidden"), true);
  assert.deepEqual(events, []);

  // Switch to last saved skips save_pool and calls setBlueGreen directly
  btnBgSwitch.click();
  assert.equal(promptEl.classList.contains("hidden"), false);
  btnLastSaved.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(events, ["setBlueGreen:green"]);
  assert.equal(promptEl.classList.contains("hidden"), true);

  // Save & switch awaits savePoolDirtyFiles BEFORE calling setBlueGreen
  events.length = 0;
  let releaseSave;
  savePoolGate = new Promise((r) => {
    releaseSave = r;
  });
  btnBgSwitch.click();
  btnSaveSwitch.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(events, ["save_pool:green"], "setBlueGreen must wait until save_pool resolves");
  releaseSave();
  savePoolGate = null;
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(events, ["save_pool:green", "setBlueGreen:green"]);
  assert.equal(promptEl.classList.contains("hidden"), true);

  // Failed savePoolDirtyFiles aborts switch and surfaces error notice
  events.length = 0;
  notices.length = 0;
  shouldFailSave = true;
  btnBgSwitch.click();
  btnSaveSwitch.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(events, ["save_pool:green"], "Failed save_pool must NOT call setBlueGreen");
  assert.ok(notices.some((n) => n.isErr && /Peer save failed/.test(n.msg)));
  shouldFailSave = false;

  // When target pool has 0 dirty open files, Switch to Green switches immediately without prompt
  events.length = 0;
  state.dirtyOpenCountByTag.green = 0;
  state.dirtyOpenCount = 0;
  tab.render(state, { isController: true, canManageTraffic: true });
  btnBgSwitch.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(promptEl.classList.contains("hidden"), true);
  assert.deepEqual(events, ["setBlueGreen:green"]);

  tab.destroy();
});

test("B4.6 Static LOC, XSS safety, zero window.confirm, and zero banned punctuation across all owned Stage B4 files", () => {
  const owned = [
    ["public/__phx/cluster/crdt_cursor_presence.js", 220],
    ["public/__phx/cluster/crdt_buffer_sync.js", 520],
    ["public/__phx/ide/editor/cm6_cursor_overlay.js", 220],
    ["public/__phx/ide/editor/cm6_yjs_binding.js", 650],
    ["public/__phx/ide/editor/cm6_theme_and_state.js", 650],
    ["public/__phx/ide/editor/cm6_dock_pane.js", 650],
    ["public/__phx/ide/editor/cm6_dock_host.js", 650],
    ["public/__phx/ide/editor/workbench_core.js", 650],
    ["public/__phx/ide/vm/vm_file_ops.js", 650],
    ["public/__phx/ide/core/module_registry.js", 650],
    ["public/__phx/ide/share/cluster_code_sync_adapter.js", 650],
    ["public/__phx/cluster/peer_ops_sync.js", 650],
    ["public/__phx/cluster/console_traffic_tab.js", 650],
    ["public/__phx/cluster/manager_adapters.js", 650],
    ["public/__phx/cluster/manager_core.js", 650],
  ];
  for (const [rel, maxLoc] of owned) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const loc = src.split("\n").length;
    assert.ok(loc <= maxLoc, `${rel} must stay <= ${maxLoc} LOC (got ${loc})`);
    assert.equal(FORBIDDEN_SINK_RE.test(src), false, `${rel} must contain zero innerHTML/outerHTML/insertAdjacentHTML`);
    assert.equal(BANNED_PUNCT_RE.test(src), false, `${rel} must contain zero banned punctuation`);
  }
  const trafficSrc = fs.readFileSync(path.join(ROOT, "public/__phx/cluster/console_traffic_tab.js"), "utf8");
  assert.equal(/\bwindow\.confirm\b|\bconfirm\(/.test(trafficSrc), false, "console_traffic_tab.js must not use native confirm()");
});

test("B4.7 save_pool control fan-out attaches localOnly and prevents ping-pong loops on same-browser web tabs", async () => {
  const sentFrames = [];
  const webPeerA = {
    nodeId: "node_web_green",
    closed: false,
    channel: {},
    pqcState: "pqc_ready",
    session: { peerCert: { role: "web" } },
  };
  const webPeerB = {
    nodeId: "node_web_blue_same_browser",
    closed: false,
    channel: {},
    pqcState: "pqc_ready",
    session: { peerCert: { role: "web" } },
  };
  const ctrlPeer = {
    nodeId: "node_ctrl",
    closed: false,
    channel: {},
    pqcState: "pqc_ready",
    session: { peerCert: { role: "control" } },
  };

  let ctrlOps;
  let webBOps;
  let webBRemoteCalls = 0;

  ctrlOps = createPeerOpsSyncController({
    getState: () => ({ active: true, myRole: "control", myNodeId: "node_ctrl" }),
    getPeers: () => new Map([["node_web_green", webPeerA], ["node_web_blue_same_browser", webPeerB]]),
    getPeer: (id) => (id === "node_web_green" ? webPeerA : id === "node_web_blue_same_browser" ? webPeerB : null),
    sendMeshControlFrame: (peer, msgType, _s, _p, bytes) => {
      const obj = JSON.parse(new TextDecoder().decode(bytes));
      sentFrames.push({ to: peer.nodeId, msgType, obj });
      if (peer.nodeId === "node_web_green") {
        queueMicrotask(() => {
          ctrlOps.handleFrame(webPeerA, MESH_MSG_ADMIN_ACK, new TextEncoder().encode(JSON.stringify({ reqId: obj.reqId, ok: true })));
        });
      } else if (peer.nodeId === "node_web_blue_same_browser") {
        queueMicrotask(() => {
          webBOps.handleFrame(ctrlPeer, msgType, bytes);
        });
      }
    },
    emitMeshState: () => {},
    log: () => {},
  });

  webBOps = createPeerOpsSyncController({
    getState: () => ({ active: true, myRole: "web", myNodeId: "node_web_blue_same_browser" }),
    getPeers: () => new Map([["node_ctrl", ctrlPeer]]),
    getPeer: (id) => (id === "node_ctrl" ? ctrlPeer : null),
    sendMeshControlFrame: (_peer, msgType, _s, _p, bytes) => {
      ctrlOps.handleFrame(webPeerB, msgType, bytes);
    },
    emitMeshState: () => {},
    log: () => {},
    onRemoteAdminCmd: async ({ fromRole, cmd, args }) => {
      webBRemoteCalls += 1;
      assert.equal(cmd, "save_pool");
      assert.equal(fromRole, "control");
      assert.equal(args.localOnly, true, "Control fan-out MUST stamp localOnly=true to prevent ping-pong loops");
      return { ok: true, skipped: true };
    },
  });

  const res = await ctrlOps.sendAdminCmd("save_pool", { targetTag: "green" });
  assert.equal(res.ok, true);
  assert.equal(webBRemoteCalls, 1, "Same-browser web peer must execute save_pool exactly once");
  assert.equal(
    sentFrames.filter((f) => f.obj?.cmd === "save_pool").length,
    2,
    "Control must emit exactly 1 fan-out frame per web peer with zero bounce-back"
  );

  const mgrCoreSrc = fs.readFileSync(path.join(ROOT, "public/__phx/cluster/manager_core.js"), "utf8");
  assert.ok(
    mgrCoreSrc.includes('getActiveRecordCached()?.nodeCert?.payload?.role === "control" && fromRole !== "control" && args.localOnly !== true'),
    "manager_core.js must gate save_pool fan-out on cert role, fromRole, and localOnly"
  );
});

test("B4.8 Bug #1 regression: clean 2nd Blue tab with 3 open files syncing remote disk updates shows 0 conflict banners even when Yjs buffers received remote edits", async () => {
  const net = createCrdtPairNetwork({ tag: "blue", rebaseEpoch: 1 });
  const domA = makeStubDom();
  const domB = makeStubDom();
  const { cm: cmA } = createHeadlessCmModule();
  const { cm: cmB } = createHeadlessCmModule();

  const initialFiles = {
    "lib/a.ex": "defmodule A, do: :v0\n",
    "lib/b.ex": "defmodule B, do: :v0\n",
    "lib/c.ex": "defmodule C, do: :v0\n",
  };
  const filesA = new Map(Object.entries(initialFiles));
  const filesB = new Map(Object.entries(initialFiles));

  const wbA = createEditorWorkbench({
    treeEl: domA.createElement("div"),
    cm: cmA,
    readFile: async (p) => filesA.get(p),
    writeFile: async (p, content) => { filesA.set(p, content); return { totalMs: 2 }; },
    injectStyles: false,
  });
  const wbB = createEditorWorkbench({
    treeEl: domB.createElement("div"),
    cm: cmB,
    readFile: async (p) => filesB.get(p),
    writeFile: async (p, content) => { filesB.set(p, content); return { totalMs: 2 }; },
    injectStyles: false,
  });

  const paths = Object.keys(initialFiles);
  await wbA.setFiles(paths, null);
  await wbB.setFiles(paths, null);
  for (const p of paths) {
    await wbA.openFile(p);
    await wbB.openFile(p);
  }

  const makeBridge = (syncInst) => ({
    Y,
    async openBuffer({ path: p, rawBytes }) {
      const opened = await syncInst.openBuffer({ path: p, tag: "blue", rebaseEpoch: 1, rawBytes });
      if (!opened.ok) return null;
      return {
        docKey: opened.docKey,
        ydoc: opened.doc,
        ytext: opened.yText,
        path: p,
        isDirty: () => opened.buffer.isDirty(),
        getText: () => opened.buffer.getText(),
        destroy: () => syncInst.closeBuffer(p),
      };
    },
    closeBuffer: (p) => syncInst.closeBuffer(p),
    renameBuffer: (o, n) => syncInst.renameBuffer(o, n),
    checkpointSave: (opts) => syncInst.checkpointSave(opts.path, { docKey: opts.docKey, rawBytes: opts.text }),
  });

  wbA.setCrdtBufferBridge(makeBridge(net.a.sync));
  wbB.setCrdtBufferBridge(makeBridge(net.b.sync));
  await new Promise((r) => setTimeout(r, 25));

  // Tab 1 edits all 3 open files via Yjs (Tab 2 NEVER types locally, but Tab 2 Yjs buffers become dirty!)
  for (const p of paths) {
    const viewA = wbA.getViewsForPath(p)[0];
    viewA.dispatch({ changes: { from: viewA.state.doc.length - 1, insert: " # tab1" } });
    assert.equal(net.b.sync.getOpenBuffer(p).isDirty(), true, `Tab 2 CRDT buffer for ${p} is dirty from remote edits`);
  }
  assert.deepEqual(wbB.getLocalEditedPaths(), [], "Tab 2 has 0 local edits");

  // Run full applyRemoteCodeBatch on Tab 2 for all 3 files (a: identical text, b: CRLF identical, c: differing disk state, all with docKey: null)
  const enc = new TextEncoder();
  const batchFiles = [
    { path: "lib/a.ex", bytes: enc.encode("defmodule A, do: :v0 # tab1\n") },
    { path: "lib/b.ex", bytes: enc.encode("defmodule B, do: :v0 # tab1\r\n") },
    { path: "lib/c.ex", bytes: enc.encode("defmodule C, do: :disk_v1\n") },
  ];
  for (const f of batchFiles) f.sha256 = await sha256HexBrowser(f.bytes);

  const stageWrites = [];
  const fakeVm = {
    async spawn(_cmd, args) {
      const target = args[args.length - 1];
      const chunks = [];
      return {
        stdin: {
          getWriter: () => ({
            async write(chunk) { chunks.push(chunk); },
            async close() { stageWrites.push({ target, chunks }); },
            releaseLock() {},
          }),
        },
        stdout: { getReader: () => ({ async read() { return { done: true }; }, releaseLock() {} }) },
        stderr: { getReader: () => ({ async read() { return { done: true }; }, releaseLock() {} }) },
        ended: Promise.resolve({ type: "exit", code: 0 }),
        async close() {},
      };
    },
  };
  let remoteSyncDepth = 0;
  const fakeCtx = {
    state: { workbenchInstance: wbB, bootGen: 1, vm: fakeVm, phoenixServerState: "stopped" },
    stores: {
      fileBus: {
        codeSyncHashCache: new Map(),
        suppressedLocalWritePaths: new Set(),
        beginRemoteCodeSync() { remoteSyncDepth += 1; },
        endRemoteCodeSync() { remoteSyncDepth = Math.max(0, remoteSyncDepth - 1); },
        isApplyingRemoteCodeSync: () => remoteSyncDepth > 0,
      },
      dbStore: { getLastDbInfo: () => null },
    },
    actions: {
      execInVm: async (cmd) => ({ code: 0, stdout: cmd.includes("PHX_SYNC_OK") ? "PHX_SYNC_OK\n" : "", stderr: "" }),
      refreshFileTree: async () => {},
    },
    modules: { waitForOpfsWorkspaceReady: async () => {} },
    isPersistentOpfsActive: () => false,
    register() {},
  };

  const adapterB = createClusterCodeSyncAdapter(fakeCtx);
  const res = await adapterB.applyRemoteCodeBatch({
    tag: "blue",
    version: { codeEpoch: 5, updatedByNodeId: "node_a" },
    files: batchFiles,
    deleted: [],
    crdtCheckpointedPaths: [],
  });
  assert.equal(res.ok, true);

  // Even if crdtSync fires external_commit on clean Tab 2, adapter must NOT surface conflict banner
  assert.equal(
    adapterB.onCrdtExternalConflict("lib/c.ex", {
      kind: "external_commit",
      remoteContent: "defmodule C, do: :disk_v1\n",
      codeEpoch: 5,
      peerId: "node_a",
    }),
    false
  );

  for (const p of paths) {
    assert.equal(wbB.hasConflict(p), false, `Clean Tab 2 must show 0 conflict banners for ${p}`);
  }
  assert.equal(wbB.getViewsForPath("lib/a.ex")[0].setStateCalls, 0, "Identical content must checkpoint without EditorState rebuild");
  assert.equal(wbB.getViewsForPath("lib/b.ex")[0].setStateCalls, 0, "CRLF-equivalent content must checkpoint without EditorState rebuild");
  assert.deepEqual(wbB.getDirtyFiles(), []);

  wbA.destroy();
  wbB.destroy();
  net.destroyAll();
});

test("B4.9 Bug #3 regression, genuine external conflict guard, and remote cursor bridge wiring", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol, engineOpts: { probeWaitMs: 25 } });
  const domA = makeStubDom();
  const domB = makeStubDom();
  const { cm: cmA } = createHeadlessCmModule();
  const { cm: cmB } = createHeadlessCmModule();

  const filePath = "lib/demo_web/live/home_live.ex";
  const seedText = "defmodule HomeLive do\n  def render, do: :v1\nend\n";
  const nodeA = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { [filePath]: seedText } });
  const nodeB = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { [filePath]: seedText } });

  try {
    await nodeA.engine.start();
    await nodeB.engine.start();
    sim.connectAll();
    assert.equal(
      await waitUntil(
        () =>
          nodeA.engine.getLocalCodeHash() === nodeB.engine.getLocalCodeHash() &&
          nodeA.engine.isCrdtReady() &&
          nodeB.engine.isCrdtReady()
      ),
      true
    );

    const wbA = createEditorWorkbench({
      treeEl: domA.createElement("div"),
      cm: cmA,
      readFile: async (p) => nodeA.vm.readText(p),
      writeFile: async (p, content) => { nodeA.vm.writeFile(p, content); return { totalMs: 3 }; },
      injectStyles: false,
    });
    const wbB = createEditorWorkbench({
      treeEl: domB.createElement("div"),
      cm: cmB,
      readFile: async (p) => nodeB.vm.readText(p),
      writeFile: async (p, content) => { nodeB.vm.writeFile(p, content); return { totalMs: 3 }; },
      injectStyles: false,
    });

    const mkAdapter = (wb, engine) => {
      const a = createClusterCodeSyncAdapter({
        state: { workbenchInstance: wb, bootGen: 1, vm: {} },
        stores: { fileBus: { codeSyncHashCache: new Map(), suppressedLocalWritePaths: new Set() } },
        actions: {},
        modules: {},
        register() {},
      });
      a.onCodeSyncEngineChanged(engine);
      return a;
    };

    const adapterA = mkAdapter(wbA, nodeA.engine);
    const adapterB = mkAdapter(wbB, nodeB.engine);

    // Wire Tab 2 applyHook to forward applied files into Tab 2's workbench just like applyRemoteCodeBatch does
    const seenBatchesB = [];
    const conflictsB = [];
    nodeB.vm.setApplyHook((batch) => {
      seenBatchesB.push(batch);
      const cpSet = new Set(batch.crdtCheckpointedPaths || []);
      for (const f of batch.files) {
        const text = new TextDecoder().decode(f.bytes);
        const activeDocKey = wbB.getActiveCrdtDocKey(f.path);
        const isSameDocCheckpoint = Boolean(cpSet.has(f.path) || (f.docKey && activeDocKey && f.docKey === activeDocKey));
        const res = wbB.syncExternalFile(f.path, text, { docKey: f.docKey || activeDocKey, isSameDocCheckpoint });
        if (!isSameDocCheckpoint && res === "skipped_dirty") {
          conflictsB.push({ path: f.path, kind: "modified", tag: batch.tag, remoteContent: text, codeEpoch: batch.version?.codeEpoch || 0 });
        }
      }
      if (conflictsB.length > 0) wbB.showCodeSyncConflictBanner(conflictsB);
    });

    await wbA.setFiles([filePath], null);
    await wbB.setFiles([filePath], null);
    await wbA.openFile(filePath);
    await wbB.openFile(filePath);
    await new Promise((r) => setTimeout(r, 60));

    const viewA = wbA.getViewsForPath(filePath)[0];
    const viewB = wbB.getViewsForPath(filePath)[0];
    const sharedDocKey = wbA.getActiveCrdtDocKey(filePath);
    assert.ok(sharedDocKey);
    assert.equal(wbB.getActiveCrdtDocKey(filePath), sharedDocKey);

    // Both Tab 1 and Tab 2 live-edit home_live.ex; Tab 1 writes disk and runs flushLocal() BEFORE checkpointCrdtSave()!
    viewA.dispatch({ changes: { from: seedText.indexOf(":v1"), to: seedText.indexOf(":v1") + 3, insert: ":v2" } });
    assert.equal(await waitUntil(() => viewB.state.doc.toString().includes(":v2")), true);
    viewB.dispatch({ changes: { from: viewB.state.doc.length - 1, insert: " # b_edit" } });
    assert.equal(await waitUntil(() => viewA.state.doc.toString().includes("# b_edit")), true);
    assert.equal(wbB.isPathDirty(filePath), true, "Tab 2 has local edit dirty dot before Tab 1 saves");

    const savedText = viewA.state.doc.toString();
    nodeA.vm.writeFile(filePath, savedText);
    // Simulate Cmd+S 150ms flushLocal firing BEFORE savePath calls checkpointCrdtSave()!
    await nodeA.engine.flushLocal({ rescan: true });

    assert.equal(await waitUntil(() => nodeB.vm.readText(filePath) === savedText && seenBatchesB.length >= 1), true);
    const appliedBatch = seenBatchesB[seenBatchesB.length - 1];
    assert.equal(appliedBatch.files[0].docKey, sharedDocKey, "flushLocal must attach docKey onto committed delta and applyFiles");
    assert.ok(appliedBatch.files[0].committedNormalizedSha, "flushLocal must attach committedNormalizedSha");
    assert.deepEqual(appliedBatch.crdtCheckpointedPaths, [filePath]);
    assert.equal(conflictsB.length, 0, "Same-tag flushLocal save must trigger 0 conflict banners on sibling Blue tab");
    assert.equal(wbB.hasConflict(filePath), false);
    assert.equal(wbB.isPathDirty(filePath), false, "Tab 2 dirty dot must clear on same-doc checkpoint");
    assert.equal(viewB.setStateCalls, 0, "Tab 2 must preserve EditorState without rebuilding");

    // Tab 2 UndoManager is still alive and undoes ONLY Tab 2's edit (" # b_edit")
    CM.yUndoManagerKeymap[0].run(viewB);
    assert.equal(viewB.state.doc.toString().includes("# b_edit"), false, "UndoManager must survive flushLocal checkpoint");
    assert.equal(viewB.state.doc.toString().includes(":v2"), true, "Undo must preserve Tab 1 edit");

    // Genuine external commit with DIFFERENT text over unsaved local edits STILL triggers conflict banner!
    assert.equal(wbB.getLocalEditedPaths().includes(filePath), true);
    const extRes = wbB.syncExternalFile(filePath, "defmodule HomeLive do\n  :external_agent\nend\n", {
      docKey: null,
      isSameDocCheckpoint: false,
    });
    assert.equal(extRes, "skipped_dirty", "Genuine external commit over local edits must return skipped_dirty");
    wbB.showCodeSyncConflictBanner([{ path: filePath, kind: "modified", tag: "blue", remoteContent: "defmodule HomeLive do\n  :external_agent\nend\n", codeEpoch: 9 }]);
    assert.equal(wbB.hasConflict(filePath), true, "Genuine external conflict must display conflict banner");

    // Remote cursor bridge hooks exist across engine, adapter, and workbench
    assert.equal(typeof nodeA.engine.publishCrdtCursor, "function");
    assert.equal(typeof nodeA.engine.getRemoteCrdtCursors, "function");
    assert.equal(typeof wbA.updateRemoteCursors, "function");
    assert.equal(typeof adapterA.onCrdtCursorsChange, "function");
    assert.equal(
      typeof adapterB.onCrdtCursorsChange(filePath, [
        { peerId: "aaaaaaaaaaaaaaaa", label: "blue-1", colorIndex: 0, anchor: 3, head: 6 },
      ]),
      "boolean"
    );

    wbA.destroy();
    wbB.destroy();
  } finally {
    sim.destroyAll();
  }
});

test("Fable 5.2 S2: external AI Agent write and Reload from Tag close stale CRDT buffer, update Y.Doc, and never repaint old text", async () => {
  const net = createCrdtPairNetwork({ tag: "blue", rebaseEpoch: 0 });
  const domA = makeStubDom();
  const domB = makeStubDom();
  const { cm: cmA } = createHeadlessCmModule();
  const { cm: cmB } = createHeadlessCmModule();

  const filesA = new Map([["lib/agent_target.ex", "old_v1\n"]]);
  const filesB = new Map([["lib/agent_target.ex", "old_v1\n"]]);

  const wbA = createEditorWorkbench({
    treeEl: domA.createElement("div"),
    cm: cmA,
    readFile: async (p) => filesA.get(p),
    writeFile: async (p, content) => { filesA.set(p, content); return { totalMs: 2 }; },
    injectStyles: false,
  });
  const wbB = createEditorWorkbench({
    treeEl: domB.createElement("div"),
    cm: cmB,
    readFile: async (p) => filesB.get(p),
    writeFile: async (p, content) => { filesB.set(p, content); return { totalMs: 2 }; },
    injectStyles: false,
  });

  await wbA.setFiles(["lib/agent_target.ex"], null);
  await wbB.setFiles(["lib/agent_target.ex"], null);
  await wbA.openFile("lib/agent_target.ex");
  await wbB.openFile("lib/agent_target.ex");

  const makeBridge = (syncInst) => ({
    Y,
    async openBuffer({ path: p, rawBytes, existingDocKey = null, skipProbe = false }) {
      const opened = await syncInst.openBuffer({ path: p, tag: "blue", rebaseEpoch: 0, rawBytes, existingDocKey, skipProbe });
      if (!opened.ok) return null;
      return {
        docKey: opened.docKey, ydoc: opened.doc, ytext: opened.yText, path: p,
        isDirty: () => opened.buffer.isDirty(), getText: () => opened.buffer.getText(),
        destroy: () => syncInst.closeBuffer(p),
      };
    },
    closeBuffer: (p) => syncInst.closeBuffer(p),
    renameBuffer: (o, n) => syncInst.renameBuffer(o, n),
    checkpointSave: (opts) => syncInst.checkpointSave(opts.path, { docKey: opts.docKey, rawBytes: opts.text }),
  });

  wbA.setCrdtBufferBridge(makeBridge(net.a.sync));
  wbB.setCrdtBufferBridge(makeBridge(net.b.sync));
  await new Promise((r) => setTimeout(r, 25));

  const oldDocKey = wbA.getActiveCrdtDocKey("lib/agent_target.ex");
  assert.ok(oldDocKey);
  assert.equal(wbB.getActiveCrdtDocKey("lib/agent_target.ex"), oldDocKey);

  // 1. AI Agent writes new text on Tab A while Tab B still holds oldDocKey!
  const agentText = "agent_written_v2\n";
  filesA.set("lib/agent_target.ex", agentText);
  assert.equal(wbA.syncExternalFile("lib/agent_target.ex", agentText), "reloaded");
  // Wait for async bindPane to finish -> view, doc, AND Y.Doc MUST all show agentText (NOT old_v1!)
  await new Promise((r) => setTimeout(r, 30));
  const viewA = wbA.getViewsForPath("lib/agent_target.ex")[0];
  assert.equal(viewA.state.doc.toString(), agentText, "S2: CM6 view must show agent text after bindPane settles");
  assert.equal(net.a.sync.getOpenBuffer("lib/agent_target.ex").getText(), agentText, "S2: Y.Doc must be reseeded with agent text");
  assert.notEqual(wbA.getActiveCrdtDocKey("lib/agent_target.ex"), oldDocKey, "S2: stale docKey must be replaced");
  assert.equal(wbA.isPathDirty("lib/agent_target.ex"), false);

  // 2. Reload from Tag on a dirty CRDT-bound pane (Tab B) closes stale Y.Doc and updates view + Y.Doc
  const viewB = wbB.getViewsForPath("lib/agent_target.ex")[0];
  viewB.dispatch({ changes: { from: 0, insert: "dirty_local_" } });
  assert.equal(wbB.isPathDirty("lib/agent_target.ex"), true);
  assert.equal(wbB.syncExternalFile("lib/agent_target.ex", "tag_remote_v3\n"), "skipped_dirty");
  wbB.showCodeSyncConflictBanner([{ path: "lib/agent_target.ex", kind: "modified", tag: "blue", remoteContent: "tag_remote_v3\n", codeEpoch: 5 }]);
  assert.equal(wbB.hasConflict("lib/agent_target.ex"), true);

  // Click Reload from Tag
  assert.equal(wbB.resolveCodeSyncConflict("lib/agent_target.ex", "reload"), true);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(viewB.state.doc.toString(), "tag_remote_v3\n", "S2: Reload from Tag must update CM6 view");
  assert.equal(net.b.sync.getOpenBuffer("lib/agent_target.ex").getText(), "tag_remote_v3\n", "S2: Reload from Tag must update Y.Doc");
  assert.equal(wbB.isPathDirty("lib/agent_target.ex"), false);
  assert.equal(wbB.hasConflict("lib/agent_target.ex"), false);

  wbA.destroy();
  wbB.destroy();
  net.destroyAll();

  // 3. End-to-end S2 through real createSimulatedCodeSyncCluster + createClusterCodeSyncAdapter
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: { mode: "blue-green", activeVariant: "blue" }, engineOpts: { probeWaitMs: 25 } });
  const dom1 = makeStubDom();
  const dom2 = makeStubDom();
  const { cm: cm1 } = createHeadlessCmModule();
  const { cm: cm2 } = createHeadlessCmModule();
  const p = "lib/e2e_agent.ex";
  const n1 = sim.addNode({ nodeId: "1111111111111111", role: "control", variant: "blue", files: { [p]: "initial_v1\n" } });
  const n2 = sim.addNode({ nodeId: "2222222222222222", role: "web", variant: "blue", files: { [p]: "initial_v1\n" } });
  try {
    await n1.engine.start();
    await n2.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => n1.engine.isCrdtReady() && n2.engine.isCrdtReady()), true);

    const wb1 = createEditorWorkbench({ treeEl: dom1.createElement("div"), cm: cm1, readFile: async (f) => n1.vm.readText(f), writeFile: async (f, c) => { n1.vm.writeFile(f, c); return { totalMs: 2 }; }, injectStyles: false });
    const wb2 = createEditorWorkbench({ treeEl: dom2.createElement("div"), cm: cm2, readFile: async (f) => n2.vm.readText(f), writeFile: async (f, c) => { n2.vm.writeFile(f, c); return { totalMs: 2 }; }, injectStyles: false });
    for (const [w, eng] of [[wb1, n1.engine], [wb2, n2.engine]]) {
      const a = createClusterCodeSyncAdapter({
        state: { workbenchInstance: w, bootGen: 1, vm: {} },
        stores: { fileBus: { codeSyncHashCache: new Map(), suppressedLocalWritePaths: new Set() } },
        actions: {}, modules: {}, register() {},
      });
      a.onCodeSyncEngineChanged(eng);
    }
    await wb1.setFiles([p], null);
    await wb2.setFiles([p], null);
    await wb1.openFile(p);
    await wb2.openFile(p);
    await new Promise((r) => setTimeout(r, 50));

    const dkBefore = wb1.getActiveCrdtDocKey(p);
    assert.ok(dkBefore && wb2.getActiveCrdtDocKey(p) === dkBefore);
    // External AI Agent writes disk on n1 while n2 still holds dkBefore!
    const nextContent = "agent_override_v2\n";
    n1.vm.writeFile(p, nextContent);
    assert.equal(wb1.syncExternalFile(p, nextContent), "reloaded");
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(wb1.getViewsForPath(p)[0].state.doc.toString(), nextContent, "S2 E2E: view must keep agent content");
    assert.equal(n1.engine.getOpenCrdtBuffer(p).getText(), nextContent, "S2 E2E: engine Y.Doc must hold agent content");
    assert.notEqual(wb1.getActiveCrdtDocKey(p), dkBefore, "S2 E2E: must not rejoin peer's stale oldDocKey");

    wb1.destroy();
    wb2.destroy();
  } finally {
    sim.destroyAll();
  }
});

test("Fable 5.2 S5 + Latency #2: CRDT editor save passes notifyCodeSync=false and checkpoints BEFORE compile fetch resolves", async () => {
  const events = [];
  const writtenFiles = new Map();
  const notifiedPaths = [];
  const hashCache = new Map([["lib/home_live.ex", { size: 5, mtime: 10, sha256: "a".repeat(64) }]]);
  let releaseCompileFetch = null;
  let fetchStarted = false;

  const fakeVm = {
    async spawn(_cmd, args) {
      const target = args[args.length - 1];
      const chunks = [];
      return {
        stdin: {
          getWriter: () => ({
            async write(chunk) { chunks.push(chunk); },
            async close() {
              const total = chunks.reduce((s, c) => s + c.byteLength, 0);
              const merged = new Uint8Array(total);
              let off = 0;
              for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
              writtenFiles.set(target, new TextDecoder().decode(merged));
              events.push(`disk_written:${target}`);
            },
            releaseLock() {},
          }),
        },
        stdout: { getReader: () => ({ async read() { return { done: true }; }, releaseLock() {} }) },
        stderr: { getReader: () => ({ async read() { return { done: true }; }, releaseLock() {} }) },
        ended: Promise.resolve({ type: "exit", code: 0 }),
        async close() {},
      };
    },
  };

  const vmCtx = {
    state: { vm: fakeVm, bootGen: 1, workbenchInstance: null, workspaceDbInstance: null, clusterManagerInstance: null },
    stores: {
      fileBus: {
        codeSyncHashCache: hashCache,
        evictCodeSyncCacheAndNotify: (paths) => { notifiedPaths.push(...paths); },
      },
    },
    modules: { waitForOpfsWorkspaceReady: async () => {} },
    actions: { reloadPreviewFramePreservingPath: () => events.push("preview_reloaded") },
    win: {
      fetch: (url) => {
        fetchStarted = true;
        events.push(`compile_fetch_start:${url}`);
        return new Promise((resolve) => {
          releaseCompileFetch = () => {
            events.push("compile_fetch_done");
            resolve({ status: 200 });
          };
        });
      },
    },
    register() {},
  };

  const { vmFileOps } = createVmFileOpsController(vmCtx);
  const net = createCrdtPairNetwork({ tag: "blue", rebaseEpoch: 0 });
  const domA = makeStubDom();
  const domB = makeStubDom();
  const { cm: cmA } = createHeadlessCmModule();
  const { cm: cmB } = createHeadlessCmModule();

  const wbA = createEditorWorkbench({
    treeEl: domA.createElement("div"),
    cm: cmA,
    readFile: async () => "defmodule H, do: :v1\n",
    writeFile: (p, content, opts) =>
      vmFileOps.writeFile(p, content, {
        syncWorkbench: false,
        triggerReload: true,
        notifyCodeSync: opts?.notifyCodeSync ?? true,
        onAfterDiskWrite: opts?.onAfterDiskWrite || null,
      }),
    injectStyles: false,
  });
  const wbB = createEditorWorkbench({
    treeEl: domB.createElement("div"),
    cm: cmB,
    readFile: async () => "defmodule H, do: :v1\n",
    writeFile: async () => ({ totalMs: 2 }),
    injectStyles: false,
  });

  const makeBridge = (syncInst, onCheckpoint = null) => ({
    Y,
    async openBuffer({ path: p, rawBytes }) {
      const opened = await syncInst.openBuffer({ path: p, tag: "blue", rebaseEpoch: 0, rawBytes });
      if (!opened.ok) return null;
      return {
        docKey: opened.docKey, ydoc: opened.doc, ytext: opened.yText, path: p,
        isDirty: () => opened.buffer.isDirty(), getText: () => opened.buffer.getText(),
        destroy: () => syncInst.closeBuffer(p),
      };
    },
    closeBuffer: (p) => syncInst.closeBuffer(p),
    renameBuffer: (o, n) => syncInst.renameBuffer(o, n),
    checkpointSave: async (opts) => {
      events.push(`checkpoint_save:${opts.path}`);
      onCheckpoint?.(opts);
      return syncInst.checkpointSave(opts.path, { docKey: opts.docKey, rawBytes: opts.text });
    },
  });

  await wbA.setFiles(["lib/home_live.ex", "lib/solo.ex"], null);
  await wbB.setFiles(["lib/home_live.ex"], null);
  await wbA.openFile("lib/home_live.ex");
  await wbB.openFile("lib/home_live.ex");

  let checkpointBroadcast = null;
  wbA.setCrdtBufferBridge(makeBridge(net.a.sync, (opts) => { checkpointBroadcast = opts; }));
  wbB.setCrdtBufferBridge(makeBridge(net.b.sync));
  await new Promise((r) => setTimeout(r, 25));

  const viewA = wbA.getViewsForPath("lib/home_live.ex")[0];
  const viewB = wbB.getViewsForPath("lib/home_live.ex")[0];
  viewA.dispatch({ changes: { from: 17, to: 20, insert: ":v2" } });
  const savedSnap = viewA.state.doc.toString();

  // Trigger save on Tab A (blocks on Phoenix compile fetch)
  const savePromise = wbA.savePath("lib/home_live.ex");
  assert.equal(await waitUntil(() => fetchStarted), true);

  // S5 + Latency #2: disk write used notifyCodeSync=false, invalidated hashCache, and ran checkpointSave BEFORE compile fetch!
  assert.deepEqual(notifiedPaths, [], "S5: CRDT save must pass notifyCodeSync=false (zero 150ms flushLocal race)");
  assert.equal(hashCache.has("lib/home_live.ex"), false, "Hash cache entry must still be invalidated");
  assert.ok(checkpointBroadcast && checkpointBroadcast.text === savedSnap, "Latency #2: checkpointSave must run BEFORE compile fetch resolves");
  const cpIdx = events.indexOf("checkpoint_save:lib/home_live.ex");
  const fetchIdx = events.indexOf("compile_fetch_start:/__vm/4000/");
  assert.ok(cpIdx >= 0 && fetchIdx > cpIdx, "checkpointSave must execute strictly before compile fetch starts");

  // Peer B types a keystroke DURING Tab A's slow compile and applies Tab A's checkpoint in parallel!
  viewB.dispatch({ changes: { from: viewB.state.doc.length - 1, insert: " # peer_typing" } });
  const cpB = wbB.syncExternalFile("lib/home_live.ex", savedSnap, {
    docKey: checkpointBroadcast.docKey,
    isSameDocCheckpoint: true,
  });
  assert.equal(cpB, "checkpointed");
  assert.equal(wbB.hasConflict("lib/home_live.ex"), false, "S5: concurrent keystroke during compile must cause 0 conflict banners");
  assert.equal(viewB.state.doc.toString().includes("# peer_typing"), true, "Peer B in-flight edit must survive");

  // Finish Tab A's compile fetch -> checkpointSave must NOT run a second time
  releaseCompileFetch();
  await savePromise;
  assert.equal(events.filter((e) => e === "checkpoint_save:lib/home_live.ex").length, 1, "CRDT checkpointSave must run exactly once");

  // Non-CRDT file save (remove bridge) still uses notifyCodeSync=true
  wbA.setCrdtBufferBridge(null);
  await wbA.openFile("lib/solo.ex");
  fetchStarted = false;
  const soloPromise = wbA.savePath("lib/solo.ex");
  assert.equal(await waitUntil(() => fetchStarted), true);
  releaseCompileFetch();
  await soloPromise;
  assert.deepEqual(notifiedPaths, ["lib/solo.ex"], "Non-CRDT save must preserve notifyCodeSync=true");

  wbA.destroy();
  wbB.destroy();
  net.destroyAll();
});

test("Fable 5.2 S3-convergence wiring, S10 single save_pool flush, and Latency #6 skip refreshFileTree on content-only remote apply", async () => {
  // 1. S3-convergence wiring + S10 via manager_adapters + cluster_code_sync_adapter
  let capturedEngineOpts = null;
  let crdtReady = false;
  let flushCalls = 0;
  let openCalls = 0;

  const dom = makeStubDom();
  const { cm } = createHeadlessCmModule();
  const wb = createEditorWorkbench({
    treeEl: dom.createElement("div"),
    cm,
    readFile: async () => "v1\n",
    writeFile: async () => ({ totalMs: 1 }),
    injectStyles: false,
  });
  await wb.setFiles(["lib/a.ex", "lib/non_crdt.ex"], null);
  await wb.openFile("lib/a.ex");

  const yDoc = new Y.Doc();
  yDoc.clientID = 2;
  const yText = yDoc.getText("content");
  yText.insert(0, "v1\n");
  const dk = JSON.stringify([1, "blue", 0, "lib/a.ex", "b".repeat(64)]);

  const fakeEngine = {
    start: async () => {},
    destroy() {},
    isStarted: () => true,
    getLocalTag: () => "blue",
    getTagCodeState: () => ({}),
    getTagReleaseStatus: () => ({}),
    getSnapshot: () => ({}),
    openCrdtBuffer: async ({ path: p }) => {
      openCalls += 1;
      if (!crdtReady || p !== "lib/a.ex") return null;
      return { docKey: dk, ydoc: yDoc, ytext: yText, path: p, isDirty: () => true, getText: () => yText.toString() };
    },
    checkpointCrdtSave: async () => ({ ok: true, status: "checkpointed" }),
    flushLocal: async () => { flushCalls += 1; },
  };

  let refreshTreeCalls = 0;
  const fakeVm = {
    async spawn() {
      return {
        stdin: { getWriter: () => ({ async write() {}, async close() {}, releaseLock() {} }) },
        stdout: { getReader: () => ({ async read() { return { done: true }; }, releaseLock() {} }) },
        stderr: { getReader: () => ({ async read() { return { done: true }; }, releaseLock() {} }) },
        ended: Promise.resolve({ type: "exit", code: 0 }),
        async close() {},
      };
    },
  };
  let remoteDepth = 0;
  const adapter = createClusterCodeSyncAdapter({
    state: { workbenchInstance: wb, bootGen: 1, vm: fakeVm, phoenixServerState: "stopped" },
    stores: {
      fileBus: {
        codeSyncHashCache: new Map(),
        suppressedLocalWritePaths: new Set(),
        beginRemoteCodeSync() { remoteDepth += 1; },
        endRemoteCodeSync() { remoteDepth = Math.max(0, remoteDepth - 1); },
        isApplyingRemoteCodeSync: () => remoteDepth > 0,
      },
      dbStore: { getLastDbInfo: () => null },
    },
    actions: {
      execInVm: async (cmd) => ({ code: 0, stdout: cmd.includes("PHX_SYNC_OK") ? "PHX_SYNC_OK\n" : "", stderr: "" }),
      refreshFileTree: async () => { refreshTreeCalls += 1; },
    },
    modules: { waitForOpfsWorkspaceReady: async () => {} },
    isPersistentOpfsActive: () => false,
    register() {},
  });

  const adapters = createManagerAdapters({
    vault: { updateCluster: async () => {} },
    createClusterMesh: () => ({
      start() {}, stop() {}, syncTopology() {}, setTagCodeFrameHandler() {}, setCodeSyncPeerHandlers() {},
      getCodeSyncPeers: () => [], getKnownTopologyCodeSyncPeerCount: () => 0,
    }),
    createCodeSyncEngine: (opts) => { capturedEngineOpts = opts; return fakeEngine; },
    getApprovalMode: () => "auto",
    getActiveClusterId: () => "cid_1",
    getConnectionState: () => "connected",
    getCachedClusters: () => [],
    getActiveRecordCached: () => null,
    refreshClustersCache: async () => {},
    sendClusterWs() {},
    emitState() {},
    log() {},
  });
  adapters.setCodeSyncVmAdapter(adapter);
  adapters.bindLiveRuntimeOnReady({
    record: {
      clusterId: "cid_1", isController: true,
      nodeIdentity: { nodeId: "node_ctrl", nodeSecretKeyB64: "sec" },
      nodeCert: { payload: { role: "control", variant: "blue" } },
    },
    clusterId: "cid_1", iceServers: [], liveNodes: [], readyCanServeWeb: false,
  });

  // Before convergence, openCrdtBuffer returned null so pane is NOT bound yet
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(wb.getActiveCrdtDocKey("lib/a.ex"), null);
  assert.equal(typeof capturedEngineOpts?.onCrdtConvergenceReady, "function", "manager_adapters must wire onCrdtConvergenceReady");

  // Once engine enters converged state and fires onCrdtConvergenceReady, open pane binds cleanly!
  crdtReady = true;
  capturedEngineOpts.onCrdtConvergenceReady();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(wb.getActiveCrdtDocKey("lib/a.ex"), dk, "onCrdtConvergenceReady must re-sync bridge and bind open panes");
  assert.ok(openCalls >= 2);

  // S10 part 1: handleLocalSavePool on CRDT-only dirty file triggers 0 flushLocal calls (already checkpointed!)
  const viewA = wb.getViewsForPath("lib/a.ex")[0];
  viewA.dispatch({ changes: { from: 0, insert: "x" } });
  const spCrdt = await adapters.handleLocalSavePool("blue");
  assert.equal(spCrdt.ok, true);
  assert.deepEqual(spCrdt.savedPaths, ["lib/a.ex"]);
  assert.equal(flushCalls, 0, "S10: CRDT-only save_pool must not run redundant flushLocal()");

  // S10 part 2: handleLocalSavePool with a non-CRDT dirty file calls flushLocal ONCE (never twice!)
  await wb.openFile("lib/non_crdt.ex");
  await new Promise((r) => setTimeout(r, 20));
  const viewNon = wb.getViewsForPath("lib/non_crdt.ex")[0];
  viewNon.dispatch({ changes: { from: 0, insert: "y" } });
  const spNon = await adapters.handleLocalSavePool("blue");
  assert.equal(spNon.ok, true);
  assert.equal(flushCalls, 1, "S10: non-CRDT save_pool must flushLocal exactly ONCE (no double flush)");

  // Latency #6: content-only remote apply on existing file skips refreshFileTree; add or delete calls refreshFileTree
  const enc = new TextEncoder();
  const editBytes = enc.encode("updated_content\n");
  const editSha = await sha256HexBrowser(editBytes);
  refreshTreeCalls = 0;
  await adapter.applyRemoteCodeBatch({
    tag: "blue",
    version: { codeEpoch: 2, updatedByNodeId: "node_peer" },
    files: [{ path: "lib/a.ex", sha256: editSha, bytes: editBytes }],
    deleted: [],
  });
  assert.equal(refreshTreeCalls, 0, "Latency #6: content-only remote apply must skip refreshFileTree");

  const newBytes = enc.encode("brand_new\n");
  const newSha = await sha256HexBrowser(newBytes);
  await adapter.applyRemoteCodeBatch({
    tag: "blue",
    version: { codeEpoch: 3, updatedByNodeId: "node_peer" },
    files: [{ path: "lib/added.ex", sha256: newSha, bytes: newBytes }],
    deleted: [],
  });
  assert.equal(refreshTreeCalls, 1, "Latency #6: remote batch adding a file must call refreshFileTree");

  await adapter.applyRemoteCodeBatch({
    tag: "blue",
    version: { codeEpoch: 4, updatedByNodeId: "node_peer" },
    files: [],
    deleted: ["lib/added.ex"],
  });
  assert.equal(refreshTreeCalls, 2, "Latency #6: remote batch deleting a file must call refreshFileTree");

  yDoc.destroy();
  wb.destroy();
});
