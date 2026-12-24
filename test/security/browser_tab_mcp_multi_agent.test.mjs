import test from "node:test";
import assert from "node:assert/strict";

import { computeContentRevision } from "../../public/__phx/mcp/mcp_diff.js";
import { createAgentPresenceBus } from "../../public/__phx/mcp/mcp_presence.js";
import {
  classifyTopbarMcpStatus,
  createAgentPresenceViewBridge,
} from "../../public/__phx/mcp/mcp_presence_ui.js";
import { createMcpToolExecutor } from "../../public/__phx/mcp/mcp_tools.js";
import { createMcpDispatcher } from "../../public/__phx/mcp/mcp_dispatcher.js";
import {
  createAgentPresenceSupport,
  createDockHostAgentBridge,
} from "../../public/__phx/ide/editor/cm6_agent_presence.js";
import { MESH_MSG_AGENT_PRESENCE } from "../../public/__phx/cluster/mesh_codec.js";
import { createPeerOpsSyncController } from "../../public/__phx/cluster/peer_ops_sync.js";
import { createClusterAgentPresenceBridge } from "../../public/__phx/ide/share/cluster_agent_presence.js";

function extractWrappedJson(contentBlockText) {
  const m = String(contentBlockText || "").match(
    /^<untrusted_data_[0-9a-f]+[^>]*>\n([\s\S]*)\n<\/untrusted_data_[0-9a-f]+>$/
  );
  assert.ok(m, "Response must be wrapped in untrusted_data nonce envelope");
  return JSON.parse(m[1]);
}

function makeFakeCmDoc(text) {
  const rawLines = String(text).split("\n");
  const lines = [];
  let off = 0;
  for (let i = 0; i < rawLines.length; i += 1) {
    const t = rawLines[i];
    lines.push({ number: i + 1, from: off, to: off + t.length, text: t, length: t.length });
    off += t.length + 1;
  }
  return {
    length: String(text).length,
    lines: lines.length,
    line: (n) => lines[n - 1],
    lineAt: (pos) => {
      for (const l of lines) {
        if (pos >= l.from && pos <= l.to) return l;
      }
      return lines[lines.length - 1];
    },
    sliceString: (from, to) => String(text).slice(from, to),
    toString: () => String(text),
  };
}

function makeMockCm() {
  return {
    StateEffect: { define: () => ({ of: (v) => ({ is: () => true, value: v }) }) },
    StateField: { define: (spec) => spec },
    Decoration: {
      none: { items: [] },
      line: (spec) => ({ spec, range: (from) => ({ type: "line", spec, from, to: from }) }),
      widget: (spec) => ({ spec, range: (from) => ({ type: "widget", spec, from, to: from }) }),
      set: (items) => ({ items }),
    },
    WidgetType: class {},
    EditorView: { decorations: { from: () => ({}) } },
  };
}

function makeMiniDom() {
  class MiniEl {
    constructor(tag, doc) {
      this.tagName = String(tag || "div").toUpperCase();
      this.ownerDocument = doc;
      this.children = [];
      this.parentNode = null;
      this.attributes = new Map();
      this.style = {};
      this.listeners = new Map();
      this._classSet = new Set();
      this.textContent = "";
      this.type = "";
      this.title = "";
      this.offsetWidth = 220;
      this.classList = {
        add: (...cls) => { for (const c of cls) if (c) this._classSet.add(c); },
        remove: (...cls) => { for (const c of cls) this._classSet.delete(c); },
        contains: (c) => this._classSet.has(c),
        toggle: (c, force) => {
          const on = force !== undefined ? Boolean(force) : !this._classSet.has(c);
          if (on) this._classSet.add(c); else this._classSet.delete(c);
          return on;
        },
      };
    }
    get className() { return Array.from(this._classSet).join(" "); }
    set className(v) { this._classSet = new Set(String(v || "").split(/\s+/).filter(Boolean)); }
    get firstChild() { return this.children[0] || null; }
    appendChild(child) {
      if (!child) return child;
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) { for (const n of nodes) if (n) this.appendChild(n); }
    insertBefore(node, ref) {
      if (!ref) return this.appendChild(node);
      if (node.parentNode) node.parentNode.removeChild(node);
      const idx = this.children.indexOf(ref);
      node.parentNode = this;
      if (idx < 0) this.children.push(node); else this.children.splice(idx, 0, node);
      return node;
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) { this.children.splice(idx, 1); child.parentNode = null; }
      return child;
    }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
    setAttribute(k, v) { this.attributes.set(k, String(v)); }
    getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    }
    removeEventListener(ev, fn) { this.listeners.get(ev)?.delete(fn); }
    dispatch(ev, payload = {}) {
      const e = { target: this, stopPropagation() {}, ...payload };
      for (const fn of Array.from(this.listeners.get(ev) || [])) fn(e);
    }
    contains(other) {
      let cur = other;
      while (cur) { if (cur === this) return true; cur = cur.parentNode; }
      return false;
    }
    getBoundingClientRect() { return { left: 400, right: 520, top: 40, bottom: 68 }; }
    querySelectorAll(sel) {
      const out = [];
      const walk = (n) => {
        for (const c of n.children) {
          if (matches(c, sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  }
  function matches(el, sel) {
    return sel.split(",").some((part) => {
      const s = part.trim();
      if (s === ".dock-leaf.is-active .dock-leaf-actions") {
        return el._classSet.has("dock-leaf-actions") && el.parentNode?._classSet.has("is-active");
      }
      if (s.startsWith(".")) {
        const parts = s.slice(1).split(".");
        return parts.every((c) => el._classSet.has(c));
      }
      return false;
    });
  }
  const doc = {
    body: null,
    defaultView: { innerWidth: 1280 },
    listeners: new Map(),
    createElement(tag) { return new MiniEl(tag, doc); },
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    },
    removeEventListener(ev, fn) { this.listeners.get(ev)?.delete(fn); },
    querySelectorAll(sel) { return doc.body.querySelectorAll(sel); },
    querySelector(sel) { return doc.body.querySelector(sel); },
    getElementById() { return null; },
  };
  doc.body = new MiniEl("body", doc);
  return doc;
}

function createHarness({ initialFiles = {}, remoteEditorsByPath = {} } = {}) {
  const files = new Map(Object.entries(initialFiles));
  let reloadCount = 0;
  const mockCtx = {
    doc: { visibilityState: "visible" },
    win: {
      fetch: async (url) => {
        if (url === "/__vm/4000/") {
          reloadCount += 1;
          return { status: 200, type: "basic", text: async () => "OK" };
        }
        return { status: 404, type: "basic", text: async () => "Not Found" };
      },
    },
    state: {
      vm: {
        exec: async (_sh, args) => {
          const cmd = String(args?.[1] || "");
          const m = cmd.match(/set -- '(\/workspace\/app\/[^']+)'/);
          const rel = m ? m[1].slice("/workspace/app/".length) : "";
          if (cmd.includes("echo EXISTS || echo MISSING")) {
            return { exitCode: 0, stdout: files.has(rel) ? "EXISTS\n" : "MISSING\n", stderr: "" };
          }
          if (cmd.includes("head -c")) {
            if (!files.has(rel)) return { exitCode: 2, stdout: "", stderr: "Not a regular file" };
            return { exitCode: 0, stdout: files.get(rel), stderr: "" };
          }
          return { exitCode: 0, stdout: "", stderr: "" };
        },
      },
      phoenixServerState: "ready",
      workbenchInstance: {
        getDirtyOpenPaths: () => [],
        getActiveFile: () => "lib/demo.ex",
        getActiveEditorContext: () => ({ path: "lib/demo.ex", dirty: false, cursor: { line: 1, column: 1 }, selection: { empty: true, start: { line: 1, column: 1 }, end: { line: 1, column: 1 }, text: "" } }),
        getOpenDocs: () => [],
        syncExternalFile: () => {},
        handleDeletedPath: () => {},
      },
      clusterAgentPresence: {
        getRemoteEditorsForPath: (p) => remoteEditorsByPath[p] || [],
      },
      vmFileOps: {
        listFiles: async () => Array.from(files.keys()),
        writeFile: async (rel, content, opts) => {
          files.set(rel, content);
          if (opts?.triggerReload) reloadCount += 1;
          return { ok: true };
        },
      },
      clusterManagerInstance: { getState: () => ({ connectionState: "disconnected" }) },
    },
    actions: { syncFilesFromVm: async () => {} },
  };
  const presence = createAgentPresenceBus();
  const executor = createMcpToolExecutor({ ctx: mockCtx });
  const dispatcher = createMcpDispatcher({
    executor,
    presence,
    getTrustState: () => ({ isSandboxOrigin: false, sessionTaintedByUntrustedImport: false, sandboxStorageLocked: false, apiKeysLockedByUntrusted: false }),
    getClusterSnapshot: () => ({ connected: false }),
  });
  dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  return { files, presence, executor, dispatcher, getReloadCount: () => reloadCount };
}

test("M4.1 Stable duplicate agent auto-numbering, optional aliases, and opaque presenceId", () => {
  const bus = createAgentPresenceBus();
  const s1 = bus.registerSession("mcp_sess_secret_1", { name: "Codex" });
  assert.equal(s1.agentName, "Codex");
  assert.match(s1.presenceId, /^[0-9a-f]{16}$/);
  assert.notEqual(s1.presenceId, "mcp_sess_secret_1");

  bus.emitEvent({ agentId: "mcp_sess_secret_1", requestId: "r1", action: "reading", phase: "completed", path: "lib/a.ex", ranges: [{ fromLine: 1, toLine: 3, kind: "reading" }] });

  // Second Codex joins -> existing retro-numbered to Codex #1, newcomer gets Codex #2
  const s2 = bus.registerSession("mcp_sess_secret_2", { name: "Codex" });
  assert.equal(s2.agentName, "Codex #2");
  assert.equal(bus.getAgentMeta("mcp_sess_secret_1").agentName, "Codex #1");
  assert.notEqual(s1.colorIndex, s2.colorIndex);
  // Active record for s1 also updated to Codex #1
  assert.equal(bus.getSnapshot().byPath.get("lib/a.ex")[0].agentName, "Codex #1");

  // Claude Code remains unnumbered
  const sc = bus.registerSession("mcp_sess_claude", { name: "Claude Code" });
  assert.equal(sc.agentName, "Claude Code");

  // Disconnecting #1 does NOT renumber #2; newcomer gets #3
  bus.removeSession("mcp_sess_secret_1");
  assert.equal(bus.getAgentMeta("mcp_sess_secret_2").agentName, "Codex #2");
  const s3 = bus.registerSession("mcp_sess_secret_3", { name: "Codex" });
  assert.equal(s3.agentName, "Codex #3");

  // Optional custom alias with bidi stripping + clear restores stable numbered name
  assert.equal(bus.setAgentAlias("mcp_sess_secret_2", "Backend\u202e Bot"), true);
  assert.equal(bus.getAgentMeta("mcp_sess_secret_2").agentName, "Backend Bot");
  assert.equal(bus.setAgentAlias("mcp_sess_secret_2", ""), true);
  assert.equal(bus.getAgentMeta("mcp_sess_secret_2").agentName, "Codex #2");

  // Disconnecting ALL Codex sessions resets counter so a single reconnecting Codex starts clean without "#4"
  bus.removeSession("mcp_sess_secret_2");
  bus.removeSession("mcp_sess_secret_3");
  const sFresh = bus.registerSession("mcp_sess_secret_4", { name: "Codex" });
  assert.equal(sFresh.agentName, "Codex");

  bus.clearAll();
});

test("M4.2 Same-session concurrent ops (subagent-ready) render simultaneously in CM6", () => {
  const bus = createAgentPresenceBus();
  bus.registerSession("sess_sub", { name: "Codex" });
  bus.emitEvent({ agentId: "sess_sub", requestId: "sub_1", action: "reading", phase: "started", path: "lib/a.ex", ranges: [{ fromLine: 1, toLine: 2, kind: "reading" }], caretLine: 1 });
  bus.emitEvent({ agentId: "sess_sub", requestId: "sub_2", action: "reading", phase: "started", path: "lib/a.ex", ranges: [{ fromLine: 6, toLine: 8, kind: "reading" }], caretLine: 6 });

  const entries = bus.getSnapshot().byPath.get("lib/a.ex") || [];
  assert.equal(entries.length, 2, "Both concurrent reads from same session must remain active");
  assert.notEqual(entries[0].renderKey, entries[1].renderKey);

  const mockCm = makeMockCm();
  const support = createAgentPresenceSupport(mockCm);
  const cmDoc = makeFakeCmDoc("1\n2\n3\n4\n5\n6\n7\n8\n9\n10");
  const deco = support.agentPresenceField.update(mockCm.Decoration.none, {
    state: { doc: cmDoc },
    docChanged: false,
    effects: [support.setAgentPresenceEffect.of(entries)],
  });
  const widgets = deco.items.filter((d) => d.type === "widget");
  assert.equal(widgets.length, 2, "CM6 must render both concurrent virtual carets via renderKey");

  // Completed write supersedes older completed reads on the same path
  bus.emitEvent({ agentId: "sess_sub", requestId: "sub_1", action: "reading", phase: "completed", path: "lib/a.ex", ranges: [{ fromLine: 1, toLine: 2, kind: "reading" }], caretLine: 1 });
  bus.emitEvent({ agentId: "sess_sub", requestId: "sub_2", action: "reading", phase: "completed", path: "lib/a.ex", ranges: [{ fromLine: 6, toLine: 8, kind: "reading" }], caretLine: 6 });
  bus.emitEvent({ agentId: "sess_sub", requestId: "sub_w", action: "writing", phase: "completed", path: "lib/a.ex", ranges: [{ fromLine: 4, toLine: 4, kind: "modified" }], caretLine: 4 });
  const afterWrite = bus.getSnapshot().byPath.get("lib/a.ex") || [];
  assert.equal(afterWrite.length, 1);
  assert.equal(afterWrite[0].action, "writing");

  bus.clearAll();
});

test("M4.3 Topbar 8-state MCP status classifier covers every state and priority order", () => {
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: false, state: "off" }, dispatcherSnap: {}, presenceSnap: {} }).visible, false);
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "connecting" }, dispatcherSnap: {}, presenceSnap: {} }).dotClass, "is-connecting");
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "reconnecting" }, dispatcherSnap: {}, presenceSnap: {} }).dotClass, "is-connecting");
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "active" }, dispatcherSnap: {}, presenceSnap: { agents: [], workingCount: 0 } }).dotClass, "is-live");
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "active" }, dispatcherSnap: {}, presenceSnap: { agents: [{ agentName: "Codex" }], workingCount: 0 } }).dotClass, "is-live");
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "active" }, dispatcherSnap: { inflightCount: 1 }, presenceSnap: { agents: [{ agentName: "Codex" }], workingCount: 1 } }).dotClass, "is-working");
  // Pending approval beats working
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "active" }, dispatcherSnap: { pendingApprovalCount: 1, inflightCount: 1 }, presenceSnap: { workingCount: 1 } }).dotClass, "is-pending");
  // Error beats all
  assert.equal(classifyTopbarMcpStatus({ relayState: { active: true, state: "error", lastError: "Relay down" }, dispatcherSnap: { pendingApprovalCount: 1 }, presenceSnap: { workingCount: 1 } }).dotClass, "is-error");
});

test("M4.4 Multi-agent Follow selector dropdown pins chosen agent without bouncing", () => {
  const doc = makeMiniDom();
  const dockRoot = doc.createElement("div");
  dockRoot.className = "dock-root";
  const leaf = doc.createElement("div");
  leaf.className = "dock-leaf is-active";
  const actions = doc.createElement("div");
  actions.className = "dock-leaf-actions";
  leaf.appendChild(actions);
  dockRoot.appendChild(leaf);
  doc.body.appendChild(dockRoot);

  const openedFiles = [];
  const bus = createAgentPresenceBus();
  const view = createAgentPresenceViewBridge({
    ctx: {
      doc,
      $: () => null,
      state: {
        workbenchInstance: {
          updateAgentPresence: () => {},
          openFile: async (p) => { openedFiles.push(p); },
          scrollPathToLine: () => {},
        },
      },
      actions: {},
    },
    bus,
  });

  // 1 agent -> 1-click toggle
  bus.registerSession("s1", { name: "Codex" });
  const pillBtn = dockRoot.querySelector(".mcp-follow-btn");
  assert.ok(pillBtn);
  assert.equal(pillBtn.querySelector(".mcp-follow-label").textContent, "Follow Codex");
  pillBtn.dispatch("click");
  assert.equal(view.getFollowState().mode, "agent");
  assert.equal(view.getFollowState().agentId, "s1");

  // 2nd Codex joins -> pill updates to Following Codex #1; clicking opens dropdown menu
  bus.registerSession("s2", { name: "Codex" });
  assert.equal(pillBtn.querySelector(".mcp-follow-label").textContent, "Following Codex #1");

  // While pinned to Codex #1, activity from Codex #2 does NOT hijack the editor
  bus.emitEvent({ agentId: "s2", requestId: "r2", action: "reading", phase: "completed", path: "lib/other.ex", ranges: [{ fromLine: 2, toLine: 4, kind: "reading" }], caretLine: 2 });
  assert.deepEqual(openedFiles, [], "Activity from unfollowed agent must not bounce editor");

  // Activity from pinned Codex #1 DOES follow
  bus.emitEvent({ agentId: "s1", requestId: "r1", action: "reading", phase: "completed", path: "lib/mine.ex", ranges: [{ fromLine: 5, toLine: 7, kind: "reading" }], caretLine: 5 });
  assert.deepEqual(openedFiles, ["lib/mine.ex"]);

  // Click pill with >=2 agents opens dropdown with Codex #1, Codex #2, Follow latest activity, Stop following
  pillBtn.dispatch("click");
  const menu = doc.body.querySelector(".mcp-follow-menu");
  assert.ok(menu && !menu.classList.contains("hidden"));
  const items = menu.querySelectorAll(".mcp-follow-menu-item");
  assert.equal(items.length, 4);
  // Click "Follow latest activity"
  items[2].dispatch("click");
  assert.equal(view.getFollowState().mode, "latest");

  // Now activity from Codex #2 IS followed
  bus.emitEvent({ agentId: "s2", requestId: "r3", action: "reading", phase: "completed", path: "lib/second.ex", ranges: [{ fromLine: 1, toLine: 2, kind: "reading" }], caretLine: 1 });
  assert.deepEqual(openedFiles, ["lib/mine.ex", "lib/second.ex"]);

  // Disconnecting pinned agent cleanly resets follow to off
  pillBtn.dispatch("click");
  menu.querySelectorAll(".mcp-follow-menu-item")[0].dispatch("click");
  assert.equal(view.getFollowState().agentId, "s1");
  bus.removeSession("s1");
  assert.equal(view.getFollowState().mode, "off");

  view.destroy();
  bus.clearAll();
});

test("M4.5 Safe non-overlapping multi-agent rebase, overlap hard-reject, full-file reject, and Editing Intent", async () => {
  const initialLines = Array.from({ length: 20 }, (_, i) => `line_${i + 1} = ${i + 1}`).join("\n") + "\n";
  const rev0 = await computeContentRevision(initialLines);
  const h = createHarness({
    initialFiles: { "lib/demo.ex": initialLines },
    remoteEditorsByPath: {
      "lib/demo.ex": [{ name: "RemoteBot", owner: "node-2", remote: true, action: "writing", ranges: [[12, 13]] }],
    },
  });

  await h.dispatcher.dispatchPayload({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "Codex" } } }, { mcpSessionId: "s1" });
  await h.dispatcher.dispatchPayload({ jsonrpc: "2.0", id: 2, method: "initialize", params: { clientInfo: { name: "Codex" } } }, { mcpSessionId: "s2" });

  // Codex #1 inserts 3 lines at line 2 -> shifts line 18 down to line 20
  const r1 = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: {
      name: "vm_apply_patch",
      arguments: {
        path: "lib/demo.ex",
        expected_revision: rev0,
        edits: [{ old_text: "line_2 = 2", new_text: "line_2 = 200\nline_2b = 201\nline_2c = 202" }],
      },
    },
  }, { mcpSessionId: "s1" });
  const d1 = extractWrappedJson(r1.result.content[0].text);
  assert.equal(d1.ok, true);
  assert.equal(d1.rebased, undefined);

  // While Codex #1's writing highlight is active, Codex #2 reads and gets Editing Intent (both local Codex #1 and remote RemoteBot)
  const rRead = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 4, method: "tools/call",
    params: { name: "vm_read_file", arguments: { path: "lib/demo.ex", start_line: 15, end_line: 20 } },
  }, { mcpSessionId: "s2" });
  const readMeta = extractWrappedJson(rRead.result.content[1].text);
  assert.ok(Array.isArray(readMeta.active_editors));
  assert.ok(readMeta.active_editors.some((e) => e.name === "Codex #1"));
  assert.ok(readMeta.active_editors.some((e) => e.name === "RemoteBot" && e.remote === true));

  const rCtx = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 5, method: "tools/call",
    params: { name: "editor_get_context", arguments: {} },
  }, { mcpSessionId: "s2" });
  const ctxData = extractWrappedJson(rCtx.result.content[0].text);
  assert.ok(ctxData.active_editors.some((e) => e.name === "Codex #1"));
  assert.ok(ctxData.active_editors.some((e) => e.name === "RemoteBot" && e.remote === true));

  // Codex #2 patches far-away line_18 using STALE rev0 -> safely rebases despite Codex #1's +2 line shift!
  const r2 = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 6, method: "tools/call",
    params: {
      name: "vm_apply_patch",
      arguments: {
        path: "lib/demo.ex",
        expected_revision: rev0,
        edits: [{ old_text: "line_18 = 18", new_text: "line_18 = 1800" }],
      },
    },
  }, { mcpSessionId: "s2" });
  const d2 = extractWrappedJson(r2.result.content[0].text);
  assert.equal(d2.ok, true);
  assert.equal(d2.rebased, true);
  assert.equal(d2.rebased_from_revision, rev0);
  assert.deepEqual(d2.concurrent_editors, ["Codex #1"]);
  assert.match(h.files.get("lib/demo.ex"), /line_2 = 200/);
  assert.match(h.files.get("lib/demo.ex"), /line_18 = 1800/);

  // Overlapping patch within <=2 lines of Codex #1's edit (line_4) using stale rev0 -> STRICT HARD REJECT
  const rOverlap = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 7, method: "tools/call",
    params: {
      name: "vm_apply_patch",
      arguments: {
        path: "lib/demo.ex",
        expected_revision: rev0,
        edits: [{ old_text: "line_4 = 4", new_text: "line_4 = 400" }],
      },
    },
  }, { mcpSessionId: "s2" });
  assert.equal(rOverlap.result.isError, true);
  assert.match(rOverlap.result.content[0].text, /Revision conflict/);

  // Full-file vm_write_file with stale expected_revision -> ALWAYS STRICT HARD REJECT
  const rWriteStale = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 8, method: "tools/call",
    params: {
      name: "vm_write_file",
      arguments: { path: "lib/demo.ex", content: "wiped\n", expected_revision: rev0 },
    },
  }, { mcpSessionId: "s2" });
  assert.equal(rWriteStale.result.isError, true);
  assert.match(rWriteStale.result.content[0].text, /Revision conflict/);

  // External untracked edit on disk breaks commit chain -> even far-away rebase STRICTLY REJECTS
  const revBeforeHuman = d2.revision;
  h.files.set("lib/demo.ex", h.files.get("lib/demo.ex").replace("line_1 = 1", "line_1 = HUMAN"));
  const rHuman = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 9, method: "tools/call",
    params: {
      name: "vm_apply_patch",
      arguments: {
        path: "lib/demo.ex",
        expected_revision: revBeforeHuman,
        edits: [{ old_text: "line_19 = 19", new_text: "line_19 = 1900" }],
      },
    },
  }, { mcpSessionId: "s2" });
  assert.equal(rHuman.result.isError, true);
  assert.match(rHuman.result.content[0].text, /Revision conflict/);

  // Regression (BLOCKER #1): mixed-sign net-zero delta (+5 top, -5 bottom) must NOT miss shifted Commit 1 overlap!
  const bigLines = Array.from({ length: 60 }, (_, i) => `row_${i + 1} = ${i + 1}`).join("\n") + "\n";
  h.files.set("lib/mixed.ex", bigLines);
  const mRev0 = await computeContentRevision(bigLines);
  // Commit 1 edits row_20
  const mc1 = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 10, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/mixed.ex", expected_revision: mRev0, edits: [{ old_text: "row_20 = 20", new_text: "row_20 = 200" }] } },
  }, { mcpSessionId: "s1" });
  const mRev1 = extractWrappedJson(mc1.result.content[0].text).revision;
  // Commit 2 adds +5 lines at row_2 and removes -5 lines at row_35..39 (net delta = 0; row_20 shifts to line 25!)
  await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 11, method: "tools/call",
    params: {
      name: "vm_apply_patch",
      arguments: {
        path: "lib/mixed.ex",
        expected_revision: mRev1,
        edits: [
          { old_text: "row_2 = 2", new_text: "row_2 = 2\na = 1\nb = 2\nc = 3\nd = 4\ne = 5" },
          { old_text: "row_35 = 35\nrow_36 = 36\nrow_37 = 37\nrow_38 = 38\nrow_39 = 39\nrow_40 = 40", new_text: "row_40 = 40" },
        ],
      },
    },
  }, { mcpSessionId: "s1" });
  // Stale Agent C trying to edit row_21 (now at line 26, 1 line from Commit 1!) with mRev0 MUST REJECT
  const mcOverlap = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 12, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/mixed.ex", expected_revision: mRev0, edits: [{ old_text: "row_21 = 21", new_text: "row_21 = 999" }] } },
  }, { mcpSessionId: "s2" });
  assert.equal(mcOverlap.result.isError, true, "Mixed-sign net-zero delta must reject shifted overlap");
  // Stale Agent C editing far-away row_55 (outside hull [2, 40]) still safely rebases
  const mcSafe = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 13, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/mixed.ex", expected_revision: mRev0, edits: [{ old_text: "row_55 = 55", new_text: "row_55 = 550" }] } },
  }, { mcpSessionId: "s2" });
  assert.equal(extractWrappedJson(mcSafe.result.content[0].text).rebased, true);

  // Regression (HIGH #2.1): ambiguity-to-unique misapplication must REJECT!
  const dupLines = ["def a do", "  val = 1", "end", ...Array.from({ length: 15 }, (_, i) => `# pad ${i}`), "def b do", "  val = 1", "end"].join("\n") + "\n";
  h.files.set("lib/dup.ex", dupLines);
  const dupRev0 = await computeContentRevision(dupLines);
  await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 14, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/dup.ex", expected_revision: dupRev0, edits: [{ old_text: "def a do\n  val = 1", new_text: "def a do\n  val = 2" }] } },
  }, { mcpSessionId: "s1" });
  const rAmb = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 15, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/dup.ex", expected_revision: dupRev0, edits: [{ old_text: "  val = 1", new_text: "  val = 99" }] } },
  }, { mcpSessionId: "s2" });
  assert.equal(rAmb.result.isError, true, "Originally ambiguous old_text touched by intervening commit must reject");
  assert.match(rAmb.result.content[0].text, /ambiguous_text_touched/);

  // Regression (HIGH #2.2): external revert back to earlier MCP revision must NOT skip tail!
  const tailLines = Array.from({ length: 20 }, (_, i) => `t_${i + 1} = ${i + 1}`).join("\n") + "\n";
  h.files.set("lib/tail.ex", tailLines);
  const tRev0 = await computeContentRevision(tailLines);
  const tc1 = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 16, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/tail.ex", expected_revision: tRev0, edits: [{ old_text: "t_1 = 1", new_text: "t_1 = 10" }] } },
  }, { mcpSessionId: "s1" });
  const tRev1Text = h.files.get("lib/tail.ex");
  const tRev1 = extractWrappedJson(tc1.result.content[0].text).revision;
  await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 17, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/tail.ex", expected_revision: tRev1, edits: [{ old_text: "t_2 = 2", new_text: "t_2 = 20" }] } },
  }, { mcpSessionId: "s1" });
  // Human externally reverts disk back to tRev1
  h.files.set("lib/tail.ex", tRev1Text);
  const rTailSkip = await h.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 18, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/tail.ex", expected_revision: tRev0, edits: [{ old_text: "t_18 = 18", new_text: "t_18 = 180" }] } },
  }, { mcpSessionId: "s2" });
  assert.equal(rTailSkip.result.isError, true, "External revert past tail commit must reject");

  h.presence.clearAll();
});

test("M4.6 Cross-node Cluster Agent Presence (opaque presenceId, reading opt-in, tag isolation, authenticated peer label & dual-source CM6 mixer)", () => {
  // 1. Local broadcast items exclude reading by default and ALWAYS exclude restricted/non-syncable paths
  const bus = createAgentPresenceBus();
  bus.registerSession("secret_mcp_session", { name: "Codex" });
  bus.emitEvent({ agentId: "secret_mcp_session", requestId: "r1", action: "reading", phase: "completed", path: "lib/a.ex", ranges: [{ fromLine: 1, toLine: 4, kind: "reading" }] });
  bus.emitEvent({ agentId: "secret_mcp_session", requestId: "w1", action: "writing", phase: "completed", path: "lib/b.ex", ranges: [{ fromLine: 5, toLine: 7, kind: "modified" }] });
  bus.emitEvent({ agentId: "secret_mcp_session", requestId: "w2", action: "writing", phase: "completed", path: ".env", ranges: [{ fromLine: 1, toLine: 1, kind: "modified" }] });

  const defItems = bus.getLocalBroadcastItems({ includeReading: false });
  assert.equal(defItems.length, 1);
  assert.equal(defItems[0].path, "lib/b.ex");
  assert.equal(defItems[0].action, "writing");
  assert.notEqual(defItems[0].presenceId, "secret_mcp_session");

  const withRead = bus.getLocalBroadcastItems({ includeReading: true });
  assert.equal(withRead.length, 2);
  assert.equal(withRead.some((i) => i.path === ".env"), false, "Restricted paths must never broadcast");

  // 2. peer_ops_sync encodes, sanitizes, enforces outbound same-pool isolation, and drops malformed / db-peer / secret 0x28 frames
  const sentFrames = [];
  let peerChanges = 0;
  const webPeer = { nodeId: "nodeblueaaaaaaaa", closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: "web" } } };
  const greenPeer = { nodeId: "nodegreenaaaaaaa", closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: "web" } } };
  const dbPeer = { nodeId: "nodedbaaaaaaaaaa", closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: "db" } } };
  const peersMap = new Map([[webPeer.nodeId, webPeer], [greenPeer.nodeId, greenPeer], [dbPeer.nodeId, dbPeer]]);
  const ops = createPeerOpsSyncController({
    getState: () => ({ active: true, myRole: "web", myNodeId: "nodeselfaaaaaaaa" }),
    getPeers: () => peersMap,
    getPeer: (id) => peersMap.get(id) || null,
    sendMeshControlFrame: (peer, msgType, _a, _b, payload) => {
      sentFrames.push({ peerId: peer.nodeId, msgType, obj: JSON.parse(new TextDecoder().decode(payload)) });
    },
    emitMeshState: () => { peerChanges += 1; },
    log: () => {},
  });

  // Publish local presence with same-pool targetPeerIds -> broadcasts 0x28 ONLY to matching blue peer, never green or db!
  ops.publishLocalAgentPresence({ tag: "blue", items: defItems, targetPeerIds: [webPeer.nodeId] });
  const blueFrame = sentFrames.find((f) => f.msgType === MESH_MSG_AGENT_PRESENCE && f.peerId === webPeer.nodeId);
  assert.ok(blueFrame, "Same-pool web peer must receive 0x28");
  assert.equal(blueFrame.obj.tag, "blue");
  assert.equal(blueFrame.obj.items.length, 1);
  assert.equal(JSON.stringify(blueFrame.obj).includes("secret_mcp_session"), false, "mcpSessionId must never leave tab");
  assert.equal(sentFrames.some((f) => f.peerId === greenPeer.nodeId), false, "Other-pool peer must never receive 0x28 on wire");
  assert.equal(sentFrames.some((f) => f.peerId === dbPeer.nodeId), false, "DB peer must never receive 0x28 on wire");

  // Publishing with empty tag sends zero items (fail-closed)
  sentFrames.length = 0;
  ops.publishLocalAgentPresence({ tag: "", items: defItems, targetPeerIds: [webPeer.nodeId] });
  assert.equal(sentFrames[0]?.obj?.items?.length, 0);

  // Incoming 0x28 from db peer is dropped
  const enc = new TextEncoder();
  ops.handleFrame(dbPeer, MESH_MSG_AGENT_PRESENCE, enc.encode(JSON.stringify({
    seq: 1, tag: "blue", items: [{ presenceId: "deadbeef01234567", agentName: "Spoof", action: "writing", path: "lib/b.ex", ranges: [] }],
  })));
  assert.equal(ops.getSnapshot().remoteAgentPresence[dbPeer.nodeId], undefined);

  // Incoming 0x28 from web peer sanitizes invalid/secret paths, parens, & bidi chars (including \u061c)
  ops.handleFrame(webPeer, MESH_MSG_AGENT_PRESENCE, enc.encode(JSON.stringify({
    seq: 1,
    tag: "blue",
    items: [
      { presenceId: "deadbeef01234567", agentName: "Codex\u202e\u061c (fake) #1", action: "writing", path: "lib/b.ex", ranges: [{ fromLine: 5, toLine: 7, kind: "modified" }], caretLine: 5 },
      { presenceId: "deadbeef01234567", agentName: "Evil", action: "writing", path: "config/prod.secret.exs", ranges: [] },
      { presenceId: "bad-id!", agentName: "BadId", action: "writing", path: "lib/b.ex", ranges: [] },
    ],
  })));
  // Green peer spoofing wire tag="blue" AND tag="" -> accepted by transport, MUST be rejected by authoritative bridge!
  ops.handleFrame(greenPeer, MESH_MSG_AGENT_PRESENCE, enc.encode(JSON.stringify({
    seq: 1,
    tag: "blue",
    items: [
      { presenceId: "cafebabe01234567", agentName: "SpoofGreen", action: "writing", path: "lib/b.ex", ranges: [{ fromLine: 1, toLine: 2, kind: "modified" }], caretLine: 1 },
    ],
  })));
  const snap1 = ops.getSnapshot().remoteAgentPresence;
  assert.equal(snap1[webPeer.nodeId].items.length, 1);
  assert.equal(snap1[webPeer.nodeId].items[0].agentName, "Codex fake #1");

  // 3. cluster_agent_presence projects ONLY authoritative matching-tag peer with roster label into CM6 "remote" layer
  const cmUpdates = [];
  const doc = makeMiniDom();
  const bridge = createClusterAgentPresenceBridge({
    doc,
    state: {
      workbenchInstance: {
        updateAgentPresence: (p, entries, source) => cmUpdates.push({ p, entries, source }),
      },
    },
  });

  // Same-pool blue tab sees nodeblue as "Codex fake #1 (node-1)", and IGNORES greenPeer even though it forged wire tag="blue"!
  bridge.syncFromClusterState({
    connectionState: "connected",
    activeCluster: { nodeId: "nodeselfaaaaaaaa", role: "web", variant: "blue" },
    routingPolicy: null,
    nodes: [
      { nodeId: webPeer.nodeId, label: "node-1", role: "web", variant: "blue", online: true },
      { nodeId: greenPeer.nodeId, label: "node-green", role: "web", variant: "green", online: true },
    ],
  }, { getRemoteAgentPresence: () => snap1 });

  assert.equal(cmUpdates.length, 1);
  assert.equal(cmUpdates[0].source, "remote");
  assert.equal(cmUpdates[0].entries.length, 1, "Spoofed green peer claiming wire tag blue must be blocked by authoritative roster");
  assert.equal(cmUpdates[0].entries[0].agentName, "Codex fake #1 (node-1)");
  assert.equal(bridge.getRemoteEditorsForPath("lib/b.ex")[0].owner, "node-1");

  // Range update with same caretLine and range count MUST update fingerprint (M1/HIGH #5 regression)
  cmUpdates.length = 0;
  const snapUpdated = {
    [webPeer.nodeId]: {
      tag: "blue",
      updatedAtMs: Date.now(),
      items: [{ ...snap1[webPeer.nodeId].items[0], ranges: [{ fromLine: 5, toLine: 25, kind: "modified" }] }],
    },
  };
  bridge.syncFromClusterState({
    connectionState: "connected",
    activeCluster: { nodeId: "nodeselfaaaaaaaa", role: "web", variant: "blue" },
    routingPolicy: null,
    nodes: [{ nodeId: webPeer.nodeId, label: "node-1", role: "web", variant: "blue", online: true }],
  }, { getRemoteAgentPresence: () => snapUpdated });
  assert.equal(cmUpdates.length, 1, "Range bound change must not be swallowed by fingerprint");
  assert.deepEqual(bridge.getRemoteEditorsForPath("lib/b.ex")[0].ranges, [[5, 25]]);

  // Different-pool green tab ignores blue peer completely!
  cmUpdates.length = 0;
  bridge.syncFromClusterState({
    connectionState: "connected",
    activeCluster: { nodeId: "nodeselfaaaaaaaa", role: "web", variant: "green" },
    routingPolicy: null,
    nodes: [{ nodeId: webPeer.nodeId, label: "node-1", role: "web", variant: "blue", online: true }],
  }, { getRemoteAgentPresence: () => snap1 });
  assert.equal(cmUpdates.length, 1);
  assert.deepEqual(cmUpdates[0].entries, [], "Green tab must clear/ignore blue peer agent presence");

  // Peer disconnect clears remote presence cleanly
  ops.onPeerDisconnected(webPeer.nodeId);
  assert.equal(ops.getSnapshot().remoteAgentPresence[webPeer.nodeId], undefined);

  // 4. CM6 Dual-Source Mixer prioritizes "local" over flooded "remote" even when remote registered first!
  const dispatched = [];
  const fakeView = { destroyed: false, dispatch: (tr) => dispatched.push(tr) };
  const support = createAgentPresenceSupport(makeMockCm());
  const mixer = createDockHostAgentBridge({
    primitives: { agentPresence: support },
    forEachPane: (fn) => fn({ path: "lib/b.ex", view: fakeView }),
    normalizeRelPath: (p) => String(p || "").trim(),
  });
  const remoteFlood = Array.from({ length: 16 }, (_, i) => ({
    agentId: `remote:n1:${i}`, renderKey: `remote:n1:${i}`, agentName: `Flood${i} (node-1)`, action: "writing", ranges: [{ fromLine: 1, toLine: 1, kind: "modified" }], caretLine: 1,
  }));
  mixer.updateAgentPresence("lib/b.ex", remoteFlood, "remote");
  mixer.updateAgentPresence("lib/b.ex", [{ agentId: "local_1", renderKey: "local_1:r1", agentName: "LocalCodex", action: "reading", ranges: [{ fromLine: 1, toLine: 2, kind: "reading" }], caretLine: 1 }], "local");
  const merged = dispatched[dispatched.length - 1].effects.value;
  assert.equal(merged[0].agentName, "LocalCodex", "Local presence must always precede remote entries");
  assert.equal(merged.length, 7, "1 local + capped 6 remote entries");
  mixer.updateAgentPresence("lib/b.ex", [], "remote");
  assert.equal(dispatched[dispatched.length - 1].effects.value.length, 1, "Clearing remote must preserve local");
  assert.equal(dispatched[dispatched.length - 1].effects.value[0].agentName, "LocalCodex");

  bridge.clearAll();
  bus.clearAll();
  assert.ok(peerChanges > 0);
});
