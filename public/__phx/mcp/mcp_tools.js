// ============================================================================
// Browser-Tab MCP Tool Catalog, VM Health Telemetry, and Sandboxed Executors
// ============================================================================
// All tool descriptions and JSON schemas are strictly hardcoded here (never
// reflected dynamically from guest VM code). Every workspace read/write enforces
// allowLocalMount=false, secret/DB path exclusion, dirty-editor protection,
// and CRDT/code-sync flushing.

import { LOCAL_FILE_TOOLS } from "../ide/shared/local_tools.js";
import { safeWorkspacePath } from "../ide/shared/workspace_paths.js";
import { buildGuestPathGuardSh, shellQuote } from "../ide/vm/vm_upload_ops.js";
import {
  TIDEWAVE_DEV_ALLOWLIST,
  TIDEWAVE_INSPECT_ALLOWLIST,
  assertJailedMcpWorkspacePath,
  filterMcpListedFiles,
  stripBidiAndControl,
} from "./mcp_policy.js";

const MAX_READ_BYTES = 2 * 1024 * 1024; // 2 MiB regular-file read cap
const LIVEVIEW_PID_RE = /^<?\d+\.\d+\.\d+>?$/;
const SAFE_SLOT_RE = /^[a-z][a-z0-9_-]{0,23}$/;
const SAFE_NODE_ID_RE = /^[a-z0-9]{16}$/;
const SAFE_CDP_4000_RE = /^http:\/\/127\.0\.0\.1:4000(?:\/[^\s#]*)?$/;

const EXTRA_TOOL_SCHEMAS = Object.freeze([
  {
    name: "vm_get_health",
    description:
      "Read lightweight runtime pressure telemetry (VM RAM, Phoenix status, inflight MCP calls, main-thread event loop lag, tab visibility) to self-pace heavy operations.",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__get_logs",
    description: "Read recent Phoenix application logs from Tidewave MCP.",
    inputSchema: {
      type: "object",
      properties: { tail: { type: "integer", description: "Number of recent log lines (default 50)" } },
      required: [],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__get_source_location",
    description: "Resolve the file path and line number of an Elixir module or function.",
    inputSchema: {
      type: "object",
      properties: { reference: { type: "string", description: "Module or MFA string, e.g. Demo.Tasks" } },
      required: ["reference"],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__get_docs",
    description: "Read Elixir documentation for a loaded module or function.",
    inputSchema: {
      type: "object",
      properties: { reference: { type: "string", description: "Module or MFA string" } },
      required: ["reference"],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__project_eval",
    description: "Evaluate Elixir code inside the guest Phoenix BEAM VM.",
    inputSchema: {
      type: "object",
      properties: { code: { type: "string", description: "Elixir expression to evaluate" } },
      required: ["code"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "tidewave__execute_sql_query",
    description: "Execute a SQL query against the active guest project Ecto Repo.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "SQL statement" },
        arguments: { type: "array", items: {}, description: "Optional bound query parameters" },
      },
      required: ["query"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "phoenix_restart",
    description: "Compile and cleanly restart the Phoenix server inside the guest VM.",
    inputSchema: {
      type: "object",
      properties: { need_compile: { type: "boolean", description: "Run mix compile before restart (default true)" } },
      required: [],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_get_status",
    description:
      "Inspect sanitized read-only cluster topology, active routing policy, and database HA status (never returns keys or credentials).",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_switch_traffic",
    description:
      "Switch live cluster routing policy (Blue/Green pool switch, A/B weights, or single-node pin). Requires human confirmation in the browser tab by default.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["blue-green", "ab-weighted", "manual-pin"] },
        active_variant: { type: "string", enum: ["blue", "green"], description: "For blue-green mode" },
        weights: {
          type: "object",
          properties: { blue: { type: "integer" }, green: { type: "integer" }, canary: { type: "integer" } },
          description: "For ab-weighted mode (must sum to 100)",
        },
        node_id: { type: "string", description: "For manual-pin mode (16-char node ID)" },
        sticky: { type: "boolean", description: "Optional sticky routing toggle" },
      },
      required: ["mode"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_set_node_slot",
    description: "Reassign an online cluster web node to a pool slot (blue, green, or canary).",
    inputSchema: {
      type: "object",
      properties: {
        node_id: { type: "string" },
        slot: { type: "string", enum: ["blue", "green", "canary"] },
      },
      required: ["node_id", "slot"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_drain_local_node",
    description: "Enable or disable graceful visitor drain on this local browser tab node.",
    inputSchema: {
      type: "object",
      properties: { draining: { type: "boolean" } },
      required: ["draining"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_create_node_invite",
    description:
      "Generate a single-use SAS-verified node invite displayed inside the browser tab UI (invite secret is never returned over MCP).",
    inputSchema: {
      type: "object",
      properties: {
        label: { type: "string", description: "Human label for the invited node, e.g. node-2" },
        slot: { type: "string", enum: ["blue", "green", "canary"], description: "Target pool slot (default green)" },
      },
      required: [],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "db_ha_move_primary",
    description:
      "Perform a zero-loss planned Replicated HA primary switchover to a healthy streaming replica node.",
    inputSchema: {
      type: "object",
      properties: { target_node_id: { type: "string", description: "16-char node ID of healthy replica" } },
      required: ["target_node_id"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "db_ha_set_durability",
    description: "Update Replicated HA durability and auto-failover settings.",
    inputSchema: {
      type: "object",
      properties: {
        sync_policy: { type: "string", enum: ["async", "sync"] },
        sync_degrade_policy: { type: "string", enum: ["manual_warn", "auto_degrade"] },
        auto_failover: { type: "boolean" },
      },
      required: [],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
]);

function annotateLocalTool(t) {
  if (t.name === "vm_write_file") {
    return {
      ...t,
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string" },
          content: { type: "string" },
          overwrite_dirty: {
            type: "boolean",
            description: "Set true only to overwrite a file that has unsaved editor edits in this tab",
          },
        },
        required: ["path", "content"],
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    };
  }
  if (t.name === "live_debugger_get_trace_detail") {
    return {
      ...t,
      description:
        "Fetch details of a single LiveDebugger trace by ID (socket.private is always omitted for security).",
      inputSchema: {
        type: "object",
        properties: {
          pid: { type: "string" },
          trace_id: { type: "integer", description: "Non-positive trace ID such as 0, -1, -42" },
        },
        required: ["pid", "trace_id"],
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    };
  }
  if (t.name === "cdp_eval") {
    return {
      ...t,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    };
  }
  return {
    ...t,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: t.name === "hexdocs_llms_txt",
    },
  };
}

export const ALL_MCP_TOOLS = Object.freeze([
  ...LOCAL_FILE_TOOLS.map(annotateLocalTool),
  ...EXTRA_TOOL_SCHEMAS,
]);

export function mapPhoenixStatus(raw) {
  switch (String(raw || "").toLowerCase()) {
    case "ready": return "ready";
    case "compiling": return "compiling";
    case "restarting": return "restarting";
    case "fetching_deps": return "fetching_deps";
    case "starting": return "starting";
    case "error": return "error";
    default: return "stopped";
  }
}

export function buildSanitizedClusterStatus(manager) {
  if (!manager || typeof manager.getState !== "function") {
    return { connected: false, connectionState: "disconnected", activeCluster: null, nodes: [], routing: null, dbHa: null };
  }
  const st = manager.getState() || {};
  const ac = st.activeCluster || null;
  const pol = st.routingPolicy?.payload || null;
  const ha = st.dbHa || null;

  return {
    connected: st.connectionState === "connected",
    connectionState: String(st.connectionState || "disconnected"),
    activeCluster: ac
      ? {
          clusterId: String(ac.clusterId || ""),
          name: stripBidiAndControl(ac.name || "Cluster", 64),
          role: String(ac.role || "web"),
          variant: String(ac.variant || "blue"),
          isController: Boolean(ac.isController),
          isEphemeral: Boolean(ac.isEphemeral),
        }
      : null,
    nodes: (Array.isArray(st.nodes) ? st.nodes : []).map((n) => ({
      nodeId: String(n.nodeId || ""),
      label: stripBidiAndControl(n.label || "", 64),
      role: String(n.role || "web"),
      variant: String(n.variant || "blue"),
      online: !n.offlineLocal,
      draining: Boolean(n.draining),
      viewerCount: Number.isFinite(n.viewerCount) ? n.viewerCount : 0,
    })),
    routing: pol
      ? {
          mode: String(pol.mode || "blue-green"),
          activeVariant: String(pol.activeVariant || "blue"),
          weights: pol.weights && typeof pol.weights === "object" ? { ...pol.weights } : null,
          pinnedNodeId: pol.pinnedNodeId ? String(pol.pinnedNodeId) : null,
          sticky: Boolean(pol.sticky),
          policyEpoch: Number(pol.policyEpoch || 0),
        }
      : null,
    dbHa: ha
      ? {
          mode: String(ha.mode || "local_primary"),
          engine: String(ha.engine || "postgres"),
          dbName: stripBidiAndControl(ha.dbName || "", 64),
          fsmState: String(ha.fsmState || "IDLE"),
          dbEpoch: Number(ha.dbEpoch || 0),
          timeline: Number(ha.timeline || 1),
          primaryNodeId: ha.primaryNodeId ? String(ha.primaryNodeId) : null,
          isPrimary: Boolean(ha.isPrimary),
          leaseValid: Boolean(ha.leaseValid),
          syncPolicy: String(ha.syncPolicy || "async"),
          syncEffective: String(ha.syncEffective || "async"),
          autoFailover: Boolean(ha.autoFailover),
          busyOp: ha.busyOp ? String(ha.busyOp) : null,
          peers: Object.entries(ha.peers || {}).map(([nodeId, p]) => ({
            nodeId: String(nodeId),
            fsmState: String(p?.fsmState || "IDLE"),
            diskMode: String(p?.diskMode || "ram"),
          })),
        }
      : null,
  };
}

export function createMcpToolExecutor({ ctx, getInflightCount, getEventLoopLagMs, onShowInviteInBrowser }) {
  async function execInVm(cmd) {
    const vm = ctx.state.vm;
    if (!vm) throw new Error("VM is not running");
    const r = await vm.exec("sh", ["-c", cmd], { user: "root" });
    return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
  }

  async function readJailedFile(rawPath) {
    const cleanRel = assertJailedMcpWorkspacePath(rawPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const guard = buildGuestPathGuardSh("$1", abs);
    const r = await execInVm(
      `set -- ${shellQuote(abs)}; ${guard} [ -f "$1" ] || { echo "Not a regular file" >&2; exit 2; }; SZ=$(wc -c < "$1" 2>/dev/null || echo 0); [ "$SZ" -le ${MAX_READ_BYTES} ] || { echo "File exceeds 2 MiB MCP read cap" >&2; exit 3; }; cat -- "$1"`
    );
    if (r.code !== 0) throw new Error((r.stderr || `Failed to read ${cleanRel}`).trim());
    return { path: cleanRel, content: r.stdout };
  }

  async function writeJailedFile(rawPath, content, { overwriteDirty = false } = {}) {
    const cleanRel = assertJailedMcpWorkspacePath(rawPath);
    if (typeof content !== "string") throw new Error("content must be a string");
    const runExclusive = ctx.stores?.fileBus?.runWorkspaceExclusive;
    const doWrite = async () => {
      const wb = ctx.state.workbenchInstance;
      const rawDirty = wb?.getLocalEditedPaths?.();
      const dirtyPaths = new Set(
        Array.isArray(rawDirty)
          ? rawDirty
          : rawDirty && typeof rawDirty[Symbol.iterator] === "function"
            ? Array.from(rawDirty)
            : []
      );
      if (dirtyPaths.has(cleanRel) && !overwriteDirty) {
        throw new Error(
          `File "${cleanRel}" has unsaved editor changes in the browser tab. Save it or pass overwrite_dirty: true.`
        );
      }
      const existingFiles = await ctx.state.vmFileOps.listFiles();
      const existed = filterMcpListedFiles(existingFiles).includes(cleanRel);
      const triggerReload = cleanRel !== "mix.exs" && cleanRel !== "mix.lock";
      const res = await ctx.state.vmFileOps.writeFile(cleanRel, content, {
        allowLocalMount: false,
        syncWorkbench: true,
        triggerReload,
        notifyCodeSync: true,
      });
      if (wb && dirtyPaths.has(cleanRel) && overwriteDirty) {
        wb.syncExternalFile?.(cleanRel, content, { force: true });
      }
      ctx.state.expertLspInstance?.syncExternalWrites?.([{ path: cleanRel, content }]);
      if (!existed) void ctx.actions.refreshFileTree?.()?.catch?.(() => {});
      void ctx.state.clusterManagerInstance?.flushLocalCodeSync?.({ rescan: true })?.catch?.(() => {});
      return { ok: true, path: cleanRel, reloaded: triggerReload, bytes: content.length, detail: res || null };
    };
    return typeof runExclusive === "function" ? runExclusive("mcp-write", doWrite) : doWrite();
  }

  function collectHealth() {
    const vm = ctx.state.vm;
    const presetMem = Number(ctx.state.activePresetMemMiB || 1024);
    const usedMiB = Number.isFinite(ctx.state.lastVmRamUsedMiB) ? Math.round(ctx.state.lastVmRamUsedMiB) : null;
    const totalMiB = Number.isFinite(ctx.state.lastVmRamTotalMiB) ? Math.round(ctx.state.lastVmRamTotalMiB) : presetMem;
    let pressure = "low";
    if (usedMiB !== null && totalMiB > 0) {
      const ratio = usedMiB / totalMiB;
      if (ratio >= 0.85) pressure = "high";
      else if (ratio >= 0.65) pressure = "moderate";
    }
    const dbInfo = ctx.stores?.dbStore?.getState?.();
    const mgr = ctx.state.clusterManagerInstance;
    return {
      vmRunning: Boolean(vm),
      vmMemoryUsedMiB: usedMiB,
      vmMemoryTotalMiB: totalMiB,
      vmMemoryPressure: pressure,
      phoenixStatus: mapPhoenixStatus(ctx.state.phoenixServerState),
      inflightMcpCalls: getInflightCount(),
      eventLoopLagMs: Math.round(getEventLoopLagMs()),
      tabVisible: typeof ctx.doc?.visibilityState === "string" ? ctx.doc.visibilityState === "visible" : true,
      dbEngine: String(dbInfo?.activeEngine || dbInfo?.engine || "sqlite"),
      clusterOnline: Boolean(mgr?.getState?.()?.connectionState === "connected"),
    };
  }

  function assertClusterReady() {
    const mgr = ctx.state.clusterManagerInstance;
    if (!mgr) throw new Error("Cluster is not active in this tab");
    const st = mgr.getState();
    if (st.connectionState !== "connected" || !st.activeCluster) {
      throw new Error("Cluster is not connected");
    }
    return { mgr, st };
  }

  async function execute(name, args, { signal } = {}) {
    const a = args && typeof args === "object" ? args : {};

    if (name === "vm_get_health") {
      return { kind: "json", source: "vm_health", data: collectHealth() };
    }
    if (name === "vm_list_files") {
      const files = await ctx.state.vmFileOps.listFiles();
      return { kind: "json", source: "workspace_files", data: { files: filterMcpListedFiles(files) } };
    }
    if (name === "vm_read_file") {
      const { path, content } = await readJailedFile(a.path);
      return { kind: "text", source: `file:${path}`, text: content };
    }
    if (name === "vm_write_file") {
      const res = await writeJailedFile(a.path, a.content, { overwriteDirty: Boolean(a.overwrite_dirty) });
      return { kind: "json", source: `write:${res.path}`, data: res };
    }
    if (name === "phoenix_restart") {
      const needCompile = a.need_compile !== false;
      await ctx.actions.restartPhoenixServer({ fetchDeps: false, needCompile, openLogs: false });
      return { kind: "json", source: "phoenix_restart", data: { ok: true, needCompile } };
    }

    // Tidewave tools (strict positive allowlist)
    if (name.startsWith("tidewave__")) {
      const raw = name.slice("tidewave__".length);
      if (!TIDEWAVE_INSPECT_ALLOWLIST.has(raw) && !TIDEWAVE_DEV_ALLOWLIST.has(raw)) {
        throw new Error(`Tidewave tool "${raw}" is not allowed over MCP`);
      }
      const { tidewave } = await ctx.modules.getAgentSuite();
      const res = await tidewave.callTool(raw, a, signal);
      const text = res?.content?.[0]?.text ?? JSON.stringify(res);
      if (res?.isError) throw new Error(text || `Tidewave ${raw} failed`);
      return { kind: "text", source: `tidewave:${raw}`, text };
    }

    // LiveDebugger read-only inspection (strict arg validation + include_private forced false)
    if (name.startsWith("live_debugger_")) {
      const { ldBridge } = await ctx.modules.getAgentSuite();
      if (name === "live_debugger_list_views") {
        const res = await ldBridge.listViews();
        return { kind: "json", source: "live_debugger:views", data: res };
      }
      const pid = typeof a.pid === "string" ? a.pid.trim() : "";
      if (!LIVEVIEW_PID_RE.test(pid)) throw new Error("Invalid LiveView PID format (expected e.g. 0.512.0)");
      if (name === "live_debugger_get_state") {
        const cid = a.cid === undefined || a.cid === null ? null : Number(a.cid);
        if (cid !== null && (!Number.isSafeInteger(cid) || cid < 0)) throw new Error("Invalid component CID");
        const res = await ldBridge.getState(pid, cid);
        return { kind: "json", source: `live_debugger:state:${pid}`, data: res };
      }
      if (name === "live_debugger_get_traces") {
        const lim = a.limit === undefined ? 20 : Math.max(1, Math.min(100, Math.trunc(Number(a.limit) || 20)));
        const res = await ldBridge.getTraces(pid, lim);
        return { kind: "json", source: `live_debugger:traces:${pid}`, data: res };
      }
      if (name === "live_debugger_get_trace_detail") {
        const tid = Number(a.trace_id);
        if (!Number.isSafeInteger(tid) || tid > 0) throw new Error("trace_id must be a non-positive integer");
        const res = await ldBridge.getTraceDetail(pid, tid, { includePrivate: false });
        return { kind: "json", source: `live_debugger:trace:${pid}:${tid}`, data: res };
      }
    }

    if (name === "hexdocs_llms_txt") {
      const pkg = typeof a.package === "string" ? a.package.trim() : "";
      const page = typeof a.page === "string" ? a.page.trim() : "";
      if (!pkg || pkg.length > 64 || page.length > 160) throw new Error("Invalid HexDocs package or page");
      const exportMod = await ctx.modules.getExportImport();
      const text = await exportMod.fetchHexDocsLlmsTxt(pkg, page);
      return { kind: "text", source: `hexdocs:${pkg}`, text };
    }

    if (name === "cdp_screenshot" || name === "cdp_eval" || name === "cdp_perf_metrics") {
      const cdp = ctx.state.cdpManagerInstance;
      if (!cdp || !cdp.isReady?.()) {
        throw new Error("Headless Chromium CDP is not enabled or not ready in this tab");
      }
      if (name === "cdp_screenshot") {
        const targetUrl = typeof a.url === "string" && a.url.trim() ? a.url.trim() : "http://127.0.0.1:4000/";
        if (!SAFE_CDP_4000_RE.test(targetUrl) || targetUrl.toLowerCase().includes("tidewave")) {
          throw new Error("MCP cdp_screenshot is restricted to http://127.0.0.1:4000/ application pages");
        }
        const shot = await cdp.captureScreenshot({
          url: targetUrl,
          width: Math.max(320, Math.min(1920, Math.trunc(Number(a.width) || 1280))),
          height: Math.max(240, Math.min(1600, Math.trunc(Number(a.height) || 800))),
          fullPage: Boolean(a.full_page),
        });
        const rawB64 = String(shot?.dataUrl || "").replace(/^data:image\/png;base64,/i, "");
        if (!rawB64) throw new Error("CDP screenshot returned empty image");
        return { kind: "image", source: "cdp_screenshot", mimeType: "image/png", data: rawB64 };
      }
      if (name === "cdp_eval") {
        if (typeof a.expression !== "string" || !a.expression.trim()) throw new Error("expression is required");
        const res = await cdp.evaluateJs(a.expression);
        return { kind: "json", source: "cdp_eval", data: res };
      }
      const metrics = await cdp.getPerformanceMetrics();
      return { kind: "json", source: "cdp_perf_metrics", data: metrics };
    }

    if (name === "cluster_get_status") {
      return { kind: "json", source: "cluster_status", data: buildSanitizedClusterStatus(ctx.state.clusterManagerInstance) };
    }

    // Ops tier tools
    if (name === "cluster_switch_traffic") {
      const { mgr } = assertClusterReady();
      const mode = String(a.mode || "");
      if (typeof a.sticky === "boolean") await mgr.setSticky(a.sticky);
      if (mode === "blue-green") {
        const variant = a.active_variant === "green" ? "green" : "blue";
        await mgr.setBlueGreen(variant);
        return { kind: "json", source: "cluster_ops", data: { ok: true, mode, activeVariant: variant } };
      }
      if (mode === "ab-weighted") {
        const w = a.weights || {};
        const blue = Math.max(0, Math.min(100, Math.trunc(Number(w.blue) || 0)));
        const green = Math.max(0, Math.min(100, Math.trunc(Number(w.green) || 0)));
        const canary = Math.max(0, Math.min(100, Math.trunc(Number(w.canary) || 0)));
        if (blue + green + canary !== 100) throw new Error("A/B weights must sum to 100");
        await mgr.setAbWeights({ blue, green, ...(canary > 0 ? { canary } : {}) });
        return { kind: "json", source: "cluster_ops", data: { ok: true, mode, weights: { blue, green, canary } } };
      }
      if (mode === "manual-pin") {
        const nid = String(a.node_id || "").trim();
        if (!SAFE_NODE_ID_RE.test(nid)) throw new Error("Invalid 16-char node_id");
        await mgr.setManualPin(nid);
        return { kind: "json", source: "cluster_ops", data: { ok: true, mode, pinnedNodeId: nid } };
      }
      throw new Error("Unsupported traffic mode");
    }

    if (name === "cluster_set_node_slot") {
      const { mgr } = assertClusterReady();
      const nid = String(a.node_id || "").trim();
      const slot = String(a.slot || "").trim().toLowerCase();
      if (!SAFE_NODE_ID_RE.test(nid) || !SAFE_SLOT_RE.test(slot)) throw new Error("Invalid node_id or slot");
      await mgr.assignNodeSlot(nid, slot);
      return { kind: "json", source: "cluster_ops", data: { ok: true, nodeId: nid, slot } };
    }

    if (name === "cluster_drain_local_node") {
      const { mgr } = assertClusterReady();
      const draining = Boolean(a.draining);
      await mgr.toggleDrain(draining);
      return { kind: "json", source: "cluster_ops", data: { ok: true, localDraining: draining } };
    }

    if (name === "cluster_create_node_invite") {
      const { mgr } = assertClusterReady();
      const label = stripBidiAndControl(a.label || "node-2", 32) || "node-2";
      const slot = a.slot === "blue" || a.slot === "canary" ? a.slot : "green";
      const inv = await mgr.startEnrollmentInvite({ role: "web", label, variant: slot });
      onShowInviteInBrowser?.(inv);
      // Never return joinUrl (#ek= enrollSecret) or qrSvg over MCP!
      return {
        kind: "json",
        source: "cluster_invite",
        data: {
          ok: true,
          enrollId: inv.enrollId,
          label,
          role: "web",
          slot,
          expiresAt: inv.expiresAt,
          note: "Invite link and QR code are shown only inside the phx.page browser tab. Human SAS approval is required when the node joins.",
        },
      };
    }

    if (name === "db_ha_move_primary") {
      const { mgr } = assertClusterReady();
      const targetId = String(a.target_node_id || "").trim();
      if (!SAFE_NODE_ID_RE.test(targetId)) throw new Error("Invalid 16-char target_node_id");
      if (!mgr.dbHa?.movePrimary) throw new Error("Replicated DB HA is not initialized");
      mgr.dbHa.movePrimary(targetId);
      const snap = mgr.dbHa.getSnapshot?.() || {};
      return {
        kind: "json",
        source: "db_ha_ops",
        data: { ok: true, requestedTargetNodeId: targetId, fsmState: snap.fsmState || null, busyOp: snap.busyOp || null },
      };
    }

    if (name === "db_ha_set_durability") {
      const { mgr } = assertClusterReady();
      if (!mgr.dbHa?.updateSettings) throw new Error("Replicated DB HA is not initialized");
      const patch = {};
      if (a.sync_policy !== undefined) {
        if (a.sync_policy !== "async" && a.sync_policy !== "sync") throw new Error("Invalid sync_policy");
        patch.syncPolicy = a.sync_policy;
      }
      if (a.sync_degrade_policy !== undefined) {
        if (a.sync_degrade_policy !== "manual_warn" && a.sync_degrade_policy !== "auto_degrade") {
          throw new Error("Invalid sync_degrade_policy");
        }
        patch.syncDegradePolicy = a.sync_degrade_policy;
      }
      if (typeof a.auto_failover === "boolean") patch.autoFailover = a.auto_failover;
      await mgr.dbHa.updateSettings(patch);
      return { kind: "json", source: "db_ha_ops", data: { ok: true, updated: patch } };
    }

    throw new Error(`Unknown MCP tool "${name}"`);
  }

  return { execute, collectHealth };
}
