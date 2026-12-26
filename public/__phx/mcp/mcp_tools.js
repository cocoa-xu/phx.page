// ============================================================================
// Browser-Tab MCP Tool Catalog, VM Health Telemetry, and Sandboxed Executors
// ============================================================================
// All tool descriptions and JSON schemas are strictly hardcoded here (never
// reflected dynamically from guest VM code). Every workspace read/write enforces
// allowLocalMount=false, secret/DB path exclusion, dirty-editor protection,
// and CRDT/code-sync flushing.

import { ALL_MCP_TOOLS } from "./mcp_schemas.js";
export { ALL_MCP_TOOLS };
import {
  TIDEWAVE_DEV_ALLOWLIST,
  TIDEWAVE_INSPECT_ALLOWLIST,
  filterMcpListedFiles,
  normalizeAndValidateOpsArgs,
  stripBidiAndControl,
} from "./mcp_policy.js";
import { createMcpWorkspaceFileOps } from "./mcp_patch_ops.js";
import {
  getEditorContext,
  getPreviewSelection,
  listOpenEditorFiles,
} from "./mcp_context_tools.js";
import {
  runHexAddPackages,
  runHexListDeps,
  runHexRemovePackages,
  runHexSearchPackages,
} from "../ide/shared/hex_package_tools.js";

const LIVEVIEW_PID_RE = /^(?:\d{1,8}\.\d{1,8}\.\d{1,8}|<\d{1,8}\.\d{1,8}\.\d{1,8}>)$/;
const MCP_CDP_ALLOWED_PORTS = Object.freeze(new Set(["4000"]));

function decodeCdpUrlPathFully(rawUrl) {
  let cur = String(rawUrl || "");
  for (let i = 0; i < 4; i += 1) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      return null;
    }
  }
  return cur;
}

function normalizeMcpCdpUrl(rawInput) {
  let raw = typeof rawInput === "string" && rawInput.trim() ? rawInput.trim() : "http://127.0.0.1:4000/";
  if (raw.startsWith("/") && !raw.startsWith("//")) raw = `http://127.0.0.1:4000${raw}`;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("MCP cdp_screenshot requires a valid http://127.0.0.1:4000/ URL or relative path");
  }
  if (parsed.protocol !== "http:" || parsed.username || parsed.password) {
    throw new Error("MCP cdp_screenshot is restricted to http://127.0.0.1:4000/ application pages");
  }
  if (parsed.hostname === "localhost" && parsed.port === "4000") {
    parsed.hostname = "127.0.0.1";
  }
  if (parsed.hostname !== "127.0.0.1" || parsed.port !== "4000") {
    throw new Error("MCP cdp_screenshot is restricted to http://127.0.0.1:4000/ application pages");
  }
  const decodedPath = decodeCdpUrlPathFully(parsed.pathname);
  if (
    !decodedPath ||
    decodedPath.includes("..") ||
    decodedPath.includes("\\") ||
    decodedPath.toLowerCase().includes("tidewave")
  ) {
    throw new Error("MCP cdp_screenshot path is blocked");
  }
  return parsed.href;
}

function assertNotAborted(signal) {
  if (signal?.aborted) throw new Error("Cancelled by MCP client");
}

function buildAllowlistedTidewaveArgs(rawName, args) {
  const a = args && typeof args === "object" ? args : {};
  if (rawName === "get_logs") {
    const tail = Math.max(1, Math.min(500, Math.trunc(Number(a.tail) || 50)));
    return { tail };
  }
  if (rawName === "get_source_location" || rawName === "get_docs") {
    const ref = typeof a.reference === "string" ? a.reference.trim() : "";
    if (!ref || ref.length > 200) throw new Error("A valid Elixir module or MFA reference is required");
    return { reference: ref };
  }
  if (rawName === "project_eval") {
    if (typeof a.code !== "string" || !a.code.trim()) throw new Error("code is required");
    return { code: a.code };
  }
  if (rawName === "execute_sql_query") {
    if (typeof a.query !== "string" || !a.query.trim()) throw new Error("query is required");
    const out = { query: a.query };
    if (Array.isArray(a.arguments)) out.arguments = a.arguments;
    return out;
  }
  throw new Error(`Unsupported Tidewave tool "${rawName}"`);
}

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
          timeline: Number.isFinite(Number(ha.timeline)) ? Number(ha.timeline) : 0,
          primaryNodeId: ha.primaryNodeId ? String(ha.primaryNodeId) : null,
          isPrimary: Boolean(ha.isPrimary),
          leaseValid: Boolean(ha.leaseValid),
          syncPolicy: String(ha.syncPolicy || "async"),
          syncEffective: String(ha.syncEffective || "async"),
          syncDegradePolicy: String(ha.syncDegradePolicy || "manual_warn"),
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

export function createMcpToolExecutor({ ctx, getInflightCount, getEventLoopLagMs, onShowInviteInBrowser, onHistoryChange }) {
  async function execInVm(cmd) {
    const vm = ctx.state.vm;
    if (!vm) throw new Error("VM is not running");
    const r = await vm.exec("sh", ["-c", cmd], { user: "root" });
    return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
  }

  const fileOps = createMcpWorkspaceFileOps({ ctx, execInVm, onHistoryChange });

  async function collectHealth() {
    const vm = ctx.state.vm;
    const presetKey = ctx.state.presetDropdown?.getValue?.() || "";
    const presetCfg = presetKey && ctx.state.manifest?.presets?.[presetKey];
    const presetMem = Number(presetCfg?.memoryMiB || presetCfg?.ramMiB || ctx.state.activePresetMemMiB || 1024);
    let usedMiB = Number.isFinite(ctx.state.lastVmRamUsedMiB) ? Math.round(ctx.state.lastVmRamUsedMiB) : null;
    let totalMiB = Number.isFinite(ctx.state.lastVmRamTotalMiB) ? Math.round(ctx.state.lastVmRamTotalMiB) : presetMem;
    if (vm && typeof vm.exec === "function" && usedMiB === null) {
      try {
        const memRes = await vm.exec("sh", ["-c", "free -m 2>/dev/null | awk 'NR==2{print $3\" \"$2}'"], { user: "root", timeout: 2000 });
        const parts = String(memRes?.stdout || "").trim().split(/\s+/);
        const u = Number(parts[0]);
        const t = Number(parts[1]);
        if (Number.isFinite(u) && Number.isFinite(t) && t > 0) {
          usedMiB = Math.round(u);
          totalMiB = Math.round(t);
        }
      } catch {}
    }
    let pressure = "low";
    if (usedMiB !== null && totalMiB > 0) {
      const ratio = usedMiB / totalMiB;
      if (ratio >= 0.85) pressure = "high";
      else if (ratio >= 0.65) pressure = "moderate";
    }
    const tabVisible = typeof ctx.doc?.visibilityState === "string" ? ctx.doc.visibilityState === "visible" : true;
    const dbSnap = ctx.stores?.dbStore?.getSnapshot?.() || ctx.stores?.dbStore?.getState?.() || {};
    const mgr = ctx.state.clusterManagerInstance;
    return {
      vmRunning: Boolean(vm),
      vmMemoryUsedMiB: usedMiB,
      vmMemoryTotalMiB: totalMiB,
      vmMemoryPressure: pressure,
      phoenixStatus: mapPhoenixStatus(ctx.state.phoenixServerState),
      inflightMcpCalls: getInflightCount(),
      eventLoopLagMs: tabVisible ? Math.round(getEventLoopLagMs()) : null,
      tabVisible,
      dbEngine: String(dbSnap.activeDbEngine || dbSnap.activeEngine || dbSnap.engine || "sqlite"),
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

  async function execute(
    name,
    args,
    { signal, mcpSessionId = "", allowUnsavedBuffers = false, isUnsavedBuffersAllowed = null, agentMeta = null, onProgress = null, getActiveEditorsForPath = null } = {}
  ) {
    assertNotAborted(signal);
    const a = args && typeof args === "object" ? args : {};
    const agentName = agentMeta?.agentName || "";

    if (name === "vm_get_health") {
      return { kind: "json", source: "vm_health", data: await collectHealth() };
    }
    if (name === "vm_list_files") {
      const files = await ctx.state.vmFileOps.listFiles({ includeLocalMount: false });
      return { kind: "json", source: "workspace_files", data: { files: filterMcpListedFiles(files) } };
    }
    const getMergedEditors = (p) => [
      ...(typeof getActiveEditorsForPath === "function" ? getActiveEditorsForPath(p) : []),
      ...(ctx.state.clusterAgentPresence?.getRemoteEditorsForPath?.(p) || []),
    ];

    if (name === "vm_read_file") {
      const res = await fileOps.readJailedFile(a.path, {
        startLine: a.start_line,
        endLine: a.end_line,
        signal,
      });
      const activeEditors = getMergedEditors(res.path);
      return {
        kind: "text",
        source: `file:${res.path}`,
        text: res.content,
        metaJson: {
          path: res.path,
          revision: res.diskRevision,
          disk_revision: res.diskRevision,
          total_lines: res.totalLines,
          start_line: res.startLine,
          end_line: res.endLine,
          dirty: res.dirty,
          ...(activeEditors.length > 0 ? { active_editors: activeEditors } : {}),
        },
        presence: {
          action: "reading",
          path: res.path,
          ranges: res.isRanged ? [{ fromLine: res.startLine, toLine: res.endLine, kind: "reading" }] : [],
          caretLine: res.isRanged ? res.startLine : null,
          fileLevelOnly: !res.isRanged,
          revision: res.diskRevision,
        },
      };
    }
    if (name === "editor_get_context") {
      const data = await getEditorContext({
        ctx,
        allowUnsavedBuffers: Boolean(allowUnsavedBuffers),
        isUnsavedBuffersAllowed,
        readJailedFileRaw: fileOps.readJailedFileRaw,
        getActiveEditors: getMergedEditors,
        signal,
      });
      return { kind: "json", source: "editor_context", data };
    }
    if (name === "editor_list_open_files") {
      const data = await listOpenEditorFiles({
        ctx,
        allowUnsavedBuffers: Boolean(allowUnsavedBuffers),
        isUnsavedBuffersAllowed,
      });
      return { kind: "json", source: "editor_open_files", data };
    }
    if (name === "preview_get_selection") {
      return { kind: "json", source: "preview_selection", data: getPreviewSelection({ ctx }) };
    }
    if (name === "vm_write_file") {
      const res = await fileOps.writeJailedFile(a.path, a.content, {
        expectedRevision: a.expected_revision,
        overwriteDirty: Boolean(a.overwrite_dirty),
        agentName,
        signal,
      });
      return {
        kind: "json",
        source: `write:${res.path}`,
        data: res,
        presence: {
          action: "writing",
          path: res.path,
          ranges: res.changed_ranges,
          caretLine: res.changed_ranges?.[0]?.fromLine || 1,
          fileLevelOnly: false,
          revision: res.revision,
        },
      };
    }
    if (name === "vm_apply_patch") {
      const res = await fileOps.applyPatch({
        path: a.path,
        edits: a.edits,
        expectedRevision: a.expected_revision,
        overwriteDirty: Boolean(a.overwrite_dirty),
        agentName,
        signal,
      });
      const { presenceFiles, ...publicData } = res;
      return { kind: "json", source: `patch:${res.path}`, data: publicData, presenceBatch: presenceFiles };
    }
    if (name === "vm_apply_changeset") {
      const res = await fileOps.applyChangeset({
        files: a.files,
        rollbackOnCompileError: Boolean(a.rollback_on_compile_error),
        agentName,
        signal,
      });
      const { presenceFiles, ...publicData } = res;
      return { kind: "json", source: "changeset", data: publicData, presenceBatch: presenceFiles };
    }
    if (name === "phoenix_restart") {
      const needCompile = a.need_compile !== false;
      const res = await ctx.actions.restartPhoenixServer({ fetchDeps: false, needCompile, openLogs: false, onProgress });
      if (res && res.ok === false) throw new Error(res.error || "Phoenix server restart failed");
      return { kind: "json", source: "phoenix_restart", data: { ok: true, needCompile } };
    }

    // Tidewave tools (strict positive allowlist + allowlisted arguments + full content join)
    if (name.startsWith("tidewave__")) {
      const raw = name.slice("tidewave__".length);
      if (!TIDEWAVE_INSPECT_ALLOWLIST.has(raw) && !TIDEWAVE_DEV_ALLOWLIST.has(raw)) {
        throw new Error(`Tidewave tool "${raw}" is not allowed over MCP`);
      }
      const safeArgs = buildAllowlistedTidewaveArgs(raw, a);
      const { tidewave } = await ctx.modules.getAgentSuite();
      const res = await tidewave.callTool(raw, safeArgs, signal);
      const blocks = Array.isArray(res?.content) ? res.content : [];
      const text = blocks.length > 0
        ? blocks.map((b) => (typeof b?.text === "string" ? b.text : JSON.stringify(b))).join("\n")
        : JSON.stringify(res);
      if (res?.isError) throw new Error(text || `Tidewave ${raw} failed`);
      return { kind: "text", source: `tidewave:${raw}`, text };
    }

    // LiveDebugger read-only inspection (strict arg validation + positional false for includePrivate)
    if (name.startsWith("live_debugger_")) {
      const { ldBridge } = await ctx.modules.getAgentSuite();
      if (name === "live_debugger_list_views") {
        const res = await ldBridge.listViews();
        return { kind: "json", source: "live_debugger:views", data: res };
      }
      const pid = typeof a.pid === "string" ? a.pid.trim() : "";
      if (!LIVEVIEW_PID_RE.test(pid)) throw new Error("Invalid LiveView PID format (expected e.g. 0.512.0)");
      if (name === "live_debugger_get_state") {
        let cid = null;
        if (a.cid !== undefined && a.cid !== null) {
          if (typeof a.cid !== "number" || !Number.isSafeInteger(a.cid) || a.cid < 0) {
            throw new Error("Invalid component CID");
          }
          cid = a.cid;
        }
        const res = await ldBridge.getState(pid, cid);
        return { kind: "json", source: `live_debugger:state:${pid}`, data: res };
      }
      if (name === "live_debugger_get_traces") {
        const lim = a.limit === undefined ? 20 : Math.max(1, Math.min(100, Math.trunc(Number(a.limit) || 20)));
        const res = await ldBridge.getTraces(pid, lim);
        return { kind: "json", source: `live_debugger:traces:${pid}`, data: res };
      }
      if (name === "live_debugger_get_trace_detail") {
        if (typeof a.trace_id !== "number" || !Number.isSafeInteger(a.trace_id) || a.trace_id > 0) {
          throw new Error("trace_id must be a non-positive integer");
        }
        const tid = a.trace_id;
        // Positional boolean false (live_debugger_bridge.js takes boolean, NOT options object!)
        const res = await ldBridge.getTraceDetail(pid, tid, false);
        return { kind: "json", source: `live_debugger:trace:${pid}:${tid}`, data: res };
      }
    }

    if (name === "hexdocs_llms_txt") {
      const pkg = typeof a.package === "string" ? a.package.trim() : "";
      const page = typeof a.page === "string" ? a.page.trim() : "";
      if (!pkg || pkg.length > 64 || page.length > 160) throw new Error("Invalid HexDocs package or page");
      const exportMod = await ctx.modules.getExportImport();
      const res = await exportMod.fetchHexDocsLlmsTxt(pkg, page, { signal });
      const text = typeof res === "string" ? res : String(res?.content ?? JSON.stringify(res));
      return { kind: "text", source: `hexdocs:${pkg}`, text };
    }

    if (name === "hex_search_packages") {
      const hexMod = await ctx.modules.getHexPickerModule();
      const data = await runHexSearchPackages({
        query: a.query,
        limit: a.limit,
        readMixExs: async () => (await fileOps.readJailedFile("mix.exs", { signal })).content,
        hexMod,
        signal,
      });
      return { kind: "json", source: "hex_search", data };
    }

    if (name === "hex_list_deps") {
      const data = await runHexListDeps({
        readMixExs: async () => (await fileOps.readJailedFile("mix.exs", { signal })).content,
      });
      return { kind: "json", source: "hex_deps", data };
    }

    if (name === "hex_add_packages" || name === "hex_remove_packages") {
      const readMixExs = async () => (await fileOps.readJailedFile("mix.exs", { signal })).content;
      const writeMixExs = async (content, { overwriteDirty }) =>
        fileOps.writeJailedFile("mix.exs", content, { overwriteDirty: Boolean(overwriteDirty), agentName, signal });
      const restartPhoenixServer = (opts) => ctx.actions.restartPhoenixServer(opts);
      const onPendingMixBanner = (msg) => ctx.actions.showMixDepsBanner?.(msg);
      const res = name === "hex_add_packages"
        ? await runHexAddPackages({
            packages: a.packages,
            install: a.install !== false,
            overwriteDirty: Boolean(a.overwrite_dirty),
            readMixExs,
            writeMixExs,
            hexMod: await ctx.modules.getHexPickerModule(),
            restartPhoenixServer,
            onPendingMixBanner,
            onProgress,
            signal,
          })
        : await runHexRemovePackages({
            packages: a.packages,
            cleanAndRestart: a.clean_and_restart !== false,
            force: Boolean(a.force),
            overwriteDirty: Boolean(a.overwrite_dirty),
            readMixExs,
            writeMixExs,
            restartPhoenixServer,
            onPendingMixBanner,
            onProgress,
          });
      const { mix_write: mixWrite, ...publicData } = res;
      if (mixWrite?.revision) publicData.mix_revision = mixWrite.revision;
      return {
        kind: "json",
        source: name,
        data: publicData,
        ...(mixWrite
          ? {
              presence: {
                action: "writing",
                path: "mix.exs",
                ranges: mixWrite.changed_ranges,
                caretLine: mixWrite.changed_ranges?.[0]?.fromLine || 1,
                fileLevelOnly: false,
                revision: mixWrite.revision,
              },
            }
          : {}),
      };
    }

    if (name === "cdp_screenshot" || name === "cdp_eval" || name === "cdp_perf_metrics") {
      const cdp = ctx.state.cdpManagerInstance;
      if (!cdp || !cdp.isReady?.()) {
        throw new Error("Headless Chromium CDP is not enabled or not ready in this tab");
      }
      if (name === "cdp_screenshot") {
        const targetUrl = normalizeMcpCdpUrl(a.url);
        const shot = await cdp.captureScreenshot({
          url: targetUrl,
          width: Math.max(320, Math.min(1920, Math.trunc(Number(a.width) || 1280))),
          height: Math.max(240, Math.min(1600, Math.trunc(Number(a.height) || 800))),
          fullPage: Boolean(a.full_page),
          allowedPorts: MCP_CDP_ALLOWED_PORTS,
          ...(mcpSessionId ? { mcpSessionId } : {}),
        });
        const rawB64 = String(shot?.dataUrl || "").replace(/^data:image\/png;base64,/i, "");
        if (!rawB64) throw new Error("CDP screenshot returned empty image");
        return { kind: "image", source: "cdp_screenshot", mimeType: "image/png", data: rawB64 };
      }
      if (name === "cdp_eval") {
        if (typeof a.expression !== "string" || !a.expression.trim()) throw new Error("expression is required");
        const res = mcpSessionId
          ? await cdp.evaluateJs(a.expression, { mcpSessionId })
          : await cdp.evaluateJs(a.expression);
        return { kind: "json", source: "cdp_eval", data: res };
      }
      const metrics = await (
        cdp.getPerfMetrics
          ? (mcpSessionId ? cdp.getPerfMetrics({ mcpSessionId }) : cdp.getPerfMetrics())
          : cdp.getPerformanceMetrics()
      );
      return { kind: "json", source: "cdp_perf_metrics", data: metrics };
    }

    if (name === "cluster_get_status") {
      return { kind: "json", source: "cluster_status", data: buildSanitizedClusterStatus(ctx.state.clusterManagerInstance) };
    }

    // Ops tier tools (strictly canonicalized before any side effect)
    if (name === "cluster_switch_traffic") {
      const { args: norm } = normalizeAndValidateOpsArgs(name, a);
      const { mgr } = assertClusterReady();
      if (norm.mode === "blue-green") {
        await mgr.setBlueGreen(norm.active_variant);
      } else if (norm.mode === "ab-weighted") {
        const w = norm.weights;
        await mgr.setAbWeights({ blue: w.blue, green: w.green, ...(w.canary > 0 ? { canary: w.canary } : {}) });
      } else if (norm.mode === "manual-pin") {
        await mgr.setManualPin(norm.node_id);
      }
      if (typeof norm.sticky === "boolean") await mgr.setSticky(norm.sticky);
      return { kind: "json", source: "cluster_ops", data: { ok: true, ...norm } };
    }

    if (name === "cluster_set_node_slot") {
      const { args: norm } = normalizeAndValidateOpsArgs(name, a);
      const { mgr } = assertClusterReady();
      await mgr.assignNodeSlot(norm.node_id, norm.slot);
      return { kind: "json", source: "cluster_ops", data: { ok: true, nodeId: norm.node_id, slot: norm.slot } };
    }

    if (name === "cluster_drain_local_node") {
      const { args: norm } = normalizeAndValidateOpsArgs(name, a);
      const { mgr } = assertClusterReady();
      await mgr.toggleDrain(norm.draining);
      return { kind: "json", source: "cluster_ops", data: { ok: true, localDraining: norm.draining } };
    }

    if (name === "cluster_create_node_invite") {
      const { args: norm } = normalizeAndValidateOpsArgs(name, a);
      const { mgr } = assertClusterReady();
      const inv = await mgr.startEnrollmentInvite({ role: "web", label: norm.label, variant: norm.slot });
      onShowInviteInBrowser?.(inv);
      // Never return joinUrl (#ek= enrollSecret) or qrSvg over MCP!
      return {
        kind: "json",
        source: "cluster_invite",
        data: {
          ok: true,
          enrollId: inv.enrollId,
          label: norm.label,
          role: "web",
          slot: norm.slot,
          expiresAt: inv.expiresAt,
          note: "Invite link and QR code are shown only inside the phx.page browser tab. Human SAS approval is required when the node joins.",
        },
      };
    }

    if (name === "db_ha_move_primary") {
      const { args: norm } = normalizeAndValidateOpsArgs(name, a);
      const { mgr } = assertClusterReady();
      if (!mgr.dbHa?.movePrimary) throw new Error("Replicated DB HA is not initialized");
      const snap = mgr.dbHa.getSnapshot?.() || {};
      if (snap.mode !== "replicated_ha") throw new Error("Replicated HA is not enabled");
      if (snap.fsmState !== "PRIMARY_ACTIVE") throw new Error(`Cannot move primary from state ${snap.fsmState || "unknown"}`);
      if (norm.target_node_id === snap.localNodeId) throw new Error("Target node is already the primary");
      if (!Object.hasOwn(snap.peers || {}, norm.target_node_id)) {
        throw new Error(`Target replica ${norm.target_node_id} is not connected`);
      }
      mgr.dbHa.movePrimary(norm.target_node_id);
      const after = mgr.dbHa.getSnapshot?.() || {};
      return {
        kind: "json",
        source: "db_ha_ops",
        data: { ok: true, requestedTargetNodeId: norm.target_node_id, fsmState: after.fsmState || null, busyOp: after.busyOp || null },
      };
    }

    if (name === "db_ha_set_durability") {
      const { args: norm } = normalizeAndValidateOpsArgs(name, a);
      const { mgr } = assertClusterReady();
      if (!mgr.dbHa?.updateSettings) throw new Error("Replicated DB HA is not initialized");
      const patch = {};
      if (norm.sync_policy !== undefined) patch.syncPolicy = norm.sync_policy;
      if (norm.sync_degrade_policy !== undefined) patch.syncDegradePolicy = norm.sync_degrade_policy;
      if (norm.auto_failover !== undefined) patch.autoFailover = norm.auto_failover;
      await mgr.dbHa.updateSettings(patch);
      return { kind: "json", source: "db_ha_ops", data: { ok: true, updated: patch } };
    }

    throw new Error(`Unknown MCP tool "${name}"`);
  }

  return {
    execute,
    collectHealth,
    undoChangeset: fileOps.undoChangeset,
    getChangesetHistory: fileOps.getHistorySnapshot,
    clearChangesetHistory: fileOps.clearHistory,
    disposeCdpSession: (mcpSessionId) => ctx.state.cdpManagerInstance?.disposeSession?.(mcpSessionId),
    disposeAllCdpSessions: () => ctx.state.cdpManagerInstance?.disposeAllSessions?.(),
  };
}
