// ============================================================================
// Browser-Tab MCP Tool Catalog, VM Health Telemetry, and Sandboxed Executors
// ============================================================================
// All tool descriptions and JSON schemas are strictly hardcoded here (never
// reflected dynamically from guest VM code). Every workspace read/write enforces
// allowLocalMount=false, secret/DB path exclusion, dirty-editor protection,
// and CRDT/code-sync flushing.

import { safeWorkspacePath } from "../ide/shared/workspace_paths.js";
import { buildGuestPathGuardSh, shellQuote } from "../ide/vm/vm_upload_ops.js";
import { ALL_MCP_TOOLS } from "./mcp_schemas.js";
export { ALL_MCP_TOOLS };
import {
  TIDEWAVE_DEV_ALLOWLIST,
  TIDEWAVE_INSPECT_ALLOWLIST,
  assertJailedMcpWorkspacePath,
  filterMcpListedFiles,
  normalizeAndValidateOpsArgs,
  stripBidiAndControl,
} from "./mcp_policy.js";

const MAX_READ_BYTES = 2 * 1024 * 1024; // 2 MiB regular-file read cap
const LIVEVIEW_PID_RE = /^(?:\d{1,8}\.\d{1,8}\.\d{1,8}|<\d{1,8}\.\d{1,8}\.\d{1,8}>)$/;
const MCP_CDP_ALLOWED_PORTS = Object.freeze(new Set(["4000"]));
const utf8Enc = new TextEncoder();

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

function sliceLines(text, startLine, endLine) {
  const hasStart = startLine !== undefined && startLine !== null;
  const hasEnd = endLine !== undefined && endLine !== null;
  if (!hasStart && !hasEnd) return text;
  if (hasStart && (typeof startLine !== "number" || !Number.isInteger(startLine) || startLine < 1)) {
    throw new Error("start_line must be a positive integer");
  }
  if (hasEnd && (typeof endLine !== "number" || !Number.isInteger(endLine) || endLine < 1)) {
    throw new Error("end_line must be a positive integer");
  }
  const s = hasStart ? startLine : 1;
  const e = hasEnd ? endLine : Number.MAX_SAFE_INTEGER;
  if (e < s) throw new Error("end_line must be greater than or equal to start_line");
  const lines = text.split("\n");
  return lines.slice(s - 1, e).join("\n");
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

export function createMcpToolExecutor({ ctx, getInflightCount, getEventLoopLagMs, onShowInviteInBrowser }) {
  async function execInVm(cmd) {
    const vm = ctx.state.vm;
    if (!vm) throw new Error("VM is not running");
    const r = await vm.exec("sh", ["-c", cmd], { user: "root" });
    return { code: r.exitCode ?? r.code ?? 0, stdout: r.stdout || "", stderr: r.stderr || "" };
  }

  async function readJailedFile(rawPath, { startLine, endLine, signal } = {}) {
    assertNotAborted(signal);
    const cleanRel = assertJailedMcpWorkspacePath(rawPath);
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const guard = buildGuestPathGuardSh("$1", abs);
    // Resolve canonical workspace root so bind/symlinked /workspace/app still works while
    // blocking any intermediate symlinked component, hardlinks (nlink > 1), and >2 MiB reads in O(1).
    const cmd = [
      `set -- ${shellQuote(abs)} ${shellQuote(cleanRel)}`,
      guard,
      `[ -f "$1" ] || { echo "Not a regular file" >&2; exit 2; }`,
      `_mcp_root=$(realpath -m -- /workspace/app 2>/dev/null) || { echo "Workspace root error" >&2; exit 2; }`,
      `_mcp_real=$(realpath -e -- "$1" 2>/dev/null) || { echo "Path resolution failed" >&2; exit 2; }`,
      `[ "$_mcp_real" = "$_mcp_root/$2" ] || { echo "Symlinked directory component blocked in MCP" >&2; exit 2; }`,
      `_mcp_nlink=$(stat -c '%h' "$1" 2>/dev/null || echo 2)`,
      `[ "$_mcp_nlink" -eq 1 ] || { echo "Hardlinked file blocked in MCP" >&2; exit 2; }`,
      `_mcp_sz=$(stat -c '%s' "$1" 2>/dev/null) || _mcp_sz=$(wc -c < "$1") || { echo "File size check failed" >&2; exit 3; }`,
      `[ "$_mcp_sz" -le ${MAX_READ_BYTES} ] || { echo "File exceeds 2 MiB MCP read cap" >&2; exit 3; }`,
      `head -c ${MAX_READ_BYTES} -- "$1"`,
    ].join("\n");
    const r = await execInVm(cmd);
    assertNotAborted(signal);
    if (r.code !== 0) throw new Error((r.stderr || `Failed to read ${cleanRel}`).trim());
    return { path: cleanRel, content: sliceLines(r.stdout, startLine, endLine) };
  }

  async function writeJailedFile(rawPath, content, { overwriteDirty = false, signal } = {}) {
    assertNotAborted(signal);
    const cleanRel = assertJailedMcpWorkspacePath(rawPath);
    if (typeof content !== "string") throw new Error("content must be a string");
    const abs = safeWorkspacePath(cleanRel, { allowLocalMount: false });
    const runExclusive = ctx.stores?.fileBus?.runWorkspaceExclusive;
    const doWrite = async () => {
      assertNotAborted(signal);
      // Unconditionally reject symlinked ancestor directories (even for non-existent new subdirs),
      // existing directories, symlinks, and hardlinks before writing.
      const guardCheck = await execInVm([
        `set -- ${shellQuote(abs)} ${shellQuote(cleanRel)}`,
        `[ ! -L "$1" ] && [ ! -d "$1" ] || { echo "Target is a symlink or directory" >&2; exit 2; }`,
        `if [ -e "$1" ]; then _nl=$(stat -c '%h' "$1" 2>/dev/null || echo 2); [ "$_nl" -eq 1 ] || { echo "Hardlinked file blocked in MCP" >&2; exit 2; }; fi`,
        `_mcp_root=$(realpath -m -- /workspace/app 2>/dev/null) || exit 2`,
        `_mcp_norm=$(realpath -m -- "$1" 2>/dev/null) || exit 2`,
        `[ "$_mcp_norm" = "$_mcp_root/$2" ] || { echo "Symlinked directory component blocked in MCP" >&2; exit 2; }`,
      ].join("\n"));
      assertNotAborted(signal);
      if (guardCheck.code !== 0) throw new Error((guardCheck.stderr || "Target path blocked in MCP").trim());

      const wb = ctx.state.workbenchInstance;
      const rawDirty = wb?.getDirtyOpenPaths?.() ?? wb?.getLocalEditedPaths?.();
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
      const existingFiles = await ctx.state.vmFileOps.listFiles({ includeLocalMount: false });
      const existed = filterMcpListedFiles(existingFiles).includes(cleanRel);
      const triggerReload = cleanRel !== "mix.exs" && cleanRel !== "mix.lock";
      const res = await ctx.state.vmFileOps.writeFile(cleanRel, content, {
        allowLocalMount: false,
        syncWorkbench: true,
        triggerReload,
        notifyCodeSync: true,
      });
      if (wb && overwriteDirty) {
        wb.syncExternalFile?.(cleanRel, content, { force: true });
      }
      ctx.state.expertLspInstance?.syncExternalWrites?.([{ path: cleanRel, content }]);
      if (!existed) void ctx.actions.refreshFileTree?.()?.catch?.(() => {});
      void ctx.state.clusterManagerInstance?.flushLocalCodeSync?.({ rescan: true })?.catch?.(() => {});
      return { ok: true, path: cleanRel, reloaded: triggerReload, bytes: utf8Enc.encode(content).byteLength, detail: res || null };
    };
    return typeof runExclusive === "function" ? runExclusive("mcp-write", doWrite) : doWrite();
  }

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

  async function execute(name, args, { signal } = {}) {
    assertNotAborted(signal);
    const a = args && typeof args === "object" ? args : {};

    if (name === "vm_get_health") {
      return { kind: "json", source: "vm_health", data: await collectHealth() };
    }
    if (name === "vm_list_files") {
      const files = await ctx.state.vmFileOps.listFiles({ includeLocalMount: false });
      return { kind: "json", source: "workspace_files", data: { files: filterMcpListedFiles(files) } };
    }
    if (name === "vm_read_file") {
      const { path, content } = await readJailedFile(a.path, {
        startLine: a.start_line,
        endLine: a.end_line,
        signal,
      });
      return { kind: "text", source: `file:${path}`, text: content };
    }
    if (name === "vm_write_file") {
      const res = await writeJailedFile(a.path, a.content, { overwriteDirty: Boolean(a.overwrite_dirty), signal });
      return { kind: "json", source: `write:${res.path}`, data: res };
    }
    if (name === "phoenix_restart") {
      const needCompile = a.need_compile !== false;
      const res = await ctx.actions.restartPhoenixServer({ fetchDeps: false, needCompile, openLogs: false });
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
      const metrics = await (cdp.getPerfMetrics ? cdp.getPerfMetrics() : cdp.getPerformanceMetrics());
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

  return { execute, collectHealth };
}
