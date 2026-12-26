// ============================================================================
// Browser-Tab MCP JSON-RPC 2.0 Dispatcher, Approval Queue, and Audit Feed
// ============================================================================
// Enforces MCP 2025-03-26 protocol, capability tiers, permanent hard blocklist,
// FIFO human confirmation for Ops tools (immutable snapshot re-verified on
// execute + 500ms arm cooldown + 120s auto-expiry), and untrusted-data framing.

import {
  MCP_PROTOCOL_VERSION,
  buildImmutableInstructions,
  computeEffectiveScopes,
  evaluateTrustPosture,
  generateBoundaryNonce,
  getToolTier,
  isToolHardBlocked,
  isToolPermitted,
  normalizeAndValidateOpsArgs,
  stripBidiAndControl,
  wrapUntrustedData,
} from "./mcp_policy.js";
import { ALL_MCP_TOOLS } from "./mcp_tools.js";
import { buildStartedPresenceList } from "./mcp_presence.js";

const MAX_AUDIT_ENTRIES = 50;
const MAX_INFLIGHT_CALLS = 32;
const MAX_PENDING_APPROVALS = 16;
const OPS_APPROVAL_TTL_MS = 120_000;
const OPS_APPROVAL_ARM_DELAY_MS = 500;

function summarizeNonOpsArgs(name, args) {
  const a = args && typeof args === "object" ? args : {};
  const dirtyFlag = a.overwrite_dirty ? " [overwrite_dirty]" : "";
  if (name === "vm_read_file" || name === "vm_write_file" || name === "vm_apply_patch") {
    const p = typeof a.path === "string" ? stripBidiAndControl(a.path, 80) : "";
    return `${p}${dirtyFlag}`.trim();
  }
  if (name === "vm_search_files") {
    const q = typeof a.query === "string" ? stripBidiAndControl(a.query, 48) : "";
    const p = typeof a.path === "string" && a.path.trim() ? ` in ${stripBidiAndControl(a.path, 36)}` : "";
    return `${q}${p}`.trim();
  }
  if (name === "mix_task") {
    const t = typeof a.task === "string" ? stripBidiAndControl(a.task, 32) : "";
    const rest = Array.isArray(a.args)
      ? a.args.slice(0, 3).map((x) => stripBidiAndControl(String(x || ""), 28)).filter(Boolean).join(" ")
      : "";
    return stripBidiAndControl(`mix ${t}${rest ? ` ${rest}` : ""}`, 96);
  }
  if (name === "vm_apply_changeset" && Array.isArray(a.files)) {
    const paths = a.files
      .map((f) => (typeof f?.path === "string" ? stripBidiAndControl(f.path, 48) : ""))
      .filter(Boolean);
    const anyDirty = a.files.some((f) => Boolean(f?.overwrite_dirty));
    const joined = stripBidiAndControl(paths.join(", "), 110);
    return `${a.files.length} files (${joined})${anyDirty ? " [overwrite_dirty]" : ""}`;
  }
  return "";
}

function captureFrozenSnapshot(getClusterSnapshot) {
  const raw = getClusterSnapshot?.() || {};
  return {
    clusterId: String(raw.clusterId || ""),
    policyEpoch: Number(raw.policyEpoch || 0),
    dbEpoch: Number(raw.dbEpoch || 0),
    charterEpoch: Number(raw.charterEpoch || 0),
    dbMode: String(raw.dbMode || ""),
    dbEngine: String(raw.dbEngine || ""),
    dbName: String(raw.dbName || ""),
    primaryNodeId: String(raw.primaryNodeId || ""),
    bootGen: Number(raw.bootGen || 0),
  };
}

function snapshotsEqual(a, b) {
  return (
    a.clusterId === b.clusterId &&
    a.policyEpoch === b.policyEpoch &&
    a.dbEpoch === b.dbEpoch &&
    a.charterEpoch === b.charterEpoch &&
    a.dbMode === b.dbMode &&
    a.dbEngine === b.dbEngine &&
    a.dbName === b.dbName &&
    a.primaryNodeId === b.primaryNodeId &&
    a.bootGen === b.bootGen
  );
}

export function createMcpDispatcher({
  executor,
  presence = null,
  getTrustState,
  getClusterSnapshot,
  onStateChange = () => {},
  now = () => Date.now(),
}) {
  let boundaryNonce = generateBoundaryNonce();
  let requestedScopes = { inspect: true, readUnsavedBuffers: false, dev: false, ops: false };
  let overrides = { overrideDev: false, overrideOps: false };
  let requireOpsConfirm = true;
  let auditLog = [];
  let approvalSeq = 1;
  let sessionEpoch = 1;
  const activeCalls = new Map(); // key -> { ctrl, tier, callId, mcpSessionId, rpcId }
  const batchCtrls = new Map(); // callId -> { ctrl, mcpSessionId }
  const approvalQueue = []; // [{ id, key, callId, mcpSessionId, rpcId, toolName, summary, args, clusterId, armedAt, expiresAt, timer, resolve }]

  function getPosture() {
    const raw = getTrustState?.() || {};
    return evaluateTrustPosture({
      isSandboxOrigin: Boolean(raw.isSandboxOrigin),
      isSessionTainted: Boolean(raw.isSessionTainted),
      overrideDev: overrides.overrideDev,
      overrideOps: overrides.overrideOps,
    });
  }

  function getEffectiveScopes() {
    return computeEffectiveScopes(requestedScopes, getPosture());
  }

  function pushAudit(entry, expectedEpoch = sessionEpoch) {
    if (expectedEpoch !== sessionEpoch) return;
    auditLog = [{ ts: now(), ...entry }, ...auditLog].slice(0, MAX_AUDIT_ENTRIES);
    onStateChange();
  }

  function armCurrentApproval() {
    const head = approvalQueue[0];
    if (!head || head.armedAt) return;
    head.armedAt = now() + OPS_APPROVAL_ARM_DELAY_MS;
    onStateChange();
  }

  function rejectApprovalItem(item, reason) {
    if (item.timer) clearTimeout(item.timer);
    item.resolve({ approved: false, reason });
  }

  function cancelAllApprovals(reason = "Session state changed") {
    while (approvalQueue.length > 0) {
      const item = approvalQueue.shift();
      rejectApprovalItem(item, reason);
    }
    onStateChange();
  }

  function requestOpsApproval({ key, callId, mcpSessionId, rpcId, toolName, canonicalArgs, summary, snapshot, onProgress }) {
    if (approvalQueue.length >= MAX_PENDING_APPROVALS) {
      return Promise.resolve({ approved: false, reason: "Too many pending Ops approvals in browser tab" });
    }
    const id = `appr_${approvalSeq++}`;
    return new Promise((resolve) => {
      const ts = now();
      const item = {
        id,
        key,
        callId,
        mcpSessionId,
        rpcId,
        toolName,
        summary,
        args: structuredClone(canonicalArgs),
        clusterId: snapshot.clusterId,
        armedAt: approvalQueue.length === 0 ? ts + OPS_APPROVAL_ARM_DELAY_MS : 0,
        expiresAt: ts + OPS_APPROVAL_TTL_MS,
        timer: null,
        resolve,
      };
      item.timer = setTimeout(() => {
        const idx = approvalQueue.indexOf(item);
        if (idx >= 0) approvalQueue.splice(idx, 1);
        armCurrentApproval();
        onStateChange();
        resolve({ approved: false, reason: "Approval timed out in browser tab" });
      }, OPS_APPROVAL_TTL_MS);
      item.timer.unref?.();

      approvalQueue.push(item);
      onProgress?.(1, 2, `Waiting for approval in browser tab (${toolName})`);
      onStateChange();
    });
  }

  function resolveApproval(approvalId, approved) {
    const head = approvalQueue[0];
    if (!head || head.id !== approvalId) return false;
    if (approved && now() < head.armedAt) return false; // 500ms arm cooldown
    approvalQueue.shift();
    if (head.timer) clearTimeout(head.timer);
    armCurrentApproval();
    onStateChange();
    head.resolve({ approved: Boolean(approved), args: head.args, reason: approved ? "" : "Denied by user in browser tab" });
    return true;
  }

  function cancelCall(callId) {
    const batch = batchCtrls.get(callId);
    if (batch) batch.ctrl.abort();
    for (const [k, entry] of activeCalls.entries()) {
      if (k === callId || entry.callId === callId) entry.ctrl.abort();
    }
    for (let i = approvalQueue.length - 1; i >= 0; i -= 1) {
      if (approvalQueue[i].callId === callId || approvalQueue[i].key === callId) {
        const [item] = approvalQueue.splice(i, 1);
        rejectApprovalItem(item, "Cancelled by MCP client");
      }
    }
    // Cancel a single in-flight call or batch without wiping the agent's session identity
    armCurrentApproval();
    onStateChange();
  }

  function cancelSession(mcpSessionId, reason = "Client session closed") {
    const sid = String(mcpSessionId || "");
    if (!sid) return;
    for (const batch of batchCtrls.values()) {
      if (batch.mcpSessionId === sid) batch.ctrl.abort();
    }
    for (const entry of activeCalls.values()) {
      if (entry.mcpSessionId === sid) entry.ctrl.abort();
    }
    for (let i = approvalQueue.length - 1; i >= 0; i -= 1) {
      if (approvalQueue[i].mcpSessionId === sid) {
        const [item] = approvalQueue.splice(i, 1);
        rejectApprovalItem(item, reason);
      }
    }
    armCurrentApproval();
    presence?.removeSession?.(sid);
    Promise.resolve(executor.disposeCdpSession?.(sid)).catch(() => {});
    onStateChange();
  }

  function cancelByRpcId(mcpSessionId, rpcId) {
    const sid = String(mcpSessionId || "");
    const rid = String(rpcId);
    for (const entry of activeCalls.values()) {
      if ((!sid || entry.mcpSessionId === sid) && entry.rpcId === rid) entry.ctrl.abort();
    }
    for (let i = approvalQueue.length - 1; i >= 0; i -= 1) {
      const it = approvalQueue[i];
      if ((!sid || it.mcpSessionId === sid) && it.rpcId === rid) {
        approvalQueue.splice(i, 1);
        rejectApprovalItem(it, "Cancelled by MCP client");
      }
    }
    armCurrentApproval();
    onStateChange();
  }

  function cancelAllCalls(reason = "Session revoked", { filterTier = null } = {}) {
    if (!filterTier) {
      for (const batch of batchCtrls.values()) batch.ctrl.abort();
      Promise.resolve(executor.disposeAllCdpSessions?.()).catch(() => {});
    }
    for (const entry of activeCalls.values()) {
      if (filterTier && entry.tier !== filterTier) continue;
      entry.ctrl.abort();
    }
    if (!filterTier || filterTier === "ops") cancelAllApprovals(reason);
  }

  function setPolicy({ scopes, nextOverrides, nextRequireOpsConfirm } = {}) {
    if (scopes) {
      requestedScopes = {
        inspect: scopes.inspect !== false,
        readUnsavedBuffers: scopes.readUnsavedBuffers !== undefined
          ? Boolean(scopes.readUnsavedBuffers)
          : Boolean(requestedScopes.readUnsavedBuffers),
        dev: Boolean(scopes.dev),
        ops: Boolean(scopes.ops),
      };
    }
    if (nextOverrides) {
      const prevDevOv = overrides.overrideDev;
      const prevOpsOv = overrides.overrideOps;
      overrides = {
        overrideDev: Boolean(nextOverrides.overrideDev),
        overrideOps: Boolean(nextOverrides.overrideOps),
      };
      // Clearing an override also clears the underlying scope checkbox so re-enabling override never silently re-arms it
      if (prevDevOv && !overrides.overrideDev) requestedScopes.dev = false;
      if (prevOpsOv && !overrides.overrideOps) requestedScopes.ops = false;
    }
    if (typeof nextRequireOpsConfirm === "boolean") {
      requireOpsConfirm = nextRequireOpsConfirm;
    }
    const eff = getEffectiveScopes();
    if (!eff.dev) cancelAllCalls("Dev scope disabled", { filterTier: "dev" });
    if (!eff.ops) cancelAllCalls("Ops scope disabled", { filterTier: "ops" });
    onStateChange();
  }

  function handleTrustChanged() {
    const posture = getPosture();
    if (posture.restricted) {
      // Immediately downgrade AND abort in-flight non-inspect calls + re-arm Ops human confirmation
      requestedScopes = { inspect: true, readUnsavedBuffers: false, dev: false, ops: false };
      overrides = { overrideDev: false, overrideOps: false };
      requireOpsConfirm = true;
      cancelAllCalls(`Downgraded to Inspect (${posture.reason})`, { filterTier: "dev" });
      cancelAllCalls(`Downgraded to Inspect (${posture.reason})`, { filterTier: "ops" });
      pushAudit({ tool: "policy", tier: "security", summary: posture.title, status: "downgraded", durationMs: 0 });
    }
    onStateChange();
  }

  function resetSession({ preservePrestartScopes = false } = {}) {
    sessionEpoch += 1;
    cancelAllCalls("Session reset");
    presence?.clearAll?.();
    executor.clearChangesetHistory?.();
    if (!preservePrestartScopes) requestedScopes.readUnsavedBuffers = false;
    boundaryNonce = generateBoundaryNonce();
    auditLog = [];
    onStateChange();
  }

  function raceWithAbort(promise, signal) {
    if (!signal) return promise;
    if (signal.aborted) return Promise.reject(new Error("Cancelled by MCP client"));
    return new Promise((resolve, reject) => {
      const onAbort = () => reject(new Error("Cancelled by MCP client"));
      signal.addEventListener("abort", onAbort, { once: true });
      Promise.resolve(promise).then(
        (v) => { signal.removeEventListener("abort", onAbort); resolve(v); },
        (e) => { signal.removeEventListener("abort", onAbort); reject(e); }
      );
    });
  }

  function listPermittedTools() {
    const eff = getEffectiveScopes();
    return ALL_MCP_TOOLS.filter((t) => isToolPermitted(t.name, eff));
  }

  async function handleSingleRpc(msg, { callId, mcpSessionId = "", batchIdx = 0, batchSignal = null, onProgress } = {}) {
    const myEpoch = sessionEpoch;
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      if (msg && typeof msg === "object" && msg.id === undefined) return null;
      return { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid Request" } };
    }
    const id = msg.id;
    const isNotification = id === undefined;

    if (msg.method === "notifications/initialized") {
      return isNotification ? null : { jsonrpc: "2.0", id, error: { code: -32600, message: "Notifications must not include an id" } };
    }
    if (msg.method === "notifications/cancelled") {
      if (msg.params?.requestId !== undefined) cancelByRpcId(mcpSessionId, msg.params.requestId);
      return isNotification ? null : { jsonrpc: "2.0", id, error: { code: -32600, message: "Notifications must not include an id" } };
    }
    if (isNotification) return null;

    if (msg.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (msg.method === "initialize") {
      presence?.registerSession?.(mcpSessionId, msg.params?.clientInfo || null);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: "phx.page-browser-tab", version: "0.1.0" },
          instructions: buildImmutableInstructions(boundaryNonce),
        },
      };
    }

    if (msg.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: listPermittedTools() },
      };
    }

    if (msg.method === "tools/call") {
      const toolName = String(msg.params?.name || "");
      const rawArgs = msg.params?.arguments && typeof msg.params.arguments === "object" ? msg.params.arguments : {};
      const startedAt = now();

      if (isToolHardBlocked(toolName)) {
        pushAudit({ tool: stripBidiAndControl(toolName || "unknown", 64), tier: "blocked", summary: "Hard blocked", status: "denied", durationMs: 0 }, myEpoch);
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: `Tool "${stripBidiAndControl(toolName, 64)}" is unavailable or permanently blocked` },
        };
      }

      const tier = getToolTier(toolName);
      const eff = getEffectiveScopes();
      if (!isToolPermitted(toolName, eff)) {
        pushAudit({ tool: toolName, tier, summary: `Scope ${tier} disabled`, status: "denied", durationMs: 0 }, myEpoch);
        return {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32602,
            message: `Tool "${toolName}" requires "${tier}" scope to be enabled in the browser tab MCP modal`,
          },
        };
      }

      if (activeCalls.size >= MAX_INFLIGHT_CALLS) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32000, message: "Too many concurrent in-flight MCP calls in browser tab" },
        };
      }

      const ctrl = new AbortController();
      if (batchSignal?.aborted) ctrl.abort();
      const onBatchAbort = () => ctrl.abort();
      batchSignal?.addEventListener?.("abort", onBatchAbort, { once: true });
      const baseCallId = callId || String(id);
      const key = `${baseCallId}:${batchIdx}`;
      activeCalls.set(key, { ctrl, tier, callId: baseCallId, mcpSessionId: String(mcpSessionId || ""), rpcId: String(id) });

      let execArgs = rawArgs;
      let summary = "";
      const sid = String(mcpSessionId || "");
      let agentMeta = null;
      let startedPresence = [];

      try {
        summary = summarizeNonOpsArgs(toolName, rawArgs);
        agentMeta = presence?.getAgentMeta?.(sid) || null;
        startedPresence = presence ? buildStartedPresenceList(toolName, rawArgs) : [];
        if (ctrl.signal.aborted) throw new Error("Cancelled by MCP client");
        if (tier === "ops") {
          const validated = normalizeAndValidateOpsArgs(toolName, rawArgs);
          execArgs = validated.args;
          summary = validated.summary;
          if (requireOpsConfirm) {
            const frozenSnap = captureFrozenSnapshot(getClusterSnapshot);
            const decision = await requestOpsApproval({
              key,
              callId: baseCallId,
              mcpSessionId: sid,
              rpcId: String(id),
              toolName,
              canonicalArgs: execArgs,
              summary,
              snapshot: frozenSnap,
              onProgress,
            });
            if (ctrl.signal.aborted) {
              throw new Error("Cancelled by MCP client");
            }
            if (!decision.approved) {
              pushAudit({ tool: toolName, tier, agent: agentMeta?.agentName || "", summary, status: "denied", durationMs: now() - startedAt }, myEpoch);
              return {
                jsonrpc: "2.0",
                id,
                result: {
                  isError: true,
                  content: [{ type: "text", text: wrapUntrustedData(decision.reason || "Denied in browser tab", "approval", boundaryNonce) }],
                },
              };
            }
            // Re-verify active scopes AND full cluster/DB/VM snapshot immediately before execution (TOCTOU defense)
            if (!isToolPermitted(toolName, getEffectiveScopes())) {
              throw new Error(`Scope "${tier}" was disabled before execution`);
            }
            const curSnap = captureFrozenSnapshot(getClusterSnapshot);
            if (!snapshotsEqual(frozenSnap, curSnap)) {
              throw new Error("Cluster or database state changed while waiting for approval; retry with fresh state");
            }
            execArgs = decision.args || execArgs;
          }
        }

        if (ctrl.signal.aborted) throw new Error("Cancelled by MCP client");
        presence?.setSessionBusy?.(sid, key, true);
        for (const ev of startedPresence) {
          presence?.emitEvent?.({ agentId: sid, requestId: key, phase: "started", ...ev });
        }
        const liveEff = getEffectiveScopes();
        const selfAgentId = agentMeta?.agentId || sid || "default";
        const out = await raceWithAbort(
          executor.execute(toolName, execArgs, {
            signal: ctrl.signal,
            mcpSessionId: sid,
            allowUnsavedBuffers: Boolean(liveEff.readUnsavedBuffers),
            isUnsavedBuffersAllowed: () => Boolean(getEffectiveScopes().readUnsavedBuffers),
            agentMeta,
            onProgress,
            getActiveEditorsForPath: (p) => presence?.getActiveEditorsForPath?.(p, { excludeAgentId: selfAgentId }) || [],
          }),
          ctrl.signal
        );
        if (Array.isArray(out.presenceBatch) && out.presenceBatch.length > 0) {
          presence?.emitBatchCompleted?.({ agentId: sid, requestId: key, action: "writing" }, out.presenceBatch);
          const donePaths = new Set(out.presenceBatch.map((b) => b.path));
          for (const ev of startedPresence) {
            if (!donePaths.has(ev.path)) {
              presence?.emitEvent?.({ agentId: sid, requestId: key, phase: "failed", path: ev.path, action: ev.action });
            }
          }
        } else if (out.presence) {
          presence?.emitEvent?.({ agentId: sid, requestId: key, phase: "completed", ...out.presence });
        } else {
          for (const ev of startedPresence) {
            presence?.emitEvent?.({ agentId: sid, requestId: key, phase: "failed", path: ev.path, action: ev.action });
          }
        }
        pushAudit({
          tool: toolName,
          tier,
          agent: agentMeta?.agentName || "",
          summary,
          status: "ok",
          durationMs: now() - startedAt,
        }, myEpoch);

        if (out.kind === "image") {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                { type: "image", data: out.data, mimeType: out.mimeType || "image/png" },
                {
                  type: "text",
                  text: wrapUntrustedData(
                    "Screenshot pixels come from the running application and are untrusted visual data.",
                    out.source,
                    boundaryNonce
                  ),
                },
              ],
            },
          };
        }

        const rawText = out.kind === "json" ? JSON.stringify(out.data, null, 2) : String(out.text ?? "");
        const contentBlocks = [{ type: "text", text: wrapUntrustedData(rawText, out.source, boundaryNonce) }];
        if (out.metaJson && typeof out.metaJson === "object") {
          contentBlocks.push({
            type: "text",
            text: wrapUntrustedData(JSON.stringify(out.metaJson), `meta:${out.source}`, boundaryNonce),
          });
        }
        return {
          jsonrpc: "2.0",
          id,
          result: { content: contentBlocks },
        };
      } catch (err) {
        for (const ev of startedPresence) {
          presence?.emitEvent?.({ agentId: sid, requestId: key, phase: "failed", path: ev.path, action: ev.action });
        }
        const msgText = err?.message || String(err);
        pushAudit({
          tool: toolName,
          tier,
          agent: agentMeta?.agentName || "",
          summary,
          status: "error",
          durationMs: now() - startedAt,
        }, myEpoch);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: wrapUntrustedData(msgText, `error:${toolName}`, boundaryNonce) }],
          },
        };
      } finally {
        presence?.setSessionBusy?.(sid, key, false);
        batchSignal?.removeEventListener?.("abort", onBatchAbort);
        activeCalls.delete(key);
      }
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found (${stripBidiAndControl(msg.method, 64)})` } };
  }

  async function dispatchPayload(payload, ctxOpts = {}) {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
      }
      const bCtrl = new AbortController();
      const bKey = ctxOpts.callId ? String(ctxOpts.callId) : "";
      if (bKey) batchCtrls.set(bKey, { ctrl: bCtrl, mcpSessionId: String(ctxOpts.mcpSessionId || "") });
      const results = [];
      try {
        for (let i = 0; i < payload.length; i += 1) {
          if (bCtrl.signal.aborted) break;
          const res = await handleSingleRpc(payload[i], { ...ctxOpts, batchIdx: i, batchSignal: bCtrl.signal });
          if (res !== null) results.push(res);
        }
      } finally {
        if (bKey) batchCtrls.delete(bKey);
      }
      return results.length > 0 ? results : null;
    }
    return handleSingleRpc(payload, { ...ctxOpts, batchIdx: 0 });
  }

  function getSnapshot() {
    const posture = getPosture();
    const effective = computeEffectiveScopes(requestedScopes, posture);
    const head = approvalQueue[0] || null;
    return {
      posture,
      requestedScopes: { ...requestedScopes },
      overrides: { ...overrides },
      effectiveScopes: effective,
      requireOpsConfirm,
      inflightCount: activeCalls.size,
      pendingApprovalCount: approvalQueue.length,
      currentApproval: head
        ? {
            id: head.id,
            toolName: head.toolName,
            summary: head.summary,
            clusterId: head.clusterId,
            armedAt: head.armedAt,
            expiresAt: head.expiresAt,
          }
        : null,
      auditLog: auditLog.slice(),
    };
  }

  return {
    dispatchPayload,
    cancelCall,
    cancelSession,
    cancelAllCalls,
    resolveApproval,
    setPolicy,
    handleTrustChanged,
    resetSession,
    getSnapshot,
    getInflightCount: () => activeCalls.size,
  };
}
