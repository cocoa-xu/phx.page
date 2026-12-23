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
  stripBidiAndControl,
  wrapUntrustedData,
} from "./mcp_policy.js";
import { ALL_MCP_TOOLS } from "./mcp_tools.js";

const MAX_AUDIT_ENTRIES = 50;
const OPS_APPROVAL_TTL_MS = 120_000;
const OPS_APPROVAL_ARM_DELAY_MS = 500;

function summarizeToolArgs(name, args) {
  const a = args && typeof args === "object" ? args : {};
  if (name === "vm_read_file" || name === "vm_write_file") return stripBidiAndControl(a.path || "", 80);
  if (name === "cluster_switch_traffic") {
    if (a.mode === "blue-green") return `blue-green -> ${a.active_variant || "blue"}`;
    if (a.mode === "ab-weighted") return `ab-weighted ${JSON.stringify(a.weights || {})}`;
    if (a.mode === "manual-pin") return `manual-pin -> ${stripBidiAndControl(a.node_id || "", 24)}`;
  }
  if (name === "cluster_set_node_slot") return `${stripBidiAndControl(a.node_id || "", 24)} -> ${a.slot || ""}`;
  if (name === "cluster_drain_local_node") return `draining=${Boolean(a.draining)}`;
  if (name === "cluster_create_node_invite") return `${stripBidiAndControl(a.label || "node-2", 32)} (${a.slot || "green"})`;
  if (name === "db_ha_move_primary") return `target=${stripBidiAndControl(a.target_node_id || "", 24)}`;
  if (name === "db_ha_set_durability") {
    return Object.entries(a)
      .map(([k, v]) => `${k}=${String(v)}`)
      .join(" ")
      .slice(0, 80);
  }
  return "";
}

export function createMcpDispatcher({
  executor,
  getTrustState,
  getClusterSnapshot,
  onStateChange = () => {},
  now = () => Date.now(),
}) {
  let boundaryNonce = generateBoundaryNonce();
  let requestedScopes = { inspect: true, dev: false, ops: false };
  let overrides = { overrideDev: false, overrideOps: false };
  let requireOpsConfirm = true;
  let auditLog = [];
  let approvalSeq = 1;
  const activeCalls = new Map(); // callId -> AbortController
  const approvalQueue = []; // [{ id, callId, toolName, summary, args, clusterId, policyEpoch, dbEpoch, armedAt, expiresAt, timer, resolve }]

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

  function pushAudit(entry) {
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

  function requestOpsApproval({ callId, toolName, args, onProgress }) {
    const snap = getClusterSnapshot?.() || {};
    const clusterId = String(snap.clusterId || "");
    const policyEpoch = Number(snap.policyEpoch || 0);
    const dbEpoch = Number(snap.dbEpoch || 0);
    const summary = summarizeToolArgs(toolName, args);
    const id = `appr_${approvalSeq++}`;

    return new Promise((resolve) => {
      const ts = now();
      const item = {
        id,
        callId,
        toolName,
        summary,
        args: structuredClone(args && typeof args === "object" ? args : {}),
        clusterId,
        policyEpoch,
        dbEpoch,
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
    head.resolve({ approved: Boolean(approved), reason: approved ? "" : "Denied by user in browser tab" });
    return true;
  }

  function cancelCall(callId) {
    const ctrl = activeCalls.get(callId);
    if (ctrl) ctrl.abort();
    for (let i = approvalQueue.length - 1; i >= 0; i -= 1) {
      if (approvalQueue[i].callId === callId) {
        const [item] = approvalQueue.splice(i, 1);
        rejectApprovalItem(item, "Cancelled by MCP client");
      }
    }
    armCurrentApproval();
    onStateChange();
  }

  function cancelAllCalls(reason = "Session revoked") {
    for (const ctrl of activeCalls.values()) ctrl.abort();
    activeCalls.clear();
    cancelAllApprovals(reason);
  }

  function setPolicy({ scopes, nextOverrides, nextRequireOpsConfirm } = {}) {
    if (scopes) {
      requestedScopes = {
        inspect: scopes.inspect !== false,
        dev: Boolean(scopes.dev),
        ops: Boolean(scopes.ops),
      };
    }
    if (nextOverrides) {
      overrides = {
        overrideDev: Boolean(nextOverrides.overrideDev),
        overrideOps: Boolean(nextOverrides.overrideOps),
      };
    }
    if (typeof nextRequireOpsConfirm === "boolean") {
      requireOpsConfirm = nextRequireOpsConfirm;
    }
    const eff = getEffectiveScopes();
    if (!eff.ops) cancelAllApprovals("Ops scope disabled");
    onStateChange();
  }

  function handleTrustChanged() {
    const posture = getPosture();
    if (posture.restricted) {
      // Immediately downgrade untrusted/tainted sessions back to inspect unless explicitly overridden
      requestedScopes = { inspect: true, dev: false, ops: false };
      overrides = { overrideDev: false, overrideOps: false };
      cancelAllApprovals(`Downgraded to Inspect (${posture.reason})`);
      pushAudit({ tool: "policy", tier: "security", summary: posture.title, status: "downgraded", durationMs: 0 });
    }
    onStateChange();
  }

  function resetSession() {
    cancelAllCalls("Session reset");
    boundaryNonce = generateBoundaryNonce();
    auditLog = [];
    onStateChange();
  }

  function listPermittedTools() {
    const eff = getEffectiveScopes();
    return ALL_MCP_TOOLS.filter((t) => isToolPermitted(t.name, eff));
  }

  async function handleSingleRpc(msg, { callId, onProgress } = {}) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid Request" } };
    }
    const id = msg.id;
    const isNotification = id === undefined;

    if (msg.method === "notifications/initialized") return null;
    if (msg.method === "notifications/cancelled") {
      if (msg.params?.requestId !== undefined) cancelCall(String(msg.params.requestId));
      return null;
    }
    if (isNotification) return null;

    if (msg.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (msg.method === "initialize") {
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
      const toolArgs = msg.params?.arguments && typeof msg.params.arguments === "object" ? msg.params.arguments : {};
      const startedAt = now();

      if (isToolHardBlocked(toolName)) {
        pushAudit({ tool: toolName || "unknown", tier: "blocked", summary: "Hard blocked", status: "denied", durationMs: 0 });
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: `Tool "${toolName}" is unavailable or permanently blocked` },
        };
      }

      const tier = getToolTier(toolName);
      const eff = getEffectiveScopes();
      if (!isToolPermitted(toolName, eff)) {
        pushAudit({ tool: toolName, tier, summary: `Scope ${tier} disabled`, status: "denied", durationMs: 0 });
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: `Tool "${toolName}" requires "${tier}" scope to be enabled in the browser tab` },
        };
      }

      const ctrl = new AbortController();
      const key = callId || String(id);
      activeCalls.set(key, ctrl);

      try {
        let frozenSnap = null;
        if (tier === "ops" && requireOpsConfirm) {
          const rawSnap = getClusterSnapshot?.() || {};
          frozenSnap = {
            clusterId: String(rawSnap.clusterId || ""),
            policyEpoch: Number(rawSnap.policyEpoch || 0),
            dbEpoch: Number(rawSnap.dbEpoch || 0),
          };
          const decision = await requestOpsApproval({ callId: key, toolName, args: toolArgs, onProgress });
          if (ctrl.signal.aborted) {
            throw new Error("Cancelled by MCP client");
          }
          if (!decision.approved) {
            pushAudit({ tool: toolName, tier, summary: summarizeToolArgs(toolName, toolArgs), status: "denied", durationMs: now() - startedAt });
            return {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: wrapUntrustedData(decision.reason || "Denied in browser tab", "approval", boundaryNonce) }],
              },
            };
          }
          // Re-verify active scopes AND cluster snapshot immediately before execution (TOCTOU defense)
          if (!isToolPermitted(toolName, getEffectiveScopes())) {
            throw new Error(`Scope "${tier}" was disabled before execution`);
          }
          const curSnap = getClusterSnapshot?.() || {};
          if (
            String(curSnap.clusterId || "") !== String(frozenSnap.clusterId || "") ||
            Number(curSnap.policyEpoch || 0) !== Number(frozenSnap.policyEpoch || 0) ||
            Number(curSnap.dbEpoch || 0) !== Number(frozenSnap.dbEpoch || 0)
          ) {
            throw new Error("Cluster state changed while waiting for approval; retry with fresh state");
          }
        }

        const out = await executor.execute(toolName, toolArgs, { signal: ctrl.signal });
        pushAudit({
          tool: toolName,
          tier,
          summary: summarizeToolArgs(toolName, toolArgs),
          status: "ok",
          durationMs: now() - startedAt,
        });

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
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: wrapUntrustedData(rawText, out.source, boundaryNonce) }],
          },
        };
      } catch (err) {
        const msgText = err?.message || String(err);
        pushAudit({
          tool: toolName,
          tier,
          summary: summarizeToolArgs(toolName, toolArgs),
          status: "error",
          durationMs: now() - startedAt,
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: wrapUntrustedData(msgText, `error:${toolName}`, boundaryNonce) }],
          },
        };
      } finally {
        activeCalls.delete(key);
      }
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found (${msg.method})` } };
  }

  async function dispatchPayload(payload, ctxOpts = {}) {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
      }
      const results = [];
      for (const item of payload) {
        const res = await handleSingleRpc(item, ctxOpts);
        if (res !== null) results.push(res);
      }
      return results.length > 0 ? results : null;
    }
    return handleSingleRpc(payload, ctxOpts);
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
    cancelAllCalls,
    resolveApproval,
    setPolicy,
    handleTrustChanged,
    resetSession,
    getSnapshot,
    getInflightCount: () => activeCalls.size,
  };
}
