// Decentralized P2P Guest Access, Guest Roster, SAS Approval, and Admin Relay Sync
// Replicates Guest Access via Lamport LWW, broadcasts knocking/connected guests and
// pending SAS cards across mesh peers, and relays allowlisted admin commands.

import { NODE_ID_RE, normalizeViewerAccessMode } from "./core/jcs_and_ids.js";
import { isSyncablePath } from "./code_sync_paths.js";
import { BIDI_CTRL_RE } from "./peer_label.js";
import {
  MESH_MSG_GUEST_ACCESS, MESH_MSG_GUEST_ROSTER, MESH_MSG_GUEST_DECISION,
  MESH_MSG_ENROLL_PENDING, MESH_MSG_ENROLL_DECISION, MESH_MSG_ADMIN_CMD, MESH_MSG_ADMIN_ACK,
  MESH_MSG_AGENT_PRESENCE, utf8Dec, utf8Enc,
} from "./mesh_codec.js";

const WEB_ROLES = Object.freeze(new Set(["control", "web"]));
const ALLOWED_ADMIN_CMDS = Object.freeze(new Set([
  "setBlueGreen", "setAbWeights", "setManualPin", "setSticky",
  "assignNodeSlot", "triggerRerouteViewers", "setViewerAccessMode", "syncTagFrom", "save_pool",
]));
const GUEST_ACTIONS = Object.freeze(new Set(["admit", "deny", "kick"]));
const ENROLL_ACTIONS = Object.freeze(new Set(["approve", "reject"]));
const PEER_ID_RE = /^p_[a-zA-Z0-9_-]{3,64}$/, ENROLL_ID_RE = /^[a-z0-9_-]{8,64}$/i;
const PRESENCE_ID_RE = /^[0-9a-f]{12,32}$/i;
const PRESENCE_SECRET_PATH_RE = /(?:^|\/)(?:\.env(?:\..+)?|\.git(?:\/|$)|.*\.pem$|.*\.key$|.*\.p12$|.*\.pfx$|.*\.sqlite\d?$|.*\.db$|.*\.sql$|.*secret.*\.exs$|secrets?\.(?:json|ya?ml|toml|env)$)/i;
const AGENT_PRESENCE_ACTIONS = Object.freeze(new Set(["writing", "reading"]));
const AGENT_RANGE_KINDS = Object.freeze(new Set(["reading", "added", "modified", "deleted"]));
const MAX_PEERS_PER_NODE = 32, MAX_PENDING_APPROVALS = 16, MAX_APPROVAL_EPOCH = 1_000_000_000;
const MAX_AGENT_PRESENCE_ITEMS = 8, MAX_REMOTE_RANGE_SPAN = 64, REMOTE_PRESENCE_MIN_INTERVAL_MS = 120;

const nonNegInt = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : 0);
const matchStr = (v, re) => typeof v === "string" && re.test(v);
const isWebRole = (role) => WEB_ROLES.has(role);
const withResult = (r) => (r && typeof r === "object" ? { result: r } : {});
const cleanStr = (v, maxLen, fb = "") =>
  (typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maxLen) : "") || fb;

function sanitizeUniqueList(list, maxLen, keyFn, mapFn) {
  if (!Array.isArray(list)) return [];
  const out = [], seen = new Set();
  for (const item of list) {
    if (out.length >= maxLen) break;
    const clean = mapFn(item);
    if (!clean) continue;
    const key = keyFn(clean);
    if (!seen.has(key)) { seen.add(key); out.push(clean); }
  }
  return out;
}

const sanitizePeerList = (list, tsKey) =>
  sanitizeUniqueList(list, MAX_PEERS_PER_NODE, (p) => p.peerId, (e) =>
    e && typeof e === "object" && matchStr(e.peerId, PEER_ID_RE)
      ? { peerId: e.peerId, shortId: cleanStr(e.shortId, 16, "GUEST"), [tsKey]: nonNegInt(e[tsKey]) }
      : null
  );

const sanitizeApprovalList = (list, inviterNodeId) =>
  sanitizeUniqueList(list, MAX_PENDING_APPROVALS, (a) => a.enrollId, (e) => {
    if (!e || typeof e !== "object" || !matchStr(e.enrollId, ENROLL_ID_RE) || !matchStr(e.nodeId, NODE_ID_RE)) {
      return null;
    }
    const sasCode = typeof e.sasCode === "string" ? e.sasCode.trim().slice(0, 16) : "";
    if (!sasCode) return null;
    return {
      enrollId: e.enrollId, clusterId: cleanStr(e.clusterId, 64), sasCode, nodeId: e.nodeId,
      requestedRole: cleanStr(e.requestedRole, 16, "web"),
      requestedVariant: cleanStr(e.requestedVariant, 32, "blue"),
      requestedLabel: cleanStr(e.requestedLabel, 64, e.nodeId),
      expiresAt: Number.isSafeInteger(e.expiresAt) ? e.expiresAt : 0,
      receivedAt: Number.isSafeInteger(e.receivedAt) ? e.receivedAt : 0,
      inviterNodeId,
    };
  });

const sanitizeAgentPresenceItems = (list) => {
  const perPath = new Map();
  return sanitizeUniqueList(list, MAX_AGENT_PRESENCE_ITEMS, (it) => `${it.presenceId}\0${it.path}\0${it.action}\0${it.caretLine || 0}`, (e) => {
    if (!e || typeof e !== "object" || !matchStr(e.presenceId, PRESENCE_ID_RE)) return null;
    const action = AGENT_PRESENCE_ACTIONS.has(e.action) ? e.action : "";
    const agentName = typeof e.agentName === "string"
      ? Array.from(e.agentName.replace(BIDI_CTRL_RE, "").replace(/[()]/g, "").replace(/\s+/g, " ").trim()).slice(0, 20).join("")
      : "";
    const path = typeof e.path === "string" ? e.path.trim() : "";
    if (!action || !agentName || !path || path.length > 240 || /[\u0000-\u001f\u007f\\]/.test(path) || !isSyncablePath(path) || PRESENCE_SECRET_PATH_RE.test(path)) return null;
    const seenForPath = perPath.get(path) || 0;
    if (seenForPath >= 4) return null;
    const ranges = [];
    if (Array.isArray(e.ranges)) {
      for (const r of e.ranges.slice(0, 12)) {
        if (!r || typeof r !== "object") continue;
        const fromLine = Number.isInteger(r.fromLine) && r.fromLine >= 1 && r.fromLine <= 1_000_000 ? r.fromLine : 0;
        const rawTo = Number.isInteger(r.toLine) && r.toLine >= fromLine && r.toLine <= 1_000_000 ? r.toLine : fromLine;
        const toLine = Math.min(rawTo, fromLine + MAX_REMOTE_RANGE_SPAN - 1);
        const kind = AGENT_RANGE_KINDS.has(r.kind) ? r.kind : (action === "reading" ? "reading" : "modified");
        if (fromLine > 0) ranges.push({ fromLine, toLine, kind });
      }
    }
    perPath.set(path, seenForPath + 1);
    const caretLine = Number.isInteger(e.caretLine) && e.caretLine >= 1 && e.caretLine <= 1_000_000 ? e.caretLine : null;
    return { presenceId: e.presenceId.toLowerCase(), agentName, action, path, ranges, caretLine, fileLevelOnly: Boolean(e.fileLevelOnly) && ranges.length === 0 };
  });
};

const isNewerLamport = (incEpoch, incBy, curEpoch, curBy) =>
  incEpoch !== curEpoch ? incEpoch > curEpoch : incEpoch > 0 && String(incBy || "") > String(curBy || "");

export function createPeerOpsSyncController({
  getState, getPeers, getPeer, sendMeshControlFrame, emitMeshState, log,
  onRemoteApprovalMode = null, onRemoteGuestDecision = null,
  onRemoteEnrollDecision = null, onRemoteAdminCmd = null,
}) {
  let approvalState = { mode: "open", epoch: 0, updatedByNodeId: "", updatedAtMs: 0 };
  let localRosterSeq = 0, localRosterFp = "", localRoster = { pendingPeers: [], activePeers: [] };
  let localEnrollSeq = 0, localEnrollFp = "", localApprovals = [];
  let localAgentPresenceSeq = 0, localAgentPresenceFp = "", localAgentPresence = { tag: "", items: [] };
  let localAgentPresenceTargets = null; // null = unrestricted, Set<peerId> = same-pool peers only
  let adminReqSeq = 0;
  const remoteRosters = new Map(), remoteApprovals = new Map(), remoteAgentPresence = new Map();
  const remotePresenceLastMs = new Map(), pendingAdminReqs = new Map();

  const peerRoleOf = (peer) => peer?.session?.peerCert?.role || "";
  const isPeerReady = (peer) =>
    Boolean(peer && !peer.closed && peer.channel && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked"));
  const readyPeers = (pred = null) =>
    Array.from(getPeers().values()).filter((p) => isPeerReady(p) && (!pred || pred(p)));

  function rejectPendingAdminReqs(filterPeerId = null, reason = "Cluster control peer disconnected") {
    for (const [reqId, entry] of Array.from(pendingAdminReqs.entries())) {
      if (filterPeerId && entry.peerId !== filterPeerId) continue;
      clearTimeout(entry.timer);
      pendingAdminReqs.delete(reqId);
      entry.reject(new Error(reason));
    }
  }

  function sendJsonToPeer(peer, msgType, obj) {
    if (!isPeerReady(peer)) return false;
    try { sendMeshControlFrame(peer, msgType, 0, 0, utf8Enc.encode(JSON.stringify(obj))); return true; }
    catch { return false; }
  }

  function broadcastJson(msgType, obj, { excludePeerId = null, webOnly = false } = {}) {
    let encoded, count = 0;
    try { encoded = utf8Enc.encode(JSON.stringify(obj)); } catch { return 0; }
    for (const peer of readyPeers((p) => (!excludePeerId || p.nodeId !== excludePeerId) && (!webOnly || WEB_ROLES.has(peerRoleOf(p))))) {
      try { sendMeshControlFrame(peer, msgType, 0, 0, encoded); count += 1; } catch {}
    }
    return count;
  }

  function clearPeerCaches(reason) {
    rejectPendingAdminReqs(null, reason);
    remoteRosters.clear();
    remoteApprovals.clear();
    remoteAgentPresence.clear();
    remotePresenceLastMs.clear();
    localRoster = { pendingPeers: [], activePeers: [] };
    localRosterFp = "";
    localApprovals = [];
    localEnrollFp = "";
    localAgentPresence = { tag: "", items: [] };
    localAgentPresenceFp = "";
    localAgentPresenceTargets = null;
  }

  function resetForStart({ initialApprovalMode = "open", initialApprovalEpoch = 0, localNodeId = "" } = {}) {
    const cleanEpoch = nonNegInt(initialApprovalEpoch);
    approvalState = {
      mode: initialApprovalMode === "approval" ? "approval" : "open", epoch: cleanEpoch,
      updatedByNodeId: cleanEpoch > 0 ? String(localNodeId || "") : "", updatedAtMs: cleanEpoch > 0 ? Date.now() : 0,
    };
    localRosterSeq = localEnrollSeq = 0;
    clearPeerCaches("Cluster mesh restarted");
  }

  const resetOnStop = () => clearPeerCaches("Cluster mesh stopped");

  function sendInitialSyncToPeer(peer) {
    const st = getState();
    if (!st.active || !isPeerReady(peer)) return;
    const bothWeb = isWebRole(st.myRole) && isWebRole(peerRoleOf(peer));
    if (bothWeb && approvalState.epoch > 0) sendJsonToPeer(peer, MESH_MSG_GUEST_ACCESS, approvalState);
    if (bothWeb && (localRoster.pendingPeers.length || localRoster.activePeers.length)) {
      sendJsonToPeer(peer, MESH_MSG_GUEST_ROSTER, {
        hostNodeId: st.myNodeId, seq: localRosterSeq, ...localRoster,
      });
    }
    if (localApprovals.length > 0) {
      sendJsonToPeer(peer, MESH_MSG_ENROLL_PENDING, { inviterNodeId: st.myNodeId, seq: localEnrollSeq, approvals: localApprovals });
    }
    if (
      bothWeb && localAgentPresence.tag && localAgentPresence.items.length > 0 &&
      (!localAgentPresenceTargets || localAgentPresenceTargets.has(peer.nodeId))
    ) {
      sendJsonToPeer(peer, MESH_MSG_AGENT_PRESENCE, {
        hostNodeId: st.myNodeId, seq: localAgentPresenceSeq, tag: localAgentPresence.tag, items: localAgentPresence.items,
      });
    }
  }

  function onPeerDisconnected(peerNodeId) {
    rejectPendingAdminReqs(peerNodeId, "Cluster control peer went offline");
    const r1 = remoteRosters.delete(peerNodeId);
    const r2 = remoteApprovals.delete(peerNodeId);
    const r3 = remoteAgentPresence.delete(peerNodeId);
    remotePresenceLastMs.delete(peerNodeId);
    if (r1 || r2 || r3) emitMeshState();
  }

  function pickOnlineControlPeer() {
    const candidates = readyPeers((p) => peerRoleOf(p) === "control");
    candidates.sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
    return candidates[0] || null;
  }

  const hasOnlineControlPeer = () => Boolean(pickOnlineControlPeer());

  function sendAdminCmdToPeer(targetPeer, cmd, args = {}, timeoutMs = 12_000) {
    const reqId = `adm_${++adminReqSeq}_${Date.now()}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pendingAdminReqs.delete(reqId)) reject(new Error("Timed out waiting for cluster update confirmation"));
      }, timeoutMs);
      timer.unref?.();
      pendingAdminReqs.set(reqId, { peerId: targetPeer.nodeId, cmd, resolve, reject, timer });
      if (!sendJsonToPeer(targetPeer, MESH_MSG_ADMIN_CMD, { reqId, cmd, args: args || {} })) {
        clearTimeout(timer);
        pendingAdminReqs.delete(reqId);
        reject(new Error("Failed sending cluster command over encrypted mesh"));
      }
    });
  }

  function sendAdminCmd(cmd, args = {}, timeoutMs = cmd === "save_pool" ? 45_000 : 12_000) {
    const st = getState();
    if (!st.active || !WEB_ROLES.has(st.myRole)) {
      return Promise.reject(new Error("Connect to the cluster before changing cluster settings"));
    }
    if (!ALLOWED_ADMIN_CMDS.has(cmd)) {
      return Promise.reject(new Error(`Unsupported cluster command (${String(cmd || "")})`));
    }
    if (cmd === "save_pool" && st.myRole === "control") {
      const filterIds = Array.isArray(args?.targetPeerIds) ? new Set(args.targetPeerIds) : null;
      const targets = readyPeers((p) => WEB_ROLES.has(peerRoleOf(p)) && (!filterIds || filterIds.has(p.nodeId)));
      if (!targets.length) return Promise.resolve({ ok: true, ackedPeers: [] });
      const fanOutArgs = { ...(args || {}), localOnly: true };
      return Promise.all(targets.map((p) => sendAdminCmdToPeer(p, cmd, fanOutArgs, timeoutMs))).then((results) => ({
        ok: true, ackedPeers: results.map((r) => r.relayedTo), results,
      }));
    }
    const targetPeer = pickOnlineControlPeer();
    if (!targetPeer) return Promise.reject(new Error("No tab holding the cluster key is online right now"));
    return sendAdminCmdToPeer(targetPeer, cmd, args, timeoutMs);
  }

  function publishApprovalMode(nextMode) {
    const st = getState();
    approvalState = {
      mode: normalizeViewerAccessMode(nextMode, "approval"),
      epoch: Math.min(MAX_APPROVAL_EPOCH, (approvalState.epoch || 0) + 1),
      updatedByNodeId: st.myNodeId || "", updatedAtMs: Date.now(),
    };
    if (st.active && WEB_ROLES.has(st.myRole)) broadcastJson(MESH_MSG_GUEST_ACCESS, approvalState, { webOnly: true });
    return approvalState;
  }

  function publishLocalGuestRoster({ pendingPeers = [], activePeers = [] } = {}) {
    const st = getState();
    const cleanPending = sanitizePeerList(pendingPeers, "requestedAt");
    const cleanActive = sanitizePeerList(activePeers, "connectedAt");
    const fp = JSON.stringify([cleanPending.map((p) => p.peerId), cleanActive.map((p) => p.peerId)]);
    if (fp === localRosterFp) return false;
    localRosterFp = fp;
    localRosterSeq += 1;
    localRoster = { pendingPeers: cleanPending, activePeers: cleanActive };
    if (st.active && WEB_ROLES.has(st.myRole) && st.myNodeId) {
      broadcastJson(
        MESH_MSG_GUEST_ROSTER,
        { hostNodeId: st.myNodeId, seq: localRosterSeq, pendingPeers: cleanPending, activePeers: cleanActive },
        { webOnly: true }
      );
    }
    return true;
  }

  function publishLocalEnrollApprovals(approvals = []) {
    const st = getState();
    const clean = sanitizeApprovalList(approvals, st.myNodeId || "");
    const fp = JSON.stringify(clean.map((a) => [a.enrollId, a.sasCode, a.nodeId]));
    if (fp === localEnrollFp) return false;
    localEnrollFp = fp;
    localEnrollSeq += 1;
    localApprovals = clean;
    if (st.active && st.myNodeId) {
      broadcastJson(MESH_MSG_ENROLL_PENDING, { inviterNodeId: st.myNodeId, seq: localEnrollSeq, approvals: clean });
    }
    return true;
  }

  function sendDecision(targetNodeId, id, idRe, action, validActions, requirePeerWeb, msgType, payload) {
    const st = getState();
    if (!st.active || !WEB_ROLES.has(st.myRole) || !validActions.has(action)) return false;
    if (!NODE_ID_RE.test(String(targetNodeId || "")) || !idRe.test(String(id || ""))) return false;
    const peer = getPeer(targetNodeId);
    if (!peer || (requirePeerWeb && !WEB_ROLES.has(peerRoleOf(peer)))) return false;
    return sendJsonToPeer(peer, msgType, payload);
  }

  const sendGuestDecision = (hostNodeId, peerId, action, { reason = "declined" } = {}) =>
    sendDecision(hostNodeId, peerId, PEER_ID_RE, action, GUEST_ACTIONS, true, MESH_MSG_GUEST_DECISION, {
      hostNodeId, peerId, action,
      ...(action === "deny" ? { reason: String(reason || "declined").slice(0, 24) } : {}),
    });

  const sendEnrollDecision = (inviterNodeId, enrollId, action) =>
    sendDecision(inviterNodeId, enrollId, ENROLL_ID_RE, action, ENROLL_ACTIONS, false, MESH_MSG_ENROLL_DECISION, {
      inviterNodeId, enrollId, action,
    });

  function updateRemoteSeqMap(map, peerId, seq, entry, isEmpty) {
    const prev = map.get(peerId);
    if (prev && prev.seq > 0 && (seq <= 0 || seq < prev.seq)) return false;
    if (isEmpty) return map.delete(peerId);
    map.set(peerId, { seq, ...entry });
    return true;
  }

  function handleFrame(peer, msgType, payloadBytes) {
    const st = getState();
    if (!st.active || !peer || peer.closed) return;
    let data;
    try { data = JSON.parse(utf8Dec.decode(payloadBytes)); } catch { return; }
    if (!data || typeof data !== "object") return;

    const pRole = peerRoleOf(peer), bothWeb = WEB_ROLES.has(st.myRole) && WEB_ROLES.has(pRole);

    if (msgType === MESH_MSG_GUEST_ACCESS) {
      if (!bothWeb) return;
      const mode = normalizeViewerAccessMode(data.mode, null);
      const epoch = Number.isSafeInteger(data.epoch) && data.epoch >= 1 && data.epoch <= MAX_APPROVAL_EPOCH ? data.epoch : 0;
      const updatedByNodeId = matchStr(data.updatedByNodeId, NODE_ID_RE) ? data.updatedByNodeId : peer.nodeId;
      if (!mode || epoch <= 0 || !isNewerLamport(epoch, updatedByNodeId, approvalState.epoch, approvalState.updatedByNodeId)) return;
      const prevMode = approvalState.mode;
      approvalState = { mode, epoch, updatedByNodeId, updatedAtMs: Number.isSafeInteger(data.updatedAtMs) ? data.updatedAtMs : Date.now() };
      broadcastJson(MESH_MSG_GUEST_ACCESS, approvalState, { excludePeerId: peer.nodeId, webOnly: true });
      if (prevMode !== mode) log?.(`[cluster-mesh] Synced cluster guest access mode (${mode}, epoch ${epoch})`);
      try { onRemoteApprovalMode?.(mode, approvalState); } catch {}
      emitMeshState();
    } else if (msgType === MESH_MSG_GUEST_ROSTER) {
      if (!bothWeb || (data.hostNodeId && data.hostNodeId !== peer.nodeId)) return;
      const pendingPeers = sanitizePeerList(data.pendingPeers, "requestedAt");
      const activePeers = sanitizePeerList(data.activePeers, "connectedAt");
      if (updateRemoteSeqMap(remoteRosters, peer.nodeId, nonNegInt(data.seq), { pendingPeers, activePeers }, !pendingPeers.length && !activePeers.length)) {
        emitMeshState();
      }
    } else if (msgType === MESH_MSG_AGENT_PRESENCE) {
      if (!bothWeb || (data.hostNodeId && data.hostNodeId !== peer.nodeId)) return;
      const items = sanitizeAgentPresenceItems(data.items);
      const nowMs = Date.now();
      const lastMs = remotePresenceLastMs.get(peer.nodeId) || 0;
      // Always allow empty clear frames immediately; rate-limit non-empty updates per peer
      if (items.length > 0 && nowMs - lastMs < REMOTE_PRESENCE_MIN_INTERVAL_MS) return;
      remotePresenceLastMs.set(peer.nodeId, nowMs);
      const tag = cleanStr(data.tag, 32).toLowerCase();
      if (updateRemoteSeqMap(remoteAgentPresence, peer.nodeId, nonNegInt(data.seq), { tag, items, updatedAtMs: nowMs }, !items.length)) {
        emitMeshState();
      }
    } else if (msgType === MESH_MSG_GUEST_DECISION) {
      if (!bothWeb || data.hostNodeId !== st.myNodeId || !matchStr(data.peerId, PEER_ID_RE) || !GUEST_ACTIONS.has(data.action)) return;
      try {
        onRemoteGuestDecision?.({
          fromNodeId: peer.nodeId, peerId: data.peerId, action: data.action,
          reason: typeof data.reason === "string" ? data.reason.slice(0, 24) : "declined",
        });
      } catch {}
    } else if (msgType === MESH_MSG_ENROLL_PENDING) {
      if (data.inviterNodeId && data.inviterNodeId !== peer.nodeId) return;
      const approvals = sanitizeApprovalList(data.approvals, peer.nodeId);
      if (updateRemoteSeqMap(remoteApprovals, peer.nodeId, nonNegInt(data.seq), { approvals }, !approvals.length)) emitMeshState();
    } else if (msgType === MESH_MSG_ENROLL_DECISION) {
      if (!WEB_ROLES.has(pRole) || data.inviterNodeId !== st.myNodeId || !matchStr(data.enrollId, ENROLL_ID_RE) || !ENROLL_ACTIONS.has(data.action)) return;
      try { onRemoteEnrollDecision?.({ fromNodeId: peer.nodeId, enrollId: data.enrollId, action: data.action }); } catch {}
    } else if (msgType === MESH_MSG_ADMIN_CMD) {
      const reqId = typeof data.reqId === "string" ? data.reqId.slice(0, 64) : "";
      const cmd = typeof data.cmd === "string" ? data.cmd : "";
      const args = data.args && typeof data.args === "object" && !Array.isArray(data.args) ? data.args : {};
      if (!reqId || !ALLOWED_ADMIN_CMDS.has(cmd)) return;
      const canHandle = cmd === "save_pool"
        ? (st.myRole === "control" && isWebRole(pRole)) || (isWebRole(st.myRole) && pRole === "control")
        : st.myRole === "control" && isWebRole(pRole);
      if (!canHandle) return;
      void (async () => {
        try {
          if (typeof onRemoteAdminCmd !== "function") throw new Error("Cluster command handler unavailable");
          const result = await onRemoteAdminCmd({ fromNodeId: peer.nodeId, fromRole: pRole, cmd, args });
          sendJsonToPeer(peer, MESH_MSG_ADMIN_ACK, { reqId, ok: true, ...withResult(result) });
        } catch (err) {
          sendJsonToPeer(peer, MESH_MSG_ADMIN_ACK, {
            reqId, ok: false, error: String(err?.message || err || "Cluster command failed").slice(0, 200),
          });
        }
      })();
    } else if (msgType === MESH_MSG_ADMIN_ACK) {
      const pending = pendingAdminReqs.get(typeof data.reqId === "string" ? data.reqId : "");
      if (!pending || pending.peerId !== peer.nodeId || !(pending.cmd === "save_pool" ? isWebRole(pRole) : pRole === "control")) return;
      clearTimeout(pending.timer);
      pendingAdminReqs.delete(data.reqId);
      if (data.ok === true) pending.resolve({ ok: true, relayedTo: peer.nodeId, ...withResult(data.result) });
      else pending.reject(new Error(typeof data.error === "string" && data.error ? data.error : "Cluster command failed"));
    }
  }

  function publishLocalAgentPresence({ tag = "", items = [], targetPeerIds = null, force = false } = {}) {
    const st = getState();
    if (!st.active || !isWebRole(st.myRole)) return false;
    const cleanTag = cleanStr(tag, 32).toLowerCase();
    // Never transmit non-empty agent presence without an effective pool tag
    const cleanItems = cleanTag ? sanitizeAgentPresenceItems(items) : [];
    const nextTargets = Array.isArray(targetPeerIds) ? new Set(targetPeerIds.filter((id) => NODE_ID_RE.test(String(id || "")))) : null;
    const targetKey = nextTargets ? Array.from(nextTargets).sort().join(",") : "*";
    const fp = JSON.stringify([cleanTag, targetKey, cleanItems]);
    if (!force && fp === localAgentPresenceFp) return true;
    const prevTargets = localAgentPresenceTargets;
    localAgentPresenceFp = fp;
    localAgentPresence = { tag: cleanTag, items: cleanItems };
    localAgentPresenceTargets = nextTargets;
    localAgentPresenceSeq += 1;
    // Clear previously-targeted peers that moved out of our pool
    if (prevTargets && nextTargets) {
      for (const oldPeerId of prevTargets) {
        if (!nextTargets.has(oldPeerId)) {
          const oldPeer = getPeer(oldPeerId);
          if (oldPeer && WEB_ROLES.has(peerRoleOf(oldPeer))) {
            sendJsonToPeer(oldPeer, MESH_MSG_AGENT_PRESENCE, {
              hostNodeId: st.myNodeId, seq: localAgentPresenceSeq, tag: cleanTag, items: [],
            });
          }
        }
      }
    }
    const payload = { hostNodeId: st.myNodeId, seq: localAgentPresenceSeq, tag: cleanTag, items: cleanItems };
    if (nextTargets) {
      for (const peer of readyPeers((p) => WEB_ROLES.has(peerRoleOf(p)) && nextTargets.has(p.nodeId))) {
        sendJsonToPeer(peer, MESH_MSG_AGENT_PRESENCE, payload);
      }
    } else {
      broadcastJson(MESH_MSG_AGENT_PRESENCE, payload, { webOnly: true });
    }
    return true;
  }

  function getSnapshot() {
    const rosters = {}, approvals = [], agentPresence = {};
    for (const [hostId, entry] of remoteRosters.entries()) {
      rosters[hostId] = {
        pendingPeers: entry.pendingPeers.map((p) => ({ ...p, hostNodeId: hostId })),
        activePeers: entry.activePeers.map((p) => ({ ...p, hostNodeId: hostId })),
      };
    }
    for (const entry of remoteApprovals.values()) approvals.push(...entry.approvals.map((a) => ({ ...a })));
    for (const [hostId, entry] of remoteAgentPresence.entries()) {
      agentPresence[hostId] = { tag: entry.tag, updatedAtMs: entry.updatedAtMs, items: entry.items.map((it) => ({ ...it })) };
    }
    return {
      approvalMode: approvalState.mode, approvalEpoch: approvalState.epoch,
      hasOnlineControlPeer: hasOnlineControlPeer(), remoteRosters: rosters,
      remoteEnrollApprovals: approvals, remoteAgentPresence: agentPresence,
    };
  }

  return {
    resetForStart, resetOnStop, sendInitialSyncToPeer, onPeerDisconnected,
    publishApprovalMode, publishLocalGuestRoster, publishLocalAgentPresence, sendGuestDecision,
    publishLocalEnrollApprovals, sendEnrollDecision, hasOnlineControlPeer,
    sendAdminCmd, handleFrame, getSnapshot,
  };
}
