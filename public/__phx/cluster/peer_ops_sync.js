// ============================================================================
// Decentralized P2P Guest Access, Guest Roster, and SAS Approval Mesh Sync
// ============================================================================
// Replicates cluster-wide Guest Access (Ask to join / Open) via Lamport LWW,
// broadcasts knocking/connected guests across all web/control peers so any tab
// can Admit/Deny/Kick with zero central SPOF, and broadcasts pending node SAS
// approval cards so any tab can view and trigger approval without exposing the
// cluster root key.

import { NODE_ID_RE } from "./core/jcs_and_ids.js";
import {
  MESH_MSG_GUEST_ACCESS,
  MESH_MSG_GUEST_ROSTER,
  MESH_MSG_GUEST_DECISION,
  MESH_MSG_ENROLL_PENDING,
  MESH_MSG_ENROLL_DECISION,
  utf8Dec,
  utf8Enc,
} from "./mesh_codec.js";

const WEB_ROLES = Object.freeze(new Set(["control", "web"]));
const PEER_ID_RE = /^p_[a-zA-Z0-9_-]{3,64}$/;
const ENROLL_ID_RE = /^[a-z0-9_-]{8,64}$/i;
const MAX_PEERS_PER_NODE = 32;
const MAX_PENDING_APPROVALS = 16;
const MAX_APPROVAL_EPOCH = 1_000_000_000;

function sanitizeShortId(raw, fallback = "GUEST") {
  const s = typeof raw === "string" ? raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 16) : "";
  return s || fallback;
}

function sanitizePeerEntry(entry, tsKey) {
  if (!entry || typeof entry !== "object") return null;
  if (typeof entry.peerId !== "string" || !PEER_ID_RE.test(entry.peerId)) return null;
  const ts = Number.isSafeInteger(entry[tsKey]) && entry[tsKey] >= 0 ? entry[tsKey] : 0;
  return {
    peerId: entry.peerId,
    shortId: sanitizeShortId(entry.shortId),
    [tsKey]: ts,
  };
}

function sanitizePeerList(list, tsKey) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    if (out.length >= MAX_PEERS_PER_NODE) break;
    const clean = sanitizePeerEntry(item, tsKey);
    if (!clean || seen.has(clean.peerId)) continue;
    seen.add(clean.peerId);
    out.push(clean);
  }
  return out;
}

function sanitizeApprovalEntry(entry, inviterNodeId) {
  if (!entry || typeof entry !== "object") return null;
  if (typeof entry.enrollId !== "string" || !ENROLL_ID_RE.test(entry.enrollId)) return null;
  if (typeof entry.nodeId !== "string" || !NODE_ID_RE.test(entry.nodeId)) return null;
  const sasCode = typeof entry.sasCode === "string" ? entry.sasCode.trim().slice(0, 16) : "";
  if (!sasCode) return null;
  const cleanStr = (v, maxLen, fb = "") => {
    const s = typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maxLen) : "";
    return s || fb;
  };
  return {
    enrollId: entry.enrollId,
    clusterId: cleanStr(entry.clusterId, 64),
    sasCode,
    nodeId: entry.nodeId,
    requestedRole: cleanStr(entry.requestedRole, 16, "web"),
    requestedVariant: cleanStr(entry.requestedVariant, 32, "blue"),
    requestedLabel: cleanStr(entry.requestedLabel, 64, entry.nodeId),
    expiresAt: Number.isSafeInteger(entry.expiresAt) ? entry.expiresAt : 0,
    receivedAt: Number.isSafeInteger(entry.receivedAt) ? entry.receivedAt : 0,
    inviterNodeId,
  };
}

function sanitizeApprovalList(list, inviterNodeId) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    if (out.length >= MAX_PENDING_APPROVALS) break;
    const clean = sanitizeApprovalEntry(item, inviterNodeId);
    if (!clean || seen.has(clean.enrollId)) continue;
    seen.add(clean.enrollId);
    out.push(clean);
  }
  return out;
}

function isNewerLamport(incEpoch, incBy, curEpoch, curBy) {
  if (incEpoch > curEpoch) return true;
  if (incEpoch < curEpoch) return false;
  if (incEpoch === 0) return false;
  return String(incBy || "") > String(curBy || "");
}

export function createPeerOpsSyncController({
  getState,
  getPeers,
  getPeer,
  sendMeshControlFrame,
  onRemoteApprovalMode = null,
  onRemoteGuestDecision = null,
  onRemoteEnrollDecision = null,
  emitMeshState,
  log,
}) {
  let approvalState = { mode: "open", epoch: 0, updatedByNodeId: "", updatedAtMs: 0 };
  let localRosterSeq = 0;
  let localRosterFp = "";
  let localRoster = { pendingPeers: [], activePeers: [] };
  const remoteRosters = new Map(); // hostNodeId -> { seq, pendingPeers, activePeers }

  let localEnrollSeq = 0;
  let localEnrollFp = "";
  let localApprovals = [];
  const remoteApprovals = new Map(); // inviterNodeId -> { seq, approvals }

  function isPeerReady(peer) {
    return Boolean(
      peer &&
        !peer.closed &&
        peer.channel &&
        (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")
    );
  }

  function peerRoleOf(peer) {
    return peer?.session?.peerCert?.role || "";
  }

  function sendJsonToPeer(peer, msgType, obj) {
    if (!isPeerReady(peer)) return false;
    try {
      sendMeshControlFrame(peer, msgType, 0, 0, utf8Enc.encode(JSON.stringify(obj)));
      return true;
    } catch {
      return false;
    }
  }

  function broadcastJson(msgType, obj, { excludePeerId = null, webOnly = false } = {}) {
    let encoded;
    try {
      encoded = utf8Enc.encode(JSON.stringify(obj));
    } catch {
      return 0;
    }
    let count = 0;
    for (const peer of getPeers().values()) {
      if (excludePeerId && peer.nodeId === excludePeerId) continue;
      if (!isPeerReady(peer)) continue;
      if (webOnly && !WEB_ROLES.has(peerRoleOf(peer))) continue;
      try {
        sendMeshControlFrame(peer, msgType, 0, 0, encoded);
        count += 1;
      } catch {}
    }
    return count;
  }

  function resetForStart({
    initialApprovalMode = "open",
    initialApprovalEpoch = 0,
    localNodeId = "",
  } = {}) {
    const cleanMode = initialApprovalMode === "approval" ? "approval" : "open";
    const cleanEpoch =
      Number.isSafeInteger(initialApprovalEpoch) && initialApprovalEpoch >= 0
        ? initialApprovalEpoch
        : 0;
    approvalState = {
      mode: cleanMode,
      epoch: cleanEpoch,
      updatedByNodeId: cleanEpoch > 0 ? String(localNodeId || "") : "",
      updatedAtMs: cleanEpoch > 0 ? Date.now() : 0,
    };
    localRosterSeq = 0;
    localRosterFp = "";
    localRoster = { pendingPeers: [], activePeers: [] };
    remoteRosters.clear();
    localEnrollSeq = 0;
    localEnrollFp = "";
    localApprovals = [];
    remoteApprovals.clear();
  }

  function resetOnStop() {
    remoteRosters.clear();
    remoteApprovals.clear();
    localRoster = { pendingPeers: [], activePeers: [] };
    localRosterFp = "";
    localApprovals = [];
    localEnrollFp = "";
  }

  function sendInitialSyncToPeer(peer) {
    const st = getState();
    if (!st.active || !isPeerReady(peer)) return;
    const pRole = peerRoleOf(peer);
    const localWeb = WEB_ROLES.has(st.myRole);
    const peerWeb = WEB_ROLES.has(pRole);

    if (localWeb && peerWeb && approvalState.epoch > 0) {
      sendJsonToPeer(peer, MESH_MSG_GUEST_ACCESS, approvalState);
    }
    if (localWeb && peerWeb && (localRoster.pendingPeers.length > 0 || localRoster.activePeers.length > 0)) {
      sendJsonToPeer(peer, MESH_MSG_GUEST_ROSTER, {
        hostNodeId: st.myNodeId,
        seq: localRosterSeq,
        pendingPeers: localRoster.pendingPeers,
        activePeers: localRoster.activePeers,
      });
    }
    if (localApprovals.length > 0) {
      sendJsonToPeer(peer, MESH_MSG_ENROLL_PENDING, {
        inviterNodeId: st.myNodeId,
        seq: localEnrollSeq,
        approvals: localApprovals,
      });
    }
  }

  function onPeerDisconnected(peerNodeId) {
    let changed = false;
    if (remoteRosters.delete(peerNodeId)) changed = true;
    if (remoteApprovals.delete(peerNodeId)) changed = true;
    if (changed) emitMeshState();
  }

  function publishApprovalMode(nextMode) {
    const st = getState();
    const cleanMode = nextMode === "open" ? "open" : "approval";
    const nextEpoch = Math.min(MAX_APPROVAL_EPOCH, (approvalState.epoch || 0) + 1);
    approvalState = {
      mode: cleanMode,
      epoch: nextEpoch,
      updatedByNodeId: st.myNodeId || "",
      updatedAtMs: Date.now(),
    };
    if (st.active && WEB_ROLES.has(st.myRole)) {
      broadcastJson(MESH_MSG_GUEST_ACCESS, approvalState, { webOnly: true });
    }
    return approvalState;
  }

  function publishLocalGuestRoster({ pendingPeers = [], activePeers = [] } = {}) {
    const st = getState();
    const cleanPending = sanitizePeerList(pendingPeers, "requestedAt");
    const cleanActive = sanitizePeerList(activePeers, "connectedAt");
    const fp = JSON.stringify([
      cleanPending.map((p) => p.peerId),
      cleanActive.map((p) => p.peerId),
    ]);
    if (fp === localRosterFp) return false;
    localRosterFp = fp;
    localRosterSeq += 1;
    localRoster = { pendingPeers: cleanPending, activePeers: cleanActive };
    if (st.active && WEB_ROLES.has(st.myRole) && st.myNodeId) {
      broadcastJson(
        MESH_MSG_GUEST_ROSTER,
        {
          hostNodeId: st.myNodeId,
          seq: localRosterSeq,
          pendingPeers: cleanPending,
          activePeers: cleanActive,
        },
        { webOnly: true }
      );
    }
    return true;
  }

  function sendGuestDecision(hostNodeId, peerId, action, { reason = "declined" } = {}) {
    const st = getState();
    if (!st.active || !WEB_ROLES.has(st.myRole)) return false;
    if (!NODE_ID_RE.test(String(hostNodeId || "")) || !PEER_ID_RE.test(String(peerId || ""))) {
      return false;
    }
    if (action !== "admit" && action !== "deny" && action !== "kick") return false;
    const peer = getPeer(hostNodeId);
    if (!peer || !WEB_ROLES.has(peerRoleOf(peer))) return false;
    return sendJsonToPeer(peer, MESH_MSG_GUEST_DECISION, {
      hostNodeId,
      peerId,
      action,
      ...(action === "deny" ? { reason: String(reason || "declined").slice(0, 24) } : {}),
    });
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
      broadcastJson(MESH_MSG_ENROLL_PENDING, {
        inviterNodeId: st.myNodeId,
        seq: localEnrollSeq,
        approvals: clean,
      });
    }
    return true;
  }

  function sendEnrollDecision(inviterNodeId, enrollId, action) {
    const st = getState();
    if (!st.active || !WEB_ROLES.has(st.myRole)) return false;
    if (!NODE_ID_RE.test(String(inviterNodeId || "")) || !ENROLL_ID_RE.test(String(enrollId || ""))) {
      return false;
    }
    if (action !== "approve" && action !== "reject") return false;
    const peer = getPeer(inviterNodeId);
    if (!peer) return false;
    return sendJsonToPeer(peer, MESH_MSG_ENROLL_DECISION, {
      inviterNodeId,
      enrollId,
      action,
    });
  }

  function handleFrame(peer, msgType, payloadBytes) {
    const st = getState();
    if (!st.active || !peer || peer.closed) return;
    const pRole = peerRoleOf(peer);
    let data;
    try {
      data = JSON.parse(utf8Dec.decode(payloadBytes));
    } catch {
      return;
    }
    if (!data || typeof data !== "object") return;

    if (msgType === MESH_MSG_GUEST_ACCESS) {
      if (!WEB_ROLES.has(st.myRole) || !WEB_ROLES.has(pRole)) return;
      const mode = data.mode === "open" ? "open" : data.mode === "approval" ? "approval" : null;
      const epoch = Number.isSafeInteger(data.epoch) && data.epoch >= 1 && data.epoch <= MAX_APPROVAL_EPOCH
        ? data.epoch
        : 0;
      const updatedByNodeId =
        typeof data.updatedByNodeId === "string" && NODE_ID_RE.test(data.updatedByNodeId)
          ? data.updatedByNodeId
          : peer.nodeId;
      if (!mode || epoch <= 0) return;
      if (!isNewerLamport(epoch, updatedByNodeId, approvalState.epoch, approvalState.updatedByNodeId)) {
        return;
      }
      const prevMode = approvalState.mode;
      approvalState = {
        mode,
        epoch,
        updatedByNodeId,
        updatedAtMs: Number.isSafeInteger(data.updatedAtMs) ? data.updatedAtMs : Date.now(),
      };
      // Re-gossip once to other web peers for rapid multi-hop convergence
      broadcastJson(MESH_MSG_GUEST_ACCESS, approvalState, {
        excludePeerId: peer.nodeId,
        webOnly: true,
      });
      if (prevMode !== mode) {
        log?.(`[cluster-mesh] Synced cluster guest access mode (${mode}, epoch ${epoch})`);
      }
      try { onRemoteApprovalMode?.(mode, approvalState); } catch {}
      emitMeshState();
      return;
    }

    if (msgType === MESH_MSG_GUEST_ROSTER) {
      if (!WEB_ROLES.has(st.myRole) || !WEB_ROLES.has(pRole)) return;
      if (data.hostNodeId && data.hostNodeId !== peer.nodeId) return;
      const seq = Number.isSafeInteger(data.seq) && data.seq >= 0 ? data.seq : 0;
      const prev = remoteRosters.get(peer.nodeId);
      if (prev && seq > 0 && seq < prev.seq) return;
      const pendingPeers = sanitizePeerList(data.pendingPeers, "requestedAt");
      const activePeers = sanitizePeerList(data.activePeers, "connectedAt");
      if (pendingPeers.length === 0 && activePeers.length === 0) {
        if (!remoteRosters.delete(peer.nodeId)) return;
      } else {
        remoteRosters.set(peer.nodeId, { seq, pendingPeers, activePeers });
      }
      emitMeshState();
      return;
    }

    if (msgType === MESH_MSG_GUEST_DECISION) {
      if (!WEB_ROLES.has(st.myRole) || !WEB_ROLES.has(pRole)) return;
      if (data.hostNodeId !== st.myNodeId) return;
      if (typeof data.peerId !== "string" || !PEER_ID_RE.test(data.peerId)) return;
      if (data.action !== "admit" && data.action !== "deny" && data.action !== "kick") return;
      const reason = typeof data.reason === "string" ? data.reason.slice(0, 24) : "declined";
      try {
        onRemoteGuestDecision?.({
          fromNodeId: peer.nodeId,
          peerId: data.peerId,
          action: data.action,
          reason,
        });
      } catch {}
      return;
    }

    if (msgType === MESH_MSG_ENROLL_PENDING) {
      if (data.inviterNodeId && data.inviterNodeId !== peer.nodeId) return;
      const seq = Number.isSafeInteger(data.seq) && data.seq >= 0 ? data.seq : 0;
      const prev = remoteApprovals.get(peer.nodeId);
      if (prev && seq > 0 && seq < prev.seq) return;
      const approvals = sanitizeApprovalList(data.approvals, peer.nodeId);
      if (approvals.length === 0) {
        if (!remoteApprovals.delete(peer.nodeId)) return;
      } else {
        remoteApprovals.set(peer.nodeId, { seq, approvals });
      }
      emitMeshState();
      return;
    }

    if (msgType === MESH_MSG_ENROLL_DECISION) {
      if (!WEB_ROLES.has(pRole)) return;
      if (data.inviterNodeId !== st.myNodeId) return;
      if (typeof data.enrollId !== "string" || !ENROLL_ID_RE.test(data.enrollId)) return;
      if (data.action !== "approve" && data.action !== "reject") return;
      try {
        onRemoteEnrollDecision?.({
          fromNodeId: peer.nodeId,
          enrollId: data.enrollId,
          action: data.action,
        });
      } catch {}
    }
  }

  function getSnapshot() {
    const rosters = {};
    for (const [hostId, entry] of remoteRosters.entries()) {
      rosters[hostId] = {
        pendingPeers: entry.pendingPeers.map((p) => ({ ...p, hostNodeId: hostId })),
        activePeers: entry.activePeers.map((p) => ({ ...p, hostNodeId: hostId })),
      };
    }
    const approvals = [];
    for (const entry of remoteApprovals.values()) {
      for (const a of entry.approvals) {
        approvals.push({ ...a });
      }
    }
    return {
      approvalMode: approvalState.mode,
      approvalEpoch: approvalState.epoch,
      remoteRosters: rosters,
      remoteEnrollApprovals: approvals,
    };
  }

  return {
    resetForStart,
    resetOnStop,
    sendInitialSyncToPeer,
    onPeerDisconnected,
    publishApprovalMode,
    publishLocalGuestRoster,
    sendGuestDecision,
    publishLocalEnrollApprovals,
    sendEnrollDecision,
    handleFrame,
    getSnapshot,
  };
}
