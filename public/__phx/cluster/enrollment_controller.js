// ============================================================================
// phx.page Cluster Online PQC Enrollment (Controller Side)
// ============================================================================
// Creates single-use ML-DSA-87 root-proven enrollment invites, orchestrates
// controller WebRTC + PQC responder handshakes, requires mandatory 6-char SAS
// confirmation before signing & delivering certificates, burns invites after
// encrypted delivery ack, and resets peer state cleanly on `enroll-peer-left`.

import {
  ML_DSA_87_PUB_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  base64UrlToBytes,
} from "./core/jcs_and_ids.js";
import { buildEnrollmentUrl, normalizeEnrollmentDbParam } from "./core/urls.js";
import { deriveNodeId, generateEnrollmentSecret, computeEnrollKnockHash } from "./crypto_identity.js";
import { signNodeCertificate, signEnrollOpenProof } from "./crypto_sign.js";
import { PqcHandshakeResponder } from "./pqc_handshake.js";
import { DEFAULT_ICE_SERVERS, mergeIceServers } from "../../p2p_protocol.js";
import {
  canRoleServeWeb,
  defaultAllowedPortsForRole,
  validateLabelOrFallback,
  pickAutoEnrollmentVariant,
  pickAutoEnrollmentLabel,
} from "./policy_controller.js";
import { CONTROL_CERT_TTL_MS, CERT_NOT_BEFORE_BACKDATE_MS, DEFAULT_MEMBER_CERT_DAYS } from "./cert_renewer.js";
import { buildWsUrl } from "./signal_transport.js";
import {
  DEFAULT_ENROLL_TTL_MS,
  DEFAULT_ENROLL_ACK_TIMEOUT_MS,
  attachEnrollmentFramer,
  waitForDcDrain,
} from "./enrollment_joiner.js";

const utf8Enc = new TextEncoder();

function burnInviteWs(inv) {
  try {
    if (inv?.ws && inv.ws.readyState === 1) inv.ws.send(JSON.stringify({ type: "enroll-burn" }));
  } catch {}
}

function sendInviteWs(inv, obj) {
  if (!inv?.ws || inv.ws.readyState !== 1) return false;
  try { inv.ws.send(JSON.stringify(obj)); return true; } catch { return false; }
}

export function createEnrollmentController(ctx) {
  const {
    vault, WsCtor, PcCtor, resolvedSignalUrl, resolvedIdeOrigin, resolvedDoc, renderQrSvg,
    connectTimeoutMs, enrollAckTimeoutMs = DEFAULT_ENROLL_ACK_TIMEOUT_MS,
    getActiveClusterId, getLiveNodes, requireControllerRecord, ensureControllerCryptoState,
    isEphemeralCluster = null, refreshClustersCache, emitState, onEnrollmentApprovalRequest = null,
    onPendingApprovalsChange = null, log,
  } = ctx;

  const activeInvites = new Map();
  const pendingApprovals = new Map();

  function notifyPendingApprovalsChanged() {
    try {
      onPendingApprovalsChange?.(getPendingApprovalsList());
    } catch {}
  }

  function getFirstActiveInviteSummary() {
    for (const inv of activeInvites.values()) {
      if (
        inv.status === "open" ||
        inv.status === "handshaking" ||
        inv.status === "awaiting_approval" ||
        inv.status === "approving"
      ) {
        return {
          enrollId: inv.enrollId,
          clusterId: inv.clusterId,
          role: inv.role,
          variant: inv.variant,
          label: inv.label,
          joinUrl: inv.joinUrl,
          expiresAt: inv.expiresAt,
          status: inv.status,
        };
      }
    }
    return null;
  }

  function getPendingApprovalsList() {
    return Array.from(pendingApprovals.values(), (p) => ({ ...p }));
  }

  function teardownInvitePeer(inv) {
    if (!inv) return;
    try { inv.channel?.destroy(); } catch {}
    try { inv.dc?.close(); } catch {}
    try { inv.pc?.close(); } catch {}
    inv.pc = null;
    inv.dc = null;
    inv.framer = null;
    inv.responder = null;
    inv.session = null;
    inv.channel = null;
    inv.remoteDescSet = false;
    inv.pendingCandidates = [];
    inv.resolveAck = null;
  }

  function cleanupInviteSession(enrollId) {
    const inv = activeInvites.get(enrollId);
    if (inv) {
      if (inv.expiryTimer) { clearTimeout(inv.expiryTimer); inv.expiryTimer = null; }
      teardownInvitePeer(inv);
      try { inv.ws?.close(1000, "Enrollment closed"); } catch {}
      inv.ws = null;
      activeInvites.delete(enrollId);
    }
    const removedPending = pendingApprovals.delete(enrollId);
    if (removedPending) notifyPendingApprovalsChanged();
    emitState();
  }

  function cancelEnrollmentInvite(enrollId) {
    const inv = activeInvites.get(enrollId);
    if (!inv) return false;
    burnInviteWs(inv);
    inv.status = "cancelled";
    cleanupInviteSession(enrollId);
    log(`[cluster] Cancelled enrollment invite ${enrollId}`);
    return true;
  }

  function cancelInvitesForCluster(clusterId) {
    for (const [eid, inv] of Array.from(activeInvites.entries())) {
      if (inv.clusterId === clusterId) cancelEnrollmentInvite(eid);
    }
  }

  function cancelAllInvites() {
    for (const eid of Array.from(activeInvites.keys())) cancelEnrollmentInvite(eid);
    activeInvites.clear();
    if (pendingApprovals.size > 0) {
      pendingApprovals.clear();
      notifyPendingApprovalsChanged();
    }
  }

  function startPeerHandshake(inv, freshRec) {
    if (inv.pc || inv.status !== "open") return;
    const { enrollId, enrollSecret } = inv;
    inv.status = "handshaking";
    inv.ackReceived = false;
    emitState();

    const pc = new PcCtor({ iceServers: inv.iceServers });
    inv.pc = pc;
    const dc = pc.createDataChannel("enroll", { ordered: true });
    dc.binaryType = "arraybuffer";
    inv.dc = dc;

    pc.onicecandidate = (ev) => {
      if (!ev || !ev.candidate || inv.pc !== pc) return;
      const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
      sendInviteWs(inv, { type: "signal", payload: { type: "candidate", candidate: cand } });
    };

    const responder = new PqcHandshakeResponder({
      mode: "enroll",
      clusterId: freshRec.clusterId,
      nodeSecretKeyBytes: base64UrlToBytes(freshRec.nodeIdentity.nodeSecretKeyB64),
      cert: freshRec.nodeCert,
      pskBytes: utf8Enc.encode(enrollSecret),
    });
    inv.responder = responder;

    const framer = attachEnrollmentFramer(
      dc,
      async (packet) => {
        try {
          if (packet.kind === "json") {
            if (inv.status !== "handshaking") {
              throw new Error("Unexpected handshake frame after handshake phase");
            }
            const msg = packet.data;
            if (msg?.t === "pqc_hello") {
              // HIGH-2: Enforce invite role & variant during PQC hello before even acking
              if (msg.requestedRole !== inv.role) {
                throw new Error("Joiner requestedRole does not match invite role");
              }
              if ((msg.requestedVariant || "primary") !== inv.variant) {
                throw new Error("Joiner requestedVariant does not match invite variant");
              }
              await framer.sendJson(responder.handleHello(msg));
            } else if (msg?.t === "pqc_finish") {
              const session = responder.handleFinish(msg);
              inv.session = session;
              inv.channel = session.channel;
            }
            return;
          }

          if (packet.kind === "aead") {
            if (!inv.channel || !inv.session) {
              throw new Error("Received encrypted enrollment payload before secure handshake completed");
            }
            const payload = inv.channel.decryptJson(packet.bytes);
            if (inv.status === "approving") {
              if (payload?.t === "enroll_ack" && payload.ok === true) {
                inv.ackReceived = true;
                inv.resolveAck?.();
              }
              return;
            }

            // HIGH-2: Strictly accept ONLY ONE enroll_csr during handshaking (blocks TOCTOU swap!)
            if (inv.status !== "handshaking") {
              throw new Error("Duplicate or unexpected enrollment CSR rejected");
            }
            if (!payload || payload.t !== "enroll_csr") {
              throw new Error("Unexpected enrollment payload type");
            }
            const pubBytes = base64UrlToBytes(payload.nodePubKeyB64);
            const derivedNodeId = deriveNodeId(pubBytes);
            if (
              pubBytes.length !== ML_DSA_87_PUB_BYTES ||
              derivedNodeId !== payload.nodeId ||
              derivedNodeId !== inv.session.peerNodeId ||
              payload.nodePubKeyB64 !== inv.session.enrollRequest?.nodePubKeyB64
            ) {
              throw new Error("Joiner CSR key does not match authenticated handshake transcript");
            }
            // HIGH-2: Strictly bind CSR role & variant to invite AND handshake transcript
            if (
              payload.requestedRole !== inv.role ||
              payload.requestedRole !== inv.session.enrollRequest?.requestedRole ||
              (payload.requestedVariant || "primary") !== inv.variant
            ) {
              throw new Error("Joiner CSR role or variant does not match signed enrollment invite");
            }

            // MANDATORY SECONDARY CONFIRMATION: NEVER auto-sign silently!
            inv.status = "awaiting_approval";
            const approvalEntry = {
              enrollId,
              clusterId: freshRec.clusterId,
              sasCode: inv.session.sasCode,
              nodeId: derivedNodeId,
              nodePubKeyB64: payload.nodePubKeyB64,
              requestedRole: inv.role,
              requestedVariant: inv.variant,
              requestedLabel: validateLabelOrFallback(payload.requestedLabel, inv.label),
              expiresAt: inv.expiresAt,
              receivedAt: Date.now(),
            };
            pendingApprovals.set(enrollId, approvalEntry);
            notifyPendingApprovalsChanged();
            emitState();
            log(`[cluster] Node ${derivedNodeId} awaiting SAS approval (${approvalEntry.sasCode})`);
            try { onEnrollmentApprovalRequest?.({ ...approvalEntry }); } catch {}
          }
        } catch (err) {
          log(`[cluster] Enrollment handshake rejected (${err?.message || err})`);
          cancelEnrollmentInvite(enrollId);
        }
      },
      (err) => {
        log(`[cluster] Enrollment channel error (${err?.message || err})`);
        cancelEnrollmentInvite(enrollId);
      }
    );
    inv.framer = framer;
    dc.onclose = () => {
      if (inv.status === "approving") {
        inv.resolveAck?.();
      } else if (inv.status === "handshaking" || inv.status === "awaiting_approval") {
        log(`[cluster] Enrollment channel closed before decision (${enrollId})`);
        if (pendingApprovals.delete(enrollId)) notifyPendingApprovalsChanged();
        teardownInvitePeer(inv);
        if (inv.ws && inv.ws.readyState === 1) {
          inv.status = "open";
          emitState();
        } else {
          cleanupInviteSession(enrollId);
        }
      }
    };

    void (async () => {
      try {
        const offer = await pc.createOffer();
        if (inv.pc !== pc) return;
        await pc.setLocalDescription(offer);
        if (inv.pc !== pc) return;
        sendInviteWs(inv, {
          type: "signal",
          payload: { type: "offer", sdp: pc.localDescription?.sdp || offer.sdp },
        });
      } catch (err) {
        log(`[cluster] Enrollment WebRTC offer failed (${err?.message || err})`);
        cancelEnrollmentInvite(enrollId);
      }
    })();
  }

  async function startEnrollmentInvite({
    clusterId = getActiveClusterId(),
    role = "web",
    variant = undefined,
    label = undefined,
    db = null,
    pgMajor = null,
    ttlMs = DEFAULT_ENROLL_TTL_MS,
    validDays = DEFAULT_MEMBER_CERT_DAYS,
  } = {}) {
    if (!VALID_NODE_ROLES.includes(role)) throw new Error("Invalid enrollment role");
    if (variant !== undefined && variant !== null && variant !== "" && !VALID_VARIANTS.includes(variant)) {
      throw new Error("Invalid enrollment variant");
    }
    const boundedTtl =
      Number.isFinite(ttlMs) && ttlMs >= 10_000 && ttlMs <= 900_000
        ? Math.floor(ttlMs)
        : DEFAULT_ENROLL_TTL_MS;
    const boundedDays =
      Number.isFinite(validDays) && validDays >= 1 && validDays <= 365
        ? Math.floor(validDays)
        : DEFAULT_MEMBER_CERT_DAYS;

    const { record, rootPubBytes, rootSecBytes } = await requireControllerRecord(clusterId);
    const freshRec = await ensureControllerCryptoState(record);
    const autoCtx = { activeClusterId: getActiveClusterId(), liveNodes: getLiveNodes() };
    const resolvedVariant =
      variant !== undefined && variant !== null && variant !== ""
        ? variant
        : pickAutoEnrollmentVariant(role, freshRec, autoCtx);
    const cleanLabel = validateLabelOrFallback(label, pickAutoEnrollmentLabel(role, freshRec, autoCtx));
    const { enrollSecret, enrollId } = generateEnrollmentSecret();
    const enrollKnockHash = computeEnrollKnockHash(enrollSecret);
    const enrollOpenProof = signEnrollOpenProof(rootSecBytes, rootPubBytes, {
      enrollId,
      enrollKnockHash,
      clusterId: freshRec.clusterId,
    });
    const joinUrl = buildEnrollmentUrl(resolvedIdeOrigin(), {
      enrollId,
      enrollSecret,
      clusterId: freshRec.clusterId,
      rootPubHash: freshRec.rootKeypair.rootPubHash,
      role,
      variant: resolvedVariant,
      label: cleanLabel,
      db: normalizeEnrollmentDbParam(db, pgMajor),
    });
    const qrSvg = renderQrSvg(joinUrl, {
      size: 184,
      doc: resolvedDoc(),
      ariaLabel: "Cluster node enrollment QR code",
    });
    const wsUrl = buildWsUrl(resolvedSignalUrl(), {
      enroll: enrollId,
      role: "controller",
      clusterId: freshRec.clusterId,
    });

    const inv = {
      enrollId, enrollSecret, clusterId: freshRec.clusterId, role, variant: resolvedVariant,
      label: cleanLabel, validDays: boundedDays, joinUrl, qrSvg,
      expiresAt: Date.now() + boundedTtl, status: "opening",
      ws: null, pc: null, dc: null, framer: null, responder: null, session: null, channel: null,
      iceServers: DEFAULT_ICE_SERVERS, remoteDescSet: false, pendingCandidates: [],
      expiryTimer: null, resolveAck: null, ackReceived: false,
    };
    activeInvites.set(enrollId, inv);

    return await new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WsCtor(wsUrl);
      inv.ws = ws;
      const openTimeout = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanupInviteSession(enrollId);
        reject(new Error("Timed out opening enrollment invite"));
      }, connectTimeoutMs);

      const handleOpenFailure = (rejectMsg, openLogMsg) => {
        if (!settled) {
          clearTimeout(openTimeout);
          settled = true;
          cleanupInviteSession(enrollId);
          reject(new Error(rejectMsg));
        } else {
          log(openLogMsg);
          if (inv.status === "open") cleanupInviteSession(enrollId);
        }
      };

      ws.onopen = () => {
        sendInviteWs(inv, {
          type: "enroll-open",
          enrollKnockHash,
          ttlMs: boundedTtl,
          clusterId: freshRec.clusterId,
          rootPubKeyB64: enrollOpenProof.rootPubKeyB64,
          enrollOpenSigB64: enrollOpenProof.enrollOpenSigB64,
        });
      };

      ws.onmessage = async (ev) => {
        let msg;
        try { msg = JSON.parse(String(ev.data)); } catch { return; }
        if (!msg || typeof msg !== "object") return;

        if (msg.type === "enroll-ready") {
          clearTimeout(openTimeout);
          inv.status = "open";
          if (Number.isSafeInteger(msg.expiresAt) && msg.expiresAt > Date.now()) inv.expiresAt = msg.expiresAt;
          if (msg.iceServers) inv.iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
          const remainingMs = Math.max(1000, inv.expiresAt - Date.now());
          inv.expiryTimer = setTimeout(() => {
            if (activeInvites.has(enrollId)) {
              log(`[cluster] Enrollment invite ${enrollId} expired`);
              cleanupInviteSession(enrollId);
            }
          }, remainingMs);
          inv.expiryTimer.unref?.();
          emitState();
          if (!settled) {
            settled = true;
            resolve({ enrollId, joinUrl, qrSvg, expiresAt: inv.expiresAt, cancel: () => cancelEnrollmentInvite(enrollId) });
          }
          return;
        }

        if (msg.type === "enroll-peer-joined") { startPeerHandshake(inv, freshRec); return; }

        if (msg.type === "enroll-peer-left") {
          if (inv.status === "handshaking" || inv.status === "awaiting_approval") {
            log(`[cluster] Enrollment joiner disconnected (${enrollId}); resetting invite for retry`);
            if (pendingApprovals.delete(enrollId)) notifyPendingApprovalsChanged();
            teardownInvitePeer(inv);
            inv.status = "open";
            emitState();
          }
          return;
        }

        if (msg.type === "signal" && msg.payload && inv.pc) {
          try {
            const p = msg.payload;
            if (p.type === "answer" && typeof p.sdp === "string") {
              await inv.pc.setRemoteDescription({ type: "answer", sdp: p.sdp });
              inv.remoteDescSet = true;
              for (const cand of inv.pendingCandidates.splice(0)) {
                await inv.pc.addIceCandidate(cand).catch(() => {});
              }
            } else if (p.type === "candidate" && p.candidate) {
              if (!inv.remoteDescSet) {
                if (inv.pendingCandidates.length < 128) inv.pendingCandidates.push(p.candidate);
              } else {
                await inv.pc.addIceCandidate(p.candidate).catch(() => {});
              }
            }
          } catch (err) {
            log(`[cluster] Enrollment signal error (${err?.message || err})`);
          }
          return;
        }

        if (msg.type === "error") {
          const errMsg = String(msg.message || msg.code || "Enrollment signaling error");
          handleOpenFailure(errMsg, `[cluster] Enrollment error (${errMsg})`);
        }
      };

      ws.onerror = () =>
        handleOpenFailure(
          "Failed to open enrollment signaling socket",
          `[cluster] Enrollment signaling error on open invite (${enrollId})`
        );
      ws.onclose = () =>
        handleOpenFailure(
          "Enrollment signaling socket closed before ready",
          `[cluster] Enrollment signaling closed for invite (${enrollId})`
        );
    });
  }

  async function approvePendingEnrollment(enrollId, overrides = {}) {
    const approval = pendingApprovals.get(enrollId);
    const inv = activeInvites.get(enrollId);
    if (!approval || !inv || !inv.channel || !inv.framer || inv.status !== "awaiting_approval") {
      throw new Error("No pending enrollment approval found for this invite");
    }
    inv.status = "approving";
    if (pendingApprovals.delete(enrollId)) notifyPendingApprovalsChanged();

    const { record, rootPubBytes, rootSecBytes } = await requireControllerRecord(approval.clusterId);
    const freshRec = await ensureControllerCryptoState(record);

    // HIGH-2: Default strictly to controller's invite role & variant (never untrusted CSR fields)
    const finalRole = VALID_NODE_ROLES.includes(overrides.role) ? overrides.role : inv.role;
    const finalVariant = VALID_VARIANTS.includes(overrides.variant) ? overrides.variant : inv.variant;
    const finalLabel = validateLabelOrFallback(overrides.label, approval.requestedLabel || inv.label);
    const now = Date.now();
    const validDays =
      Number.isFinite(overrides.validDays) && overrides.validDays >= 1
        ? Math.floor(overrides.validDays)
        : inv.validDays || DEFAULT_MEMBER_CERT_DAYS;

    const isFullPeer = finalRole === "control";
    const webAllowed = canRoleServeWeb(finalRole);
    const certTtlMs = isFullPeer ? CONTROL_CERT_TTL_MS : validDays * 24 * 60 * 60 * 1000;
    const cert = signNodeCertificate(rootSecBytes, rootPubBytes, {
      clusterId: freshRec.clusterId,
      nodePubKeyBytes: base64UrlToBytes(approval.nodePubKeyB64),
      label: finalLabel,
      role: finalRole,
      variant: finalVariant,
      allowedPorts: defaultAllowedPortsForRole(finalRole),
      issuedAt: now,
      notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
      expiresAt: now + certTtlMs,
      revocationEpoch: freshRec.revocationList?.payload?.epoch || 1,
    });

    await vault.updateCluster(freshRec.clusterId, (cur) => ({
      ...cur,
      knownNodes: {
        ...(cur.knownNodes || {}),
        [approval.nodeId]: {
          nodeId: approval.nodeId,
          label: finalLabel,
          role: finalRole,
          variant: finalVariant,
          expiresAt: cert.payload.expiresAt,
        },
      },
    }));
    await refreshClustersCache();

    // Prepare delivery ack promise BEFORE sending enroll_cert
    const ackPromise = new Promise((resolve) => {
      if (inv.ackReceived) { resolve(true); return; }
      let settled = false;
      const done = (acked) => {
        if (settled) return;
        settled = true;
        clearTimeout(fallbackTimer);
        inv.resolveAck = null;
        resolve(acked);
      };
      inv.resolveAck = () => done(true);
      const fallbackTimer = setTimeout(() => done(false), enrollAckTimeoutMs);
      fallbackTimer.unref?.();
    });

    // HIGH-1: Only pass viewerKey and viewerKeyPolicy to web/control roles (NEVER db/worker!)
    // Full peer (control) enrollment also delivers rootKeypair over the SAS-confirmed AEAD channel.
    const encPayload = inv.channel.encryptJson({
      t: "enroll_cert",
      cert,
      rootKeypair: isFullPeer ? freshRec.rootKeypair : null,
      ephemeral: Boolean(isEphemeralCluster?.(freshRec.clusterId)),
      viewerKey: webAllowed ? freshRec.viewerKey : null,
      viewerKeyPolicy: webAllowed ? freshRec.viewerKeyPolicy : null,
      routingPolicy: freshRec.routingPolicy,
      revocationList: freshRec.revocationList,
      clusterName: freshRec.name,
    });
    await inv.framer.sendAead(encPayload);
    await ackPromise;
    await waitForDcDrain(inv.dc, 1000);
    burnInviteWs(inv);

    inv.status = "approved";
    log(`[cluster] Approved node ${approval.nodeId} (${finalLabel})`);
    cleanupInviteSession(enrollId);
    return { enrollId, nodeId: approval.nodeId, cert, sasCode: approval.sasCode, acked: inv.ackReceived };
  }

  async function rejectPendingEnrollment(enrollId, reason = "Rejected by cluster controller") {
    const approval = pendingApprovals.get(enrollId);
    const inv = activeInvites.get(enrollId);
    if (!approval || !inv) return false;
    inv.status = "rejecting";
    if (pendingApprovals.delete(enrollId)) notifyPendingApprovalsChanged();

    try {
      if (inv.channel && inv.framer && inv.dc && inv.dc.readyState === "open") {
        await inv.framer.sendAead(
          inv.channel.encryptJson({ t: "enroll_rejected", reason: String(reason || "Rejected by cluster controller") })
        );
        await waitForDcDrain(inv.dc, 500);
      }
    } catch {}
    burnInviteWs(inv);
    inv.status = "rejected";
    log(`[cluster] Rejected enrollment for node ${approval.nodeId}`);
    cleanupInviteSession(enrollId);
    return true;
  }

  return {
    getFirstActiveInviteSummary,
    getPendingApprovalsList,
    hasPendingApproval: (enrollId) => pendingApprovals.has(enrollId),
    startEnrollmentInvite,
    approvePendingEnrollment,
    rejectPendingEnrollment,
    cancelEnrollmentInvite,
    cancelInvitesForCluster,
    cancelAllInvites,
  };
}
