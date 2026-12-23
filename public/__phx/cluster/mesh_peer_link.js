// ============================================================================
// Per-Peer PQC Handshake, Certificate Expiry, Revocation & WebRTC Signaling
// ============================================================================
// Manages WebRTC RTCPeerConnection + DataChannel lifecycle for each peer,
// runs MLKEM1024-P384 + ML-DSA-87 mutual authentication (AES-256-GCM AEAD),
// enforces root-signed revocation lists and certificate expiry timers.

import { NODE_ID_RE } from "./core/jcs_and_ids.js";
import { verifyRevocationList } from "./crypto_identity.js";
import { PqcHandshakeInitiator, PqcHandshakeResponder } from "./pqc_handshake.js";
import {
  MAX_MESH_PEERS,
  MAX_TIMER_DELAY_MS,
  MAX_UNKNOWN_PENDING_PEERS,
  MESH_CONNECT_TIMEOUT_MS,
  MESH_HANDSHAKE_TIMEOUT_MS,
  MESH_RECONNECT_DELAYS_MS,
  TAG_CODE_LANE_LOW_WATER,
} from "./mesh_codec.js";
import { attachMeshDcFramer, pumpTagCodeLane, zeroizePeerSession } from "./mesh_dc_framer.js";
import { BULK_DC_LABEL } from "./mesh_bulk_channel.js";

export function createPeerLinkManager({
  RTCPeerConnectionImpl = null,
  sendNodeSignal = null,
  handshakeTimeoutMs = MESH_HANDSHAKE_TIMEOUT_MS,
  connectTimeoutMs = MESH_CONNECT_TIMEOUT_MS,
  reconnectDelaysMs = MESH_RECONNECT_DELAYS_MS,
  currentTimeMs,
  getState,
  setRevocationListEpoch,
  getVm,
  relayBridge,
  meshBulk = null,
  isPgTunnelPeer,
  onPeerHandshakeComplete,
  onPeerAeadBytes,
  onDisconnectBeamPeer,
  onPeerDisconnected,
  onPeerPgLost,
  emitMeshState,
  log,
}) {
  // peerNodeId -> PeerLinkState
  const peers = new Map();

  function getRtcCtor() {
    const Ctor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
    if (!Ctor) throw new Error("RTCPeerConnection is not available");
    return Ctor;
  }

  function isPeerCertExpired(peer) {
    const exp = peer?.session?.peerCert?.expiresAt;
    return Number.isFinite(exp) && currentTimeMs() > exp;
  }

  function schedulePeerCertExpiry(peer) {
    if (peer.certExpiryTimer) {
      clearTimeout(peer.certExpiryTimer);
      peer.certExpiryTimer = null;
    }
    const exp = peer?.session?.peerCert?.expiresAt;
    if (!Number.isFinite(exp) || peer.closed) return;
    const remaining = exp - currentTimeMs();
    if (remaining <= 0) {
      log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
      teardownPeer(peer.nodeId, {
        expectedPeer: peer,
        scheduleReconnect: false,
        disconnectBeam: true,
      });
      return;
    }
    const delay = Math.min(remaining + 50, MAX_TIMER_DELAY_MS);
    const myGen = getState().meshGen;
    peer.certExpiryTimer = setTimeout(() => {
      peer.certExpiryTimer = null;
      if (myGen !== getState().meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
      schedulePeerCertExpiry(peer);
    }, delay);
    peer.certExpiryTimer.unref?.();
  }

  function teardownPeer(
    peerNodeId,
    { expectedPeer = null, scheduleReconnect = false, disconnectBeam = true } = {}
  ) {
    const peer = peers.get(peerNodeId);
    if (!peer) return;
    if (expectedPeer && peer !== expectedPeer) return;

    const wasPqcReady = peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked";
    peers.delete(peerNodeId);
    peer.closed = true;
    peer.pqcState = "closed";
    peer.beamLinked = false;
    if (peer.tagCodeLane) {
      if (peer.dc && peer.tagCodeLane.onBufferedAmountLow) {
        try {
          peer.dc.removeEventListener?.("bufferedamountlow", peer.tagCodeLane.onBufferedAmountLow);
        } catch {}
        peer.tagCodeLane.onBufferedAmountLow = null;
      }
      const pending = peer.tagCodeLane.queue.splice(0);
      for (const item of pending) {
        try { item.resolve(false); } catch {}
      }
      peer.tagCodeLane.inFlight = 0;
      peer.tagCodeLane.waitingLowWater = false;
    }
    const hadPgAnnouncement = Boolean(peer.pgAnnounced || isPgTunnelPeer(peer));
    peer.pgAnnounced = null;
    peer.envState = null;

    if (peer.connectTimer) {
      clearTimeout(peer.connectTimer);
      peer.connectTimer = null;
    }
    if (peer.handshakeTimer) {
      clearTimeout(peer.handshakeTimer);
      peer.handshakeTimer = null;
    }
    if (peer.beamConnectTimer) {
      clearTimeout(peer.beamConnectTimer);
      peer.beamConnectTimer = null;
    }
    if (peer.certExpiryTimer) {
      clearTimeout(peer.certExpiryTimer);
      peer.certExpiryTimer = null;
    }
    if (peer.reconnectTimer) {
      clearTimeout(peer.reconnectTimer);
      peer.reconnectTimer = null;
    }

    for (const sid of Array.from(peer.streams.keys())) {
      relayBridge.closeStreamEntry(peer, sid, { notifyRemote: false, gracefulDrain: false });
    }
    try { peer.vsockListener?.close?.(); } catch {}
    peer.vsockListener = null;

    if (peer.dc) {
      try {
        peer.dc.onopen = null;
        peer.dc.onmessage = null;
        peer.dc.onclose = null;
        peer.dc.onerror = null;
        peer.dc.close();
      } catch {}
      peer.dc = null;
    }
    if (peer.pc) {
      try {
        peer.pc.onicecandidate = null;
        peer.pc.onconnectionstatechange = null;
        peer.pc.ondatachannel = null;
        peer.pc.close();
      } catch {}
      peer.pc = null;
    }

    try { peer.channel?.destroy?.(); } catch {}
    peer.channel = null;
    meshBulk?.teardownBulkForPeer?.(peer);
    zeroizePeerSession(peer);

    const freedPort = relayBridge.releaseRelayPort(peerNodeId);
    const vm = typeof getVm === "function" ? getVm() : null;
    if (freedPort && vm) {
      void relayBridge.stopGuestVsockRelay(vm, freedPort);
    }
    if (disconnectBeam) {
      onDisconnectBeamPeer(peerNodeId);
    }

    emitMeshState();
    if (wasPqcReady) {
      onPeerDisconnected(peerNodeId);
    }
    if (hadPgAnnouncement) {
      onPeerPgLost();
    }

    const st = getState();
    if (
      scheduleReconnect &&
      st.active &&
      st.knownTopologyPeerIds.has(peerNodeId) &&
      !st.revokedNodeIds.has(peerNodeId) &&
      st.myNodeId &&
      st.myNodeId < peerNodeId
    ) {
      const attempt = (peer.reconnectAttempt || 0) + 1;
      const delay = reconnectDelaysMs[Math.min(attempt - 1, reconnectDelaysMs.length - 1)] || 3000;
      const myGen = st.meshGen;
      const timer = setTimeout(() => {
        const cur = getState();
        if (myGen !== cur.meshGen || !cur.active) return;
        if (!cur.knownTopologyPeerIds.has(peerNodeId) || cur.revokedNodeIds.has(peerNodeId)) return;
        if (!peers.has(peerNodeId)) {
          startPeerConnection(peerNodeId, { isInitiator: true, reconnectAttempt: attempt });
        }
      }, delay);
      timer.unref?.();
    }
  }

  function countUnknownPendingPeers() {
    const { knownTopologyPeerIds } = getState();
    let n = 0;
    for (const [pid, p] of peers.entries()) {
      if (
        !knownTopologyPeerIds.has(pid) &&
        (p.pqcState === "connecting" || p.pqcState === "handshaking")
      ) {
        n += 1;
      }
    }
    return n;
  }

  function startPeerConnection(peerNodeId, { isInitiator, reconnectAttempt = 0 }) {
    const st = getState();
    if (!st.active || !st.clusterId || !st.myNodeId || !st.myCert || !st.myNodeSecretKeyBytes) {
      return null;
    }
    if (peerNodeId === st.myNodeId || st.revokedNodeIds.has(peerNodeId)) return null;
    if (peers.has(peerNodeId)) return peers.get(peerNodeId);
    if (peers.size >= MAX_MESH_PEERS) return null;

    const RtcCtor = getRtcCtor();
    const pc = new RtcCtor({ iceServers: st.iceServers });
    const peer = {
      nodeId: peerNodeId,
      isInitiator,
      reconnectAttempt,
      pc,
      dc: null,
      framer: null,
      handshake: null,
      session: null,
      channel: null,
      pqcState: "connecting",
      beamLinked: false,
      localBeamReady: false,
      remoteBeamReady: false,
      preparingBeam: false,
      prepareAttempt: 0,
      beamConnectInFlight: false,
      beamConnectAttempt: 0,
      relayPort: null,
      vsockListener: null,
      pairCookie: "",
      pgAnnounced: null,
      envState: null,
      remoteDescSet: false,
      pendingCandidates: [],
      streams: new Map(),
      nextStreamId: isInitiator ? 1 : 2,
      sendQueue: Promise.resolve(),
      tagCodeLane: {
        queue: [],
        inFlight: 0,
        waitingLowWater: false,
        onBufferedAmountLow: null,
      },
      connectTimer: null,
      handshakeTimer: null,
      beamConnectTimer: null,
      certExpiryTimer: null,
      reconnectTimer: null,
      closed: false,
    };
    peers.set(peerNodeId, peer);

    const connTimeout = st.knownTopologyPeerIds.has(peerNodeId)
      ? connectTimeoutMs
      : Math.min(connectTimeoutMs, 8000);
    peer.connectTimer = setTimeout(() => {
      peer.connectTimer = null;
      if (!peer.closed && peers.get(peerNodeId) === peer && peer.pqcState === "connecting") {
        log(`[cluster-mesh] WebRTC connect timed out for ${peerNodeId}`);
        teardownPeer(peerNodeId, {
          expectedPeer: peer,
          scheduleReconnect: true,
          disconnectBeam: false,
        });
      }
    }, connTimeout);
    peer.connectTimer.unref?.();

    emitMeshState();

    const finishPeerAuth = (session) => {
      if (session.peerNodeId !== peer.nodeId) {
        throw new Error("Peer certificate nodeId mismatch");
      }
      if (getState().revokedNodeIds.has(session.peerNodeId)) {
        throw new Error("Peer node is revoked");
      }
      peer.session = session;
      peer.channel = session.channel;
      meshBulk?.ensureBulkCipher?.(peer);
      peer.pqcState = "pqc_ready";
      if (peer.handshakeTimer) {
        clearTimeout(peer.handshakeTimer);
        peer.handshakeTimer = null;
      }
    };

    const attachDc = (dc) => {
      if (peer.closed || peer.dc || peers.get(peer.nodeId) !== peer) return;
      peer.dc = dc;
      dc.binaryType = "arraybuffer";
      try {
        dc.bufferedAmountLowThreshold = TAG_CODE_LANE_LOW_WATER;
      } catch {}
      const onLow = () => pumpTagCodeLane(peer);
      peer.tagCodeLane.onBufferedAmountLow = onLow;
      try {
        dc.addEventListener?.("bufferedamountlow", onLow);
      } catch {}

      const framer = attachMeshDcFramer(
        dc,
        async (packet) => {
          if (peer.closed || peers.get(peer.nodeId) !== peer) return;
          try {
            if (packet.kind === "json") {
              if (peer.pqcState !== "handshaking") {
                throw new Error("Unexpected JSON packet after PQC handshake");
              }
              const msg = packet.data;
              if (peer.isInitiator) {
                const { message: finishMsg, session } = peer.handshake.handleHelloAck(msg);
                finishPeerAuth(session);
                await framer.sendJson(finishMsg);
                if (peer.closed || peers.get(peer.nodeId) !== peer) return;
                schedulePeerCertExpiry(peer);
                log(`[cluster-mesh] PQC mutual auth verified with ${peer.nodeId}`);
                onPeerHandshakeComplete(peer);
              } else if (msg?.t === "pqc_hello") {
                const ack = peer.handshake.handleHello(msg);
                await framer.sendJson(ack);
              } else if (msg?.t === "pqc_finish") {
                const session = peer.handshake.handleFinish(msg);
                finishPeerAuth(session);
                schedulePeerCertExpiry(peer);
                log(`[cluster-mesh] PQC mutual auth verified with ${peer.nodeId}`);
                onPeerHandshakeComplete(peer);
              } else {
                throw new Error("Unexpected PQC handshake frame");
              }
              return;
            }

            if (packet.kind === "aead") {
              if (!peer.channel) {
                throw new Error("Received AEAD frame before PQC handshake completed");
              }
              onPeerAeadBytes(peer, packet.bytes);
            }
          } catch (err) {
            log(`[cluster-mesh] PQC mesh error with ${peer.nodeId} (${err?.message || err})`);
            teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false });
          }
        },
        (err) => {
          log(`[cluster-mesh] Mesh framer error with ${peer.nodeId} (${err?.message || err})`);
          teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
        }
      );
      peer.framer = framer;

      const onDcOpen = async () => {
        if (peer.closed || peers.get(peer.nodeId) !== peer) return;
        if (peer.connectTimer) {
          clearTimeout(peer.connectTimer);
          peer.connectTimer = null;
        }
        peer.pqcState = "handshaking";
        emitMeshState();
        peer.handshakeTimer = setTimeout(() => {
          if (!peer.closed && peers.get(peer.nodeId) === peer && peer.pqcState === "handshaking") {
            log(`[cluster-mesh] PQC handshake timed out for ${peer.nodeId}`);
            teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
          }
        }, handshakeTimeoutMs);
        peer.handshakeTimer.unref?.();

        const cur = getState();
        // Cumulative revocation relies on revokedNodeIds + cert expiry + 512-bit root pin
        // (minEpoch stays 0 so revoking Node C never locks out healthy Nodes A & B!)
        const hsOpts = {
          clusterId: cur.clusterId,
          nodeSecretKeyBytes: cur.myNodeSecretKeyBytes,
          cert: cur.myCert,
          mode: "peer",
          minEpoch: 0,
          revokedNodeIds: cur.revokedNodeIds,
          expectedRootPubHash: cur.expectedRootPubHash,
          now: currentTimeMs,
        };
        if (peer.isInitiator) {
          peer.handshake = new PqcHandshakeInitiator(hsOpts);
          const hello = peer.handshake.createHello();
          await framer.sendJson(hello);
        } else {
          peer.handshake = new PqcHandshakeResponder(hsOpts);
        }
      };

      dc.onopen = () => {
        void onDcOpen().catch((err) => {
          log(`[cluster-mesh] Handshake start failed (${err?.message || err})`);
          teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
        });
      };
      dc.onclose = () => {
        teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
      };
      dc.onerror = () => {
        teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
      };
      if (dc.readyState === "open") {
        void onDcOpen().catch(() =>
          teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true })
        );
      }
    };

    pc.onicecandidate = (ev) => {
      if (peer.closed || peers.get(peer.nodeId) !== peer || !ev?.candidate) return;
      try {
        sendNodeSignal?.(peerNodeId, {
          type: "candidate",
          candidate:
            typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate,
        });
      } catch {}
    };

    pc.onconnectionstatechange = () => {
      if (peer.closed || peers.get(peer.nodeId) !== peer) return;
      const connState = pc.connectionState;
      if (connState === "failed" || connState === "closed") {
        teardownPeer(peerNodeId, { expectedPeer: peer, scheduleReconnect: true });
      }
    };

    if (isInitiator) {
      const dc = pc.createDataChannel("phx-mesh", { ordered: true });
      attachDc(dc);
      meshBulk?.createInitiatorBulkDc?.(peer, pc);
      void (async () => {
        try {
          const offer = await pc.createOffer();
          if (peer.closed || peers.get(peer.nodeId) !== peer) return;
          await pc.setLocalDescription(offer);
          if (peer.closed || peers.get(peer.nodeId) !== peer) return;
          sendNodeSignal?.(peerNodeId, { type: "offer", sdp: offer.sdp });
        } catch (err) {
          log(`[cluster-mesh] Failed to create offer for ${peerNodeId} (${err?.message || err})`);
          teardownPeer(peerNodeId, {
            expectedPeer: peer,
            scheduleReconnect: true,
            disconnectBeam: false,
          });
        }
      })();
    } else {
      pc.ondatachannel = (ev) => {
        const ch = ev?.channel;
        if (!ch) return;
        if (ch.label === BULK_DC_LABEL) meshBulk?.attachBulkDc?.(peer, ch);
        else attachDc(ch);
      };
    }

    return peer;
  }

  function applyVerifiedRevocationList(revocationList) {
    if (!revocationList || typeof revocationList !== "object" || !revocationList.payload) {
      return false;
    }
    const st = getState();
    const check = verifyRevocationList(revocationList, {
      expectedClusterId: st.clusterId,
      expectedRootPubHash: st.expectedRootPubHash,
      currentEpoch: st.revocationListEpoch,
      requireStrictlyNewer: false,
    });
    if (!check.ok) {
      log(`[cluster-mesh] Rejected invalid revocation list (${check.error})`);
      return false;
    }
    setRevocationListEpoch(Math.max(st.revocationListEpoch, check.payload.epoch));
    for (const id of check.revokedSet) {
      st.revokedNodeIds.add(id);
      if (peers.has(id)) {
        log(`[cluster-mesh] Revoking active mesh link to ${id}`);
        teardownPeer(id, { scheduleReconnect: false, disconnectBeam: true });
      }
    }
    return true;
  }

  function syncTopologyPeers(nextPeerIds) {
    const { myNodeId } = getState();
    // Tear down peers that departed topology
    for (const existingId of Array.from(peers.keys())) {
      if (!nextPeerIds.has(existingId)) {
        teardownPeer(existingId, { scheduleReconnect: false, disconnectBeam: true });
      }
    }
    // Initiate PQC mesh link toward peers with larger nodeId (deterministic glare-free)
    for (const pid of nextPeerIds) {
      if (myNodeId < pid && !peers.has(pid)) {
        startPeerConnection(pid, { isInitiator: true });
      }
    }
  }

  async function handleNodeSignal(fromNodeId, payload) {
    const st = getState();
    if (!st.active || !st.myNodeId || !payload || typeof payload !== "object") return;
    if (!NODE_ID_RE.test(fromNodeId) || fromNodeId === st.myNodeId) return;
    if (st.revokedNodeIds.has(fromNodeId)) return;

    const sigType = payload.type;
    if (sigType === "offer" && typeof payload.sdp === "string") {
      // Glare guard: only accept offers from strictly smaller nodeId
      if (!(fromNodeId < st.myNodeId)) return;

      const existing = peers.get(fromNodeId);
      if (existing) {
        // Protect live authenticated PQC DataChannel from forged replacement SDP DoS
        if (
          (existing.pqcState === "pqc_ready" || existing.pqcState === "beam_linked") &&
          existing.dc &&
          existing.dc.readyState === "open"
        ) {
          log(`[cluster-mesh] Ignored redundant offer for live authenticated peer ${fromNodeId}`);
          return;
        }
        teardownPeer(fromNodeId, {
          expectedPeer: existing,
          scheduleReconnect: false,
          disconnectBeam: false,
        });
      } else {
        if (peers.size >= MAX_MESH_PEERS) return;
        if (
          !st.knownTopologyPeerIds.has(fromNodeId) &&
          countUnknownPendingPeers() >= MAX_UNKNOWN_PENDING_PEERS
        ) {
          return;
        }
      }

      const peer = startPeerConnection(fromNodeId, { isInitiator: false });
      if (!peer) return;
      try {
        await peer.pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        peer.remoteDescSet = true;
        for (const c of peer.pendingCandidates) {
          await peer.pc.addIceCandidate(c).catch(() => {});
        }
        peer.pendingCandidates = [];
        const answer = await peer.pc.createAnswer();
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        await peer.pc.setLocalDescription(answer);
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        sendNodeSignal?.(fromNodeId, { type: "answer", sdp: answer.sdp });
      } catch (err) {
        log(`[cluster-mesh] Failed handling offer from ${fromNodeId} (${err?.message || err})`);
        teardownPeer(fromNodeId, {
          expectedPeer: peer,
          scheduleReconnect: false,
          disconnectBeam: false,
        });
      }
      return;
    }

    const peer = peers.get(fromNodeId);
    if (!peer || peer.closed) return;

    if (sigType === "answer" && typeof payload.sdp === "string") {
      if (!peer.isInitiator || peer.remoteDescSet) return;
      try {
        await peer.pc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        peer.remoteDescSet = true;
        for (const c of peer.pendingCandidates) {
          await peer.pc.addIceCandidate(c).catch(() => {});
        }
        peer.pendingCandidates = [];
      } catch (err) {
        log(`[cluster-mesh] Failed applying answer from ${fromNodeId} (${err?.message || err})`);
        teardownPeer(fromNodeId, {
          expectedPeer: peer,
          scheduleReconnect: true,
          disconnectBeam: false,
        });
      }
      return;
    }

    if (sigType === "candidate" && payload.candidate) {
      if (peer.remoteDescSet) {
        await peer.pc.addIceCandidate(payload.candidate).catch(() => {});
      } else if (peer.pendingCandidates.length < 64) {
        peer.pendingCandidates.push(payload.candidate);
      }
    }
  }

  function teardownAllPeers() {
    for (const pid of Array.from(peers.keys())) {
      teardownPeer(pid, { scheduleReconnect: false, disconnectBeam: true });
    }
  }

  return {
    peers,
    isPeerCertExpired,
    schedulePeerCertExpiry,
    startPeerConnection,
    teardownPeer,
    teardownAllPeers,
    applyVerifiedRevocationList,
    syncTopologyPeers,
    handleNodeSignal,
  };
}
