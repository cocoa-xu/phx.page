// Per-Peer WebRTC Session, Mutual DTLS-Bound Auth, Signaling SDP/ICE, and BYE Drain

import {
  MSG,
  MAX_COOKIES_PER_PEER,
  AUTH_TIMEOUT_MS,
  NONCE_HEX_RE,
  randomHex,
  extractDtlsFingerprintFromSdp,
  computeAuthProof,
  verifyAuthProof,
  decodeFrame,
  encodeJsonFrames,
  decodeJsonPayload,
  ChunkReassembler,
  sendFramesWithBackpressure,
  PeerCookieJar,
} from "../../p2p_protocol.js";
import { clearStreamUploadTimer } from "./guest_http_4000.js";
import { WS_CHANNEL_LABEL_RE, handleViewerWsChannel } from "./guest_ws_4000.js";

export const PEER_CONNECT_TIMEOUT_MS = 20000;
export const BYE_DRAIN_CAP_MS = 250;

export function formatPeerShortId(peerId) {
  return (
    String(peerId || "")
      .replace(/^(?:p|v)_?/i, "")
      .replace(/[^A-Za-z0-9]/g, "")
      .slice(0, 6)
      .toUpperCase() || "GUEST"
  );
}

export function normalizeDenyReason(reason) {
  if (reason === "timeout" || reason === "capacity" || reason === "reroute") return reason;
  return "declined";
}

export function normalizeByeReason(reason) {
  if (reason === "kicked" || reason === "reroute") return reason;
  return "host-stopped";
}

export async function waitDataChannelDrain(dc, maxWaitMs = BYE_DRAIN_CAP_MS) {
  if (!dc || dc.readyState !== "open") return;
  if (typeof dc.bufferedAmount !== "number" || dc.bufferedAmount <= 0) return;
  await new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(poll);
      dc.removeEventListener?.("bufferedamountlow", onLow);
      dc.removeEventListener?.("close", finish);
      dc.removeEventListener?.("error", finish);
      resolve();
    };
    const onLow = () => {
      if (typeof dc.bufferedAmount !== "number" || dc.bufferedAmount <= 0) {
        finish();
      }
    };
    try {
      dc.bufferedAmountLowThreshold = 0;
    } catch {}
    dc.addEventListener?.("bufferedamountlow", onLow);
    dc.addEventListener?.("close", finish);
    dc.addEventListener?.("error", finish);
    const poll = setInterval(() => {
      if (
        dc.readyState !== "open" ||
        typeof dc.bufferedAmount !== "number" ||
        dc.bufferedAmount <= 0
      ) {
        finish();
      }
    }, 10);
    poll.unref?.();
    const timer = setTimeout(finish, maxWaitMs);
  });
}

export function createPeerSessionManager({
  PcCtor,
  peers,
  getRoomId,
  getSecret,
  getAccessMode = null,
  getClusterHostSigner = null,
  isLive,
  emitState,
  sendSignal,
  resolveVm,
  httpHandler,
  log,
}) {
  async function sendCtrlFail(peer, reason) {
    if (!peer.ctrlDc || peer.ctrlDc.readyState !== "open") return;
    try {
      const frames = encodeJsonFrames(MSG.AUTH_FAIL, 0, { reason });
      await sendFramesWithBackpressure(peer.ctrlDc, frames);
    } catch {}
  }

  async function handleCtrlMessage(peer, raw) {
    if (peer.closed) return;
    const frame = decodeFrame(raw);
    if (frame.streamId !== 0) {
      throw new Error("Control messages must use streamId=0");
    }

    // Reject duplicate AUTH_RESPONSE synchronously before reassembly or any await
    if (frame.type === MSG.AUTH_RESPONSE && (peer.authAttempted || peer.authenticated)) {
      peer.close("Duplicate auth response");
      return;
    }

    // Strictly validate frame.type BEFORE touching peer.ctrlReassemblers
    if (!peer.authenticated) {
      if (frame.type !== MSG.AUTH_RESPONSE) {
        throw new Error(`Unexpected pre-auth ctrl message type: ${frame.type}`);
      }
    } else if (frame.type !== MSG.PING) {
      throw new Error(`Unexpected post-auth ctrl message type: ${frame.type}`);
    }

    let reasm = peer.ctrlReassemblers.get(frame.type);
    if (!reasm) {
      reasm = new ChunkReassembler(16 * 1024);
      peer.ctrlReassemblers.set(frame.type, reasm);
    }
    const full = reasm.push(frame.payload, frame.fin);
    if (!full) return;
    peer.ctrlReassemblers.delete(frame.type);

    const payload = decodeJsonPayload(full);

    if (frame.type === MSG.AUTH_RESPONSE) {
      if (peer.authAttempted || peer.authenticated) {
        peer.close("Duplicate auth response");
        return;
      }
      peer.authAttempted = true;
      if (payload?.type !== undefined && payload.type !== "auth-response") {
        await sendCtrlFail(peer, "Invalid auth response message");
        peer.close("Invalid auth response message");
        return;
      }
      const viewerNonce =
        payload && typeof payload.viewerNonce === "string" ? payload.viewerNonce : "";
      if (!NONCE_HEX_RE.test(viewerNonce)) {
        await sendCtrlFail(peer, "Invalid viewer nonce");
        peer.close("Invalid viewer nonce");
        return;
      }
      const proof = payload && typeof payload.proof === "string" ? payload.proof : "";
      const currentHostFp = extractDtlsFingerprintFromSdp(peer.pc?.localDescription?.sdp);
      const currentViewerFp = extractDtlsFingerprintFromSdp(peer.pc?.remoteDescription?.sdp);
      if (
        !peer.hostDtlsFp ||
        !peer.viewerDtlsFp ||
        !currentHostFp ||
        !currentViewerFp ||
        currentHostFp !== peer.hostDtlsFp ||
        currentViewerFp !== peer.viewerDtlsFp
      ) {
        await sendCtrlFail(peer, "DTLS fingerprint mismatch");
        peer.close("dtls_fingerprint_mismatch");
        return;
      }

      const authParamsBase = {
        roomId: getRoomId(),
        hostNonce: peer.authNonceHex,
        viewerNonce,
        hostDtlsFp: peer.hostDtlsFp,
        viewerDtlsFp: peer.viewerDtlsFp,
      };

      const curMode = typeof getAccessMode === "function" ? getAccessMode() : "secret";
      const wantsKeylessResp = payload?.authMode === "keyless";
      if (wantsKeylessResp && peer.authMode === "keyless" && curMode !== "secret") {
        const signer = typeof getClusterHostSigner === "function" ? getClusterHostSigner() : null;
        if (!signer?.nodeCert?.payload?.nodeId || typeof signer?.signHostAuth !== "function") {
          await sendCtrlFail(peer, "Keyless host authentication unavailable");
          peer.close("Authentication failed");
          return;
        }
        let hostSigB64;
        try {
          hostSigB64 = signer.signHostAuth({
            clusterId: authParamsBase.roomId,
            nodeId: signer.nodeCert.payload.nodeId,
            hostNonce: peer.authNonceHex,
            viewerNonce,
            hostDtlsFp: peer.hostDtlsFp,
            viewerDtlsFp: peer.viewerDtlsFp,
          });
        } catch {
          await sendCtrlFail(peer, "Keyless host signing failed");
          peer.close("Authentication failed");
          return;
        }
        if (peer.closed) return;
        if (peer.authTimer) { clearTimeout(peer.authTimer); peer.authTimer = null; }
        peer.authenticated = true;
        peer.authMode = "keyless";
        peer.supportsPreviewReload =
          Array.isArray(payload?.caps) && payload.caps.includes("preview-reload");
        peer.connectedAt = Date.now();
        const okFrames = encodeJsonFrames(MSG.AUTH_OK, 0, {
          type: "auth-ok", version: 3, authMode: "keyless", nodeCert: signer.nodeCert, hostSigB64,
        });
        await sendFramesWithBackpressure(peer.ctrlDc, okFrames);
        log(`[p2p-host] peer ${peer.peerId} authenticated (keyless DTLS-bound)`);
        emitState();
        return;
      }

      if (wantsKeylessResp) {
        await sendCtrlFail(peer, "Secret share link (#k=...) required");
        peer.close("Authentication failed");
        return;
      }

      const secret = getSecret();
      const valid = await verifyAuthProof(
        secret,
        { ...authParamsBase, role: "viewer" },
        proof
      );
      if (peer.closed) return;
      if (!valid) {
        await sendCtrlFail(peer, "Invalid share secret or DTLS binding");
        peer.close("Authentication failed");
        return;
      }
      if (peer.authTimer) {
        clearTimeout(peer.authTimer);
        peer.authTimer = null;
      }
      peer.authenticated = true;
      peer.authMode = "secret";
      peer.supportsPreviewReload =
        Array.isArray(payload?.caps) && payload.caps.includes("preview-reload");
      peer.connectedAt = Date.now();
      const hostProof = await computeAuthProof(secret, { ...authParamsBase, role: "host" });
      if (peer.closed) return;
      const okFrames = encodeJsonFrames(MSG.AUTH_OK, 0, {
        type: "auth-ok",
        hostProof,
        version: 2,
      });
      await sendFramesWithBackpressure(peer.ctrlDc, okFrames);
      log(`[p2p-host] peer ${peer.peerId} authenticated (DTLS channel-bound)`);
      emitState();
      return;
    }

    if (frame.type === MSG.PING) {
      if (!peer.authenticated) {
        peer.close("Unauthenticated ping");
        return;
      }
      const pongFrames = encodeJsonFrames(MSG.PONG, 0, {
        ts: typeof payload?.ts === "number" ? payload.ts : Date.now(),
      });
      await sendFramesWithBackpressure(peer.ctrlDc, pongFrames);
      return;
    }

    throw new Error(`Unexpected ctrl message type: ${frame.type}`);
  }

  function createPeerSession(peerId, peerIceServers) {
    const peer = {
      peerId,
      shortId: formatPeerShortId(peerId),
      connectedAt: null,
      closed: false,
      closingBye: false,
      authenticated: false,
      authMode: "secret",
      supportsPreviewReload: false,
      authAttempted: false,
      answerReceived: false,
      authNonceHex: randomHex(32),
      hostDtlsFp: null,
      viewerDtlsFp: null,
      cookieJar: new PeerCookieJar(MAX_COOKIES_PER_PEER),
      pc: null,
      ctrlDc: null,
      httpDc: null,
      connectTimer: null,
      authTimer: null,
      remoteDescSet: false,
      pendingCandidates: [],
      ctrlReassemblers: new Map(),
      httpStreams: new Map(),
      activeHttpCount: 0,
      activeWsChannels: new Set(),
      activeGuestCleanups: new Set(),
      async sendPreviewReload(reason = "code-updated") {
        if (
          peer.closed ||
          peer.closingBye ||
          !peer.authenticated ||
          peer.supportsPreviewReload !== true ||
          !peer.ctrlDc ||
          peer.ctrlDc.readyState !== "open"
        ) {
          return false;
        }
        const cleanReason =
          typeof reason === "string" && reason.trim()
            ? reason.trim().slice(0, 64)
            : "code-updated";
        try {
          const frames = encodeJsonFrames(MSG.PREVIEW_RELOAD, 0, {
            type: "preview-reload",
            reason: cleanReason,
            ts: Date.now(),
          });
          await sendFramesWithBackpressure(peer.ctrlDc, frames);
          return true;
        } catch {
          return false;
        }
      },
      close(reason = "Peer closed") {
        if (peer.closed) return;
        const wasAuthenticated = peer.authenticated;
        peer.closed = true;
        peer.authenticated = false;
        peer.supportsPreviewReload = false;
        peers.delete(peerId);

        if (peer.connectTimer) {
          clearTimeout(peer.connectTimer);
          peer.connectTimer = null;
        }
        if (peer.authTimer) {
          clearTimeout(peer.authTimer);
          peer.authTimer = null;
        }

        for (const st of peer.httpStreams.values()) {
          clearStreamUploadTimer(st);
          try {
            st.abortController?.abort();
          } catch {}
        }
        peer.httpStreams.clear();

        for (const closeFn of Array.from(peer.activeGuestCleanups)) {
          try {
            closeFn();
          } catch {}
        }
        peer.activeGuestCleanups.clear();

        for (const wsDc of Array.from(peer.activeWsChannels)) {
          try {
            wsDc.close();
          } catch {}
        }
        peer.activeWsChannels.clear();

        try { peer.ctrlDc?.close(); } catch {}
        try { peer.httpDc?.close(); } catch {}
        try { peer.pc?.close(); } catch {}
        peer.cookieJar.clear();

        log(`[p2p-host] peer ${peerId} closed (${reason})`);
        if (wasAuthenticated && isLive()) {
          emitState();
        }
      },
    };

    const pc = new PcCtor({ iceServers: peerIceServers });
    peer.pc = pc;

    peer.connectTimer = setTimeout(() => {
      if (!peer.closed && !peer.authenticated) {
        peer.close("Timed out waiting for control DataChannel");
      }
    }, PEER_CONNECT_TIMEOUT_MS);

    pc.onicecandidate = (ev) => {
      if (peer.closed || !ev || !ev.candidate) return;
      const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
      sendSignal({
        type: "signal",
        to: peerId,
        payload: { type: "candidate", candidate: cand },
      });
    };

    pc.oniceconnectionstatechange = () => {
      const st = pc.iceConnectionState;
      if (st === "failed" || st === "closed") {
        peer.close(`ICE ${st}`);
      }
    };

    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === "failed" || st === "closed") {
        peer.close(`PC ${st}`);
      }
    };

    // Host initiates "ctrl" and "http" ordered DataChannels before creating the Offer
    const ctrlDc = pc.createDataChannel("ctrl", { ordered: true });
    ctrlDc.binaryType = "arraybuffer";
    peer.ctrlDc = ctrlDc;

    const httpDc = pc.createDataChannel("http", { ordered: true });
    httpDc.binaryType = "arraybuffer";
    peer.httpDc = httpDc;

    // Control / Auth DataChannel
    const onCtrlOpen = () => {
      if (peer.closed) return;
      if (peer.connectTimer) {
        clearTimeout(peer.connectTimer);
        peer.connectTimer = null;
      }

      const hostDtlsFp = extractDtlsFingerprintFromSdp(pc.localDescription?.sdp);
      const viewerDtlsFp = extractDtlsFingerprintFromSdp(pc.remoteDescription?.sdp);
      if (!hostDtlsFp || !viewerDtlsFp) {
        peer.close("dtls_fingerprint_missing");
        return;
      }
      peer.hostDtlsFp = hostDtlsFp;
      peer.viewerDtlsFp = viewerDtlsFp;

      peer.authTimer = setTimeout(() => {
        if (!peer.closed && !peer.authenticated) {
          sendCtrlFail(peer, "Authentication timeout").finally(() => {
            peer.close("Authentication timeout");
          });
        }
      }, AUTH_TIMEOUT_MS);

      const signer = typeof getClusterHostSigner === "function" ? getClusterHostSigner() : null;
      const curMode = typeof getAccessMode === "function" ? getAccessMode() : "secret";
      const wantKeyless = Boolean(
        signer?.nodeCert?.payload?.nodeId &&
          typeof signer?.signHostAuth === "function" &&
          curMode !== "secret"
      );
      peer.authMode = wantKeyless ? "keyless" : "secret";
      const challengeFrames = encodeJsonFrames(MSG.AUTH_CHALLENGE, 0, {
        type: "auth-challenge",
        hostNonce: peer.authNonceHex,
        version: wantKeyless ? 3 : 2,
        authMode: peer.authMode,
      });
      sendFramesWithBackpressure(ctrlDc, challengeFrames).catch(() => {
        peer.close("Failed to send auth challenge");
      });
    };
    if (ctrlDc.readyState === "open") onCtrlOpen();
    else ctrlDc.onopen = onCtrlOpen;

    ctrlDc.onmessage = (ev) => {
      handleCtrlMessage(peer, ev.data).catch((err) => {
        log(`[p2p-host] ctrl error (${peerId}, ${err?.message || err})`);
        peer.close("Control channel error");
      });
    };

    ctrlDc.onclose = () => peer.close("Control DataChannel closed");
    ctrlDc.onerror = () => peer.close("Control DataChannel error");

    // HTTP Multiplex DataChannel
    httpDc.onmessage = (ev) => {
      // STRICT FAIL-CLOSED: Reject any HTTP traffic before HMAC auth completes!
      if (!peer.authenticated) {
        log(`[p2p-host] unauthenticated HTTP traffic from ${peerId}, dropping peer`);
        peer.close("Unauthenticated HTTP traffic");
        return;
      }
      httpHandler.handleHttpFrame(peer, ev.data).catch((err) => {
        log(`[p2p-host] http framing error (${peerId}, ${err?.message || err})`);
        peer.close("Invalid HTTP framing");
      });
    };

    httpDc.onclose = () => {
      if (!peer.closed) peer.close("HTTP DataChannel closed");
    };

    // Dedicated Per-WebSocket DataChannels opened dynamically by Viewer
    pc.ondatachannel = (ev) => {
      const dc = ev?.channel;
      if (!dc) return;
      // STRICT FAIL-CLOSED: Reject any DataChannel opened before auth completes!
      if (peer.closed || !peer.authenticated) {
        try { dc.close(); } catch {}
        if (!peer.closed) peer.close("Unauthenticated DataChannel opened");
        return;
      }
      const label = String(dc.label || "");
      if (!WS_CHANNEL_LABEL_RE.test(label)) {
        try { dc.close(); } catch {}
        return;
      }
      handleViewerWsChannel(peer, dc, { resolveVm });
    };

    peers.set(peerId, peer);

    // Create and send WebRTC Offer
    (async () => {
      try {
        const offer = await pc.createOffer();
        if (peer.closed) return;
        await pc.setLocalDescription(offer);
        if (peer.closed) return;
        sendSignal({
          type: "signal",
          to: peerId,
          payload: { type: "offer", sdp: pc.localDescription?.sdp || offer.sdp },
        });
      } catch (err) {
        log(`[p2p-host] offer failed (${peerId}, ${err?.message || err})`);
        peer.close("WebRTC offer failed");
      }
    })();

    return peer;
  }

  async function handleIncomingSignal(peerId, payload) {
    const peer = peers.get(peerId);
    if (!peer || peer.closed || !payload || typeof payload !== "object") return;
    try {
      if (payload.type === "answer") {
        if (peer.authenticated) {
          log(`[p2p-host] ignoring stray answer for authenticated peer (${peerId})`);
          return;
        }
        if (peer.answerReceived || peer.remoteDescSet) {
          log(`[p2p-host] rejecting unexpected renegotiation answer (${peerId})`);
          peer.close("Unexpected renegotiation answer");
          return;
        }
        if (typeof payload.sdp !== "string" || !extractDtlsFingerprintFromSdp(payload.sdp)) {
          log(`[p2p-host] rejecting answer without valid SHA-256 DTLS fingerprint (${peerId})`);
          peer.close("Invalid or non-SHA-256 DTLS fingerprint in answer");
          return;
        }
        peer.answerReceived = true;
        await peer.pc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
        if (peer.closed) return;
        peer.remoteDescSet = true;
        const queued = peer.pendingCandidates.splice(0);
        for (const cand of queued) {
          if (peer.closed) return;
          await peer.pc.addIceCandidate(cand).catch(() => {});
        }
      } else if (payload.type === "candidate" && payload.candidate) {
        if (!peer.remoteDescSet) {
          if (peer.pendingCandidates.length < 128) {
            peer.pendingCandidates.push(payload.candidate);
          }
        } else {
          await peer.pc.addIceCandidate(payload.candidate).catch(() => {});
        }
      }
    } catch (err) {
      if (peer.closed) return;
      log(`[p2p-host] signal handling error (${peerId}, ${err?.message || err})`);
      peer.close("WebRTC signaling error");
    }
  }

  async function sendByeAndClosePeer(peer, byeReason, closeReason, drainCapMs = BYE_DRAIN_CAP_MS) {
    if (!peer || peer.closed) return false;
    if (peer.byePromise) {
      return await peer.byePromise;
    }
    const normalized = normalizeByeReason(byeReason);
    const op = (async () => {
      if (peer.authenticated && peer.ctrlDc && peer.ctrlDc.readyState === "open") {
        peer.closingBye = true;
        try {
          const frames = encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: normalized });
          await sendFramesWithBackpressure(peer.ctrlDc, frames);
          await waitDataChannelDrain(peer.ctrlDc, drainCapMs);
        } catch {}
      }
      peer.close(closeReason);
      return true;
    })().finally(() => {
      peer.byePromise = null;
    });
    peer.byePromise = op;
    return await op;
  }

  function sendByeSyncAndClosePeer(peer, byeReason, closeReason) {
    if (!peer || peer.closed) return false;
    const normalized = normalizeByeReason(byeReason);
    if (peer.authenticated && !peer.closingBye && peer.ctrlDc && peer.ctrlDc.readyState === "open") {
      peer.closingBye = true;
      try {
        const frames = encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: normalized });
        for (const frame of frames) {
          peer.ctrlDc.send(frame);
        }
      } catch {}
    }
    peer.close(closeReason);
    return true;
  }

  function closeAllPeers(reason) {
    for (const peer of Array.from(peers.values())) {
      peer.close(reason);
    }
    peers.clear();
  }

  return {
    createPeerSession,
    handleIncomingSignal,
    sendByeAndClosePeer,
    sendByeSyncAndClosePeer,
    sendPreviewReload: (peer, reason) => peer?.sendPreviewReload?.(reason) ?? Promise.resolve(false),
    closeAllPeers,
  };
}
